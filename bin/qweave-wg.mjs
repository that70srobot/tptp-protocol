#!/usr/bin/env node
'use strict';

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { execFileSync } from 'node:child_process';
import { generateNodeKeyPair, publicKeyDescriptor, decodeBase64Strict, zeroize } from '../src/crypto.mjs';
import { QWeave, DEFAULT_WIRE_FRAME_BYTES } from '../src/ratchet.mjs';
import { createDiverseLayerBPool, HQC_128_NAME, HQC_WIRE_FRAME_BYTES } from '../src/hqc.mjs';
import { handleSetup } from '../src/setup.mjs';

const WG_BIN_CANDIDATES = ['/usr/bin/wg', '/sbin/wg'];
const MIN_ENV = { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL: 'C' };
const WG_IFACE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;
const WG_KEY_RE = /^[A-Za-z0-9+/]{43}=$/;
const MAX_STATE_BYTES = 1_048_576;
const MAX_BODY_BYTES = 65536;
const MAX_PEER_RESP_BYTES = 131072;
const PEER_STATUS_PAD_BYTES = 2048;
const MAX_CORRUPT_FILES = 2;

function resolveWgBin() {
  for (const p of WG_BIN_CANDIDATES) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function parseArgs(argv) {
  const cmd = argv[0] || '';
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        opts[k] = true;
      } else {
        opts[k] = next;
        i++;
      }
    }
  }
  return { cmd, opts };
}

function normalizeFp(fp) {
  if (typeof fp !== 'string') return '';
  return fp.trim().replace(/^sha-?256:/i, '').toUpperCase().replace(/[^0-9A-F]/g, '');
}

function isLoopbackHost(host) {
  const h = String(host || '').trim();
  return h === '::1' || (net.isIPv4(h) && h.startsWith('127.'));
}

function sanitizeErrorText(raw) {
  return String(raw || '').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 120);
}

function encodeKeyPair(kp) {
  return {
    public_key_b64: Buffer.from(kp.publicKey).toString('base64'),
    secret_key_b64: Buffer.from(kp.secretKey).toString('base64')
  };
}

function decodeKeyPairStrict(obj, label) {
  return {
    publicKey: decodeBase64Strict(obj?.public_key_b64, { label: `${label}.public_key_b64` }),
    secretKey: decodeBase64Strict(obj?.secret_key_b64, { label: `${label}.secret_key_b64` })
  };
}

function writeAllSync(fd, buf) {
  let offset = 0;
  while (offset < buf.length) {
    offset += fs.writeSync(fd, buf, offset, buf.length - offset);
  }
}

function assertPrivateFile(filePath, label) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error(`${label} is not a regular file.`);
    const euid = typeof process.geteuid === 'function' ? process.geteuid() : st.uid;
    if (st.uid !== euid && st.uid !== 0) {
      throw new Error(`${label} owned by unexpected uid ${st.uid}.`);
    }
    if ((st.mode & 0o077) !== 0) {
      throw new Error(`${label} permissions too open (${(st.mode & 0o777).toString(8)}); require 0600.`);
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function assertPrivateDir(dirPath, label) {
  const resolved = path.resolve(dirPath);
  const st = fs.lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`${label} must be a real directory (not a symlink).`);
  }
  const euid = typeof process.geteuid === 'function' ? process.geteuid() : st.uid;
  if (st.uid !== euid && st.uid !== 0) {
    throw new Error(`${label} owned by unexpected uid ${st.uid}.`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`${label} permissions too open (${(st.mode & 0o777).toString(8)}); require 0700.`);
  }
  return resolved;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function sweepStaleFiles(dirPath, prefix, { checkPid = false, zeroFirst = false } = {}) {
  try {
    if (!fs.existsSync(dirPath)) return;
    const resolved = assertPrivateDir(dirPath, dirPath);
    for (const entry of fs.readdirSync(resolved)) {
      if (!entry.startsWith(prefix)) continue;
      if (checkPid) {
        const rest = entry.slice(prefix.length);
        const pidMatch = rest.match(/^(\d+)-/);
        if (pidMatch && isPidAlive(Number(pidMatch[1]))) continue;
      }
      const full = path.join(resolved, entry);
      try {
        const st = fs.lstatSync(full);
        if (!st.isFile()) continue;
        if (zeroFirst && st.size > 0 && st.size <= 4096) {
          const fd = fs.openSync(full, fs.constants.O_RDWR | (fs.constants.O_NOFOLLOW || 0));
          try {
            fs.writeSync(fd, Buffer.alloc(st.size, 0), 0, st.size, 0);
          } finally {
            fs.closeSync(fd);
          }
        }
        fs.unlinkSync(full);
      } catch {}
    }
  } catch {}
}

function pruneCorruptFiles(statePath, maxKeep = MAX_CORRUPT_FILES) {
  try {
    const dir = assertPrivateDir(path.dirname(path.resolve(statePath)), 'state_dir');
    const prefix = `${path.basename(statePath)}.corrupt.`;
    const entries = fs.readdirSync(dir)
      .filter((e) => e.startsWith(prefix))
      .sort();
    while (entries.length > maxKeep) {
      const oldest = entries.shift();
      try { fs.unlinkSync(path.join(dir, oldest)); } catch {}
    }
  } catch {}
}

async function handleInit(opts) {
  const outPath = opts.out;
  const pubPath = opts.pub;
  const signer = opts.signer || 'node:qweave-01';
  const withHqc = Boolean(opts['with-hqc']);
  if (!outPath || !pubPath || outPath === true || pubPath === true) {
    console.error('Usage: qweave-wg init --out <secret.json> --pub <public.json> --signer <node-id> [--with-hqc]');
    process.exit(1);
  }

  let diverse = null;
  let identity = null;
  let boot = null;
  let bundleBuf = null;
  try {
    if (withHqc) diverse = await createDiverseLayerBPool();
    identity = generateNodeKeyPair(signer);
    boot = QWeave.createBootstrapKeys(diverse ? { layerBPool: diverse.pool } : { enableLayerBHopping: true });
    const bMapSecret = {};
    const bMapPub = {};
    for (const [suite, kp] of Object.entries(boot.B_map)) {
      bMapSecret[suite] = encodeKeyPair(kp);
      bMapPub[suite] = Buffer.from(kp.publicKey).toString('base64');
    }

    const secretBundle = {
      protocol_name: 'Q Weave',
      version: '0.3',
      signer: identity.signer,
      identity,
      bootstrap: {
        A: encodeKeyPair(boot.A),
        B_map: bMapSecret
      },
      created_at: new Date().toISOString()
    };
    const publicBundle = {
      protocol_name: 'Q Weave',
      version: '0.3',
      signer: identity.signer,
      identity: publicKeyDescriptor(identity),
      bootstrap_pub: {
        A: Buffer.from(boot.A.publicKey).toString('base64'),
        B_map: bMapPub
      },
      created_at: secretBundle.created_at
    };

    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.dirname(path.resolve(pubPath)), { recursive: true, mode: 0o755 });

    const sFlags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
    bundleBuf = Buffer.from(JSON.stringify(secretBundle, null, 2), 'utf8');
    const sFd = fs.openSync(outPath, sFlags, 0o600);
    try {
      writeAllSync(sFd, bundleBuf);
      fs.fsyncSync(sFd);
    } finally {
      fs.closeSync(sFd);
    }

    const pFd = fs.openSync(pubPath, sFlags, 0o644);
    try {
      writeAllSync(pFd, Buffer.from(JSON.stringify(publicBundle, null, 2), 'utf8'));
      fs.fsyncSync(pFd);
    } finally {
      fs.closeSync(pFd);
    }

    console.log(JSON.stringify({
      ok: true,
      signer: identity.signer,
      key_id: identity.key_id,
      layer_b_suites: Object.keys(bMapPub)
    }, null, 2));
  } finally {
    zeroize(bundleBuf);
    if (boot?.A?.secretKey) zeroize(boot.A.secretKey);
    if (boot?.B_map) {
      for (const kp of Object.values(boot.B_map)) zeroize(kp?.secretKey);
    }
    diverse?.destroy();
  }
}

function applyWireGuardPsk(cfg, wgBin, pskBase64) {
  if (cfg.dry_run) return;
  if (!WG_KEY_RE.test(String(pskBase64 || ''))) {
    throw new Error('Refusing invalid WireGuard PSK format.');
  }
  const pskDir = assertPrivateDir(cfg.psk_dir || '/etc/wireguard/qweave-psk', 'psk_dir');
  const tmpFile = path.join(pskDir, `.qweave-psk-${cfg.wg_interface}-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
  const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_RDWR | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmpFile, flags, 0o600);
  let pskBuf = null;
  try {
    pskBuf = Buffer.from(`${pskBase64}\n`, 'utf8');
    writeAllSync(fd, pskBuf);
    try {
      execFileSync(wgBin, [
        'set',
        cfg.wg_interface,
        'peer',
        cfg.wg_peer_pubkey,
        'preshared-key',
        tmpFile
      ], {
        stdio: ['ignore', 'ignore', 'pipe'],
        timeout: 5000,
        env: MIN_ENV
      });
    } catch (err) {
      const wgErr = new Error(`wg set failed (code=${err?.status ?? 'ERR'})`);
      wgErr.code = 'WG_APPLY_FAILED';
      throw wgErr;
    }
  } finally {
    zeroize(pskBuf);
    try { fs.writeSync(fd, Buffer.alloc(64, 0), 0, 64, 0); } catch {}
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(tmpFile); } catch {}
  }
}

async function fsyncDirAsync(dirPath) {
  let fh = null;
  try {
    fh = await fsp.open(dirPath, fs.constants.O_RDONLY);
    await fh.sync();
  } catch {} finally {
    if (fh) {
      try { await fh.close(); } catch {}
    }
  }
}

async function saveStateAtomic(statePath, ratchet) {
  if (!statePath) return;
  const dir = path.dirname(path.resolve(statePath));
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertPrivateDir(dir, 'state_dir');
  const env = ratchet.exportSealedState();
  const data = Buffer.from(JSON.stringify(env, null, 2), 'utf8');
  const tmpFile = `${statePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0);
  let fh = null;
  let closed = false;
  try {
    fh = await fsp.open(tmpFile, flags, 0o600);
    await fh.writeFile(data);
    await fh.sync();
    await fh.close();
    closed = true;
    await fsp.rename(tmpFile, statePath);
    await fsyncDirAsync(dir);
  } catch (err) {
    if (fh && !closed) {
      try { await fh.close(); } catch {}
    }
    try { await fsp.unlink(tmpFile); } catch {}
    throw err;
  } finally {
    zeroize(data);
  }
}

function readJsonBody(req, maxBytes = MAX_BODY_BYTES, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const contentLenHeader = req.headers['content-length'];
    if (contentLenHeader !== undefined) {
      const len = Number(contentLenHeader);
      if (!Number.isFinite(len) || len < 0 || len > maxBytes) {
        const err = new Error('Body exceeds 64 KB limit.');
        err.statusCode = 413;
        err.closeSocket = true;
        reject(err);
        return;
      }
    }

    const chunks = [];
    let total = 0;
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.pause();
      const err = new Error('Request body timeout.');
      err.statusCode = 408;
      err.closeSocket = true;
      reject(err);
    }, timeoutMs);

    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(val);
    };

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        req.pause();
        const err = new Error('Body exceeds 64 KB limit.');
        err.statusCode = 413;
        err.closeSocket = true;
        finish(reject, err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const txt = Buffer.concat(chunks).toString('utf8').trim();
        finish(resolve, txt ? JSON.parse(txt) : {});
      } catch {
        const err = new Error('Malformed JSON.');
        err.statusCode = 400;
        finish(reject, err);
      }
    });
    req.on('aborted', () => {
      const err = new Error('Request aborted.');
      err.statusCode = 400;
      finish(reject, err);
    });
    req.on('close', () => {
      if (!settled) {
        const err = new Error('Request closed prematurely.');
        err.statusCode = 400;
        finish(reject, err);
      }
    });
    req.on('error', (err) => finish(reject, err));
  });
}

function sendJson(res, status, obj, { closeSocket = false } = {}) {
  if (res.destroyed || res.headersSent || res.writableEnded) return;
  const body = JSON.stringify(obj);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  };
  if (closeSocket) headers.Connection = 'close';
  res.writeHead(status, headers);
  if (closeSocket) {
    res.end(body, () => {
      try { res.socket?.destroy(); } catch {}
    });
  } else {
    res.end(body);
  }
}

function buildPaddedStatus(baseObj, targetBytes = PEER_STATUS_PAD_BYTES) {
  const obj = { ...baseObj, _pad: '' };
  let len = Buffer.byteLength(JSON.stringify(obj), 'utf8');
  if (len < targetBytes) {
    obj._pad = '0'.repeat(targetBytes - len);
  }
  return obj;
}

function createRateLimiter({ burst = 8, refillPerSec = 1.0 } = {}) {
  const buckets = new Map();
  return function allow(key) {
    const now = performance.now();
    let b = buckets.get(key);
    if (b) {
      // LRU refresh
      buckets.delete(key);
      const elapsedSec = Math.max(0, (now - b.lastMs) / 1000);
      b.tokens = Math.min(burst, b.tokens + elapsedSec * refillPerSec);
      b.lastMs = now;
    } else {
      if (buckets.size >= 64) {
        const oldest = buckets.keys().next().value;
        buckets.delete(oldest);
      }
      b = { tokens: burst, lastMs: now };
    }
    buckets.set(key, b);
    if (b.tokens >= 1) {
      b.tokens -= 1;
      return true;
    }
    return false;
  };
}

function loadTlsMaterial(tlsCfg) {
  if (!tlsCfg) return null;
  const key = assertPrivateFile(tlsCfg.key_path, 'tls.key_path');
  const cert = fs.readFileSync(tlsCfg.cert_path, 'utf8');
  const peerCert = fs.readFileSync(tlsCfg.peer_cert_path, 'utf8');
  const expectedPeerFp = normalizeFp(tlsCfg.peer_fingerprint256);
  if (expectedPeerFp.length !== 64) {
    throw new Error('tls.peer_fingerprint256 must be a valid SHA-256 certificate fingerprint (64 hex chars).');
  }
  let monitorCert = null;
  let expectedMonitorFp = null;
  if (tlsCfg.monitor_cert_path && tlsCfg.monitor_fingerprint256) {
    monitorCert = fs.readFileSync(tlsCfg.monitor_cert_path, 'utf8');
    expectedMonitorFp = normalizeFp(tlsCfg.monitor_fingerprint256);
    if (expectedMonitorFp.length !== 64) {
      throw new Error('tls.monitor_fingerprint256 must be a valid SHA-256 certificate fingerprint (64 hex chars).');
    }
  }
  return { key, cert, peerCert, expectedPeerFp, monitorCert, expectedMonitorFp };
}

function peerRequestJson(baseUrl, urlPath, method, bodyObj, tlsMat, timeoutMs = 8000, activeAborts = null) {
  const url = new URL(urlPath, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);
  const isHttps = url.protocol === 'https:';
  if (isHttps && !tlsMat) {
    return Promise.reject(new Error('HTTPS peer_url requires cfg.tls mTLS configuration.'));
  }
  if (!isHttps && tlsMat) {
    return Promise.reject(new Error('Refusing plaintext HTTP peer_url when cfg.tls is configured.'));
  }
  const payload = bodyObj !== null && bodyObj !== undefined ? Buffer.from(JSON.stringify(bodyObj), 'utf8') : null;
  const opts = {
    protocol: url.protocol,
    hostname: url.hostname,
    port: url.port || (isHttps ? 443 : 80),
    path: `${url.pathname}${url.search}`,
    method,
    headers: payload
      ? { 'Content-Type': 'application/json', 'Content-Length': payload.length }
      : {}
  };
  if (isHttps) {
    opts.minVersion = 'TLSv1.3';
    opts.key = tlsMat.key;
    opts.cert = tlsMat.cert;
    opts.ca = [tlsMat.peerCert];
    opts.rejectUnauthorized = true;
    opts.checkServerIdentity = (_host, cert) => {
      if (normalizeFp(cert?.fingerprint256) !== tlsMat.expectedPeerFp) {
        return new Error('Peer TLS certificate fingerprint mismatch.');
      }
      return undefined;
    };
  }

  const transport = isHttps ? https : http;
  return new Promise((resolve, reject) => {
    let settled = false;
    let resRef = null;
    const ctrl = new AbortController();
    if (activeAborts) activeAborts.add(ctrl);

    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(wallTimer);
      if (activeAborts) activeAborts.delete(ctrl);
      fn(val);
    };

    const req = transport.request(opts, (res) => {
      resRef = res;
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        if (settled) return;
        total += chunk.length;
        if (total > MAX_PEER_RESP_BYTES) {
          const err = new Error('Peer response exceeds 128 KB limit.');
          finish(reject, err);
          res.destroy();
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      res.on('error', (err) => finish(reject, err));
      res.on('aborted', () => finish(reject, new Error('Peer response aborted.')));
      res.on('close', () => {
        if (!res.complete) {
          finish(reject, new Error('Peer response closed prematurely.'));
        }
      });
      res.on('end', () => {
        if (settled) return;
        const text = Buffer.concat(chunks).toString('utf8').trim();
        let data = null;
        try {
          data = text ? JSON.parse(text) : {};
        } catch {
          data = { ok: false, error: `HTTP ${res.statusCode}` };
        }
        finish(resolve, {
          status: res.statusCode || 0,
          ok: res.statusCode >= 200 && res.statusCode < 300,
          data
        });
      });
    });

    const onAbort = () => {
      const err = new Error('Peer request aborted.');
      finish(reject, err);
      try { resRef?.destroy(); } catch {}
      try { req.destroy(); } catch {}
    };
    ctrl.signal.addEventListener('abort', onAbort, { once: true });

    const wallTimer = setTimeout(() => {
      const err = new Error('Peer request deadline exceeded.');
      finish(reject, err);
      try { resRef?.destroy(); } catch {}
      try { req.destroy(); } catch {}
    }, timeoutMs);

    req.on('error', (err) => finish(reject, err));
    if (payload) req.write(payload);
    req.end();
  });
}

function listenAsync(server, listenArgs) {
  return new Promise((resolve, reject) => {
    const onError = (err) => {
      server.removeListener('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.removeListener('error', onError);
      server.on('error', (err) => {
        console.error(`[Q Weave] server error: ${err?.code || 'ERR'}`);
      });
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(...listenArgs);
  });
}

function configureServerTimeouts(server) {
  server.headersTimeout = 5000;
  server.requestTimeout = 10000;
  server.keepAliveTimeout = 5000;
  server.maxHeadersCount = 32;
  server.maxConnections = 16;
}

function parseSocketMode(raw, defaultMode, label) {
  if (raw === undefined || raw === null || raw === '') return defaultMode;
  const s = String(raw).trim();
  if (!/^0?[0-7]{3}$/.test(s)) {
    throw new Error(`${label} must be a 3-digit octal mode (e.g. "0600" or "0660").`);
  }
  const mode = parseInt(s, 8);
  if ((mode & 0o007) !== 0) {
    throw new Error(`${label} must not grant world permissions (${s}).`);
  }
  return mode;
}

async function bindUnixSocketSafe(server, sockPath, sockMode) {
  if (fs.existsSync(sockPath)) {
    const st = fs.lstatSync(sockPath);
    if (!st.isSocket()) {
      throw new Error(`Refusing to unlink non-socket path: ${sockPath}`);
    }
    fs.unlinkSync(sockPath);
  }
  fs.mkdirSync(path.dirname(path.resolve(sockPath)), { recursive: true, mode: 0o750 });
  const prevUmask = process.umask(0o777 & ~sockMode);
  try {
    await listenAsync(server, [sockPath]);
    fs.chmodSync(sockPath, sockMode);
  } catch (err) {
    try {
      if (fs.existsSync(sockPath) && fs.lstatSync(sockPath).isSocket()) fs.unlinkSync(sockPath);
    } catch {}
    throw err;
  } finally {
    process.umask(prevUmask);
  }
}

function drawExponentialMs(meanSec, minSec, maxSec) {
  const u = Math.max(1e-9, (crypto.randomInt(1, 1_000_000)) / 1_000_000);
  const rawSec = -meanSec * Math.log(u);
  const clamped = Math.min(maxSec, Math.max(minSec, rawSec));
  return Math.round(clamped * 1000);
}

async function handleRun(opts) {
  const cfgPath = opts.config;
  if (!cfgPath || cfgPath === true) {
    console.error('Usage: qweave-wg run --config <daemon.json>');
    process.exit(1);
  }

  const cfgRaw = opts['allow-open-perms']
    ? fs.readFileSync(cfgPath, 'utf8')
    : assertPrivateFile(cfgPath, 'config');
  const cfg = JSON.parse(cfgRaw);

  let wgBin = null;
  if (!cfg.dry_run) {
    wgBin = resolveWgBin();
    if (!wgBin) throw new Error('WireGuard binary (/usr/bin/wg) not found.');
    if (!WG_IFACE_RE.test(String(cfg.wg_interface || ''))) {
      throw new Error('Invalid wg_interface in config.');
    }
    if (!WG_KEY_RE.test(String(cfg.wg_peer_pubkey || ''))) {
      throw new Error('Invalid wg_peer_pubkey in config.');
    }
  }

  const listenHost = cfg.listen_host || '127.0.0.1';
  const listenPort = Number(cfg.listen_port ?? 9443);
  if (!cfg.tls && !(cfg.allow_insecure_http_for_test === true && isLoopbackHost(listenHost))) {
    throw new Error('cfg.tls is required on non-loopback listeners (plaintext HTTP forbidden).');
  }
  if (cfg.tls) {
    const peerProtocol = new URL(cfg.peer_url).protocol;
    if (peerProtocol !== 'https:') {
      throw new Error('cfg.peer_url must use https:// when cfg.tls is configured.');
    }
  }

  const maxQueue = cfg.max_queue_depth === undefined ? 3 : Number(cfg.max_queue_depth);
  if (!Number.isInteger(maxQueue) || maxQueue < 1) {
    throw new Error('cfg.max_queue_depth must be an integer >= 1.');
  }
  const responseFloorMs = cfg.response_floor_ms === undefined ? 120 : Number(cfg.response_floor_ms);
  if (!Number.isFinite(responseFloorMs) || responseFloorMs < 0 || responseFloorMs > 5000) {
    throw new Error('cfg.response_floor_ms must be a finite number between 0 and 5000.');
  }

  // Admin & read-only status transport validation BEFORE binding peer listener
  const adminSocketPath = cfg.admin_socket_path || null;
  const statusSocketPath = cfg.status_socket_path || null;
  const adminSocketMode = parseSocketMode(cfg.admin_socket_mode, 0o600, 'admin_socket_mode');
  const statusSocketMode = parseSocketMode(cfg.status_socket_mode, 0o660, 'status_socket_mode');
  const adminListenPort = cfg.admin_listen_port != null ? Number(cfg.admin_listen_port) : null;
  const adminListenHost = cfg.admin_listen_host || '127.0.0.1';
  let adminTokenBuf = null;
  if (!adminSocketPath && adminListenPort !== null) {
    if (!isLoopbackHost(adminListenHost)) {
      throw new Error('admin_listen_host must be a literal loopback IP (127.x.x.x or ::1).');
    }
    if (!cfg.admin_token_path) {
      throw new Error('TCP loopback admin requires cfg.admin_token_path (0600 bearer token file).');
    }
    adminTokenBuf = Buffer.from(assertPrivateFile(cfg.admin_token_path, 'admin_token_path').trim(), 'utf8');
    if (adminTokenBuf.length < 16) {
      throw new Error('admin_token_path must contain at least 16 bytes.');
    }
  }

  const secretRaw = cfg.dry_run
    ? fs.readFileSync(cfg.secret_path, 'utf8')
    : assertPrivateFile(cfg.secret_path, 'secret_path');
  const secret = JSON.parse(secretRaw);
  const signerName = secret.signer;
  const peerPub = JSON.parse(fs.readFileSync(cfg.peer_public_path, 'utf8'));

  const hasHqcKeys = Boolean(secret.bootstrap?.B_map?.[HQC_128_NAME] && peerPub.bootstrap_pub?.B_map?.[HQC_128_NAME]);
  const enableHqc = cfg.enable_hqc === true || (cfg.enable_hqc !== false && hasHqcKeys);
  if (cfg.enable_hqc === true && !hasHqcKeys) {
    throw new Error(`cfg.enable_hqc is true, but ${HQC_128_NAME} bootstrap keys are missing from local or peer bundles.`);
  }
  const minFrameBytes = enableHqc ? HQC_WIRE_FRAME_BYTES : DEFAULT_WIRE_FRAME_BYTES;
  const frameBytes = Number(cfg.frame_bytes || minFrameBytes);
  if (!Number.isInteger(frameBytes) || frameBytes < minFrameBytes || frameBytes > 45000) {
    throw new Error(`cfg.frame_bytes must be an integer between ${minFrameBytes} and 45000.`);
  }

  if (!cfg.root_secret_b64 && !cfg.allow_unsafe_zero_root_for_test) {
    throw new Error('cfg.root_secret_b64 (>= 32 bytes base64) is required.');
  }

  const tlsMat = loadTlsMaterial(cfg.tls || null);
  let diverse = null;
  let bootA = null;
  const localBMap = {};
  let rootSecretBuf = null;
  let ratchet;
  let ratchetReady = false;
  try {
    if (enableHqc) {
      diverse = await createDiverseLayerBPool();
    }
    bootA = decodeKeyPairStrict(secret.bootstrap.A, 'bootstrap.A');
    for (const [suite, kp] of Object.entries(secret.bootstrap.B_map)) {
      localBMap[suite] = decodeKeyPairStrict(kp, `bootstrap.B_map[${suite}]`);
    }
    const remoteBPubMap = {};
    for (const [suite, b64] of Object.entries(peerPub.bootstrap_pub.B_map)) {
      remoteBPubMap[suite] = decodeBase64Strict(b64, { label: `peer.bootstrap_pub.B_map[${suite}]` });
    }
    rootSecretBuf = cfg.root_secret_b64
      ? decodeBase64Strict(cfg.root_secret_b64, { label: 'root_secret_b64' })
      : null;

    ratchet = new QWeave({
      sessionId: cfg.session_id,
      localIdentityKey: secret.identity,
      remotePublicKey: peerPub.identity,
      localBootstrapKeys: { A: bootA, B_map: localBMap },
      remoteLayerAPub: decodeBase64Strict(peerPub.bootstrap_pub.A, { label: 'peer.bootstrap_pub.A' }),
      remoteLayerBPubMap: remoteBPubMap,
      ...(diverse ? { layerBPool: diverse.pool } : { enableLayerBHopping: true }),
      initialRootSecret: rootSecretBuf,
      allowUnsafeZeroRootForTest: Boolean(cfg.allow_unsafe_zero_root_for_test)
    });
    ratchetReady = true;
  } finally {
    if (bootA?.secretKey) zeroize(bootA.secretKey);
    for (const kp of Object.values(localBMap)) zeroize(kp?.secretKey);
    zeroize(rootSecretBuf);
    delete cfg.root_secret_b64;
    delete secret.bootstrap;
    delete secret.identity;
    if (!ratchetReady) diverse?.destroy();
  }

  if (cfg.state_path !== undefined && cfg.state_path !== false && (typeof cfg.state_path !== 'string' || !cfg.state_path.trim())) {
    throw new Error('cfg.state_path must be false or a non-empty file path string.');
  }
  const defaultStatePath = path.dirname(path.resolve(cfgPath)) === '/etc/qweave'
    ? '/var/lib/qweave/ratchet-state.enc.json'
    : path.join(path.dirname(path.resolve(cfgPath)), 'ratchet-state.enc.json');
  const statePath = cfg.state_path === false
    ? null
    : (cfg.state_path || defaultStatePath);

  if (!cfg.dry_run) {
    sweepStaleFiles(cfg.psk_dir || '/etc/wireguard/qweave-psk', `.qweave-psk-${cfg.wg_interface}-`, {
      checkPid: true,
      zeroFirst: true
    });
  }
  if (statePath) {
    sweepStaleFiles(path.dirname(path.resolve(statePath)), `${path.basename(statePath)}.tmp-`, {
      checkPid: true
    });
  } else {
    console.warn('[Q Weave] state persistence disabled (state_path=false)');
  }

  const startedAt = new Date().toISOString();
  const stats = {
    started_at: startedAt,
    role: cfg.role || 'responder',
    tls_mtls: Boolean(tlsMat),
    rotations_ok: 0,
    rotations_failed: 0,
    resyncs_ok: 0,
    resyncs_failed: 0,
    desyncs_detected: 0,
    decoys_ok: 0,
    state_persist_failed: 0,
    rate_limited_count: 0,
    last_resync_at: null,
    state_persisted: Boolean(statePath),
    state_loaded: false,
    last_rotation_at: null,
    last_layer: null,
    last_alg_suite: null,
    last_error: null,
    frame_bytes: frameBytes
  };

  // Separate state_dir/file permission checks (fail-closed!) from corrupt-envelope quarantine
  // and from WireGuard PSK apply (NEVER quarantine valid state!).
  let restoredPsk = null;
  if (statePath && fs.existsSync(statePath)) {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    assertPrivateDir(path.dirname(path.resolve(statePath)), 'state_dir');
    let fd = fs.openSync(statePath, flags);
    try {
      const st = fs.fstatSync(fd);
      const euid = typeof process.geteuid === 'function' ? process.geteuid() : st.uid;
      if (!st.isFile() || st.size > MAX_STATE_BYTES || (st.uid !== euid && st.uid !== 0) || (st.mode & 0o077) !== 0) {
        throw new Error('Invalid state file type, owner, size, or permissions.');
      }
      let rawText;
      try {
        rawText = fs.readFileSync(fd, 'utf8');
      } finally {
        fs.closeSync(fd);
        fd = null;
      }
      try {
        const env = JSON.parse(rawText);
        ratchet.importSealedState(env);
        stats.state_loaded = true;
        restoredPsk = ratchet.getWireGuardPskBase64();
        console.log(`[Q Weave] restored encrypted state gen=${ratchet.generation} tick=${ratchet.tick} (${ratchet.epochA},${ratchet.epochB})`);
      } catch (err) {
        if (cfg.fail_on_corrupt_state) {
          throw new Error(`State restore failed: ${err?.message || err}`);
        }
        const corruptPath = `${statePath}.corrupt.${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
        try { fs.renameSync(statePath, corruptPath); } catch {}
        pruneCorruptFiles(statePath, MAX_CORRUPT_FILES);
        console.warn(`[Q Weave] state restore failed (${sanitizeErrorText(err?.message)}); quarantined and starting at gen=0 tick=0`);
      }
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch {}
      }
    }
  }

  if (restoredPsk) {
    // Failure here exits non-zero so systemd restarts cleanly once wg interface is ready
    applyWireGuardPsk(cfg, wgBin, restoredPsk);
    restoredPsk = null;
    console.log('[Q Weave] re-applied persisted PSK to WireGuard interface');
  }

  let busy = Promise.resolve();
  let pendingQueue = 0;
  let stopped = false;
  const activeAborts = new Set();

  function runExclusive(fn) {
    if (stopped) {
      const err = new Error('Daemon stopping.');
      err.statusCode = 503;
      return Promise.reject(err);
    }
    if (pendingQueue >= maxQueue) {
      const err = new Error('Control queue saturated.');
      err.statusCode = 503;
      return Promise.reject(err);
    }
    pendingQueue += 1;
    const run = async () => {
      try {
        if (stopped) {
          const err = new Error('Daemon stopping.');
          err.statusCode = 503;
          throw err;
        }
        return await fn();
      } finally {
        pendingQueue -= 1;
      }
    };
    const next = busy.then(run, run);
    busy = next.catch(() => {});
    return next;
  }

  async function trySaveState() {
    if (!statePath || stopped) return;
    try {
      await saveStateAtomic(statePath, ratchet);
    } catch (err) {
      stats.state_persist_failed += 1;
      console.error(`[Q Weave] state persist warning: ${sanitizeErrorText(err?.message)}`);
    }
  }

  function makeSignalFrame(code) {
    return ratchet.sealResyncFrame(
      { proto: 'tptp/1.0', type: 'RATCHET_SIGNAL', code },
      { frameBytes, dirTag: 'signal' }
    );
  }

  function tryOpenSignal(frameObj) {
    try {
      const msg = ratchet.openResyncFrame(frameObj, { frameBytes, dirTag: 'signal' });
      if (msg?.type === 'RATCHET_SIGNAL') return msg.code || 'ERROR';
    } catch {}
    return null;
  }

  async function paceResponse(startMonoMs) {
    if (responseFloorMs <= 0 || stopped) return;
    const elapsed = performance.now() - startMonoMs;
    const waitMs = Math.max(0, Math.round(responseFloorMs - elapsed)) + crypto.randomInt(0, 15);
    if (waitMs > 0) {
      await new Promise((r) => setTimeout(r, waitMs));
    }
  }

  // Must be called ONLY while holding runExclusive.
  async function _doResync() {
    try {
      const initMsg = ratchet.proposeResync();
      const initFrame = ratchet.sealResyncFrame(initMsg, { frameBytes, dirTag: 'resync-init' });
      const initResp = await peerRequestJson(cfg.peer_url, '/qweave/v1/frame', 'POST', { frame: initFrame }, tlsMat, 8000, activeAborts);
      if (stopped) throw new Error('Daemon stopping.');
      if (!initResp.ok || !initResp.data?.frame) {
        throw new Error(`resync_init_http_${initResp.status}`);
      }
      const sigCode1 = tryOpenSignal(initResp.data.frame);
      if (sigCode1) throw new Error(`resync_init_signal_${sigCode1}`);

      const challenge = ratchet.openResyncFrame(initResp.data.frame, { frameBytes, dirTag: 'resync-challenge' });
      const prep = ratchet.prepareResyncComplete(challenge);
      const compFrame = ratchet.sealResyncFrame(prep.complete, { frameBytes, dirTag: 'resync-complete' });

      // Retry COMPLETE up to 3x inside 30s challenge TTL BEFORE committing initiator state!
      let confirmed = false;
      let lastCompErr = 'resync_complete_failed';
      for (let attempt = 1; attempt <= 3 && !stopped; attempt++) {
        try {
          const compResp = await peerRequestJson(cfg.peer_url, '/qweave/v1/frame', 'POST', { frame: compFrame }, tlsMat, 8000, activeAborts);
          if (compResp.ok && compResp.data?.frame) {
            const sc = tryOpenSignal(compResp.data.frame);
            if (sc === 'BUSY') {
              lastCompErr = 'resync_complete_busy';
              await new Promise((r) => setTimeout(r, 400 * attempt));
              continue;
            }
            if (sc) {
              lastCompErr = `resync_complete_signal_${sc}`;
              break;
            }
            const okMsg = ratchet.openResyncFrame(compResp.data.frame, { frameBytes, dirTag: 'resync-ok' });
            if (okMsg?.type === 'RATCHET_RESYNC_OK') {
              confirmed = true;
              break;
            }
            lastCompErr = 'resync_complete_unexpected';
            break;
          }
          lastCompErr = `resync_complete_http_${compResp.status}`;
        } catch {
          lastCompErr = 'resync_complete_transport';
        }
        if (attempt < 3) await new Promise((r) => setTimeout(r, 400 * attempt));
      }
      if (!confirmed) throw new Error(lastCompErr);
      if (stopped) throw new Error('Daemon stopping.');

      const fin = ratchet.commitPreparedResync({
        includePsk: false,
        onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, wgBin, pskB64)
      });
      await trySaveState();

      const nowIso = new Date().toISOString();
      stats.resyncs_ok += 1;
      stats.last_resync_at = nowIso;
      stats.last_rotation_at = nowIso;
      stats.last_layer = 'RESYNC';
      stats.last_alg_suite = fin.algSuite;
      stats.last_error = null;
      console.log(`[Q Weave] 3-msg RESYNC committed gen=${fin.generation} tick=${fin.tick} (${fin.epochA},${fin.epochB}) suite=${fin.algSuite}`);
      return fin;
    } catch (err) {
      ratchet.abortPendingResync();
      stats.resyncs_failed += 1;
      stats.last_error = sanitizeErrorText(err?.message || 'resync_failed');
      throw err;
    }
  }

  async function initiateResync() {
    try {
      return await runExclusive(async () => {
        try {
          const fin = await _doResync();
          return {
            ok: true,
            resynced: true,
            generation: fin.generation,
            tick: fin.tick,
            epoch_a: fin.epochA,
            epoch_b: fin.epochB,
            layer: 'RESYNC',
            alg_suite: fin.algSuite,
            frame_bytes: frameBytes
          };
        } catch (err) {
          console.error(`[Q Weave] resync failed: ${sanitizeErrorText(err?.message)}`);
          return { ok: false, error: 'Resync failed.' };
        }
      });
    } catch (err) {
      return { ok: false, busy: err?.statusCode === 503, error: 'Busy.' };
    }
  }

  async function initiateRotation(layer, algSuite = null) {
    try {
      return await runExclusive(async () => {
        let resyncAttempted = false;
        try {
          const propFrame = ratchet.proposeSealed(layer, { algSuite, frameBytes });
          // Send with 1 idempotent retry on transport error (hits responder's ACK cache!)
          let resp = null;
          let lastTransportErr = null;
          for (let attempt = 1; attempt <= 2 && !stopped; attempt++) {
            try {
              resp = await peerRequestJson(cfg.peer_url, '/qweave/v1/frame', 'POST', { frame: propFrame }, tlsMat, 8000, activeAborts);
              break;
            } catch (err) {
              lastTransportErr = err;
              if (attempt === 1 && !stopped) {
                await new Promise((r) => setTimeout(r, 350));
              }
            }
          }
          if (stopped) {
            ratchet.abortPendingProposal();
            return { ok: false, error: 'Stopping.' };
          }
          if (!resp) throw lastTransportErr || new Error('peer_transport_failed');
          if (!resp.ok || !resp.data?.frame) {
            throw new Error(`peer_http_${resp.status}`);
          }

          const sigCode = tryOpenSignal(resp.data.frame);
          if (sigCode === 'DESYNC') {
            console.log(`[Q Weave] peer DESYNC detected (local gen=${ratchet.generation} tick=${ratchet.tick}) — starting framed 3-msg PQ resync`);
            ratchet.abortPendingProposal();
            stats.desyncs_detected += 1;
            resyncAttempted = true;
            const r = await _doResync();
            return {
              ok: true,
              resynced: true,
              generation: r.generation,
              tick: r.tick,
              epoch_a: r.epochA,
              epoch_b: r.epochB,
              layer: 'RESYNC',
              alg_suite: r.algSuite,
              frame_bytes: frameBytes
            };
          }
          if (sigCode) {
            throw new Error(`peer_signal_${sigCode}`);
          }

          const fin = ratchet.finalizeSealed(resp.data.frame, {
            frameBytes,
            includePsk: false,
            onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, wgBin, pskB64)
          });
          await trySaveState();

          stats.rotations_ok += 1;
          stats.last_rotation_at = new Date().toISOString();
          stats.last_layer = layer;
          stats.last_alg_suite = fin.algSuite;
          stats.last_error = null;
          console.log(`[Q Weave] gen=${ratchet.generation} tick=${fin.tick} (${fin.epochA},${fin.epochB}) layer=${layer} suite=${fin.algSuite} frame=${frameBytes}B`);
          return {
            ok: true,
            generation: ratchet.generation,
            tick: fin.tick,
            epoch_a: fin.epochA,
            epoch_b: fin.epochB,
            layer,
            alg_suite: fin.algSuite,
            frame_bytes: frameBytes
          };
        } catch (err) {
          ratchet.abortPendingProposal();
          if (!resyncAttempted) {
            stats.rotations_failed += 1;
          }
          stats.last_error = sanitizeErrorText(err?.message || 'rotation_failed');
          console.error(`[Q Weave] rotation failed (layer=${layer}): ${stats.last_error}`);
          return { ok: false, error: 'Rotation failed.' };
        }
      });
    } catch (err) {
      return { ok: false, busy: err?.statusCode === 503, error: 'Busy.' };
    }
  }

  async function sendDecoy() {
    if (stopped || pendingQueue > 0) return;
    try {
      await runExclusive(async () => {
        try {
          const { frame, nonceB64 } = ratchet.createDecoyFrame({ frameBytes, dirTag: 'decoy-req' });
          const resp = await peerRequestJson(cfg.peer_url, '/qweave/v1/frame', 'POST', { frame }, tlsMat, 5000, activeAborts);
          if (!resp.ok || !resp.data?.frame || stopped) return;
          const sc = tryOpenSignal(resp.data.frame);
          if (sc === 'DESYNC') {
            stats.desyncs_detected += 1;
            await _doResync();
            return;
          }
          ratchet.verifyDecoyFrame(resp.data.frame, {
            frameBytes,
            dirTag: 'decoy-resp',
            expectedNonceB64: nonceB64
          });
          stats.decoys_ok += 1;
        } catch {}
      });
    } catch {}
  }

  const allowRate = createRateLimiter({
    burst: Number(cfg.rate_limit_burst || 12),
    refillPerSec: Number(cfg.rate_limit_refill_per_sec || 2.0)
  });
  const allowAdminRate = createRateLimiter({ burst: 16, refillPerSec: 2.0 });

  function classifyClientCert(req) {
    if (!tlsMat) return 'peer';
    if (!req.socket.authorized) return null;
    const fp = normalizeFp(req.socket.getPeerCertificate()?.fingerprint256);
    if (fp === tlsMat.expectedPeerFp) return 'peer';
    if (tlsMat.expectedMonitorFp && fp === tlsMat.expectedMonitorFp) return 'monitor';
    return null;
  }

  function fullStatusObject() {
    return { ok: true, ...ratchet.getStateSnapshot(), ...stats };
  }

  function redactedPeerStatusObject() {
    const snap = ratchet.getStateSnapshot();
    return buildPaddedStatus({
      ok: true,
      protocol_name: snap.protocol_name,
      version: snap.version,
      session_id: snap.session_id,
      generation: snap.generation,
      tick: snap.tick,
      epoch_a: snap.epoch_a,
      epoch_b: snap.epoch_b,
      has_active_psk: snap.has_active_psk,
      psk_fingerprint: snap.psk_fingerprint,
      pending: snap.pending,
      pending_resync: snap.pending_resync,
      pending_challenges: snap.pending_challenges,
      role: stats.role,
      tls_mtls: stats.tls_mtls,
      rotations_ok: stats.rotations_ok,
      rotations_failed: stats.rotations_failed,
      resyncs_ok: stats.resyncs_ok,
      resyncs_failed: stats.resyncs_failed,
      desyncs_detected: stats.desyncs_detected,
      state_persist_failed: stats.state_persist_failed,
      rate_limited_count: stats.rate_limited_count,
      started_at: stats.started_at,
      last_rotation_at: stats.last_rotation_at,
      state_loaded: stats.state_loaded,
      frame_bytes: stats.frame_bytes
    }, PEER_STATUS_PAD_BYTES);
  }

  async function dispatchUnifiedFrame(frameObj) {
    // 1. Try normal rotation proposal
    try {
      const accepted = ratchet.acceptSealed(frameObj, {
        frameBytes,
        includePsk: false,
        onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, wgBin, pskB64)
      });
      if (!accepted.replayed) {
        await trySaveState();
        stats.rotations_ok += 1;
        stats.last_rotation_at = new Date().toISOString();
        stats.last_layer = accepted.ack.layer;
        stats.last_alg_suite = accepted.algSuite;
        stats.last_error = null;
        console.log(`[Q Weave] accepted gen=${ratchet.generation} tick=${accepted.tick} (${accepted.epochA},${accepted.epochB}) layer=${accepted.ack.layer} suite=${accepted.algSuite}`);
      }
      return accepted.ackFrame;
    } catch (err) {
      if (err?.code === 'WG_APPLY_FAILED') {
        stats.rotations_failed += 1;
        stats.last_error = sanitizeErrorText(err.message);
        console.error(`[Q Weave] wg apply failed during rotation: ${stats.last_error}`);
        return makeSignalFrame('BUSY');
      }
      if (err?.code === 'PROPOSE_CONFLICT') {
        return makeSignalFrame('PROPOSE_CONFLICT');
      }
      if (/Out-of-sequence tuple|Out-of-sequence generation/.test(err?.message || '')) {
        stats.desyncs_detected += 1;
        stats.last_error = 'peer_desync';
        return makeSignalFrame('DESYNC');
      }
    }

    // 2. Try decoy request frame
    try {
      const dec = ratchet.verifyDecoyFrame(frameObj, { frameBytes, dirTag: 'decoy-req' });
      stats.decoys_ok += 1;
      return ratchet.createDecoyFrame({ frameBytes, dirTag: 'decoy-resp', nonceB64: dec.nonceB64 }).frame;
    } catch {}

    // 3. Try framed resync INIT
    try {
      const initMsg = ratchet.openResyncFrame(frameObj, { frameBytes, dirTag: 'resync-init' });
      const { challenge } = ratchet.handleResyncInit(initMsg);
      return ratchet.sealResyncFrame(challenge, { frameBytes, dirTag: 'resync-challenge' });
    } catch {}

    // 4. Try framed resync COMPLETE
    try {
      const compMsg = ratchet.openResyncFrame(frameObj, { frameBytes, dirTag: 'resync-complete' });
      const resObj = ratchet.completeResync(compMsg, {
        includePsk: false,
        onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, wgBin, pskB64)
      });
      if (!resObj.replayed) {
        await trySaveState();
        const nowIso = new Date().toISOString();
        stats.resyncs_ok += 1;
        stats.last_resync_at = nowIso;
        stats.last_rotation_at = nowIso;
        stats.last_layer = 'RESYNC';
        stats.last_alg_suite = resObj.algSuite;
        stats.last_error = null;
        console.log(`[Q Weave] 3-msg RESYNC accepted gen=${resObj.generation} tick=${resObj.tick} (${resObj.epochA},${resObj.epochB}) suite=${resObj.algSuite}`);
      }
      return ratchet.sealResyncFrame({ proto: 'tptp/1.0', type: 'RATCHET_RESYNC_OK' }, { frameBytes, dirTag: 'resync-ok' });
    } catch (err) {
      if (err?.code === 'WG_APPLY_FAILED') {
        stats.resyncs_failed += 1;
        stats.last_error = sanitizeErrorText(err.message);
        console.error(`[Q Weave] wg apply failed during resync: ${stats.last_error}`);
        return makeSignalFrame('BUSY');
      }
    }

    // Fallback: uniform DESYNC signal inside padded frame
    stats.desyncs_detected += 1;
    stats.last_error = 'frame_desync';
    return makeSignalFrame('DESYNC');
  }

  const peerHandler = async (req, res) => {
    const startMono = performance.now();
    try {
      const role = classifyClientCert(req);
      if (!role) {
        sendJson(res, 403, { ok: false, error: 'Forbidden.' }, { closeSocket: true });
        return;
      }
      const remoteKey = `${role}:${req.socket.remoteAddress || 'unknown'}`;
      if (!allowRate(remoteKey)) {
        stats.rate_limited_count += 1;
        sendJson(res, 429, { ok: false, error: 'Rate limit exceeded.' });
        return;
      }

      const urlPath = (req.url || '/').split('?')[0];
      if (req.method === 'GET' && urlPath === '/qweave/v1/status') {
        sendJson(res, 200, redactedPeerStatusObject());
        return;
      }
      if (role !== 'peer') {
        sendJson(res, 403, { ok: false, error: 'Monitor cert restricted to /status.' }, { closeSocket: true });
        return;
      }
      if (req.method === 'POST' && urlPath === '/qweave/v1/frame') {
        const body = await readJsonBody(req);
        const frameObj = body?.frame;
        let respFrame;
        try {
          respFrame = await runExclusive(async () => {
            if (res.destroyed || res.writableEnded || stopped) {
              return makeSignalFrame('BUSY');
            }
            return await dispatchUnifiedFrame(frameObj);
          });
        } catch {
          respFrame = makeSignalFrame('BUSY');
        }
        await paceResponse(startMono);
        sendJson(res, 200, { ok: true, frame: respFrame });
        return;
      }
      sendJson(res, 404, { ok: false, error: 'Not found.' });
    } catch (err) {
      const code = err?.statusCode || 400;
      sendJson(res, code, { ok: false, error: 'Request rejected.' }, { closeSocket: Boolean(err?.closeSocket) });
    }
  };

  const server = tlsMat
    ? https.createServer({
      minVersion: 'TLSv1.3',
      handshakeTimeout: 5000,
      key: tlsMat.key,
      cert: tlsMat.cert,
      ca: tlsMat.monitorCert ? [tlsMat.peerCert, tlsMat.monitorCert] : [tlsMat.peerCert],
      requestCert: true,
      rejectUnauthorized: true
    }, peerHandler)
    : http.createServer(peerHandler);
  configureServerTimeouts(server);
  await listenAsync(server, [listenPort, listenHost]);
  console.log(`[Q Weave v0.3] ${signerName} (${stats.role}) peer listener ready (mtls=${Boolean(tlsMat)}, frame=${frameBytes}B)`);

  let adminServer = null;
  const adminHandler = async (req, res) => {
    try {
      if (!allowAdminRate(req.socket.remoteAddress || 'local')) {
        sendJson(res, 429, { ok: false, error: 'Rate limit exceeded.' });
        return;
      }
      if (adminTokenBuf) {
        const auth = String(req.headers.authorization || '');
        const expected = `Bearer ${adminTokenBuf.toString('utf8')}`;
        const aBuf = Buffer.from(auth, 'utf8');
        const eBuf = Buffer.from(expected, 'utf8');
        if (aBuf.length !== eBuf.length || !crypto.timingSafeEqual(aBuf, eBuf)) {
          sendJson(res, 401, { ok: false, error: 'Unauthorized.' }, { closeSocket: true });
          return;
        }
      }
      const urlPath = (req.url || '/').split('?')[0];
      if (req.method === 'GET' && urlPath === '/qweave/v1/status') {
        sendJson(res, 200, fullStatusObject());
        return;
      }
      if (req.method === 'POST' && (urlPath === '/qweave/v1/rotate' || urlPath === '/qweave/v1/resync')) {
        if (adminTokenBuf && !String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
          sendJson(res, 415, { ok: false, error: 'Content-Type must be application/json.' });
          return;
        }
        if (cfg.role !== 'initiator') {
          sendJson(res, 404, { ok: false, error: 'Not found.' });
          return;
        }
        const body = await readJsonBody(req);
        if (urlPath === '/qweave/v1/resync') {
          const out = await initiateResync();
          sendJson(res, out.ok ? 200 : (out.busy ? 503 : 502), out);
          return;
        }
        const safeBody = body && typeof body === 'object' ? body : {};
        const layer = safeBody.layer === 'B' ? 'B' : 'A';
        const algSuite = typeof safeBody.alg_suite === 'string' && safeBody.alg_suite.trim() ? safeBody.alg_suite.trim() : null;
        const out = await initiateRotation(layer, algSuite);
        sendJson(res, out.ok ? 200 : (out.busy ? 503 : 502), out);
        return;
      }
      sendJson(res, 404, { ok: false, error: 'Not found.' });
    } catch (err) {
      const code = err?.statusCode || 400;
      sendJson(res, code, { ok: false, error: 'Bad request.' }, { closeSocket: Boolean(err?.closeSocket) });
    }
  };

  if (adminSocketPath) {
    adminServer = http.createServer(adminHandler);
    configureServerTimeouts(adminServer);
    await bindUnixSocketSafe(adminServer, adminSocketPath, adminSocketMode);
    console.log(`[Q Weave v0.3] ${signerName} Unix admin socket ready (mode=0${adminSocketMode.toString(8)})`);
  } else if (adminListenPort !== null) {
    adminServer = http.createServer(adminHandler);
    configureServerTimeouts(adminServer);
    await listenAsync(adminServer, [adminListenPort, adminListenHost]);
    console.log(`[Q Weave v0.3] ${signerName} loopback admin listener ready`);
  }

  let statusServer = null;
  if (statusSocketPath) {
    const statusHandler = (req, res) => {
      if (!allowAdminRate(`status:${req.socket.remoteAddress || 'local'}`)) {
        sendJson(res, 429, { ok: false, error: 'Rate limit exceeded.' });
        return;
      }
      const urlPath = (req.url || '/').split('?')[0];
      if (req.method === 'GET' && urlPath === '/qweave/v1/status') {
        sendJson(res, 200, fullStatusObject());
        return;
      }
      sendJson(res, 403, { ok: false, error: 'Read-only status socket.' }, { closeSocket: true });
    };
    statusServer = http.createServer(statusHandler);
    configureServerTimeouts(statusServer);
    await bindUnixSocketSafe(statusServer, statusSocketPath, statusSocketMode);
    console.log(`[Q Weave v0.3] ${signerName} read-only Unix status socket ready (mode=0${statusSocketMode.toString(8)})`);
  }

  let schedulerTimer = null;
  let exitInProgress = false;

  const stopAll = async () => {
    if (exitInProgress) return;
    exitInProgress = true;
    stopped = true;
    if (schedulerTimer) clearTimeout(schedulerTimer);
    for (const ctrl of activeAborts) {
      try { ctrl.abort(); } catch {}
    }
    activeAborts.clear();
    const force = setTimeout(() => {
      try { ratchet.destroy(); } catch {}
      try { diverse?.destroy(); } catch {}
      zeroize(adminTokenBuf);
      process.exit(0);
    }, 3000);
    force.unref();

    const closeSrv = (srv) => new Promise((resolve) => {
      if (!srv) return resolve();
      try { srv.closeAllConnections?.(); } catch {}
      srv.close(() => resolve());
    });
    await Promise.all([closeSrv(server), closeSrv(adminServer), closeSrv(statusServer)]);
    await Promise.race([busy.catch(() => {}), new Promise((r) => setTimeout(r, 1500))]);
    if (adminSocketPath) {
      try {
        if (fs.existsSync(adminSocketPath) && fs.lstatSync(adminSocketPath).isSocket()) fs.unlinkSync(adminSocketPath);
      } catch {}
    }
    if (statusSocketPath) {
      try {
        if (fs.existsSync(statusSocketPath) && fs.lstatSync(statusSocketPath).isSocket()) fs.unlinkSync(statusSocketPath);
      } catch {}
    }
    ratchet.destroy();
    diverse?.destroy();
    zeroize(adminTokenBuf);
    process.exit(0);
  };
  process.on('SIGTERM', () => { stopAll().catch(() => process.exit(0)); });
  process.on('SIGINT', () => { stopAll().catch(() => process.exit(0)); });

  if (cfg.role === 'initiator') {
    const meanEventSec = cfg.mean_event_sec === undefined ? 55 : Number(cfg.mean_event_sec);
    if (!Number.isFinite(meanEventSec) || meanEventSec < 0.5 || meanEventSec > 86400) {
      throw new Error('cfg.mean_event_sec must be a finite number between 0.5 and 86400.');
    }
    const minEventSec = cfg.min_event_sec === undefined ? Math.min(15, meanEventSec * 0.3) : Number(cfg.min_event_sec);
    if (!Number.isFinite(minEventSec) || minEventSec < 0.2 || minEventSec > 86400) {
      throw new Error('cfg.min_event_sec must be a finite number between 0.2 and 86400.');
    }
    const maxEventSec = cfg.max_event_sec === undefined ? Math.max(180, meanEventSec * 3) : Number(cfg.max_event_sec);
    if (!Number.isFinite(maxEventSec) || maxEventSec < minEventSec || maxEventSec > 86400) {
      throw new Error('cfg.max_event_sec must be a finite number >= min_event_sec.');
    }
    const decoyEnabled = cfg.decoy_enabled !== false;

    const scheduleNext = () => {
      if (stopped) return;
      const delayMs = drawExponentialMs(meanEventSec, minEventSec, maxEventSec);
      schedulerTimer = setTimeout(async () => {
        try {
          if (stopped) return;
          const r = crypto.randomInt(0, 100);
          if (r < 50) {
            await initiateRotation('A');
          } else if (r < 70 || !decoyEnabled) {
            await initiateRotation('B');
          } else {
            await sendDecoy();
          }
        } catch (err) {
          console.error(`[Q Weave] scheduler error: ${sanitizeErrorText(err?.message)}`);
        } finally {
          scheduleNext();
        }
      }, delayMs);
    };

    (async () => {
      let needsStartupResync = false;
      if (ratchet.tick > 0) {
        try {
          await runExclusive(async () => {
            const peerResp = await peerRequestJson(cfg.peer_url, '/qweave/v1/status', 'GET', null, tlsMat, 3000, activeAborts);
            if (peerResp.ok && peerResp.data?.ok) {
              const localSnap = ratchet.getStateSnapshot();
              if (peerResp.data.generation !== ratchet.generation ||
                  peerResp.data.tick !== ratchet.tick ||
                  peerResp.data.psk_fingerprint !== localSnap.psk_fingerprint) {
                needsStartupResync = true;
              }
            }
          });
        } catch (err) {
          console.warn(`[Q Weave] startup peer status check skipped: ${sanitizeErrorText(err?.message)}`);
        }
      }
      if (needsStartupResync && !stopped) {
        console.log('[Q Weave] startup drift detected — initiating framed 3-msg resync');
        const rOut = await initiateResync();
        if (!rOut.ok) {
          console.warn('[Q Weave] startup resync deferred to scheduler');
        }
      }
      let synced = ratchet.tick > 0;
      while (!stopped && !synced) {
        const res = await initiateRotation('A');
        if (res.ok) {
          synced = true;
          break;
        }
        await new Promise((r) => setTimeout(r, crypto.randomInt(2000, 5000)));
      }
      if (!stopped) scheduleNext();
    })().catch((err) => {
      console.error(`[Q Weave] startup loop error: ${sanitizeErrorText(err?.message)}`);
      if (!stopped) scheduleNext();
    });
  }
}

const { cmd, opts } = parseArgs(process.argv.slice(2));
if (cmd === 'init') {
  handleInit(opts).catch((err) => {
    console.error(`[Q Weave init] fatal: ${sanitizeErrorText(err?.message || err)}`);
    process.exit(1);
  });
} else if (cmd === 'run') {
  handleRun(opts).catch((err) => {
    console.error(`[Q Weave] fatal: ${sanitizeErrorText(err?.message || err)}`);
    process.exit(1);
  });
} else if (cmd === 'setup') {
  handleSetup(process.argv.slice(3)).catch((err) => {
    console.error(`[Q Weave setup] fatal: ${sanitizeErrorText(err?.message || err)}`);
    process.exit(1);
  });
} else {
  console.error('Usage: qweave-wg <init|run|setup> [options]');
  process.exit(1);
}
