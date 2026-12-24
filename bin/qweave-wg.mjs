#!/usr/bin/env node
'use strict';

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { generateNodeKeyPair, publicKeyDescriptor } from '../src/crypto.mjs';
import { QWeave, DEFAULT_WIRE_FRAME_BYTES } from '../src/ratchet.mjs';

const WG_BIN = fs.existsSync('/usr/bin/wg') ? '/usr/bin/wg' : 'wg';
const MIN_ENV = { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL: 'C' };
const WG_IFACE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;
const WG_KEY_RE = /^[A-Za-z0-9+/]{43}=$/;
const MAX_STATE_BYTES = 1_048_576;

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
  return String(fp || '').trim().toUpperCase().replace(/[^0-9A-F]/g, '');
}

function isLoopbackHost(host) {
  return host === 'localhost' || host === '::1' || /^127\./.test(String(host || ''));
}

function encodeKeyPair(kp) {
  return {
    public_key_b64: Buffer.from(kp.publicKey).toString('base64'),
    secret_key_b64: Buffer.from(kp.secretKey).toString('base64')
  };
}

function decodeKeyPair(obj) {
  return {
    publicKey: Buffer.from(String(obj.public_key_b64 || ''), 'base64'),
    secretKey: Buffer.from(String(obj.secret_key_b64 || ''), 'base64')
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
    if ((st.mode & 0o077) !== 0) {
      throw new Error(`${label} permissions too open (${(st.mode & 0o777).toString(8)}); require 0600.`);
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function assertPrivateDir(dirPath, label) {
  const st = fs.lstatSync(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`${label} must be a real directory (not a symlink).`);
  }
}

function sweepStaleFiles(dirPath, prefix, suffix = null) {
  try {
    if (!fs.existsSync(dirPath)) return;
    assertPrivateDir(dirPath, dirPath);
    for (const entry of fs.readdirSync(dirPath)) {
      if (entry.startsWith(prefix) && (!suffix || entry.includes(suffix))) {
        const full = path.join(dirPath, entry);
        try {
          const st = fs.lstatSync(full);
          if (st.isFile()) fs.unlinkSync(full);
        } catch {}
      }
    }
  } catch {}
}

function handleInit(opts) {
  const outPath = opts.out;
  const pubPath = opts.pub;
  const signer = opts.signer || 'node:qweave-01';
  if (!outPath || !pubPath || outPath === true || pubPath === true) {
    console.error('Usage: qweave-wg init --out <secret.json> --pub <public.json> --signer <node-id>');
    process.exit(1);
  }

  const identity = generateNodeKeyPair(signer);
  const boot = QWeave.createBootstrapKeys({ enableLayerBHopping: true });
  const bMapSecret = {};
  const bMapPub = {};
  for (const [suite, kp] of Object.entries(boot.B_map)) {
    bMapSecret[suite] = encodeKeyPair(kp);
    bMapPub[suite] = Buffer.from(kp.publicKey).toString('base64');
  }

  const secretBundle = {
    protocol_name: 'Q Weave',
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
  const sFd = fs.openSync(outPath, sFlags, 0o600);
  try {
    writeAllSync(sFd, Buffer.from(JSON.stringify(secretBundle, null, 2), 'utf8'));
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
}

function applyWireGuardPsk(cfg, pskBase64) {
  if (cfg.dry_run) return;
  if (!WG_KEY_RE.test(String(pskBase64 || ''))) {
    throw new Error('Refusing invalid WireGuard PSK format.');
  }
  const pskDir = cfg.psk_dir || '/etc/wireguard';
  assertPrivateDir(pskDir, 'psk_dir');
  const tmpFile = path.join(pskDir, `.qweave-psk-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
  const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_RDWR | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmpFile, flags, 0o600);
  try {
    writeAllSync(fd, Buffer.from(`${pskBase64}\n`, 'utf8'));
    fs.fsyncSync(fd);
    try {
      execFileSync(WG_BIN, [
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
      throw new Error(`wg set failed (code=${err?.status ?? 'ERR'})`);
    }
  } finally {
    try { fs.writeSync(fd, Buffer.alloc(64, 0), 0, 64, 0); } catch {}
    try { fs.fsyncSync(fd); } catch {}
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(tmpFile); } catch {}
  }
}

function fsyncDir(dirPath) {
  let dfd = null;
  try {
    dfd = fs.openSync(dirPath, fs.constants.O_RDONLY);
    fs.fsyncSync(dfd);
  } catch {} finally {
    if (dfd !== null) {
      try { fs.closeSync(dfd); } catch {}
    }
  }
}

function saveStateAtomic(statePath, ratchet) {
  if (!statePath) return;
  const dir = path.dirname(path.resolve(statePath));
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertPrivateDir(dir, 'state_dir');
  const env = ratchet.exportSealedState();
  const data = Buffer.from(JSON.stringify(env, null, 2), 'utf8');
  const tmpFile = `${statePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmpFile, flags, 0o600);
  let closed = false;
  try {
    writeAllSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    closed = true;
    fs.renameSync(tmpFile, statePath);
    fsyncDir(dir);
  } catch (err) {
    if (!closed) {
      try { fs.closeSync(fd); } catch {}
    }
    try { fs.unlinkSync(tmpFile); } catch {}
    throw err;
  } finally {
    data.fill(0);
  }
}

function readJsonBody(req, maxBytes = 65536, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const contentLenHeader = req.headers['content-length'];
    if (contentLenHeader !== undefined) {
      const len = Number(contentLenHeader);
      if (!Number.isFinite(len) || len < 0 || len > maxBytes) {
        const err = new Error('Body exceeds 64 KB limit.');
        err.statusCode = 413;
        reject(err);
        req.resume();
        return;
      }
    }

    const chunks = [];
    let total = 0;
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      const err = new Error('Request body timeout.');
      err.statusCode = 408;
      reject(err);
      req.destroy();
    }, timeoutMs);

    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(val);
    };

    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Body exceeds 64 KB limit.');
        err.statusCode = 413;
        finish(reject, err);
        req.destroy();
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
    req.on('error', (err) => finish(reject, err));
  });
}

function sendJson(res, status, obj) {
  if (res.destroyed || res.headersSent || res.writableEnded) return;
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function createRateLimiter({ burst = 8, refillPerSec = 1.0 } = {}) {
  const buckets = new Map();
  return function allow(key) {
    const now = Date.now();
    let b = buckets.get(key);
    if (!b) {
      if (buckets.size > 64) {
        const oldest = buckets.keys().next().value;
        buckets.delete(oldest);
      }
      b = { tokens: burst, lastMs: now };
      buckets.set(key, b);
    } else {
      const elapsedSec = Math.max(0, (now - b.lastMs) / 1000);
      b.tokens = Math.min(burst, b.tokens + elapsedSec * refillPerSec);
      b.lastMs = now;
    }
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
  return { key, cert, peerCert, expectedPeerFp };
}

function peerRequestJson(baseUrl, urlPath, method, bodyObj, tlsMat, timeoutMs = 8000) {
  const url = new URL(urlPath, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);
  const isHttps = url.protocol === 'https:';
  if (isHttps && !tlsMat) {
    throw new Error('HTTPS peer_url requires cfg.tls mTLS configuration.');
  }
  const payload = bodyObj !== null && bodyObj !== undefined ? Buffer.from(JSON.stringify(bodyObj), 'utf8') : null;
  const opts = {
    protocol: url.protocol,
    hostname: url.hostname,
    port: url.port || (isHttps ? 443 : 80),
    path: `${url.pathname}${url.search}`,
    method,
    timeout: timeoutMs,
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
    const req = transport.request(opts, (res) => {
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total > 131072) {
          req.destroy(new Error('Peer response exceeds 128 KB limit.'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8').trim();
        let data = null;
        try {
          data = text ? JSON.parse(text) : {};
        } catch {
          data = { ok: false, error: `HTTP ${res.statusCode}` };
        }
        resolve({ status: res.statusCode || 0, ok: res.statusCode >= 200 && res.statusCode < 300, data });
      });
    });
    req.on('timeout', () => {
      req.destroy(new Error('Peer request timed out.'));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function configureServerTimeouts(server) {
  server.headersTimeout = 5000;
  server.requestTimeout = 10000;
  server.keepAliveTimeout = 5000;
  server.maxHeadersCount = 32;
  server.maxConnections = 16;
  server.on('error', (err) => {
    console.error(`[Q Weave] server error: ${err?.code || 'ERR'}`);
  });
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

  if (!cfg.dry_run) {
    if (!WG_IFACE_RE.test(String(cfg.wg_interface || ''))) {
      throw new Error('Invalid wg_interface in config.');
    }
    if (!WG_KEY_RE.test(String(cfg.wg_peer_pubkey || ''))) {
      throw new Error('Invalid wg_peer_pubkey in config.');
    }
  }

  const secretRaw = cfg.dry_run
    ? fs.readFileSync(cfg.secret_path, 'utf8')
    : assertPrivateFile(cfg.secret_path, 'secret_path');
  const secret = JSON.parse(secretRaw);
  const peerPub = JSON.parse(fs.readFileSync(cfg.peer_public_path, 'utf8'));

  if (!cfg.root_secret_b64 && !cfg.allow_unsafe_zero_root_for_test) {
    throw new Error('cfg.root_secret_b64 (>= 32 bytes base64) is required.');
  }

  const tlsMat = loadTlsMaterial(cfg.tls || null);
  const localBMap = {};
  for (const [suite, kp] of Object.entries(secret.bootstrap.B_map)) {
    localBMap[suite] = decodeKeyPair(kp);
  }
  const remoteBPubMap = {};
  for (const [suite, b64] of Object.entries(peerPub.bootstrap_pub.B_map)) {
    remoteBPubMap[suite] = Buffer.from(String(b64), 'base64');
  }

  const ratchet = new QWeave({
    sessionId: cfg.session_id,
    localIdentityKey: secret.identity,
    remotePublicKey: peerPub.identity,
    localBootstrapKeys: {
      A: decodeKeyPair(secret.bootstrap.A),
      B_map: localBMap
    },
    remoteLayerAPub: Buffer.from(String(peerPub.bootstrap_pub.A), 'base64'),
    remoteLayerBPubMap: remoteBPubMap,
    enableLayerBHopping: true,
    initialRootSecret: cfg.root_secret_b64 ? Buffer.from(cfg.root_secret_b64, 'base64') : null,
    allowUnsafeZeroRootForTest: Boolean(cfg.allow_unsafe_zero_root_for_test)
  });

  if (cfg.state_path !== undefined && cfg.state_path !== false && (typeof cfg.state_path !== 'string' || !cfg.state_path.trim())) {
    throw new Error('cfg.state_path must be false or a non-empty file path string.');
  }
  const statePath = cfg.state_path === false
    ? null
    : (cfg.state_path || path.join(path.dirname(path.resolve(cfgPath)), 'ratchet-state.enc.json'));

  // Sweep stale ephemeral PSK and temp state files from prior crashes
  if (!cfg.dry_run) {
    sweepStaleFiles(cfg.psk_dir || '/etc/wireguard', '.qweave-psk-');
  }
  if (statePath) {
    sweepStaleFiles(path.dirname(path.resolve(statePath)), path.basename(statePath) + '.tmp-');
  } else {
    console.warn('[Q Weave] state persistence disabled (state_path=false)');
  }

  const frameBytes = Number(cfg.frame_bytes || DEFAULT_WIRE_FRAME_BYTES);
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

  if (statePath && fs.existsSync(statePath)) {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    let fd = null;
    try {
      fd = fs.openSync(statePath, flags);
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size > MAX_STATE_BYTES || (st.mode & 0o077) !== 0) {
        throw new Error('Invalid state file type, size, or permissions.');
      }
      const env = JSON.parse(fs.readFileSync(fd, 'utf8'));
      ratchet.importSealedState(env);
      stats.state_loaded = true;
      console.log(`[Q Weave] restored encrypted state gen=${ratchet.generation} tick=${ratchet.tick} (${ratchet.epochA},${ratchet.epochB})`);
      const restoredPsk = ratchet.getWireGuardPskBase64();
      if (restoredPsk) {
        applyWireGuardPsk(cfg, restoredPsk);
        console.log('[Q Weave] re-applied persisted PSK to WireGuard interface');
      }
    } catch (err) {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch {}
        fd = null;
      }
      if (cfg.fail_on_corrupt_state) {
        throw new Error(`State restore failed: ${err?.message || err}`);
      }
      const corruptPath = `${statePath}.corrupt.${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
      try { fs.renameSync(statePath, corruptPath); } catch {}
      console.warn(`[Q Weave] state restore failed (${err?.message || err}); quarantined and starting at gen=0 tick=0`);
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch {}
      }
    }
  }

  let busy = Promise.resolve();
  let pendingQueue = 0;
  const maxQueue = Number(cfg.max_queue_depth || 3);

  function runExclusive(fn) {
    if (pendingQueue >= maxQueue) {
      const err = new Error('Control queue saturated.');
      err.statusCode = 503;
      return Promise.reject(err);
    }
    pendingQueue += 1;
    const run = async () => {
      try {
        return await fn();
      } finally {
        pendingQueue -= 1;
      }
    };
    const next = busy.then(run, run);
    busy = next.catch(() => {});
    return next;
  }

  // Must be called ONLY while already holding runExclusive to avoid deadlock.
  async function _doResync() {
    try {
      const initMsg = ratchet.proposeResync();
      const initResp = await peerRequestJson(cfg.peer_url, '/qweave/v1/resync/init', 'POST', initMsg, tlsMat, 8000);
      if (!initResp.ok || !initResp.data?.ok || !initResp.data?.challenge) {
        throw new Error(initResp.data?.error || `Peer rejected resync INIT (HTTP ${initResp.status})`);
      }

      const fin = ratchet.respondResyncChallenge(initResp.data.challenge, {
        onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, pskB64)
      });
      saveStateAtomic(statePath, ratchet);

      const compResp = await peerRequestJson(cfg.peer_url, '/qweave/v1/resync/complete', 'POST', fin.complete, tlsMat, 8000);
      if (!compResp.ok || !compResp.data?.ok) {
        throw new Error(compResp.data?.error || `Peer rejected resync COMPLETE (HTTP ${compResp.status})`);
      }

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
      stats.last_error = err?.message || 'resync failed';
      throw err;
    }
  }

  async function initiateResync() {
    return runExclusive(async () => {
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
        console.error(`[Q Weave] resync failed: ${err?.message || err}`);
        return { ok: false, error: 'Resync failed.' };
      }
    });
  }

  async function initiateRotation(layer, algSuite = null) {
    return runExclusive(async () => {
      try {
        const propFrame = ratchet.proposeSealed(layer, { algSuite, frameBytes });
        const resp = await peerRequestJson(cfg.peer_url, '/qweave/v1/propose', 'POST', propFrame, tlsMat, 8000);
        if (resp.status === 409 && resp.data?.code === 'DESYNC') {
          console.log(`[Q Weave] peer DESYNC detected (local gen=${ratchet.generation} tick=${ratchet.tick}) — starting clock-free 3-msg PQ resync`);
          ratchet.abortPendingProposal();
          stats.desyncs_detected += 1;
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
        if (!resp.ok || !resp.data?.ok || !resp.data?.ack_frame) {
          throw new Error(resp.data?.error || `Peer rejected proposal (HTTP ${resp.status})`);
        }
        const fin = ratchet.finalizeSealed(resp.data.ack_frame, {
          frameBytes,
          onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, pskB64)
        });
        saveStateAtomic(statePath, ratchet);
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
        stats.rotations_failed += 1;
        stats.last_error = err?.message || 'rotation failed';
        console.error(`[Q Weave] rotation failed (layer=${layer}): ${stats.last_error}`);
        return { ok: false, error: 'Rotation failed.' };
      }
    });
  }

  async function sendDecoy() {
    return runExclusive(async () => {
      try {
        const frame = ratchet.createDecoyFrame({ frameBytes });
        const resp = await peerRequestJson(cfg.peer_url, '/qweave/v1/decoy', 'POST', frame, tlsMat, 5000);
        if (resp.ok && resp.data?.ok && resp.data?.decoy_frame) {
          ratchet.verifyDecoyFrame(resp.data.decoy_frame, { frameBytes });
          stats.decoys_ok += 1;
        }
      } catch {}
    });
  }

  const allowRate = createRateLimiter({
    burst: Number(cfg.rate_limit_burst || 8),
    refillPerSec: Number(cfg.rate_limit_refill_per_sec || 1.0)
  });

  const listenHost = cfg.listen_host || 'localhost';
  const listenPort = Number(cfg.listen_port || 9443);
  const separateAdmin = Boolean(cfg.admin_listen_port);
  const exposeAdminOnMain = !separateAdmin && isLoopbackHost(listenHost);

  function verifyPeerClientCert(req) {
    if (!tlsMat) return true;
    if (!req.socket.authorized) return false;
    const cert = req.socket.getPeerCertificate();
    return normalizeFp(cert?.fingerprint256) === tlsMat.expectedPeerFp;
  }

  async function handleAdminRequest(req, res, urlPath) {
    if (req.method === 'GET' && urlPath === '/qweave/v1/status') {
      sendJson(res, 200, { ok: true, ...ratchet.getStateSnapshot(), ...stats });
      return true;
    }
    if (req.method === 'POST' && urlPath === '/qweave/v1/rotate' && cfg.role === 'initiator') {
      const body = await readJsonBody(req);
      const safeBody = body && typeof body === 'object' ? body : {};
      const layer = safeBody.layer === 'B' ? 'B' : 'A';
      const algSuite = typeof safeBody.alg_suite === 'string' && safeBody.alg_suite.trim() ? safeBody.alg_suite.trim() : null;
      const out = await initiateRotation(layer, algSuite);
      sendJson(res, out.ok ? 200 : 502, out);
      return true;
    }
    if (req.method === 'POST' && urlPath === '/qweave/v1/resync' && cfg.role === 'initiator') {
      await readJsonBody(req);
      const out = await initiateResync();
      sendJson(res, out.ok ? 200 : 502, out);
      return true;
    }
    return false;
  }

  const peerHandler = async (req, res) => {
    try {
      if (!verifyPeerClientCert(req)) {
        sendJson(res, 403, { ok: false, error: 'Peer mTLS certificate rejected.' });
        return;
      }
      const remoteKey = req.socket.remoteAddress || 'unknown';
      if (!allowRate(remoteKey)) {
        stats.rate_limited_count += 1;
        sendJson(res, 429, { ok: false, error: 'Rate limit exceeded.' });
        return;
      }

      const urlPath = (req.url || '/').split('?')[0];
      if (req.method === 'GET' && urlPath === '/qweave/v1/status') {
        sendJson(res, 200, { ok: true, ...ratchet.getStateSnapshot(), ...stats });
        return;
      }
      if (req.method === 'POST' && urlPath === '/qweave/v1/propose') {
        const frame = await readJsonBody(req);
        try {
          const result = await runExclusive(async () => {
            const accepted = ratchet.acceptSealed(frame, {
              frameBytes,
              onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, pskB64)
            });
            saveStateAtomic(statePath, ratchet);
            stats.rotations_ok += 1;
            stats.last_rotation_at = new Date().toISOString();
            stats.last_layer = accepted.ack.layer;
            stats.last_alg_suite = accepted.algSuite;
            stats.last_error = null;
            console.log(`[Q Weave] accepted gen=${ratchet.generation} tick=${accepted.tick} (${accepted.epochA},${accepted.epochB}) layer=${accepted.ack.layer} suite=${accepted.algSuite}`);
            return accepted;
          });
          // Return ONLY the opaque fixed-size AEAD ack_frame (no plaintext generation/tick leak)
          sendJson(res, 200, { ok: true, ack_frame: result.ackFrame });
        } catch (err) {
          const msg = err?.message || 'proposal error';
          if (err?.statusCode === 503) {
            sendJson(res, 503, { ok: false, error: 'Busy.' });
            return;
          }
          if (/RATCHET_FRAME authentication FAILED|Out-of-sequence tuple|Out-of-sequence generation/.test(msg)) {
            stats.desyncs_detected += 1;
            stats.last_error = 'peer desync';
            console.warn(`[Q Weave] desync reported to peer: ${msg}`);
            sendJson(res, 409, { ok: false, code: 'DESYNC' });
            return;
          }
          stats.rotations_failed += 1;
          stats.last_error = 'proposal rejected';
          sendJson(res, 400, { ok: false, error: 'Proposal rejected.' });
        }
        return;
      }
      if (req.method === 'POST' && urlPath === '/qweave/v1/resync/init') {
        const body = await readJsonBody(req);
        try {
          const out = await runExclusive(async () => ratchet.handleResyncInit(body));
          sendJson(res, 200, { ok: true, challenge: out.challenge });
        } catch (err) {
          if (err?.statusCode === 503) {
            sendJson(res, 503, { ok: false, error: 'Busy.' });
            return;
          }
          stats.resyncs_failed += 1;
          stats.last_error = 'resync init rejected';
          sendJson(res, 400, { ok: false, error: 'Resync INIT rejected.' });
        }
        return;
      }
      if (req.method === 'POST' && urlPath === '/qweave/v1/resync/complete') {
        const body = await readJsonBody(req);
        try {
          await runExclusive(async () => {
            const resObj = ratchet.completeResync(body, {
              onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, pskB64)
            });
            saveStateAtomic(statePath, ratchet);
            const nowIso = new Date().toISOString();
            stats.resyncs_ok += 1;
            stats.last_resync_at = nowIso;
            stats.last_rotation_at = nowIso;
            stats.last_layer = 'RESYNC';
            stats.last_alg_suite = resObj.algSuite;
            stats.last_error = null;
            console.log(`[Q Weave] 3-msg RESYNC accepted gen=${resObj.generation} tick=${resObj.tick} (${resObj.epochA},${resObj.epochB}) suite=${resObj.algSuite}`);
          });
          sendJson(res, 200, { ok: true });
        } catch (err) {
          if (err?.statusCode === 503) {
            sendJson(res, 503, { ok: false, error: 'Busy.' });
            return;
          }
          stats.resyncs_failed += 1;
          stats.last_error = 'resync complete rejected';
          sendJson(res, 400, { ok: false, error: 'Resync COMPLETE rejected.' });
        }
        return;
      }
      if (req.method === 'POST' && urlPath === '/qweave/v1/decoy') {
        const frame = await readJsonBody(req);
        try {
          ratchet.verifyDecoyFrame(frame, { frameBytes });
          stats.decoys_ok += 1;
          sendJson(res, 200, { ok: true, decoy_frame: ratchet.createDecoyFrame({ frameBytes }) });
        } catch {
          sendJson(res, 400, { ok: false, error: 'Invalid decoy.' });
        }
        return;
      }
      if (exposeAdminOnMain && await handleAdminRequest(req, res, urlPath)) {
        return;
      }
      sendJson(res, 404, { ok: false, error: 'Not found.' });
    } catch (err) {
      const code = err?.statusCode || 400;
      sendJson(res, code, { ok: false, error: code === 413 ? 'Payload too large.' : 'Bad request.' });
    }
  };

  const server = tlsMat
    ? https.createServer({
      minVersion: 'TLSv1.3',
      key: tlsMat.key,
      cert: tlsMat.cert,
      ca: [tlsMat.peerCert],
      requestCert: true,
      rejectUnauthorized: true
    }, peerHandler)
    : http.createServer(peerHandler);
  configureServerTimeouts(server);

  await new Promise((resolve) => server.listen(listenPort, listenHost, resolve));
  console.log(`[Q Weave] ${secret.signer} (${stats.role}) peer listener ready (mtls=${Boolean(tlsMat)}, frame=${frameBytes}B)`);

  let adminServer = null;
  if (separateAdmin) {
    const adminHost = cfg.admin_listen_host || 'localhost';
    const adminPort = Number(cfg.admin_listen_port);
    if (!isLoopbackHost(adminHost)) {
      throw new Error('admin_listen_host must be a loopback address.');
    }
    adminServer = http.createServer(async (req, res) => {
      try {
        const urlPath = (req.url || '/').split('?')[0];
        if (await handleAdminRequest(req, res, urlPath)) return;
        sendJson(res, 404, { ok: false, error: 'Not found.' });
      } catch (err) {
        const code = err?.statusCode || 400;
        sendJson(res, code, { ok: false, error: 'Bad request.' });
      }
    });
    configureServerTimeouts(adminServer);
    await new Promise((resolve) => adminServer.listen(adminPort, adminHost, resolve));
    console.log(`[Q Weave] ${secret.signer} loopback admin listener ready`);
  }

  let timerA = null;
  let timerB = null;
  let timerDecoy = null;
  let stopped = false;

  const stopAll = () => {
    if (stopped) return;
    stopped = true;
    if (timerA) clearTimeout(timerA);
    if (timerB) clearTimeout(timerB);
    if (timerDecoy) clearTimeout(timerDecoy);
    ratchet.destroy();
    const force = setTimeout(() => process.exit(0), 3000);
    force.unref();
    server.closeAllConnections?.();
    adminServer?.closeAllConnections?.();
    server.close(() => {
      if (adminServer) adminServer.close(() => process.exit(0));
      else process.exit(0);
    });
  };
  process.on('SIGTERM', stopAll);
  process.on('SIGINT', stopAll);

  if (cfg.role === 'initiator') {
    const aMin = Math.max(10, Number(cfg.layer_a_min_sec || (cfg.layer_a_period_sec ? Math.max(10, Number(cfg.layer_a_period_sec) - 30) : 90)));
    const aMax = Math.max(aMin, Number(cfg.layer_a_max_sec || (cfg.layer_a_period_sec ? Number(cfg.layer_a_period_sec) + 30 : 150)));
    const bMin = Math.max(15, Number(cfg.layer_b_min_sec || 210));
    const bMax = Math.max(bMin, Number(cfg.layer_b_max_sec || 390));
    const decoyEnabled = cfg.decoy_enabled !== false;
    const dMin = Math.max(20, Number(cfg.decoy_min_sec || 150));
    const dMax = Math.max(dMin, Number(cfg.decoy_max_sec || 300));

    (async () => {
      if (ratchet.tick > 0) {
        try {
          const peerResp = await peerRequestJson(cfg.peer_url, '/qweave/v1/status', 'GET', null, tlsMat, 3000);
          if (peerResp.ok && peerResp.data?.ok &&
              (peerResp.data.generation !== ratchet.generation || peerResp.data.tick !== ratchet.tick)) {
            console.log(`[Q Weave] startup drift detected (local gen=${ratchet.generation} tick=${ratchet.tick}, peer gen=${peerResp.data.generation} tick=${peerResp.data.tick}) — initiating 3-msg resync`);
            await initiateResync();
          }
        } catch (err) {
          console.warn(`[Q Weave] startup peer status check skipped: ${err?.message || err}`);
        }
      }
      while (!stopped && ratchet.tick === 0) {
        const res = await initiateRotation('A');
        if (res.ok) break;
        await new Promise((r) => setTimeout(r, 3000));
      }
      if (stopped) return;

      const scheduleA = () => {
        if (stopped) return;
        const delaySec = aMax > aMin ? crypto.randomInt(aMin, aMax + 1) : aMin;
        timerA = setTimeout(async () => {
          if (!stopped) await initiateRotation('A');
          scheduleA();
        }, delaySec * 1000);
      };
      const scheduleB = (first = false) => {
        if (stopped) return;
        const delaySec = first
          ? crypto.randomInt(45, 91)
          : (bMax > bMin ? crypto.randomInt(bMin, bMax + 1) : bMin);
        timerB = setTimeout(async () => {
          if (!stopped) await initiateRotation('B');
          scheduleB(false);
        }, delaySec * 1000);
      };
      const scheduleDecoy = () => {
        if (stopped || !decoyEnabled) return;
        const delaySec = dMax > dMin ? crypto.randomInt(dMin, dMax + 1) : dMin;
        timerDecoy = setTimeout(async () => {
          if (!stopped) await sendDecoy();
          scheduleDecoy();
        }, delaySec * 1000);
      };

      scheduleA();
      scheduleB(true);
      scheduleDecoy();
    })();
  }
}

const { cmd, opts } = parseArgs(process.argv.slice(2));
if (cmd === 'init') handleInit(opts);
else if (cmd === 'run') handleRun(opts);
else {
  console.error('Usage: qweave-wg <init|run> [options]');
  process.exit(1);
}
