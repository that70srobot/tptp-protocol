'use strict';

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { generateNodeKeyPair, publicKeyDescriptor, validatePublicKeyDescriptor, decodeBase64Strict, zeroize } from './crypto.mjs';
import { QWeave, DEFAULT_WIRE_FRAME_BYTES } from './ratchet.mjs';
import { createDiverseLayerBPool, HQC_128_NAME, HQC_WIRE_FRAME_BYTES } from './hqc.mjs';

const SIGNER_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const SESSION_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const WG_IFACE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;
const WG_KEY_RE = /^[A-Za-z0-9+/]{43}=$/;
const HOSTNAME_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/;
const OCTAL_MODE_RE = /^0?[0-7]{3}$/;
const WG_BIN_CANDIDATES = ['/usr/bin/wg', '/sbin/wg'];
const INVITE_TYPE = 'QWEAVE_PUBLIC_INVITE_V1';

function parseSubArgs(argv) {
  const sub = argv[0] || '';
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
  return { sub, opts };
}

function normalizeFp(fp) {
  if (typeof fp !== 'string') return '';
  return fp.trim().replace(/^sha-?256:/i, '').toUpperCase().replace(/[^0-9A-F]/g, '');
}

function assertValidHost(host, label = 'host') {
  const s = String(host || '').trim();
  if (!s || (!net.isIP(s) && !HOSTNAME_RE.test(s))) {
    throw new Error(`Invalid ${label}: "${s}". Must be an IPv4/IPv6 literal or DNS hostname.`);
  }
  return s;
}

function assertValidPort(raw, label = 'port') {
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid ${label}: "${raw}". Must be an integer in 1..65535.`);
  }
  return n;
}

function assertValidSocketMode(raw, defaultMode, label) {
  if (raw === undefined || raw === null || raw === '') return defaultMode;
  const s = String(raw).trim();
  if (!OCTAL_MODE_RE.test(s)) {
    throw new Error(`Invalid ${label}: "${s}". Expected 3-digit octal mode.`);
  }
  const mode = parseInt(s, 8);
  if ((mode & 0o007) !== 0) {
    throw new Error(`${label} must not grant world permissions (${s}).`);
  }
  return `0${mode.toString(8)}`;
}

function encodeKeyPair(kp) {
  return {
    public_key_b64: Buffer.from(kp.publicKey).toString('base64'),
    secret_key_b64: Buffer.from(kp.secretKey).toString('base64')
  };
}

function resolveWgBin() {
  for (const p of WG_BIN_CANDIDATES) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function tryReadWgPubKey(iface) {
  const wgBin = resolveWgBin();
  if (!wgBin || !WG_IFACE_RE.test(String(iface || ''))) return null;
  try {
    const out = execFileSync(wgBin, ['show', String(iface), 'public-key'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000
    }).trim();
    return WG_KEY_RE.test(out) ? out : null;
  } catch {
    return null;
  }
}

function writeFileSafe(filePath, content, { mode = 0o644, force = false } = {}) {
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true, mode: (mode & 0o077) === 0 ? 0o700 : 0o755 });
  const buf = Buffer.isBuffer(content) ? Buffer.from(content) : Buffer.from(String(content), 'utf8');
  const tmp = force ? `${resolved}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}` : resolved;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  let closed = false;
  try {
    fd = fs.openSync(tmp, flags, mode);
    let offset = 0;
    while (offset < buf.length) {
      offset += fs.writeSync(fd, buf, offset, buf.length - offset);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    closed = true;
    fs.chmodSync(tmp, mode);
    if (force) {
      fs.renameSync(tmp, resolved);
    }
  } catch (err) {
    if (fd !== null && !closed) {
      try { fs.closeSync(fd); } catch {}
    }
    if (force) {
      try { fs.unlinkSync(tmp); } catch {}
    }
    if (err?.code === 'EEXIST') {
      throw new Error(`Refusing to overwrite existing file without --force: ${resolved}`);
    }
    throw err;
  } finally {
    if ((mode & 0o077) === 0) zeroize(buf);
  }
}

function readPrivateFileStrict(filePath, label) {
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

function checkPrivateFileNonThrowing(filePath, label) {
  let fd = null;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    fd = fs.openSync(filePath, flags);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { ok: false, detail: `${label} is not a regular file` };
    const euid = typeof process.geteuid === 'function' ? process.geteuid() : st.uid;
    if (st.uid !== euid && st.uid !== 0) {
      return { ok: false, detail: `${label} owned by unexpected uid ${st.uid}` };
    }
    if ((st.mode & 0o077) !== 0) {
      return { ok: false, detail: `${label} mode ${(st.mode & 0o777).toString(8)} too open (require 0600)` };
    }
    return { ok: true, content: fs.readFileSync(fd, 'utf8') };
  } catch (err) {
    return { ok: false, detail: `${label}: ${err?.code || err?.message || 'unreadable'}` };
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

export function certFingerprint256(pem) {
  const x = new crypto.X509Certificate(pem);
  const validToMs = Date.parse(x.validTo);
  const daysRemaining = Number.isFinite(validToMs)
    ? Math.floor((validToMs - Date.now()) / 86_400_000)
    : null;
  return {
    fingerprint256: x.fingerprint256,
    validFrom: x.validFrom,
    validTo: x.validTo,
    subject: x.subject,
    daysRemaining
  };
}

export function generateEcP384Cert({
  keyPath,
  certPath,
  cn,
  sanHost = null,
  isClientOnly = false,
  days = 365,
  force = false
}) {
  const validDays = Number(days);
  if (!Number.isInteger(validDays) || validDays < 1 || validDays > 3650) {
    throw new Error(`Invalid --days value "${days}" (must be 1..3650).`);
  }
  const safeCn = String(cn || '').trim();
  if (!safeCn || !SIGNER_RE.test(safeCn)) {
    throw new Error(`Invalid certificate CN: "${safeCn}".`);
  }
  if (!force) {
    if (fs.existsSync(keyPath)) throw new Error(`Refusing to overwrite existing key without --force: ${keyPath}`);
    if (fs.existsSync(certPath)) throw new Error(`Refusing to overwrite existing cert without --force: ${certPath}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qweave-cert-'));
  let keyBuf = null;
  try {
    fs.chmodSync(tmpDir, 0o700);
    const tmpCnf = path.join(tmpDir, 'openssl.cnf');
    const tmpKey = path.join(tmpDir, 'tls.key');
    const tmpCert = path.join(tmpDir, 'tls.crt');
    const extLines = [
      'basicConstraints = critical,CA:TRUE',
      'keyUsage = critical,digitalSignature,keyCertSign',
      `extendedKeyUsage = ${isClientOnly ? 'clientAuth' : 'serverAuth,clientAuth'}`
    ];
    if (sanHost) {
      const safeHost = assertValidHost(sanHost, 'SAN host');
      extLines.push(`subjectAltName = ${net.isIP(safeHost) ? 'IP' : 'DNS'}:${safeHost}`);
    }
    const cnf = [
      '[req]',
      'distinguished_name = dn',
      'x509_extensions = ext',
      'prompt = no',
      '[dn]',
      `CN = ${safeCn}`,
      '[ext]',
      ...extLines
    ].join('\n') + '\n';
    fs.writeFileSync(tmpCnf, cnf, { mode: 0o600 });

    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384',
      '-nodes', '-days', String(validDays),
      '-keyout', tmpKey, '-out', tmpCert, '-config', tmpCnf
    ], { stdio: ['ignore', 'ignore', 'pipe'], timeout: 15000 });

    keyBuf = fs.readFileSync(tmpKey);
    const certPem = fs.readFileSync(tmpCert, 'utf8');
    writeFileSafe(keyPath, keyBuf, { mode: 0o600, force });
    writeFileSafe(certPath, certPem, { mode: 0o644, force });
    return certFingerprint256(certPem);
  } finally {
    zeroize(keyBuf);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function assertNoSecretFields(obj, label = 'invite') {
  const forbidden = new Set(['secret_key_b64', 'secretKey', 'root_secret_b64', 'private_key', 'tls_key', 'monitor_key']);
  const walk = (val, p) => {
    if (!val || typeof val !== 'object') return;
    for (const [k, v] of Object.entries(val)) {
      if (forbidden.has(k)) {
        throw new Error(`Refusing to write forbidden secret field "${k}" into public ${label} (${p}).`);
      }
      walk(v, `${p}.${k}`);
    }
  };
  walk(obj, '$');
}

function formatPeerHostUrl(host, port) {
  const h = net.isIPv6(host) ? `[${host}]` : host;
  return `https://${h}:${port}`;
}

export async function setupInit(opts) {
  const signer = String(opts.signer || '').trim();
  const role = String(opts.role || '').trim();
  const listenHost = assertValidHost(opts['listen-host'], '--listen-host');
  if (!signer || !SIGNER_RE.test(signer)) {
    throw new Error('Valid --signer <node-id> is required (matching /^[A-Za-z0-9._:-]{1,128}$/).');
  }
  if (role !== 'initiator' && role !== 'responder') {
    throw new Error('--role must be "initiator" or "responder".');
  }
  const dir = path.resolve(opts.dir && opts.dir !== true ? opts.dir : '/etc/qweave');
  const listenPort = assertValidPort(opts['listen-port'] && opts['listen-port'] !== true ? opts['listen-port'] : 9443, '--listen-port');
  const wgInterface = String(opts['wg-interface'] && opts['wg-interface'] !== true ? opts['wg-interface'] : 'wg-qweave').trim();
  if (!WG_IFACE_RE.test(wgInterface)) {
    throw new Error(`Invalid --wg-interface "${wgInterface}".`);
  }
  const wgPubkey = opts['wg-pubkey'] && opts['wg-pubkey'] !== true
    ? String(opts['wg-pubkey']).trim()
    : tryReadWgPubKey(wgInterface);
  if (wgPubkey && !WG_KEY_RE.test(wgPubkey)) {
    throw new Error('Invalid --wg-pubkey format (expected 44-char base64 WireGuard public key).');
  }
  const days = opts.days && opts.days !== true ? Number(opts.days) : 365;
  const force = Boolean(opts.force);
  const withMonitor = Boolean(opts['with-monitor']);
  const withHqc = Boolean(opts['with-hqc']);
  const monitorDir = path.resolve(opts['monitor-dir'] && opts['monitor-dir'] !== true ? opts['monitor-dir'] : '/etc/qweave-mon');

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const secretPath = path.join(dir, 'node.secret.json');
  const pubPath = path.join(dir, 'node.pub.json');
  const tlsKeyPath = path.join(dir, 'tls.key');
  const tlsCertPath = path.join(dir, 'tls.crt');
  const invitePath = path.join(dir, 'invite.pub.json');

  let diverse = null;
  let boot = null;
  let secretBuf = null;
  try {
    if (withHqc) diverse = await createDiverseLayerBPool();
    const identity = generateNodeKeyPair(signer);
    boot = QWeave.createBootstrapKeys(diverse ? { layerBPool: diverse.pool } : { enableLayerBHopping: true });
    const bMapSecret = {};
    const bMapPub = {};
    for (const [suite, kp] of Object.entries(boot.B_map)) {
      bMapSecret[suite] = encodeKeyPair(kp);
      bMapPub[suite] = Buffer.from(kp.publicKey).toString('base64');
    }
    const createdAt = new Date().toISOString();
    const secretBundle = {
      protocol_name: 'Q Weave',
      version: '0.3',
      signer: identity.signer,
      identity,
      bootstrap: { A: encodeKeyPair(boot.A), B_map: bMapSecret },
      created_at: createdAt
    };
    const publicBundle = {
      protocol_name: 'Q Weave',
      version: '0.3',
      signer: identity.signer,
      identity: publicKeyDescriptor(identity),
      bootstrap_pub: { A: Buffer.from(boot.A.publicKey).toString('base64'), B_map: bMapPub },
      created_at: createdAt
    };

    secretBuf = Buffer.from(JSON.stringify(secretBundle, null, 2), 'utf8');
    writeFileSafe(secretPath, secretBuf, { mode: 0o600, force });
    writeFileSafe(pubPath, JSON.stringify(publicBundle, null, 2), { mode: 0o644, force });

    const cnSlug = signer.replace(/^node:/, 'qweave-').replace(/[^A-Za-z0-9._-]/g, '-');
    const tlsInfo = generateEcP384Cert({
      keyPath: tlsKeyPath,
      certPath: tlsCertPath,
      cn: cnSlug,
      sanHost: listenHost,
      isClientOnly: false,
      days,
      force
    });
    const tlsCertPem = fs.readFileSync(tlsCertPath, 'utf8');

    let monitorCertPem = null;
    let monitorFp = null;
    if (withMonitor) {
      fs.mkdirSync(monitorDir, { recursive: true, mode: 0o750 });
      const monKeyPath = path.join(monitorDir, 'monitor.key');
      const monCertPath = path.join(monitorDir, 'monitor.crt');
      const monInfo = generateEcP384Cert({
        keyPath: monKeyPath,
        certPath: monCertPath,
        cn: `${cnSlug}-mon`,
        sanHost: null,
        isClientOnly: true,
        days,
        force
      });
      monitorCertPem = fs.readFileSync(monCertPath, 'utf8');
      monitorFp = monInfo.fingerprint256;
    }

    const invite = {
      bundle_type: INVITE_TYPE,
      version: '0.3',
      signer,
      role,
      listen_host: listenHost,
      listen_port: listenPort,
      wg_interface: wgInterface,
      wg_pubkey: wgPubkey || null,
      node_public: publicBundle,
      tls_cert_pem: tlsCertPem,
      tls_fingerprint256: tlsInfo.fingerprint256,
      ...(monitorCertPem ? {
        monitor_cert_pem: monitorCertPem,
        monitor_fingerprint256: monitorFp
      } : {}),
      created_at: createdAt
    };
    assertNoSecretFields(invite, 'invite.pub.json');
    writeFileSafe(invitePath, JSON.stringify(invite, null, 2) + '\n', { mode: 0o644, force });

    return {
      ok: true,
      action: 'init',
      dir,
      signer,
      role,
      key_id: identity.key_id,
      tls_fingerprint256: tlsInfo.fingerprint256,
      monitor_fingerprint256: monitorFp,
      invite_path: invitePath,
      hqc_enabled: withHqc,
      wg_pubkey_detected: Boolean(wgPubkey)
    };
  } finally {
    zeroize(secretBuf);
    if (boot?.A?.secretKey) zeroize(boot.A.secretKey);
    if (boot?.B_map) {
      for (const kp of Object.values(boot.B_map)) zeroize(kp?.secretKey);
    }
    diverse?.destroy();
  }
}

export function setupPair(opts) {
  if (opts['root-secret'] !== undefined) {
    throw new Error('Refusing raw --root-secret on CLI argv (leaks via ps). Use --root-secret-file <0600-path> or --generate-root-secret <out-0600-path>.');
  }
  const peerInvitePath = opts['peer-invite'];
  const sessionId = String(opts['session-id'] || '').trim();
  if (!peerInvitePath || peerInvitePath === true) {
    throw new Error('Required: --peer-invite <invite.pub.json>');
  }
  if (!sessionId || !SESSION_RE.test(sessionId)) {
    throw new Error('Valid --session-id <id> is required (matching /^[A-Za-z0-9._:-]{1,128}$/).');
  }
  const rootFileIn = opts['root-secret-file'] && opts['root-secret-file'] !== true ? path.resolve(opts['root-secret-file']) : null;
  const rootFileGen = opts['generate-root-secret'] && opts['generate-root-secret'] !== true ? path.resolve(opts['generate-root-secret']) : null;
  if ((!rootFileIn && !rootFileGen) || (rootFileIn && rootFileGen)) {
    throw new Error('Specify exactly one of --root-secret-file <0600-path> or --generate-root-secret <out-0600-path>.');
  }

  const dir = path.resolve(opts.dir && opts.dir !== true ? opts.dir : '/etc/qweave');
  const force = Boolean(opts.force);
  const dryRun = Boolean(opts['dry-run']);
  const monitorDir = path.resolve(opts['monitor-dir'] && opts['monitor-dir'] !== true ? opts['monitor-dir'] : '/etc/qweave-mon');

  const localPubPath = path.join(dir, 'node.pub.json');
  const localPub = JSON.parse(fs.readFileSync(localPubPath, 'utf8'));
  const localInvitePath = path.join(dir, 'invite.pub.json');
  const localInvite = fs.existsSync(localInvitePath) ? JSON.parse(fs.readFileSync(localInvitePath, 'utf8')) : {};

  const peerInvite = JSON.parse(fs.readFileSync(path.resolve(peerInvitePath), 'utf8'));
  if (peerInvite?.bundle_type !== INVITE_TYPE) {
    throw new Error(`Invalid peer invite bundle_type: "${peerInvite?.bundle_type}" (expected ${INVITE_TYPE}).`);
  }
  const pkCheck = validatePublicKeyDescriptor(peerInvite?.node_public?.identity);
  if (!pkCheck.ok) {
    throw new Error(`Invalid peer identity in invite: ${pkCheck.error}`);
  }
  if (localPub?.identity?.key_id === peerInvite.node_public.identity.key_id) {
    throw new Error('Refusing to pair a node with its own invite (self-peering rejected).');
  }
  if (typeof peerInvite.tls_cert_pem !== 'string' || !peerInvite.tls_cert_pem.includes('BEGIN CERTIFICATE')) {
    throw new Error('Peer invite missing valid tls_cert_pem.');
  }
  const peerCertInfo = certFingerprint256(peerInvite.tls_cert_pem);
  if (normalizeFp(peerCertInfo.fingerprint256) !== normalizeFp(peerInvite.tls_fingerprint256)) {
    throw new Error('Peer invite tls_fingerprint256 does NOT match tls_cert_pem (possible tampering).');
  }

  let hasPeerMonitor = false;
  if (peerInvite.monitor_cert_pem) {
    const monInfo = certFingerprint256(peerInvite.monitor_cert_pem);
    if (normalizeFp(monInfo.fingerprint256) !== normalizeFp(peerInvite.monitor_fingerprint256)) {
      throw new Error('Peer invite monitor_fingerprint256 does NOT match monitor_cert_pem (possible tampering).');
    }
    hasPeerMonitor = true;
  }

  const role = String(opts.role && opts.role !== true ? opts.role : (localInvite.role || '')).trim();
  if (role !== 'initiator' && role !== 'responder') {
    throw new Error('Role must be "initiator" or "responder" (via --role or local invite.pub.json).');
  }
  const listenHost = assertValidHost(opts['listen-host'] && opts['listen-host'] !== true ? opts['listen-host'] : localInvite.listen_host, 'listen_host');
  const listenPort = assertValidPort(opts['listen-port'] && opts['listen-port'] !== true ? opts['listen-port'] : (localInvite.listen_port || 9443), 'listen_port');
  const wgInterface = String(opts['wg-interface'] && opts['wg-interface'] !== true ? opts['wg-interface'] : (localInvite.wg_interface || 'wg-qweave')).trim();
  if (!WG_IFACE_RE.test(wgInterface)) {
    throw new Error(`Invalid wg_interface "${wgInterface}".`);
  }
  const wgPeerPubkey = opts['wg-peer-pubkey'] && opts['wg-peer-pubkey'] !== true
    ? String(opts['wg-peer-pubkey']).trim()
    : (peerInvite.wg_pubkey || null);
  if (!dryRun && (!wgPeerPubkey || !WG_KEY_RE.test(wgPeerPubkey))) {
    throw new Error('Valid WireGuard peer public key required (via --wg-peer-pubkey or peer invite wg_pubkey).');
  }

  const peerUrl = opts['peer-url'] && opts['peer-url'] !== true
    ? String(opts['peer-url']).trim()
    : formatPeerHostUrl(assertValidHost(peerInvite.listen_host, 'peer listen_host'), assertValidPort(peerInvite.listen_port || 9443, 'peer listen_port'));
  if (new URL(peerUrl).protocol !== 'https:') {
    throw new Error('peer_url must use https:// for TLS 1.3 mTLS.');
  }

  const pskDir = path.resolve(opts['psk-dir'] && opts['psk-dir'] !== true ? opts['psk-dir'] : '/etc/wireguard/qweave-psk');
  const defaultState = dir === '/etc/qweave' ? '/var/lib/qweave/ratchet-state.enc.json' : path.join(dir, 'ratchet-state.enc.json');
  const statePath = opts['state-path'] && opts['state-path'] !== true ? path.resolve(opts['state-path']) : defaultState;
  const adminSocketPath = opts['admin-socket'] && opts['admin-socket'] !== true ? path.resolve(opts['admin-socket']) : '/run/qweave/admin.sock';
  const statusSocketPath = opts['status-socket'] && opts['status-socket'] !== true ? path.resolve(opts['status-socket']) : '/run/qweave/status.sock';
  const responseFloorMs = opts['response-floor-ms'] !== undefined ? Number(opts['response-floor-ms']) : 120;
  const meanEventSec = opts['mean-event-sec'] !== undefined ? Number(opts['mean-event-sec']) : 55;
  if (!Number.isFinite(responseFloorMs) || responseFloorMs < 0 || responseFloorMs > 5000) {
    throw new Error('--response-floor-ms must be 0..5000.');
  }
  if (!Number.isFinite(meanEventSec) || meanEventSec < 0.5 || meanEventSec > 86400) {
    throw new Error('--mean-event-sec must be 0.5..86400.');
  }

  let rootSecretBuf = null;
  let rootSecretB64 = null;
  let cfgBuf = null;
  try {
    if (rootFileGen) {
      rootSecretBuf = crypto.randomBytes(48);
      rootSecretB64 = rootSecretBuf.toString('base64');
      writeFileSafe(rootFileGen, `${rootSecretB64}\n`, { mode: 0o600, force });
    } else {
      rootSecretB64 = readPrivateFileStrict(rootFileIn, '--root-secret-file').trim();
      rootSecretBuf = decodeBase64Strict(rootSecretB64, { label: 'root_secret_b64' });
      if (rootSecretBuf.length < 32) {
        throw new Error('Root secret must decode to at least 32 bytes.');
      }
    }

    const peerPubPath = path.join(dir, 'peer.pub.json');
    const peerTlsCertPath = path.join(dir, 'peer-tls.crt');
    const daemonCfgPath = path.join(dir, 'daemon.json');

    writeFileSafe(peerPubPath, JSON.stringify(peerInvite.node_public, null, 2) + '\n', { mode: 0o644, force });
    writeFileSafe(peerTlsCertPath, peerInvite.tls_cert_pem, { mode: 0o644, force });

    const tlsCfg = {
      key_path: path.join(dir, 'tls.key'),
      cert_path: path.join(dir, 'tls.crt'),
      peer_cert_path: peerTlsCertPath,
      peer_fingerprint256: peerCertInfo.fingerprint256
    };
    if (hasPeerMonitor) {
      const monTlsCertPath = path.join(dir, 'monitor-tls.crt');
      writeFileSafe(monTlsCertPath, peerInvite.monitor_cert_pem, { mode: 0o644, force });
      tlsCfg.monitor_cert_path = monTlsCertPath;
      tlsCfg.monitor_fingerprint256 = certFingerprint256(peerInvite.monitor_cert_pem).fingerprint256;
    }

    let copiedMonitorCa = false;
    if (fs.existsSync(path.join(monitorDir, 'monitor.crt'))) {
      writeFileSafe(path.join(monitorDir, 'peer-tls.crt'), peerInvite.tls_cert_pem, { mode: 0o644, force: true });
      copiedMonitorCa = true;
    }

    const hqcEnabled = Boolean(
      localPub?.bootstrap_pub?.B_map?.[HQC_128_NAME] &&
      peerInvite?.node_public?.bootstrap_pub?.B_map?.[HQC_128_NAME]
    );
    const daemonCfg = {
      session_id: sessionId,
      role,
      ...(dryRun ? { dry_run: true } : {}),
      ...(hqcEnabled ? { enable_hqc: true } : {}),
      wg_interface: wgInterface,
      ...(wgPeerPubkey ? { wg_peer_pubkey: wgPeerPubkey } : {}),
      listen_host: listenHost,
      listen_port: listenPort,
      peer_url: peerUrl,
      secret_path: path.join(dir, 'node.secret.json'),
      peer_public_path: peerPubPath,
      psk_dir: pskDir,
      state_path: statePath,
      admin_socket_path: adminSocketPath,
      admin_socket_mode: '0600',
      status_socket_path: statusSocketPath,
      status_socket_mode: '0660',
      frame_bytes: hqcEnabled ? HQC_WIRE_FRAME_BYTES : DEFAULT_WIRE_FRAME_BYTES,
      response_floor_ms: responseFloorMs,
      mean_event_sec: meanEventSec,
      root_secret_b64: rootSecretB64,
      tls: tlsCfg
    };

    cfgBuf = Buffer.from(JSON.stringify(daemonCfg, null, 2) + '\n', 'utf8');
    writeFileSafe(daemonCfgPath, cfgBuf, { mode: 0o600, force });

    return {
      ok: true,
      action: 'pair',
      dir,
      config_path: daemonCfgPath,
      session_id: sessionId,
      role,
      peer_url: peerUrl,
      peer_fingerprint256: peerCertInfo.fingerprint256,
      peer_monitor_pinned: hasPeerMonitor,
      monitor_ca_copied: copiedMonitorCa,
      hqc_enabled: hqcEnabled,
      ...(rootFileGen ? { generated_root_secret_file: rootFileGen } : {})
    };
  } finally {
    zeroize(rootSecretBuf);
    zeroize(cfgBuf);
  }
}

export function setupInstallSystemd(opts) {
  const dir = path.resolve(opts.dir && opts.dir !== true ? opts.dir : '/etc/qweave');
  const appDir = path.resolve(opts['app-dir'] && opts['app-dir'] !== true ? opts['app-dir'] : '/opt/qweave');
  const monitorDir = path.resolve(opts['monitor-dir'] && opts['monitor-dir'] !== true ? opts['monitor-dir'] : '/etc/qweave-mon');
  const outDir = opts['out-dir'] && opts['out-dir'] !== true ? path.resolve(opts['out-dir']) : null;
  const apply = Boolean(opts.apply);

  if (outDir && apply) {
    throw new Error('Specify either --out-dir <path> (render-only) or --apply (root install), not both.');
  }
  if (!outDir && !apply) {
    throw new Error('Specify --out-dir <path> to render units or --apply on Linux as root to install.');
  }
  if (apply) {
    if (process.platform !== 'linux') {
      throw new Error('--apply is supported only on Linux hosts with systemd.');
    }
    if (typeof process.geteuid === 'function' && process.geteuid() !== 0) {
      throw new Error('--apply must be run as root.');
    }
  }

  const cfgPath = path.join(dir, 'daemon.json');
  const cfg = JSON.parse(readPrivateFileStrict(cfgPath, 'daemon.json'));
  const wgIface = String(cfg.wg_interface || 'wg-qweave');
  if (!WG_IFACE_RE.test(wgIface)) throw new Error(`Invalid wg_interface in daemon.json: "${wgIface}".`);
  const pskDir = path.resolve(cfg.psk_dir || '/etc/wireguard/qweave-psk');
  const statePath = cfg.state_path && cfg.state_path !== false ? path.resolve(cfg.state_path) : '/var/lib/qweave/ratchet-state.enc.json';
  const stateDir = path.dirname(statePath);
  const statusSocketPath = cfg.status_socket_path ? path.resolve(cfg.status_socket_path) : '/run/qweave/status.sock';
  const peerTunnelHost = opts['peer-tunnel-host'] && opts['peer-tunnel-host'] !== true
    ? assertValidHost(opts['peer-tunnel-host'], '--peer-tunnel-host')
    : null;
  const withMonitor = Boolean(opts['with-monitor'] || peerTunnelHost || fs.existsSync(path.join(monitorDir, 'monitor.crt')));

  const vpnUnit = [
    '[Unit]',
    'Description=Q Weave v0.3 Post-Quantum Rolling PSK Daemon (OOB TLS 1.3 mTLS)',
    `After=network-online.target wg-quick@${wgIface}.service`,
    `BindsTo=wg-quick@${wgIface}.service`,
    'StartLimitIntervalSec=120',
    'StartLimitBurst=10',
    '',
    '[Service]',
    'Type=simple',
    'User=qweave',
    'Group=qweave',
    `WorkingDirectory=${appDir}`,
    `ExecStart=/usr/bin/node --no-warnings=ExperimentalWarning ${appDir}/bin/qweave-wg.mjs run --config ${cfgPath}`,
    'Restart=always',
    'RestartSec=3',
    'UMask=0077',
    'CapabilityBoundingSet=CAP_NET_ADMIN',
    'AmbientCapabilities=CAP_NET_ADMIN',
    'NoNewPrivileges=yes',
    'RestrictSUIDSGID=yes',
    'ProtectSystem=strict',
    'PrivateTmp=yes',
    'PrivateDevices=yes',
    'ProtectHome=yes',
    'RuntimeDirectory=qweave',
    'RuntimeDirectoryMode=0750',
    'StateDirectory=qweave',
    'StateDirectoryMode=0700',
    `ReadOnlyPaths=${dir}`,
    `ReadWritePaths=${pskDir} ${stateDir}`,
    `InaccessiblePaths=-/etc/wireguard/wg0.conf -/etc/wireguard/${wgIface}.conf`,
    'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK',
    'ProtectKernelTunables=yes',
    'ProtectKernelModules=yes',
    'ProtectKernelLogs=yes',
    'ProtectControlGroups=yes',
    'ProtectClock=yes',
    'ProtectHostname=yes',
    'ProtectProc=invisible',
    'ProcSubset=pid',
    'RestrictNamespaces=yes',
    'RestrictRealtime=yes',
    'LockPersonality=yes',
    'SystemCallArchitectures=native',
    'SystemCallFilter=@system-service',
    'LimitCORE=0',
    'MemoryMax=256M',
    'TasksMax=64',
    'LimitNOFILE=1024',
    '',
    '[Install]',
    'WantedBy=multi-user.target',
    ''
  ].join('\n');

  const files = { 'qweave-vpn.service': vpnUnit };

  if (withMonitor) {
    const peerBase = String(cfg.peer_url || '').replace(/\/+$/, '');
    const peerStatusUrl = `${peerBase}/qweave/v1/status`;
    const peerFp = cfg.tls?.peer_fingerprint256 || '';
    if (!peerBase.startsWith('https://') || normalizeFp(peerFp).length !== 64) {
      throw new Error('daemon.json must contain https:// peer_url and valid tls.peer_fingerprint256 for monitor unit.');
    }
    const pingArg = peerTunnelHost ? ` --ping-host ${peerTunnelHost} --ping-count 3` : '';
    const monUnit = [
      '[Unit]',
      'Description=Q Weave Tunnel Health & Drift Monitor (Read-Only mTLS)',
      'After=network-online.target qweave-vpn.service',
      '',
      '[Service]',
      'Type=oneshot',
      'TimeoutStartSec=45',
      'User=qweave-mon',
      'Group=qweave',
      `ExecStart=/usr/bin/node --no-warnings=ExperimentalWarning ${appDir}/bin/qweave-monitor.mjs --local-socket ${statusSocketPath} --peer ${peerStatusUrl} --tls-cert ${monitorDir}/monitor.crt --tls-key ${monitorDir}/monitor.key --tls-ca ${monitorDir}/peer-tls.crt --tls-peer-fp ${peerFp}${pingArg} --max-stale-sec 300 --service qweave-vpn.service --log /var/log/qweave/monitor.ndjson --alerts-log /var/log/qweave/alerts.ndjson --metrics-out /var/log/qweave/qweave.prom`,
      'NoNewPrivileges=yes',
      'ProtectSystem=strict',
      'PrivateTmp=yes',
      'ProtectHome=yes',
      `InaccessiblePaths=-${dir} -/etc/wireguard`,
      'LogsDirectory=qweave',
      'LogsDirectoryMode=0750',
      'CapabilityBoundingSet=',
      'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
      'ProtectKernelTunables=yes',
      'ProtectKernelModules=yes',
      'ProtectKernelLogs=yes',
      'ProtectControlGroups=yes',
      'LockPersonality=yes',
      'LimitCORE=0',
      'UMask=0027',
      ''
    ].join('\n');

    const monTimer = [
      '[Unit]',
      'Description=Run Q Weave Health Monitor every 60 seconds',
      '',
      '[Timer]',
      'OnBootSec=30s',
      'OnUnitActiveSec=60s',
      'AccuracySec=5s',
      'Unit=qweave-monitor.service',
      '',
      '[Install]',
      'WantedBy=timers.target',
      ''
    ].join('\n');

    const logrotate = [
      '/var/log/qweave/*.ndjson {',
      '    su qweave-mon qweave',
      '    daily',
      '    rotate 14',
      '    compress',
      '    delaycompress',
      '    missingok',
      '    notifempty',
      '    maxsize 50M',
      '    create 0600 qweave-mon qweave',
      '}',
      ''
    ].join('\n');

    files['qweave-monitor.service'] = monUnit;
    files['qweave-monitor.timer'] = monTimer;
    files['qweave-logrotate'] = logrotate;
  }

  if (outDir) {
    fs.mkdirSync(outDir, { recursive: true, mode: 0o755 });
    for (const [name, content] of Object.entries(files)) {
      writeFileSafe(path.join(outDir, name), content, { mode: 0o644, force: true });
    }
    return { ok: true, action: 'install-systemd', mode: 'render', out_dir: outDir, files: Object.keys(files) };
  }

  // --apply on Linux as root
  try { execFileSync('id', ['-u', 'qweave'], { stdio: 'ignore' }); } catch {
    execFileSync('useradd', ['--system', '--no-create-home', '--shell', '/usr/sbin/nologin', 'qweave']);
  }
  if (withMonitor) {
    try { execFileSync('id', ['-u', 'qweave-mon'], { stdio: 'ignore' }); } catch {
      execFileSync('useradd', ['--system', '--no-create-home', '--shell', '/usr/sbin/nologin', '-g', 'qweave', 'qweave-mon']);
    }
    execFileSync('usermod', ['-aG', 'qweave', 'qweave-mon']);
  }
  if (fs.existsSync('/etc/wireguard')) {
    execFileSync('chgrp', ['qweave', '/etc/wireguard']);
    fs.chmodSync('/etc/wireguard', 0o710);
  }
  fs.mkdirSync(pskDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  execFileSync('chown', ['qweave:qweave', pskDir, stateDir]);
  fs.chmodSync(pskDir, 0o700);
  fs.chmodSync(stateDir, 0o700);
  execFileSync('chown', ['-R', 'qweave:qweave', dir]);
  fs.chmodSync(dir, 0o700);
  if (withMonitor && fs.existsSync(monitorDir)) {
    execFileSync('chown', ['-R', 'qweave-mon:qweave', monitorDir]);
    fs.chmodSync(monitorDir, 0o750);
  }
  for (const [name, content] of Object.entries(files)) {
    const dest = name === 'qweave-logrotate' ? '/etc/logrotate.d/qweave' : `/etc/systemd/system/${name}`;
    writeFileSafe(dest, content, { mode: 0o644, force: true });
  }
  execFileSync('systemctl', ['daemon-reload']);
  return { ok: true, action: 'install-systemd', mode: 'apply', files: Object.keys(files) };
}

function probeUnixStatus(sockPath, timeoutMs = 3000) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const req = http.request({ socketPath: sockPath, path: '/qweave/v1/status', method: 'GET' }, (res) => {
      const ch = [];
      res.on('data', (c) => ch.push(c));
      res.on('end', () => {
        try {
          const data = JSON.parse(Buffer.concat(ch).toString('utf8'));
          finish({ status: res.statusCode, data });
        } catch {
          finish({ status: res.statusCode, data: null });
        }
      });
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy();
      finish({ status: 0, error: 'timeout' });
    });
    req.on('error', (err) => finish({ status: 0, error: err?.code || 'connect_failed' }));
    req.end();
  });
}

export async function setupDoctor(opts) {
  const dir = path.resolve(opts.dir && opts.dir !== true ? opts.dir : '/etc/qweave');
  const cfgPath = path.resolve(opts.config && opts.config !== true ? opts.config : path.join(dir, 'daemon.json'));
  const checks = [];
  const add = (name, ok, detail) => checks.push({ name, ok: Boolean(ok), detail });

  // 1. config_perms
  const cfgRes = checkPrivateFileNonThrowing(cfgPath, 'daemon.json');
  let cfg = null;
  if (!cfgRes.ok) {
    add('config_perms', false, cfgRes.detail);
  } else {
    try {
      cfg = JSON.parse(cfgRes.content);
      add('config_perms', true, '0600 regular file, valid JSON');
    } catch {
      add('config_perms', false, 'daemon.json is not valid JSON');
    }
  }
  if (!cfg) {
    return { ok: false, action: 'doctor', checks };
  }

  // 2. secret_perms & identity separation
  const secRes = checkPrivateFileNonThrowing(cfg.secret_path || '', 'secret_path');
  if (!secRes.ok) {
    add('secret_perms', false, secRes.detail);
  } else {
    try {
      const sec = JSON.parse(secRes.content);
      const peer = JSON.parse(fs.readFileSync(cfg.peer_public_path, 'utf8'));
      const diffId = sec?.identity?.key_id && peer?.identity?.key_id && sec.identity.key_id !== peer.identity.key_id;
      add('secret_perms', diffId, diffId ? '0600 secret, distinct peer identity' : 'local and peer identity key_id missing or identical');
    } catch (err) {
      add('secret_perms', false, `secret/peer parse error: ${err?.message || 'error'}`);
    }
  }

  // 3. tls_config
  try {
    if (!cfg.tls) throw new Error('cfg.tls missing');
    if (new URL(cfg.peer_url).protocol !== 'https:') throw new Error('peer_url is not https://');
    const keyChk = checkPrivateFileNonThrowing(cfg.tls.key_path, 'tls.key_path');
    if (!keyChk.ok) throw new Error(keyChk.detail);
    const localCert = certFingerprint256(fs.readFileSync(cfg.tls.cert_path, 'utf8'));
    if (localCert.daysRemaining !== null && localCert.daysRemaining <= 0) throw new Error('local tls.crt expired');
    const peerCert = certFingerprint256(fs.readFileSync(cfg.tls.peer_cert_path, 'utf8'));
    if (peerCert.daysRemaining !== null && peerCert.daysRemaining <= 0) throw new Error('peer-tls.crt expired');
    if (normalizeFp(peerCert.fingerprint256) !== normalizeFp(cfg.tls.peer_fingerprint256)) {
      throw new Error('peer_fingerprint256 mismatch with peer_cert_path');
    }
    let detail = `TLS 1.3 mTLS pinned (local ${localCert.daysRemaining}d, peer ${peerCert.daysRemaining}d left)`;
    if (cfg.tls.monitor_cert_path || cfg.tls.monitor_fingerprint256) {
      const monCert = certFingerprint256(fs.readFileSync(cfg.tls.monitor_cert_path, 'utf8'));
      if (monCert.daysRemaining !== null && monCert.daysRemaining <= 0) throw new Error('monitor-tls.crt expired');
      if (normalizeFp(monCert.fingerprint256) !== normalizeFp(cfg.tls.monitor_fingerprint256)) {
        throw new Error('monitor_fingerprint256 mismatch with monitor_cert_path');
      }
      detail += `, monitor ${monCert.daysRemaining}d left`;
    }
    add('tls_config', true, detail);
  } catch (err) {
    add('tls_config', false, err?.message || 'tls check failed');
  }

  // 4. frame_and_sockets
  try {
    const hqcOn = cfg.enable_hqc === true;
    const minFrame = hqcOn ? HQC_WIRE_FRAME_BYTES : DEFAULT_WIRE_FRAME_BYTES;
    const fb = Number(cfg.frame_bytes ?? minFrame);
    if (!Number.isInteger(fb) || fb < minFrame || fb > 45000) {
      throw new Error(`invalid frame_bytes: ${fb} (require ${minFrame}..45000)`);
    }
    const admMode = assertValidSocketMode(cfg.admin_socket_mode, '0600', 'admin_socket_mode');
    const stMode = assertValidSocketMode(cfg.status_socket_mode, '0660', 'status_socket_mode');
    add('frame_and_sockets', true, `frame=${fb}B hqc=${hqcOn} admin_mode=${admMode} status_mode=${stMode}`);
  } catch (err) {
    add('frame_and_sockets', false, err?.message || 'invalid frame/socket config');
  }

  // 5. runtime_dirs
  try {
    const notes = [];
    if (!cfg.dry_run) {
      if (!resolveWgBin()) throw new Error('WireGuard binary (wg) not found');
      const pskDir = cfg.psk_dir || '/etc/wireguard/qweave-psk';
      const st = fs.lstatSync(pskDir);
      if (st.isSymbolicLink() || !st.isDirectory() || (st.mode & 0o077) !== 0) {
        throw new Error(`psk_dir (${pskDir}) must be a real directory with mode 0700`);
      }
      notes.push('wg ok, psk_dir 0700');
    } else {
      notes.push('dry_run mode');
    }
    if (cfg.state_path && cfg.state_path !== false) {
      const sDir = path.dirname(path.resolve(cfg.state_path));
      if (fs.existsSync(sDir)) {
        const st = fs.lstatSync(sDir);
        if (st.isSymbolicLink() || !st.isDirectory() || (st.mode & 0o077) !== 0) {
          throw new Error(`state_dir (${sDir}) must be a real directory with mode 0700`);
        }
        notes.push('state_dir 0700');
      }
    }
    add('runtime_dirs', true, notes.join(', '));
  } catch (err) {
    add('runtime_dirs', false, err?.message || 'runtime_dirs check failed');
  }

  // 6. optional --live socket check
  if (opts.live) {
    const sock = cfg.status_socket_path || cfg.admin_socket_path || null;
    if (!sock) {
      add('live_socket', false, 'no status_socket_path or admin_socket_path configured');
    } else {
      const res = await probeUnixStatus(sock);
      const ok = res.status === 200 && res.data?.ok === true && res.data?.tls_mtls === true;
      add('live_socket', ok, ok
        ? `gen=${res.data.generation} tick=${res.data.tick} psk=${res.data.has_active_psk} mtls=true`
        : `status=${res.status} err=${res.error || 'unhealthy'}`);
    }
  }

  return { ok: checks.every((c) => c.ok), action: 'doctor', checks };
}

export async function handleSetup(argv) {
  const { sub, opts } = parseSubArgs(argv);
  let result;
  if (sub === 'init') {
    result = await setupInit(opts);
  } else if (sub === 'pair') {
    result = setupPair(opts);
  } else if (sub === 'install-systemd') {
    result = setupInstallSystemd(opts);
  } else if (sub === 'doctor') {
    result = await setupDoctor(opts);
  } else {
    console.error('Usage: qweave-wg setup <init|pair|install-systemd|doctor> [options]');
    process.exit(1);
  }
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) process.exit(1);
}
