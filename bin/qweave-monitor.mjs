#!/usr/bin/env node
'use strict';

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';

const PING_BIN = fs.existsSync('/usr/bin/ping') ? '/usr/bin/ping' : (fs.existsSync('/bin/ping') ? '/bin/ping' : 'ping');
const SYSTEMCTL_BIN = fs.existsSync('/usr/bin/systemctl') ? '/usr/bin/systemctl' : 'systemctl';
const WG_BIN = fs.existsSync('/usr/bin/wg') ? '/usr/bin/wg' : (fs.existsSync('/sbin/wg') ? '/sbin/wg' : null);
const MIN_ENV = { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL: 'C' };
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$/;
const SERVICE_RE = /^[A-Za-z0-9:_.@-]+\.service$/;
const WG_IFACE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;
const MAX_BODY_BYTES = 65536;

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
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
  return opts;
}

function normalizeFp(fp) {
  if (typeof fp !== 'string') return '';
  return fp.trim().replace(/^sha-?256:/i, '').toUpperCase().replace(/[^0-9A-F]/g, '');
}

function assertPrivateKeyFile(filePath, label) {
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

function isHttpsUrl(targetUrl) {
  const s = String(targetUrl || '').trim();
  if (!s) return false;
  try {
    return new URL(s).protocol === 'https:';
  } catch {
    return /^https:/i.test(s);
  }
}

function finiteNum(val, fallback = 0) {
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

function loadTlsOpts(opts, targetUrl = '') {
  const anyTlsFlag = Boolean(opts['tls-cert'] || opts['tls-key'] || opts['tls-ca'] || opts['tls-peer-fp']);
  const isHttps = isHttpsUrl(targetUrl);
  if (!anyTlsFlag && !isHttps) return null;
  if (!opts['tls-cert'] || opts['tls-cert'] === true ||
      !opts['tls-key'] || opts['tls-key'] === true ||
      !opts['tls-ca'] || opts['tls-ca'] === true) {
    throw new Error('All of --tls-cert, --tls-key, and --tls-ca are required for mTLS monitoring.');
  }
  const fpRaw = opts['tls-peer-fp'];
  if (!fpRaw || fpRaw === true) {
    throw new Error('--tls-peer-fp (64-hex SHA-256 fingerprint) is required for pinned mTLS monitoring.');
  }
  const expectedPeerFp = normalizeFp(fpRaw);
  if (expectedPeerFp.length !== 64) {
    throw new Error('Invalid --tls-peer-fp: expected 64 hex characters.');
  }
  return {
    cert: fs.readFileSync(opts['tls-cert'], 'utf8'),
    key: assertPrivateKeyFile(opts['tls-key'], '--tls-key'),
    ca: fs.readFileSync(opts['tls-ca'], 'utf8'),
    expectedPeerFp
  };
}

function fetchStatus(urlStr, timeoutMs = 4000, tlsOpts = null, socketPath = null, bearerToken = null) {
  let reqOpts;
  let transport;
  const headers = bearerToken ? { Authorization: `Bearer ${bearerToken}` } : {};
  if (socketPath) {
    transport = http;
    reqOpts = {
      socketPath,
      path: '/qweave/v1/status',
      method: 'GET',
      headers
    };
  } else {
    let url;
    try {
      url = new URL(String(urlStr || '').trim());
    } catch {
      return Promise.resolve({ ok: false, error: 'invalid url' });
    }
    const isHttps = url.protocol === 'https:';
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return Promise.resolve({ ok: false, error: 'unsupported protocol' });
    }
    if (isHttps && !tlsOpts) {
      return Promise.resolve({ ok: false, error: 'https requires mTLS pinning' });
    }
    transport = isHttps ? https : http;
    reqOpts = {
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port || (isHttps ? 443 : 80),
      path: `${url.pathname}${url.search}`,
      method: 'GET',
      headers
    };
    if (isHttps) {
      reqOpts.minVersion = 'TLSv1.3';
      reqOpts.cert = tlsOpts.cert;
      reqOpts.key = tlsOpts.key;
      reqOpts.ca = [tlsOpts.ca];
      reqOpts.rejectUnauthorized = true;
      reqOpts.checkServerIdentity = (_host, cert) => {
        if (normalizeFp(cert?.fingerprint256) !== tlsOpts.expectedPeerFp) {
          return new Error('peer cert fingerprint mismatch');
        }
        return undefined;
      };
    }
  }

  return new Promise((resolve) => {
    let settled = false;
    let resRef = null;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(wallTimer);
      resolve(val);
    };

    const req = transport.request(reqOpts, (res) => {
      resRef = res;
      if (res.statusCode >= 300 && res.statusCode < 400) {
        finish({ ok: false, error: 'redirect rejected' });
        res.destroy();
        req.destroy();
        return;
      }
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        if (settled) return;
        total += chunk.length;
        if (total > MAX_BODY_BYTES) {
          finish({ ok: false, error: 'response too large' });
          res.destroy();
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      res.on('error', () => finish({ ok: false, error: 'response error' }));
      res.on('aborted', () => finish({ ok: false, error: 'response aborted' }));
      res.on('close', () => {
        if (!res.complete) finish({ ok: false, error: 'premature close' });
      });
      res.on('end', () => {
        if (settled) return;
        try {
          const text = Buffer.concat(chunks).toString('utf8');
          const data = JSON.parse(text);
          if (res.statusCode < 200 || res.statusCode >= 300 || !data || data.ok !== true) {
            finish({ ok: false, error: `HTTP ${res.statusCode}` });
            return;
          }
          finish(data);
        } catch {
          finish({ ok: false, error: 'invalid json' });
        }
      });
    });

    const wallTimer = setTimeout(() => {
      finish({ ok: false, error: 'timeout' });
      try { resRef?.destroy(); } catch {}
      try { req.destroy(); } catch {}
    }, timeoutMs);

    req.on('error', () => finish({ ok: false, error: 'connect failed' }));
    req.end();
  });
}

function runPingProbe(host, count = 3) {
  if (!host) return null;
  if (!HOST_RE.test(String(host))) {
    return { ok: false, transmitted: 0, received: 0, loss_pct: 100, avg_rtt_ms: null, error: 'invalid ping host' };
  }
  const safeCount = Math.min(10, Math.max(1, Math.trunc(Number(count) || 3)));
  try {
    const out = execFileSync(PING_BIN, ['-c', String(safeCount), '-W', '2', '--', String(host)], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: safeCount * 3000 + 3000,
      env: MIN_ENV
    });
    return parsePingOutput(out, safeCount);
  } catch (err) {
    const combined = `${err?.stdout || ''}\n${err?.stderr || ''}`;
    const parsed = parsePingOutput(combined, safeCount);
    if (parsed.transmitted > 0) return parsed;
    return { ok: false, transmitted: safeCount, received: 0, loss_pct: 100, avg_rtt_ms: null, error: 'ping failed' };
  }
}

function parsePingOutput(text, fallbackCount = 3) {
  const statMatch = text.match(/(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received.*?([\d.]+)%\s+packet loss/);
  const rttMatch = text.match(/(?:rtt|round-trip)\s+min\/avg\/max\/(?:mdev|stddev)\s*=\s*[\d.]+\/([\d.]+)\//);
  if (!statMatch) {
    return { ok: false, transmitted: fallbackCount, received: 0, loss_pct: 100, avg_rtt_ms: null };
  }
  const transmitted = Number(statMatch[1]);
  const received = Number(statMatch[2]);
  const lossPct = Number(statMatch[3]);
  const avgRttMs = rttMatch ? Number(rttMatch[1]) : null;
  return {
    ok: lossPct === 0 && received === transmitted,
    transmitted,
    received,
    loss_pct: lossPct,
    avg_rtt_ms: avgRttMs
  };
}

function readWgHandshakeAgeSec(iface) {
  if (!iface || !WG_BIN || !WG_IFACE_RE.test(String(iface))) return null;
  try {
    const out = execFileSync(WG_BIN, ['show', String(iface), 'latest-handshakes'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000,
      env: MIN_ENV
    }).trim();
    if (!out) return null;
    const nowSec = Math.floor(Date.now() / 1000);
    let maxAge = 0;
    let found = false;
    for (const line of out.split('\n')) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 2) continue;
      const ts = Number(parts[1]);
      if (Number.isFinite(ts) && ts === 0) {
        // Peer has never completed a handshake — treat as stale rather than ignoring!
        return 999999;
      }
      if (Number.isFinite(ts) && ts > 0) {
        found = true;
        maxAge = Math.max(maxAge, Math.max(0, nowSec - ts));
      }
    }
    return found ? maxAge : null;
  } catch {
    return null;
  }
}

function readSystemdMemoryBytes(serviceName) {
  if (!serviceName || !SERVICE_RE.test(String(serviceName))) return null;
  try {
    const raw = execFileSync(SYSTEMCTL_BIN, ['show', '-p', 'MemoryCurrent', '--value', '--', String(serviceName)], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5000,
      env: MIN_ENV
    }).trim();
    const num = Number(raw);
    return Number.isFinite(num) && num > 0 ? num : null;
  } catch {
    return null;
  }
}

function readLastSample(logPath) {
  if (typeof logPath !== 'string' || !logPath.trim()) return null;
  let fd = null;
  try {
    if (!fs.existsSync(logPath)) return null;
    const st = fs.statSync(logPath);
    if (!st.isFile() || st.size === 0) return null;
    const readLen = Math.min(st.size, 16384);
    const start = st.size - readLen;
    const buf = Buffer.alloc(readLen);
    fd = fs.openSync(logPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    fs.readSync(fd, buf, 0, readLen, start);
    const lines = buf.toString('utf8').trim().split('\n').filter(Boolean);
    if (lines.length === 0) return null;
    return JSON.parse(lines[lines.length - 1]);
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

function compactNodeStatus(st) {
  if (!st || st.ok !== true) {
    return { ok: false, error: st?.error || 'unreachable' };
  }
  return {
    ok: true,
    session_id: typeof st.session_id === 'string' ? st.session_id : null,
    generation: finiteNum(st.generation, 0),
    tick: finiteNum(st.tick, 0),
    epoch_a: finiteNum(st.epoch_a, 0),
    epoch_b: finiteNum(st.epoch_b, 0),
    layer_b_alg: typeof st.layer_b_alg === 'string' ? st.layer_b_alg : null,
    has_active_psk: Boolean(st.has_active_psk),
    psk_fingerprint: typeof st.psk_fingerprint === 'string' ? st.psk_fingerprint : null,
    pending: Boolean(st.pending),
    pending_resync: Boolean(st.pending_resync),
    pending_challenges: finiteNum(st.pending_challenges, 0),
    rotations_ok: finiteNum(st.rotations_ok, 0),
    rotations_failed: finiteNum(st.rotations_failed, 0),
    resyncs_ok: finiteNum(st.resyncs_ok, 0),
    resyncs_failed: finiteNum(st.resyncs_failed, 0),
    desyncs_detected: finiteNum(st.desyncs_detected, 0),
    state_persist_failed: finiteNum(st.state_persist_failed, 0),
    decoys_ok: finiteNum(st.decoys_ok, 0),
    rate_limited_count: finiteNum(st.rate_limited_count, 0),
    tls_mtls: st.tls_mtls === true,
    started_at: typeof st.started_at === 'string' ? st.started_at : null,
    last_rotation_at: typeof st.last_rotation_at === 'string' ? st.last_rotation_at : null,
    last_layer: typeof st.last_layer === 'string' ? st.last_layer : null,
    last_alg_suite: typeof st.last_alg_suite === 'string' ? st.last_alg_suite : null,
    last_error: typeof st.last_error === 'string' ? st.last_error.replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 160) : null,
    state_loaded: Boolean(st.state_loaded)
  };
}

function checkNodeStale(node, prefix, alerts, maxStaleSec, nowMs) {
  const refTs = node.last_rotation_at || node.started_at || null;
  if (!refTs) {
    alerts.push(`${prefix}_STALE_ROTATION`);
    return;
  }
  const parsed = Date.parse(refTs);
  if (!Number.isFinite(parsed) || nowMs - parsed > maxStaleSec * 1000) {
    alerts.push(`${prefix}_STALE_ROTATION`);
  }
}

function hasCounterIncrease(cur, prev, key) {
  const cVal = finiteNum(cur?.[key], 0);
  if (!prev || prev.ok !== true) return false;
  if (cur.started_at && prev.started_at && cur.started_at !== prev.started_at) {
    return cVal > 0;
  }
  return cVal > finiteNum(prev?.[key], 0);
}

/**
 * Evaluates a single monitor sample. When prevSample is provided, cumulative error counters
 * alert on positive deltas (preventing sticky permanent alarms after transient blips).
 */
export function evaluateSample({
  local,
  peer,
  prevSample = null,
  ping = null,
  wgHandshakeAgeSec = null,
  maxWgHandshakeAgeSec = 240,
  memoryBytes = null,
  maxStaleSec = 300,
  allowInsecureHttp = false,
  nowMs = Date.now()
}) {
  const alerts = [];
  const checkNode = (node, prevNode, prefix) => {
    if (!node || node.ok !== true) {
      alerts.push(`${prefix}_UNREACHABLE`);
      return;
    }
    if (!node.has_active_psk) alerts.push(`${prefix}_NO_ACTIVE_PSK`);
    if (node.tls_mtls !== true && !allowInsecureHttp) alerts.push(`${prefix}_NO_MTLS`);
    if (finiteNum(node.pending_challenges, 0) >= 6) alerts.push(`${prefix}_CHALLENGES_HIGH`);
    if (finiteNum(node.state_persist_failed, 0) > 0) alerts.push(`${prefix}_STATE_PERSIST_FAILED`);

    const useDelta = prevSample !== null;
    const rotFail = useDelta ? hasCounterIncrease(node, prevNode, 'rotations_failed') : (node.rotations_failed || 0) > 0;
    const resyncFail = useDelta ? hasCounterIncrease(node, prevNode, 'resyncs_failed') : (node.resyncs_failed || 0) > 0;
    if (rotFail) alerts.push(`${prefix}_ROTATIONS_FAILED`);
    if (resyncFail) alerts.push(`${prefix}_RESYNCS_FAILED`);
    if (useDelta && hasCounterIncrease(node, prevNode, 'desyncs_detected')) alerts.push(`${prefix}_DESYNC_EVENT`);
    if (useDelta && hasCounterIncrease(node, prevNode, 'rate_limited_count')) alerts.push(`${prefix}_RATE_LIMITED`);
    if (node.last_error) alerts.push(`${prefix}_LAST_ERROR`);
    checkNodeStale(node, prefix, alerts, maxStaleSec, nowMs);
  };

  checkNode(local, prevSample?.local, 'LOCAL');
  checkNode(peer, prevSample?.peer, 'PEER');

  if (local?.ok === true && peer?.ok === true) {
    if ((local.session_id ?? null) !== (peer.session_id ?? null)) alerts.push('SESSION_MISMATCH');
    if ((local.generation ?? 0) !== (peer.generation ?? 0)) alerts.push('GEN_MISMATCH');
    if ((local.tick ?? 0) !== (peer.tick ?? 0)) alerts.push('TICK_MISMATCH');
    if ((local.psk_fingerprint ?? null) !== (peer.psk_fingerprint ?? null)) alerts.push('PSK_MISMATCH');
    if (local.layer_b_alg && peer.layer_b_alg && local.layer_b_alg !== peer.layer_b_alg) {
      alerts.push('LAYER_B_MISMATCH');
    }
  }

  if (ping && (!ping.ok || (ping.loss_pct ?? 100) > 0)) {
    alerts.push('PING_LOSS');
  }
  if (wgHandshakeAgeSec !== null && wgHandshakeAgeSec > maxWgHandshakeAgeSec) {
    alerts.push('WG_HANDSHAKE_STALE');
  }

  return {
    ts: new Date(nowMs).toISOString(),
    ok: alerts.length === 0,
    alerts,
    local: compactNodeStatus(local),
    peer: compactNodeStatus(peer),
    ping,
    wg_handshake_age_sec: wgHandshakeAgeSec,
    memory_bytes: memoryBytes
  };
}

export function formatPrometheusMetrics(sample) {
  const l = sample.local || {};
  const p = sample.peer || {};
  const lines = [
    '# HELP qweave_up Whether both Q Weave control endpoints responded.',
    '# TYPE qweave_up gauge',
    `qweave_up ${l.ok && p.ok ? 1 : 0}`,
    '# HELP qweave_healthy Whether the sample produced zero alerts.',
    '# TYPE qweave_healthy gauge',
    `qweave_healthy ${sample.ok ? 1 : 0}`,
    '# HELP qweave_alerts_count Active alert count in the latest sample.',
    '# TYPE qweave_alerts_count gauge',
    `qweave_alerts_count ${finiteNum(sample.alerts?.length, 0)}`
  ];

  // Emit each metric family contiguously per Prometheus 0.0.4 / OpenMetrics rules
  const nodeFamilies = [
    ['qweave_generation', 'gauge', 'Current Q Weave resync generation.', (n) => finiteNum(n.generation, 0)],
    ['qweave_tick', 'gauge', 'Current Q Weave ratchet tick.', (n) => finiteNum(n.tick, 0)],
    ['qweave_epoch_a', 'gauge', 'Current Layer A epoch counter.', (n) => finiteNum(n.epoch_a, 0)],
    ['qweave_epoch_b', 'gauge', 'Current Layer B epoch counter.', (n) => finiteNum(n.epoch_b, 0)],
    ['qweave_tls_mtls', 'gauge', 'Whether TLS 1.3 mTLS is enabled (1=yes, 0=no).', (n) => (n.tls_mtls === true ? 1 : 0)],
    ['qweave_pending_challenges', 'gauge', 'Active pending resync challenges.', (n) => finiteNum(n.pending_challenges, 0)],
    ['qweave_rotations_ok', 'counter', 'Total successful key rotations.', (n) => finiteNum(n.rotations_ok, 0)],
    ['qweave_rotations_failed', 'counter', 'Total failed key rotations.', (n) => finiteNum(n.rotations_failed, 0)],
    ['qweave_resyncs_ok', 'counter', 'Total successful 3-message resyncs.', (n) => finiteNum(n.resyncs_ok, 0)],
    ['qweave_resyncs_failed', 'counter', 'Total failed 3-message resyncs.', (n) => finiteNum(n.resyncs_failed, 0)],
    ['qweave_desyncs_detected', 'counter', 'Total desync events detected.', (n) => finiteNum(n.desyncs_detected, 0)],
    ['qweave_state_persist_failed', 'counter', 'Total state persistence failures.', (n) => finiteNum(n.state_persist_failed, 0)],
    ['qweave_decoys_ok', 'counter', 'Total decoy frames exchanged.', (n) => finiteNum(n.decoys_ok, 0)],
    ['qweave_rate_limited_total', 'counter', 'Total rate-limited peer requests.', (n) => finiteNum(n.rate_limited_count, 0)]
  ];

  for (const [name, type, help, getter] of nodeFamilies) {
    if (!l.ok && !p.ok) continue;
    lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
    if (l.ok) lines.push(`${name}{node="local"} ${getter(l)}`);
    if (p.ok) lines.push(`${name}{node="peer"} ${getter(p)}`);
  }

  if (l.ok) {
    lines.push(
      '# HELP qweave_tick_local Current local ratchet tick (legacy alias).',
      '# TYPE qweave_tick_local gauge',
      `qweave_tick_local ${finiteNum(l.tick, 0)}`
    );
  }
  if (sample.ping) {
    lines.push(
      '# HELP qweave_ping_loss_pct ICMP probe packet loss percentage.',
      '# TYPE qweave_ping_loss_pct gauge',
      `qweave_ping_loss_pct ${finiteNum(sample.ping.loss_pct, 100)}`
    );
    if (sample.ping.avg_rtt_ms !== null && Number.isFinite(sample.ping.avg_rtt_ms)) {
      lines.push(
        '# HELP qweave_ping_rtt_ms Average ICMP probe round-trip time in ms.',
        '# TYPE qweave_ping_rtt_ms gauge',
        `qweave_ping_rtt_ms ${sample.ping.avg_rtt_ms}`
      );
    }
  }
  if (sample.wg_handshake_age_sec !== null && Number.isFinite(sample.wg_handshake_age_sec)) {
    lines.push(
      '# HELP qweave_wg_handshake_age_sec Seconds since latest WireGuard handshake.',
      '# TYPE qweave_wg_handshake_age_sec gauge',
      `qweave_wg_handshake_age_sec ${sample.wg_handshake_age_sec}`
    );
  }
  if (sample.memory_bytes !== null && Number.isFinite(sample.memory_bytes)) {
    lines.push(
      '# HELP qweave_daemon_memory_bytes Current Q Weave daemon memory usage in bytes.',
      '# TYPE qweave_daemon_memory_bytes gauge',
      `qweave_daemon_memory_bytes ${sample.memory_bytes}`
    );
  }
  return lines.join('\n') + '\n';
}

function appendLine(filePath, obj) {
  if (!filePath) return;
  fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags, 0o600);
  try {
    const buf = Buffer.from(`${JSON.stringify(obj)}\n`, 'utf8');
    let off = 0;
    while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off);
  } finally {
    fs.closeSync(fd);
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

function writeFileAtomic(filePath, content, mode = 0o644) {
  if (!filePath) return;
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmp, flags, mode);
  let closed = false;
  try {
    const buf = Buffer.from(content, 'utf8');
    let off = 0;
    while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    closed = true;
    fs.renameSync(tmp, filePath);
    fsyncDir(dir);
  } catch (err) {
    if (!closed) {
      try { fs.closeSync(fd); } catch {}
    }
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
}

function summarizePingLog(pingLogPath) {
  if (!pingLogPath || !fs.existsSync(pingLogPath)) return null;
  const text = fs.readFileSync(pingLogPath, 'utf8');
  const lines = text.split('\n').filter(Boolean);
  let replies = 0;
  let seqGaps = 0;
  let prevSeq = null;
  let sumRtt = 0;
  let maxRtt = 0;

  for (const line of lines) {
    const seqMatch = line.match(/icmp_seq=(\d+)/);
    const rttMatch = line.match(/time=([\d.]+)\s*ms/);
    if (seqMatch) {
      const seq = Number(seqMatch[1]);
      if (prevSeq !== null && seq > prevSeq + 1) {
        seqGaps += (seq - prevSeq - 1);
      }
      prevSeq = seq;
      replies += 1;
    }
    if (rttMatch) {
      const rtt = Number(rttMatch[1]);
      sumRtt += rtt;
      if (rtt > maxRtt) maxRtt = rtt;
    }
  }

  const statMatch = text.match(/(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received.*?([\d.]+)%\s+packet loss/);
  return {
    lines: lines.length,
    replies,
    seq_gaps: seqGaps,
    avg_rtt_ms: replies > 0 ? Number((sumRtt / replies).toFixed(3)) : null,
    max_rtt_ms: replies > 0 ? Number(maxRtt.toFixed(3)) : null,
    finished: Boolean(statMatch),
    transmitted: statMatch ? Number(statMatch[1]) : null,
    received: statMatch ? Number(statMatch[2]) : null,
    loss_pct: statMatch ? Number(statMatch[3]) : null
  };
}

export function summarizeLog(logPath, { alertsLogPath = null, pingLogPath = null } = {}) {
  const rows = [];
  let parseErrors = 0;
  if (logPath && fs.existsSync(logPath)) {
    const lines = fs.readFileSync(logPath, 'utf8').split('\n').filter(Boolean);
    for (const line of lines) {
      try {
        rows.push(JSON.parse(line));
      } catch {
        parseErrors += 1;
      }
    }
  }

  const alertCounts = {};
  let alertSamples = 0;
  let minTick = null;
  let maxTick = null;
  let minGen = null;
  let maxGen = null;
  let maxRotFailed = 0;
  let maxResyncFailed = 0;
  let pingLossSamples = 0;
  let rttSum = 0;
  let rttCount = 0;
  let minMem = null;
  let maxMem = null;
  let latestMem = null;

  for (const r of rows) {
    if (Array.isArray(r.alerts) && r.alerts.length > 0) {
      alertSamples += 1;
      for (const a of r.alerts) {
        alertCounts[a] = (alertCounts[a] || 0) + 1;
      }
    }
    if (r.local?.ok) {
      const t = r.local.tick;
      const g = r.local.generation;
      if (minTick === null || t < minTick) minTick = t;
      if (maxTick === null || t > maxTick) maxTick = t;
      if (minGen === null || g < minGen) minGen = g;
      if (maxGen === null || g > maxGen) maxGen = g;
      maxRotFailed = Math.max(maxRotFailed, r.local.rotations_failed || 0);
      maxResyncFailed = Math.max(maxResyncFailed, r.local.resyncs_failed || 0);
    }
    if (r.peer?.ok) {
      maxRotFailed = Math.max(maxRotFailed, r.peer.rotations_failed || 0);
      maxResyncFailed = Math.max(maxResyncFailed, r.peer.resyncs_failed || 0);
    }
    if (r.ping) {
      if (!r.ping.ok || (r.ping.loss_pct ?? 100) > 0) pingLossSamples += 1;
      if (r.ping.avg_rtt_ms !== null && Number.isFinite(r.ping.avg_rtt_ms)) {
        rttSum += r.ping.avg_rtt_ms;
        rttCount += 1;
      }
    }
    if (r.memory_bytes !== null && Number.isFinite(r.memory_bytes)) {
      if (minMem === null || r.memory_bytes < minMem) minMem = r.memory_bytes;
      if (maxMem === null || r.memory_bytes > maxMem) maxMem = r.memory_bytes;
      latestMem = r.memory_bytes;
    }
  }

  let alertsFileCount = null;
  if (alertsLogPath && fs.existsSync(alertsLogPath)) {
    alertsFileCount = fs.readFileSync(alertsLogPath, 'utf8').split('\n').filter(Boolean).length;
  }

  const firstTs = rows.length > 0 ? rows[0].ts : null;
  const lastTs = rows.length > 0 ? rows[rows.length - 1].ts : null;
  const uptimeHours = firstTs && lastTs
    ? Number(((Date.parse(lastTs) - Date.parse(firstTs)) / 3_600_000).toFixed(3))
    : 0;
  const toMb = (b) => (b === null ? null : Number((b / (1024 * 1024)).toFixed(2)));

  return {
    samples: rows.length,
    parse_errors: parseErrors,
    first_ts: firstTs,
    last_ts: lastTs,
    uptime_hours: uptimeHours,
    alert_samples: alertSamples,
    alerts_file_lines: alertsFileCount,
    alert_counts: alertCounts,
    tick_range: minTick === null ? null : [minTick, maxTick],
    generation_range: minGen === null ? null : [minGen, maxGen],
    max_rotations_failed: maxRotFailed,
    max_resyncs_failed: maxResyncFailed,
    ping_loss_samples: pingLossSamples,
    avg_ping_rtt_ms: rttCount > 0 ? Number((rttSum / rttCount).toFixed(3)) : null,
    min_mem_mb: toMb(minMem),
    max_mem_mb: toMb(maxMem),
    latest_mem_mb: toMb(latestMem),
    continuous_ping: summarizePingLog(pingLogPath)
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.summary) {
    const summary = summarizeLog(opts.summary, {
      alertsLogPath: opts['alerts-log'] || null,
      pingLogPath: opts['ping-log'] || null
    });
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  const localSocket = opts['local-socket'] && opts['local-socket'] !== true ? opts['local-socket'] : null;
  const localUrl = opts.local && opts.local !== true ? opts.local : null;
  const peerUrl = opts.peer && opts.peer !== true ? opts.peer : null;
  if ((!localUrl && !localSocket) || !peerUrl) {
    console.error('Usage: qweave-monitor (--local <url> [--local-token <0600-file>] | --local-socket <unix-sock>) --peer <url> [--tls-cert <p> --tls-key <p> --tls-ca <p> --tls-peer-fp <sha256>] [--ping-host <host>] [--wg-iface <iface>] [--log <path>] [--alerts-log <path>] [--metrics-out <path>] [--max-stale-sec 300] [--allow-insecure-http] [--exit-on-alert]');
    console.error('   or: qweave-monitor --summary <monitor.ndjson> [--alerts-log <alerts.ndjson>] [--ping-log <ping.log>]');
    process.exit(1);
  }

  const peerTlsOpts = loadTlsOpts(opts, peerUrl);
  const localToken = opts['local-token'] && opts['local-token'] !== true
    ? assertPrivateKeyFile(opts['local-token'], '--local-token').trim()
    : null;
  const maxStaleSec = Number(opts['max-stale-sec'] || 300);
  const pingCount = Number(opts['ping-count'] || 3);
  const serviceName = opts.service || 'qweave-vpn.service';
  const prevSample = readLastSample(opts.log || null);

  let [local, peer] = await Promise.all([
    fetchStatus(localUrl, 4000, null, localSocket, localToken),
    fetchStatus(peerUrl, 4000, peerTlsOpts, null, null)
  ]);

  // Bounded race guard: retry up to 3x (750ms apart) while mid-commit/mismatch without clobbering healthy reads
  for (let i = 0; i < 3; i++) {
    const mismatch = local?.ok === true && peer?.ok === true && (
      local.tick !== peer.tick ||
      local.generation !== peer.generation ||
      local.psk_fingerprint !== peer.psk_fingerprint ||
      local.pending || local.pending_resync || peer.pending || peer.pending_resync
    );
    if (!mismatch) break;
    await new Promise((r) => setTimeout(r, 750));
    const [nextL, nextP] = await Promise.all([
      fetchStatus(localUrl, 4000, null, localSocket, localToken),
      fetchStatus(peerUrl, 4000, peerTlsOpts, null, null)
    ]);
    if (nextL?.ok === true) local = nextL;
    if (nextP?.ok === true) peer = nextP;
  }

  const ping = opts['ping-host'] ? runPingProbe(opts['ping-host'], pingCount) : null;
  const wgHandshakeAgeSec = opts['wg-iface'] ? readWgHandshakeAgeSec(opts['wg-iface']) : null;
  const memoryBytes = readSystemdMemoryBytes(serviceName);
  const sample = evaluateSample({
    local,
    peer,
    prevSample,
    ping,
    wgHandshakeAgeSec,
    memoryBytes,
    maxStaleSec,
    allowInsecureHttp: Boolean(opts['allow-insecure-http'])
  });

  // Isolate each output sink so ENOSPC on NDJSON log cannot freeze Prometheus green!
  let ioError = false;
  for (const fn of [
    () => appendLine(opts.log, sample),
    () => { if (sample.alerts.length > 0 && opts['alerts-log']) appendLine(opts['alerts-log'], sample); },
    () => { if (opts['metrics-out']) writeFileAtomic(opts['metrics-out'], formatPrometheusMetrics(sample)); }
  ]) {
    try {
      fn();
    } catch (err) {
      ioError = true;
      console.error(`[qweave-monitor] write error: ${err?.code || 'ERR'}`);
    }
  }

  console.log(JSON.stringify(sample));
  if (ioError || (opts['exit-on-alert'] && sample.alerts.length > 0)) {
    process.exit(ioError ? 1 : 2);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`[qweave-monitor] fatal: ${err?.message || err}`);
    process.exit(1);
  });
}
