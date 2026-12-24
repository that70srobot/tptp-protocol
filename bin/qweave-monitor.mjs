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
const MIN_ENV = { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL: 'C' };
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$/;
const SERVICE_RE = /^[A-Za-z0-9:_.@-]+\.service$/;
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
  return String(fp || '').trim().toUpperCase().replace(/[^0-9A-F]/g, '');
}

function loadTlsOpts(opts) {
  if (!opts['tls-cert'] || !opts['tls-key'] || !opts['tls-ca']) return null;
  const expectedPeerFp = normalizeFp(opts['tls-peer-fp'] || '');
  return {
    cert: fs.readFileSync(opts['tls-cert'], 'utf8'),
    key: fs.readFileSync(opts['tls-key'], 'utf8'),
    ca: fs.readFileSync(opts['tls-ca'], 'utf8'),
    expectedPeerFp: expectedPeerFp.length === 64 ? expectedPeerFp : null
  };
}

function fetchStatus(urlStr, timeoutMs = 4000, tlsOpts = null) {
  let url;
  try {
    url = new URL(urlStr);
  } catch {
    return Promise.resolve({ ok: false, error: 'invalid url' });
  }
  const isHttps = url.protocol === 'https:';
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return Promise.resolve({ ok: false, error: 'unsupported protocol' });
  }
  const reqOpts = {
    protocol: url.protocol,
    hostname: url.hostname,
    port: url.port || (isHttps ? 443 : 80),
    path: `${url.pathname}${url.search}`,
    method: 'GET',
    timeout: timeoutMs
  };
  if (isHttps && tlsOpts) {
    reqOpts.minVersion = 'TLSv1.3';
    reqOpts.cert = tlsOpts.cert;
    reqOpts.key = tlsOpts.key;
    reqOpts.ca = [tlsOpts.ca];
    reqOpts.rejectUnauthorized = true;
    if (tlsOpts.expectedPeerFp) {
      reqOpts.checkServerIdentity = (_host, cert) => {
        if (normalizeFp(cert?.fingerprint256) !== tlsOpts.expectedPeerFp) {
          return new Error('peer cert fingerprint mismatch');
        }
        return undefined;
      };
    }
  }
  const transport = isHttps ? https : http;
  return new Promise((resolve) => {
    const req = transport.request(reqOpts, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400) {
        req.destroy();
        resolve({ ok: false, error: 'redirect rejected' });
        return;
      }
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total > MAX_BODY_BYTES) {
          req.destroy();
          resolve({ ok: false, error: 'response too large' });
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        try {
          const text = Buffer.concat(chunks).toString('utf8');
          const data = JSON.parse(text);
          if (res.statusCode < 200 || res.statusCode >= 300 || !data || data.ok !== true) {
            resolve({ ok: false, error: `HTTP ${res.statusCode}` });
            return;
          }
          resolve(data);
        } catch {
          resolve({ ok: false, error: 'invalid json' });
        }
      });
    });
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, error: 'timeout' });
    });
    req.on('error', () => resolve({ ok: false, error: 'connect failed' }));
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
    return {
      ok: false,
      transmitted: safeCount,
      received: 0,
      loss_pct: 100,
      avg_rtt_ms: null,
      error: 'ping failed'
    };
  }
}

function parsePingOutput(text, fallbackCount = 3) {
  const statMatch = text.match(/(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received.*?([\d.]+)%\s+packet loss/);
  const rttMatch = text.match(/(?:rtt|round-trip)\s+min\/avg\/max\/(?:mdev|stddev)\s*=\s*[\d.]+\/([\d.]+)\//);
  if (!statMatch) {
    return {
      ok: false,
      transmitted: fallbackCount,
      received: 0,
      loss_pct: 100,
      avg_rtt_ms: null
    };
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

function compactNodeStatus(st) {
  if (!st || st.ok !== true) {
    return { ok: false, error: st?.error || 'unreachable' };
  }
  return {
    ok: true,
    session_id: st.session_id ?? null,
    generation: st.generation ?? 0,
    tick: st.tick ?? 0,
    epoch_a: st.epoch_a ?? 0,
    epoch_b: st.epoch_b ?? 0,
    layer_b_alg: st.layer_b_alg ?? null,
    has_active_psk: Boolean(st.has_active_psk),
    psk_fingerprint: st.psk_fingerprint ?? null,
    rotations_ok: st.rotations_ok ?? 0,
    rotations_failed: st.rotations_failed ?? 0,
    resyncs_ok: st.resyncs_ok ?? 0,
    resyncs_failed: st.resyncs_failed ?? 0,
    desyncs_detected: st.desyncs_detected ?? 0,
    decoys_ok: st.decoys_ok ?? 0,
    rate_limited_count: st.rate_limited_count ?? 0,
    tls_mtls: Boolean(st.tls_mtls),
    started_at: st.started_at ?? null,
    last_rotation_at: st.last_rotation_at ?? null,
    last_layer: st.last_layer ?? null,
    last_alg_suite: st.last_alg_suite ?? null,
    last_error: st.last_error ?? null,
    state_loaded: Boolean(st.state_loaded)
  };
}

function checkNodeStale(node, prefix, alerts, maxStaleSec, nowMs) {
  const refTs = node.last_rotation_at || node.started_at || null;
  if (!refTs) return;
  const parsed = Date.parse(refTs);
  if (!Number.isFinite(parsed) || nowMs - parsed > maxStaleSec * 1000) {
    alerts.push(`${prefix}_STALE_ROTATION`);
  }
}

/**
 * Evaluates a single monitor sample from local/peer status objects, optional ping probe,
 * and optional systemd memory reading. Pure function for unit testing.
 */
export function evaluateSample({
  local,
  peer,
  ping = null,
  memoryBytes = null,
  maxStaleSec = 300,
  nowMs = Date.now()
}) {
  const alerts = [];

  if (!local || local.ok !== true) {
    alerts.push('LOCAL_UNREACHABLE');
  } else {
    if (!local.has_active_psk) alerts.push('LOCAL_NO_ACTIVE_PSK');
    if ((local.rotations_failed || 0) > 0) alerts.push('LOCAL_ROTATIONS_FAILED');
    if ((local.resyncs_failed || 0) > 0) alerts.push('LOCAL_RESYNCS_FAILED');
    if (local.last_error) alerts.push('LOCAL_LAST_ERROR');
    checkNodeStale(local, 'LOCAL', alerts, maxStaleSec, nowMs);
  }

  if (!peer || peer.ok !== true) {
    alerts.push('PEER_UNREACHABLE');
  } else {
    if (!peer.has_active_psk) alerts.push('PEER_NO_ACTIVE_PSK');
    if ((peer.rotations_failed || 0) > 0) alerts.push('PEER_ROTATIONS_FAILED');
    if ((peer.resyncs_failed || 0) > 0) alerts.push('PEER_RESYNCS_FAILED');
    if (peer.last_error) alerts.push('PEER_LAST_ERROR');
    checkNodeStale(peer, 'PEER', alerts, maxStaleSec, nowMs);
  }

  if (local?.ok === true && peer?.ok === true) {
    if ((local.session_id ?? null) !== (peer.session_id ?? null)) alerts.push('SESSION_MISMATCH');
    if ((local.generation ?? 0) !== (peer.generation ?? 0)) alerts.push('GEN_MISMATCH');
    if ((local.tick ?? 0) !== (peer.tick ?? 0)) alerts.push('TICK_MISMATCH');
    if ((local.psk_fingerprint ?? null) !== (peer.psk_fingerprint ?? null)) alerts.push('PSK_MISMATCH');
    if ((local.layer_b_alg ?? null) !== (peer.layer_b_alg ?? null)) alerts.push('LAYER_B_MISMATCH');
  }

  if (ping && (!ping.ok || (ping.loss_pct ?? 100) > 0)) {
    alerts.push('PING_LOSS');
  }

  return {
    ts: new Date(nowMs).toISOString(),
    ok: alerts.length === 0,
    alerts,
    local: compactNodeStatus(local),
    peer: compactNodeStatus(peer),
    ping,
    memory_bytes: memoryBytes
  };
}

/**
 * Renders Prometheus textfile exposition metrics for a monitor sample.
 */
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
    `qweave_alerts_count ${sample.alerts.length}`
  ];

  if (l.ok) {
    lines.push(
      '# HELP qweave_generation Current local ratchet generation.',
      '# TYPE qweave_generation gauge',
      `qweave_generation ${l.generation}`,
      '# HELP qweave_tick Current local ratchet tick.',
      '# TYPE qweave_tick gauge',
      `qweave_tick ${l.tick}`,
      '# HELP qweave_epoch_a Current local Layer A epoch.',
      '# TYPE qweave_epoch_a gauge',
      `qweave_epoch_a ${l.epoch_a}`,
      '# HELP qweave_epoch_b Current local Layer B epoch.',
      '# TYPE qweave_epoch_b gauge',
      `qweave_epoch_b ${l.epoch_b}`,
      '# HELP qweave_rotations_ok Local completed rotations since start.',
      '# TYPE qweave_rotations_ok counter',
      `qweave_rotations_ok ${l.rotations_ok}`,
      '# HELP qweave_rotations_failed Local failed rotations since start.',
      '# TYPE qweave_rotations_failed counter',
      `qweave_rotations_failed ${l.rotations_failed}`,
      '# HELP qweave_resyncs_ok Local completed resyncs since start.',
      '# TYPE qweave_resyncs_ok counter',
      `qweave_resyncs_ok ${l.resyncs_ok}`,
      '# HELP qweave_resyncs_failed Local failed resyncs since start.',
      '# TYPE qweave_resyncs_failed counter',
      `qweave_resyncs_failed ${l.resyncs_failed}`,
      '# HELP qweave_desyncs_detected Local desync events detected since start.',
      '# TYPE qweave_desyncs_detected counter',
      `qweave_desyncs_detected ${l.desyncs_detected}`,
      '# HELP qweave_decoys_ok Local decoy frames exchanged since start.',
      '# TYPE qweave_decoys_ok counter',
      `qweave_decoys_ok ${l.decoys_ok}`,
      '# HELP qweave_rate_limited_total Requests rejected by rate limiter.',
      '# TYPE qweave_rate_limited_total counter',
      `qweave_rate_limited_total ${l.rate_limited_count}`
    );
  }
  if (sample.ping) {
    lines.push(
      '# HELP qweave_ping_loss_pct ICMP packet loss percent across tunnel.',
      '# TYPE qweave_ping_loss_pct gauge',
      `qweave_ping_loss_pct ${sample.ping.loss_pct}`
    );
    if (sample.ping.avg_rtt_ms !== null && Number.isFinite(sample.ping.avg_rtt_ms)) {
      lines.push(
        '# HELP qweave_ping_rtt_ms Average ICMP RTT in milliseconds.',
        '# TYPE qweave_ping_rtt_ms gauge',
        `qweave_ping_rtt_ms ${sample.ping.avg_rtt_ms}`
      );
    }
  }
  if (sample.memory_bytes !== null && Number.isFinite(sample.memory_bytes)) {
    lines.push(
      '# HELP qweave_daemon_memory_bytes Local Q Weave daemon memory usage in bytes.',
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

/**
 * Aggregates a monitor NDJSON log (plus optional alerts and continuous ping logs)
 * into a concise soak report object.
 */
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

  const localUrl = opts.local;
  const peerUrl = opts.peer;
  if (!localUrl || !peerUrl || localUrl === true || peerUrl === true) {
    console.error('Usage: qweave-monitor --local <status-url> --peer <status-url> [--tls-cert <p> --tls-key <p> --tls-ca <p> --tls-peer-fp <sha256>] [--ping-host <host>] [--log <path>] [--alerts-log <path>] [--metrics-out <path>] [--max-stale-sec 300] [--exit-on-alert]');
    console.error('   or: qweave-monitor --summary <monitor.ndjson> [--alerts-log <alerts.ndjson>] [--ping-log <ping.log>]');
    process.exit(1);
  }

  const tlsOpts = loadTlsOpts(opts);
  const maxStaleSec = Number(opts['max-stale-sec'] || 300);
  const pingCount = Number(opts['ping-count'] || 3);
  const serviceName = opts.service || 'qweave-vpn.service';

  let [local, peer] = await Promise.all([
    fetchStatus(localUrl, 4000, tlsOpts),
    fetchStatus(peerUrl, 4000, tlsOpts)
  ]);
  // 500ms race guard: re-fetch once if a transient rotation commit was mid-flight
  if (
    local?.ok === true && peer?.ok === true &&
    (local.tick !== peer.tick || local.generation !== peer.generation || local.psk_fingerprint !== peer.psk_fingerprint)
  ) {
    await new Promise((r) => setTimeout(r, 500));
    [local, peer] = await Promise.all([
      fetchStatus(localUrl, 4000, tlsOpts),
      fetchStatus(peerUrl, 4000, tlsOpts)
    ]);
  }

  const ping = opts['ping-host'] ? runPingProbe(opts['ping-host'], pingCount) : null;
  const memoryBytes = readSystemdMemoryBytes(serviceName);
  const sample = evaluateSample({ local, peer, ping, memoryBytes, maxStaleSec });

  appendLine(opts.log, sample);
  if (sample.alerts.length > 0 && opts['alerts-log']) {
    appendLine(opts['alerts-log'], sample);
  }
  if (opts['metrics-out']) {
    writeFileAtomic(opts['metrics-out'], formatPrometheusMetrics(sample));
  }

  console.log(JSON.stringify(sample));
  if (opts['exit-on-alert'] && sample.alerts.length > 0) {
    process.exit(2);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`[qweave-monitor] fatal: ${err?.message || err}`);
    process.exit(1);
  });
}
