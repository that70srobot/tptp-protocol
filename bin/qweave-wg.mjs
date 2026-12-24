#!/usr/bin/env node
'use strict';

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { generateNodeKeyPair, publicKeyDescriptor } from '../src/crypto.mjs';
import { QWeave, DEFAULT_WIRE_FRAME_BYTES } from '../src/ratchet.mjs';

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

function handleInit(opts) {
  const outPath = opts.out;
  const pubPath = opts.pub;
  const signer = opts.signer || 'node:qweave-01';
  if (!outPath || !pubPath) {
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

  fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  fs.mkdirSync(path.dirname(path.resolve(pubPath)), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(secretBundle, null, 2), { mode: 0o600 });
  fs.writeFileSync(pubPath, JSON.stringify(publicBundle, null, 2), { mode: 0o644 });
  console.log(JSON.stringify({
    ok: true,
    signer: identity.signer,
    key_id: identity.key_id,
    layer_b_suites: Object.keys(bMapPub)
  }, null, 2));
}

function applyWireGuardPsk(cfg, pskBase64) {
  if (cfg.dry_run) return;
  const pskDir = cfg.psk_dir || (fs.existsSync('/etc/wireguard') ? '/etc/wireguard' : os.tmpdir());
  const tmpFile = path.join(pskDir, `.qweave-psk-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
  const fd = fs.openSync(tmpFile, 'wx', 0o600);
  try {
    fs.writeSync(fd, `${pskBase64}\n`);
    fs.closeSync(fd);
    execFileSync('wg', [
      'set',
      cfg.wg_interface,
      'peer',
      cfg.wg_peer_pubkey,
      'preshared-key',
      tmpFile
    ], { stdio: ['ignore', 'ignore', 'pipe'] });
  } finally {
    try {
      fs.writeFileSync(tmpFile, Buffer.alloc(64, 0));
    } catch {}
    try {
      fs.unlinkSync(tmpFile);
    } catch {}
  }
}

function saveStateAtomic(statePath, ratchet) {
  if (!statePath) return;
  const dir = path.dirname(path.resolve(statePath));
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const env = ratchet.exportSealedState();
  const data = Buffer.from(JSON.stringify(env, null, 2), 'utf8');
  const tmpFile = `${statePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const fd = fs.openSync(tmpFile, 'wx', 0o600);
  try {
    fs.writeSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fs.renameSync(tmpFile, statePath);
  } catch (err) {
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(tmpFile); } catch {}
    throw err;
  }
}

function readJsonBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Body exceeds 64 KB limit.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const txt = Buffer.concat(chunks).toString('utf8').trim();
        resolve(txt ? JSON.parse(txt) : {});
      } catch (err) {
        reject(new Error(`Malformed JSON: ${err.message}`));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

async function handleRun(opts) {
  const cfgPath = opts.config;
  if (!cfgPath) {
    console.error('Usage: qweave-wg run --config <daemon.json>');
    process.exit(1);
  }
  const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  const secret = JSON.parse(fs.readFileSync(cfg.secret_path, 'utf8'));
  const peerPub = JSON.parse(fs.readFileSync(cfg.peer_public_path, 'utf8'));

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
    initialRootSecret: cfg.root_secret_b64 ? Buffer.from(cfg.root_secret_b64, 'base64') : null
  });

  const statePath = cfg.state_path === false
    ? null
    : (cfg.state_path || path.join(path.dirname(path.resolve(cfgPath)), 'ratchet-state.enc.json'));

  const frameBytes = Number(cfg.frame_bytes || DEFAULT_WIRE_FRAME_BYTES);
  const stats = {
    role: cfg.role || 'responder',
    rotations_ok: 0,
    rotations_failed: 0,
    resyncs_ok: 0,
    resyncs_failed: 0,
    desyncs_detected: 0,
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
    try {
      const env = JSON.parse(fs.readFileSync(statePath, 'utf8'));
      ratchet.importSealedState(env);
      stats.state_loaded = true;
      console.log(`[Q Weave] restored encrypted state gen=${ratchet.generation} tick=${ratchet.tick} (${ratchet.epochA},${ratchet.epochB})`);
      const restoredPsk = ratchet.getWireGuardPskBase64();
      if (restoredPsk) {
        applyWireGuardPsk(cfg, restoredPsk);
        console.log('[Q Weave] re-applied persisted PSK to WireGuard interface');
      }
    } catch (err) {
      const corruptPath = `${statePath}.corrupt.${Date.now()}`;
      try { fs.renameSync(statePath, corruptPath); } catch {}
      console.warn(`[Q Weave] failed to restore state (${err?.message || err}); quarantined to ${corruptPath} and starting at gen=0 tick=0`);
    }
  }

  let busy = Promise.resolve();
  function runExclusive(fn) {
    const next = busy.then(fn, fn);
    busy = next.catch(() => {});
    return next;
  }

  // Must be called ONLY while already holding the runExclusive lock to avoid deadlock.
  async function _doResync(minGenHint = null) {
    let minGen = minGenHint;
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const initMsg = ratchet.proposeResync({ minGeneration: minGen });
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 8000);
        let resp;
        try {
          resp = await fetch(`${cfg.peer_url.replace(/\/$/, '')}/qweave/v1/resync`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(initMsg),
            signal: ctrl.signal
          });
        } finally {
          clearTimeout(timer);
        }
        const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
        if (resp.status === 409 && data.code === 'STALE_GENERATION' && attempt === 1) {
          ratchet.abortPendingResync();
          minGen = Math.max(ratchet.generation + 1, Number(data.min_generation) || 1);
          console.log(`[Q Weave] resync generation bumped to >=${minGen} per peer`);
          continue;
        }
        if (!resp.ok || !data.ok || !data.ack) {
          throw new Error(data.error || `Peer rejected resync (HTTP ${resp.status})`);
        }
        const fin = ratchet.finalizeResync(data.ack, {
          onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, pskB64)
        });
        saveStateAtomic(statePath, ratchet);
        const nowIso = new Date().toISOString();
        stats.resyncs_ok += 1;
        stats.last_resync_at = nowIso;
        stats.last_rotation_at = nowIso;
        stats.last_layer = 'RESYNC';
        stats.last_alg_suite = fin.algSuite;
        stats.last_error = null;
        console.log(`[Q Weave] RESYNC committed gen=${fin.generation} tick=${fin.tick} (${fin.epochA},${fin.epochB}) suite=${fin.algSuite}`);
        return fin;
      } catch (err) {
        ratchet.abortPendingResync();
        if (attempt === 2 || !err) {
          stats.resyncs_failed += 1;
          stats.last_error = err?.message || String(err);
          throw err;
        }
        stats.resyncs_failed += 1;
        stats.last_error = err?.message || String(err);
        throw err;
      }
    }
    throw new Error('Resync failed after retry.');
  }

  async function initiateResync(minGenHint = null) {
    return runExclusive(async () => {
      try {
        const fin = await _doResync(minGenHint);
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
        return { ok: false, error: err?.message || String(err) };
      }
    });
  }

  async function initiateRotation(layer, algSuite = null) {
    return runExclusive(async () => {
      try {
        const propFrame = ratchet.proposeSealed(layer, { algSuite, frameBytes });
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 8000);
        let resp;
        try {
          resp = await fetch(`${cfg.peer_url.replace(/\/$/, '')}/qweave/v1/propose`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(propFrame),
            signal: ctrl.signal
          });
        } finally {
          clearTimeout(timer);
        }
        const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
        if (resp.status === 409 && data.code === 'DESYNC') {
          console.log(`[Q Weave] peer desync detected (local gen=${ratchet.generation} tick=${ratchet.tick}, peer gen=${data.peer_generation} tick=${data.peer_tick}) — initiating authenticated PQ resync`);
          ratchet.abortPendingProposal();
          stats.desyncs_detected += 1;
          const r = await _doResync(Math.max(ratchet.generation, Number(data.peer_generation) || 0) + 1);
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
        if (!resp.ok || !data.ok || !data.ack_frame) {
          throw new Error(data.error || `Peer rejected proposal (HTTP ${resp.status})`);
        }
        const fin = ratchet.finalizeSealed(data.ack_frame, {
          onBeforeCommit: (pskB64) => applyWireGuardPsk(cfg, pskB64)
        });
        saveStateAtomic(statePath, ratchet);
        stats.rotations_ok += 1;
        stats.last_rotation_at = new Date().toISOString();
        stats.last_layer = layer;
        stats.last_alg_suite = fin.algSuite;
        stats.last_error = null;
        console.log(`[Q Weave] gen=${ratchet.generation} tick=${fin.tick} (${fin.epochA},${fin.epochB}) layer=${layer} suite=${fin.algSuite} frame=${frameBytes}B`);
        return { ok: true, generation: ratchet.generation, tick: fin.tick, epoch_a: fin.epochA, epoch_b: fin.epochB, layer, alg_suite: fin.algSuite, frame_bytes: frameBytes };
      } catch (err) {
        ratchet.abortPendingProposal();
        stats.rotations_failed += 1;
        stats.last_error = err?.message || String(err);
        console.error(`[Q Weave] rotation failed (layer=${layer}): ${stats.last_error}`);
        return { ok: false, error: stats.last_error };
      }
    });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlPath = (req.url || '/').split('?')[0];
      if (req.method === 'GET' && urlPath === '/qweave/v1/status') {
        sendJson(res, 200, {
          ok: true,
          ...ratchet.getStateSnapshot(),
          ...stats
        });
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
          sendJson(res, 200, {
            ok: true,
            generation: ratchet.generation,
            tick: result.tick,
            ack_frame: result.ackFrame
          });
        } catch (err) {
          const msg = err?.message || String(err);
          if (/RATCHET_FRAME authentication FAILED|Out-of-sequence tuple/.test(msg)) {
            stats.desyncs_detected += 1;
            stats.last_error = msg;
            console.warn(`[Q Weave] desync reported to peer: ${msg}`);
            sendJson(res, 409, {
              ok: false,
              code: 'DESYNC',
              error: msg,
              peer_generation: ratchet.generation,
              peer_tick: ratchet.tick,
              peer_epoch_a: ratchet.epochA,
              peer_epoch_b: ratchet.epochB
            });
            return;
          }
          throw err;
        }
        return;
      }
      if (req.method === 'POST' && urlPath === '/qweave/v1/resync') {
        const body = await readJsonBody(req);
        if (cfg.role === 'initiator' && body?.type !== 'RATCHET_RESYNC_INIT') {
          const out = await initiateResync(Number.isInteger(body?.min_generation) ? body.min_generation : null);
          sendJson(res, out.ok ? 200 : 502, out);
          return;
        }
        try {
          const accepted = await runExclusive(async () => {
            const resObj = ratchet.acceptResync(body, {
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
            console.log(`[Q Weave] accepted RESYNC gen=${resObj.generation} tick=${resObj.tick} (${resObj.epochA},${resObj.epochB}) suite=${resObj.algSuite}`);
            return resObj;
          });
          sendJson(res, 200, {
            ok: true,
            generation: accepted.generation,
            tick: accepted.tick,
            ack: accepted.ack
          });
        } catch (err) {
          if (err?.code === 'STALE_GENERATION') {
            sendJson(res, 409, {
              ok: false,
              code: 'STALE_GENERATION',
              min_generation: err.minGeneration,
              error: err.message
            });
            return;
          }
          stats.resyncs_failed += 1;
          throw err;
        }
        return;
      }
      if (req.method === 'POST' && urlPath === '/qweave/v1/rotate' && cfg.role === 'initiator') {
        const body = await readJsonBody(req);
        const layer = body.layer === 'B' ? 'B' : 'A';
        const algSuite = typeof body.alg_suite === 'string' && body.alg_suite.trim() ? body.alg_suite.trim() : null;
        const out = await initiateRotation(layer, algSuite);
        sendJson(res, out.ok ? 200 : 502, out);
        return;
      }
      sendJson(res, 404, { ok: false, error: 'Not found.' });
    } catch (err) {
      stats.rotations_failed += 1;
      stats.last_error = err?.message || String(err);
      console.error(`[Q Weave] request error: ${stats.last_error}`);
      sendJson(res, 400, { ok: false, error: stats.last_error });
    }
  });

  const listenHost = cfg.listen_host || 'localhost';
  const listenPort = Number(cfg.listen_port || 9443);

  await new Promise((resolve) => server.listen(listenPort, listenHost, resolve));
  console.log(`[Q Weave] ${secret.signer} (${stats.role}) listening on interface ${cfg.wg_interface} (frame=${frameBytes}B)`);

  let timerA = null;
  let timerB = null;
  let stopped = false;

  const stopAll = () => {
    stopped = true;
    if (timerA) clearInterval(timerA);
    if (timerB) clearTimeout(timerB);
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', stopAll);
  process.on('SIGINT', stopAll);

  if (cfg.role === 'initiator') {
    const aSec = Math.max(10, Number(cfg.layer_a_period_sec || 120));
    const bMin = Math.max(15, Number(cfg.layer_b_min_sec || 210));
    const bMax = Math.max(bMin, Number(cfg.layer_b_max_sec || 390));
    const bFirst = Math.max(10, Number(cfg.layer_b_first_offset_sec || 60));

    // Initial bootstrap rotation or startup alignment check
    (async () => {
      if (ratchet.tick > 0) {
        try {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 3000);
          try {
            const resp = await fetch(`${cfg.peer_url.replace(/\/$/, '')}/qweave/v1/status`, { signal: ctrl.signal });
            const peer = await resp.json().catch(() => null);
            if (resp.ok && peer?.ok && (peer.generation !== ratchet.generation || peer.tick !== ratchet.tick)) {
              console.log(`[Q Weave] startup drift detected (local gen=${ratchet.generation} tick=${ratchet.tick}, peer gen=${peer.generation} tick=${peer.tick}) — initiating resync`);
              await initiateResync(Math.max(ratchet.generation, Number(peer.generation) || 0) + 1);
            }
          } finally {
            clearTimeout(timer);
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
      timerA = setInterval(() => {
        if (!stopped) initiateRotation('A');
      }, aSec * 1000);
      const scheduleB = (delaySec) => {
        if (stopped) return;
        timerB = setTimeout(async () => {
          if (!stopped) await initiateRotation('B');
          const nextDelay = bMax > bMin ? crypto.randomInt(bMin, bMax + 1) : bMin;
          scheduleB(nextDelay);
        }, delaySec * 1000);
      };
      scheduleB(bFirst);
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
