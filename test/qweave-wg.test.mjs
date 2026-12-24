'use strict';

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(__dirname, '..', 'bin', 'qweave-wg.mjs');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function genSelfSignedEcCert(dir, name, cn) {
  const keyPath = path.join(dir, `${name}.key`);
  const certPath = path.join(dir, `${name}.crt`);
  const cnfPath = path.join(dir, `${name}.cnf`);
  fs.writeFileSync(cnfPath, [
    '[req]',
    'distinguished_name = dn',
    'x509_extensions = ext',
    'prompt = no',
    '[dn]',
    `CN = ${cn}`,
    '[ext]',
    'basicConstraints = critical,CA:TRUE',
    'keyUsage = critical,digitalSignature,keyCertSign',
    'extendedKeyUsage = serverAuth,clientAuth',
    'subjectAltName = IP:127.0.0.1'
  ].join('\n'));
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384',
    '-nodes', '-days', '2', '-keyout', keyPath, '-out', certPath, '-config', cnfPath
  ], { stdio: 'ignore' });
  fs.chmodSync(keyPath, 0o600);
  const fp = execFileSync('openssl', ['x509', '-noout', '-fingerprint', '-sha256', '-in', certPath], { encoding: 'utf8' })
    .trim().replace(/^.*=/, '');
  return { keyPath, certPath, fp };
}

function unixReq(socketPath, reqPath, method = 'GET', bodyObj = null) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj ? Buffer.from(JSON.stringify(bodyObj), 'utf8') : null;
    const req = http.request({
      socketPath,
      path: reqPath,
      method,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status: res.statusCode, text, data: JSON.parse(text) });
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function mtlsReq(port, reqPath, method, bodyObj, { cert, key, ca, rejectUnauthorized = true } = {}) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj ? Buffer.from(JSON.stringify(bodyObj), 'utf8') : null;
    const req = https.request({
      hostname: '127.0.0.1',
      port,
      path: reqPath,
      method,
      minVersion: 'TLSv1.3',
      cert,
      key,
      ca,
      rejectUnauthorized,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status: res.statusCode, bytes: Buffer.byteLength(text), text });
      });
    });
    req.setTimeout(4000, () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function waitForSocket(socketPath, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(socketPath)) {
      try {
        const r = await unixReq(socketPath, '/qweave/v1/status');
        if (r.status === 200 && r.data?.ok) return r.data;
      } catch {}
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for daemon socket ${socketPath}`);
}

function spawnDaemon(cfgPath) {
  const child = spawn(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, 'run', '--config', cfgPath], {
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let logs = '';
  child.stdout.on('data', (d) => { logs += d.toString(); });
  child.stderr.on('data', (d) => { logs += d.toString(); });
  child.getLogs = () => logs;
  return child;
}

async function stopDaemon(child) {
  if (!child || child.exitCode !== null) return;
  await new Promise((resolve) => {
    const t = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      resolve();
    }, 5000);
    child.once('exit', () => {
      clearTimeout(t);
      resolve();
    });
    child.kill('SIGTERM');
  });
}

test('qweave-wg end-to-end: TLS 1.3 mTLS, monitor cert 403/200, uniform /frame, DESYNC 3-msg resync, 429, and QWEAVE_STATE_V2 restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qweave-e2e-'));
  fs.chmodSync(tmpDir, 0o700);
  const stateDirA = path.join(tmpDir, 'state-a');
  const stateDirB = path.join(tmpDir, 'state-b');
  fs.mkdirSync(stateDirA, { mode: 0o700 });
  fs.mkdirSync(stateDirB, { mode: 0o700 });

  let procA = null;
  let procB = null;
  try {
    // 1. Init node identity + PQ bootstrap keys
    const secA = path.join(tmpDir, 'a.secret.json');
    const pubA = path.join(tmpDir, 'a.pub.json');
    const secB = path.join(tmpDir, 'b.secret.json');
    const pubB = path.join(tmpDir, 'b.pub.json');
    execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, 'init', '--out', secA, '--pub', pubA, '--signer', 'node:e2e-a'], { stdio: 'pipe' });
    execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, 'init', '--out', secB, '--pub', pubB, '--signer', 'node:e2e-b'], { stdio: 'pipe' });

    // 2. Generate EC P-384 TLS 1.3 mTLS certs for peer A, peer B, monitor, and rogue
    const tlsA = genSelfSignedEcCert(tmpDir, 'peer-a', 'qweave-e2e-a');
    const tlsB = genSelfSignedEcCert(tmpDir, 'peer-b', 'qweave-e2e-b');
    const tlsMon = genSelfSignedEcCert(tmpDir, 'monitor', 'qweave-e2e-mon');
    const tlsRogue = genSelfSignedEcCert(tmpDir, 'rogue', 'qweave-e2e-rogue');

    const portA = await getFreePort();
    const portB = await getFreePort();
    const sockA = path.join(tmpDir, 'a.sock');
    const sockB = path.join(tmpDir, 'b.sock');
    const stateA = path.join(stateDirA, 'ratchet-state.enc.json');
    const stateB = path.join(stateDirB, 'ratchet-state.enc.json');
    const rootB64 = crypto.randomBytes(48).toString('base64');

    const cfgAPath = path.join(tmpDir, 'a.json');
    const cfgBPath = path.join(tmpDir, 'b.json');
    fs.writeFileSync(cfgAPath, JSON.stringify({
      session_id: 'sess-e2e-v3',
      role: 'initiator',
      dry_run: true,
      listen_host: '127.0.0.1',
      listen_port: portA,
      peer_url: `https://127.0.0.1:${portB}`,
      admin_socket_path: sockA,
      secret_path: secA,
      peer_public_path: pubB,
      state_path: stateA,
      root_secret_b64: rootB64,
      response_floor_ms: 0,
      mean_event_sec: 120,
      min_event_sec: 120,
      max_event_sec: 120,
      tls: {
        key_path: tlsA.keyPath,
        cert_path: tlsA.certPath,
        peer_cert_path: tlsB.certPath,
        peer_fingerprint256: tlsB.fp
      }
    }), { mode: 0o600 });

    fs.writeFileSync(cfgBPath, JSON.stringify({
      session_id: 'sess-e2e-v3',
      role: 'responder',
      dry_run: true,
      listen_host: '127.0.0.1',
      listen_port: portB,
      peer_url: `https://127.0.0.1:${portA}`,
      admin_socket_path: sockB,
      secret_path: secB,
      peer_public_path: pubA,
      state_path: stateB,
      root_secret_b64: rootB64,
      response_floor_ms: 0,
      rate_limit_burst: 5,
      rate_limit_refill_per_sec: 0.2,
      tls: {
        key_path: tlsB.keyPath,
        cert_path: tlsB.certPath,
        peer_cert_path: tlsA.certPath,
        peer_fingerprint256: tlsA.fp,
        monitor_cert_path: tlsMon.certPath,
        monitor_fingerprint256: tlsMon.fp
      }
    }), { mode: 0o600 });

    procB = spawnDaemon(cfgBPath);
    await waitForSocket(sockB);
    procA = spawnDaemon(cfgAPath);
    await waitForSocket(sockA);

    // Wait for initial boot tick (tick >= 1)
    let stA = null;
    const bootDeadline = Date.now() + 8000;
    while (Date.now() < bootDeadline) {
      stA = (await unixReq(sockA, '/qweave/v1/status')).data;
      if (stA.tick >= 1) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.ok(stA.tick >= 1, `Initiator failed to sync initial tick: ${procA.getLogs()}\n${procB.getLogs()}`);

    // Trigger Layer B rotation via Unix socket admin API
    const rotB = await unixReq(sockA, '/qweave/v1/rotate', 'POST', { layer: 'B' });
    assert.equal(rotB.status, 200);
    assert.equal(rotB.data.ok, true);
    assert.equal(rotB.data.frame_bytes, 20480);

    const stB = (await unixReq(sockB, '/qweave/v1/status')).data;
    assert.equal(stB.tick, rotB.data.tick);
    assert.equal(stB.psk_fingerprint, (await unixReq(sockA, '/qweave/v1/status')).data.psk_fingerprint);

    // Verify QWEAVE_STATE_V2 envelope persisted on disk
    const envOnDisk = JSON.parse(fs.readFileSync(stateB, 'utf8'));
    assert.equal(envOnDisk.type, 'QWEAVE_STATE_V2');

    // Verify unauthenticated / rogue TLS clients rejected
    await assert.rejects(() => mtlsReq(portB, '/qweave/v1/status', 'GET', null, {
      ca: [fs.readFileSync(tlsB.certPath)],
      rejectUnauthorized: true
    }));
    await assert.rejects(() => mtlsReq(portB, '/qweave/v1/status', 'GET', null, {
      cert: fs.readFileSync(tlsRogue.certPath),
      key: fs.readFileSync(tlsRogue.keyPath),
      ca: [fs.readFileSync(tlsB.certPath)],
      rejectUnauthorized: true
    }));

    // Verify monitor cert gets 200 (padded >= 2048 B) on /status and 403 on POST /frame
    const monOpts = {
      cert: fs.readFileSync(tlsMon.certPath),
      key: fs.readFileSync(tlsMon.keyPath),
      ca: [fs.readFileSync(tlsB.certPath)]
    };
    const monStatus = await mtlsReq(portB, '/qweave/v1/status', 'GET', null, monOpts);
    assert.equal(monStatus.status, 200);
    assert.ok(monStatus.bytes >= 2048, `Expected padded >= 2048 B status, got ${monStatus.bytes}`);
    const monParsed = JSON.parse(monStatus.text);
    assert.equal(monParsed.layer_b_alg, undefined, 'Redacted peer /status must omit layer_b_alg');

    const monFrame = await mtlsReq(portB, '/qweave/v1/frame', 'POST', { frame: {} }, monOpts);
    assert.equal(monFrame.status, 403);

    // Verify rate-limit 429 kicks in after burst=5 on responder
    let got429 = false;
    for (let i = 0; i < 8; i++) {
      const r = await mtlsReq(portB, '/qweave/v1/status', 'GET', null, monOpts);
      if (r.status === 429) {
        got429 = true;
        break;
      }
    }
    assert.equal(got429, true, 'Expected 429 rate limit response after burst exceeded');

    // Verify forced DESYNC (state wipe on B) heals via framed 3-msg PQ resync
    await stopDaemon(procB);
    fs.unlinkSync(stateB);
    procB = spawnDaemon(cfgBPath);
    await waitForSocket(sockB);
    const wipedStB = (await unixReq(sockB, '/qweave/v1/status')).data;
    assert.equal(wipedStB.tick, 0);
    assert.equal(wipedStB.generation, 0);

    const heal = await unixReq(sockA, '/qweave/v1/rotate', 'POST', { layer: 'A' });
    assert.equal(heal.status, 200);
    assert.equal(heal.data.resynced, true);
    assert.equal(heal.data.generation, 1);
    assert.equal(heal.data.tick, 1);
    assert.equal(heal.data.frame_bytes, 20480);

    const healedStA = (await unixReq(sockA, '/qweave/v1/status')).data;
    const healedStB = (await unixReq(sockB, '/qweave/v1/status')).data;
    assert.equal(healedStA.generation, 1);
    assert.equal(healedStB.generation, 1);
    assert.equal(healedStA.psk_fingerprint, healedStB.psk_fingerprint);

    // Verify QWEAVE_STATE_V2 restore across SIGTERM on B
    await stopDaemon(procB);
    procB = spawnDaemon(cfgBPath);
    const restoredB = await waitForSocket(sockB);
    assert.equal(restoredB.state_loaded, true);
    assert.equal(restoredB.generation, 1);
    assert.equal(restoredB.tick, 1);
    assert.equal(restoredB.psk_fingerprint, healedStA.psk_fingerprint);
  } finally {
    await stopDaemon(procA);
    await stopDaemon(procB);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
