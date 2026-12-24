'use strict';

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateNodeKeyPair, publicKeyDescriptor } from '../src/crypto.mjs';
import { QWeave, mlKem768Provider, mlKem1024Provider, hybridX25519MlKem1024Provider } from '../src/ratchet.mjs';
import {
  HQC_128_NAME,
  HQC_128_PUB_BYTES,
  HQC_128_CT_BYTES,
  HQC_WIRE_FRAME_BYTES,
  createHybridX25519Hqc128Provider,
  createDiverseLayerBPool
} from '../src/hqc.mjs';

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

function unixReq(sockPath, reqPath, method = 'GET', bodyObj = null) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj ? Buffer.from(JSON.stringify(bodyObj), 'utf8') : null;
    const req = http.request({
      socketPath: sockPath,
      path: reqPath,
      method,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}
    }, (res) => {
      const ch = [];
      res.on('data', (c) => ch.push(c));
      res.on('end', () => resolve({ status: res.statusCode, data: JSON.parse(Buffer.concat(ch).toString('utf8')) }));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function waitForStatus(sockPath, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(sockPath)) {
      try {
        const r = await unixReq(sockPath, '/qweave/v1/status');
        if (r.status === 200 && r.data?.ok) return r.data;
      } catch {}
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${sockPath}`);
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

test('X25519+HQC-128 provider: keygen, encap/decap round-trip, tamper implicit-reject, and canonical validation', async () => {
  const hqc = await createHybridX25519Hqc128Provider();
  try {
    assert.equal(hqc.name, HQC_128_NAME);
    const kp = hqc.keygen();
    assert.equal(kp.publicKey.length, 4 + 44 + HQC_128_PUB_BYTES);
    hqc.validatePublicKey(kp.publicKey);
    hqc.validateSecretKey(kp.secretKey);

    const enc = hqc.encapsulate(kp.publicKey);
    assert.equal(enc.cipherText.length, 4 + 44 + HQC_128_CT_BYTES);
    assert.equal(enc.sharedSecret.length, 32);

    const dec = hqc.decapsulate(enc.cipherText, kp.secretKey);
    assert.deepEqual(dec, enc.sharedSecret);

    // 1-bit ciphertext tamper fails closed (explicit rejection or different transcript-bound secret)
    const badCt = Buffer.from(enc.cipherText);
    badCt[badCt.length - 10] ^= 0x01;
    let decBad = null;
    try {
      decBad = hqc.decapsulate(badCt, kp.secretKey);
    } catch (err) {
      assert.match(err.message, /Decapsulation failed/);
    }
    if (decBad !== null) {
      assert.notDeepEqual(decBad, enc.sharedSecret);
    }

    // Canonical X25519 low-order point (u = 1) rejected
    const badX = Buffer.from(kp.publicKey);
    badX.fill(0, 16, 48);
    badX[16] = 1;
    assert.throws(() => hqc.validatePublicKey(badX), /low-order/);

    // Truncated HQC public key / secret key / ciphertext rejected
    assert.throws(() => hqc.validatePublicKey(kp.publicKey.subarray(0, 100)), /length/);
    assert.throws(() => hqc.validateSecretKey(Buffer.alloc(16)), /private key|DER|ASN|length|secret/i);
    assert.throws(() => hqc.decapsulate(enc.cipherText.subarray(0, 100), kp.secretKey), /length/);
  } finally {
    hqc.destroy();
  }
});

test('QWeave 4-suite diverse Layer B pool: all suites, 24KB uniform frames, QWEAVE_STATE_V2, and HQC resync', async () => {
  const diverse = await createDiverseLayerBPool();
  try {
    const idA = generateNodeKeyPair('node:div-a');
    const idB = generateNodeKeyPair('node:div-b');
    const bootA = QWeave.createBootstrapKeys({ layerBPool: diverse.pool });
    const bootB = QWeave.createBootstrapKeys({ layerBPool: diverse.pool });
    const root = crypto.randomBytes(48);
    const rMapA = Object.fromEntries(Object.entries(bootB.B_map).map(([k, v]) => [k, v.publicKey]));
    const rMapB = Object.fromEntries(Object.entries(bootA.B_map).map(([k, v]) => [k, v.publicKey]));

    const mk = (id, remote, boot, rMap, rA) => new QWeave({
      sessionId: 'sess-diverse-hqc',
      localIdentityKey: id,
      remotePublicKey: publicKeyDescriptor(remote),
      localBootstrapKeys: boot,
      remoteLayerAPub: rA,
      remoteLayerBPubMap: rMap,
      layerBPool: diverse.pool,
      initialRootSecret: root
    });

    const peerA = mk(idA, idB, bootA, rMapA, bootB.A.publicKey);
    const peerB = mk(idB, idA, bootB, rMapB, bootA.A.publicKey);

    assert.equal(peerA.getStateSnapshot().layer_b_allowlist.length, 4);
    const suites = [
      ['A', null],
      ['B', HQC_128_NAME],
      ['B', hybridX25519MlKem1024Provider.name],
      ['B', mlKem1024Provider.name],
      ['B', mlKem768Provider.name]
    ];

    let lastPsk = null;
    for (const [layer, suite] of suites) {
      const f = peerA.proposeSealed(layer, { algSuite: suite, frameBytes: HQC_WIRE_FRAME_BYTES });
      assert.equal(Buffer.from(f.ct_b64, 'base64').length, HQC_WIRE_FRAME_BYTES);
      const { ackFrame, pskBase64: rPsk, algSuite } = peerB.acceptSealed(f, { frameBytes: HQC_WIRE_FRAME_BYTES });
      assert.equal(Buffer.from(ackFrame.ct_b64, 'base64').length, HQC_WIRE_FRAME_BYTES);
      const fin = peerA.finalizeSealed(ackFrame, { frameBytes: HQC_WIRE_FRAME_BYTES });
      assert.equal(fin.pskBase64, rPsk);
      if (suite) assert.equal(algSuite, suite);
      assert.notEqual(rPsk, lastPsk);
      lastPsk = rPsk;
    }

    // QWEAVE_STATE_V2 round-trip with 4-suite pool including X25519+HQC-128
    const sealed = peerB.exportSealedState();
    assert.equal(sealed.type, 'QWEAVE_STATE_V2');
    const restoredB = mk(idB, idA, bootB, rMapB, bootA.A.publicKey);
    assert.equal(restoredB.importSealedState(sealed).tick, 5);
    assert.equal(restoredB.getWireGuardPskBase64(), lastPsk);

    // 3-message framed PQ resync selecting code-based X25519+HQC-128!
    const initMsg = peerA.proposeResync({ algSuite: HQC_128_NAME });
    const initFrame = peerA.sealResyncFrame(initMsg, { frameBytes: HQC_WIRE_FRAME_BYTES, dirTag: 'resync-init' });
    const { challenge } = restoredB.handleResyncInit(restoredB.openResyncFrame(initFrame, { frameBytes: HQC_WIRE_FRAME_BYTES, dirTag: 'resync-init' }));
    const chFrame = restoredB.sealResyncFrame(challenge, { frameBytes: HQC_WIRE_FRAME_BYTES, dirTag: 'resync-challenge' });
    const prep = peerA.prepareResyncComplete(peerA.openResyncFrame(chFrame, { frameBytes: HQC_WIRE_FRAME_BYTES, dirTag: 'resync-challenge' }));
    const compFrame = peerA.sealResyncFrame(prep.complete, { frameBytes: HQC_WIRE_FRAME_BYTES, dirTag: 'resync-complete' });
    const rFin = restoredB.completeResync(restoredB.openResyncFrame(compFrame, { frameBytes: HQC_WIRE_FRAME_BYTES, dirTag: 'resync-complete' }));
    const iFin = peerA.commitPreparedResync();
    assert.equal(iFin.pskBase64, rFin.pskBase64);
    assert.equal(iFin.algSuite, HQC_128_NAME);
    assert.equal(peerA.generation, 1);
    assert.equal(restoredB.generation, 1);
  } finally {
    diverse.destroy();
  }
});

test('qweave-wg e2e with --with-hqc: setup + live TLS 1.3 mTLS X25519+HQC-128 rotation + doctor', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qweave-hqc-e2e-'));
  fs.chmodSync(tmpDir, 0o700);
  const dirA = path.join(tmpDir, 'peer-a');
  const dirB = path.join(tmpDir, 'peer-b');
  const rootFile = path.join(tmpDir, 'shared.root');
  let procA = null;
  let procB = null;
  try {
    const portA = await getFreePort();
    const portB = await getFreePort();
    const sockA = path.join(tmpDir, 'a-admin.sock');
    const stSockA = path.join(tmpDir, 'a-status.sock');
    const sockB = path.join(tmpDir, 'b-admin.sock');
    const stSockB = path.join(tmpDir, 'b-status.sock');

    const runCli = (args) => JSON.parse(execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, ...args], { encoding: 'utf8' }));
    assert.equal(runCli(['setup', 'init', '--dir', dirA, '--signer', 'node:hqc-a', '--role', 'initiator', '--listen-host', '127.0.0.1', '--listen-port', String(portA), '--with-hqc']).hqc_enabled, true);
    assert.equal(runCli(['setup', 'init', '--dir', dirB, '--signer', 'node:hqc-b', '--role', 'responder', '--listen-host', '127.0.0.1', '--listen-port', String(portB), '--with-hqc']).hqc_enabled, true);

    assert.equal(runCli(['setup', 'pair', '--dir', dirA, '--peer-invite', path.join(dirB, 'invite.pub.json'), '--session-id', 'sess-hqc-e2e', '--generate-root-secret', rootFile, '--admin-socket', sockA, '--status-socket', stSockA, '--response-floor-ms', '0', '--mean-event-sec', '120', '--dry-run']).hqc_enabled, true);
    assert.equal(runCli(['setup', 'pair', '--dir', dirB, '--peer-invite', path.join(dirA, 'invite.pub.json'), '--session-id', 'sess-hqc-e2e', '--root-secret-file', rootFile, '--admin-socket', sockB, '--status-socket', stSockB, '--response-floor-ms', '0', '--dry-run']).hqc_enabled, true);

    procB = spawn(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, 'run', '--config', path.join(dirB, 'daemon.json')], { stdio: 'ignore' });
    await waitForStatus(stSockB);
    procA = spawn(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, 'run', '--config', path.join(dirA, 'daemon.json')], { stdio: 'ignore' });

    const deadline = Date.now() + 10000;
    let stA = null;
    while (Date.now() < deadline) {
      stA = await waitForStatus(stSockA, 2000);
      if (stA.tick >= 1) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.ok(stA.tick >= 1);

    const rot = await unixReq(sockA, '/qweave/v1/rotate', 'POST', { layer: 'B', alg_suite: HQC_128_NAME });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.ok, true);
    assert.equal(rot.data.alg_suite, HQC_128_NAME);
    assert.equal(rot.data.frame_bytes, HQC_WIRE_FRAME_BYTES);

    const doc = runCli(['setup', 'doctor', '--dir', dirA, '--live']);
    assert.equal(doc.ok, true);
    assert.ok(doc.checks.find((c) => c.name === 'frame_and_sockets')?.detail.includes('hqc=true'));
  } finally {
    await stopDaemon(procA);
    await stopDaemon(procB);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
