'use strict';

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateNodeKeyPair, publicKeyDescriptor } from '../src/crypto.mjs';
import { evaluateSample, formatPrometheusMetrics, summarizeLog } from '../bin/qweave-monitor.mjs';
import {
  QWeave,
  StaggeredPqRatchet,
  buildStaggeredSchedule,
  buildJitteredSchedule,
  DEFAULT_LAYER_B_POOL,
  DEFAULT_WIRE_FRAME_BYTES,
  mlKem768Provider,
  mlKem1024Provider,
  hybridX25519MlKem1024Provider
} from '../src/ratchet.mjs';

function makePeerPair(sessionId = 'sess-wg0-nodeA-nodeB', opts = {}) {
  const idA = generateNodeKeyPair('node:peer-a');
  const idB = generateNodeKeyPair('node:peer-b');
  const bootA = StaggeredPqRatchet.createBootstrapKeys(opts);
  const bootB = StaggeredPqRatchet.createBootstrapKeys(opts);
  const root = crypto.randomBytes(48);

  const remoteBMapForA = Object.fromEntries(Object.entries(bootB.B_map).map(([k, v]) => [k, v.publicKey]));
  const remoteBMapForB = Object.fromEntries(Object.entries(bootA.B_map).map(([k, v]) => [k, v.publicKey]));

  const peerA = new StaggeredPqRatchet({
    sessionId,
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idB),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootB.A.publicKey,
    remoteLayerBPub: bootB.B.publicKey,
    remoteLayerBPubMap: remoteBMapForA,
    initialRootSecret: root,
    ...opts
  });
  const peerB = new StaggeredPqRatchet({
    sessionId,
    localIdentityKey: idB,
    remotePublicKey: publicKeyDescriptor(idA),
    localBootstrapKeys: bootB,
    remoteLayerAPub: bootA.A.publicKey,
    remoteLayerBPub: bootA.B.publicKey,
    remoteLayerBPubMap: remoteBMapForB,
    initialRootSecret: root,
    ...opts
  });
  return { peerA, peerB, idA, idB };
}

function runTick(initiator, responder, layer) {
  const prop = initiator.proposeRotation(layer);
  const { ack, pskBase64: rPsk } = responder.acceptProposal(prop);
  const { pskBase64: iPsk } = initiator.finalizeAck(ack);
  assert.equal(iPsk, rPsk, `Peers diverged on layer ${layer} tick`);
  return { prop, ack, psk: iPsk };
}

test('buildStaggeredSchedule interleaves Layer A (120s/+0s) and Layer B (300s/+60s) perpetually', () => {
  const events = buildStaggeredSchedule({ durationSec: 600 });
  const expected = [
    { atSec: 0, layer: 'A' },
    { atSec: 60, layer: 'B' },
    { atSec: 120, layer: 'A' },
    { atSec: 240, layer: 'A' },
    { atSec: 360, layer: 'A' },
    { atSec: 360, layer: 'B' },
    { atSec: 480, layer: 'A' },
    { atSec: 600, layer: 'A' }
  ];
  assert.deepEqual(events, expected);
});

test('6-tick staggered lockstep handshake yields identical unique 256-bit WireGuard PSKs', () => {
  const { peerA, peerB } = makePeerPair();
  const seen = new Set();
  const sequence = [
    [peerA, peerB, 'A'],
    [peerB, peerA, 'B'],
    [peerA, peerB, 'A'],
    [peerB, peerA, 'A'],
    [peerA, peerB, 'B'],
    [peerB, peerA, 'A']
  ];

  for (const [init, resp, layer] of sequence) {
    const { psk } = runTick(init, resp, layer);
    assert.equal(Buffer.from(psk, 'base64').length, 32, 'WireGuard PSK must be exactly 256 bits');
    assert.equal(psk.length, 44, 'Base64 32-byte PSK must be 44 chars');
    assert.equal(seen.has(psk), false, 'Every tick must yield a fresh unique PSK');
    seen.add(psk);
  }

  assert.equal(peerA.epochA, 4);
  assert.equal(peerA.epochB, 2);
  assert.equal(peerA.tick, 6);
  assert.equal(peerA.getWireGuardPskBase64(), peerB.getWireGuardPskBase64());
  assert.equal(peerA.getStateSnapshot().layer_a_alg, mlKem768Provider.name);
  assert.equal(peerA.getStateSnapshot().layer_b_alg, hybridX25519MlKem1024Provider.name);
  assert.equal(peerA.getStateSnapshot().protocol_name, 'Q Weave');
  assert.equal(QWeave, StaggeredPqRatchet);
});

test('forward secrecy: chain state advances irreversibly and old secrets differ from new state', () => {
  const { peerA, peerB } = makePeerPair();
  const t1 = runTick(peerA, peerB, 'A');
  const s1 = peerA.exportDebugStateForTest();
  const t2 = runTick(peerB, peerA, 'B');
  const s2 = peerA.exportDebugStateForTest();
  const t3 = runTick(peerA, peerB, 'A');

  assert.notEqual(s1.chainState.toString('hex'), s2.chainState.toString('hex'));
  assert.notEqual(s1.layerA.toString('hex'), peerA.exportDebugStateForTest().layerA.toString('hex'));
  assert.notEqual(t1.psk, t2.psk);
  assert.notEqual(t2.psk, t3.psk);
  // Knowing chain state alone cannot reconstruct prior PSK
  assert.ok(!s2.chainState.includes(Buffer.from(t1.psk, 'base64')));
});

test('post-compromise self-healing: leaking full state at tick 2 cannot predict tick 3 or 4', () => {
  const { peerA, peerB } = makePeerPair();
  runTick(peerA, peerB, 'A'); // tick 1
  const t2 = runTick(peerB, peerA, 'B'); // tick 2

  // Attacker steals RAM state at tick 2
  const leaked = peerA.exportDebugStateForTest();

  // Next uncompromised rotations inject fresh ML-KEM-768 (tick 3) & X25519+ML-KEM-1024 (tick 4) entropy
  const t3 = runTick(peerA, peerB, 'A');
  const t4 = runTick(peerB, peerA, 'B');

  // Even holding tick-2 chain + layer secrets, attacker without ephemeral PQ decapsulation secret gets different chain/PSK
  const forgedChain = Buffer.from(crypto.hkdfSync(
    'sha384',
    Buffer.concat([leaked.layerA, leaked.layerB]),
    leaked.chainState,
    Buffer.from(`tptp/1.0|ratchet-chain|sess-wg0-nodeA-nodeB|A:2:${mlKem768Provider.name}|B:1:${hybridX25519MlKem1024Provider.name}|t:3`),
    48
  ));
  const forgedPsk3 = Buffer.from(crypto.hkdfSync(
    'sha384',
    Buffer.concat([leaked.layerA, leaked.layerB]),
    forgedChain,
    Buffer.from('tptp/1.0|wg-psk|sess-wg0-nodeA-nodeB|A:2|B:1|t:3'),
    32
  )).toString('base64');

  assert.notEqual(forgedPsk3, t3.psk, 'Fresh Layer A exchange must evict tick-2 compromise');
  assert.notEqual(t3.psk, t4.psk);
  assert.notEqual(t2.psk, t4.psk);
});

test('fail-closed tamper and desync defense preserves active PSK untouched', () => {
  const { peerA, peerB } = makePeerPair();
  const { prop: prop1, psk: psk1 } = runTick(peerA, peerB, 'A');

  // 1. Replay old proposal -> rejected
  assert.throws(() => peerB.acceptProposal(prop1), /Out-of-sequence/);
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  // 2. Tamper 1 bit in signature -> rejected
  const prop2 = peerA.proposeRotation('B');
  const badSigBytes = Buffer.from(prop2.sig.value, 'base64');
  badSigBytes[5] ^= 0x01;
  const badSigProp = { ...prop2, sig: { ...prop2.sig, value: badSigBytes.toString('base64') } };
  assert.throws(() => peerB.acceptProposal(badSigProp), /FAILED/);
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  // 3. Tamper 1 bit in KEM ciphertext (re-signed by attacker impossible; fails sig OR confirm_mac)
  const badCtBytes = Buffer.from(prop2.ciphertext_b64, 'base64');
  badCtBytes[0] ^= 0x80;
  const badCtProp = { ...prop2, ciphertext_b64: badCtBytes.toString('base64') };
  assert.throws(() => peerB.acceptProposal(badCtProp));
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  // 4. Downgrade algorithm label -> rejected
  const badAlgProp = { ...prop2, sig: { ...prop2.sig, alg: 'Ed25519' } };
  assert.throws(() => peerB.acceptProposal(badAlgProp), /Rejected signature alg/);
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  // Valid original prop2 still commits cleanly afterward!
  const { ack } = peerB.acceptProposal(prop2);
  const fin = peerA.finalizeAck(ack);
  assert.equal(fin.committed, true);
  assert.equal(peerA.getWireGuardPskBase64(), peerB.getWireGuardPskBase64());
  assert.notEqual(peerA.getWireGuardPskBase64(), psk1);
});

test('pluggable custom Layer B provider (e.g., Rosenpass / Classic McEliece adapter) works seamlessly', () => {
  const customLayerB = {
    name: 'MockMcEliece+Rosenpass',
    keygen() {
      const secretKey = crypto.randomBytes(32);
      const publicKey = crypto.createHash('sha384').update(secretKey).digest();
      return { publicKey, secretKey };
    },
    encapsulate(publicKey) {
      const sharedSecret = crypto.randomBytes(32);
      const tag = crypto.createHmac('sha384', publicKey).update(sharedSecret).digest().subarray(0, 16);
      return { cipherText: Buffer.concat([sharedSecret, tag]), sharedSecret };
    },
    decapsulate(cipherText) {
      return Buffer.from(cipherText.subarray(0, 32));
    }
  };
  const { peerA, peerB } = makePeerPair('sess-custom-b', { layerBProvider: customLayerB });
  const r1 = runTick(peerA, peerB, 'B');
  const r2 = runTick(peerB, peerA, 'A');
  assert.notEqual(r1.psk, r2.psk);
  assert.equal(peerA.getStateSnapshot().layer_b_alg, 'MockMcEliece+Rosenpass');
});

test('dynamic Layer B hopping rotates across approved PQ allowlist and rejects disallowed suites', () => {
  const { peerA, peerB } = makePeerPair('sess-hop-b', { enableLayerBHopping: true });
  assert.deepEqual(
    peerA.getStateSnapshot().layer_b_allowlist,
    DEFAULT_LAYER_B_POOL.map((p) => p.name)
  );

  const seenSuites = new Set();
  const seenPsks = new Set();
  // Explicitly walk all 3 approved suites, then 5 random hops
  const explicitSuites = [mlKem768Provider.name, mlKem1024Provider.name, hybridX25519MlKem1024Provider.name];
  for (const s of explicitSuites) {
    const prop = peerA.proposeRotation('B', { algSuite: s });
    const { ack, pskBase64: rPsk, algSuite } = peerB.acceptProposal(prop);
    const fin = peerA.finalizeAck(ack);
    assert.equal(fin.pskBase64, rPsk);
    assert.equal(algSuite, s);
    seenSuites.add(algSuite);
    seenPsks.add(rPsk);
  }
  for (let i = 0; i < 5; i++) {
    const init = i % 2 === 0 ? peerB : peerA;
    const resp = i % 2 === 0 ? peerA : peerB;
    const prop = init.proposeRotation('B');
    const { ack, pskBase64: rPsk, algSuite } = resp.acceptProposal(prop);
    const fin = init.finalizeAck(ack);
    assert.equal(fin.pskBase64, rPsk);
    seenSuites.add(algSuite);
    seenPsks.add(rPsk);
  }
  assert.equal(seenSuites.size, 3, 'All 3 approved Layer B PQ suites should run cleanly');
  assert.equal(seenPsks.size, 8, 'Every hop must produce a distinct WireGuard PSK');

  // Disallowed / downgraded suite rejected immediately
  assert.throws(() => peerA.proposeRotation('B', { algSuite: 'RSA-1024' }), /not in approved allowlist/);
});

test('buildJitteredSchedule places Layer B intervals strictly within bounds with random spacing', () => {
  const events = buildJitteredSchedule({
    durationSec: 4000,
    layerAPeriodSec: 120,
    layerBMinIntervalSec: 210,
    layerBMaxIntervalSec: 390,
    layerBFirstOffsetRange: [45, 90]
  });
  const bTimes = events.filter((e) => e.layer === 'B').map((e) => e.atSec);
  assert.ok(bTimes.length >= 8, `Expected >= 8 jittered Layer B events, got ${bTimes.length}`);
  assert.ok(bTimes[0] >= 45 && bTimes[0] <= 90);
  const gaps = new Set();
  for (let i = 1; i < bTimes.length; i++) {
    const gap = bTimes[i] - bTimes[i - 1];
    assert.ok(gap >= 210 && gap <= 390, `Gap ${gap}s outside [210, 390]`);
    gaps.add(gap);
  }
  assert.ok(gaps.size > 1, 'Expected varied jittered Layer B intervals');
});

test('encrypted uniform-padded RATCHET_FRAME hides algorithm/size transitions and blocks 1-bit wire tamper', () => {
  const { peerA, peerB } = makePeerPair('sess-blind-wire', { enableLayerBHopping: true });
  const runs = [
    ['A', null],
    ['B', mlKem768Provider.name],
    ['B', mlKem1024Provider.name],
    ['B', hybridX25519MlKem1024Provider.name]
  ];

  let lastPsk = null;
  for (const [layer, algSuite] of runs) {
    const propFrame = peerA.proposeSealed(layer, { algSuite });
    assert.equal(propFrame.type, 'RATCHET_FRAME');
    assert.equal(Buffer.from(propFrame.ct_b64, 'base64').length, DEFAULT_WIRE_FRAME_BYTES);
    assert.equal(Buffer.from(propFrame.salt_b64, 'base64').length, 32);
    const wireJson = JSON.stringify(propFrame);
    assert.ok(!wireJson.includes('ML-KEM'), 'Wire frame must NOT leak algorithm name');
    assert.ok(!wireJson.includes('X25519'), 'Wire frame must NOT leak algorithm name');
    assert.ok(!wireJson.includes('alg_suite'), 'Wire frame must NOT leak field names');

    // Cross-direction replay (trying to open propose frame as ACK) must fail
    assert.throws(() => peerB.openControlEnvelope(propFrame, { dirTag: 'ack', expectedFrameBytes: DEFAULT_WIRE_FRAME_BYTES }), /authentication FAILED/);
    // Wrong expected frame length must fail
    assert.throws(() => peerB.openControlEnvelope(propFrame, { dirTag: 'propose', expectedFrameBytes: DEFAULT_WIRE_FRAME_BYTES + 16 }), /Unexpected RATCHET_FRAME size/);

    const { ackFrame, pskBase64: rPsk } = peerB.acceptSealed(propFrame);
    assert.equal(Buffer.from(ackFrame.ct_b64, 'base64').length, DEFAULT_WIRE_FRAME_BYTES);
    assert.ok(!JSON.stringify(ackFrame).includes('ML-KEM'));

    const fin = peerA.finalizeSealed(ackFrame);
    assert.equal(fin.pskBase64, rPsk);
    assert.notEqual(rPsk, lastPsk);
    lastPsk = rPsk;
  }

  // Uniform decoy frame round-trips cleanly and cannot open as propose
  const decoy = peerA.createDecoyFrame();
  assert.equal(Buffer.from(decoy.ct_b64, 'base64').length, DEFAULT_WIRE_FRAME_BYTES);
  assert.equal(peerB.verifyDecoyFrame(decoy), true);
  assert.throws(() => peerB.acceptSealed(decoy), /authentication FAILED/);

  // Tamper 1 bit on the wire frame -> rejected fail-closed, activePsk untouched
  const nextFrame = peerB.proposeSealed('A');
  const ctBuf = Buffer.from(nextFrame.ct_b64, 'base64');
  ctBuf[200] ^= 0x01;
  const tamperedFrame = { ...nextFrame, ct_b64: ctBuf.toString('base64') };
  assert.throws(() => peerA.acceptSealed(tamperedFrame), /authentication FAILED/);
  assert.equal(peerA.getWireGuardPskBase64(), lastPsk);

  // Aborting uncommitted pending proposal leaves activePsk intact and unlocks next rotation
  assert.equal(peerB.abortPendingProposal(), true);
  assert.equal(peerB.abortPendingProposal(), false);
  const recovery = peerB.proposeSealed('A');
  const { ackFrame: recAck, pskBase64: rRec } = peerA.acceptSealed(recovery);
  const recFin = peerB.finalizeSealed(recAck);
  assert.equal(recFin.pskBase64, rRec);
  assert.notEqual(rRec, lastPsk);
});

test('exportSealedState / importSealedState restores exact state across restarts and rejects 1-bit tamper', () => {
  const idA = generateNodeKeyPair('node:peer-a');
  const idB = generateNodeKeyPair('node:peer-b');
  const bootA = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const bootB = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const root = crypto.randomBytes(48);
  const remoteBMapForA = Object.fromEntries(Object.entries(bootB.B_map).map(([k, v]) => [k, v.publicKey]));
  const remoteBMapForB = Object.fromEntries(Object.entries(bootA.B_map).map(([k, v]) => [k, v.publicKey]));

  const opts = { enableLayerBHopping: true };
  const peerA = new QWeave({
    sessionId: 'sess-persist-v1',
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idB),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootB.A.publicKey,
    remoteLayerBPubMap: remoteBMapForA,
    initialRootSecret: root,
    ...opts
  });
  const peerB = new QWeave({
    sessionId: 'sess-persist-v1',
    localIdentityKey: idB,
    remotePublicKey: publicKeyDescriptor(idA),
    localBootstrapKeys: bootB,
    remoteLayerAPub: bootA.A.publicKey,
    remoteLayerBPubMap: remoteBMapForB,
    initialRootSecret: root,
    ...opts
  });

  // Advance 3 ticks across A & B
  let lastPsk = null;
  for (const layer of ['A', 'B', 'A']) {
    const f = peerA.proposeSealed(layer);
    const { ackFrame, pskBase64 } = peerB.acceptSealed(f);
    const fin = peerA.finalizeSealed(ackFrame);
    assert.equal(fin.pskBase64, pskBase64);
    lastPsk = pskBase64;
  }

  // Export sealed state for peerB, simulate cold restart into a fresh QWeave instance
  const sealedB = peerB.exportSealedState();
  assert.equal(sealedB.type, 'QWEAVE_STATE_V1');
  assert.ok(!JSON.stringify(sealedB).includes(lastPsk), 'Sealed state must not expose plaintext PSK');

  const restartedB = new QWeave({
    sessionId: 'sess-persist-v1',
    localIdentityKey: idB,
    remotePublicKey: publicKeyDescriptor(idA),
    localBootstrapKeys: bootB,
    remoteLayerAPub: bootA.A.publicKey,
    remoteLayerBPubMap: remoteBMapForB,
    initialRootSecret: root,
    ...opts
  });
  const snap = restartedB.importSealedState(sealedB);
  assert.equal(snap.tick, 3);
  assert.equal(snap.epoch_a, 2);
  assert.equal(snap.epoch_b, 1);
  assert.equal(restartedB.getWireGuardPskBase64(), lastPsk);

  // Tampered envelope must fail closed without altering restored state
  const badCt = Buffer.from(sealedB.ct_b64, 'base64');
  badCt[10] ^= 0x01;
  assert.throws(() => restartedB.importSealedState({ ...sealedB, ct_b64: badCt.toString('base64') }), /authentication FAILED/);
  assert.equal(restartedB.tick, 3);
  assert.equal(restartedB.getWireGuardPskBase64(), lastPsk);

  // Wrong identity / session key rejected
  assert.throws(() => peerA.importSealedState(sealedB), /key_id mismatch/);

  // Continue seamlessly from tick 3 -> 4 without any resync!
  const prop4 = peerA.proposeSealed('B');
  const { ackFrame: ack4, pskBase64: r4 } = restartedB.acceptSealed(prop4);
  const fin4 = peerA.finalizeSealed(ack4);
  assert.equal(fin4.pskBase64, r4);
  assert.equal(fin4.tick, 4);
  assert.equal(restartedB.tick, 4);
  assert.notEqual(r4, lastPsk);
});

test('onBeforeCommit failure rolls back atomically without advancing tick or corrupting active PSK', () => {
  const { peerA, peerB } = makePeerPair('sess-atomic-hook', { enableLayerBHopping: true });
  const f1 = peerA.proposeSealed('A');
  const { ackFrame: a1, pskBase64: psk1 } = peerB.acceptSealed(f1);
  peerA.finalizeSealed(a1);

  // Responder hook throws -> responder stays at tick=1 with psk1 untouched
  const f2 = peerA.proposeSealed('B');
  assert.throws(
    () => peerB.acceptSealed(f2, { onBeforeCommit: () => { throw new Error('simulated wg set failure'); } }),
    /simulated wg set failure/
  );
  assert.equal(peerB.tick, 1);
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  // Initiator aborts and retries cleanly -> commits tick=2
  assert.equal(peerA.abortPendingProposal(), true);
  const f2Retry = peerA.proposeSealed('B');
  const { ackFrame: a2, pskBase64: psk2 } = peerB.acceptSealed(f2Retry);
  assert.throws(
    () => peerA.finalizeSealed(a2, { onBeforeCommit: () => { throw new Error('initiator wg set failure'); } }),
    /initiator wg set failure/
  );
  assert.equal(peerA.tick, 1);
  assert.equal(peerA.getWireGuardPskBase64(), psk1);

  // Second call to finalizeSealed succeeds when hook passes
  const fin2 = peerA.finalizeSealed(a2, { onBeforeCommit: () => {} });
  assert.equal(fin2.tick, 2);
  assert.equal(fin2.pskBase64, psk2);
  assert.equal(peerB.tick, 2);
});

test('clock-free 3-message ML-DSA-65 PQ resync heals wiped peer, blocks wipe-replay, and enforces safe generations', () => {
  const idA = generateNodeKeyPair('node:peer-a');
  const idB = generateNodeKeyPair('node:peer-b');
  const bootA = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const bootB = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const root = crypto.randomBytes(48);
  const remoteBMapForA = Object.fromEntries(Object.entries(bootB.B_map).map(([k, v]) => [k, v.publicKey]));
  const remoteBMapForB = Object.fromEntries(Object.entries(bootA.B_map).map(([k, v]) => [k, v.publicKey]));

  const peerA = new QWeave({
    sessionId: 'sess-resync-v2',
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idB),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootB.A.publicKey,
    remoteLayerBPubMap: remoteBMapForA,
    initialRootSecret: root,
    enableLayerBHopping: true
  });
  const peerB = new QWeave({
    sessionId: 'sess-resync-v2',
    localIdentityKey: idB,
    remotePublicKey: publicKeyDescriptor(idA),
    localBootstrapKeys: bootB,
    remoteLayerAPub: bootA.A.publicKey,
    remoteLayerBPubMap: remoteBMapForB,
    initialRootSecret: root,
    enableLayerBHopping: true
  });

  for (const layer of ['A', 'B', 'A']) {
    const f = peerA.proposeSealed(layer);
    const { ackFrame } = peerB.acceptSealed(f);
    peerA.finalizeSealed(ackFrame);
  }
  const preWipePsk = peerA.getWireGuardPskBase64();

  // Simulate total state loss on peerB (fresh instance at gen=0, tick=0)
  const wipedB = new QWeave({
    sessionId: 'sess-resync-v2',
    localIdentityKey: idB,
    remotePublicKey: publicKeyDescriptor(idA),
    localBootstrapKeys: bootB,
    remoteLayerAPub: bootA.A.publicKey,
    remoteLayerBPubMap: remoteBMapForB,
    initialRootSecret: root,
    enableLayerBHopping: true
  });

  const stuckFrame = peerA.proposeSealed('A');
  assert.throws(() => wipedB.acceptSealed(stuckFrame), /authentication FAILED/);
  peerA.abortPendingProposal();

  // Step 1: Initiator sends INIT (no wall-clock issued_at!)
  const initMsg = peerA.proposeResync();
  assert.equal(initMsg.type, 'RATCHET_RESYNC_INIT');
  assert.equal(initMsg.issued_at, undefined);

  // Tampered INIT rejected without touching responder state
  const badSig = Buffer.from(initMsg.sig.value, 'base64');
  badSig[3] ^= 0xff;
  assert.throws(
    () => wipedB.handleResyncInit({ ...initMsg, sig: { ...initMsg.sig, value: badSig.toString('base64') } }),
    /FAILED/
  );
  // Saturated IEEE-754 generation rejected before signing check
  assert.throws(
    () => wipedB.handleResyncInit({ ...initMsg, initiator_gen: Number.MAX_SAFE_INTEGER }),
    /Invalid resync initiator_gen/
  );

  // Step 2: Responder issues CHALLENGE without mutating state or PSK (immune to wipe-replay!)
  const { challenge } = wipedB.handleResyncInit(initMsg);
  assert.equal(challenge.type, 'RATCHET_RESYNC_CHALLENGE');
  assert.equal(challenge.generation, 1);
  assert.equal(wipedB.generation, 0);
  assert.equal(wipedB.tick, 0);
  assert.equal(wipedB.getWireGuardPskBase64(), null);

  // Step 3: Initiator responds with COMPLETE and commits gen=1, tick=1
  const { complete, pskBase64: iPsk } = peerA.respondResyncChallenge(challenge);
  assert.equal(complete.type, 'RATCHET_RESYNC_COMPLETE');
  assert.equal(peerA.generation, 1);
  assert.equal(peerA.tick, 1);
  assert.notEqual(iPsk, preWipePsk);

  // Step 4: Responder commits gen=1, tick=1 and consumes single-use challenge
  const rFin = wipedB.completeResync(complete);
  assert.equal(rFin.pskBase64, iPsk);
  assert.equal(wipedB.generation, 1);
  assert.equal(wipedB.tick, 1);

  // Replaying COMPLETE rejected immediately (single-use challenge consumed)
  assert.throws(() => wipedB.completeResync(complete), /Unknown or already consumed/);

  // Normal staggered rotations continue cleanly under generation 1
  const nextProp = peerA.proposeSealed('B');
  const { ackFrame: nextAck, pskBase64: nextPsk } = wipedB.acceptSealed(nextProp);
  const nextFin = peerA.finalizeSealed(nextAck);
  assert.equal(nextFin.pskBase64, nextPsk);
  assert.equal(nextFin.tick, 2);
  assert.equal(peerA.generation, 1);
  assert.equal(wipedB.generation, 1);
  assert.notEqual(nextPsk, iPsk);
});

test('security regressions: self-peer, delimiter sessionId, missing root, non-canonical base64, rollback, and destroy()', () => {
  const idA = generateNodeKeyPair('node:peer-a');
  const idB = generateNodeKeyPair('node:peer-b');
  const bootA = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const bootB = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const root = crypto.randomBytes(48);
  const remoteBMap = Object.fromEntries(Object.entries(bootB.B_map).map(([k, v]) => [k, v.publicKey]));
  const remoteAMap = Object.fromEntries(Object.entries(bootA.B_map).map(([k, v]) => [k, v.publicKey]));

  // Self-peering rejected
  assert.throws(() => new QWeave({
    sessionId: 'sess-self',
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idA),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootA.A.publicKey,
    remoteLayerBPubMap: remoteAMap,
    initialRootSecret: root,
    enableLayerBHopping: true
  }), /own identity key_id/);

  // Delimiter injection in sessionId rejected
  assert.throws(() => new QWeave({
    sessionId: 'sess|gen:1',
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idB),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootB.A.publicKey,
    remoteLayerBPubMap: remoteBMap,
    initialRootSecret: root,
    enableLayerBHopping: true
  }), /sessionId must match/);

  // Missing initialRootSecret rejected by default
  assert.throws(() => new QWeave({
    sessionId: 'sess-no-root',
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idB),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootB.A.publicKey,
    remoteLayerBPubMap: remoteBMap,
    enableLayerBHopping: true
  }), /initialRootSecret/);

  const { peerA, peerB } = makePeerPair('sess-regress-v2', { enableLayerBHopping: true });
  const prop1 = peerA.proposeRotation('A');
  // Non-canonical whitespace in base64 signature rejected
  assert.throws(
    () => peerB.acceptProposal({ ...prop1, sig: { ...prop1.sig, value: `${prop1.sig.value}\n` } }),
    /Invalid canonical base64/
  );
  // Truncated next_public_key_b64 rejected before commit (sig fails on acceptProposal; cheap check catches on handleResyncInit)
  assert.throws(
    () => peerB.acceptProposal({ ...prop1, next_public_key_b64: Buffer.alloc(16).toString('base64') }),
    /FAILED/
  );
  assert.throws(
    () => peerB.handleResyncInit({
      proto: 'tptp/1.0',
      type: 'RATCHET_RESYNC_INIT',
      session_id: 'sess-regress-v2',
      recipient_key_id: peerB.localIdentityKey.key_id,
      initiator_gen: 0,
      nonce_i_b64: crypto.randomBytes(32).toString('base64'),
      layer_a_alg: 'ML-KEM-768',
      layer_b_alg: 'X25519+ML-KEM-1024',
      next_pub_a_b64: Buffer.alloc(16).toString('base64'),
      next_pub_b_map: {},
      sig: { alg: 'ML-DSA-65', signer: peerA.localIdentityKey.signer, key_id: peerA.localIdentityKey.key_id, value: Buffer.alloc(3309).toString('base64') }
    }),
    /Invalid ML-KEM-768 public key length/
  );
  assert.equal(peerB.tick, 0);

  const snap1 = peerB.exportSealedState();
  const { ack } = peerB.acceptProposal(prop1);
  peerA.finalizeAck(ack);
  assert.equal(peerB.tick, 1);

  // Monotonic state import rejects rollback to older snapshot
  assert.throws(() => peerB.importSealedState(snap1, { requireMonotonic: true }), /rollback rejected/);

  // destroy() wipes in-memory secret buffers
  peerA.destroy();
  assert.equal(peerA.getWireGuardPskBase64(), null);
  assert.ok(peerA.exportDebugStateForTest().chainState.every((b) => b === 0));
});

test('qweave-monitor evaluates healthy/alert states, Prometheus metrics, and soak summary', () => {
  const nowMs = Date.parse('2026-12-24T16:00:00.000Z');
  const baseStatus = {
    ok: true,
    generation: 1,
    tick: 10,
    epoch_a: 6,
    epoch_b: 5,
    has_active_psk: true,
    psk_fingerprint: 'sha384:abcdef1234567890…',
    rotations_ok: 10,
    rotations_failed: 0,
    resyncs_ok: 1,
    resyncs_failed: 0,
    desyncs_detected: 1,
    last_rotation_at: new Date(nowMs - 30_000).toISOString(),
    last_error: null
  };

  const healthy = evaluateSample({
    local: baseStatus,
    peer: baseStatus,
    ping: { ok: true, transmitted: 3, received: 3, loss_pct: 0, avg_rtt_ms: 0.42 },
    memoryBytes: 32 * 1024 * 1024,
    maxStaleSec: 300,
    nowMs
  });
  assert.equal(healthy.ok, true);
  assert.deepEqual(healthy.alerts, []);
  const prom = formatPrometheusMetrics(healthy);
  assert.ok(prom.includes('qweave_healthy 1'));
  assert.ok(prom.includes('qweave_tick 10'));
  assert.ok(prom.includes('qweave_ping_loss_pct 0'));

  const bad = evaluateSample({
    local: { ...baseStatus, rotations_failed: 1, last_rotation_at: new Date(nowMs - 600_000).toISOString() },
    peer: { ...baseStatus, tick: 9, generation: 0, psk_fingerprint: 'sha384:different…' },
    ping: { ok: false, transmitted: 3, received: 2, loss_pct: 33.3, avg_rtt_ms: 1.5 },
    memoryBytes: 34 * 1024 * 1024,
    maxStaleSec: 300,
    nowMs: nowMs + 60_000
  });
  assert.equal(bad.ok, false);
  for (const code of ['LOCAL_ROTATIONS_FAILED', 'LOCAL_STALE_ROTATION', 'GEN_MISMATCH', 'TICK_MISMATCH', 'PSK_MISMATCH', 'PING_LOSS']) {
    assert.ok(bad.alerts.includes(code), `Missing expected alert ${code}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qweave-mon-test-'));
  try {
    const logPath = path.join(tmpDir, 'monitor.ndjson');
    const pingPath = path.join(tmpDir, 'ping.log');
    fs.writeFileSync(logPath, `${JSON.stringify(healthy)}\n${JSON.stringify(bad)}\n`);
    fs.writeFileSync(pingPath, [
      '[1798128000.1] 64 bytes from peer: icmp_seq=1 ttl=64 time=0.40 ms',
      '[1798128001.1] 64 bytes from peer: icmp_seq=3 ttl=64 time=0.60 ms'
    ].join('\n') + '\n');

    const summary = summarizeLog(logPath, { pingLogPath: pingPath });
    assert.equal(summary.samples, 2);
    assert.equal(summary.alert_samples, 1);
    assert.equal(summary.ping_loss_samples, 1);
    assert.equal(summary.max_rotations_failed, 1);
    assert.deepEqual(summary.tick_range, [10, 10]);
    assert.equal(summary.continuous_ping.replies, 2);
    assert.equal(summary.continuous_ping.seq_gaps, 1);
    assert.equal(summary.continuous_ping.finished, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
