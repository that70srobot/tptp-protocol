'use strict';

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { generateNodeKeyPair, publicKeyDescriptor } from '../src/crypto.mjs';
import { canonicalizeJcs } from '../src/jcs.mjs';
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
  return { peerA, peerB, idA, idB, root };
}

function resignRatchetMessage(msgNoSig, identityKeyObj) {
  let seqPart;
  if (msgNoSig.type === 'RATCHET_RESYNC_INIT') {
    seqPart = `gen:${msgNoSig.initiator_gen}`;
  } else if (msgNoSig.type.startsWith('RATCHET_RESYNC_')) {
    seqPart = `gen:${msgNoSig.generation}`;
  } else {
    seqPart = `gen:${msgNoSig.generation}|tick:${msgNoSig.tick}`;
  }
  const domain = `tptp/1.0|${msgNoSig.type}|session:${msgNoSig.session_id}|${seqPart}|alg:ML-DSA-65\n`;
  const preimage = Buffer.from(domain + canonicalizeJcs(msgNoSig), 'utf8');
  const sec = Buffer.from(identityKeyObj.secret_key_b64, 'base64');
  const sig = ml_dsa65.sign(new Uint8Array(preimage), new Uint8Array(sec));
  sec.fill(0);
  return {
    ...msgNoSig,
    sig: {
      alg: 'ML-DSA-65',
      signer: identityKeyObj.signer,
      key_id: identityKeyObj.key_id,
      value: Buffer.from(sig).toString('base64')
    }
  };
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
  assert.equal(peerA.getStateSnapshot().version, '0.3');
  assert.equal(QWeave, StaggeredPqRatchet);
  assert.throws(() => peerA.exportDebugStateForTest(), /disabled unless allowDebugExportForTest/i);
});

test('forward secrecy: chain state advances irreversibly and old secrets differ from new state', () => {
  const { peerA, peerB } = makePeerPair('sess-fs-v3', { allowDebugExportForTest: true });
  const t1 = runTick(peerA, peerB, 'A');
  const s1 = peerA.exportDebugStateForTest();
  const t2 = runTick(peerB, peerA, 'B');
  const s2 = peerA.exportDebugStateForTest();
  const t3 = runTick(peerA, peerB, 'A');

  assert.notEqual(s1.chainState.toString('hex'), s2.chainState.toString('hex'));
  assert.notEqual(s1.layerA.toString('hex'), peerA.exportDebugStateForTest().layerA.toString('hex'));
  assert.notEqual(t1.psk, t2.psk);
  assert.notEqual(t2.psk, t3.psk);
  assert.ok(!s2.chainState.includes(Buffer.from(t1.psk, 'base64')));
});

test('post-compromise self-healing: leaking full state at tick 2 cannot predict tick 3 or 4', () => {
  const { peerA, peerB } = makePeerPair('sess-pcs-v3', { allowDebugExportForTest: true });
  runTick(peerA, peerB, 'A'); // tick 1
  const t2 = runTick(peerB, peerA, 'B'); // tick 2

  const leaked = peerA.exportDebugStateForTest();
  const t3 = runTick(peerA, peerB, 'A');
  const t4 = runTick(peerB, peerA, 'B');

  const scope = 'sess-pcs-v3|gen:0';
  const algA = mlKem768Provider.name;
  const algB = hybridX25519MlKem1024Provider.name;
  const forgedChain = Buffer.from(crypto.hkdfSync(
    'sha384',
    Buffer.concat([leaked.layerA, leaked.layerB]),
    leaked.chainState,
    Buffer.from(`tptp/1.0|ratchet-chain|${scope}|A:2:${algA}|B:1:${algB}|t:3`),
    48
  ));
  const forgedPsk3 = Buffer.from(crypto.hkdfSync(
    'sha384',
    Buffer.concat([leaked.layerA, leaked.layerB]),
    forgedChain,
    Buffer.from(`tptp/1.0|wg-psk|${scope}|A:2:${algA}|B:1:${algB}|t:3`),
    32
  )).toString('base64');

  assert.notEqual(forgedPsk3, t3.psk, 'Fresh Layer A exchange must evict tick-2 compromise');
  assert.notEqual(t3.psk, t4.psk);
  assert.notEqual(t2.psk, t4.psk);
});

test('fail-closed tamper, desync, signed confirm_mac mismatch, and ackMac MITM key-substitution defense', () => {
  const { peerA, peerB, idA, idB } = makePeerPair('sess-tamper-v3');
  const { prop: prop1, psk: psk1 } = runTick(peerA, peerB, 'A');

  // 1. Replay old proposal -> rejected
  assert.throws(() => peerB.acceptProposal(prop1), /Out-of-sequence/);
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  // 2. Tamper 1 bit in signature -> rejected
  const prop2 = peerA.proposeRotation('B');
  const badSigBytes = Buffer.from(prop2.sig.value, 'base64');
  badSigBytes[5] ^= 0x01;
  assert.throws(
    () => peerB.acceptProposal({ ...prop2, sig: { ...prop2.sig, value: badSigBytes.toString('base64') } }),
    /FAILED/
  );

  // 3. Re-signed proposal with mismatched confirm_mac -> confirm_mac mismatch!
  const { sig: _pSig, ...prop2Body } = prop2;
  const badMacProp = resignRatchetMessage({ ...prop2Body, confirm_mac: '0'.repeat(96) }, idA);
  assert.throws(() => peerB.acceptProposal(badMacProp), /confirm_mac mismatch/);
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  // 4. Downgrade algorithm label -> rejected
  const badAlgProp = { ...prop2, sig: { ...prop2.sig, alg: 'Ed25519' } };
  assert.throws(() => peerB.acceptProposal(badAlgProp), /Rejected signature alg/);
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  // 5. Valid original prop2 commits on responder; test signed ACK confirm_mac & key-substitution defense
  const { ack, pskBase64: psk2 } = peerB.acceptProposal(prop2);
  const { sig: _aSig, ...ackBody } = ack;
  const badAckMac = resignRatchetMessage({ ...ackBody, confirm_mac: 'f'.repeat(96) }, idB);
  assert.throws(() => peerA.finalizeAck(badAckMac), /confirm_mac mismatch/);

  // Re-signed ACK substituting responder's next_public_key_b64 (PCS MITM) must fail ackMac!
  const forgedBKey = hybridX25519MlKem1024Provider.keygen();
  const subKeyAck = resignRatchetMessage({
    ...ackBody,
    next_public_key_b64: forgedBKey.publicKey.toString('base64')
  }, idB);
  assert.throws(() => peerA.finalizeAck(subKeyAck), /confirm_mac mismatch/);
  assert.equal(peerA.getWireGuardPskBase64(), psk1);

  // Valid ACK commits cleanly
  const fin = peerA.finalizeAck(ack);
  assert.equal(fin.committed, true);
  assert.equal(fin.pskBase64, psk2);
  assert.equal(peerA.getWireGuardPskBase64(), peerB.getWireGuardPskBase64());
  assert.notEqual(psk2, psk1);
});

test('PROPOSE_CONFLICT tie-break fires only after full validation and preserves local pending proposal', () => {
  const { peerA, peerB } = makePeerPair('sess-conflict-v3');
  const [loser, winner] = peerA.localIdentityKey.key_id < peerB.localIdentityKey.key_id
    ? [peerA, peerB]
    : [peerB, peerA];

  const loserProp = loser.proposeRotation('A');
  const winnerProp = winner.proposeRotation('A');

  // Invalid proposal must NOT trigger PROPOSE_CONFLICT
  const badBytes = Buffer.from(loserProp.sig.value, 'base64');
  badBytes[0] ^= 0x01;
  assert.throws(
    () => winner.acceptProposal({ ...loserProp, sig: { ...loserProp.sig, value: badBytes.toString('base64') } }),
    /FAILED/
  );
  assert.equal(winner.getStateSnapshot().pending, true);

  // Valid simultaneous proposal on winner throws PROPOSE_CONFLICT without aborting winner's proposal
  assert.throws(() => winner.acceptProposal(loserProp), (err) => err?.code === 'PROPOSE_CONFLICT');
  assert.equal(winner.getStateSnapshot().pending, true);

  // Loser accepts winner's valid proposal, aborting its own pending proposal cleanly
  const { ack, pskBase64: pskL } = loser.acceptProposal(winnerProp);
  assert.equal(loser.getStateSnapshot().pending, false);
  const finW = winner.finalizeAck(ack);
  assert.equal(finW.pskBase64, pskL);
});

test('FIPS 203 modulus >= 3329 and canonical RFC 8410 X25519 SPKI validation reject malformed keys', () => {
  // 1. FIPS 203 ML-KEM-768 coefficient >= 3329 rejected
  const validMl768 = mlKem768Provider.keygen().publicKey;
  const badMl768 = Buffer.from(validMl768);
  // Set first 12-bit coeff to 0x0fff (4095 >= 3329)
  badMl768[0] = 0xff;
  badMl768[1] = (badMl768[1] & 0xf0) | 0x0f;
  assert.throws(() => mlKem768Provider.validatePublicKey(badMl768), /coefficient >= 3329/);
  assert.throws(() => mlKem768Provider.encapsulate(badMl768), /coefficient >= 3329/);

  // 2. Hybrid X25519: MSB set, low-order point (u=0 / u=1), and trailing byte rejected
  const validHybrid = hybridX25519MlKem1024Provider.keygen().publicKey;
  const xLen = validHybrid.readUInt32BE(0);
  assert.equal(xLen, 44);
  const xPub = validHybrid.subarray(4, 4 + 44);
  const mqPub = validHybrid.subarray(4 + 44);

  const packHybrid = (xp, mp) => {
    const h = Buffer.alloc(4);
    h.writeUInt32BE(xp.length, 0);
    return Buffer.concat([h, xp, mp]);
  };

  // MSB bit 255 set
  const msbX = Buffer.from(xPub);
  msbX[43] |= 0x80;
  assert.throws(() => hybridX25519MlKem1024Provider.validatePublicKey(packHybrid(msbX, mqPub)), /MSB bit 255/);

  // Canonical low-order point u = 1
  const lowOrderX = Buffer.concat([xPub.subarray(0, 12), Buffer.from([1]), Buffer.alloc(31, 0)]);
  assert.throws(() => hybridX25519MlKem1024Provider.validatePublicKey(packHybrid(lowOrderX, mqPub)), /low-order/);

  // Trailing byte on X25519 SPKI
  const trailingX = Buffer.concat([xPub, Buffer.from([0])]);
  assert.throws(() => hybridX25519MlKem1024Provider.validatePublicKey(packHybrid(trailingX, mqPub)), /length/);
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
  assert.equal(seenSuites.size, 3);
  assert.equal(seenPsks.size, 8);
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

test('uniform 20480B RATCHET_FRAME hides transitions, caches ACK idempotently, and blocks decoy reflection/replay', () => {
  assert.equal(DEFAULT_WIRE_FRAME_BYTES, 20480);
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
    assert.ok(!wireJson.includes('ML-KEM'));
    assert.ok(!wireJson.includes('X25519'));
    assert.ok(!wireJson.includes('alg_suite'));

    assert.throws(() => peerB.openControlEnvelope(propFrame, { dirTag: 'ack', expectedFrameBytes: DEFAULT_WIRE_FRAME_BYTES }), /authentication FAILED/);
    assert.throws(() => peerB.openControlEnvelope(propFrame, { dirTag: 'propose', expectedFrameBytes: DEFAULT_WIRE_FRAME_BYTES + 16 }), /Invalid byte length/);

    const { ackFrame, pskBase64: rPsk } = peerB.acceptSealed(propFrame);
    assert.equal(Buffer.from(ackFrame.ct_b64, 'base64').length, DEFAULT_WIRE_FRAME_BYTES);

    // Idempotent ACK cache returns exact ackFrame with replayed=true
    const cached = peerB.acceptSealed(propFrame);
    assert.equal(cached.replayed, true);
    assert.equal(cached.committed, false);
    assert.deepEqual(cached.ackFrame, ackFrame);

    const fin = peerA.finalizeSealed(ackFrame);
    assert.equal(fin.pskBase64, rPsk);
    assert.notEqual(rPsk, lastPsk);
    lastPsk = rPsk;
  }

  // Asymmetric decoy-req / decoy-resp with echoed nonce and replay rejection
  const { frame: reqFrame, nonceB64 } = peerA.createDecoyFrame({ dirTag: 'decoy-req' });
  assert.equal(Buffer.from(reqFrame.ct_b64, 'base64').length, DEFAULT_WIRE_FRAME_BYTES);
  const vReq = peerB.verifyDecoyFrame(reqFrame, { dirTag: 'decoy-req' });
  assert.equal(vReq.ok, true);
  assert.equal(vReq.nonceB64, nonceB64);

  // Replay & reflection rejected
  assert.throws(() => peerB.verifyDecoyFrame(reqFrame, { dirTag: 'decoy-req' }), /Replayed decoy/);
  assert.throws(() => peerA.verifyDecoyFrame(reqFrame, { dirTag: 'decoy-resp', expectedNonceB64: nonceB64 }), /authentication FAILED/);
  assert.throws(() => peerB.acceptSealed(reqFrame), /authentication FAILED/);

  const { frame: respFrame } = peerB.createDecoyFrame({ dirTag: 'decoy-resp', nonceB64 });
  assert.equal(peerA.verifyDecoyFrame(respFrame, { dirTag: 'decoy-resp', expectedNonceB64: nonceB64 }).ok, true);
  assert.throws(
    () => peerA.verifyDecoyFrame(respFrame, { dirTag: 'decoy-resp', expectedNonceB64: crypto.randomBytes(16).toString('base64') }),
    /nonce mismatch/
  );

  // Tamper 1 bit on wire frame -> rejected fail-closed
  const nextFrame = peerB.proposeSealed('A');
  const ctBuf = Buffer.from(nextFrame.ct_b64, 'base64');
  ctBuf[200] ^= 0x01;
  assert.throws(() => peerA.acceptSealed({ ...nextFrame, ct_b64: ctBuf.toString('base64') }), /authentication FAILED/);
  assert.equal(peerA.getWireGuardPskBase64(), lastPsk);
  assert.equal(peerB.abortPendingProposal(), true);
});

test('QWEAVE_STATE_V2 persistence restores exact state, rejects QWEAVE_STATE_V1, and validates secret keys', () => {
  const idA = generateNodeKeyPair('node:peer-a');
  const idB = generateNodeKeyPair('node:peer-b');
  const bootA = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const bootB = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const root = crypto.randomBytes(48);
  const remoteBMapForA = Object.fromEntries(Object.entries(bootB.B_map).map(([k, v]) => [k, v.publicKey]));
  const remoteBMapForB = Object.fromEntries(Object.entries(bootA.B_map).map(([k, v]) => [k, v.publicKey]));

  const mk = (id, remote, boot, rMap) => new QWeave({
    sessionId: 'sess-persist-v3',
    localIdentityKey: id,
    remotePublicKey: publicKeyDescriptor(remote),
    localBootstrapKeys: boot,
    remoteLayerAPub: remote === idB ? bootB.A.publicKey : bootA.A.publicKey,
    remoteLayerBPubMap: rMap,
    initialRootSecret: root,
    enableLayerBHopping: true
  });

  const peerA = mk(idA, idB, bootA, remoteBMapForA);
  const peerB = mk(idB, idA, bootB, remoteBMapForB);

  let lastPsk = null;
  for (const layer of ['A', 'B', 'A']) {
    const f = peerA.proposeSealed(layer);
    const { ackFrame, pskBase64 } = peerB.acceptSealed(f);
    assert.equal(peerA.finalizeSealed(ackFrame).pskBase64, pskBase64);
    lastPsk = pskBase64;
  }

  const sealedB = peerB.exportSealedState();
  assert.equal(sealedB.type, 'QWEAVE_STATE_V2');
  assert.ok(!JSON.stringify(sealedB).includes(lastPsk));

  const restartedB = mk(idB, idA, bootB, remoteBMapForB);
  assert.throws(
    () => restartedB.importSealedState({ ...sealedB, type: 'QWEAVE_STATE_V1' }),
    /QWEAVE_STATE_V1.*incompatible/i
  );

  // Secret key length validation inside QWEAVE_STATE_V2
  const salt = Buffer.from(sealedB.salt_b64, 'base64');
  const iv = Buffer.from(sealedB.iv_b64, 'base64');
  const tag = Buffer.from(sealedB.tag_b64, 'base64');
  const ct = Buffer.from(sealedB.ct_b64, 'base64');
  const idSec = Buffer.from(idB.secret_key_b64, 'base64');
  const wrapKey = Buffer.from(crypto.hkdfSync(
    'sha384',
    Buffer.concat([idSec, root]),
    salt,
    Buffer.from(`tptp/1.0|qweave-state-wrap|sess-persist-v3|${idB.key_id}`),
    32
  ));
  const dec = crypto.createDecipheriv('aes-256-gcm', wrapKey, iv);
  dec.setAAD(Buffer.from(`tptp/1.0|QWEAVE_STATE_V2|sess-persist-v3|${idB.key_id}|${sealedB.salt_b64}`));
  dec.setAuthTag(tag);
  const inner = JSON.parse(Buffer.concat([dec.update(ct), dec.final()]).toString('utf8'));
  inner.local_key_a.secret_key_b64 = Buffer.alloc(16).toString('base64');
  const enc = crypto.createCipheriv('aes-256-gcm', wrapKey, iv);
  enc.setAAD(Buffer.from(`tptp/1.0|QWEAVE_STATE_V2|sess-persist-v3|${idB.key_id}|${sealedB.salt_b64}`));
  const badSkCt = Buffer.concat([enc.update(Buffer.from(JSON.stringify(inner))), enc.final()]);
  assert.throws(
    () => restartedB.importSealedState({ ...sealedB, tag_b64: enc.getAuthTag().toString('base64'), ct_b64: badSkCt.toString('base64') }),
    /secret key length/i
  );
  idSec.fill(0);
  wrapKey.fill(0);

  const snap = restartedB.importSealedState(sealedB);
  assert.equal(snap.tick, 3);
  assert.equal(restartedB.getWireGuardPskBase64(), lastPsk);

  // Tamper & wrong key_id rejected
  const badCt = Buffer.from(sealedB.ct_b64, 'base64');
  badCt[10] ^= 0x01;
  assert.throws(() => restartedB.importSealedState({ ...sealedB, ct_b64: badCt.toString('base64') }), /authentication FAILED/);
  assert.throws(() => peerA.importSealedState(sealedB), /key_id mismatch/);

  const prop4 = peerA.proposeSealed('B');
  const { ackFrame: ack4, pskBase64: r4 } = restartedB.acceptSealed(prop4);
  assert.equal(peerA.finalizeSealed(ack4).pskBase64, r4);
  assert.equal(restartedB.tick, 4);
});

test('3-msg framed PQ resync: deferred commit, confirm_mac, layerBAlg downgrade, duplicate nonce, and challenge clearing', () => {
  const { peerA, peerB, idA } = makePeerPair('sess-resync-v3', { enableLayerBHopping: true });
  for (const layer of ['A', 'B', 'A']) {
    const f = peerA.proposeSealed(layer);
    const { ackFrame } = peerB.acceptSealed(f);
    peerA.finalizeSealed(ackFrame);
  }
  const prePsk = peerA.getWireGuardPskBase64();

  // Duplicate active nonce_i rejected; layer_b_alg downgrade rejected
  const initMsg = peerA.proposeResync({ algSuite: mlKem1024Provider.name });
  const initFrame = peerA.sealResyncFrame(initMsg, { dirTag: 'resync-init' });
  assert.equal(Buffer.from(initFrame.ct_b64, 'base64').length, DEFAULT_WIRE_FRAME_BYTES);
  const openedInit = peerB.openResyncFrame(initFrame, { dirTag: 'resync-init' });
  const { challenge } = peerB.handleResyncInit(openedInit);
  assert.throws(() => peerB.handleResyncInit(openedInit), /Duplicate active resync nonce_i/);
  assert.equal(peerB.getStateSnapshot().pending_challenges, 1);

  assert.throws(
    () => peerA.prepareResyncComplete({ ...challenge, layer_b_alg: mlKem768Provider.name }),
    /layer_b_alg mismatch/
  );

  // Deferred commit: prepareResyncComplete does NOT mutate initiator state yet
  const prep = peerA.prepareResyncComplete(challenge);
  assert.equal(peerA.generation, 0);
  assert.equal(peerA.tick, 3);
  assert.equal(peerA.getWireGuardPskBase64(), prePsk);

  // Signed COMPLETE with bad confirm_mac rejected without consuming state
  const { sig: _cSig, ...compBody } = prep.complete;
  const badComp = resignRatchetMessage({ ...compBody, confirm_mac: 'a'.repeat(96) }, idA);
  assert.throws(() => peerB.completeResync(badComp), /confirm_mac mismatch/);

  // Responder commits, clears ALL pending challenges, and caches idempotent retry
  const rFin = peerB.completeResync(prep.complete);
  assert.equal(peerB.generation, 1);
  assert.equal(peerB.tick, 1);
  assert.equal(peerB.getStateSnapshot().pending_challenges, 0);
  const rRetry = peerB.completeResync(prep.complete);
  assert.equal(rRetry.replayed, true);
  assert.equal(rRetry.committed, false);

  // Initiator commits prepared state after confirmation
  const iFin = peerA.commitPreparedResync();
  assert.equal(iFin.pskBase64, rFin.pskBase64);
  assert.equal(peerA.generation, 1);
  assert.equal(peerA.tick, 1);
  assert.notEqual(iFin.pskBase64, prePsk);

  // Normal rotations continue under gen=1
  const nextProp = peerA.proposeSealed('B');
  const { ackFrame: nextAck, pskBase64: nextPsk } = peerB.acceptSealed(nextProp);
  assert.equal(peerA.finalizeSealed(nextAck).pskBase64, nextPsk);
  assert.equal(peerA.tick, 2);
});

test('onBeforeCommit atomic rollback preserves counters and active PSK across normal and resync commits', () => {
  const { peerA, peerB } = makePeerPair('sess-atomic-v3', { enableLayerBHopping: true });
  const f1 = peerA.proposeSealed('A');
  const { ackFrame: a1, pskBase64: psk1 } = peerB.acceptSealed(f1);
  peerA.finalizeSealed(a1);

  const f2 = peerA.proposeSealed('B');
  assert.throws(
    () => peerB.acceptSealed(f2, { onBeforeCommit: () => { throw new Error('responder wg fail'); } }),
    /responder wg fail/
  );
  assert.equal(peerB.tick, 1);
  assert.equal(peerB.getWireGuardPskBase64(), psk1);

  const { ackFrame: a2, pskBase64: psk2 } = peerB.acceptSealed(f2);
  assert.throws(
    () => peerA.finalizeSealed(a2, { onBeforeCommit: () => { throw new Error('initiator wg fail'); } }),
    /initiator wg fail/
  );
  assert.equal(peerA.tick, 1);
  assert.equal(peerA.getWireGuardPskBase64(), psk1);
  assert.equal(peerA.finalizeSealed(a2).pskBase64, psk2);

  // Resync atomic rollback on both responder and initiator
  const init = peerA.proposeResync();
  const { challenge } = peerB.handleResyncInit(init);
  const prep = peerA.prepareResyncComplete(challenge);
  assert.throws(
    () => peerB.completeResync(prep.complete, { onBeforeCommit: () => { throw new Error('resync resp wg fail'); } }),
    /resync resp wg fail/
  );
  assert.equal(peerB.generation, 0);
  assert.equal(peerB.tick, 2);
  assert.equal(peerB.getWireGuardPskBase64(), psk2);

  assert.throws(
    () => peerA.commitPreparedResync({ onBeforeCommit: () => { throw new Error('resync init wg fail'); } }),
    /resync init wg fail/
  );
  assert.equal(peerA.generation, 0);
  assert.equal(peerA.tick, 2);
  assert.equal(peerA.getWireGuardPskBase64(), psk2);

  const rOk = peerB.completeResync(prep.complete);
  const iOk = peerA.commitPreparedResync();
  assert.equal(iOk.pskBase64, rOk.pskBase64);
  assert.equal(peerA.generation, 1);
  assert.equal(peerB.generation, 1);
});

test('v0.3.0 sentinel regressions: completeResync digest cache, pre-auth challenge non-eviction, maxGenJump, and hybrid u>=p', () => {
  const { peerA, peerB, idA } = makePeerPair('sess-sent-v3', { enableLayerBHopping: true, maxGenJump: 10 });
  const init1 = peerA.proposeResync();
  const { challenge: ch1 } = peerB.handleResyncInit(init1);
  const prep1 = peerA.prepareResyncComplete(ch1);
  peerB.completeResync(prep1.complete);
  peerA.commitPreparedResync();

  // Tampered COMPLETE reusing recent nonce_i_b64 must NOT hit _lastResyncCache
  const { sig: _s1, ...body1 } = prep1.complete;
  const forgedComp = resignRatchetMessage({ ...body1, confirm_mac: 'b'.repeat(96) }, idA);
  assert.throws(() => peerB.completeResync(forgedComp), /Unknown or already consumed/);

  // Advancing tick clears _lastResyncCache so replaying exact old COMPLETE fails
  const nextF = peerA.proposeSealed('A');
  const { ackFrame: nextAck } = peerB.acceptSealed(nextF);
  peerA.finalizeSealed(nextAck);
  assert.throws(() => peerB.completeResync(prep1.complete), /Unknown or already consumed/);

  // maxGenJump enforced on handleResyncInit
  const farInit = peerA.proposeResync();
  const { sig: _fs, ...farBody } = farInit;
  const reSignedFar = resignRatchetMessage({ ...farBody, initiator_gen: 50 }, idA);
  assert.throws(() => peerB.handleResyncInit(reSignedFar), /safe bounds/);

  // Fill challenge table to capacity (8) with valid INITs, then send forged INIT -> must NOT evict oldest valid challenge!
  const validNonces = [];
  for (let i = 0; i < 8; i++) {
    const im = peerA.proposeResync();
    validNonces.push(im.nonce_i_b64);
    peerB.handleResyncInit(im);
  }
  assert.equal(peerB.getStateSnapshot().pending_challenges, 8);
  const fakeInit = { ...peerA.proposeResync(), sig: { ...init1.sig, value: Buffer.alloc(3309).toString('base64') } };
  assert.throws(() => peerB.handleResyncInit(fakeInit), /FAILED/);
  assert.equal(peerB._pendingChallenges.has(validNonces[0]), true, 'Pre-auth forged INIT must NOT evict valid challenge');

  // 9th valid INIT DOES evict the oldest (capacity enforcement post-auth)
  const ninth = peerA.proposeResync();
  peerB.handleResyncInit(ninth);
  assert.equal(peerB.getStateSnapshot().pending_challenges, 8);
  assert.equal(peerB._pendingChallenges.has(validNonces[0]), false);

  // Hybrid X25519 u >= 2^255 - 19 (with MSB bit 255 clear!) and invalid secret key rejected
  const validHyb = hybridX25519MlKem1024Provider.keygen();
  const xPub = validHyb.publicKey.subarray(4, 48);
  const mqPub = validHyb.publicKey.subarray(48);
  const pBytes = Buffer.alloc(32, 0xff);
  pBytes[0] = 0xed; // 2^255 - 19 in little-endian
  pBytes[31] = 0x7f; // MSB clear
  const hdr = Buffer.alloc(4);
  hdr.writeUInt32BE(44, 0);
  const nonCanonHybPub = Buffer.concat([hdr, xPub.subarray(0, 12), pBytes, mqPub]);
  assert.throws(() => hybridX25519MlKem1024Provider.validatePublicKey(nonCanonHybPub), /u-coordinate >= 2\^255-19/);
  assert.throws(() => hybridX25519MlKem1024Provider.validateSecretKey(Buffer.alloc(16)), /secret key|truncated|DER|ASN/i);
});

test('security regressions: self-peer, delimiter sessionId, missing root, non-canonical base64, rollback, and destroy()', () => {
  const idA = generateNodeKeyPair('node:peer-a');
  const idB = generateNodeKeyPair('node:peer-b');
  const bootA = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const bootB = StaggeredPqRatchet.createBootstrapKeys({ enableLayerBHopping: true });
  const root = crypto.randomBytes(48);
  const remoteAMap = Object.fromEntries(Object.entries(bootA.B_map).map(([k, v]) => [k, v.publicKey]));
  const remoteBMap = Object.fromEntries(Object.entries(bootB.B_map).map(([k, v]) => [k, v.publicKey]));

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

  // Missing or < 32 B initialRootSecret rejected
  assert.throws(() => new QWeave({
    sessionId: 'sess-no-root',
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idB),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootB.A.publicKey,
    remoteLayerBPubMap: remoteBMap,
    enableLayerBHopping: true
  }), /initialRootSecret/);
  assert.throws(() => new QWeave({
    sessionId: 'sess-short-root',
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idB),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootB.A.publicKey,
    remoteLayerBPubMap: remoteBMap,
    initialRootSecret: crypto.randomBytes(16),
    enableLayerBHopping: true
  }), /at least 32 bytes/);

  const { peerA, peerB } = makePeerPair('sess-regress-v3', { enableLayerBHopping: true, allowDebugExportForTest: true });
  const prop1 = peerA.proposeRotation('A');
  assert.throws(
    () => peerB.acceptProposal({ ...prop1, sig: { ...prop1.sig, value: `${prop1.sig.value}\n` } }),
    /Invalid canonical base64/
  );
  // Truncated next_public_key_b64 rejected before commit
  assert.throws(
    () => peerB.acceptProposal({ ...prop1, next_public_key_b64: Buffer.alloc(16).toString('base64') }),
    /Invalid ML-KEM-768 public key length/
  );
  const snap1 = peerB.exportSealedState();
  const { ack } = peerB.acceptProposal(prop1);
  peerA.finalizeAck(ack);
  assert.throws(() => peerB.importSealedState(snap1, { requireMonotonic: true }), /rollback rejected/);

  // destroy() wipes _identitySecBuf, chainState, layer secrets, and blocks all subsequent operations
  peerA.destroy();
  assert.equal(peerA.getWireGuardPskBase64(), null);
  assert.ok(peerA.exportDebugStateForTest().chainState.every((b) => b === 0));
  assert.ok(peerA._identitySecBuf.every((b) => b === 0));
  assert.throws(() => peerA.proposeRotation('A'), /destroyed/);
  assert.throws(() => peerA.createDecoyFrame(), /destroyed/);
  assert.throws(() => peerA.exportSealedState(), /destroyed/);
});

test('qweave-monitor v0.3 alerts: delta-based errors, NO_MTLS, SESSION/LAYER_B mismatch, started_at, and missing ts', () => {
  const nowMs = Date.parse('2026-12-24T16:00:00.000Z');
  const baseStatus = {
    ok: true,
    session_id: 'sess-mon-v3',
    generation: 1,
    tick: 10,
    epoch_a: 6,
    epoch_b: 5,
    layer_b_alg: 'X25519+ML-KEM-1024',
    has_active_psk: true,
    psk_fingerprint: 'sha384:abcdef1234567890…',
    tls_mtls: true,
    pending_challenges: 0,
    rotations_ok: 10,
    rotations_failed: 1,
    resyncs_ok: 1,
    resyncs_failed: 0,
    desyncs_detected: 1,
    state_persist_failed: 0,
    started_at: new Date(nowMs - 60_000).toISOString(),
    last_rotation_at: new Date(nowMs - 30_000).toISOString(),
    last_error: null
  };

  // First sample (no prevSample) flags cumulative rotations_failed
  const first = evaluateSample({ local: baseStatus, peer: baseStatus, maxStaleSec: 300, nowMs });
  assert.ok(first.alerts.includes('LOCAL_ROTATIONS_FAILED'));

  // Subsequent sample with NO delta clears sticky error alert!
  const steady = evaluateSample({
    local: baseStatus,
    peer: baseStatus,
    prevSample: first,
    ping: { ok: true, transmitted: 3, received: 3, loss_pct: 0, avg_rtt_ms: 0.42 },
    memoryBytes: 32 * 1024 * 1024,
    maxStaleSec: 300,
    nowMs
  });
  assert.equal(steady.ok, true);
  assert.deepEqual(steady.alerts, []);
  const prom = formatPrometheusMetrics(steady);
  assert.ok(prom.includes('qweave_healthy 1'));
  assert.ok(prom.includes('qweave_tick{node="local"} 10'));
  assert.ok(prom.includes('qweave_tick_local 10'));
  assert.ok(prom.includes('qweave_ping_loss_pct 0'));

  // Verify Prometheus metric families are strictly contiguous (no interleaved families)
  const seenFamilies = new Set();
  let lastFamily = null;
  for (const line of prom.trim().split('\n')) {
    if (line.startsWith('#')) continue;
    const fam = line.split(/[\s{]/)[0];
    if (fam !== lastFamily) {
      assert.equal(seenFamilies.has(fam), false, `Prometheus family "${fam}" is interleaved!`);
      seenFamilies.add(fam);
      lastFamily = fam;
    }
  }

  // Transient UNREACHABLE recovery must NOT re-fire historical cumulative rotations_failed
  const downSample = evaluateSample({
    local: { ok: false, error: 'timeout' },
    peer: baseStatus,
    prevSample: steady,
    nowMs
  });
  const recovered = evaluateSample({
    local: baseStatus,
    peer: baseStatus,
    prevSample: downSample,
    nowMs
  });
  assert.equal(recovered.alerts.includes('LOCAL_ROTATIONS_FAILED'), false);

  // Undefined tls_mtls fails closed (triggers LOCAL_NO_MTLS)
  const missingMtls = evaluateSample({
    local: { ...baseStatus, tls_mtls: undefined },
    peer: baseStatus,
    prevSample: steady,
    nowMs
  });
  assert.ok(missingMtls.alerts.includes('LOCAL_NO_MTLS'));

  // Increasing error counter alerts again; NO_MTLS, SESSION_MISMATCH, LAYER_B_MISMATCH, CHALLENGES_HIGH, missing ts
  const bad = evaluateSample({
    local: {
      ...baseStatus,
      tls_mtls: false,
      pending_challenges: 6,
      rotations_failed: 2,
      state_persist_failed: 1,
      last_rotation_at: null,
      started_at: null
    },
    peer: {
      ...baseStatus,
      session_id: 'sess-other',
      layer_b_alg: 'ML-KEM-768',
      last_rotation_at: null,
      started_at: new Date(nowMs - 600_000).toISOString()
    },
    prevSample: steady,
    nowMs
  });
  for (const code of [
    'LOCAL_NO_MTLS',
    'LOCAL_CHALLENGES_HIGH',
    'LOCAL_STATE_PERSIST_FAILED',
    'LOCAL_ROTATIONS_FAILED',
    'LOCAL_STALE_ROTATION',
    'PEER_STALE_ROTATION',
    'SESSION_MISMATCH',
    'LAYER_B_MISMATCH'
  ]) {
    assert.ok(bad.alerts.includes(code), `Missing expected alert ${code} in ${JSON.stringify(bad.alerts)}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qweave-mon-test-'));
  try {
    const logPath = path.join(tmpDir, 'monitor.ndjson');
    fs.writeFileSync(logPath, `${JSON.stringify(steady)}\n${JSON.stringify(bad)}\n`);
    const summary = summarizeLog(logPath);
    assert.equal(summary.samples, 2);
    assert.equal(summary.alert_samples, 1);
    assert.equal(summary.max_rotations_failed, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
