'use strict';

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { generateNodeKeyPair, publicKeyDescriptor } from '../src/crypto.mjs';
import {
  StaggeredPqRatchet,
  buildStaggeredSchedule,
  mlKem768Provider,
  hybridX25519MlKem1024Provider
} from '../src/ratchet.mjs';

function makePeerPair(sessionId = 'sess-wg0-nodeA-nodeB', opts = {}) {
  const idA = generateNodeKeyPair('node:peer-a');
  const idB = generateNodeKeyPair('node:peer-b');
  const bootA = StaggeredPqRatchet.createBootstrapKeys(opts);
  const bootB = StaggeredPqRatchet.createBootstrapKeys(opts);
  const root = crypto.randomBytes(48);

  const peerA = new StaggeredPqRatchet({
    sessionId,
    localIdentityKey: idA,
    remotePublicKey: publicKeyDescriptor(idB),
    localBootstrapKeys: bootA,
    remoteLayerAPub: bootB.A.publicKey,
    remoteLayerBPub: bootB.B.publicKey,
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
