'use strict';

import crypto from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { canonicalizeJcs, sha384Hex, sha384Prefixed } from './jcs.mjs';
import { TPTP_PROTO, TPTP_ALG, ML_DSA_65_SIG_BYTES, validatePublicKeyDescriptor } from './crypto.mjs';

function packPair(first, second) {
  const a = Buffer.from(first);
  const b = Buffer.from(second);
  const hdr = Buffer.alloc(4);
  hdr.writeUInt32BE(a.length, 0);
  return Buffer.concat([hdr, a, b]);
}

function unpackPair(packed) {
  const buf = Buffer.from(packed);
  if (buf.length < 4) throw new Error('Truncated hybrid buffer.');
  const lenA = buf.readUInt32BE(0);
  if (4 + lenA > buf.length) throw new Error('Invalid hybrid buffer length prefix.');
  return [buf.subarray(4, 4 + lenA), buf.subarray(4 + lenA)];
}

function hkdfSha384(ikm, salt, info, outLen = 32) {
  return Buffer.from(crypto.hkdfSync('sha384', Buffer.from(ikm), Buffer.from(salt), Buffer.from(info, 'utf8'), outLen));
}

function zeroize(buf) {
  if (buf && (Buffer.isBuffer(buf) || buf instanceof Uint8Array)) {
    buf.fill(0);
  }
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

/**
 * Layer A default provider: NIST FIPS 203 ML-KEM-768 (fast lattice KEM).
 */
export const mlKem768Provider = Object.freeze({
  name: 'ML-KEM-768',
  keygen() {
    const { publicKey, secretKey } = ml_kem768.keygen();
    return { publicKey: Buffer.from(publicKey), secretKey: Buffer.from(secretKey) };
  },
  encapsulate(publicKey) {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(new Uint8Array(publicKey));
    return { cipherText: Buffer.from(cipherText), sharedSecret: Buffer.from(sharedSecret) };
  },
  decapsulate(cipherText, secretKey) {
    const ss = ml_kem768.decapsulate(new Uint8Array(cipherText), new Uint8Array(secretKey));
    return Buffer.from(ss);
  }
});

/**
 * Layer B default provider: Hybrid classical X25519 + NIST FIPS 203 ML-KEM-1024.
 * Swappable with any custom KEM adapter (e.g., Rosenpass / Classic McEliece / HQC).
 */
export const hybridX25519MlKem1024Provider = Object.freeze({
  name: 'X25519+ML-KEM-1024',
  keygen() {
    const xk = crypto.generateKeyPairSync('x25519');
    const xPub = xk.publicKey.export({ type: 'spki', format: 'der' });
    const xSec = xk.privateKey.export({ type: 'pkcs8', format: 'der' });
    const mq = ml_kem1024.keygen();
    return {
      publicKey: packPair(xPub, mq.publicKey),
      secretKey: packPair(xSec, mq.secretKey)
    };
  },
  encapsulate(publicKey) {
    const [xPubDer, mqPub] = unpackPair(publicKey);
    const peerX = crypto.createPublicKey({ key: xPubDer, format: 'der', type: 'spki' });
    const eph = crypto.generateKeyPairSync('x25519');
    const ephPubDer = eph.publicKey.export({ type: 'spki', format: 'der' });
    const xSs = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: peerX });
    const { cipherText: mqCt, sharedSecret: mqSs } = ml_kem1024.encapsulate(new Uint8Array(mqPub));
    const combined = hkdfSha384(
      Buffer.concat([xSs, Buffer.from(mqSs)]),
      Buffer.alloc(48),
      'tptp/1.0|hybrid-x25519-mlkem1024',
      32
    );
    zeroize(xSs);
    return {
      cipherText: packPair(ephPubDer, mqCt),
      sharedSecret: combined
    };
  },
  decapsulate(cipherText, secretKey) {
    const [ephPubDer, mqCt] = unpackPair(cipherText);
    const [xSecDer, mqSec] = unpackPair(secretKey);
    const myX = crypto.createPrivateKey({ key: xSecDer, format: 'der', type: 'pkcs8' });
    const ephX = crypto.createPublicKey({ key: ephPubDer, format: 'der', type: 'spki' });
    const xSs = crypto.diffieHellman({ privateKey: myX, publicKey: ephX });
    const mqSs = ml_kem1024.decapsulate(new Uint8Array(mqCt), new Uint8Array(mqSec));
    const combined = hkdfSha384(
      Buffer.concat([xSs, Buffer.from(mqSs)]),
      Buffer.alloc(48),
      'tptp/1.0|hybrid-x25519-mlkem1024',
      32
    );
    zeroize(xSs);
    return combined;
  }
});

/**
 * Generates a perpetual staggered rotation schedule without any hard "reset to 1 layer" dip.
 * Default: Layer A every 120s (offset 0s), Layer B every 300s (offset 60s).
 */
export function buildStaggeredSchedule({
  durationSec = 900,
  layerAPeriodSec = 120,
  layerAOffsetSec = 0,
  layerBPeriodSec = 300,
  layerBOffsetSec = 60
} = {}) {
  if (layerAPeriodSec <= 0 || layerBPeriodSec <= 0 || durationSec < 0) {
    throw new Error('Periods must be > 0 and durationSec >= 0.');
  }
  const events = [];
  for (let t = layerAOffsetSec; t <= durationSec; t += layerAPeriodSec) {
    events.push({ atSec: t, layer: 'A' });
  }
  for (let t = layerBOffsetSec; t <= durationSec; t += layerBPeriodSec) {
    events.push({ atSec: t, layer: 'B' });
  }
  events.sort((a, b) => (a.atSec - b.atSec) || a.layer.localeCompare(b.layer));
  return events;
}

function buildRatchetSigningBytes(msgNoSig) {
  const domain = `${TPTP_PROTO}|${msgNoSig.type}|session:${msgNoSig.session_id}|tick:${msgNoSig.tick}|alg:${TPTP_ALG}\n`;
  return Buffer.from(domain + canonicalizeJcs(msgNoSig), 'utf8');
}

function signRatchetMsg(body, localIdentityKey) {
  const pubCheck = validatePublicKeyDescriptor(localIdentityKey);
  if (!pubCheck.ok) throw new Error(pubCheck.error);
  const sec = new Uint8Array(Buffer.from(localIdentityKey.secret_key_b64 || '', 'base64'));
  const preimage = buildRatchetSigningBytes(body);
  const sig = ml_dsa65.sign(new Uint8Array(preimage), sec);
  return {
    ...body,
    sig: {
      alg: TPTP_ALG,
      signer: localIdentityKey.signer,
      key_id: localIdentityKey.key_id,
      value: Buffer.from(sig).toString('base64')
    }
  };
}

function verifyRatchetMsg(msg, remotePublicKey, expectedType) {
  if (!msg || typeof msg !== 'object') throw new Error('Ratchet message must be an object.');
  if (msg.proto !== TPTP_PROTO) throw new Error(`Invalid proto "${msg.proto}".`);
  if (msg.type !== expectedType) throw new Error(`Expected message type "${expectedType}", got "${msg.type}".`);
  if (!msg.sig || msg.sig.alg !== TPTP_ALG) throw new Error(`Rejected signature alg "${msg?.sig?.alg}" (requires ${TPTP_ALG}).`);

  const pkCheck = validatePublicKeyDescriptor(remotePublicKey);
  if (!pkCheck.ok) throw new Error(pkCheck.error);
  if (msg.sig.key_id !== remotePublicKey.key_id) throw new Error('Unexpected remote signer key_id.');

  const sigBytes = Buffer.from(String(msg.sig.value || ''), 'base64');
  if (sigBytes.length !== ML_DSA_65_SIG_BYTES) throw new Error('Invalid ML-DSA-65 signature length.');

  const { sig: _sig, ...body } = msg;
  const preimage = buildRatchetSigningBytes(body);
  const ok = ml_dsa65.verify(new Uint8Array(sigBytes), new Uint8Array(preimage), pkCheck.publicKey);
  if (!ok) throw new Error(`ML-DSA-65 signature verification FAILED for ${expectedType}.`);
  return true;
}

function deriveRatchetStep({ sessionId, prevChain, nextLayerA, nextLayerB, epochA, epochB, tick, layerAAlg, layerBAlg }) {
  const ikm = Buffer.concat([nextLayerA, nextLayerB]);
  const chainInfo = `tptp/1.0|ratchet-chain|${sessionId}|A:${epochA}:${layerAAlg}|B:${epochB}:${layerBAlg}|t:${tick}`;
  const nextChain = hkdfSha384(ikm, prevChain, chainInfo, 48);
  const pskInfo = `tptp/1.0|wg-psk|${sessionId}|A:${epochA}|B:${epochB}|t:${tick}`;
  const nextPsk = hkdfSha384(ikm, nextChain, pskInfo, 32);
  const confirmMac = sha384Hex(`tptp/1.0|ratchet-confirm|${sessionId}|${epochA}|${epochB}|${tick}|${nextPsk.toString('hex')}`);
  return { nextChain, nextPsk, confirmMac };
}

/**
 * Perpetual staggered-offset, lockstep two-phase-commit post-quantum rolling PSK ratchet.
 * Both peers maintain identical 256-bit WireGuard PresharedKeys without resetting down to 1 layer.
 */
export class StaggeredPqRatchet {
  static createBootstrapKeys({
    layerAProvider = mlKem768Provider,
    layerBProvider = hybridX25519MlKem1024Provider
  } = {}) {
    return {
      A: layerAProvider.keygen(),
      B: layerBProvider.keygen()
    };
  }

  constructor({
    sessionId,
    localIdentityKey,
    remotePublicKey,
    localBootstrapKeys,
    remoteLayerAPub,
    remoteLayerBPub,
    layerAProvider = mlKem768Provider,
    layerBProvider = hybridX25519MlKem1024Provider,
    initialRootSecret = null
  }) {
    if (!sessionId || typeof sessionId !== 'string') throw new Error('sessionId is required.');
    if (!validatePublicKeyDescriptor(localIdentityKey).ok) throw new Error('Valid localIdentityKey is required.');
    if (!validatePublicKeyDescriptor(remotePublicKey).ok) throw new Error('Valid remotePublicKey is required.');

    this.sessionId = sessionId;
    this.localIdentityKey = localIdentityKey;
    this.remotePublicKey = remotePublicKey;
    this.providers = { A: layerAProvider, B: layerBProvider };

    this.localKeys = {
      A: { publicKey: Buffer.from(localBootstrapKeys.A.publicKey), secretKey: Buffer.from(localBootstrapKeys.A.secretKey) },
      B: { publicKey: Buffer.from(localBootstrapKeys.B.publicKey), secretKey: Buffer.from(localBootstrapKeys.B.secretKey) }
    };
    this.remotePubs = {
      A: Buffer.from(remoteLayerAPub),
      B: Buffer.from(remoteLayerBPub)
    };

    const seed = initialRootSecret ? Buffer.from(initialRootSecret) : Buffer.alloc(48, 0);
    this.chainState = hkdfSha384(seed, Buffer.alloc(48), `tptp/1.0|ratchet-genesis|${sessionId}`, 48);
    this.layerSecrets = { A: Buffer.alloc(32, 0), B: Buffer.alloc(32, 0) };
    this.activePsk = null;
    this.epochA = 0;
    this.epochB = 0;
    this.tick = 0;
    this.pendingProposal = null;
  }

  proposeRotation(layer) {
    if (layer !== 'A' && layer !== 'B') throw new Error('layer must be "A" or "B".');
    if (this.pendingProposal) throw new Error('Another ratchet proposal is already pending ACK.');

    const provider = this.providers[layer];
    const { cipherText, sharedSecret } = provider.encapsulate(this.remotePubs[layer]);
    const nextLocalKeyPair = provider.keygen();

    const nextEpochA = this.epochA + (layer === 'A' ? 1 : 0);
    const nextEpochB = this.epochB + (layer === 'B' ? 1 : 0);
    const nextTick = this.tick + 1;
    const nextLayerA = layer === 'A' ? sharedSecret : this.layerSecrets.A;
    const nextLayerB = layer === 'B' ? sharedSecret : this.layerSecrets.B;

    const { nextChain, nextPsk, confirmMac } = deriveRatchetStep({
      sessionId: this.sessionId,
      prevChain: this.chainState,
      nextLayerA,
      nextLayerB,
      epochA: nextEpochA,
      epochB: nextEpochB,
      tick: nextTick,
      layerAAlg: this.providers.A.name,
      layerBAlg: this.providers.B.name
    });

    this.pendingProposal = {
      layer,
      epochA: nextEpochA,
      epochB: nextEpochB,
      tick: nextTick,
      nextLayerSecret: sharedSecret,
      nextChain,
      nextPsk,
      confirmMac,
      nextLocalKeyPair
    };

    return signRatchetMsg({
      proto: TPTP_PROTO,
      type: 'RATCHET_PROPOSE',
      session_id: this.sessionId,
      layer,
      alg_suite: provider.name,
      epoch_a: nextEpochA,
      epoch_b: nextEpochB,
      tick: nextTick,
      ciphertext_b64: cipherText.toString('base64'),
      next_public_key_b64: nextLocalKeyPair.publicKey.toString('base64'),
      confirm_mac: confirmMac,
      issued_at: new Date().toISOString()
    }, this.localIdentityKey);
  }

  acceptProposal(proposalMsg) {
    // Verify signature & envelope FIRST (fail-closed — zero state mutation on error)
    verifyRatchetMsg(proposalMsg, this.remotePublicKey, 'RATCHET_PROPOSE');
    if (proposalMsg.session_id !== this.sessionId) throw new Error('Session ID mismatch.');
    const layer = proposalMsg.layer;
    if (layer !== 'A' && layer !== 'B') throw new Error('Invalid ratchet layer.');
    const provider = this.providers[layer];
    if (proposalMsg.alg_suite !== provider.name) {
      throw new Error(`Layer ${layer} algorithm mismatch: got "${proposalMsg.alg_suite}", expected "${provider.name}".`);
    }

    const expectedEpochA = this.epochA + (layer === 'A' ? 1 : 0);
    const expectedEpochB = this.epochB + (layer === 'B' ? 1 : 0);
    const expectedTick = this.tick + 1;
    if (proposalMsg.epoch_a !== expectedEpochA || proposalMsg.epoch_b !== expectedEpochB || proposalMsg.tick !== expectedTick) {
      throw new Error(`Out-of-sequence tuple (${proposalMsg.epoch_a},${proposalMsg.epoch_b},${proposalMsg.tick}), expected (${expectedEpochA},${expectedEpochB},${expectedTick}).`);
    }

    const cipherText = Buffer.from(String(proposalMsg.ciphertext_b64 || ''), 'base64');
    const sharedSecret = provider.decapsulate(cipherText, this.localKeys[layer].secretKey);
    const nextLayerA = layer === 'A' ? sharedSecret : this.layerSecrets.A;
    const nextLayerB = layer === 'B' ? sharedSecret : this.layerSecrets.B;

    const { nextChain, nextPsk, confirmMac } = deriveRatchetStep({
      sessionId: this.sessionId,
      prevChain: this.chainState,
      nextLayerA,
      nextLayerB,
      epochA: expectedEpochA,
      epochB: expectedEpochB,
      tick: expectedTick,
      layerAAlg: this.providers.A.name,
      layerBAlg: this.providers.B.name
    });

    if (!timingSafeHexEqual(confirmMac, proposalMsg.confirm_mac)) {
      zeroize(sharedSecret);
      zeroize(nextChain);
      zeroize(nextPsk);
      throw new Error('confirm_mac mismatch (KEM ciphertext tampered or key derivation diverged).');
    }

    // Rotate own keypair for forward secrecy & post-compromise healing on next turn
    const nextLocalKeyPair = provider.keygen();
    const oldSecret = this.layerSecrets[layer];
    const oldChain = this.chainState;
    const oldPsk = this.activePsk;
    const oldLocalSec = this.localKeys[layer].secretKey;

    this.layerSecrets[layer] = sharedSecret;
    this.chainState = nextChain;
    this.activePsk = nextPsk;
    this.remotePubs[layer] = Buffer.from(String(proposalMsg.next_public_key_b64 || ''), 'base64');
    this.localKeys[layer] = nextLocalKeyPair;
    this.epochA = expectedEpochA;
    this.epochB = expectedEpochB;
    this.tick = expectedTick;

    zeroize(oldSecret);
    zeroize(oldChain);
    zeroize(oldPsk);
    zeroize(oldLocalSec);

    const ack = signRatchetMsg({
      proto: TPTP_PROTO,
      type: 'RATCHET_ACK',
      session_id: this.sessionId,
      layer,
      epoch_a: expectedEpochA,
      epoch_b: expectedEpochB,
      tick: expectedTick,
      confirm_mac: confirmMac,
      next_public_key_b64: nextLocalKeyPair.publicKey.toString('base64'),
      issued_at: new Date().toISOString()
    }, this.localIdentityKey);

    return {
      ack,
      committed: true,
      epochA: this.epochA,
      epochB: this.epochB,
      tick: this.tick,
      pskBase64: this.activePsk.toString('base64'),
      pskBytes: Buffer.from(this.activePsk)
    };
  }

  finalizeAck(ackMsg) {
    verifyRatchetMsg(ackMsg, this.remotePublicKey, 'RATCHET_ACK');
    const p = this.pendingProposal;
    if (!p) throw new Error('No pending ratchet proposal to finalize.');
    if (ackMsg.session_id !== this.sessionId || ackMsg.layer !== p.layer) {
      throw new Error('ACK session or layer mismatch.');
    }
    if (ackMsg.epoch_a !== p.epochA || ackMsg.epoch_b !== p.epochB || ackMsg.tick !== p.tick) {
      throw new Error('ACK epoch/tick tuple mismatch.');
    }
    if (!timingSafeHexEqual(ackMsg.confirm_mac, p.confirmMac)) {
      throw new Error('ACK confirm_mac mismatch.');
    }

    const oldSecret = this.layerSecrets[p.layer];
    const oldChain = this.chainState;
    const oldPsk = this.activePsk;
    const oldLocalSec = this.localKeys[p.layer].secretKey;

    this.layerSecrets[p.layer] = p.nextLayerSecret;
    this.chainState = p.nextChain;
    this.activePsk = p.nextPsk;
    this.remotePubs[p.layer] = Buffer.from(String(ackMsg.next_public_key_b64 || ''), 'base64');
    this.localKeys[p.layer] = p.nextLocalKeyPair;
    this.epochA = p.epochA;
    this.epochB = p.epochB;
    this.tick = p.tick;
    this.pendingProposal = null;

    zeroize(oldSecret);
    zeroize(oldChain);
    zeroize(oldPsk);
    zeroize(oldLocalSec);

    return {
      committed: true,
      epochA: this.epochA,
      epochB: this.epochB,
      tick: this.tick,
      pskBase64: this.activePsk.toString('base64'),
      pskBytes: Buffer.from(this.activePsk)
    };
  }

  getWireGuardPskBase64() {
    if (!this.activePsk) return null;
    return this.activePsk.toString('base64');
  }

  getStateSnapshot() {
    return {
      session_id: this.sessionId,
      layer_a_alg: this.providers.A.name,
      layer_b_alg: this.providers.B.name,
      epoch_a: this.epochA,
      epoch_b: this.epochB,
      tick: this.tick,
      has_active_psk: Boolean(this.activePsk),
      psk_fingerprint: this.activePsk ? sha384Prefixed(this.activePsk).slice(0, 23) + '…' : null,
      pending: Boolean(this.pendingProposal)
    };
  }

  /**
   * Test-only state exporter to verify forward secrecy and post-compromise healing.
   */
  exportDebugStateForTest() {
    return {
      chainState: Buffer.from(this.chainState),
      layerA: Buffer.from(this.layerSecrets.A),
      layerB: Buffer.from(this.layerSecrets.B)
    };
  }
}
