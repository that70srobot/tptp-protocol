'use strict';

import crypto from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { canonicalizeJcs, sha384Hex, sha384Prefixed } from './jcs.mjs';
import { TPTP_PROTO, TPTP_ALG, ML_DSA_65_SIG_BYTES, validatePublicKeyDescriptor } from './crypto.mjs';

export const DEFAULT_WIRE_FRAME_BYTES = 12288;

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
 * Layer A default provider: NIST FIPS 203 ML-KEM-768 (Level 3 lattice KEM).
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
 * FIPS 203 ML-KEM-1024 (Level 5 lattice KEM).
 */
export const mlKem1024Provider = Object.freeze({
  name: 'ML-KEM-1024',
  keygen() {
    const { publicKey, secretKey } = ml_kem1024.keygen();
    return { publicKey: Buffer.from(publicKey), secretKey: Buffer.from(secretKey) };
  },
  encapsulate(publicKey) {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(new Uint8Array(publicKey));
    return { cipherText: Buffer.from(cipherText), sharedSecret: Buffer.from(sharedSecret) };
  },
  decapsulate(cipherText, secretKey) {
    const ss = ml_kem1024.decapsulate(new Uint8Array(cipherText), new Uint8Array(secretKey));
    return Buffer.from(ss);
  }
});

/**
 * Hybrid classical X25519 + NIST FIPS 203 ML-KEM-1024 (Level 5).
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
 * Default approved post-quantum allowlist for Layer B dynamic-tier hopping.
 */
export const DEFAULT_LAYER_B_POOL = Object.freeze([
  hybridX25519MlKem1024Provider,
  mlKem1024Provider,
  mlKem768Provider
]);

/**
 * Generates a deterministic perpetual staggered rotation schedule without any reset dip.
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

/**
 * Generates a staggered schedule with cryptographically random Layer B timing jitter
 * so passive observers cannot predict Layer B rotation windows on a stopwatch.
 */
export function buildJitteredSchedule({
  durationSec = 1800,
  layerAPeriodSec = 120,
  layerAOffsetSec = 0,
  layerBMinIntervalSec = 210,
  layerBMaxIntervalSec = 390,
  layerBFirstOffsetRange = [45, 90]
} = {}) {
  if (layerAPeriodSec <= 0 || layerBMinIntervalSec <= 0 || layerBMaxIntervalSec < layerBMinIntervalSec || durationSec < 0) {
    throw new Error('Invalid schedule bounds.');
  }
  const events = [];
  for (let t = layerAOffsetSec; t <= durationSec; t += layerAPeriodSec) {
    events.push({ atSec: t, layer: 'A' });
  }
  const [fMin, fMax] = layerBFirstOffsetRange;
  let bTime = fMax > fMin ? crypto.randomInt(fMin, fMax + 1) : fMin;
  while (bTime <= durationSec) {
    events.push({ atSec: bTime, layer: 'B' });
    const step = layerBMaxIntervalSec > layerBMinIntervalSec
      ? crypto.randomInt(layerBMinIntervalSec, layerBMaxIntervalSec + 1)
      : layerBMinIntervalSec;
    bTime += step;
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

function deriveControlAeadKey(chainState, sessionId) {
  return hkdfSha384(chainState, Buffer.alloc(48), `tptp/1.0|ratchet-ctrl-aead|${sessionId}`, 32);
}

function encryptPaddedFrame(msgObj, chainState, sessionId, frameBytes = DEFAULT_WIRE_FRAME_BYTES) {
  const jsonBytes = Buffer.from(JSON.stringify(msgObj), 'utf8');
  if (4 + jsonBytes.length > frameBytes) {
    throw new Error(`Control message (${4 + jsonBytes.length} B) exceeds uniform frameBytes (${frameBytes} B).`);
  }
  const padded = Buffer.alloc(frameBytes);
  padded.writeUInt32BE(jsonBytes.length, 0);
  jsonBytes.copy(padded, 4);
  if (4 + jsonBytes.length < frameBytes) {
    crypto.randomFillSync(padded, 4 + jsonBytes.length, frameBytes - 4 - jsonBytes.length);
  }

  const key = deriveControlAeadKey(chainState, sessionId);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(`tptp/1.0|ratchet-frame|${sessionId}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(padded), cipher.final()]);
  const tag = cipher.getAuthTag();
  zeroize(key);
  zeroize(padded);

  return {
    proto: TPTP_PROTO,
    type: 'RATCHET_FRAME',
    iv_b64: iv.toString('base64'),
    tag_b64: tag.toString('base64'),
    ct_b64: ct.toString('base64')
  };
}

function decryptPaddedFrame(frameObj, chainState, sessionId) {
  if (!frameObj || typeof frameObj !== 'object' || frameObj.proto !== TPTP_PROTO || frameObj.type !== 'RATCHET_FRAME') {
    throw new Error('Invalid RATCHET_FRAME envelope.');
  }
  const iv = Buffer.from(String(frameObj.iv_b64 || ''), 'base64');
  const tag = Buffer.from(String(frameObj.tag_b64 || ''), 'base64');
  const ct = Buffer.from(String(frameObj.ct_b64 || ''), 'base64');
  if (iv.length !== 12 || tag.length !== 16 || ct.length < 4) {
    throw new Error('Malformed RATCHET_FRAME lengths.');
  }
  const key = deriveControlAeadKey(chainState, sessionId);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(`tptp/1.0|ratchet-frame|${sessionId}`, 'utf8'));
  decipher.setAuthTag(tag);
  let padded;
  try {
    padded = Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    zeroize(key);
    throw new Error('RATCHET_FRAME authentication FAILED.');
  }
  zeroize(key);
  const len = padded.readUInt32BE(0);
  if (4 + len > padded.length) {
    zeroize(padded);
    throw new Error('Corrupt inner length prefix inside RATCHET_FRAME.');
  }
  const parsed = JSON.parse(padded.subarray(4, 4 + len).toString('utf8'));
  zeroize(padded);
  return parsed;
}

function resolveLayerBPool({ layerBProvider, layerBPool, enableLayerBHopping }) {
  if (Array.isArray(layerBPool) && layerBPool.length > 0) return layerBPool;
  if (enableLayerBHopping) return [...DEFAULT_LAYER_B_POOL];
  return [layerBProvider || hybridX25519MlKem1024Provider];
}

/**
 * Q Weave — perpetual staggered-offset, lockstep two-phase-commit post-quantum rolling PSK ratchet.
 * Supports allowlisted Layer B dynamic-tier hopping, timing jitter, and uniform-padded
 * AES-256-GCM encrypted control frames so wire observers are blind to algorithm switches.
 */
export class QWeave {
  static createBootstrapKeys({
    layerAProvider = mlKem768Provider,
    layerBProvider = hybridX25519MlKem1024Provider,
    layerBPool = null,
    enableLayerBHopping = false
  } = {}) {
    const pool = resolveLayerBPool({ layerBProvider, layerBPool, enableLayerBHopping });
    const bBySuite = {};
    for (const p of pool) {
      bBySuite[p.name] = p.keygen();
    }
    const primaryB = bBySuite[pool[0].name];
    return {
      A: layerAProvider.keygen(),
      B: primaryB,
      B_map: bBySuite
    };
  }

  constructor({
    sessionId,
    localIdentityKey,
    remotePublicKey,
    localBootstrapKeys,
    remoteLayerAPub,
    remoteLayerBPub = null,
    remoteLayerBPubMap = null,
    layerAProvider = mlKem768Provider,
    layerBProvider = hybridX25519MlKem1024Provider,
    layerBPool = null,
    enableLayerBHopping = false,
    initialRootSecret = null
  }) {
    if (!sessionId || typeof sessionId !== 'string') throw new Error('sessionId is required.');
    if (!validatePublicKeyDescriptor(localIdentityKey).ok) throw new Error('Valid localIdentityKey is required.');
    if (!validatePublicKeyDescriptor(remotePublicKey).ok) throw new Error('Valid remotePublicKey is required.');

    this.sessionId = sessionId;
    this.localIdentityKey = localIdentityKey;
    this.remotePublicKey = remotePublicKey;
    this.layerAProvider = layerAProvider;
    this.layerBPool = resolveLayerBPool({ layerBProvider, layerBPool, enableLayerBHopping });
    this.layerBMap = new Map(this.layerBPool.map((p) => [p.name, p]));
    this.activeLayerBAlg = this.layerBPool[0].name;

    this.localKeyA = {
      publicKey: Buffer.from(localBootstrapKeys.A.publicKey),
      secretKey: Buffer.from(localBootstrapKeys.A.secretKey)
    };
    this.remotePubA = Buffer.from(remoteLayerAPub);

    this.localKeysB = new Map();
    this.remotePubsB = new Map();
    for (const p of this.layerBPool) {
      const localKp = localBootstrapKeys.B_map?.[p.name] || (this.layerBPool.length === 1 ? localBootstrapKeys.B : null);
      const remotePub = remoteLayerBPubMap?.[p.name] || (this.layerBPool.length === 1 ? remoteLayerBPub : null);
      if (!localKp || !remotePub) {
        throw new Error(`Missing bootstrap keys for Layer B suite "${p.name}".`);
      }
      this.localKeysB.set(p.name, {
        publicKey: Buffer.from(localKp.publicKey),
        secretKey: Buffer.from(localKp.secretKey)
      });
      this.remotePubsB.set(p.name, Buffer.from(remotePub));
    }

    const seed = initialRootSecret ? Buffer.from(initialRootSecret) : Buffer.alloc(48, 0);
    this.chainState = hkdfSha384(seed, Buffer.alloc(48), `tptp/1.0|ratchet-genesis|${sessionId}`, 48);
    this.layerSecrets = { A: Buffer.alloc(32, 0), B: Buffer.alloc(32, 0) };
    this.activePsk = null;
    this.epochA = 0;
    this.epochB = 0;
    this.tick = 0;
    this.pendingProposal = null;
  }

  _pickLayerBProvider(requestedSuite = null) {
    if (requestedSuite) {
      const p = this.layerBMap.get(requestedSuite);
      if (!p) throw new Error(`Layer B suite "${requestedSuite}" is not in approved allowlist.`);
      return p;
    }
    if (this.layerBPool.length === 1) return this.layerBPool[0];
    return this.layerBPool[crypto.randomInt(0, this.layerBPool.length)];
  }

  proposeRotation(layer, { algSuite = null } = {}) {
    if (layer !== 'A' && layer !== 'B') throw new Error('layer must be "A" or "B".');
    if (this.pendingProposal) throw new Error('Another ratchet proposal is already pending ACK.');

    const provider = layer === 'A' ? this.layerAProvider : this._pickLayerBProvider(algSuite);
    const remotePub = layer === 'A' ? this.remotePubA : this.remotePubsB.get(provider.name);
    const { cipherText, sharedSecret } = provider.encapsulate(remotePub);
    const nextLocalKeyPair = provider.keygen();

    const nextEpochA = this.epochA + (layer === 'A' ? 1 : 0);
    const nextEpochB = this.epochB + (layer === 'B' ? 1 : 0);
    const nextTick = this.tick + 1;
    const nextLayerA = layer === 'A' ? sharedSecret : this.layerSecrets.A;
    const nextLayerB = layer === 'B' ? sharedSecret : this.layerSecrets.B;
    const nextBAlg = layer === 'B' ? provider.name : this.activeLayerBAlg;

    const { nextChain, nextPsk, confirmMac } = deriveRatchetStep({
      sessionId: this.sessionId,
      prevChain: this.chainState,
      nextLayerA,
      nextLayerB,
      epochA: nextEpochA,
      epochB: nextEpochB,
      tick: nextTick,
      layerAAlg: this.layerAProvider.name,
      layerBAlg: nextBAlg
    });

    this.pendingProposal = {
      layer,
      algSuite: provider.name,
      nextBAlg,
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

  acceptProposal(proposalMsg, { onBeforeCommit = null } = {}) {
    // Verify signature & envelope FIRST (fail-closed — zero state mutation on error)
    verifyRatchetMsg(proposalMsg, this.remotePublicKey, 'RATCHET_PROPOSE');
    if (proposalMsg.session_id !== this.sessionId) throw new Error('Session ID mismatch.');
    const layer = proposalMsg.layer;
    if (layer !== 'A' && layer !== 'B') throw new Error('Invalid ratchet layer.');

    const provider = layer === 'A'
      ? (proposalMsg.alg_suite === this.layerAProvider.name ? this.layerAProvider : null)
      : this.layerBMap.get(proposalMsg.alg_suite);
    if (!provider) {
      throw new Error(`Layer ${layer} algorithm mismatch or disallowed suite: "${proposalMsg.alg_suite}".`);
    }

    const expectedEpochA = this.epochA + (layer === 'A' ? 1 : 0);
    const expectedEpochB = this.epochB + (layer === 'B' ? 1 : 0);
    const expectedTick = this.tick + 1;
    if (proposalMsg.epoch_a !== expectedEpochA || proposalMsg.epoch_b !== expectedEpochB || proposalMsg.tick !== expectedTick) {
      throw new Error(`Out-of-sequence tuple (${proposalMsg.epoch_a},${proposalMsg.epoch_b},${proposalMsg.tick}), expected (${expectedEpochA},${expectedEpochB},${expectedTick}).`);
    }

    const cipherText = Buffer.from(String(proposalMsg.ciphertext_b64 || ''), 'base64');
    const mySecretKey = layer === 'A' ? this.localKeyA.secretKey : this.localKeysB.get(provider.name).secretKey;
    const sharedSecret = provider.decapsulate(cipherText, mySecretKey);
    const nextLayerA = layer === 'A' ? sharedSecret : this.layerSecrets.A;
    const nextLayerB = layer === 'B' ? sharedSecret : this.layerSecrets.B;
    const nextBAlg = layer === 'B' ? provider.name : this.activeLayerBAlg;

    const { nextChain, nextPsk, confirmMac } = deriveRatchetStep({
      sessionId: this.sessionId,
      prevChain: this.chainState,
      nextLayerA,
      nextLayerB,
      epochA: expectedEpochA,
      epochB: expectedEpochB,
      tick: expectedTick,
      layerAAlg: this.layerAProvider.name,
      layerBAlg: nextBAlg
    });

    if (!timingSafeHexEqual(confirmMac, proposalMsg.confirm_mac)) {
      zeroize(sharedSecret);
      zeroize(nextChain);
      zeroize(nextPsk);
      throw new Error('confirm_mac mismatch (KEM ciphertext tampered or key derivation diverged).');
    }

    if (onBeforeCommit) {
      try {
        onBeforeCommit(nextPsk.toString('base64'));
      } catch (err) {
        zeroize(sharedSecret);
        zeroize(nextChain);
        zeroize(nextPsk);
        throw err;
      }
    }

    const nextLocalKeyPair = provider.keygen();
    const oldSecret = this.layerSecrets[layer];
    const oldChain = this.chainState;
    const oldPsk = this.activePsk;
    const oldLocalSec = mySecretKey;

    this.layerSecrets[layer] = sharedSecret;
    this.chainState = nextChain;
    this.activePsk = nextPsk;
    if (layer === 'A') {
      this.remotePubA = Buffer.from(String(proposalMsg.next_public_key_b64 || ''), 'base64');
      this.localKeyA = nextLocalKeyPair;
    } else {
      this.remotePubsB.set(provider.name, Buffer.from(String(proposalMsg.next_public_key_b64 || ''), 'base64'));
      this.localKeysB.set(provider.name, nextLocalKeyPair);
      this.activeLayerBAlg = provider.name;
    }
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
      alg_suite: provider.name,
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
      algSuite: provider.name,
      pskBase64: this.activePsk.toString('base64'),
      pskBytes: Buffer.from(this.activePsk)
    };
  }

  finalizeAck(ackMsg, { onBeforeCommit = null } = {}) {
    verifyRatchetMsg(ackMsg, this.remotePublicKey, 'RATCHET_ACK');
    const p = this.pendingProposal;
    if (!p) throw new Error('No pending ratchet proposal to finalize.');
    if (ackMsg.session_id !== this.sessionId || ackMsg.layer !== p.layer) {
      throw new Error('ACK session or layer mismatch.');
    }
    if (ackMsg.alg_suite !== p.algSuite) {
      throw new Error(`ACK alg_suite mismatch: got "${ackMsg.alg_suite}", expected "${p.algSuite}".`);
    }
    if (ackMsg.epoch_a !== p.epochA || ackMsg.epoch_b !== p.epochB || ackMsg.tick !== p.tick) {
      throw new Error('ACK epoch/tick tuple mismatch.');
    }
    if (!timingSafeHexEqual(ackMsg.confirm_mac, p.confirmMac)) {
      throw new Error('ACK confirm_mac mismatch.');
    }

    if (onBeforeCommit) {
      onBeforeCommit(p.nextPsk.toString('base64'));
    }

    const oldSecret = this.layerSecrets[p.layer];
    const oldChain = this.chainState;
    const oldPsk = this.activePsk;
    const oldLocalSec = p.layer === 'A'
      ? this.localKeyA.secretKey
      : this.localKeysB.get(p.algSuite).secretKey;

    this.layerSecrets[p.layer] = p.nextLayerSecret;
    this.chainState = p.nextChain;
    this.activePsk = p.nextPsk;
    if (p.layer === 'A') {
      this.remotePubA = Buffer.from(String(ackMsg.next_public_key_b64 || ''), 'base64');
      this.localKeyA = p.nextLocalKeyPair;
    } else {
      this.remotePubsB.set(p.algSuite, Buffer.from(String(ackMsg.next_public_key_b64 || ''), 'base64'));
      this.localKeysB.set(p.algSuite, p.nextLocalKeyPair);
      this.activeLayerBAlg = p.algSuite;
    }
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
      algSuite: p.algSuite,
      pskBase64: this.activePsk.toString('base64'),
      pskBytes: Buffer.from(this.activePsk)
    };
  }

  /**
   * Encrypts & pads a control message into a fixed-size AES-256-GCM RATCHET_FRAME
   * so passive observers cannot detect rotation algorithm or size transitions.
   */
  sealControlEnvelope(msgObj, { frameBytes = DEFAULT_WIRE_FRAME_BYTES, chainKey = this.chainState } = {}) {
    return encryptPaddedFrame(msgObj, chainKey, this.sessionId, frameBytes);
  }

  openControlEnvelope(frameObj, { chainKey = this.chainState } = {}) {
    return decryptPaddedFrame(frameObj, chainKey, this.sessionId);
  }

  proposeSealed(layer, { algSuite = null, frameBytes = DEFAULT_WIRE_FRAME_BYTES } = {}) {
    const proposal = this.proposeRotation(layer, { algSuite });
    return this.sealControlEnvelope(proposal, { frameBytes, chainKey: this.chainState });
  }

  acceptSealed(frameObj, { frameBytes = DEFAULT_WIRE_FRAME_BYTES, onBeforeCommit = null } = {}) {
    const preCommitChain = Buffer.from(this.chainState);
    try {
      const proposal = this.openControlEnvelope(frameObj, { chainKey: preCommitChain });
      const res = this.acceptProposal(proposal, { onBeforeCommit });
      const ackFrame = this.sealControlEnvelope(res.ack, { frameBytes, chainKey: preCommitChain });
      return { ...res, ackFrame };
    } finally {
      zeroize(preCommitChain);
    }
  }

  finalizeSealed(ackFrameObj, { onBeforeCommit = null } = {}) {
    const ack = this.openControlEnvelope(ackFrameObj, { chainKey: this.chainState });
    return this.finalizeAck(ack, { onBeforeCommit });
  }

  /**
   * Zeroizes and clears an uncommitted pending proposal without altering activePsk or chainState.
   */
  abortPendingProposal() {
    const p = this.pendingProposal;
    if (!p) return false;
    zeroize(p.nextLayerSecret);
    zeroize(p.nextChain);
    zeroize(p.nextPsk);
    if (p.nextLocalKeyPair?.secretKey) zeroize(p.nextLocalKeyPair.secretKey);
    this.pendingProposal = null;
    return true;
  }

  getWireGuardPskBase64() {
    if (!this.activePsk) return null;
    return this.activePsk.toString('base64');
  }

  getStateSnapshot() {
    return {
      protocol_name: 'Q Weave',
      session_id: this.sessionId,
      layer_a_alg: this.layerAProvider.name,
      layer_b_alg: this.activeLayerBAlg,
      layer_b_allowlist: this.layerBPool.map((p) => p.name),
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

export const StaggeredPqRatchet = QWeave;
