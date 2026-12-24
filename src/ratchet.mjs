'use strict';

import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { canonicalizeJcs, sha384Hex } from './jcs.mjs';
import {
  TPTP_PROTO,
  TPTP_ALG,
  ML_DSA_65_SIG_BYTES,
  ML_DSA_65_SEC_BYTES,
  validatePublicKeyDescriptor,
  zeroize,
  decodeBase64Strict
} from './crypto.mjs';

export const DEFAULT_WIRE_FRAME_BYTES = 20480;
const ML_KEM_Q = 3329;
const ML_KEM_768_PUB_BYTES = 1184;
const ML_KEM_768_SEC_BYTES = 2400;
const ML_KEM_768_CT_BYTES = 1088;
const ML_KEM_1024_PUB_BYTES = 1568;
const ML_KEM_1024_SEC_BYTES = 3168;
const ML_KEM_1024_CT_BYTES = 1568;
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_PRIME = (1n << 255n) - 19n;
const X25519_LOW_ORDER_U = new Set([
  0n,
  1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n,
  X25519_PRIME - 1n
]);

const SESSION_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const PROVIDER_NAME_RE = /^[A-Za-z0-9.+_-]{1,64}$/;
const DIR_TAG_RE = /^[a-z0-9_-]{1,32}$/;
const MAX_SAFE_GEN = Number.MAX_SAFE_INTEGER - 1024;
const DEFAULT_MAX_GEN_JUMP = 1_000_000;
const CHALLENGE_TTL_MS = 30_000;
const CACHE_TTL_MS = 30_000;
const MAX_PENDING_CHALLENGES = 8;
const MAX_DECOY_SALTS = 512;

export function asUint8View(buf) {
  if (!ArrayBuffer.isView(buf)) {
    throw new TypeError('Expected Buffer or TypedArray view.');
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function assertProviderName(name) {
  if (typeof name !== 'string' || !PROVIDER_NAME_RE.test(name)) {
    throw new Error(`Invalid KEM provider name: "${name}".`);
  }
}

function assertDirTag(dirTag) {
  if (typeof dirTag !== 'string' || !DIR_TAG_RE.test(dirTag)) {
    throw new Error(`Invalid frame dirTag: "${dirTag}".`);
  }
}

function readLeBigInt(buf) {
  let out = 0n;
  for (let i = buf.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(buf[i]);
  }
  return out;
}

function assertMlKemPublicKey(pk, k, label) {
  const expected = 384 * k + 32;
  if (!(pk instanceof Uint8Array) || pk.length !== expected) {
    throw new Error(`Invalid ${label} public key length: got ${pk?.length ?? 0}, expected ${expected}.`);
  }
  const polyBytes = 384 * k;
  for (let i = 0; i < polyBytes; i += 3) {
    const d1 = pk[i] | ((pk[i + 1] & 0x0f) << 8);
    const d2 = (pk[i + 1] >> 4) | (pk[i + 2] << 4);
    if (d1 >= ML_KEM_Q || d2 >= ML_KEM_Q) {
      throw new Error(`Invalid ${label} public key: FIPS 203 coefficient >= ${ML_KEM_Q}.`);
    }
  }
}

export function assertCanonicalX25519Spki(buf, label = 'X25519 SPKI') {
  if (!(buf instanceof Uint8Array) || buf.length !== 44) {
    throw new Error(`Invalid ${label} length: got ${buf?.length ?? 0}, expected 44.`);
  }
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  if (!b.subarray(0, 12).equals(X25519_SPKI_PREFIX)) {
    throw new Error(`Invalid ${label}: non-canonical RFC 8410 header.`);
  }
  if ((b[43] & 0x80) !== 0) {
    throw new Error(`Invalid ${label}: MSB bit 255 must be cleared.`);
  }
  const u = readLeBigInt(b.subarray(12, 44));
  if (u >= X25519_PRIME) {
    throw new Error(`Invalid ${label}: non-canonical u-coordinate >= 2^255-19.`);
  }
  if (X25519_LOW_ORDER_U.has(u)) {
    throw new Error(`Invalid ${label}: rejected Curve25519 low-order point.`);
  }
  const keyObj = crypto.createPublicKey({ key: b, format: 'der', type: 'spki' });
  if (keyObj.asymmetricKeyType !== 'x25519') {
    throw new Error(`Invalid ${label}: asymmetricKeyType is not x25519.`);
  }
  const reExport = keyObj.export({ type: 'spki', format: 'der' });
  if (!reExport.equals(b)) {
    throw new Error(`Invalid ${label}: non-canonical DER encoding.`);
  }
  return keyObj;
}

export function lengthPrefixedConcat(parts) {
  const chunks = [];
  for (const part of parts) {
    const b = Buffer.isBuffer(part) ? part : Buffer.from(part.buffer, part.byteOffset, part.byteLength);
    const hdr = Buffer.alloc(4);
    hdr.writeUInt32BE(b.length, 0);
    chunks.push(hdr, b);
  }
  return Buffer.concat(chunks);
}

export function packPair(first, second) {
  const a = Buffer.from(first);
  const b = Buffer.from(second);
  const hdr = Buffer.alloc(4);
  hdr.writeUInt32BE(a.length, 0);
  try {
    return Buffer.concat([hdr, a, b]);
  } finally {
    zeroize(a);
    zeroize(b);
  }
}

export function unpackPairOwned(packed) {
  const isBuf = Buffer.isBuffer(packed);
  const buf = isBuf ? packed : Buffer.from(packed);
  if (buf.length < 4) {
    if (!isBuf) zeroize(buf);
    throw new Error('Truncated hybrid buffer.');
  }
  const lenA = buf.readUInt32BE(0);
  if (4 + lenA > buf.length) {
    if (!isBuf) zeroize(buf);
    throw new Error('Invalid hybrid buffer length prefix.');
  }
  return {
    first: buf.subarray(4, 4 + lenA),
    second: buf.subarray(4 + lenA),
    cleanup: isBuf ? null : buf
  };
}

export function hkdfSha384(ikm, salt, info, outLen = 32) {
  const ikmView = Buffer.isBuffer(ikm) ? ikm : asUint8View(ikm);
  const saltView = Buffer.isBuffer(salt) ? salt : asUint8View(salt);
  return Buffer.from(crypto.hkdfSync('sha384', ikmView, saltView, Buffer.from(info, 'utf8'), outLen));
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function sessionScope(sessionId, generation = 0) {
  return `${sessionId}|gen:${generation}`;
}

function validateProviderPubKey(provider, pubBuf, label = 'public key') {
  if (!(pubBuf instanceof Uint8Array) || pubBuf.length === 0) {
    throw new Error(`Missing ${label} for ${provider.name}.`);
  }
  if (typeof provider.validatePublicKey === 'function') {
    provider.validatePublicKey(pubBuf);
  } else if (Number.isInteger(provider.publicKeyBytes) && pubBuf.length !== provider.publicKeyBytes) {
    throw new Error(`Invalid ${label} length for ${provider.name}: got ${pubBuf.length}, expected ${provider.publicKeyBytes}.`);
  }
}

function validateProviderSecKey(provider, secBuf, label = 'secret key') {
  if (!(secBuf instanceof Uint8Array) || secBuf.length === 0) {
    throw new Error(`Missing ${label} for ${provider.name}.`);
  }
  if (typeof provider.validateSecretKey === 'function') {
    provider.validateSecretKey(secBuf);
  } else if (Number.isInteger(provider.secretKeyBytes) && secBuf.length !== provider.secretKeyBytes) {
    throw new Error(`Invalid ${label} length for ${provider.name}: got ${secBuf.length}, expected ${provider.secretKeyBytes}.`);
  }
}

/**
 * Layer A default provider: NIST FIPS 203 ML-KEM-768 (Level 3 lattice KEM).
 */
export const mlKem768Provider = Object.freeze({
  name: 'ML-KEM-768',
  publicKeyBytes: ML_KEM_768_PUB_BYTES,
  secretKeyBytes: ML_KEM_768_SEC_BYTES,
  cipherTextBytes: ML_KEM_768_CT_BYTES,
  validatePublicKey(pk) {
    assertMlKemPublicKey(pk, 3, 'ML-KEM-768');
  },
  validateSecretKey(sk) {
    if (!(sk instanceof Uint8Array) || sk.length !== ML_KEM_768_SEC_BYTES) {
      throw new Error(`Invalid ML-KEM-768 secret key length: got ${sk?.length ?? 0}, expected ${ML_KEM_768_SEC_BYTES}.`);
    }
  },
  keygen() {
    const { publicKey, secretKey } = ml_kem768.keygen();
    try {
      return { publicKey: Buffer.from(publicKey), secretKey: Buffer.from(secretKey) };
    } finally {
      zeroize(secretKey);
    }
  },
  encapsulate(publicKey) {
    this.validatePublicKey(publicKey);
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(asUint8View(publicKey));
    try {
      return { cipherText: Buffer.from(cipherText), sharedSecret: Buffer.from(sharedSecret) };
    } finally {
      zeroize(sharedSecret);
    }
  },
  decapsulate(cipherText, secretKey) {
    if (!(cipherText instanceof Uint8Array) || cipherText.length !== ML_KEM_768_CT_BYTES) {
      throw new Error(`Invalid ML-KEM-768 ciphertext length: got ${cipherText?.length ?? 0}, expected ${ML_KEM_768_CT_BYTES}.`);
    }
    this.validateSecretKey(secretKey);
    const ss = ml_kem768.decapsulate(asUint8View(cipherText), asUint8View(secretKey));
    try {
      return Buffer.from(ss);
    } finally {
      zeroize(ss);
    }
  }
});

/**
 * FIPS 203 ML-KEM-1024 (Level 5 lattice KEM).
 */
export const mlKem1024Provider = Object.freeze({
  name: 'ML-KEM-1024',
  publicKeyBytes: ML_KEM_1024_PUB_BYTES,
  secretKeyBytes: ML_KEM_1024_SEC_BYTES,
  cipherTextBytes: ML_KEM_1024_CT_BYTES,
  validatePublicKey(pk) {
    assertMlKemPublicKey(pk, 4, 'ML-KEM-1024');
  },
  validateSecretKey(sk) {
    if (!(sk instanceof Uint8Array) || sk.length !== ML_KEM_1024_SEC_BYTES) {
      throw new Error(`Invalid ML-KEM-1024 secret key length: got ${sk?.length ?? 0}, expected ${ML_KEM_1024_SEC_BYTES}.`);
    }
  },
  keygen() {
    const { publicKey, secretKey } = ml_kem1024.keygen();
    try {
      return { publicKey: Buffer.from(publicKey), secretKey: Buffer.from(secretKey) };
    } finally {
      zeroize(secretKey);
    }
  },
  encapsulate(publicKey) {
    this.validatePublicKey(publicKey);
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(asUint8View(publicKey));
    try {
      return { cipherText: Buffer.from(cipherText), sharedSecret: Buffer.from(sharedSecret) };
    } finally {
      zeroize(sharedSecret);
    }
  },
  decapsulate(cipherText, secretKey) {
    if (!(cipherText instanceof Uint8Array) || cipherText.length !== ML_KEM_1024_CT_BYTES) {
      throw new Error(`Invalid ML-KEM-1024 ciphertext length: got ${cipherText?.length ?? 0}, expected ${ML_KEM_1024_CT_BYTES}.`);
    }
    this.validateSecretKey(secretKey);
    const ss = ml_kem1024.decapsulate(asUint8View(cipherText), asUint8View(secretKey));
    try {
      return Buffer.from(ss);
    } finally {
      zeroize(ss);
    }
  }
});

/**
 * Hybrid classical X25519 + NIST FIPS 203 ML-KEM-1024 (Level 5) with canonical RFC 8410 DER,
 * FIPS 203 §7.2 modulus checks, low-order rejection, and length-prefixed transcript combiner.
 */
export const hybridX25519MlKem1024Provider = Object.freeze({
  name: 'X25519+ML-KEM-1024',
  cipherTextBytes: 4 + 44 + ML_KEM_1024_CT_BYTES,
  validatePublicKey(pk) {
    const { first: xPubDer, second: mqPub, cleanup } = unpackPairOwned(pk);
    try {
      assertCanonicalX25519Spki(xPubDer, 'hybrid X25519 public key');
      assertMlKemPublicKey(mqPub, 4, 'hybrid ML-KEM-1024');
    } finally {
      zeroize(cleanup);
    }
  },
  validateSecretKey(sk) {
    const { first: xSecDer, second: mqSec, cleanup } = unpackPairOwned(sk);
    try {
      if (mqSec.length !== ML_KEM_1024_SEC_BYTES) {
        throw new Error(`Invalid hybrid ML-KEM-1024 secret key length: got ${mqSec.length}, expected ${ML_KEM_1024_SEC_BYTES}.`);
      }
      const keyObj = crypto.createPrivateKey({ key: xSecDer, format: 'der', type: 'pkcs8' });
      if (keyObj.asymmetricKeyType !== 'x25519') {
        throw new Error('Invalid hybrid X25519 secret key type.');
      }
    } finally {
      zeroize(cleanup);
    }
  },
  keygen() {
    const xk = crypto.generateKeyPairSync('x25519');
    let xSec = null;
    let mqSec = null;
    try {
      const xPub = xk.publicKey.export({ type: 'spki', format: 'der' });
      xSec = xk.privateKey.export({ type: 'pkcs8', format: 'der' });
      const mq = ml_kem1024.keygen();
      mqSec = mq.secretKey;
      return {
        publicKey: packPair(xPub, mq.publicKey),
        secretKey: packPair(xSec, mq.secretKey)
      };
    } finally {
      zeroize(xSec);
      zeroize(mqSec);
    }
  },
  encapsulate(publicKey) {
    const { first: xPubDer, second: mqPub, cleanup } = unpackPairOwned(publicKey);
    let xSs = null;
    let mqSs = null;
    let ikm = null;
    try {
      const peerX = assertCanonicalX25519Spki(xPubDer, 'hybrid X25519 peer public key');
      assertMlKemPublicKey(mqPub, 4, 'hybrid ML-KEM-1024');
      const eph = crypto.generateKeyPairSync('x25519');
      const ephPubDer = eph.publicKey.export({ type: 'spki', format: 'der' });
      xSs = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: peerX });
      if (xSs.every((b) => b === 0)) {
        throw new Error('Rejected all-zero X25519 shared secret.');
      }
      const enc = ml_kem1024.encapsulate(asUint8View(mqPub));
      mqSs = enc.sharedSecret;
      const mqCtBuf = Buffer.from(enc.cipherText);
      const txHash = sha384Hex(lengthPrefixedConcat([ephPubDer, xPubDer, mqCtBuf, mqPub]));
      ikm = Buffer.concat([xSs, asUint8View(mqSs)]);
      const combined = hkdfSha384(
        ikm,
        Buffer.alloc(48),
        `tptp/1.0|hybrid-x25519-mlkem1024|${txHash}`,
        32
      );
      return {
        cipherText: packPair(ephPubDer, mqCtBuf),
        sharedSecret: combined
      };
    } finally {
      zeroize(cleanup);
      zeroize(xSs);
      zeroize(mqSs);
      zeroize(ikm);
    }
  },
  decapsulate(cipherText, secretKey) {
    const { first: ephPubDer, second: mqCt, cleanup: ctCleanup } = unpackPairOwned(cipherText);
    const { first: xSecDer, second: mqSec, cleanup: skCleanup } = unpackPairOwned(secretKey);
    let xSs = null;
    let mqSs = null;
    let ikm = null;
    try {
      if (mqCt.length !== ML_KEM_1024_CT_BYTES) {
        throw new Error(`Invalid hybrid ML-KEM-1024 ciphertext length: got ${mqCt.length}, expected ${ML_KEM_1024_CT_BYTES}.`);
      }
      if (mqSec.length !== ML_KEM_1024_SEC_BYTES) {
        throw new Error(`Invalid hybrid ML-KEM-1024 secret key length: got ${mqSec.length}, expected ${ML_KEM_1024_SEC_BYTES}.`);
      }
      const ephX = assertCanonicalX25519Spki(ephPubDer, 'hybrid X25519 ephemeral public key');
      const myX = crypto.createPrivateKey({ key: xSecDer, format: 'der', type: 'pkcs8' });
      if (myX.asymmetricKeyType !== 'x25519') {
        throw new Error('Invalid hybrid X25519 key type on decapsulate.');
      }
      const myXPubDer = crypto.createPublicKey(myX).export({ type: 'spki', format: 'der' });
      xSs = crypto.diffieHellman({ privateKey: myX, publicKey: ephX });
      if (xSs.every((b) => b === 0)) {
        throw new Error('Rejected all-zero X25519 shared secret.');
      }
      mqSs = ml_kem1024.decapsulate(asUint8View(mqCt), asUint8View(mqSec));
      // FIPS 203 ML-KEM-1024 decapsulation key layout: dkPKE (384*4=1536) || ek (1568) || H(ek) (32) || z (32)
      const mqPubFromDk = typeof ml_kem1024.getPublicKey === 'function'
        ? ml_kem1024.getPublicKey(asUint8View(mqSec))
        : mqSec.subarray(384 * 4, 384 * 4 + ML_KEM_1024_PUB_BYTES);
      const txHash = sha384Hex(lengthPrefixedConcat([ephPubDer, myXPubDer, mqCt, mqPubFromDk]));
      ikm = Buffer.concat([xSs, asUint8View(mqSs)]);
      return hkdfSha384(
        ikm,
        Buffer.alloc(48),
        `tptp/1.0|hybrid-x25519-mlkem1024|${txHash}`,
        32
      );
    } finally {
      zeroize(ctCleanup);
      zeroize(skCleanup);
      zeroize(xSs);
      zeroize(mqSs);
      zeroize(ikm);
    }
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

export function buildJitteredSchedule({
  durationSec = 1800,
  layerAPeriodSec = 120,
  layerAMinIntervalSec = null,
  layerAMaxIntervalSec = null,
  layerAOffsetSec = 0,
  layerBMinIntervalSec = 210,
  layerBMaxIntervalSec = 390,
  layerBFirstOffsetRange = [45, 90]
} = {}) {
  if (layerBMinIntervalSec <= 0 || layerBMaxIntervalSec < layerBMinIntervalSec || durationSec < 0) {
    throw new Error('Invalid schedule bounds.');
  }
  const events = [];
  if (layerAMinIntervalSec !== null && layerAMaxIntervalSec !== null) {
    if (layerAMinIntervalSec <= 0 || layerAMaxIntervalSec < layerAMinIntervalSec) {
      throw new Error('Invalid Layer A jitter bounds.');
    }
    let aTime = layerAOffsetSec;
    while (aTime <= durationSec) {
      events.push({ atSec: aTime, layer: 'A' });
      const step = layerAMaxIntervalSec > layerAMinIntervalSec
        ? crypto.randomInt(layerAMinIntervalSec, layerAMaxIntervalSec + 1)
        : layerAMinIntervalSec;
      aTime += step;
    }
  } else {
    if (layerAPeriodSec <= 0) throw new Error('Invalid Layer A period.');
    for (let t = layerAOffsetSec; t <= durationSec; t += layerAPeriodSec) {
      events.push({ atSec: t, layer: 'A' });
    }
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
  let seqPart;
  if (msgNoSig.type === 'RATCHET_RESYNC_INIT') {
    seqPart = `gen:${msgNoSig.initiator_gen}`;
  } else if (msgNoSig.type && msgNoSig.type.startsWith('RATCHET_RESYNC_')) {
    seqPart = `gen:${msgNoSig.generation}`;
  } else {
    seqPart = `gen:${msgNoSig.generation}|tick:${msgNoSig.tick}`;
  }
  const domain = `${TPTP_PROTO}|${msgNoSig.type}|session:${msgNoSig.session_id}|${seqPart}|alg:${TPTP_ALG}\n`;
  return Buffer.from(domain + canonicalizeJcs(msgNoSig), 'utf8');
}

function signRatchetMsgWithKey(body, pubDesc, identitySecBuf) {
  const preimage = buildRatchetSigningBytes(body);
  const sig = ml_dsa65.sign(asUint8View(preimage), asUint8View(identitySecBuf));
  return {
    ...body,
    sig: {
      alg: TPTP_ALG,
      signer: pubDesc.signer,
      key_id: pubDesc.key_id,
      value: Buffer.from(sig).toString('base64')
    }
  };
}

function verifyRatchetMsg(msg, remotePublicKey, expectedType, expectedRecipientKeyId = null) {
  if (!msg || typeof msg !== 'object') throw new Error('Ratchet message must be an object.');
  if (msg.proto !== TPTP_PROTO) throw new Error(`Invalid proto "${msg.proto}".`);
  if (msg.type !== expectedType) throw new Error(`Expected message type "${expectedType}", got "${msg.type}".`);
  if (!msg.sig || typeof msg.sig !== 'object' || msg.sig.alg !== TPTP_ALG) {
    throw new Error(`Rejected signature alg "${msg?.sig?.alg}" (requires ${TPTP_ALG}).`);
  }

  const pkCheck = validatePublicKeyDescriptor(remotePublicKey);
  if (!pkCheck.ok) throw new Error(pkCheck.error);
  if (msg.sig.key_id !== remotePublicKey.key_id) throw new Error('Unexpected remote signer key_id.');
  if (msg.sig.signer !== remotePublicKey.signer) throw new Error('Unexpected remote signer name.');
  if (expectedRecipientKeyId !== null && msg.recipient_key_id !== expectedRecipientKeyId) {
    throw new Error('Unexpected recipient_key_id.');
  }

  const sigBytes = decodeBase64Strict(msg.sig.value, {
    expectedLen: ML_DSA_65_SIG_BYTES,
    label: 'ML-DSA-65 signature'
  });

  const { sig: _sig, ...body } = msg;
  const preimage = buildRatchetSigningBytes(body);
  const ok = ml_dsa65.verify(asUint8View(sigBytes), asUint8View(preimage), pkCheck.publicKey);
  if (!ok) throw new Error(`ML-DSA-65 signature verification FAILED for ${expectedType}.`);
  return true;
}

function computeHmacHex(keyBuf, msg) {
  return crypto.createHmac('sha384', keyBuf).update(msg, 'utf8').digest('hex');
}

function deriveRatchetStep({
  sessionId,
  prevChain,
  nextLayerA,
  nextLayerB,
  epochA,
  epochB,
  tick,
  layerAAlg,
  layerBAlg
}) {
  const ikm = Buffer.concat([nextLayerA, nextLayerB]);
  try {
    const chainInfo = `tptp/1.0|ratchet-chain|${sessionId}|A:${epochA}:${layerAAlg}|B:${epochB}:${layerBAlg}|t:${tick}`;
    const nextChain = hkdfSha384(ikm, prevChain, chainInfo, 48);
    const pskInfo = `tptp/1.0|wg-psk|${sessionId}|A:${epochA}:${layerAAlg}|B:${epochB}:${layerBAlg}|t:${tick}`;
    const nextPsk = hkdfSha384(ikm, nextChain, pskInfo, 32);
    const confirmKeyInfo = `tptp/1.0|ratchet-confirm-key|${sessionId}|A:${epochA}:${layerAAlg}|B:${epochB}:${layerBAlg}|t:${tick}`;
    const confirmKey = hkdfSha384(ikm, nextChain, confirmKeyInfo, 32);
    return { nextChain, nextPsk, confirmKey };
  } finally {
    zeroize(ikm);
  }
}

function computeProposeTxHash({ scope, epochA, epochB, tick, layer, algSuite, ciphertextB64, nextPubB64, recipientKeyId }) {
  return sha384Hex(canonicalizeJcs({
    scope,
    epoch_a: epochA,
    epoch_b: epochB,
    tick,
    layer,
    alg_suite: algSuite,
    ciphertext_b64: ciphertextB64,
    next_public_key_b64: nextPubB64,
    recipient_key_id: recipientKeyId
  }));
}

function computeProposeMac(confirmKey, proposeTxHash) {
  return computeHmacHex(confirmKey, `tptp/1.0|ratchet-confirm-propose|${proposeTxHash}`);
}

function computeAckMac(confirmKey, proposeTxHash, ackNextPubB64) {
  return computeHmacHex(confirmKey, `tptp/1.0|ratchet-confirm-ack|${proposeTxHash}|${sha384Hex(ackNextPubB64)}`);
}

function deriveFrameKey(secretKey, salt, label, sessionId, dirTag) {
  assertDirTag(dirTag);
  return hkdfSha384(secretKey, salt, `tptp/1.0|${label}|${sessionId}|${dirTag}`, 32);
}

function encryptPaddedFrame(msgObj, secretKey, keyLabel, sessionId, frameBytes = DEFAULT_WIRE_FRAME_BYTES, dirTag = 'propose') {
  assertDirTag(dirTag);
  if (!Number.isInteger(frameBytes) || frameBytes < 4) {
    throw new Error('frameBytes must be an integer >= 4.');
  }
  const jsonBytes = Buffer.from(JSON.stringify(msgObj), 'utf8');
  if (4 + jsonBytes.length > frameBytes) {
    zeroize(jsonBytes);
    throw new Error(`Control message (${4 + jsonBytes.length} B) exceeds uniform frameBytes (${frameBytes} B).`);
  }
  const padded = Buffer.alloc(frameBytes);
  const salt = crypto.randomBytes(32);
  const saltB64 = salt.toString('base64');
  let key = null;
  try {
    padded.writeUInt32BE(jsonBytes.length, 0);
    jsonBytes.copy(padded, 4);
    if (4 + jsonBytes.length < frameBytes) {
      crypto.randomFillSync(padded, 4 + jsonBytes.length, frameBytes - 4 - jsonBytes.length);
    }

    key = deriveFrameKey(secretKey, salt, keyLabel, sessionId, dirTag);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(`tptp/1.0|RATCHET_FRAME|${keyLabel}|${sessionId}|${dirTag}|${frameBytes}|${saltB64}`, 'utf8'));
    const ct = Buffer.concat([cipher.update(padded), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      proto: TPTP_PROTO,
      type: 'RATCHET_FRAME',
      salt_b64: saltB64,
      iv_b64: iv.toString('base64'),
      tag_b64: tag.toString('base64'),
      ct_b64: ct.toString('base64')
    };
  } finally {
    zeroize(key);
    zeroize(padded);
    zeroize(jsonBytes);
  }
}

function decryptPaddedFrame(
  frameObj,
  secretKey,
  keyLabel,
  sessionId,
  { expectedFrameBytes = DEFAULT_WIRE_FRAME_BYTES, dirTag = 'propose' } = {}
) {
  assertDirTag(dirTag);
  if (!frameObj || typeof frameObj !== 'object' || frameObj.proto !== TPTP_PROTO || frameObj.type !== 'RATCHET_FRAME') {
    throw new Error('Invalid RATCHET_FRAME envelope.');
  }
  const salt = decodeBase64Strict(frameObj.salt_b64, { expectedLen: 32, label: 'RATCHET_FRAME salt' });
  const iv = decodeBase64Strict(frameObj.iv_b64, { expectedLen: 12, label: 'RATCHET_FRAME iv' });
  const tag = decodeBase64Strict(frameObj.tag_b64, { expectedLen: 16, label: 'RATCHET_FRAME tag' });
  const ct = decodeBase64Strict(frameObj.ct_b64, { expectedLen: expectedFrameBytes, label: 'RATCHET_FRAME ct' });
  if (ct.length < 4) {
    throw new Error('Malformed RATCHET_FRAME ciphertext length.');
  }

  let key = null;
  let padded = null;
  try {
    key = deriveFrameKey(secretKey, salt, keyLabel, sessionId, dirTag);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(`tptp/1.0|RATCHET_FRAME|${keyLabel}|${sessionId}|${dirTag}|${ct.length}|${frameObj.salt_b64}`, 'utf8'));
    decipher.setAuthTag(tag);
    try {
      padded = Buffer.concat([decipher.update(ct), decipher.final()]);
    } catch {
      throw new Error('RATCHET_FRAME authentication FAILED.');
    }
    const len = padded.readUInt32BE(0);
    if (4 + len > padded.length) {
      throw new Error('Corrupt inner length prefix inside RATCHET_FRAME.');
    }
    return JSON.parse(padded.subarray(4, 4 + len).toString('utf8'));
  } finally {
    zeroize(key);
    zeroize(padded);
  }
}

function resolveLayerBPool({ layerBProvider, layerBPool, enableLayerBHopping }) {
  if (Array.isArray(layerBPool) && layerBPool.length > 0) return layerBPool;
  if (enableLayerBHopping) return [...DEFAULT_LAYER_B_POOL];
  return [layerBProvider || hybridX25519MlKem1024Provider];
}

function zeroizeChallengeEntry(entry) {
  if (!entry) return;
  if (entry.resyncKeyA?.secretKey) zeroize(entry.resyncKeyA.secretKey);
  if (entry.resyncKeyB?.secretKey) zeroize(entry.resyncKeyB.secretKey);
  if (entry.nextKeyA?.secretKey) zeroize(entry.nextKeyA.secretKey);
  if (entry.nextKeysB) {
    for (const kp of entry.nextKeysB.values()) {
      if (kp?.secretKey) zeroize(kp.secretKey);
    }
  }
}

function zeroizePreparedResync(prep) {
  if (!prep) return;
  zeroize(prep.ssA);
  zeroize(prep.ssB);
  zeroize(prep.nextChain);
  zeroize(prep.nextPsk);
}

function stripSig(msg) {
  const { sig: _sig, ...body } = msg;
  return body;
}

function formatCommitResult({ generation, epochA, epochB, tick, algSuite, activePsk, includePsk, extra = {} }) {
  const out = {
    committed: true,
    ...extra,
    epochA,
    epochB,
    tick,
    algSuite
  };
  if (generation !== undefined) out.generation = generation;
  if (includePsk && activePsk) {
    out.pskBase64 = activePsk.toString('base64');
    out.pskBytes = Buffer.from(activePsk);
  }
  return out;
}

/**
 * Q Weave v0.3 — hardened perpetual staggered-offset post-quantum rolling WireGuard PSK ratchet.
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
    let primaryA = null;
    try {
      for (const p of pool) {
        bBySuite[p.name] = p.keygen();
      }
      primaryA = layerAProvider.keygen();
      return {
        A: primaryA,
        B: bBySuite[pool[0].name],
        B_map: bBySuite
      };
    } catch (err) {
      if (primaryA?.secretKey) zeroize(primaryA.secretKey);
      for (const kp of Object.values(bBySuite)) {
        if (kp?.secretKey) zeroize(kp.secretKey);
      }
      throw err;
    }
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
    initialRootSecret = null,
    maxGenJump = DEFAULT_MAX_GEN_JUMP,
    allowUnsafeZeroRootForTest = false,
    allowDebugExportForTest = false
  }) {
    if (!sessionId || typeof sessionId !== 'string' || !SESSION_ID_RE.test(sessionId)) {
      throw new Error('sessionId must match /^[A-Za-z0-9._:-]{1,128}$/.');
    }
    if (!validatePublicKeyDescriptor(localIdentityKey).ok) throw new Error('Valid localIdentityKey is required.');
    if (!validatePublicKeyDescriptor(remotePublicKey).ok) throw new Error('Valid remotePublicKey is required.');
    if (localIdentityKey.key_id === remotePublicKey.key_id) {
      throw new Error('Cannot peer a node with its own identity key_id.');
    }

    assertProviderName(layerAProvider.name);
    const pool = resolveLayerBPool({ layerBProvider, layerBPool, enableLayerBHopping });
    for (const p of pool) assertProviderName(p.name);

    let idSecBuf = null;
    let seed = null;
    let localKeyA = null;
    let tempLASec = null;
    let tempLbSec = null;
    const localKeysB = new Map();
    const remotePubsB = new Map();
    let ok = false;

    try {
      idSecBuf = decodeBase64Strict(localIdentityKey.secret_key_b64 || '', {
        expectedLen: ML_DSA_65_SEC_BYTES,
        label: 'localIdentityKey.secret_key_b64'
      });

      if (initialRootSecret) {
        seed = Buffer.from(initialRootSecret);
        if (seed.length < 32) {
          throw new Error('initialRootSecret must be at least 32 bytes.');
        }
      } else if (allowUnsafeZeroRootForTest) {
        seed = Buffer.alloc(48, 0);
      } else {
        throw new Error('initialRootSecret (>= 32 bytes) is required.');
      }

      const lAPub = Buffer.from(localBootstrapKeys.A.publicKey);
      tempLASec = Buffer.from(localBootstrapKeys.A.secretKey);
      validateProviderPubKey(layerAProvider, lAPub, 'localBootstrapKeys.A.publicKey');
      validateProviderSecKey(layerAProvider, tempLASec, 'localBootstrapKeys.A.secretKey');
      localKeyA = { publicKey: lAPub, secretKey: tempLASec };
      tempLASec = null;

      const remotePubA = Buffer.from(remoteLayerAPub);
      validateProviderPubKey(layerAProvider, remotePubA, 'remoteLayerAPub');

      for (const p of pool) {
        const localKp = localBootstrapKeys.B_map?.[p.name] || (pool.length === 1 ? localBootstrapKeys.B : null);
        const remotePub = remoteLayerBPubMap?.[p.name] || (pool.length === 1 ? remoteLayerBPub : null);
        if (!localKp || !remotePub) {
          throw new Error(`Missing bootstrap keys for Layer B suite "${p.name}".`);
        }
        const lbPub = Buffer.from(localKp.publicKey);
        tempLbSec = Buffer.from(localKp.secretKey);
        const rBuf = Buffer.from(remotePub);
        validateProviderPubKey(p, lbPub, `localBootstrapKeys.B[${p.name}].publicKey`);
        validateProviderSecKey(p, tempLbSec, `localBootstrapKeys.B[${p.name}].secretKey`);
        validateProviderPubKey(p, rBuf, `remoteLayerBPub[${p.name}]`);
        localKeysB.set(p.name, { publicKey: lbPub, secretKey: tempLbSec });
        tempLbSec = null;
        remotePubsB.set(p.name, rBuf);
      }

      this.sessionId = sessionId;
      // Keep public-only identity descriptor; store secret key solely in zeroizable Buffer.
      this.localIdentityKey = {
        signer: localIdentityKey.signer,
        alg: localIdentityKey.alg || TPTP_ALG,
        fips: localIdentityKey.fips || 'FIPS-204',
        key_id: localIdentityKey.key_id,
        public_key_b64: localIdentityKey.public_key_b64,
        created_at: localIdentityKey.created_at || ''
      };
      this._identitySecBuf = idSecBuf;
      this.remotePublicKey = remotePublicKey;
      this.layerAProvider = layerAProvider;
      this.layerBPool = pool;
      this.layerBMap = new Map(pool.map((p) => [p.name, p]));
      this.activeLayerBAlg = pool[0].name;
      this.maxGenJump = Number.isSafeInteger(maxGenJump) && maxGenJump >= 1 ? maxGenJump : DEFAULT_MAX_GEN_JUMP;

      this.localKeyA = localKeyA;
      this.remotePubA = remotePubA;
      this.localKeysB = localKeysB;
      this.remotePubsB = remotePubsB;

      this._rootSeed = seed;
      this.chainState = hkdfSha384(seed, Buffer.alloc(48), `tptp/1.0|ratchet-genesis|${sessionId}`, 48);
      this.layerSecrets = { A: Buffer.alloc(32, 0), B: Buffer.alloc(32, 0) };
      this.activePsk = null;
      this.generation = 0;
      this.epochA = 0;
      this.epochB = 0;
      this.tick = 0;
      this.pendingProposal = null;
      this.pendingResync = null;
      this._pendingChallenges = new Map();
      this._seenDecoySalts = new Set();
      this._lastAckCache = null;
      this._lastResyncCache = null;
      this._destroyed = false;
      this._allowDebugExport = Boolean(allowDebugExportForTest);
      ok = true;
    } finally {
      if (!ok) {
        zeroize(idSecBuf);
        zeroize(seed);
        zeroize(tempLASec);
        zeroize(tempLbSec);
        if (localKeyA?.secretKey) zeroize(localKeyA.secretKey);
        for (const kp of localKeysB.values()) zeroize(kp.secretKey);
      }
    }
  }

  _assertAlive() {
    if (this._destroyed) {
      throw new Error('QWeave instance has been destroyed.');
    }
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

  _clearPendingChallenges() {
    for (const entry of this._pendingChallenges.values()) {
      zeroizeChallengeEntry(entry);
    }
    this._pendingChallenges.clear();
  }

  _evictExpiredChallenges() {
    const now = performance.now();
    for (const [k, entry] of this._pendingChallenges.entries()) {
      if (now - entry.createdMonoMs > CHALLENGE_TTL_MS) {
        zeroizeChallengeEntry(entry);
        this._pendingChallenges.delete(k);
      }
    }
  }

  _enforceChallengeCapacity() {
    while (this._pendingChallenges.size >= MAX_PENDING_CHALLENGES) {
      const oldestKey = this._pendingChallenges.keys().next().value;
      const oldest = this._pendingChallenges.get(oldestKey);
      zeroizeChallengeEntry(oldest);
      this._pendingChallenges.delete(oldestKey);
    }
  }

  _resetReplayCaches() {
    this._seenDecoySalts.clear();
  }

  proposeRotation(layer, { algSuite = null } = {}) {
    this._assertAlive();
    if (layer !== 'A' && layer !== 'B') throw new Error('layer must be "A" or "B".');
    if (this.pendingProposal) throw new Error('Another ratchet proposal is already pending ACK.');
    if (this.pendingResync) throw new Error('Cannot propose rotation while resync is pending.');

    const provider = layer === 'A' ? this.layerAProvider : this._pickLayerBProvider(algSuite);
    const remotePub = layer === 'A' ? this.remotePubA : this.remotePubsB.get(provider.name);

    let sharedSecret = null;
    let nextLocalKeyPair = null;
    let nextChain = null;
    let nextPsk = null;
    let confirmKey = null;
    let committedPending = false;
    try {
      const enc = provider.encapsulate(remotePub);
      sharedSecret = enc.sharedSecret;
      nextLocalKeyPair = provider.keygen();

      const nextEpochA = this.epochA + (layer === 'A' ? 1 : 0);
      const nextEpochB = this.epochB + (layer === 'B' ? 1 : 0);
      const nextTick = this.tick + 1;
      const nextLayerA = layer === 'A' ? sharedSecret : this.layerSecrets.A;
      const nextLayerB = layer === 'B' ? sharedSecret : this.layerSecrets.B;
      const nextBAlg = layer === 'B' ? provider.name : this.activeLayerBAlg;
      const scope = sessionScope(this.sessionId, this.generation);

      const derived = deriveRatchetStep({
        sessionId: scope,
        prevChain: this.chainState,
        nextLayerA,
        nextLayerB,
        epochA: nextEpochA,
        epochB: nextEpochB,
        tick: nextTick,
        layerAAlg: this.layerAProvider.name,
        layerBAlg: nextBAlg
      });
      nextChain = derived.nextChain;
      nextPsk = derived.nextPsk;
      confirmKey = derived.confirmKey;

      const ctB64 = enc.cipherText.toString('base64');
      const nextPubB64 = nextLocalKeyPair.publicKey.toString('base64');
      const proposeTxHash = computeProposeTxHash({
        scope,
        epochA: nextEpochA,
        epochB: nextEpochB,
        tick: nextTick,
        layer,
        algSuite: provider.name,
        ciphertextB64: ctB64,
        nextPubB64,
        recipientKeyId: this.remotePublicKey.key_id
      });
      const proposeMac = computeProposeMac(confirmKey, proposeTxHash);

      const msg = signRatchetMsgWithKey({
        proto: TPTP_PROTO,
        type: 'RATCHET_PROPOSE',
        session_id: this.sessionId,
        recipient_key_id: this.remotePublicKey.key_id,
        generation: this.generation,
        layer,
        alg_suite: provider.name,
        epoch_a: nextEpochA,
        epoch_b: nextEpochB,
        tick: nextTick,
        ciphertext_b64: ctB64,
        next_public_key_b64: nextPubB64,
        confirm_mac: proposeMac,
        issued_at: new Date().toISOString()
      }, this.localIdentityKey, this._identitySecBuf);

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
        confirmKey,
        proposeTxHash,
        nextLocalKeyPair
      };
      committedPending = true;
      return msg;
    } finally {
      if (!committedPending) {
        zeroize(sharedSecret);
        zeroize(nextChain);
        zeroize(nextPsk);
        zeroize(confirmKey);
        if (nextLocalKeyPair?.secretKey) zeroize(nextLocalKeyPair.secretKey);
      }
    }
  }

  acceptProposal(proposalMsg, { onBeforeCommit = null, includePsk = true } = {}) {
    this._assertAlive();
    // Cheap envelope & tuple checks BEFORE expensive ML-DSA-65 verification
    if (!proposalMsg || typeof proposalMsg !== 'object') throw new Error('Ratchet message must be an object.');
    if (proposalMsg.proto !== TPTP_PROTO || proposalMsg.type !== 'RATCHET_PROPOSE') {
      throw new Error('Invalid proposal message type.');
    }
    if (proposalMsg.session_id !== this.sessionId) throw new Error('Session ID mismatch.');
    if (proposalMsg.recipient_key_id !== this.localIdentityKey.key_id) throw new Error('Unexpected recipient_key_id.');
    if (!Number.isSafeInteger(proposalMsg.generation) || proposalMsg.generation !== this.generation) {
      throw new Error(`Out-of-sequence generation (${proposalMsg.generation} !== ${this.generation}).`);
    }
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

    const nextRemotePub = decodeBase64Strict(proposalMsg.next_public_key_b64, { label: 'proposal next_public_key_b64' });
    validateProviderPubKey(provider, nextRemotePub, 'proposal next_public_key_b64');
    const cipherText = decodeBase64Strict(proposalMsg.ciphertext_b64, {
      expectedLen: provider.cipherTextBytes ?? null,
      label: 'proposal ciphertext_b64'
    });

    verifyRatchetMsg(proposalMsg, this.remotePublicKey, 'RATCHET_PROPOSE', this.localIdentityKey.key_id);

    const mySecretKey = layer === 'A' ? this.localKeyA.secretKey : this.localKeysB.get(provider.name).secretKey;
    const scope = sessionScope(this.sessionId, this.generation);
    let sharedSecret = null;
    let nextChain = null;
    let nextPsk = null;
    let confirmKey = null;
    let nextLocalKeyPair = null;
    let committed = false;
    try {
      sharedSecret = provider.decapsulate(cipherText, mySecretKey);
      const nextLayerA = layer === 'A' ? sharedSecret : this.layerSecrets.A;
      const nextLayerB = layer === 'B' ? sharedSecret : this.layerSecrets.B;
      const nextBAlg = layer === 'B' ? provider.name : this.activeLayerBAlg;

      const derived = deriveRatchetStep({
        sessionId: scope,
        prevChain: this.chainState,
        nextLayerA,
        nextLayerB,
        epochA: expectedEpochA,
        epochB: expectedEpochB,
        tick: expectedTick,
        layerAAlg: this.layerAProvider.name,
        layerBAlg: nextBAlg
      });
      nextChain = derived.nextChain;
      nextPsk = derived.nextPsk;
      confirmKey = derived.confirmKey;

      const proposeTxHash = computeProposeTxHash({
        scope,
        epochA: expectedEpochA,
        epochB: expectedEpochB,
        tick: expectedTick,
        layer,
        algSuite: provider.name,
        ciphertextB64: proposalMsg.ciphertext_b64,
        nextPubB64: proposalMsg.next_public_key_b64,
        recipientKeyId: this.localIdentityKey.key_id
      });
      const expectedProposeMac = computeProposeMac(confirmKey, proposeTxHash);
      if (!timingSafeHexEqual(expectedProposeMac, proposalMsg.confirm_mac)) {
        throw new Error('confirm_mac mismatch (KEM ciphertext tampered or key derivation diverged).');
      }

      nextLocalKeyPair = provider.keygen();
      const ackNextPubB64 = nextLocalKeyPair.publicKey.toString('base64');
      // Direction-separated responder key-confirmation MAC (proves responder decapsulated ct!)
      const ackMac = computeAckMac(confirmKey, proposeTxHash, ackNextPubB64);

      const ack = signRatchetMsgWithKey({
        proto: TPTP_PROTO,
        type: 'RATCHET_ACK',
        session_id: this.sessionId,
        recipient_key_id: this.remotePublicKey.key_id,
        generation: this.generation,
        layer,
        alg_suite: provider.name,
        epoch_a: expectedEpochA,
        epoch_b: expectedEpochB,
        tick: expectedTick,
        confirm_mac: ackMac,
        next_public_key_b64: ackNextPubB64,
        issued_at: new Date().toISOString()
      }, this.localIdentityKey, this._identitySecBuf);

      // Tie-break simultaneous valid proposals ONLY AFTER full validation and before onBeforeCommit
      let abortLocalPending = false;
      if (this.pendingProposal) {
        if (this.localIdentityKey.key_id < this.remotePublicKey.key_id) {
          abortLocalPending = true;
        } else {
          const err = new Error('Simultaneous proposal conflict; keeping local proposal.');
          err.code = 'PROPOSE_CONFLICT';
          throw err;
        }
      }

      if (onBeforeCommit) {
        onBeforeCommit(nextPsk.toString('base64'));
      }
      if (abortLocalPending) {
        this.abortPendingProposal();
      }

      const oldSecret = this.layerSecrets[layer];
      const oldChain = this.chainState;
      const oldPsk = this.activePsk;
      const oldLocalSec = mySecretKey;

      this.layerSecrets[layer] = sharedSecret;
      this.chainState = nextChain;
      this.activePsk = nextPsk;
      if (layer === 'A') {
        this.remotePubA = nextRemotePub;
        this.localKeyA = nextLocalKeyPair;
      } else {
        this.remotePubsB.set(provider.name, nextRemotePub);
        this.localKeysB.set(provider.name, nextLocalKeyPair);
        this.activeLayerBAlg = provider.name;
      }
      this.epochA = expectedEpochA;
      this.epochB = expectedEpochB;
      this.tick = expectedTick;
      this._lastAckCache = null;
      this._lastResyncCache = null;
      this._resetReplayCaches();
      committed = true;

      zeroize(oldSecret);
      zeroize(oldChain);
      zeroize(oldPsk);
      zeroize(oldLocalSec);

      return formatCommitResult({
        epochA: this.epochA,
        epochB: this.epochB,
        tick: this.tick,
        algSuite: provider.name,
        activePsk: this.activePsk,
        includePsk,
        extra: { ack }
      });
    } finally {
      zeroize(confirmKey);
      if (!committed) {
        zeroize(sharedSecret);
        zeroize(nextChain);
        zeroize(nextPsk);
        if (nextLocalKeyPair?.secretKey) zeroize(nextLocalKeyPair.secretKey);
      }
    }
  }

  finalizeAck(ackMsg, { onBeforeCommit = null, includePsk = true } = {}) {
    this._assertAlive();
    const p = this.pendingProposal;
    if (!p) throw new Error('No pending ratchet proposal to finalize.');
    if (!ackMsg || typeof ackMsg !== 'object' || ackMsg.proto !== TPTP_PROTO || ackMsg.type !== 'RATCHET_ACK') {
      throw new Error('Invalid ACK message type.');
    }
    if (ackMsg.session_id !== this.sessionId || ackMsg.layer !== p.layer) {
      throw new Error('ACK session or layer mismatch.');
    }
    if (ackMsg.recipient_key_id !== this.localIdentityKey.key_id) {
      throw new Error('Unexpected ACK recipient_key_id.');
    }
    if (!Number.isSafeInteger(ackMsg.generation) || ackMsg.generation !== this.generation) {
      throw new Error(`ACK generation mismatch: got ${ackMsg.generation}, expected ${this.generation}.`);
    }
    if (ackMsg.alg_suite !== p.algSuite) {
      throw new Error(`ACK alg_suite mismatch: got "${ackMsg.alg_suite}", expected "${p.algSuite}".`);
    }
    if (ackMsg.epoch_a !== p.epochA || ackMsg.epoch_b !== p.epochB || ackMsg.tick !== p.tick) {
      throw new Error('ACK epoch/tick tuple mismatch.');
    }

    const provider = p.layer === 'A' ? this.layerAProvider : this.layerBMap.get(p.algSuite);
    const nextRemotePub = decodeBase64Strict(ackMsg.next_public_key_b64, { label: 'ACK next_public_key_b64' });
    validateProviderPubKey(provider, nextRemotePub, 'ACK next_public_key_b64');

    verifyRatchetMsg(ackMsg, this.remotePublicKey, 'RATCHET_ACK', this.localIdentityKey.key_id);

    const expectedAckMac = computeAckMac(p.confirmKey, p.proposeTxHash, ackMsg.next_public_key_b64);
    if (!timingSafeHexEqual(ackMsg.confirm_mac, expectedAckMac)) {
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
      this.remotePubA = nextRemotePub;
      this.localKeyA = p.nextLocalKeyPair;
    } else {
      this.remotePubsB.set(p.algSuite, nextRemotePub);
      this.localKeysB.set(p.algSuite, p.nextLocalKeyPair);
      this.activeLayerBAlg = p.algSuite;
    }
    this.epochA = p.epochA;
    this.epochB = p.epochB;
    this.tick = p.tick;
    zeroize(p.confirmKey);
    this.pendingProposal = null;
    this._lastAckCache = null;
    this._lastResyncCache = null;
    this._resetReplayCaches();

    zeroize(oldSecret);
    zeroize(oldChain);
    zeroize(oldPsk);
    zeroize(oldLocalSec);

    return formatCommitResult({
      epochA: this.epochA,
      epochB: this.epochB,
      tick: this.tick,
      algSuite: p.algSuite,
      activePsk: this.activePsk,
      includePsk
    });
  }

  // ---- Salted Fixed-Size AEAD Framing (Normal, Decoy, Resync) ----

  sealControlEnvelope(msgObj, { frameBytes = DEFAULT_WIRE_FRAME_BYTES, chainKey = this.chainState, dirTag = 'propose' } = {}) {
    this._assertAlive();
    return encryptPaddedFrame(msgObj, chainKey, 'ratchet-frame-key', sessionScope(this.sessionId, this.generation), frameBytes, dirTag);
  }

  openControlEnvelope(frameObj, { chainKey = this.chainState, expectedFrameBytes = DEFAULT_WIRE_FRAME_BYTES, dirTag = 'propose' } = {}) {
    this._assertAlive();
    return decryptPaddedFrame(frameObj, chainKey, 'ratchet-frame-key', sessionScope(this.sessionId, this.generation), { expectedFrameBytes, dirTag });
  }

  sealResyncFrame(msgObj, { frameBytes = DEFAULT_WIRE_FRAME_BYTES, dirTag = 'resync-init' } = {}) {
    this._assertAlive();
    return encryptPaddedFrame(msgObj, this._rootSeed, 'resync-frame-key', this.sessionId, frameBytes, dirTag);
  }

  openResyncFrame(frameObj, { frameBytes = DEFAULT_WIRE_FRAME_BYTES, dirTag = 'resync-init' } = {}) {
    this._assertAlive();
    return decryptPaddedFrame(frameObj, this._rootSeed, 'resync-frame-key', this.sessionId, { expectedFrameBytes: frameBytes, dirTag });
  }

  proposeSealed(layer, { algSuite = null, frameBytes = DEFAULT_WIRE_FRAME_BYTES } = {}) {
    this._assertAlive();
    const proposal = this.proposeRotation(layer, { algSuite });
    try {
      return this.sealControlEnvelope(proposal, { frameBytes, chainKey: this.chainState, dirTag: 'propose' });
    } catch (err) {
      this.abortPendingProposal();
      throw err;
    }
  }

  acceptSealed(frameObj, { frameBytes = DEFAULT_WIRE_FRAME_BYTES, onBeforeCommit = null, includePsk = true } = {}) {
    this._assertAlive();
    const propHash = sha384Hex(canonicalizeJcs(frameObj));
    if (this._lastAckCache &&
        this._lastAckCache.propHash === propHash &&
        performance.now() - this._lastAckCache.createdMonoMs <= CACHE_TTL_MS) {
      return {
        ...this._lastAckCache.meta,
        ackFrame: this._lastAckCache.ackFrame,
        committed: false,
        replayed: true
      };
    }

    const preCommitChain = Buffer.from(this.chainState);
    try {
      const proposal = this.openControlEnvelope(frameObj, {
        chainKey: preCommitChain,
        expectedFrameBytes: frameBytes,
        dirTag: 'propose'
      });
      const res = this.acceptProposal(proposal, { onBeforeCommit, includePsk });
      const ackFrame = this.sealControlEnvelope(res.ack, {
        frameBytes,
        chainKey: preCommitChain,
        dirTag: 'ack'
      });
      this._lastAckCache = {
        propHash,
        createdMonoMs: performance.now(),
        ackFrame,
        meta: {
          epochA: res.epochA,
          epochB: res.epochB,
          tick: res.tick,
          algSuite: res.algSuite,
          ack: res.ack
        }
      };
      return { ...res, ackFrame };
    } finally {
      zeroize(preCommitChain);
    }
  }

  finalizeSealed(ackFrameObj, { frameBytes = DEFAULT_WIRE_FRAME_BYTES, onBeforeCommit = null, includePsk = true } = {}) {
    this._assertAlive();
    const ack = this.openControlEnvelope(ackFrameObj, {
      chainKey: this.chainState,
      expectedFrameBytes: frameBytes,
      dirTag: 'ack'
    });
    return this.finalizeAck(ack, { onBeforeCommit, includePsk });
  }

  createDecoyFrame({ frameBytes = DEFAULT_WIRE_FRAME_BYTES, dirTag = 'decoy-req', nonceB64 = null } = {}) {
    this._assertAlive();
    if (dirTag !== 'decoy-req' && dirTag !== 'decoy-resp') {
      throw new Error('Decoy dirTag must be "decoy-req" or "decoy-resp".');
    }
    const nonce = nonceB64 || crypto.randomBytes(16).toString('base64');
    return {
      frame: this.sealControlEnvelope(
        { proto: TPTP_PROTO, type: 'RATCHET_DECOY', nonce_b64: nonce },
        { frameBytes, chainKey: this.chainState, dirTag }
      ),
      nonceB64: nonce
    };
  }

  verifyDecoyFrame(frameObj, { frameBytes = DEFAULT_WIRE_FRAME_BYTES, dirTag = 'decoy-req', expectedNonceB64 = null } = {}) {
    this._assertAlive();
    if (dirTag !== 'decoy-req' && dirTag !== 'decoy-resp') {
      throw new Error('Decoy dirTag must be "decoy-req" or "decoy-resp".');
    }
    const inner = this.openControlEnvelope(frameObj, {
      chainKey: this.chainState,
      expectedFrameBytes: frameBytes,
      dirTag
    });
    if (!inner || inner.proto !== TPTP_PROTO || inner.type !== 'RATCHET_DECOY') {
      throw new Error('Invalid RATCHET_DECOY payload.');
    }
    decodeBase64Strict(inner.nonce_b64, { expectedLen: 16, label: 'decoy nonce_b64' });
    if (expectedNonceB64 !== null && inner.nonce_b64 !== expectedNonceB64) {
      throw new Error('Decoy nonce mismatch.');
    }
    if (dirTag === 'decoy-req') {
      if (this._seenDecoySalts.has(frameObj.salt_b64)) {
        throw new Error('Replayed decoy frame rejected.');
      }
      if (this._seenDecoySalts.size >= MAX_DECOY_SALTS) {
        const oldest = this._seenDecoySalts.values().next().value;
        this._seenDecoySalts.delete(oldest);
      }
      this._seenDecoySalts.add(frameObj.salt_b64);
    }
    return { ok: true, nonceB64: inner.nonce_b64 };
  }

  abortPendingProposal() {
    const p = this.pendingProposal;
    if (!p) return false;
    zeroize(p.nextLayerSecret);
    zeroize(p.nextChain);
    zeroize(p.nextPsk);
    zeroize(p.confirmKey);
    if (p.nextLocalKeyPair?.secretKey) zeroize(p.nextLocalKeyPair.secretKey);
    this.pendingProposal = null;
    return true;
  }

  abortPendingResync() {
    const p = this.pendingResync;
    if (!p) return false;
    zeroizePreparedResync(p.prepared);
    if (p.nextKeyA?.secretKey) zeroize(p.nextKeyA.secretKey);
    if (p.nextKeysB) {
      for (const kp of p.nextKeysB.values()) {
        if (kp?.secretKey) zeroize(kp.secretKey);
      }
    }
    this.pendingResync = null;
    return true;
  }

  _deriveStateWrapKey(salt) {
    const ikm = Buffer.concat([this._identitySecBuf, this._rootSeed]);
    try {
      return hkdfSha384(
        ikm,
        salt,
        `tptp/1.0|qweave-state-wrap|${this.sessionId}|${this.localIdentityKey.key_id}`,
        32
      );
    } finally {
      zeroize(ikm);
    }
  }

  exportSealedState() {
    this._assertAlive();
    const localKeysB = {};
    for (const [suite, kp] of this.localKeysB.entries()) {
      localKeysB[suite] = {
        public_key_b64: kp.publicKey.toString('base64'),
        secret_key_b64: kp.secretKey.toString('base64')
      };
    }
    const remotePubsB = {};
    for (const [suite, pub] of this.remotePubsB.entries()) {
      remotePubsB[suite] = pub.toString('base64');
    }

    const payload = {
      session_id: this.sessionId,
      generation: this.generation,
      epoch_a: this.epochA,
      epoch_b: this.epochB,
      tick: this.tick,
      layer_a_alg: this.layerAProvider.name,
      active_layer_b_alg: this.activeLayerBAlg,
      chain_state_b64: this.chainState.toString('base64'),
      layer_a_secret_b64: this.layerSecrets.A.toString('base64'),
      layer_b_secret_b64: this.layerSecrets.B.toString('base64'),
      active_psk_b64: this.activePsk ? this.activePsk.toString('base64') : null,
      local_key_a: {
        public_key_b64: this.localKeyA.publicKey.toString('base64'),
        secret_key_b64: this.localKeyA.secretKey.toString('base64')
      },
      remote_pub_a_b64: this.remotePubA.toString('base64'),
      local_keys_b: localKeysB,
      remote_pubs_b: remotePubsB,
      saved_at: new Date().toISOString()
    };

    const salt = crypto.randomBytes(32);
    const saltB64 = salt.toString('base64');
    let plaintext = null;
    let wrapKey = null;
    try {
      plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
      wrapKey = this._deriveStateWrapKey(salt);
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', wrapKey, iv);
      cipher.setAAD(Buffer.from(`tptp/1.0|QWEAVE_STATE_V2|${this.sessionId}|${this.localIdentityKey.key_id}|${saltB64}`, 'utf8'));
      const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();

      return {
        proto: TPTP_PROTO,
        type: 'QWEAVE_STATE_V2',
        session_id: this.sessionId,
        key_id: this.localIdentityKey.key_id,
        salt_b64: saltB64,
        iv_b64: iv.toString('base64'),
        tag_b64: tag.toString('base64'),
        ct_b64: ct.toString('base64')
      };
    } finally {
      zeroize(wrapKey);
      zeroize(plaintext);
    }
  }

  importSealedState(envelope, { requireMonotonic = false } = {}) {
    this._assertAlive();
    if (!envelope || typeof envelope !== 'object') throw new Error('State envelope must be an object.');
    if (envelope.type === 'QWEAVE_STATE_V1') {
      throw new Error('Legacy QWEAVE_STATE_V1 state file is incompatible with Q Weave v0.3 (requires QWEAVE_STATE_V2).');
    }
    if (envelope.proto !== TPTP_PROTO || envelope.type !== 'QWEAVE_STATE_V2') {
      throw new Error(`Invalid state envelope type "${envelope.type}".`);
    }
    if (envelope.session_id !== this.sessionId) throw new Error('State envelope session_id mismatch.');
    if (envelope.key_id !== this.localIdentityKey.key_id) throw new Error('State envelope key_id mismatch.');

    const salt = decodeBase64Strict(envelope.salt_b64, { expectedLen: 32, label: 'state salt_b64' });
    const iv = decodeBase64Strict(envelope.iv_b64, { expectedLen: 12, label: 'state iv_b64' });
    const tag = decodeBase64Strict(envelope.tag_b64, { expectedLen: 16, label: 'state tag_b64' });
    const ct = decodeBase64Strict(envelope.ct_b64, { label: 'state ct_b64' });
    if (ct.length < 2) throw new Error('Malformed state envelope ciphertext.');

    let wrapKey = null;
    let plaintext = null;
    let chainState = null;
    let layerA = null;
    let layerB = null;
    let activePsk = null;
    let lAPub = null;
    let lASec = null;
    let nextRemotePubA = null;
    const nextLocalKeysB = new Map();
    const nextRemotePubsB = new Map();
    let tempLbSec = null;
    let committed = false;

    try {
      wrapKey = this._deriveStateWrapKey(salt);
      const decipher = crypto.createDecipheriv('aes-256-gcm', wrapKey, iv);
      decipher.setAAD(Buffer.from(`tptp/1.0|QWEAVE_STATE_V2|${this.sessionId}|${this.localIdentityKey.key_id}|${envelope.salt_b64}`, 'utf8'));
      decipher.setAuthTag(tag);
      try {
        plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
      } catch {
        throw new Error('State envelope authentication FAILED.');
      }

      const p = JSON.parse(plaintext.toString('utf8'));
      if (!p || typeof p !== 'object') throw new Error('Invalid state payload.');
      if (p.session_id !== this.sessionId) throw new Error('State payload session_id mismatch.');
      if (p.layer_a_alg !== this.layerAProvider.name) throw new Error('State payload layer_a_alg mismatch.');
      if (!this.layerBMap.has(p.active_layer_b_alg)) {
        throw new Error(`State payload active_layer_b_alg "${p.active_layer_b_alg}" not in allowlist.`);
      }
      if (!Number.isSafeInteger(p.generation) || p.generation < 0 || p.generation > MAX_SAFE_GEN ||
          !Number.isSafeInteger(p.epoch_a) || p.epoch_a < 0 || p.epoch_a > MAX_SAFE_GEN ||
          !Number.isSafeInteger(p.epoch_b) || p.epoch_b < 0 || p.epoch_b > MAX_SAFE_GEN ||
          !Number.isSafeInteger(p.tick) || p.tick < 0 || p.tick > MAX_SAFE_GEN) {
        throw new Error('Invalid generation/epoch/tick counters in state payload.');
      }
      if (p.generation === 0 && (p.epoch_a + p.epoch_b !== p.tick)) {
        throw new Error('Invalid generation-0 counter invariant.');
      }
      if (p.generation > 0 && (p.epoch_a < 1 || p.epoch_b < 1 || p.epoch_a + p.epoch_b !== p.tick + 1)) {
        throw new Error('Invalid generation>0 counter invariant.');
      }
      if (requireMonotonic && (p.generation < this.generation || (p.generation === this.generation && p.tick < this.tick))) {
        throw new Error(`State rollback rejected: (${p.generation},${p.tick}) < (${this.generation},${this.tick}).`);
      }

      chainState = decodeBase64Strict(p.chain_state_b64, { expectedLen: 48, label: 'state chain_state_b64' });
      layerA = decodeBase64Strict(p.layer_a_secret_b64, { expectedLen: 32, label: 'state layer_a_secret_b64' });
      layerB = decodeBase64Strict(p.layer_b_secret_b64, { expectedLen: 32, label: 'state layer_b_secret_b64' });
      activePsk = p.active_psk_b64 === null
        ? null
        : decodeBase64Strict(p.active_psk_b64, { expectedLen: 32, label: 'state active_psk_b64' });
      if ((p.tick === 0) !== (activePsk === null)) {
        throw new Error('Invalid active_psk presence for tick.');
      }

      if (!p.local_key_a) throw new Error('Missing Layer A keys in state payload.');
      lAPub = decodeBase64Strict(p.local_key_a.public_key_b64, { label: 'state local_key_a.public_key_b64' });
      validateProviderPubKey(this.layerAProvider, lAPub, 'state local_key_a.public_key_b64');
      lASec = decodeBase64Strict(p.local_key_a.secret_key_b64, { label: 'state local_key_a.secret_key_b64' });
      validateProviderSecKey(this.layerAProvider, lASec, 'state local_key_a.secret_key_b64');
      nextRemotePubA = decodeBase64Strict(p.remote_pub_a_b64, { label: 'state remote_pub_a_b64' });
      validateProviderPubKey(this.layerAProvider, nextRemotePubA, 'state remote_pub_a_b64');

      for (const provider of this.layerBPool) {
        const lEntry = p.local_keys_b?.[provider.name];
        const rEntry = p.remote_pubs_b?.[provider.name];
        if (!lEntry || !rEntry) {
          throw new Error(`Missing Layer B keys for suite "${provider.name}" in state payload.`);
        }
        const lbPub = decodeBase64Strict(lEntry.public_key_b64, { label: `state local_keys_b[${provider.name}].pub` });
        validateProviderPubKey(provider, lbPub, `state local_keys_b[${provider.name}].pub`);
        tempLbSec = decodeBase64Strict(lEntry.secret_key_b64, { label: `state local_keys_b[${provider.name}].sec` });
        validateProviderSecKey(provider, tempLbSec, `state local_keys_b[${provider.name}].sec`);
        const rbPub = decodeBase64Strict(rEntry, { label: `state remote_pubs_b[${provider.name}]` });
        validateProviderPubKey(provider, rbPub, `state remote_pubs_b[${provider.name}]`);
        nextLocalKeysB.set(provider.name, { publicKey: lbPub, secretKey: tempLbSec });
        tempLbSec = null;
        nextRemotePubsB.set(provider.name, rbPub);
      }

      this.abortPendingProposal();
      this.abortPendingResync();
      this._clearPendingChallenges();
      this._lastAckCache = null;
      this._lastResyncCache = null;
      this._resetReplayCaches();

      const oldChain = this.chainState;
      const oldA = this.layerSecrets.A;
      const oldB = this.layerSecrets.B;
      const oldPsk = this.activePsk;
      const oldLocalKeyASec = this.localKeyA.secretKey;
      const oldLocalKeysBSecs = [...this.localKeysB.values()].map((kp) => kp.secretKey);

      this.generation = p.generation;
      this.epochA = p.epoch_a;
      this.epochB = p.epoch_b;
      this.tick = p.tick;
      this.activeLayerBAlg = p.active_layer_b_alg;
      this.chainState = chainState;
      this.layerSecrets = { A: layerA, B: layerB };
      this.activePsk = activePsk;
      this.localKeyA = { publicKey: lAPub, secretKey: lASec };
      this.remotePubA = nextRemotePubA;
      this.localKeysB = nextLocalKeysB;
      this.remotePubsB = nextRemotePubsB;
      committed = true;

      zeroize(oldChain);
      zeroize(oldA);
      zeroize(oldB);
      zeroize(oldPsk);
      zeroize(oldLocalKeyASec);
      for (const s of oldLocalKeysBSecs) zeroize(s);

      return this.getStateSnapshot();
    } finally {
      zeroize(wrapKey);
      zeroize(plaintext);
      zeroize(tempLbSec);
      if (!committed) {
        zeroize(chainState);
        zeroize(layerA);
        zeroize(layerB);
        zeroize(activePsk);
        zeroize(lASec);
        for (const kp of nextLocalKeysB.values()) zeroize(kp.secretKey);
      }
    }
  }

  // ---- Clock-Free 3-Message Authenticated PQ Resync (INIT -> CHALLENGE -> COMPLETE) ----

  proposeResync({ algSuite = null } = {}) {
    this._assertAlive();
    this.abortPendingProposal();
    this.abortPendingResync();

    const chosenB = this._pickLayerBProvider(algSuite);
    const nonceI = crypto.randomBytes(32);
    let nextKeyA = null;
    const nextKeysB = new Map();
    const nextPubBMap = {};
    let saved = false;
    try {
      nextKeyA = this.layerAProvider.keygen();
      for (const p of this.layerBPool) {
        const kp = p.keygen();
        nextKeysB.set(p.name, kp);
        nextPubBMap[p.name] = kp.publicKey.toString('base64');
      }
      const msg = signRatchetMsgWithKey({
        proto: TPTP_PROTO,
        type: 'RATCHET_RESYNC_INIT',
        session_id: this.sessionId,
        recipient_key_id: this.remotePublicKey.key_id,
        initiator_gen: this.generation,
        nonce_i_b64: nonceI.toString('base64'),
        layer_a_alg: this.layerAProvider.name,
        layer_b_alg: chosenB.name,
        next_pub_a_b64: nextKeyA.publicKey.toString('base64'),
        next_pub_b_map: nextPubBMap
      }, this.localIdentityKey, this._identitySecBuf);

      const initHash = sha384Hex(canonicalizeJcs(stripSig(msg)));
      this.pendingResync = {
        initiatorGen: this.generation,
        nonceI,
        initHash,
        layerBAlg: chosenB.name,
        nextKeyA,
        nextKeysB,
        prepared: null
      };
      saved = true;
      return msg;
    } finally {
      if (!saved) {
        if (nextKeyA?.secretKey) zeroize(nextKeyA.secretKey);
        for (const kp of nextKeysB.values()) zeroize(kp.secretKey);
      }
    }
  }

  handleResyncInit(initMsg) {
    this._assertAlive();
    if (!initMsg || typeof initMsg !== 'object') throw new Error('Resync INIT must be an object.');
    if (initMsg.proto !== TPTP_PROTO || initMsg.type !== 'RATCHET_RESYNC_INIT') {
      throw new Error('Invalid resync INIT message type.');
    }
    if (initMsg.session_id !== this.sessionId) throw new Error('Resync INIT session_id mismatch.');
    if (initMsg.recipient_key_id !== this.localIdentityKey.key_id) {
      throw new Error('Resync INIT recipient_key_id mismatch.');
    }
    if (!initMsg.sig || typeof initMsg.sig !== 'object' ||
        initMsg.sig.alg !== TPTP_ALG ||
        initMsg.sig.key_id !== this.remotePublicKey.key_id ||
        initMsg.sig.signer !== this.remotePublicKey.signer) {
      throw new Error('Invalid resync INIT signer metadata.');
    }
    if (!Number.isSafeInteger(initMsg.initiator_gen) || initMsg.initiator_gen < 0 || initMsg.initiator_gen > MAX_SAFE_GEN) {
      throw new Error('Invalid resync initiator_gen.');
    }
    if (initMsg.layer_a_alg !== this.layerAProvider.name) throw new Error('Resync INIT layer_a_alg mismatch.');
    const layerBProvider = this.layerBMap.get(initMsg.layer_b_alg);
    if (!layerBProvider) throw new Error(`Resync INIT disallowed layer_b_alg: "${initMsg.layer_b_alg}".`);

    const nonceI = decodeBase64Strict(initMsg.nonce_i_b64, { expectedLen: 32, label: 'resync nonce_i_b64' });
    this._evictExpiredChallenges();
    if (this._pendingChallenges.has(initMsg.nonce_i_b64)) {
      throw new Error('Duplicate active resync nonce_i.');
    }

    const initPubA = decodeBase64Strict(initMsg.next_pub_a_b64, { label: 'resync INIT next_pub_a_b64' });
    validateProviderPubKey(this.layerAProvider, initPubA, 'resync INIT next_pub_a_b64');
    const initPubBMap = new Map();
    for (const p of this.layerBPool) {
      const b64 = initMsg.next_pub_b_map?.[p.name];
      const buf = decodeBase64Strict(b64, { label: `resync INIT next_pub_b_map[${p.name}]` });
      validateProviderPubKey(p, buf, `resync INIT next_pub_b_map[${p.name}]`);
      initPubBMap.set(p.name, buf);
    }

    verifyRatchetMsg(initMsg, this.remotePublicKey, 'RATCHET_RESYNC_INIT', this.localIdentityKey.key_id);

    this._evictExpiredChallenges();
    this._enforceChallengeCapacity();

    const targetGen = Math.max(this.generation, initMsg.initiator_gen) + 1;
    if (!Number.isSafeInteger(targetGen) || targetGen > MAX_SAFE_GEN || (targetGen - this.generation) > this.maxGenJump) {
      throw new Error('Resync target generation exceeds safe bounds.');
    }

    const nonceR = crypto.randomBytes(32);
    let resyncKeyA = null;
    let resyncKeyB = null;
    let nextKeyA = null;
    const nextKeysB = new Map();
    const nextPubBMap = {};
    let stored = false;
    try {
      resyncKeyA = this.layerAProvider.keygen();
      resyncKeyB = layerBProvider.keygen();
      nextKeyA = this.layerAProvider.keygen();
      for (const p of this.layerBPool) {
        const kp = p.keygen();
        nextKeysB.set(p.name, kp);
        nextPubBMap[p.name] = kp.publicKey.toString('base64');
      }
      const initHash = sha384Hex(canonicalizeJcs(stripSig(initMsg)));
      const challenge = signRatchetMsgWithKey({
        proto: TPTP_PROTO,
        type: 'RATCHET_RESYNC_CHALLENGE',
        session_id: this.sessionId,
        recipient_key_id: this.remotePublicKey.key_id,
        generation: targetGen,
        nonce_i_b64: initMsg.nonce_i_b64,
        nonce_r_b64: nonceR.toString('base64'),
        init_hash: initHash,
        layer_a_alg: this.layerAProvider.name,
        layer_b_alg: layerBProvider.name,
        resync_pub_a_b64: resyncKeyA.publicKey.toString('base64'),
        resync_pub_b_b64: resyncKeyB.publicKey.toString('base64'),
        next_pub_a_b64: nextKeyA.publicKey.toString('base64'),
        next_pub_b_map: nextPubBMap
      }, this.localIdentityKey, this._identitySecBuf);

      const challengeHash = sha384Hex(canonicalizeJcs(stripSig(challenge)));
      this._pendingChallenges.set(initMsg.nonce_i_b64, {
        createdMonoMs: performance.now(),
        generation: targetGen,
        nonceI,
        nonceR,
        initHash,
        challengeHash,
        layerBAlg: layerBProvider.name,
        resyncKeyA,
        resyncKeyB,
        nextKeyA,
        nextKeysB,
        initPubA,
        initPubBMap
      });
      stored = true;
      return { challenge };
    } finally {
      if (!stored) {
        if (resyncKeyA?.secretKey) zeroize(resyncKeyA.secretKey);
        if (resyncKeyB?.secretKey) zeroize(resyncKeyB.secretKey);
        if (nextKeyA?.secretKey) zeroize(nextKeyA.secretKey);
        for (const kp of nextKeysB.values()) zeroize(kp.secretKey);
      }
    }
  }

  /**
   * Step 3a (Initiator): Validates CHALLENGE and builds RATCHET_RESYNC_COMPLETE without committing yet.
   * Call commitPreparedResync() after the responder confirms receipt (or use respondResyncChallenge()).
   */
  prepareResyncComplete(challengeMsg) {
    this._assertAlive();
    const p = this.pendingResync;
    if (!p) throw new Error('No pending resync handshake.');
    if (!challengeMsg || typeof challengeMsg !== 'object' ||
        challengeMsg.proto !== TPTP_PROTO ||
        challengeMsg.type !== 'RATCHET_RESYNC_CHALLENGE') {
      throw new Error('Invalid resync CHALLENGE message type.');
    }
    if (challengeMsg.session_id !== this.sessionId) throw new Error('Resync CHALLENGE session_id mismatch.');
    if (challengeMsg.recipient_key_id !== this.localIdentityKey.key_id) {
      throw new Error('Resync CHALLENGE recipient_key_id mismatch.');
    }
    const expectedNonceIB64 = p.nonceI.toString('base64');
    if (challengeMsg.nonce_i_b64 !== expectedNonceIB64) throw new Error('Resync CHALLENGE nonce_i mismatch.');
    if (challengeMsg.init_hash !== p.initHash) throw new Error('Resync CHALLENGE init_hash mismatch.');
    const minTarget = Math.max(this.generation, p.initiatorGen) + 1;
    if (!Number.isSafeInteger(challengeMsg.generation) ||
        challengeMsg.generation < minTarget ||
        challengeMsg.generation > MAX_SAFE_GEN ||
        (challengeMsg.generation - this.generation) > this.maxGenJump) {
      throw new Error(`Invalid resync CHALLENGE generation: ${challengeMsg.generation} (expected >= ${minTarget}).`);
    }
    if (challengeMsg.layer_a_alg !== this.layerAProvider.name) throw new Error('Resync CHALLENGE layer_a_alg mismatch.');
    if (challengeMsg.layer_b_alg !== p.layerBAlg) {
      throw new Error(`Resync CHALLENGE layer_b_alg mismatch: got "${challengeMsg.layer_b_alg}", expected "${p.layerBAlg}".`);
    }
    const layerBProvider = this.layerBMap.get(p.layerBAlg);

    const nonceR = decodeBase64Strict(challengeMsg.nonce_r_b64, { expectedLen: 32, label: 'resync nonce_r_b64' });
    const resyncPubA = decodeBase64Strict(challengeMsg.resync_pub_a_b64, { label: 'resync_pub_a_b64' });
    validateProviderPubKey(this.layerAProvider, resyncPubA, 'resync_pub_a_b64');
    const resyncPubB = decodeBase64Strict(challengeMsg.resync_pub_b_b64, { label: 'resync_pub_b_b64' });
    validateProviderPubKey(layerBProvider, resyncPubB, 'resync_pub_b_b64');

    const respPubA = decodeBase64Strict(challengeMsg.next_pub_a_b64, { label: 'resync CHALLENGE next_pub_a_b64' });
    validateProviderPubKey(this.layerAProvider, respPubA, 'resync CHALLENGE next_pub_a_b64');
    const respPubBMap = new Map();
    for (const prov of this.layerBPool) {
      const buf = decodeBase64Strict(challengeMsg.next_pub_b_map?.[prov.name], {
        label: `resync CHALLENGE next_pub_b_map[${prov.name}]`
      });
      validateProviderPubKey(prov, buf, `resync CHALLENGE next_pub_b_map[${prov.name}]`);
      respPubBMap.set(prov.name, buf);
    }

    verifyRatchetMsg(challengeMsg, this.remotePublicKey, 'RATCHET_RESYNC_CHALLENGE', this.localIdentityKey.key_id);

    let ssA = null;
    let ssB = null;
    let resyncSalt = null;
    let nextChain = null;
    let nextPsk = null;
    let confirmKey = null;
    let saved = false;
    try {
      const encA = this.layerAProvider.encapsulate(resyncPubA);
      const encB = layerBProvider.encapsulate(resyncPubB);
      ssA = encA.sharedSecret;
      ssB = encB.sharedSecret;
      const ctAB64 = encA.cipherText.toString('base64');
      const ctBB64 = encB.cipherText.toString('base64');

      const targetGen = challengeMsg.generation;
      const challengeHash = sha384Hex(canonicalizeJcs(stripSig(challengeMsg)));
      const scope = sessionScope(this.sessionId, targetGen);
      resyncSalt = hkdfSha384(
        this._rootSeed,
        Buffer.concat([p.nonceI, nonceR]),
        `tptp/1.0|ratchet-resync-salt|${scope}`,
        48
      );
      const txHash = sha384Hex(canonicalizeJcs({
        session_id: this.sessionId,
        generation: targetGen,
        init_hash: p.initHash,
        challenge_hash: challengeHash,
        ct_a: ctAB64,
        ct_b: ctBB64,
        layer_a_alg: this.layerAProvider.name,
        layer_b_alg: layerBProvider.name
      }));
      const derived = deriveRatchetStep({
        sessionId: scope,
        prevChain: resyncSalt,
        nextLayerA: ssA,
        nextLayerB: ssB,
        epochA: 1,
        epochB: 1,
        tick: 1,
        layerAAlg: this.layerAProvider.name,
        layerBAlg: layerBProvider.name
      });
      nextChain = derived.nextChain;
      nextPsk = derived.nextPsk;
      confirmKey = derived.confirmKey;
      const confirmMac = computeHmacHex(confirmKey, `tptp/1.0|ratchet-resync-confirm|${txHash}`);

      const complete = signRatchetMsgWithKey({
        proto: TPTP_PROTO,
        type: 'RATCHET_RESYNC_COMPLETE',
        session_id: this.sessionId,
        recipient_key_id: this.remotePublicKey.key_id,
        generation: targetGen,
        nonce_i_b64: expectedNonceIB64,
        nonce_r_b64: challengeMsg.nonce_r_b64,
        challenge_hash: challengeHash,
        ct_a_b64: ctAB64,
        ct_b_b64: ctBB64,
        layer_b_alg: layerBProvider.name,
        confirm_mac: confirmMac
      }, this.localIdentityKey, this._identitySecBuf);

      zeroizePreparedResync(p.prepared);
      p.prepared = {
        targetGen,
        layerBAlg: layerBProvider.name,
        ssA,
        ssB,
        nextChain,
        nextPsk,
        respPubA,
        respPubBMap,
        complete
      };
      saved = true;
      return { complete, generation: targetGen, algSuite: layerBProvider.name };
    } finally {
      zeroize(resyncSalt);
      zeroize(confirmKey);
      if (!saved) {
        zeroize(ssA);
        zeroize(ssB);
        zeroize(nextChain);
        zeroize(nextPsk);
      }
    }
  }

  /**
   * Step 3b (Initiator): Atomically commits a prepared resync state (after responder acknowledges COMPLETE).
   */
  commitPreparedResync({ onBeforeCommit = null, includePsk = true } = {}) {
    this._assertAlive();
    const p = this.pendingResync;
    if (!p || !p.prepared) throw new Error('No prepared resync handshake to commit.');
    const prep = p.prepared;

    if (onBeforeCommit) {
      onBeforeCommit(prep.nextPsk.toString('base64'));
    }

    this.abortPendingProposal();
    this._clearPendingChallenges();
    this._lastAckCache = null;
    this._lastResyncCache = null;
    this._resetReplayCaches();

    const oldA = this.layerSecrets.A;
    const oldB = this.layerSecrets.B;
    const oldChain = this.chainState;
    const oldPsk = this.activePsk;
    const oldLocalASec = this.localKeyA.secretKey;
    const oldLocalBSecs = [...this.localKeysB.values()].map((kp) => kp.secretKey);

    this.generation = prep.targetGen;
    this.epochA = 1;
    this.epochB = 1;
    this.tick = 1;
    this.activeLayerBAlg = prep.layerBAlg;
    this.layerSecrets = { A: prep.ssA, B: prep.ssB };
    this.chainState = prep.nextChain;
    this.activePsk = prep.nextPsk;
    this.localKeyA = p.nextKeyA;
    this.remotePubA = prep.respPubA;
    this.localKeysB = p.nextKeysB;
    this.remotePubsB = prep.respPubBMap;
    this.pendingResync = null;

    zeroize(oldA);
    zeroize(oldB);
    zeroize(oldChain);
    zeroize(oldPsk);
    zeroize(oldLocalASec);
    for (const s of oldLocalBSecs) zeroize(s);

    return formatCommitResult({
      generation: this.generation,
      epochA: this.epochA,
      epochB: this.epochB,
      tick: this.tick,
      algSuite: prep.layerBAlg,
      activePsk: this.activePsk,
      includePsk,
      extra: { complete: prep.complete }
    });
  }

  respondResyncChallenge(challengeMsg, { onBeforeCommit = null, includePsk = true } = {}) {
    this.prepareResyncComplete(challengeMsg);
    return this.commitPreparedResync({ onBeforeCommit, includePsk });
  }

  completeResync(completeMsg, { onBeforeCommit = null, includePsk = true } = {}) {
    this._assertAlive();
    if (!completeMsg || typeof completeMsg !== 'object' ||
        completeMsg.proto !== TPTP_PROTO ||
        completeMsg.type !== 'RATCHET_RESYNC_COMPLETE') {
      throw new Error('Invalid resync COMPLETE message type.');
    }
    if (completeMsg.session_id !== this.sessionId) throw new Error('Resync COMPLETE session_id mismatch.');
    if (completeMsg.recipient_key_id !== this.localIdentityKey.key_id) {
      throw new Error('Resync COMPLETE recipient_key_id mismatch.');
    }
    if (!completeMsg.sig || typeof completeMsg.sig !== 'object' ||
        completeMsg.sig.alg !== TPTP_ALG ||
        completeMsg.sig.key_id !== this.remotePublicKey.key_id ||
        completeMsg.sig.signer !== this.remotePublicKey.signer) {
      throw new Error('Invalid resync COMPLETE signer metadata.');
    }

    const nonceIBuf = decodeBase64Strict(completeMsg.nonce_i_b64, { expectedLen: 32, label: 'COMPLETE nonce_i_b64' });
    zeroize(nonceIBuf);

    // Idempotent retry cache for COMPLETE retries within 30s (requires exact full-message digest!)
    const completeHash = sha384Hex(canonicalizeJcs(completeMsg));
    if (this._lastResyncCache &&
        this._lastResyncCache.completeHash === completeHash &&
        performance.now() - this._lastResyncCache.createdMonoMs <= CACHE_TTL_MS) {
      return { ...this._lastResyncCache.meta, committed: false, replayed: true };
    }

    const ch = this._pendingChallenges.get(completeMsg.nonce_i_b64);
    if (!ch) throw new Error('Unknown or already consumed resync challenge.');
    if (performance.now() - ch.createdMonoMs > CHALLENGE_TTL_MS) {
      zeroizeChallengeEntry(ch);
      this._pendingChallenges.delete(completeMsg.nonce_i_b64);
      throw new Error('Resync challenge expired.');
    }
    if (ch.generation <= this.generation) {
      zeroizeChallengeEntry(ch);
      this._pendingChallenges.delete(completeMsg.nonce_i_b64);
      throw new Error('Stale resync challenge generation.');
    }
    if (completeMsg.generation !== ch.generation) throw new Error('Resync COMPLETE generation mismatch.');
    if (completeMsg.nonce_r_b64 !== ch.nonceR.toString('base64')) throw new Error('Resync COMPLETE nonce_r mismatch.');
    if (completeMsg.challenge_hash !== ch.challengeHash) throw new Error('Resync COMPLETE challenge_hash mismatch.');
    if (completeMsg.layer_b_alg !== ch.layerBAlg) throw new Error('Resync COMPLETE layer_b_alg mismatch.');

    const layerBProvider = this.layerBMap.get(ch.layerBAlg);
    const ctA = decodeBase64Strict(completeMsg.ct_a_b64, {
      expectedLen: this.layerAProvider.cipherTextBytes ?? null,
      label: 'COMPLETE ct_a_b64'
    });
    const ctB = decodeBase64Strict(completeMsg.ct_b_b64, {
      expectedLen: layerBProvider.cipherTextBytes ?? null,
      label: 'COMPLETE ct_b_b64'
    });

    verifyRatchetMsg(completeMsg, this.remotePublicKey, 'RATCHET_RESYNC_COMPLETE', this.localIdentityKey.key_id);

    let ssA = null;
    let ssB = null;
    let resyncSalt = null;
    let nextChain = null;
    let nextPsk = null;
    let confirmKey = null;
    let committed = false;
    try {
      ssA = this.layerAProvider.decapsulate(ctA, ch.resyncKeyA.secretKey);
      ssB = layerBProvider.decapsulate(ctB, ch.resyncKeyB.secretKey);

      const scope = sessionScope(this.sessionId, ch.generation);
      resyncSalt = hkdfSha384(
        this._rootSeed,
        Buffer.concat([ch.nonceI, ch.nonceR]),
        `tptp/1.0|ratchet-resync-salt|${scope}`,
        48
      );
      const txHash = sha384Hex(canonicalizeJcs({
        session_id: this.sessionId,
        generation: ch.generation,
        init_hash: ch.initHash,
        challenge_hash: ch.challengeHash,
        ct_a: completeMsg.ct_a_b64,
        ct_b: completeMsg.ct_b_b64,
        layer_a_alg: this.layerAProvider.name,
        layer_b_alg: ch.layerBAlg
      }));
      const derived = deriveRatchetStep({
        sessionId: scope,
        prevChain: resyncSalt,
        nextLayerA: ssA,
        nextLayerB: ssB,
        epochA: 1,
        epochB: 1,
        tick: 1,
        layerAAlg: this.layerAProvider.name,
        layerBAlg: ch.layerBAlg
      });
      nextChain = derived.nextChain;
      nextPsk = derived.nextPsk;
      confirmKey = derived.confirmKey;
      const expectedMac = computeHmacHex(confirmKey, `tptp/1.0|ratchet-resync-confirm|${txHash}`);
      if (!timingSafeHexEqual(expectedMac, completeMsg.confirm_mac)) {
        throw new Error('Resync COMPLETE confirm_mac mismatch.');
      }

      if (onBeforeCommit) {
        onBeforeCommit(nextPsk.toString('base64'));
      }

      // Consume active challenge and clear ALL other stale pending challenges
      this._pendingChallenges.delete(completeMsg.nonce_i_b64);
      zeroize(ch.resyncKeyA.secretKey);
      zeroize(ch.resyncKeyB.secretKey);
      this._clearPendingChallenges();

      this.abortPendingProposal();
      this.abortPendingResync();
      this._lastAckCache = null;
      this._resetReplayCaches();

      const oldA = this.layerSecrets.A;
      const oldB = this.layerSecrets.B;
      const oldChain = this.chainState;
      const oldPsk = this.activePsk;
      const oldLocalASec = this.localKeyA.secretKey;
      const oldLocalBSecs = [...this.localKeysB.values()].map((kp) => kp.secretKey);

      this.generation = ch.generation;
      this.epochA = 1;
      this.epochB = 1;
      this.tick = 1;
      this.activeLayerBAlg = ch.layerBAlg;
      this.layerSecrets = { A: ssA, B: ssB };
      this.chainState = nextChain;
      this.activePsk = nextPsk;
      this.localKeyA = ch.nextKeyA;
      this.remotePubA = ch.initPubA;
      this.localKeysB = ch.nextKeysB;
      this.remotePubsB = ch.initPubBMap;
      committed = true;

      this._lastResyncCache = {
        completeHash,
        createdMonoMs: performance.now(),
        meta: {
          generation: this.generation,
          epochA: this.epochA,
          epochB: this.epochB,
          tick: this.tick,
          algSuite: ch.layerBAlg
        }
      };

      zeroize(oldA);
      zeroize(oldB);
      zeroize(oldChain);
      zeroize(oldPsk);
      zeroize(oldLocalASec);
      for (const s of oldLocalBSecs) zeroize(s);

      return formatCommitResult({
        generation: this.generation,
        epochA: this.epochA,
        epochB: this.epochB,
        tick: this.tick,
        algSuite: ch.layerBAlg,
        activePsk: this.activePsk,
        includePsk
      });
    } finally {
      zeroize(resyncSalt);
      zeroize(confirmKey);
      if (!committed) {
        zeroize(ssA);
        zeroize(ssB);
        zeroize(nextChain);
        zeroize(nextPsk);
      }
    }
  }

  destroy() {
    this._destroyed = true;
    this.abortPendingProposal();
    this.abortPendingResync();
    this._clearPendingChallenges();
    this._lastAckCache = null;
    this._lastResyncCache = null;
    this._resetReplayCaches();
    zeroize(this._identitySecBuf);
    zeroize(this._rootSeed);
    zeroize(this.chainState);
    zeroize(this.layerSecrets.A);
    zeroize(this.layerSecrets.B);
    zeroize(this.activePsk);
    if (this.localKeyA?.secretKey) zeroize(this.localKeyA.secretKey);
    for (const kp of this.localKeysB.values()) {
      if (kp?.secretKey) zeroize(kp.secretKey);
    }
    this.activePsk = null;
  }

  getWireGuardPskBase64() {
    if (this._destroyed || !this.activePsk) return null;
    return this.activePsk.toString('base64');
  }

  getStateSnapshot() {
    const fp = (!this._destroyed && this.activePsk)
      ? `sha384:${computeHmacHex(this.activePsk, `tptp/1.0|psk-fp|${this.sessionId}|gen:${this.generation}|tick:${this.tick}`).slice(0, 16)}…`
      : null;
    return {
      protocol_name: 'Q Weave',
      version: '0.3',
      session_id: this.sessionId,
      layer_a_alg: this.layerAProvider.name,
      layer_b_alg: this.activeLayerBAlg,
      layer_b_allowlist: this.layerBPool.map((p) => p.name),
      epoch_a: this.epochA,
      epoch_b: this.epochB,
      tick: this.tick,
      generation: this.generation,
      has_active_psk: Boolean(this.activePsk),
      psk_fingerprint: fp,
      pending: Boolean(this.pendingProposal),
      pending_resync: Boolean(this.pendingResync),
      pending_challenges: this._pendingChallenges.size
    };
  }

  exportDebugStateForTest() {
    if (!this._allowDebugExport) {
      throw new Error('exportDebugStateForTest() is disabled unless allowDebugExportForTest: true.');
    }
    return {
      chainState: Buffer.from(this.chainState),
      layerA: Buffer.from(this.layerSecrets.A),
      layerB: Buffer.from(this.layerSecrets.B)
    };
  }
}

export const StaggeredPqRatchet = QWeave;
