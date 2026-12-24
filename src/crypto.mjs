'use strict';

import fs from 'node:fs';
import path from 'node:path';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalizeJcs, sha384Prefixed, isSha384Prefixed } from './jcs.mjs';

export const TPTP_PROTO = 'tptp/1.0';
export const TPTP_ALG = 'ML-DSA-65';
export const TPTP_FIPS = 'FIPS-204';
export const ML_DSA_65_PUB_BYTES = 1952;
export const ML_DSA_65_SEC_BYTES = 4032;
export const ML_DSA_65_SIG_BYTES = 3309;
export const GENESIS_HASH = `sha384:${'0'.repeat(96)}`;

/**
 * Domain-separated signing preimage prevents cross-protocol, cross-verb,
 * cross-epoch, and algorithm-downgrade replay attacks.
 */
export function buildSigningBytes(recordWithIdNoSig) {
  const domain = `${TPTP_PROTO}|${recordWithIdNoSig.type}|epoch:${recordWithIdNoSig.epoch}|alg:${TPTP_ALG}\n`;
  return Buffer.from(domain + canonicalizeJcs(recordWithIdNoSig), 'utf8');
}

export function stripForRecordId(record) {
  const out = {};
  for (const [k, v] of Object.entries(record || {})) {
    if (k === 'record_id' || k === 'sig' || v === undefined) continue;
    out[k] = v;
  }
  return out;
}

export function stripForSignature(record) {
  const out = {};
  for (const [k, v] of Object.entries(record || {})) {
    if (k === 'sig' || v === undefined) continue;
    out[k] = v;
  }
  return out;
}

export function generateNodeKeyPair(signerId = 'node:truthpipeline-01') {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  if (publicKey.length !== ML_DSA_65_PUB_BYTES) {
    throw new Error(`Unexpected ML-DSA-65 public key length: ${publicKey.length}`);
  }
  if (secretKey.length !== ML_DSA_65_SEC_BYTES) {
    throw new Error(`Unexpected ML-DSA-65 secret key length: ${secretKey.length}`);
  }
  return {
    signer: String(signerId).trim(),
    alg: TPTP_ALG,
    fips: TPTP_FIPS,
    key_id: sha384Prefixed(publicKey),
    public_key_b64: Buffer.from(publicKey).toString('base64'),
    secret_key_b64: Buffer.from(secretKey).toString('base64'),
    created_at: new Date().toISOString()
  };
}

export function publicKeyDescriptor(keyObj) {
  return {
    signer: keyObj.signer,
    alg: keyObj.alg || TPTP_ALG,
    fips: keyObj.fips || TPTP_FIPS,
    key_id: keyObj.key_id,
    public_key_b64: keyObj.public_key_b64,
    created_at: keyObj.created_at || ''
  };
}

export function loadOrCreateNodeKey(keyPath, signerId = 'node:truthpipeline-01') {
  if (fs.existsSync(keyPath)) {
    const parsed = JSON.parse(fs.readFileSync(keyPath, 'utf8'));
    const pub = Buffer.from(parsed.public_key_b64 || '', 'base64');
    const sec = Buffer.from(parsed.secret_key_b64 || '', 'base64');
    if (
      parsed.alg !== TPTP_ALG ||
      pub.length !== ML_DSA_65_PUB_BYTES ||
      sec.length !== ML_DSA_65_SEC_BYTES ||
      sha384Prefixed(pub) !== parsed.key_id
    ) {
      throw new Error(`Invalid or corrupted ML-DSA-65 node key at ${keyPath}`);
    }
    return parsed;
  }
  const keyObj = generateNodeKeyPair(signerId);
  fs.mkdirSync(path.dirname(keyPath), { recursive: true });
  fs.writeFileSync(keyPath, JSON.stringify(keyObj, null, 2), { mode: 0o600 });
  return keyObj;
}

export function validatePublicKeyDescriptor(desc) {
  if (!desc || typeof desc !== 'object') return { ok: false, error: 'Missing public key descriptor.' };
  if (desc.alg !== TPTP_ALG) return { ok: false, error: `Unsupported key alg "${desc.alg}" (expected ${TPTP_ALG}).` };
  if (!isSha384Prefixed(desc.key_id)) return { ok: false, error: 'Invalid key_id format.' };
  let pub;
  try {
    pub = Buffer.from(String(desc.public_key_b64 || ''), 'base64');
  } catch {
    return { ok: false, error: 'Invalid base64 public_key_b64.' };
  }
  if (pub.length !== ML_DSA_65_PUB_BYTES) {
    return { ok: false, error: `Invalid ML-DSA-65 public key length: ${pub.length} (expected ${ML_DSA_65_PUB_BYTES}).` };
  }
  const computedId = sha384Prefixed(pub);
  if (computedId !== desc.key_id) {
    return { ok: false, error: 'key_id does not match SHA-384 digest of public key bytes.' };
  }
  return { ok: true, publicKey: new Uint8Array(pub) };
}

export function signRecord(unsignedRecord, keyObj) {
  const pubCheck = validatePublicKeyDescriptor(keyObj);
  if (!pubCheck.ok) throw new Error(pubCheck.error);
  const secretKey = new Uint8Array(Buffer.from(keyObj.secret_key_b64 || '', 'base64'));
  if (secretKey.length !== ML_DSA_65_SEC_BYTES) {
    throw new Error(`Invalid ML-DSA-65 secret key length: ${secretKey.length}`);
  }

  const body = stripForRecordId(unsignedRecord);
  const recordId = sha384Prefixed(canonicalizeJcs(body));
  const withId = { ...body, record_id: recordId };
  const preimage = buildSigningBytes(withId);
  const sigBytes = ml_dsa65.sign(new Uint8Array(preimage), secretKey);
  if (sigBytes.length !== ML_DSA_65_SIG_BYTES) {
    throw new Error(`Unexpected ML-DSA-65 signature length: ${sigBytes.length}`);
  }

  return {
    ...withId,
    sig: {
      alg: TPTP_ALG,
      signer: keyObj.signer,
      key_id: keyObj.key_id,
      value: Buffer.from(sigBytes).toString('base64')
    }
  };
}

/**
 * Strictly verifies record_id integrity, ML-DSA-65 algorithm binding (no downgrade),
 * key_id authenticity, and real FIPS 204 signature verification.
 */
export function verifyRecordSignature(record, pubKeyMap) {
  if (!record || typeof record !== 'object') {
    return { ok: false, error: 'Record must be an object.' };
  }
  if (!record.sig || typeof record.sig !== 'object') {
    return { ok: false, error: 'Missing sig envelope.' };
  }
  if (record.sig.alg !== TPTP_ALG) {
    return { ok: false, error: `Algorithm downgrade/mismatch rejected: got "${record.sig.alg}", required "${TPTP_ALG}".` };
  }
  if (!isSha384Prefixed(record.record_id)) {
    return { ok: false, error: 'Invalid or missing record_id.' };
  }
  if (!isSha384Prefixed(record.sig.key_id)) {
    return { ok: false, error: 'Invalid or missing sig.key_id.' };
  }

  const body = stripForRecordId(record);
  let recomputedId;
  try {
    recomputedId = sha384Prefixed(canonicalizeJcs(body));
  } catch (err) {
    return { ok: false, error: `Canonicalization failed: ${err.message}` };
  }
  if (recomputedId !== record.record_id) {
    return { ok: false, error: 'record_id mismatch (payload was altered after creation).' };
  }

  const keyDesc = pubKeyMap instanceof Map ? pubKeyMap.get(record.sig.key_id) : pubKeyMap?.[record.sig.key_id];
  if (!keyDesc) {
    return { ok: false, error: `Unknown signer key_id: ${record.sig.key_id}` };
  }
  const keyCheck = validatePublicKeyDescriptor(keyDesc);
  if (!keyCheck.ok) return keyCheck;
  if (keyDesc.signer && record.sig.signer && keyDesc.signer !== record.sig.signer) {
    return { ok: false, error: `Signer mismatch for key_id (${record.sig.signer} !== ${keyDesc.signer}).` };
  }

  let sigBytes;
  try {
    sigBytes = Buffer.from(String(record.sig.value || ''), 'base64');
  } catch {
    return { ok: false, error: 'Invalid base64 signature encoding.' };
  }
  if (sigBytes.length !== ML_DSA_65_SIG_BYTES) {
    return { ok: false, error: `Invalid ML-DSA-65 signature length: ${sigBytes.length} (expected ${ML_DSA_65_SIG_BYTES}).` };
  }

  const preimage = buildSigningBytes(stripForSignature(record));
  const valid = ml_dsa65.verify(new Uint8Array(sigBytes), new Uint8Array(preimage), keyCheck.publicKey);
  if (!valid) {
    return { ok: false, error: 'ML-DSA-65 signature verification FAILED.' };
  }
  return { ok: true, key_id: record.sig.key_id, signer: record.sig.signer };
}
