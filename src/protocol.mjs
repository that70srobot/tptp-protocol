'use strict';

import {
  TPTP_PROTO,
  TPTP_ALG,
  GENESIS_HASH,
  validatePublicKeyDescriptor,
  verifyRecordSignature
} from './crypto.mjs';
import { isSha384Prefixed, sha384Prefixed } from './jcs.mjs';
import { verifyMerkleProof } from './merkle.mjs';

export const VALID_VERBS = Object.freeze(['ANNOUNCE', 'VERIFY_REPORT', 'CHALLENGE', 'SEAL', 'CLIP_REF']);
export const STATUS_ENUM = Object.freeze(['SEALED', 'VERIFIED', 'UNVERIFIED', 'CHALLENGED', 'QUARANTINED']);

const VERB_SET = new Set(VALID_VERBS);
const VERDICT_SET = new Set(['VERIFIED', 'UNVERIFIED', 'QUARANTINED']);

function isIsoUtc(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(s)) return false;
  return Number.isFinite(Date.parse(s));
}

function isValidSubjectKeys(arr) {
  if (!Array.isArray(arr) || arr.length === 0) return false;
  return arr.every((k) => typeof k === 'string' && k.trim().length >= 2 && k.length <= 160);
}

export function validateRecordShape(record, { requireSig = true } = {}) {
  const errors = [];
  if (!record || typeof record !== 'object') {
    return { ok: false, errors: ['Record must be a JSON object.'] };
  }
  if (record.proto !== TPTP_PROTO) errors.push(`proto must be "${TPTP_PROTO}".`);
  if (!VERB_SET.has(record.type)) errors.push(`Invalid verb type "${record.type}".`);
  if (!Number.isSafeInteger(record.seq) || record.seq < 1) errors.push('seq must be a positive safe integer.');
  if (!Number.isSafeInteger(record.epoch) || record.epoch < 1) errors.push('epoch must be a positive safe integer.');
  if (!isIsoUtc(record.issued_at)) errors.push('issued_at must be an ISO-8601 UTC timestamp ending in Z.');
  if (!isSha384Prefixed(record.custody_prev)) errors.push('custody_prev must be a sha384:<96-hex> digest.');

  if (requireSig) {
    if (!isSha384Prefixed(record.record_id)) errors.push('record_id must be a sha384:<96-hex> digest.');
    if (!record.sig || typeof record.sig !== 'object') errors.push('sig envelope is required.');
    else if (record.sig.alg !== TPTP_ALG) errors.push(`sig.alg must be "${TPTP_ALG}".`);
  }

  switch (record.type) {
    case 'ANNOUNCE':
      if (!isSha384Prefixed(record.artifact_id)) errors.push('ANNOUNCE requires sha384 artifact_id.');
      if (!record.origin || typeof record.origin !== 'object' ||
          typeof record.origin.kind !== 'string' || !record.origin.kind.trim() ||
          typeof record.origin.uri !== 'string' || !record.origin.uri.trim()) {
        errors.push('ANNOUNCE requires non-empty string origin.kind and origin.uri.');
      }
      if (!isValidSubjectKeys(record.subject_keys)) {
        errors.push('ANNOUNCE requires non-empty structured subject_keys array.');
      }
      break;
    case 'VERIFY_REPORT':
      if (!isSha384Prefixed(record.artifact_id)) errors.push('VERIFY_REPORT requires sha384 artifact_id.');
      if (!VERDICT_SET.has(record.verdict)) errors.push('VERIFY_REPORT verdict must be VERIFIED, UNVERIFIED, or QUARANTINED.');
      if (!isValidSubjectKeys(record.subject_keys)) {
        errors.push('VERIFY_REPORT requires non-empty structured subject_keys array (prevents caption-only collisions).');
      }
      break;
    case 'CHALLENGE':
      if (!isSha384Prefixed(record.artifact_id)) errors.push('CHALLENGE requires sha384 artifact_id.');
      if (record.target_record_id !== undefined && record.target_record_id !== '' && !isSha384Prefixed(record.target_record_id)) {
        errors.push('CHALLENGE target_record_id must be a sha384:<96-hex> digest.');
      }
      if (typeof record.reason_code !== 'string' || record.reason_code.trim().length < 2) {
        errors.push('CHALLENGE requires non-empty reason_code.');
      }
      break;
    case 'SEAL':
      if (!isSha384Prefixed(record.merkle_root)) errors.push('SEAL requires sha384 merkle_root.');
      if (!Number.isSafeInteger(record.leaf_count) || record.leaf_count < 1) errors.push('SEAL leaf_count must be >= 1.');
      if (!Number.isSafeInteger(record.seq_from) || !Number.isSafeInteger(record.seq_to) || record.seq_from < 1 || record.seq_to < record.seq_from) {
        errors.push('SEAL requires valid 1 <= seq_from <= seq_to.');
      }
      break;
    case 'CLIP_REF':
      if (!isSha384Prefixed(record.artifact_id)) errors.push('CLIP_REF requires sha384 artifact_id.');
      if (!Number.isFinite(record.start_ms) || !Number.isFinite(record.end_ms) || record.start_ms < 0 || record.end_ms <= record.start_ms) {
        errors.push('CLIP_REF requires 0 <= start_ms < end_ms.');
      }
      if (!isSha384Prefixed(record.render_hash)) errors.push('CLIP_REF requires sha384 render_hash.');
      break;
  }

  return { ok: errors.length === 0, errors };
}

function nowUtc() {
  return new Date().toISOString();
}

export function buildAnnounce({
  seq = 1,
  epoch = 1,
  issued_at = nowUtc(),
  custody_prev = GENESIS_HASH,
  artifact_id,
  origin,
  subject_keys,
  media_meta = {}
}) {
  return {
    proto: TPTP_PROTO,
    type: 'ANNOUNCE',
    seq,
    epoch,
    issued_at,
    custody_prev,
    artifact_id,
    origin: {
      kind: String(origin?.kind || 'unknown'),
      uri: String(origin?.uri || ''),
      retrieved_at: origin?.retrieved_at || issued_at,
      ...(origin?.etag ? { etag: String(origin.etag) } : {}),
      ...(origin?.legacy_sha256 ? { legacy_sha256: String(origin.legacy_sha256) } : {}),
      ...(origin?.source_name ? { source_name: String(origin.source_name) } : {})
    },
    subject_keys: [...new Set((subject_keys || []).map((s) => String(s).trim()).filter(Boolean))].sort(),
    media_meta
  };
}

export function buildVerifyReport({
  seq = 1,
  epoch = 1,
  issued_at = nowUtc(),
  custody_prev = GENESIS_HASH,
  artifact_id,
  verdict = 'VERIFIED',
  checks = {},
  subject_keys,
  notes = ''
}) {
  return {
    proto: TPTP_PROTO,
    type: 'VERIFY_REPORT',
    seq,
    epoch,
    issued_at,
    custody_prev,
    artifact_id,
    verdict,
    checks,
    subject_keys: [...new Set((subject_keys || []).map((s) => String(s).trim()).filter(Boolean))].sort(),
    ...(notes ? { notes: String(notes) } : {})
  };
}

export function buildChallenge({
  seq = 1,
  epoch = 1,
  issued_at = nowUtc(),
  custody_prev = GENESIS_HASH,
  artifact_id,
  target_record_id = '',
  reason_code,
  evidence_uri = '',
  details = ''
}) {
  return {
    proto: TPTP_PROTO,
    type: 'CHALLENGE',
    seq,
    epoch,
    issued_at,
    custody_prev,
    artifact_id,
    ...(target_record_id ? { target_record_id } : {}),
    reason_code: String(reason_code || '').trim(),
    ...(evidence_uri ? { evidence_uri: String(evidence_uri) } : {}),
    ...(details ? { details: String(details) } : {})
  };
}

export function buildSeal({
  seq = 1,
  epoch = 1,
  issued_at = nowUtc(),
  custody_prev = GENESIS_HASH,
  merkle_root,
  leaf_count,
  seq_from,
  seq_to,
  anchor = { kind: 'local_abci_ledger', ref: '' }
}) {
  return {
    proto: TPTP_PROTO,
    type: 'SEAL',
    seq,
    epoch,
    issued_at,
    custody_prev,
    merkle_root,
    leaf_count,
    seq_from,
    seq_to,
    anchor
  };
}

export function buildClipRef({
  seq = 1,
  epoch = 1,
  issued_at = nowUtc(),
  custody_prev = GENESIS_HASH,
  artifact_id,
  start_ms,
  end_ms,
  render_hash,
  label = '',
  youtube_video_id = ''
}) {
  return {
    proto: TPTP_PROTO,
    type: 'CLIP_REF',
    seq,
    epoch,
    issued_at,
    custody_prev,
    artifact_id,
    start_ms: Math.round(Number(start_ms)),
    end_ms: Math.round(Number(end_ms)),
    render_hash,
    ...(label ? { label: String(label).slice(0, 180) } : {}),
    ...(youtube_video_id ? { youtube_video_id: String(youtube_video_id) } : {})
  };
}

function normalizeTrustedKeys(trustedKeys) {
  if (trustedKeys === null || trustedKeys === undefined) return null;
  const pinnedIds = new Set();
  const pinnedDescs = new Map();
  let entries;
  if (trustedKeys instanceof Map) {
    entries = [...trustedKeys.values()];
  } else if (trustedKeys instanceof Set) {
    entries = [...trustedKeys];
  } else if (Array.isArray(trustedKeys)) {
    entries = trustedKeys;
  } else if (typeof trustedKeys === 'object' && Array.isArray(trustedKeys.keys)) {
    entries = trustedKeys.keys;
  } else {
    throw new Error('trustedKeys must be a Map, Set, array, or { keys: [...] } object.');
  }
  if (entries.length === 0) {
    throw new Error('trustedKeys cannot be empty when trust pinning is enabled.');
  }
  for (const item of entries) {
    if (typeof item === 'string') {
      if (!isSha384Prefixed(item)) {
        throw new Error(`Invalid trusted key_id pin: "${item}".`);
      }
      pinnedIds.add(item);
    } else if (item && typeof item === 'object') {
      const kc = validatePublicKeyDescriptor(item);
      if (!kc.ok) throw new Error(`Invalid trusted key descriptor: ${kc.error}`);
      const prev = pinnedDescs.get(item.key_id);
      if (prev && (prev.public_key_b64 !== item.public_key_b64 || prev.signer !== item.signer)) {
        throw new Error(`Conflicting duplicate trusted key_id: ${item.key_id}`);
      }
      pinnedDescs.set(item.key_id, item);
      pinnedIds.add(item.key_id);
    } else {
      throw new Error('Invalid entry in trustedKeys.');
    }
  }
  return { pinnedIds, pinnedDescs };
}

function checkTrustedSigner(keyId, pubKeyMap, trust) {
  if (!trust) return { ok: true };
  if (!keyId || !trust.pinnedIds.has(keyId)) {
    return { ok: false, error: `Untrusted signer key_id (not in trustedKeys): ${keyId}` };
  }
  const pinned = trust.pinnedDescs.get(keyId);
  if (pinned) {
    const emb = pubKeyMap.get(keyId);
    if (!emb || emb.public_key_b64 !== pinned.public_key_b64 || emb.signer !== pinned.signer) {
      return { ok: false, error: `Embedded key descriptor mismatch against trustedKeys for ${keyId}` };
    }
  }
  return { ok: true };
}

/**
 * Pure zero-network fail-closed offline verifier for a TPTP artifact proof bundle.
 */
export function verifyBundleOffline(bundle, { rawArtifactBytes = null, trustedKeys = null } = {}) {
  const errors = [];
  const checks = {
    keys_valid: false,
    trusted_keys_matched: null,
    record_shape_valid: false,
    record_signature_valid: false,
    raw_artifact_matched: null,
    verify_reports_valid: null,
    challenges_valid: null,
    clip_refs_valid: null,
    seal_signature_valid: null,
    merkle_inclusion_valid: null
  };

  if (!bundle || typeof bundle !== 'object') {
    return { ok: false, status: 'QUARANTINED', checks, errors: ['Bundle must be a JSON object.'], summary: 'Invalid bundle' };
  }

  let trust = null;
  try {
    trust = normalizeTrustedKeys(trustedKeys);
  } catch (err) {
    checks.trusted_keys_matched = false;
    return { ok: false, status: 'QUARANTINED', checks, errors: [err.message], summary: `FAIL [QUARANTINED] — ${err.message}` };
  }
  let allTrusted = trust ? true : null;

  // 1. Validate embedded public keys (reject conflicting duplicate key_id entries)
  const pubKeyMap = new Map();
  const rawKeys = Array.isArray(bundle.keys) ? bundle.keys : Object.values(bundle.keys || {});
  if (rawKeys.length === 0) {
    errors.push('Bundle contains no public keys.');
  } else {
    let allKeysOk = true;
    for (const k of rawKeys) {
      const kc = validatePublicKeyDescriptor(k);
      if (!kc.ok) {
        allKeysOk = false;
        errors.push(`Key check failed: ${kc.error}`);
      } else {
        const prev = pubKeyMap.get(k.key_id);
        if (prev && (prev.public_key_b64 !== k.public_key_b64 || prev.signer !== k.signer)) {
          allKeysOk = false;
          errors.push(`Conflicting duplicate key_id in bundle.keys: ${k.key_id}`);
        } else {
          pubKeyMap.set(k.key_id, k);
        }
      }
    }
    checks.keys_valid = allKeysOk;
  }

  const verifyTrustFor = (keyId, label) => {
    const tr = checkTrustedSigner(keyId, pubKeyMap, trust);
    if (!tr.ok) {
      allTrusted = false;
      errors.push(`${label}: ${tr.error}`);
    }
  };

  // 2. Validate primary record shape & ML-DSA-65 signature
  const rec = bundle.record;
  const shape = validateRecordShape(rec, { requireSig: true });
  checks.record_shape_valid = shape.ok;
  if (!shape.ok) errors.push(...shape.errors.map((e) => `record: ${e}`));

  const sigRes = verifyRecordSignature(rec, pubKeyMap);
  checks.record_signature_valid = sigRes.ok;
  if (!sigRes.ok) errors.push(`record sig: ${sigRes.error}`);
  else verifyTrustFor(sigRes.key_id, 'record');

  // 3. Optional raw artifact bytes check
  if (rawArtifactBytes !== null && rawArtifactBytes !== undefined) {
    const computed = sha384Prefixed(rawArtifactBytes);
    const match = Boolean(rec?.artifact_id && computed === rec.artifact_id);
    checks.raw_artifact_matched = match;
    if (!match) errors.push(`Raw artifact SHA-384 mismatch: computed ${computed}, expected ${rec?.artifact_id}`);
  }

  // 4. Verify any attached VERIFY_REPORT records (fail-closed on non-array & wrong type)
  let hasVerifiedReport = rec?.type === 'VERIFY_REPORT' && rec?.verdict === 'VERIFIED';
  let hasQuarantinedReport = rec?.type === 'VERIFY_REPORT' && rec?.verdict === 'QUARANTINED';
  if (bundle.verify_reports !== undefined && bundle.verify_reports !== null && !Array.isArray(bundle.verify_reports)) {
    checks.verify_reports_valid = false;
    errors.push('bundle.verify_reports must be an array.');
  } else {
    const reports = bundle.verify_reports || [];
    if (reports.length > 0) {
      let allRepOk = true;
      for (const rep of reports) {
        if (!rep || rep.type !== 'VERIFY_REPORT') {
          allRepOk = false;
          errors.push(`verify_report invalid: expected type "VERIFY_REPORT", got "${rep?.type}".`);
          continue;
        }
        const rs = validateRecordShape(rep, { requireSig: true });
        const rv = verifyRecordSignature(rep, pubKeyMap);
        if (!rs.ok || !rv.ok || rep.artifact_id !== rec?.artifact_id) {
          allRepOk = false;
          errors.push(`verify_report invalid: ${!rs.ok ? rs.errors.join('; ') : (!rv.ok ? rv.error : 'artifact_id mismatch')}`);
        } else {
          verifyTrustFor(rv.key_id, 'verify_report');
          if (rep.verdict === 'VERIFIED') hasVerifiedReport = true;
          if (rep.verdict === 'QUARANTINED') hasQuarantinedReport = true;
        }
      }
      checks.verify_reports_valid = allRepOk;
    }
  }

  // 5. Verify any attached CHALLENGE records (fail-closed on non-array & wrong type)
  let hasValidChallenge = rec?.type === 'CHALLENGE';
  if (bundle.challenges !== undefined && bundle.challenges !== null && !Array.isArray(bundle.challenges)) {
    checks.challenges_valid = false;
    errors.push('bundle.challenges must be an array.');
  } else {
    const challenges = bundle.challenges || [];
    if (challenges.length > 0) {
      let allChOk = true;
      for (const ch of challenges) {
        if (!ch || ch.type !== 'CHALLENGE') {
          allChOk = false;
          errors.push(`challenge invalid: expected type "CHALLENGE", got "${ch?.type}".`);
          continue;
        }
        const cs = validateRecordShape(ch, { requireSig: true });
        const cv = verifyRecordSignature(ch, pubKeyMap);
        if (!cs.ok || !cv.ok || ch.artifact_id !== rec?.artifact_id) {
          allChOk = false;
          errors.push(`challenge invalid: ${!cs.ok ? cs.errors.join('; ') : (!cv.ok ? cv.error : 'artifact_id mismatch')}`);
        } else {
          verifyTrustFor(cv.key_id, 'challenge');
          hasValidChallenge = true;
        }
      }
      checks.challenges_valid = allChOk;
    }
  }

  // 5b. Verify any attached CLIP_REF records (fail-closed on non-array & wrong type)
  if (bundle.clip_refs !== undefined && bundle.clip_refs !== null && !Array.isArray(bundle.clip_refs)) {
    checks.clip_refs_valid = false;
    errors.push('bundle.clip_refs must be an array.');
  } else {
    const clipRefs = bundle.clip_refs || [];
    if (clipRefs.length > 0) {
      let allClipOk = true;
      for (const clip of clipRefs) {
        if (!clip || clip.type !== 'CLIP_REF') {
          allClipOk = false;
          errors.push(`clip_ref invalid: expected type "CLIP_REF", got "${clip?.type}".`);
          continue;
        }
        const cs = validateRecordShape(clip, { requireSig: true });
        const cv = verifyRecordSignature(clip, pubKeyMap);
        if (!cs.ok || !cv.ok || clip.artifact_id !== rec?.artifact_id) {
          allClipOk = false;
          errors.push(`clip_ref invalid: ${!cs.ok ? cs.errors.join('; ') : (!cv.ok ? cv.error : 'artifact_id mismatch')}`);
        } else {
          verifyTrustFor(cv.key_id, 'clip_ref');
        }
      }
      checks.clip_refs_valid = allClipOk;
    }
  }

  // 6. Verify SEAL type, signature, seq range, and SHA-384 Merkle inclusion proof
  let isSealed = false;
  if (bundle.seal || bundle.merkle_proof) {
    if (!bundle.seal || !bundle.merkle_proof) {
      checks.seal_signature_valid = Boolean(bundle.seal);
      checks.merkle_inclusion_valid = false;
      errors.push('Incomplete seal proof: both seal and merkle_proof are required.');
    } else if (bundle.seal.type !== 'SEAL') {
      checks.seal_signature_valid = false;
      checks.merkle_inclusion_valid = false;
      errors.push(`seal invalid: expected type "SEAL", got "${bundle.seal?.type}".`);
    } else {
      const ss = validateRecordShape(bundle.seal, { requireSig: true });
      const sv = verifyRecordSignature(bundle.seal, pubKeyMap);
      const seqInRange = rec?.type === 'SEAL' || (
        Number.isSafeInteger(rec?.seq) &&
        Number.isSafeInteger(bundle.seal.seq_from) &&
        Number.isSafeInteger(bundle.seal.seq_to) &&
        rec.seq >= bundle.seal.seq_from &&
        rec.seq <= bundle.seal.seq_to
      );
      checks.seal_signature_valid = ss.ok && sv.ok;
      if (!ss.ok || !sv.ok) {
        errors.push(`seal invalid: ${!ss.ok ? ss.errors.join('; ') : sv.error}`);
      } else {
        verifyTrustFor(sv.key_id, 'seal');
      }
      if (!seqInRange) {
        errors.push(`Record seq (${rec?.seq}) is outside SEAL range [${bundle.seal.seq_from}, ${bundle.seal.seq_to}].`);
      }
      const mpOk = verifyMerkleProof(rec?.record_id, bundle.merkle_proof, bundle.seal.merkle_root, {
        leafCount: bundle.seal.leaf_count
      });
      checks.merkle_inclusion_valid = mpOk;
      if (!mpOk) {
        errors.push('Merkle inclusion proof failed against seal.merkle_root.');
      }
      isSealed = ss.ok && sv.ok && seqInRange && mpOk;
    }
  }

  checks.trusted_keys_matched = allTrusted;

  // Fail-closed status calculation
  let status;
  let ok;
  if (errors.length > 0 || hasQuarantinedReport) {
    status = 'QUARANTINED';
    ok = false;
  } else if (hasValidChallenge) {
    status = 'CHALLENGED';
    ok = true;
  } else if (isSealed) {
    status = 'SEALED';
    ok = true;
  } else if (hasVerifiedReport) {
    status = 'VERIFIED';
    ok = true;
  } else {
    status = 'UNVERIFIED';
    ok = true;
  }

  return {
    ok,
    status,
    checks,
    errors,
    summary: ok
      ? `PASS [${status}] — ${rec?.type} ${rec?.record_id?.slice(0, 20)}… (${TPTP_ALG})`
      : `FAIL [${status}] — ${errors[0] || 'Verification failed'}`
  };
}
