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
  if (!Number.isInteger(record.seq) || record.seq < 1) errors.push('seq must be a positive integer.');
  if (!Number.isInteger(record.epoch) || record.epoch < 1) errors.push('epoch must be a positive integer.');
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
      if (!record.origin || typeof record.origin !== 'object' || !record.origin.kind || !record.origin.uri) {
        errors.push('ANNOUNCE requires origin.kind and origin.uri.');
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
      if (typeof record.reason_code !== 'string' || record.reason_code.trim().length < 2) {
        errors.push('CHALLENGE requires non-empty reason_code.');
      }
      break;
    case 'SEAL':
      if (!isSha384Prefixed(record.merkle_root)) errors.push('SEAL requires sha384 merkle_root.');
      if (!Number.isInteger(record.leaf_count) || record.leaf_count < 1) errors.push('SEAL leaf_count must be >= 1.');
      if (!Number.isInteger(record.seq_from) || !Number.isInteger(record.seq_to) || record.seq_to < record.seq_from) {
        errors.push('SEAL requires valid seq_from <= seq_to.');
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

/**
 * Pure zero-network fail-closed offline verifier for a TPTP artifact proof bundle.
 */
export function verifyBundleOffline(bundle, { rawArtifactBytes = null } = {}) {
  const errors = [];
  const checks = {
    keys_valid: false,
    record_shape_valid: false,
    record_signature_valid: false,
    raw_artifact_matched: null,
    verify_reports_valid: null,
    challenges_valid: null,
    seal_signature_valid: null,
    merkle_inclusion_valid: null
  };

  if (!bundle || typeof bundle !== 'object') {
    return { ok: false, status: 'QUARANTINED', checks, errors: ['Bundle must be a JSON object.'], summary: 'Invalid bundle' };
  }

  // 1. Validate embedded public keys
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
        pubKeyMap.set(k.key_id, k);
      }
    }
    checks.keys_valid = allKeysOk;
  }

  // 2. Validate primary record shape & ML-DSA-65 signature
  const rec = bundle.record;
  const shape = validateRecordShape(rec, { requireSig: true });
  checks.record_shape_valid = shape.ok;
  if (!shape.ok) errors.push(...shape.errors.map((e) => `record: ${e}`));

  const sigRes = verifyRecordSignature(rec, pubKeyMap);
  checks.record_signature_valid = sigRes.ok;
  if (!sigRes.ok) errors.push(`record sig: ${sigRes.error}`);

  // 3. Optional raw artifact bytes check
  if (rawArtifactBytes !== null && rawArtifactBytes !== undefined) {
    const computed = sha384Prefixed(rawArtifactBytes);
    const match = Boolean(rec?.artifact_id && computed === rec.artifact_id);
    checks.raw_artifact_matched = match;
    if (!match) errors.push(`Raw artifact SHA-384 mismatch: computed ${computed}, expected ${rec?.artifact_id}`);
  }

  // 4. Verify any attached VERIFY_REPORT records
  let hasVerifiedReport = false;
  let hasQuarantinedReport = false;
  const reports = Array.isArray(bundle.verify_reports) ? bundle.verify_reports : [];
  if (reports.length > 0) {
    let allRepOk = true;
    for (const rep of reports) {
      const rs = validateRecordShape(rep, { requireSig: true });
      const rv = verifyRecordSignature(rep, pubKeyMap);
      if (!rs.ok || !rv.ok || rep.artifact_id !== rec?.artifact_id) {
        allRepOk = false;
        errors.push(`verify_report invalid: ${!rs.ok ? rs.errors.join('; ') : (!rv.ok ? rv.error : 'artifact_id mismatch')}`);
      } else {
        if (rep.verdict === 'VERIFIED') hasVerifiedReport = true;
        if (rep.verdict === 'QUARANTINED') hasQuarantinedReport = true;
      }
    }
    checks.verify_reports_valid = allRepOk;
  }

  // 5. Verify any attached CHALLENGE records
  let hasValidChallenge = false;
  const challenges = Array.isArray(bundle.challenges) ? bundle.challenges : [];
  if (challenges.length > 0) {
    let allChOk = true;
    for (const ch of challenges) {
      const cs = validateRecordShape(ch, { requireSig: true });
      const cv = verifyRecordSignature(ch, pubKeyMap);
      if (!cs.ok || !cv.ok || ch.artifact_id !== rec?.artifact_id) {
        allChOk = false;
        errors.push(`challenge invalid: ${!cs.ok ? cs.errors.join('; ') : (!cv.ok ? cv.error : 'artifact_id mismatch')}`);
      } else {
        hasValidChallenge = true;
      }
    }
    checks.challenges_valid = allChOk;
  }

  // 6. Verify SEAL signature and SHA-384 Merkle inclusion proof
  let isSealed = false;
  if (bundle.seal || bundle.merkle_proof) {
    if (!bundle.seal || !bundle.merkle_proof) {
      checks.seal_signature_valid = Boolean(bundle.seal);
      checks.merkle_inclusion_valid = false;
      errors.push('Incomplete seal proof: both seal and merkle_proof are required.');
    } else {
      const ss = validateRecordShape(bundle.seal, { requireSig: true });
      const sv = verifyRecordSignature(bundle.seal, pubKeyMap);
      checks.seal_signature_valid = ss.ok && sv.ok;
      if (!ss.ok || !sv.ok) {
        errors.push(`seal invalid: ${!ss.ok ? ss.errors.join('; ') : sv.error}`);
      }
      const mpOk = verifyMerkleProof(rec?.record_id, bundle.merkle_proof, bundle.seal.merkle_root);
      checks.merkle_inclusion_valid = mpOk;
      if (!mpOk) {
        errors.push('Merkle inclusion proof failed against seal.merkle_root.');
      }
      isSealed = ss.ok && sv.ok && mpOk;
    }
  }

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
