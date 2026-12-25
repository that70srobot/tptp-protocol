'use strict';

import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  GENESIS_HASH,
  TPTP_PROTO,
  TPTP_ALG,
  publicKeyDescriptor,
  signRecord,
  stripForRecordId,
  validatePublicKeyDescriptor,
  verifyRecordSignature
} from './crypto.mjs';
import { canonicalizeJcs, sha384Prefixed, normalizeHashParam } from './jcs.mjs';
import { buildMerkleTree } from './merkle.mjs';
import { buildSeal, validateRecordShape } from './protocol.mjs';

export const DEFAULT_TPTP_DB_PATH =
  process.env.TPTP_DB_PATH || './data/tptp_ledger.db';

function withTx(db, fn) {
  db.exec('BEGIN IMMEDIATE;');
  try {
    const out = fn();
    db.exec('COMMIT;');
    return out;
  } catch (err) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw err;
  }
}

export function openTptpDb(dbPath = DEFAULT_TPTP_DB_PATH) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = NORMAL;');
  db.exec('PRAGMA temp_store = MEMORY;');
  db.exec('PRAGMA busy_timeout = 10000;');
  initTptpSchema(db);
  return db;
}

export function initTptpSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS tptp_keys (
      key_id TEXT PRIMARY KEY,
      signer TEXT NOT NULL,
      alg TEXT NOT NULL,
      fips TEXT NOT NULL DEFAULT 'FIPS-204',
      public_key_b64 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tptp_records (
      seq INTEGER PRIMARY KEY,
      record_id TEXT NOT NULL UNIQUE,
      type TEXT NOT NULL,
      epoch INTEGER NOT NULL DEFAULT 1,
      artifact_id TEXT NOT NULL DEFAULT '',
      custody_prev TEXT NOT NULL,
      signer TEXT NOT NULL,
      key_id TEXT NOT NULL,
      issued_at TEXT NOT NULL,
      record_json TEXT NOT NULL,
      seal_id TEXT NOT NULL DEFAULT '',
      merkle_proof_json TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_tptp_art ON tptp_records(artifact_id, type, seq);
    CREATE INDEX IF NOT EXISTS idx_tptp_unsealed ON tptp_records(seal_id, type, seq);
    CREATE INDEX IF NOT EXISTS idx_tptp_type ON tptp_records(type, seq DESC);

    CREATE TABLE IF NOT EXISTS tptp_seals (
      seal_id TEXT PRIMARY KEY,
      seq INTEGER NOT NULL,
      merkle_root TEXT NOT NULL,
      leaf_count INTEGER NOT NULL,
      seq_from INTEGER NOT NULL,
      seq_to INTEGER NOT NULL,
      leaves_json TEXT NOT NULL,
      seal_json TEXT NOT NULL,
      issued_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_tptp_seals_seq ON tptp_seals(seq DESC);

    CREATE TABLE IF NOT EXISTS tptp_sync_state (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);
}

export function registerKey(db, keyObjOrPub) {
  const pub = publicKeyDescriptor(keyObjOrPub);
  const check = validatePublicKeyDescriptor(pub);
  if (!check.ok) throw new Error(check.error);
  db.prepare(`
    INSERT INTO tptp_keys (key_id, signer, alg, fips, public_key_b64, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(key_id) DO UPDATE SET
      signer = excluded.signer,
      public_key_b64 = excluded.public_key_b64
  `).run(pub.key_id, pub.signer, pub.alg, pub.fips || 'FIPS-204', pub.public_key_b64, pub.created_at || new Date().toISOString());
  return pub;
}

export function getKeyById(db, keyId) {
  if (typeof keyId !== 'string' || !keyId) return null;
  return db.prepare('SELECT key_id, signer, alg, fips, public_key_b64, created_at FROM tptp_keys WHERE key_id = ? LIMIT 1').get(keyId) || null;
}

export function getKeysMap(db) {
  const rows = db.prepare('SELECT key_id, signer, alg, fips, public_key_b64, created_at FROM tptp_keys').all();
  return new Map(rows.map((r) => [r.key_id, r]));
}

export function listPublicKeys(db, { limit = 1000 } = {}) {
  const safeLim = Math.max(1, Math.min(1000, Number.parseInt(String(limit || 1000), 10) || 1000));
  return db.prepare('SELECT key_id, signer, alg, fips, public_key_b64, created_at FROM tptp_keys ORDER BY created_at ASC LIMIT ?').all(safeLim);
}

export function getLatestCustodyHead(db) {
  const row = db.prepare('SELECT seq, record_id FROM tptp_records ORDER BY seq DESC LIMIT 1').get();
  if (!row) return { nextSeq: 1, custodyPrev: GENESIS_HASH };
  return { nextSeq: Number(row.seq) + 1, custodyPrev: row.record_id };
}

export function hasRecordOrArtifact(db, hashParam, type = null) {
  const h = normalizeHashParam(hashParam);
  if (!h) return false;
  if (type) {
    const r = db.prepare('SELECT 1 FROM tptp_records WHERE (record_id = ? OR artifact_id = ?) AND type = ? LIMIT 1').get(h, h, type);
    return Boolean(r);
  }
  const r = db.prepare('SELECT 1 FROM tptp_records WHERE record_id = ? OR artifact_id = ? LIMIT 1').get(h, h);
  return Boolean(r);
}

function insertRecordInTx(db, record, { strictChain = true } = {}) {
  const existing = db.prepare('SELECT seq, record_id FROM tptp_records WHERE record_id = ?').get(record.record_id);
  if (existing) {
    return { inserted: false, duplicate: true, seq: Number(existing.seq), record_id: existing.record_id };
  }
  if (strictChain) {
    const head = getLatestCustodyHead(db);
    if (record.seq !== head.nextSeq) {
      throw new Error(`Chain sequence mismatch: expected seq ${head.nextSeq}, got ${record.seq}.`);
    }
    if (record.custody_prev !== head.custodyPrev) {
      throw new Error('Chain custody_prev mismatch.');
    }
  }
  db.prepare(`
    INSERT INTO tptp_records (
      seq, record_id, type, epoch, artifact_id, custody_prev,
      signer, key_id, issued_at, record_json, seal_id, merkle_proof_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '')
  `).run(
    record.seq,
    record.record_id,
    record.type,
    record.epoch,
    record.artifact_id || '',
    record.custody_prev,
    record.sig.signer,
    record.sig.key_id,
    record.issued_at,
    JSON.stringify(record)
  );
  return { inserted: true, duplicate: false, seq: record.seq, record_id: record.record_id };
}

/**
 * Verifies shape, canonical record_id dedup, ML-DSA-65 signature, and chain head atomically.
 */
export function appendSignedRecord(db, record, { keysMap = null, strictChain = true } = {}) {
  const shape = validateRecordShape(record, { requireSig: true });
  if (!shape.ok) throw new Error(`Invalid record shape: ${shape.errors.join('; ')}`);

  // Verify canonical record_id before dedup shortcut (stops duplicate-replay CPU amplification
  // while rejecting forged payloads claiming an existing record_id).
  let recomputedId;
  try {
    recomputedId = sha384Prefixed(canonicalizeJcs(stripForRecordId(record)));
  } catch (err) {
    throw new Error(`Canonicalization failed: ${err.message}`);
  }
  if (recomputedId !== record.record_id) {
    throw new Error('record_id mismatch (payload was altered after creation).');
  }

  const preExisting = db.prepare('SELECT seq, record_id FROM tptp_records WHERE record_id = ?').get(record.record_id);
  if (preExisting) {
    return { inserted: false, duplicate: true, seq: Number(preExisting.seq), record_id: preExisting.record_id };
  }

  let lookupMap = keysMap;
  if (!lookupMap) {
    const keyRow = getKeyById(db, record.sig?.key_id);
    lookupMap = keyRow ? new Map([[keyRow.key_id, keyRow]]) : new Map();
  }
  const sig = verifyRecordSignature(record, lookupMap);
  if (!sig.ok) throw new Error(`Signature rejected: ${sig.error}`);

  return withTx(db, () => insertRecordInTx(db, record, { strictChain }));
}

/**
 * Helper for local node writes: assigns next monotonic seq + custody_prev, signs with ML-DSA-65, and appends atomically.
 */
export function signAndAppend(db, nodeKey, buildFn) {
  return withTx(db, () => {
    const pub = registerKey(db, nodeKey);
    const { nextSeq, custodyPrev } = getLatestCustodyHead(db);
    const unsigned = buildFn({ seq: nextSeq, custody_prev: custodyPrev });
    const signed = signRecord(unsigned, nodeKey);
    const shape = validateRecordShape(signed, { requireSig: true });
    if (!shape.ok) throw new Error(`Invalid record shape: ${shape.errors.join('; ')}`);
    const sig = verifyRecordSignature(signed, new Map([[pub.key_id, pub]]));
    if (!sig.ok) throw new Error(`Signature rejected: ${sig.error}`);
    insertRecordInTx(db, signed, { strictChain: true });
    return signed;
  });
}

/**
 * Seals all currently unsealed non-SEAL records into one SHA-384 Merkle batch
 * with a single ML-DSA-65 signature (~3.3 KB covers the entire batch).
 */
export function sealPendingRecords(db, nodeKey, { anchor = { kind: 'local_ledger', ref: 'local-ledger' }, maxBatch = 2048 } = {}) {
  registerKey(db, nodeKey);
  return withTx(db, () => {
    const pending = db.prepare(`
      SELECT seq, record_id FROM tptp_records
      WHERE seal_id = '' AND type != 'SEAL'
      ORDER BY seq ASC
      LIMIT ?
    `).all(Math.max(1, Math.min(10000, Number(maxBatch) || 2048)));

    if (pending.length === 0) {
      return { sealed: false, reason: 'no_pending_records', leaf_count: 0 };
    }

    const leafIds = pending.map((r) => r.record_id);
    const tree = buildMerkleTree(leafIds);
    const seqFrom = Number(pending[0].seq);
    const seqTo = Number(pending[pending.length - 1].seq);

    const { nextSeq, custodyPrev } = getLatestCustodyHead(db);
    const sealUnsigned = buildSeal({
      seq: nextSeq,
      epoch: 1,
      custody_prev: custodyPrev,
      merkle_root: tree.root,
      leaf_count: tree.leafCount,
      seq_from: seqFrom,
      seq_to: seqTo,
      anchor
    });
    const sealRec = signRecord(sealUnsigned, nodeKey);

    db.prepare(`
      INSERT INTO tptp_records (
        seq, record_id, type, epoch, artifact_id, custody_prev,
        signer, key_id, issued_at, record_json, seal_id, merkle_proof_json
      ) VALUES (?, ?, 'SEAL', ?, ?, ?, ?, ?, ?, ?, ?, '')
    `).run(
      sealRec.seq,
      sealRec.record_id,
      sealRec.epoch,
      sealRec.merkle_root,
      sealRec.custody_prev,
      sealRec.sig.signer,
      sealRec.sig.key_id,
      sealRec.issued_at,
      JSON.stringify(sealRec),
      sealRec.record_id
    );

    db.prepare(`
      INSERT INTO tptp_seals (
        seal_id, seq, merkle_root, leaf_count, seq_from, seq_to, leaves_json, seal_json, issued_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sealRec.record_id,
      sealRec.seq,
      sealRec.merkle_root,
      sealRec.leaf_count,
      seqFrom,
      seqTo,
      JSON.stringify(tree.leaves),
      JSON.stringify(sealRec),
      sealRec.issued_at
    );

    const upd = db.prepare('UPDATE tptp_records SET seal_id = ?, merkle_proof_json = ? WHERE record_id = ?');
    for (const id of tree.leaves) {
      const proof = tree.getProof(id);
      upd.run(sealRec.record_id, JSON.stringify(proof), id);
    }

    return {
      sealed: true,
      seal_id: sealRec.record_id,
      merkle_root: sealRec.merkle_root,
      leaf_count: tree.leafCount,
      seq_from: seqFrom,
      seq_to: seqTo,
      seal: sealRec
    };
  });
}

function parseJsonSafe(raw, fallback) {
  try { return JSON.parse(raw); } catch { return fallback; }
}

export function getProofBundle(db, hashParam) {
  const h = normalizeHashParam(hashParam);
  if (!h) return null;

  // Prefer matching record_id directly; otherwise prefer primary ANNOUNCE for artifact_id
  let primary = db.prepare('SELECT * FROM tptp_records WHERE record_id = ? LIMIT 1').get(h);
  if (!primary) {
    primary = db.prepare(`
      SELECT * FROM tptp_records
      WHERE artifact_id = ?
      ORDER BY CASE type
        WHEN 'ANNOUNCE' THEN 0
        WHEN 'VERIFY_REPORT' THEN 1
        WHEN 'CLIP_REF' THEN 2
        WHEN 'CHALLENGE' THEN 3
        ELSE 4 END, seq ASC
      LIMIT 1
    `).get(h);
  }
  if (!primary) return null;

  const rec = parseJsonSafe(primary.record_json, null);
  if (!rec) return null;

  const artifactId = primary.type === 'SEAL' ? '' : (primary.artifact_id || '');
  const verifyReports = artifactId
    ? db.prepare(`SELECT record_json, key_id FROM tptp_records WHERE artifact_id = ? AND type = 'VERIFY_REPORT' ORDER BY seq ASC LIMIT 500`).all(artifactId)
    : [];
  const challenges = artifactId
    ? db.prepare(`SELECT record_json, key_id FROM tptp_records WHERE artifact_id = ? AND type = 'CHALLENGE' ORDER BY seq ASC LIMIT 500`).all(artifactId)
    : [];
  const clipRefs = artifactId
    ? db.prepare(`SELECT record_json, key_id FROM tptp_records WHERE artifact_id = ? AND type = 'CLIP_REF' ORDER BY seq ASC LIMIT 500`).all(artifactId)
    : [];

  let seal = null;
  let merkleProof = null;
  const neededKeyIds = new Set([primary.key_id]);
  if (primary.seal_id) {
    const sRow = db.prepare('SELECT seal_json FROM tptp_seals WHERE seal_id = ?').get(primary.seal_id);
    if (sRow) {
      seal = parseJsonSafe(sRow.seal_json, null);
      if (seal?.sig?.key_id) neededKeyIds.add(seal.sig.key_id);
    }
    if (primary.merkle_proof_json) {
      merkleProof = parseJsonSafe(primary.merkle_proof_json, null);
    }
  }

  for (const r of [...verifyReports, ...challenges, ...clipRefs]) {
    if (r.key_id) neededKeyIds.add(r.key_id);
  }

  const keysMap = getKeysMap(db);
  const keys = [];
  for (const kid of neededKeyIds) {
    if (keysMap.has(kid)) keys.push(publicKeyDescriptor(keysMap.get(kid)));
  }

  return {
    proto: TPTP_PROTO,
    bundle_type: 'artifact_proof',
    generated_at: new Date().toISOString(),
    record: rec,
    verify_reports: verifyReports.map((r) => parseJsonSafe(r.record_json, null)).filter(Boolean),
    challenges: challenges.map((r) => parseJsonSafe(r.record_json, null)).filter(Boolean),
    clip_refs: clipRefs.map((r) => parseJsonSafe(r.record_json, null)).filter(Boolean),
    seal,
    merkle_proof: merkleProof,
    keys
  };
}

export function queryRecords(db, { sinceSeq = 0, limit = 50, type = '', artifactId = '' } = {}) {
  const safeLim = Math.max(1, Math.min(200, Number.parseInt(String(limit || 50), 10) || 50));
  const safeSince = Math.max(0, Number.parseInt(String(sinceSeq || 0), 10) || 0);
  const where = ['seq > ?'];
  const params = [safeSince];
  if (type) { where.push('type = ?'); params.push(String(type).toUpperCase()); }
  if (artifactId) {
    const h = normalizeHashParam(artifactId);
    if (h) { where.push('artifact_id = ?'); params.push(h); }
  }
  const rows = db.prepare(`
    SELECT seq, record_id, type, artifact_id, seal_id, record_json
    FROM tptp_records
    WHERE ${where.join(' AND ')}
    ORDER BY seq ASC
    LIMIT ?
  `).all(...params, safeLim);

  return rows.map((r) => ({
    ...parseJsonSafe(r.record_json, {}),
    _sealed: Boolean(r.seal_id),
    _seal_id: r.seal_id || null
  }));
}

export function listSeals(db, limit = 20) {
  const safeLim = Math.max(1, Math.min(100, Number.parseInt(String(limit || 20), 10) || 20));
  const rows = db.prepare('SELECT seal_json FROM tptp_seals ORDER BY seq DESC LIMIT ?').all(safeLim);
  return rows.map((r) => parseJsonSafe(r.seal_json, null)).filter(Boolean);
}

export function getHealthStats(db) {
  const counts = db.prepare(`
    SELECT
      COUNT(*) AS total_records,
      COALESCE(MAX(seq), 0) AS head_seq,
      SUM(CASE WHEN type = 'ANNOUNCE' THEN 1 ELSE 0 END) AS announces,
      SUM(CASE WHEN type = 'VERIFY_REPORT' THEN 1 ELSE 0 END) AS verify_reports,
      SUM(CASE WHEN type = 'CHALLENGE' THEN 1 ELSE 0 END) AS challenges,
      SUM(CASE WHEN type = 'CLIP_REF' THEN 1 ELSE 0 END) AS clip_refs,
      SUM(CASE WHEN type = 'SEAL' THEN 1 ELSE 0 END) AS seals,
      SUM(CASE WHEN seal_id != '' AND type != 'SEAL' THEN 1 ELSE 0 END) AS sealed_records,
      SUM(CASE WHEN seal_id = '' AND type != 'SEAL' THEN 1 ELSE 0 END) AS pending_unsealed
    FROM tptp_records
  `).get();
  const keyCount = db.prepare('SELECT COUNT(*) AS c FROM tptp_keys').get().c;
  const lastSealRow = db.prepare('SELECT seal_id, merkle_root, leaf_count, issued_at FROM tptp_seals ORDER BY seq DESC LIMIT 1').get() || null;

  return {
    proto: TPTP_PROTO,
    alg: TPTP_ALG,
    fips: 'FIPS-204',
    head_seq: Number(counts?.head_seq || 0),
    total_records: Number(counts?.total_records || 0),
    sealed_records: Number(counts?.sealed_records || 0),
    pending_unsealed: Number(counts?.pending_unsealed || 0),
    by_verb: {
      ANNOUNCE: Number(counts?.announces || 0),
      VERIFY_REPORT: Number(counts?.verify_reports || 0),
      CHALLENGE: Number(counts?.challenges || 0),
      CLIP_REF: Number(counts?.clip_refs || 0),
      SEAL: Number(counts?.seals || 0)
    },
    registered_keys: Number(keyCount || 0),
    latest_seal: lastSealRow
  };
}
