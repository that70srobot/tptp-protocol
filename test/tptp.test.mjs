'use strict';

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { canonicalizeJcs, sha384Prefixed, normalizeHashParam } from '../src/jcs.mjs';
import {
  TPTP_ALG,
  ML_DSA_65_PUB_BYTES,
  ML_DSA_65_SIG_BYTES,
  generateNodeKeyPair,
  publicKeyDescriptor,
  signRecord,
  verifyRecordSignature
} from '../src/crypto.mjs';
import { buildMerkleTree, verifyMerkleProof } from '../src/merkle.mjs';
import {
  buildAnnounce,
  buildVerifyReport,
  buildChallenge,
  buildClipRef,
  verifyBundleOffline
} from '../src/protocol.mjs';
import {
  openTptpDb,
  registerKey,
  signAndAppend,
  sealPendingRecords,
  getProofBundle,
  queryRecords,
  hasRecordOrArtifact,
  getHealthStats
} from '../src/db.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VERIFY_BIN = path.join(__dirname, '..', 'bin', 'tptp-verify.mjs');

test('RFC 8785 JCS produces deterministic canonical JSON and rejects non-finite numbers', () => {
  assert.equal(canonicalizeJcs({ b: 2, a: [1, { z: true, c: null }], skip: undefined }), '{"a":[1,{"c":null,"z":true}],"b":2}');
  assert.equal(canonicalizeJcs(-0), '0');
  assert.throws(() => canonicalizeJcs({ bad: NaN }), /Non-finite/);
  assert.throws(() => canonicalizeJcs({ bad: Infinity }), /Non-finite/);
  const h = sha384Prefixed('hello');
  assert.equal(normalizeHashParam(h.slice(7).toUpperCase()), h);
  assert.equal(normalizeHashParam('not-a-hash'), null);
});

test('Real FIPS 204 ML-DSA-65 signs, verifies, rejects 1-bit tamper, and rejects alg downgrade', () => {
  const kp = generateNodeKeyPair('node:test-01');
  const pub = publicKeyDescriptor(kp);
  assert.equal(Buffer.from(pub.public_key_b64, 'base64').length, ML_DSA_65_PUB_BYTES);

  const artId = sha384Prefixed('primary source payload');
  const unsigned = buildAnnounce({
    artifact_id: artId,
    origin: { kind: 'gov_api', uri: 'https://api.congress.gov/v3/bill/119/hr/100' },
    subject_keys: ['us-congress-119-hr-100']
  });
  const signed = signRecord(unsigned, kp);
  assert.equal(signed.sig.alg, TPTP_ALG);
  assert.equal(Buffer.from(signed.sig.value, 'base64').length, ML_DSA_65_SIG_BYTES);

  const map = new Map([[pub.key_id, pub]]);
  assert.equal(verifyRecordSignature(signed, map).ok, true);

  // 1-bit payload tamper
  const tamperedPayload = { ...signed, subject_keys: ['us-congress-119-hr-999'] };
  assert.equal(verifyRecordSignature(tamperedPayload, map).ok, false);

  // 1-bit signature tamper
  const sigBuf = Buffer.from(signed.sig.value, 'base64');
  sigBuf[10] ^= 0x01;
  const tamperedSig = { ...signed, sig: { ...signed.sig, value: sigBuf.toString('base64') } };
  assert.equal(verifyRecordSignature(tamperedSig, map).ok, false);

  // Algorithm downgrade rejected
  const downgraded = { ...signed, sig: { ...signed.sig, alg: 'Ed25519' } };
  assert.match(verifyRecordSignature(downgraded, map).error, /downgrade|mismatch/i);
});

test('SHA-384 Merkle tree inclusion proofs pass for 1, 2, 5, 16 leaves and fail on tampering', () => {
  for (const n of [1, 2, 5, 16]) {
    const ids = Array.from({ length: n }, (_, i) => sha384Prefixed(`leaf-${n}-${i}`));
    const tree = buildMerkleTree(ids);
    assert.equal(tree.leafCount, n);
    for (const id of ids) {
      const proof = tree.getProof(id);
      assert.equal(verifyMerkleProof(id, proof, tree.root), true);
      assert.equal(verifyMerkleProof(sha384Prefixed('forged-leaf'), proof, tree.root), false);
    }
    if (n > 1) {
      const p0 = structuredClone(tree.getProof(ids[0]));
      const hBuf = Buffer.from(p0[0].hash.slice(7), 'hex');
      hBuf[0] ^= 0xff;
      p0[0].hash = `sha384:${hBuf.toString('hex')}`;
      assert.equal(verifyMerkleProof(ids[0], p0, tree.root), false);
    }
  }
});

test('Fail-closed state transitions: UNVERIFIED -> VERIFIED -> SEALED, CHALLENGED, and QUARANTINED', () => {
  const db = openTptpDb(':memory:');
  const kp = generateNodeKeyPair('node:truthpipeline-test');
  registerKey(db, kp);

  const rawBytes = Buffer.from('Congress hearing exhibit text');
  const artId = sha384Prefixed(rawBytes);

  const ann = signAndAppend(db, kp, ({ seq, custody_prev }) => buildAnnounce({
    seq,
    custody_prev,
    artifact_id: artId,
    origin: { kind: 'cspan', uri: 'https://www.c-span.org/video/?12345' },
    subject_keys: ['us-congress-119-hr-42']
  }));

  // 1. Unverified initially
  let bundle = getProofBundle(db, ann.record_id);
  let res = verifyBundleOffline(bundle, { rawArtifactBytes: rawBytes });
  assert.equal(res.ok, true);
  assert.equal(res.status, 'UNVERIFIED');

  // 2. Wrong raw bytes fail closed -> QUARANTINED
  const badRaw = verifyBundleOffline(bundle, { rawArtifactBytes: Buffer.from('tampered bytes') });
  assert.equal(badRaw.ok, false);
  assert.equal(badRaw.status, 'QUARANTINED');

  // 3. Add VERIFY_REPORT -> VERIFIED
  signAndAppend(db, kp, ({ seq, custody_prev }) => buildVerifyReport({
    seq,
    custody_prev,
    artifact_id: artId,
    verdict: 'VERIFIED',
    subject_keys: ['us-congress-119-hr-42'],
    checks: { primary_source: true }
  }));
  bundle = getProofBundle(db, artId);
  res = verifyBundleOffline(bundle);
  assert.equal(res.ok, true);
  assert.equal(res.status, 'VERIFIED');

  // 4. Add CLIP_REF and seal batch -> SEALED
  signAndAppend(db, kp, ({ seq, custody_prev }) => buildClipRef({
    seq,
    custody_prev,
    artifact_id: artId,
    start_ms: 12000,
    end_ms: 48000,
    render_hash: sha384Prefixed('slice-12s-48s')
  }));
  const sealed = sealPendingRecords(db, kp);
  assert.equal(sealed.sealed, true);
  assert.equal(sealed.leaf_count, 3);

  bundle = getProofBundle(db, artId);
  res = verifyBundleOffline(bundle, { rawArtifactBytes: rawBytes });
  assert.equal(res.ok, true);
  assert.equal(res.status, 'SEALED');
  assert.equal(res.checks.merkle_inclusion_valid, true);

  // 5. Incomplete seal proof (missing merkle_proof) fails closed -> QUARANTINED
  const missingProof = { ...bundle, merkle_proof: null };
  assert.equal(verifyBundleOffline(missingProof).status, 'QUARANTINED');
  assert.equal(verifyBundleOffline(missingProof).ok, false);

  // 6. Signed CHALLENGE prevents promotion to SEALED -> CHALLENGED
  signAndAppend(db, kp, ({ seq, custody_prev }) => buildChallenge({
    seq,
    custody_prev,
    artifact_id: artId,
    target_record_id: ann.record_id,
    reason_code: 'UPSTREAM_TIMESTAMP_MISMATCH',
    details: 'Archive ETag changed after announce.'
  }));
  bundle = getProofBundle(db, artId);
  res = verifyBundleOffline(bundle);
  assert.equal(res.ok, true);
  assert.equal(res.status, 'CHALLENGED');

  // 7. Health & cursor queries work
  assert.equal(hasRecordOrArtifact(db, artId), true);
  assert.equal(queryRecords(db, { sinceSeq: 2, limit: 10 }).length, 3);
  const health = getHealthStats(db);
  assert.equal(health.by_verb.SEAL, 1);
  assert.equal(health.by_verb.CHALLENGE, 1);
  db.close();
});

test('Offline CLI tptp-verify passes valid sealed bundle and exits 1 on tampered bundle', () => {
  const db = openTptpDb(':memory:');
  const kp = generateNodeKeyPair('node:cli-test');
  registerKey(db, kp);
  const artId = sha384Prefixed('cli verification artifact');
  const ann = signAndAppend(db, kp, ({ seq, custody_prev }) => buildAnnounce({
    seq,
    custody_prev,
    artifact_id: artId,
    origin: { kind: 'gov_api', uri: 'https://www.sec.gov/edgar/data/1' },
    subject_keys: ['sec-filing-0001']
  }));
  sealPendingRecords(db, kp);
  const bundle = getProofBundle(db, ann.record_id);
  db.close();

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tptp-cli-'));
  const goodFile = path.join(tmpDir, 'good.tptp.json');
  const badFile = path.join(tmpDir, 'bad.tptp.json');
  fs.writeFileSync(goodFile, JSON.stringify(bundle));
  const tampered = structuredClone(bundle);
  tampered.record.origin.uri = 'https://evil.example/altered';
  fs.writeFileSync(badFile, JSON.stringify(tampered));

  const out = execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', VERIFY_BIN, goodFile], { encoding: 'utf8' });
  assert.match(out, /PASS \[SEALED\]/);

  let failed = false;
  try {
    execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', VERIFY_BIN, badFile], { encoding: 'utf8', stdio: 'pipe' });
  } catch (err) {
    failed = err.status === 1;
  }
  assert.equal(failed, true, 'tptp-verify must exit 1 on tampered bundle');
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('v1.0.1 JCS hardening: depth > 64, lone UTF-16 surrogates, and sparse arrays', () => {
  let deep = 0;
  for (let i = 0; i < 66; i++) deep = { next: deep };
  assert.throws(() => canonicalizeJcs(deep), /nesting depth/i);

  assert.throws(() => canonicalizeJcs('bad-\uD800-str'), /surrogate/i);
  assert.throws(() => canonicalizeJcs({ ['bad-\uDC00']: 1 }), /surrogate/i);

  // Sparse array holes must serialize deterministically as null
  const sparse = [1, , 3];
  assert.equal(canonicalizeJcs(sparse), '[1,null,3]');
});

test('v1.0.1 crypto hardening: __proto__ injection, missing signer, and non-canonical base64 rejected', () => {
  const kp = generateNodeKeyPair('node:hardened-01');
  const pub = publicKeyDescriptor(kp);
  const map = new Map([[pub.key_id, pub]]);
  const artId = sha384Prefixed('hardening payload');

  // __proto__ own property rejected on signing
  const protoRec = JSON.parse(`{"proto":"tptp/1.0","type":"ANNOUNCE","__proto__":{"polluted":true},"epoch":0,"seq":1,"custody_prev":"sha384:${'0'.repeat(96)}","artifact_id":"${artId}","origin":{"kind":"gov_api","uri":"https://example.gov/1"},"subject_keys":["k1"]}`);
  assert.throws(() => signRecord(protoRec, kp), /__proto__/);

  const unsigned = buildAnnounce({
    artifact_id: artId,
    origin: { kind: 'gov_api', uri: 'https://api.congress.gov/v3/bill/119/hr/200' },
    subject_keys: ['us-congress-119-hr-200']
  });
  const signed = signRecord(unsigned, kp);
  assert.equal(verifyRecordSignature(signed, map).ok, true);

  // Missing or blank sig.signer rejected
  const noSigner = { ...signed, sig: { ...signed.sig, signer: '' } };
  assert.match(verifyRecordSignature(noSigner, map).error, /Signer mismatch/i);
  const undefSigner = { ...signed, sig: { alg: signed.sig.alg, key_id: signed.sig.key_id, value: signed.sig.value } };
  assert.match(verifyRecordSignature(undefSigner, map).error, /Signer mismatch/i);

  // Non-canonical base64 whitespace/padding rejected
  const wsSig = { ...signed, sig: { ...signed.sig, value: `${signed.sig.value}\n` } };
  assert.match(verifyRecordSignature(wsSig, map).error, /canonical base64/i);
  const badPadChars = signed.sig.value.split('');
  if (badPadChars[badPadChars.length - 1] === '=') {
    // Flip an unused trailing bit inside the last base64 char before '='
    const idx = badPadChars.length - 2;
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const pos = alphabet.indexOf(badPadChars[idx]);
    badPadChars[idx] = alphabet[pos ^ 1];
    const nonCanonSig = { ...signed, sig: { ...signed.sig, value: badPadChars.join('') } };
    assert.match(verifyRecordSignature(nonCanonSig, map).error, /Non-canonical base64/i);
  }
});
