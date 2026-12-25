'use strict';

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { canonicalizeJcs, sha384Prefixed, normalizeHashParam, isSha384Prefixed } from '../src/jcs.mjs';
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
  appendSignedRecord,
  signAndAppend,
  sealPendingRecords,
  getProofBundle,
  queryRecords,
  hasRecordOrArtifact,
  getHealthStats,
  getLatestCustodyHead
} from '../src/db.mjs';
import { createTptpServer } from '../src/server.mjs';
import { GENESIS_HASH } from '../src/crypto.mjs';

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

test('v1.0.2 sentinel 6 regressions: golden vector, type confusion downgrade, clip_refs, trustedKeys, Merkle depth, lowercase sha384', () => {
  // 1. Strict lowercase sha384 prefix
  assert.equal(isSha384Prefixed(`sha384:${'a'.repeat(96)}`), true);
  assert.equal(isSha384Prefixed(`SHA384:${'a'.repeat(96)}`), false);
  assert.equal(isSha384Prefixed(`sha384:${'A'.repeat(96)}`), false);

  // 2. Golden vector passes untrusted, with trustedKeys pin, and via CLI --trusted-keys
  const goldenPath = path.join(__dirname, '..', 'vectors', 'golden_v0.1.json');
  const golden = JSON.parse(fs.readFileSync(goldenPath, 'utf8'));
  const gOk = verifyBundleOffline(golden);
  assert.equal(gOk.ok, true);
  assert.equal(gOk.status, 'SEALED');
  const gPinned = verifyBundleOffline(golden, { trustedKeys: golden.keys });
  assert.equal(gPinned.ok, true);
  assert.equal(gPinned.checks.trusted_keys_matched, true);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tptp-trust-'));
  try {
    const goodPinPath = path.join(tmpDir, 'good-keys.json');
    const badPinPath = path.join(tmpDir, 'bad-keys.json');
    fs.writeFileSync(goodPinPath, JSON.stringify({ keys: golden.keys }));
    const otherKey = publicKeyDescriptor(generateNodeKeyPair('node:other-01'));
    fs.writeFileSync(badPinPath, JSON.stringify({ keys: [otherKey] }));

    const cliOk = execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', VERIFY_BIN, goldenPath, '--trusted-keys', goodPinPath, '--json'], { encoding: 'utf8' });
    assert.equal(JSON.parse(cliOk).status, 'SEALED');

    assert.throws(() => execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', VERIFY_BIN, goldenPath, '--trusted-keys', badPinPath, '--json'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }),
      (err) => err.status === 1 && /Untrusted signer/i.test(String(err.stdout || ''))
    );

    // 3. Zero-key downgrade blocked: copying ANNOUNCE into challenges/verify_reports/seal
    const downgradeChallenge = { ...golden, challenges: [golden.record] };
    const rCh = verifyBundleOffline(downgradeChallenge);
    assert.equal(rCh.ok, false);
    assert.equal(rCh.status, 'QUARANTINED');

    const badVerify = { ...golden, verify_reports: [golden.record] };
    assert.equal(verifyBundleOffline(badVerify).status, 'QUARANTINED');

    const badSeal = { ...golden, seal: golden.record };
    assert.equal(verifyBundleOffline(badSeal).status, 'QUARANTINED');

    const nonArrayCh = { ...golden, challenges: 'not-an-array' };
    assert.equal(verifyBundleOffline(nonArrayCh).status, 'QUARANTINED');

    // 4. Forged clip_refs blocked; valid signed clip_ref passes
    const badClip = { ...golden, clip_refs: [{ ...golden.record, type: 'CLIP_REF' }] };
    assert.equal(verifyBundleOffline(badClip).status, 'QUARANTINED');

    const kp = generateNodeKeyPair('node:clip-01');
    const pub = publicKeyDescriptor(kp);
    const db = openTptpDb(':memory:');
    registerKey(db, kp);
    const artId = sha384Prefixed('clip test payload');
    const ann = signAndAppend(db, kp, ({ seq, custody_prev }) => buildAnnounce({
      seq, custody_prev, artifact_id: artId, origin: { kind: 'gov_api', uri: 'https://example.gov/v' }, subject_keys: ['us-test-1']
    }));
    signAndAppend(db, kp, ({ seq, custody_prev }) => buildClipRef({
      seq, custody_prev, artifact_id: artId, start_ms: 1000, end_ms: 5000, render_hash: sha384Prefixed('slice-1')
    }));
    sealPendingRecords(db, kp);
    const clipBundle = getProofBundle(db, ann.record_id);
    const clipOk = verifyBundleOffline(clipBundle, { trustedKeys: [pub] });
    assert.equal(clipOk.ok, true);
    assert.equal(clipOk.status, 'SEALED');
    assert.equal(clipOk.checks.clip_refs_valid, true);
    db.close();

    // 5. Conflicting duplicate key_id in bundle.keys rejected
    const dupKey = { ...golden, keys: [golden.keys[0], { ...golden.keys[0], signer: 'node:spoofed' }] };
    assert.equal(verifyBundleOffline(dupKey).status, 'QUARANTINED');

    // 6. Merkle proof depth cap & leafCount check + SEAL seq range check
    const leaf = golden.record.record_id;
    const tooDeep = Array.from({ length: 33 }, () => ({ side: 'R', hash: leaf }));
    assert.equal(verifyMerkleProof(leaf, tooDeep, golden.seal.merkle_root), false);
    assert.equal(verifyMerkleProof(leaf, golden.merkle_proof, golden.seal.merkle_root, { leafCount: 2 }), true);
    assert.equal(verifyMerkleProof(leaf, golden.merkle_proof, golden.seal.merkle_root, { leafCount: 1 }), false);

    // Out-of-range SEAL seq_from/seq_to rejected
    const rangeKp = generateNodeKeyPair('node:range-01');
    const rangeDb = openTptpDb(':memory:');
    registerKey(rangeDb, rangeKp);
    const rAnn = signAndAppend(rangeDb, rangeKp, ({ seq, custody_prev }) => buildAnnounce({
      seq, custody_prev, artifact_id: artId, origin: { kind: 'gov_api', uri: 'https://example.gov/r' }, subject_keys: ['us-range-1']
    }));
    sealPendingRecords(rangeDb, rangeKp);
    const rBundle = getProofBundle(rangeDb, rAnn.record_id);
    // Re-sign SEAL with seq_from=5, seq_to=6 excluding seq=1
    const badRangeSeal = signRecord({
      ...rBundle.seal,
      seq_from: 5,
      seq_to: 6
    }, rangeKp);
    const rangeRes = verifyBundleOffline({ ...rBundle, seal: badRangeSeal });
    assert.equal(rangeRes.ok, false);
    assert.equal(rangeRes.status, 'QUARANTINED');
    rangeDb.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v1.0.2 db hardening: atomic seq/custody_prev enforcement, dedup replay, and bounded queries', () => {
  const db = openTptpDb(':memory:');
  const kp = generateNodeKeyPair('node:db-01');
  registerKey(db, kp);
  const artId = sha384Prefixed('db chain artifact');

  const r1 = signRecord(buildAnnounce({
    seq: 1, custody_prev: GENESIS_HASH, artifact_id: artId,
    origin: { kind: 'gov_api', uri: 'https://example.gov/db1' }, subject_keys: ['us-db-1']
  }), kp);
  const ins1 = appendSignedRecord(db, r1);
  assert.equal(ins1.inserted, true);

  // Idempotent duplicate replay succeeds without re-inserting
  const dup = appendSignedRecord(db, r1);
  assert.equal(dup.duplicate, true);
  assert.equal(dup.seq, 1);

  // Wrong seq rejected
  const badSeq = signRecord(buildAnnounce({
    seq: 5, custody_prev: r1.record_id, artifact_id: artId,
    origin: { kind: 'gov_api', uri: 'https://example.gov/db2' }, subject_keys: ['us-db-2']
  }), kp);
  assert.throws(() => appendSignedRecord(db, badSeq), /sequence mismatch/i);

  // Wrong custody_prev rejected
  const badPrev = signRecord(buildAnnounce({
    seq: 2, custody_prev: GENESIS_HASH, artifact_id: artId,
    origin: { kind: 'gov_api', uri: 'https://example.gov/db3' }, subject_keys: ['us-db-3']
  }), kp);
  assert.throws(() => appendSignedRecord(db, badPrev), /custody_prev mismatch/i);

  // Atomic signAndAppend chains cleanly
  const r2 = signAndAppend(db, kp, ({ seq, custody_prev }) => buildVerifyReport({
    seq, custody_prev, artifact_id: artId, verdict: 'VERIFIED', subject_keys: ['us-db-1']
  }));
  assert.equal(r2.seq, 2);
  assert.equal(r2.custody_prev, r1.record_id);
  db.close();
});

test('v1.0.2 zero-dep node:http relay server: endpoints, 413/400/401/429, x-real-ip spoofing, SSE stream & cap', async () => {
  const http = await import('node:http');
  const db = openTptpDb(':memory:');
  const kp = generateNodeKeyPair('node:relay-01');
  const pub = publicKeyDescriptor(kp);
  registerKey(db, kp);

  const peerKey = 'secret-test-peer-key-123456';
  const { server, close } = createTptpServer({
    db,
    nodeKey: kp,
    host: '127.0.0.1',
    peerKey,
    trustProxyLoopback: false,
    maxSseClients: 2,
    rateMax: 6,
    ssePollMs: 100
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const reqHttp = (reqPath, method = 'GET', headers = {}, body = null) => new Promise((resolve, reject) => {
    const r = http.request({ hostname: '127.0.0.1', port, path: reqPath, method, headers }, (res) => {
      const ch = [];
      res.on('data', (c) => ch.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(ch).toString('utf8'), headers: res.headers }));
    });
    r.on('error', reject);
    if (body !== null) r.write(body);
    r.end();
  });

  try {
    // Health & keys
    const health = JSON.parse((await reqHttp('/tptp/v1/health')).text);
    assert.equal(health.ok, true);
    const keysRes = JSON.parse((await reqHttp('/tptp/v1/keys')).text);
    assert.equal(keysRes.total, 1);

    // 401 without peer key
    assert.equal((await reqHttp('/tptp/v1/announce', 'POST', { 'Content-Type': 'application/json' }, '{}')).status, 401);

    // 400 malformed JSON & 413 oversized > 64KB
    const authHdr = { 'X-TPTP-Peer-Key': peerKey, 'Content-Type': 'application/json' };
    assert.equal((await reqHttp('/tptp/v1/announce', 'POST', authHdr, '{bad-json')).status, 400);
    assert.equal((await reqHttp('/tptp/v1/announce', 'POST', authHdr, 'x'.repeat(70000))).status, 413);

    // Valid ANNOUNCE -> VERIFY_REPORT -> CLIP_REF -> SEAL -> offline verify
    const artId = sha384Prefixed('relay server artifact');
    const ann = signRecord(buildAnnounce({
      seq: 1, custody_prev: GENESIS_HASH, artifact_id: artId,
      origin: { kind: 'gov_api', uri: 'https://example.gov/relay' }, subject_keys: ['us-relay-1']
    }), kp);
    const postAnn = await reqHttp('/tptp/v1/announce', 'POST', authHdr, JSON.stringify(ann));
    assert.equal(postAnn.status, 201);

    const head1 = getLatestCustodyHead(db);
    const vr = signRecord(buildVerifyReport({
      seq: head1.nextSeq, custody_prev: head1.custodyPrev, artifact_id: artId,
      verdict: 'VERIFIED', subject_keys: ['us-relay-1']
    }), kp);
    assert.equal((await reqHttp('/tptp/v1/verify-report', 'POST', authHdr, JSON.stringify(vr))).status, 201);

    const head2 = getLatestCustodyHead(db);
    const clip = signRecord(buildClipRef({
      seq: head2.nextSeq, custody_prev: head2.custodyPrev, artifact_id: artId,
      start_ms: 0, end_ms: 2500, render_hash: sha384Prefixed('clip-slice')
    }), kp);
    assert.equal((await reqHttp('/tptp/v1/clip-ref', 'POST', authHdr, JSON.stringify(clip))).status, 201);

    sealPendingRecords(db, kp);
    assert.equal((await reqHttp(`/tptp/v1/has/${artId}`, 'HEAD')).status, 200);
    assert.equal((await reqHttp(`/tptp/v1/has/${artId}`)).status, 200);
    const latestSeal = JSON.parse((await reqHttp('/tptp/v1/seal/latest')).text);
    assert.equal(latestSeal.ok, true);
    const sealsList = JSON.parse((await reqHttp('/tptp/v1/seals?limit=5')).text);
    assert.equal(sealsList.total, 1);

    const proof = JSON.parse((await reqHttp(`/tptp/v1/proof/${ann.record_id}`)).text);
    const verified = verifyBundleOffline(proof, { trustedKeys: [pub] });
    assert.equal(verified.ok, true);
    assert.equal(verified.status, 'SEALED');
    assert.equal(verified.checks.clip_refs_valid, true);

    const ndjson = await reqHttp('/tptp/v1/records?format=ndjson');
    assert.equal(ndjson.status, 200);
    assert.equal(ndjson.text.trim().split('\n').length, 4);

    // Rate limit (max 6) cannot be bypassed by spoofing X-Real-IP when trustProxyLoopback=false
    const rLimit = await reqHttp('/tptp/v1/announce', 'POST', { ...authHdr, 'X-Real-IP': '198.51.100.9' }, JSON.stringify(ann));
    assert.equal(rLimit.status, 429);

    // SSE stream streams records & enforces maxSseClients=2 (3rd gets 503)
    const openSse = () => new Promise((resolve, reject) => {
      const r = http.get({ hostname: '127.0.0.1', port, path: '/tptp/v1/stream?since_seq=0' }, (res) => {
        resolve({ req: r, res });
      });
      r.on('error', reject);
    });
    const s1 = await openSse();
    const s2 = await openSse();
    assert.equal(s1.res.statusCode, 200);
    assert.equal(s2.res.statusCode, 200);
    const third = await reqHttp('/tptp/v1/stream?since_seq=0');
    assert.equal(third.status, 503);
    const sseData = await new Promise((resolve) => {
      let buf = '';
      s1.res.on('data', (c) => {
        buf += c.toString('utf8');
        if (buf.includes('event: ANNOUNCE')) resolve(buf);
      });
    });
    assert.match(sseData, /event: ANNOUNCE/);
    s1.req.destroy();
    s2.req.destroy();
  } finally {
    await close();
    db.close();
  }
});
