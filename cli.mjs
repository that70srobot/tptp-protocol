#!/usr/bin/env node
'use strict';

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  openTptpDb,
  registerKey,
  sealPendingRecords,
  signAndAppend,
  getProofBundle,
  getHealthStats
} from './src/db.mjs';
import { generateNodeKeyPair, loadOrCreateNodeKey } from './src/crypto.mjs';
import { sha384Prefixed } from './src/jcs.mjs';
import { buildAnnounce, buildVerifyReport } from './src/protocol.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_KEY_PATH = process.env.TPTP_KEY_PATH || './data/node_mldsa65.key.json';
const DEFAULT_SIGNER_ID = process.env.TPTP_SIGNER_ID || 'node:local-01';

const cmd = process.argv[2] || 'health';

if (cmd === 'seal') {
  const db = openTptpDb();
  const nodeKey = loadOrCreateNodeKey(DEFAULT_KEY_PATH, DEFAULT_SIGNER_ID);
  registerKey(db, nodeKey);
  const res = sealPendingRecords(db, nodeKey, {
    anchor: { kind: 'local_ledger', ref: DEFAULT_SIGNER_ID }
  });
  console.log(JSON.stringify(res, null, 2));
  db.close();
} else if (cmd === 'health') {
  const db = openTptpDb();
  console.log(JSON.stringify(getHealthStats(db), null, 2));
  db.close();
} else if (cmd === 'vectors') {
  const db = openTptpDb(':memory:');
  const key = generateNodeKeyPair('node:golden-vector-01');
  registerKey(db, key);
  const artBytes = Buffer.from('TruthPipeline TPTP v0.1 golden test artifact payload', 'utf8');
  const artId = sha384Prefixed(artBytes);
  const rec = signAndAppend(db, key, ({ seq, custody_prev }) => buildAnnounce({
    seq,
    custody_prev,
    issued_at: '2026-12-23T23:00:00Z',
    artifact_id: artId,
    origin: {
      kind: 'gov_api',
      uri: 'https://api.congress.gov/v3/bill/119/hr/1',
      retrieved_at: '2026-12-23T23:00:00Z'
    },
    subject_keys: ['us-congress-119-hr-1']
  }));
  signAndAppend(db, key, ({ seq, custody_prev }) => buildVerifyReport({
    seq,
    custody_prev,
    issued_at: '2026-12-23T23:00:05Z',
    artifact_id: artId,
    verdict: 'VERIFIED',
    subject_keys: ['us-congress-119-hr-1'],
    checks: { schema_valid: true }
  }));
  sealPendingRecords(db, key, { anchor: { kind: 'golden_vector', ref: 'v0.1' } });
  const bundle = getProofBundle(db, rec.record_id);
  const outPath = path.join(__dirname, 'vectors', 'golden_v0.1.json');
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(bundle, null, 2));
  console.log(`Wrote golden vector: ${outPath}`);
  db.close();
} else {
  console.error('Usage: node cli.mjs <seal|health|vectors>');
  process.exit(1);
}
