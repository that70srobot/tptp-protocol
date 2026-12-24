'use strict';

import crypto from 'node:crypto';
import express from 'express';
import {
  openTptpDb,
  registerKey,
  getKeysMap,
  listPublicKeys,
  hasRecordOrArtifact,
  appendSignedRecord,
  getProofBundle,
  queryRecords,
  listSeals,
  getHealthStats
} from './db.mjs';
import { loadOrCreateNodeKey, TPTP_ALG } from './crypto.mjs';
import { normalizeHashParam } from './jcs.mjs';

const HOST = process.env.HOST || 'localhost';
const PORT = Number.parseInt(process.env.PORT || '8787', 10);
const TPTP_KEY_PATH = process.env.TPTP_KEY_PATH || './data/node_mldsa65.key.json';
const TPTP_SIGNER_ID = process.env.TPTP_SIGNER_ID || 'node:local-01';

const db = openTptpDb();
const nodeKey = loadOrCreateNodeKey(TPTP_KEY_PATH, TPTP_SIGNER_ID);
registerKey(db, nodeKey);

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));
app.use((err, _req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ ok: false, error: 'Malformed JSON body.' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ ok: false, error: 'Payload exceeds 64 KB limit (TPTP is control-plane only).' });
  }
  next(err);
});

const RATE_WINDOW_MS = 15 * 60 * 1000;
const RATE_MAX = 60;
const buckets = new Map();

function rateLimit(req, res, next) {
  const key = String(req.headers['x-real-ip'] || req.socket?.remoteAddress || 'peer').split(',')[0].trim();
  const now = Date.now();
  const cutoff = now - RATE_WINDOW_MS;
  const fresh = (buckets.get(key) || []).filter((ts) => ts >= cutoff);
  if (fresh.length >= RATE_MAX) {
    buckets.set(key, fresh);
    return res.status(429).json({ ok: false, error: 'Rate limit exceeded (max 60 writes per 15 minutes).' });
  }
  fresh.push(now);
  buckets.set(key, fresh);
  if (buckets.size > 4000) {
    for (const [k, v] of buckets.entries()) {
      if (!v.length || v[v.length - 1] < cutoff) buckets.delete(k);
    }
  }
  next();
}

function peerAuthCheck(req) {
  const expected = process.env.TPTP_PEER_KEY || '';
  if (!expected) return true; // Cryptographic ML-DSA-65 signature verification against registered tptp_keys is ALWAYS enforced
  const provided = String(req.headers['x-tptp-peer-key'] || '').trim();
  if (!provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

app.get('/tptp/v1/health', (_req, res) => {
  try {
    res.json({ ok: true, service: 'truthpipeline-tptp', signer: nodeKey.signer, ...getHealthStats(db) });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/tptp/v1/keys', (_req, res) => {
  try {
    const keys = listPublicKeys(db);
    res.json({ ok: true, proto: 'tptp/1.0', alg: 'ML-DSA-65', total: keys.length, keys });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.head('/tptp/v1/has/:hash', (req, res) => {
  const h = normalizeHashParam(req.params.hash);
  if (!h) return res.status(400).end();
  return hasRecordOrArtifact(db, h) ? res.status(200).end() : res.status(404).end();
});

app.get('/tptp/v1/has/:hash', (req, res) => {
  const h = normalizeHashParam(req.params.hash);
  if (!h) return res.status(400).json({ ok: false, error: 'Expected sha384:<96-hex> or <96-hex> digest.' });
  const exists = hasRecordOrArtifact(db, h);
  res.status(exists ? 200 : 404).json({ ok: exists, hash: h, present: exists });
});

app.get('/tptp/v1/proof/:hash', (req, res) => {
  try {
    const h = normalizeHashParam(req.params.hash);
    if (!h) return res.status(400).json({ ok: false, error: 'Expected sha384:<96-hex> or <96-hex> digest.' });
    const bundle = getProofBundle(db, h);
    if (!bundle) return res.status(404).json({ ok: false, error: 'No TPTP record found for that digest.' });
    if (req.query.download === '1') {
      res.setHeader('Content-Disposition', `attachment; filename="${h.slice(7, 23)}.tptp.json"`);
    }
    res.json(bundle);
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/tptp/v1/seal/latest', (_req, res) => {
  try {
    const seals = listSeals(db, 1);
    if (!seals.length) return res.status(404).json({ ok: false, error: 'No seals recorded yet.' });
    res.json({ ok: true, seal: seals[0] });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/tptp/v1/seals', (req, res) => {
  try {
    const seals = listSeals(db, req.query.limit || 20);
    res.json({ ok: true, total: seals.length, seals });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/tptp/v1/records', (req, res) => {
  try {
    const records = queryRecords(db, {
      sinceSeq: req.query.since_seq || 0,
      limit: req.query.limit || 50,
      type: req.query.type || '',
      artifactId: req.query.artifact_id || ''
    });
    const wantsNdjson = req.query.format === 'ndjson' || String(req.headers.accept || '').includes('application/x-ndjson');
    if (wantsNdjson) {
      res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      return res.send(records.map((r) => JSON.stringify(r)).join('\n') + (records.length ? '\n' : ''));
    }
    res.json({
      ok: true,
      proto: 'tptp/1.0',
      count: records.length,
      next_since_seq: records.length ? records[records.length - 1].seq : Number.parseInt(String(req.query.since_seq || 0), 10) || 0,
      records
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Cursor-resumable SSE firehose — zero message broker required
app.get('/tptp/v1/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  let cursor = Math.max(0, Number.parseInt(String(req.query.since_seq || 0), 10) || 0);
  const typeFilter = String(req.query.type || '').trim().toUpperCase();
  let closed = false;

  const pushBatch = () => {
    if (closed) return;
    try {
      const batch = queryRecords(db, { sinceSeq: cursor, limit: 50, type: typeFilter });
      for (const rec of batch) {
        cursor = Math.max(cursor, Number(rec.seq || 0));
        res.write(`id: ${rec.seq}\nevent: ${rec.type || 'RECORD'}\ndata: ${JSON.stringify(rec)}\n\n`);
      }
    } catch {}
  };

  pushBatch();
  const poll = setInterval(pushBatch, 2000);
  const ping = setInterval(() => {
    if (!closed) res.write(`: ping ${Date.now()}\n\n`);
  }, 20000);

  req.on('close', () => {
    closed = true;
    clearInterval(poll);
    clearInterval(ping);
  });
});

function makeVerbIngestHandler(expectedType) {
  return [rateLimit, (req, res) => {
    try {
      if (!peerAuthCheck(req)) {
        return res.status(401).json({ ok: false, error: 'Unauthorized peer key.' });
      }
      const record = req.body;
      if (!record || record.type !== expectedType) {
        return res.status(400).json({ ok: false, error: `Expected TPTP record with type "${expectedType}".` });
      }
      const result = appendSignedRecord(db, record, { keysMap: getKeysMap(db) });
      return res.status(result.duplicate ? 200 : 201).json({ ok: true, ...result });
    } catch (err) {
      return res.status(400).json({ ok: false, error: err.message });
    }
  }];
}

app.post('/tptp/v1/announce', ...makeVerbIngestHandler('ANNOUNCE'));
app.post('/tptp/v1/verify-report', ...makeVerbIngestHandler('VERIFY_REPORT'));
app.post('/tptp/v1/challenge', ...makeVerbIngestHandler('CHALLENGE'));
app.post('/tptp/v1/clip-ref', ...makeVerbIngestHandler('CLIP_REF'));

app.listen(PORT, HOST, () => {
  console.log(`TruthPipeline TPTP v1.0 relay ready on loopback (${TPTP_ALG} · ${nodeKey.signer})`);
});
