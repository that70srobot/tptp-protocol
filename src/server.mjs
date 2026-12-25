'use strict';

import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  openTptpDb,
  registerKey,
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

const MAX_BODY_BYTES = 65536;
const BODY_TIMEOUT_MS = 5000;
const MAX_RATE_BUCKETS = 4096;
const PING_INTERVAL_MS = 20000;

function isLoopbackAddr(addr) {
  const s = String(addr || '').trim();
  return s === '127.0.0.1' || s === '::1' || s === '::ffff:127.0.0.1' || s === 'localhost' || /^127\./.test(s);
}

function sha256Buf(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest();
}

function sendJson(res, status, obj, extraHeaders = {}, { closeSocket = false } = {}) {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(obj);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...(closeSocket ? { Connection: 'close' } : {}),
    ...extraHeaders
  };
  res.writeHead(status, headers);
  res.end(body, () => {
    if (closeSocket) {
      try { res.socket?.destroy(); } catch {}
    }
  });
}

function sendEmpty(res, status) {
  if (res.writableEnded || res.destroyed) return;
  res.writeHead(status, { 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
  res.end();
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let total = 0;
    const chunks = [];
    const finishErr = (statusCode, message) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const err = new Error(message);
      err.statusCode = statusCode;
      reject(err);
    };
    const timer = setTimeout(() => {
      finishErr(408, 'Request body timeout.');
    }, BODY_TIMEOUT_MS);

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        finishErr(413, 'Payload exceeds 64 KB limit (TPTP is control-plane only).');
        return;
      }
      chunks.push(chunk);
    });
    req.on('aborted', () => finishErr(400, 'Request aborted.'));
    req.on('error', () => finishErr(400, 'Request stream error.'));
    req.on('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (total === 0) {
        const err = new Error('Malformed JSON body.');
        err.statusCode = 400;
        return reject(err);
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('JSON body must be an object.');
          err.statusCode = 400;
          return reject(err);
        }
        resolve(parsed);
      } catch {
        const err = new Error('Malformed JSON body.');
        err.statusCode = 400;
        reject(err);
      }
    });
  });
}

const VERB_ROUTES = new Map([
  ['/tptp/v1/announce', 'ANNOUNCE'],
  ['/tptp/v1/verify-report', 'VERIFY_REPORT'],
  ['/tptp/v1/challenge', 'CHALLENGE'],
  ['/tptp/v1/clip-ref', 'CLIP_REF']
]);

/**
 * Creates a zero-dependency Node.js `node:http` TPTP v1.0 relay server.
 */
export function createTptpServer({
  db,
  nodeKey,
  host = '127.0.0.1',
  trustProxyLoopback = true,
  peerKey = '',
  requirePeerKey = false,
  allowOpenPeerKey = false,
  maxSseClients = 64,
  rateMax = 60,
  rateWindowMs = 15 * 60 * 1000,
  ssePollMs = 2000
} = {}) {
  const expectedPeerHash = peerKey ? sha256Buf(peerKey) : null;
  const openLoopbackAllowed = !expectedPeerHash && !requirePeerKey && (isLoopbackAddr(host) || allowOpenPeerKey);
  const buckets = new Map();
  const sseClients = new Set();
  let pollTimer = null;
  let pingTimer = null;
  let closed = false;

  function checkRateLimit(req) {
    const remoteAddr = req.socket?.remoteAddress || 'peer';
    const useProxyHeader = trustProxyLoopback && isLoopbackAddr(remoteAddr) && req.headers['x-real-ip'];
    const key = String(useProxyHeader ? req.headers['x-real-ip'] : remoteAddr).split(',')[0].trim().slice(0, 128) || 'peer';
    const now = Date.now();
    const cutoff = now - rateWindowMs;
    const prev = buckets.get(key) || [];
    const fresh = prev.filter((ts) => ts >= cutoff);
    if (fresh.length >= rateMax) {
      buckets.delete(key);
      buckets.set(key, fresh);
      return false;
    }
    fresh.push(now);
    buckets.delete(key);
    buckets.set(key, fresh);
    if (buckets.size > MAX_RATE_BUCKETS) {
      for (const [k, v] of buckets.entries()) {
        if (!v.length || v[v.length - 1] < cutoff) buckets.delete(k);
        if (buckets.size <= MAX_RATE_BUCKETS) break;
      }
      while (buckets.size > MAX_RATE_BUCKETS) {
        const oldestKey = buckets.keys().next().value;
        buckets.delete(oldestKey);
      }
    }
    return true;
  }

  function peerAuthCheck(req) {
    if (!expectedPeerHash) return openLoopbackAllowed;
    const provided = String(req.headers['x-tptp-peer-key'] || '').trim();
    if (!provided) return false;
    return crypto.timingSafeEqual(expectedPeerHash, sha256Buf(provided));
  }

  function removeSseClient(client) {
    if (!sseClients.delete(client)) return;
    client.closed = true;
    try { client.res.end(); } catch {}
    if (sseClients.size === 0) {
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    }
  }

  function writeSseChunk(client, chunk) {
    if (client.closed || client.res.writableEnded || client.res.destroyed) {
      removeSseClient(client);
      return false;
    }
    try {
      const ok = client.res.write(chunk);
      if (!ok) {
        client.backpressureCount += 1;
        if (client.backpressureCount >= 5) {
          removeSseClient(client);
          return false;
        }
      } else {
        client.backpressureCount = 0;
      }
      return true;
    } catch {
      removeSseClient(client);
      return false;
    }
  }

  function pushClientBatch(client) {
    if (client.closed) return;
    try {
      const batch = queryRecords(db, { sinceSeq: client.cursor, limit: 50, type: client.typeFilter });
      for (const rec of batch) {
        client.cursor = Math.max(client.cursor, Number(rec.seq || 0));
        if (!writeSseChunk(client, `id: ${rec.seq}\nevent: ${rec.type || 'RECORD'}\ndata: ${JSON.stringify(rec)}\n\n`)) {
          return;
        }
      }
    } catch {
      removeSseClient(client);
    }
  }

  function ensureSseTimers() {
    if (closed) return;
    if (!pollTimer) {
      pollTimer = setInterval(() => {
        for (const c of [...sseClients]) pushClientBatch(c);
      }, ssePollMs);
    }
    if (!pingTimer) {
      pingTimer = setInterval(() => {
        const ping = `: ping ${Date.now()}\n\n`;
        for (const c of [...sseClients]) writeSseChunk(c, ping);
      }, PING_INTERVAL_MS);
    }
  }

  const server = http.createServer(async (req, res) => {
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid request URL.' });
    }
    const pathname = url.pathname;
    const method = req.method || 'GET';

    try {
      if (method === 'GET' && pathname === '/tptp/v1/health') {
        return sendJson(res, 200, { ok: true, service: 'truthpipeline-tptp', signer: nodeKey.signer, ...getHealthStats(db) });
      }

      if (method === 'GET' && pathname === '/tptp/v1/keys') {
        const keys = listPublicKeys(db, { limit: url.searchParams.get('limit') || 1000 });
        return sendJson(res, 200, { ok: true, proto: 'tptp/1.0', alg: TPTP_ALG, total: keys.length, keys });
      }

      if (pathname.startsWith('/tptp/v1/has/') && (method === 'GET' || method === 'HEAD')) {
        const rawHash = pathname.slice('/tptp/v1/has/'.length);
        const h = normalizeHashParam(rawHash);
        if (!h) {
          return method === 'HEAD'
            ? sendEmpty(res, 400)
            : sendJson(res, 400, { ok: false, error: 'Expected sha384:<96-hex> or <96-hex> digest.' });
        }
        const exists = hasRecordOrArtifact(db, h);
        return method === 'HEAD'
          ? sendEmpty(res, exists ? 200 : 404)
          : sendJson(res, exists ? 200 : 404, { ok: exists, hash: h, present: exists });
      }

      if (method === 'GET' && pathname.startsWith('/tptp/v1/proof/')) {
        const rawHash = pathname.slice('/tptp/v1/proof/'.length);
        const h = normalizeHashParam(rawHash);
        if (!h) {
          return sendJson(res, 400, { ok: false, error: 'Expected sha384:<96-hex> or <96-hex> digest.' });
        }
        const bundle = getProofBundle(db, h);
        if (!bundle) {
          return sendJson(res, 404, { ok: false, error: 'No TPTP record found for that digest.' });
        }
        const extraHeaders = url.searchParams.get('download') === '1'
          ? { 'Content-Disposition': `attachment; filename="${h.slice(7, 23)}.tptp.json"` }
          : {};
        return sendJson(res, 200, bundle, extraHeaders);
      }

      if (method === 'GET' && pathname === '/tptp/v1/seal/latest') {
        const seals = listSeals(db, 1);
        if (!seals.length) return sendJson(res, 404, { ok: false, error: 'No seals recorded yet.' });
        return sendJson(res, 200, { ok: true, seal: seals[0] });
      }

      if (method === 'GET' && pathname === '/tptp/v1/seals') {
        const seals = listSeals(db, url.searchParams.get('limit') || 20);
        return sendJson(res, 200, { ok: true, total: seals.length, seals });
      }

      if (method === 'GET' && pathname === '/tptp/v1/records') {
        const sinceSeqRaw = url.searchParams.get('since_seq') || 0;
        const records = queryRecords(db, {
          sinceSeq: sinceSeqRaw,
          limit: url.searchParams.get('limit') || 50,
          type: url.searchParams.get('type') || '',
          artifactId: url.searchParams.get('artifact_id') || ''
        });
        const wantsNdjson = url.searchParams.get('format') === 'ndjson' ||
          String(req.headers.accept || '').includes('application/x-ndjson');
        if (wantsNdjson) {
          const text = records.map((r) => JSON.stringify(r)).join('\n') + (records.length ? '\n' : '');
          res.writeHead(200, {
            'Content-Type': 'application/x-ndjson; charset=utf-8',
            'Content-Length': Buffer.byteLength(text),
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control': 'no-store'
          });
          res.end(text);
          return;
        }
        return sendJson(res, 200, {
          ok: true,
          proto: 'tptp/1.0',
          count: records.length,
          next_since_seq: records.length ? records[records.length - 1].seq : (Number.parseInt(String(sinceSeqRaw), 10) || 0),
          records
        });
      }

      if (method === 'GET' && pathname === '/tptp/v1/stream') {
        if (sseClients.size >= maxSseClients) {
          return sendJson(res, 503, { ok: false, error: 'Stream client limit reached.' });
        }
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          'Connection': 'keep-alive',
          'X-Accel-Buffering': 'no',
          'X-Content-Type-Options': 'nosniff'
        });
        res.flushHeaders?.();
        const client = {
          res,
          cursor: Math.max(0, Number.parseInt(String(url.searchParams.get('since_seq') || 0), 10) || 0),
          typeFilter: String(url.searchParams.get('type') || '').trim().toUpperCase(),
          closed: false,
          backpressureCount: 0
        };
        sseClients.add(client);
        req.on('close', () => removeSseClient(client));
        res.on('error', () => removeSseClient(client));
        res.on('drain', () => { client.backpressureCount = 0; });
        pushClientBatch(client);
        ensureSseTimers();
        return;
      }

      if (method === 'POST' && VERB_ROUTES.has(pathname)) {
        if (!checkRateLimit(req)) {
          return sendJson(res, 429, { ok: false, error: 'Rate limit exceeded.' });
        }
        if (!peerAuthCheck(req)) {
          return sendJson(res, 401, { ok: false, error: 'Unauthorized peer key.' });
        }
        const expectedType = VERB_ROUTES.get(pathname);
        let record;
        try {
          record = await readJsonBody(req);
        } catch (err) {
          const code = err?.statusCode || 400;
          return sendJson(res, code, { ok: false, error: err?.message || 'Malformed JSON body.' }, {}, { closeSocket: code === 413 || code === 408 });
        }
        if (record.type !== expectedType) {
          return sendJson(res, 400, { ok: false, error: `Expected TPTP record with type "${expectedType}".` });
        }
        try {
          const result = appendSignedRecord(db, record);
          return sendJson(res, result.duplicate ? 200 : 201, { ok: true, ...result });
        } catch (err) {
          return sendJson(res, 400, { ok: false, error: err?.message || 'Record rejected.' });
        }
      }

      return sendJson(res, 404, { ok: false, error: 'Not found.' });
    } catch {
      return sendJson(res, 500, { ok: false, error: 'Internal server error.' });
    }
  });

  server.requestTimeout = 10000;
  server.headersTimeout = 6000;
  server.keepAliveTimeout = 5000;

  const close = () => new Promise((resolve) => {
    closed = true;
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    for (const c of [...sseClients]) removeSseClient(c);
    try { server.closeAllConnections?.(); } catch {}
    server.close(() => resolve());
  });

  return { server, close };
}

const isDirectMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isDirectMain) {
  const HOST = process.env.HOST || '127.0.0.1';
  const PORT = Number.parseInt(process.env.PORT || '8787', 10);
  const TPTP_KEY_PATH = process.env.TPTP_KEY_PATH || './data/node_mldsa65.key.json';
  const TPTP_SIGNER_ID = process.env.TPTP_SIGNER_ID || 'node:local-01';
  const TPTP_PEER_KEY = process.env.TPTP_PEER_KEY || '';
  const TPTP_REQUIRE_PEER_KEY = process.env.TPTP_REQUIRE_PEER_KEY === '1';
  const TPTP_ALLOW_OPEN_PEER_KEY = process.env.TPTP_ALLOW_OPEN_PEER_KEY === '1';

  const db = openTptpDb();
  const nodeKey = loadOrCreateNodeKey(TPTP_KEY_PATH, TPTP_SIGNER_ID);
  registerKey(db, nodeKey);

  const { server, close } = createTptpServer({
    db,
    nodeKey,
    host: HOST,
    peerKey: TPTP_PEER_KEY,
    requirePeerKey: TPTP_REQUIRE_PEER_KEY,
    allowOpenPeerKey: TPTP_ALLOW_OPEN_PEER_KEY
  });

  server.listen(PORT, HOST, () => {
    console.log(`TruthPipeline TPTP v1.0 relay ready on ${isLoopbackAddr(HOST) ? 'loopback' : 'listener'} (${TPTP_ALG} · ${nodeKey.signer})`);
  });

  const shutdown = () => {
    close().finally(() => {
      try { db.close(); } catch {}
      process.exit(0);
    });
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
