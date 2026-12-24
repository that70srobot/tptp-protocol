'use strict';

import crypto from 'node:crypto';

export const SHA384_PREFIX = 'sha384:';
const HEX96_RE = /^[a-f0-9]{96}$/i;
const PREFIXED96_RE = /^sha384:([a-f0-9]{96})$/i;

const MAX_JCS_DEPTH = 64;
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function assertValidUtf8String(str) {
  if (LONE_SURROGATE_RE.test(str)) {
    throw new TypeError('Unpaired UTF-16 surrogate is not valid in RFC 8785 JCS');
  }
  return str;
}

/**
 * Strict RFC 8785 (JSON Canonicalization Scheme) deterministic serializer.
 * - Object keys sorted by UTF-16 code unit order
 * - Rejects non-finite numbers (NaN, Infinity, -Infinity), lone UTF-16 surrogates, and depth > 64
 * - Serializes sparse array holes as null and omits undefined object properties
 */
export function canonicalizeJcs(value, depth = 0) {
  if (depth > MAX_JCS_DEPTH) {
    throw new RangeError(`Maximum JCS nesting depth (${MAX_JCS_DEPTH}) exceeded`);
  }
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Non-finite number is not valid in RFC 8785 JCS: ${value}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(assertValidUtf8String(value));
  if (t === 'bigint') {
    throw new TypeError('BigInt is not valid in RFC 8785 JCS');
  }
  if (Array.isArray(value)) {
    const items = new Array(value.length);
    for (let i = 0; i < value.length; i++) {
      const el = value[i];
      items[i] = (el === undefined || typeof el === 'function' || typeof el === 'symbol')
        ? 'null'
        : canonicalizeJcs(el, depth + 1);
    }
    return `[${items.join(',')}]`;
  }
  if (t === 'object') {
    if (typeof value.toJSON === 'function') {
      return canonicalizeJcs(value.toJSON(), depth + 1);
    }
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined && typeof value[k] !== 'function' && typeof value[k] !== 'symbol')
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = keys.map((k) => `${JSON.stringify(assertValidUtf8String(k))}:${canonicalizeJcs(value[k], depth + 1)}`);
    return `{${pairs.join(',')}}`;
  }
  throw new TypeError(`Unsupported value type for RFC 8785 JCS: ${t}`);
}

export function sha384Buffer(input) {
  const buf = input instanceof Uint8Array || Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHash('sha384').update(buf).digest();
}

export function sha384Hex(input) {
  return sha384Buffer(input).toString('hex');
}

export function sha384Prefixed(input) {
  return `${SHA384_PREFIX}${sha384Hex(input)}`;
}

export function isSha384Prefixed(value) {
  return typeof value === 'string' && PREFIXED96_RE.test(value);
}

/**
 * Normalizes either "sha384:<96-hex>" or raw "<96-hex>" into lowercase "sha384:<96-hex>".
 * Returns null if malformed.
 */
export function normalizeHashParam(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!s) return null;
  if (HEX96_RE.test(s)) return `${SHA384_PREFIX}${s}`;
  const m = s.match(PREFIXED96_RE);
  if (m) return `${SHA384_PREFIX}${m[1].toLowerCase()}`;
  return null;
}
