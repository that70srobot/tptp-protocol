'use strict';

import { sha384Buffer, isSha384Prefixed, normalizeHashParam } from './jcs.mjs';

const LEAF_DOMAIN = Buffer.from([0x00]);
const NODE_DOMAIN = Buffer.from([0x01]);
export const MAX_MERKLE_PROOF_DEPTH = 32;

export function hashLeafBuffer(recordId) {
  return sha384Buffer(Buffer.concat([LEAF_DOMAIN, Buffer.from(String(recordId), 'utf8')]));
}

export function hashNodeBuffer(leftBuf, rightBuf) {
  return sha384Buffer(Buffer.concat([NODE_DOMAIN, leftBuf, rightBuf]));
}

/**
 * Builds a domain-separated SHA-384 Merkle tree over an ordered list of record IDs.
 * Duplicates odd trailing node on each layer. Preserves order after deduplication.
 */
export function buildMerkleTree(recordIds) {
  const unique = [];
  const seen = new Set();
  for (const raw of recordIds || []) {
    const id = normalizeHashParam(raw);
    if (!id) throw new Error(`Invalid Merkle leaf hash: ${raw}`);
    if (!seen.has(id)) {
      seen.add(id);
      unique.push(id);
    }
  }

  if (unique.length === 0) {
    return {
      root: `sha384:${'0'.repeat(96)}`,
      leafCount: 0,
      leaves: [],
      getProof: () => null
    };
  }

  const layers = [unique.map((id) => hashLeafBuffer(id))];
  const indexMap = new Map(unique.map((id, i) => [id, i]));

  while (layers[layers.length - 1].length > 1) {
    const cur = layers[layers.length - 1];
    const nxt = [];
    for (let i = 0; i < cur.length; i += 2) {
      const left = cur[i];
      const right = i + 1 < cur.length ? cur[i + 1] : left;
      nxt.push(hashNodeBuffer(left, right));
    }
    layers.push(nxt);
  }

  const root = `sha384:${layers[layers.length - 1][0].toString('hex')}`;

  function getProof(recordId) {
    const norm = normalizeHashParam(recordId);
    if (!norm || !indexMap.has(norm)) return null;
    let idx = indexMap.get(norm);
    const proof = [];
    for (let lvl = 0; lvl < layers.length - 1; lvl++) {
      const layer = layers[lvl];
      const isRight = idx % 2 === 1;
      const sibIdx = isRight ? idx - 1 : (idx + 1 < layer.length ? idx + 1 : idx);
      proof.push({
        side: isRight ? 'L' : 'R',
        hash: `sha384:${layer[sibIdx].toString('hex')}`
      });
      idx = Math.floor(idx / 2);
    }
    return proof;
  }

  return {
    root,
    leafCount: unique.length,
    leaves: unique,
    getProof
  };
}

export function verifyMerkleProof(recordId, proof, expectedRoot, { leafCount = null } = {}) {
  const leafId = normalizeHashParam(recordId);
  const rootNorm = normalizeHashParam(expectedRoot);
  if (!leafId || !rootNorm || !Array.isArray(proof)) return false;
  if (proof.length > MAX_MERKLE_PROOF_DEPTH) return false;
  if (leafCount !== null && leafCount !== undefined) {
    if (!Number.isSafeInteger(leafCount) || leafCount < 1) return false;
    const expectedDepth = leafCount === 1 ? 0 : Math.ceil(Math.log2(leafCount));
    if (proof.length !== expectedDepth) return false;
  }

  let cur = hashLeafBuffer(leafId);
  for (const step of proof) {
    if (!step || (step.side !== 'L' && step.side !== 'R') || !isSha384Prefixed(step.hash)) {
      return false;
    }
    const sib = Buffer.from(step.hash.slice(7), 'hex');
    if (sib.length !== 48) return false;
    cur = step.side === 'L' ? hashNodeBuffer(sib, cur) : hashNodeBuffer(cur, sib);
  }
  return `sha384:${cur.toString('hex')}` === rootNorm;
}
