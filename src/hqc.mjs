'use strict';

import crypto from 'node:crypto';
import { createHQC128 } from '@oqs/liboqs-js/kem';
import { sha384Hex } from './jcs.mjs';
import { zeroize } from './crypto.mjs';
import {
  asUint8View,
  assertCanonicalX25519Spki,
  lengthPrefixedConcat,
  packPair,
  unpackPairOwned,
  hkdfSha384,
  mlKem768Provider,
  mlKem1024Provider,
  hybridX25519MlKem1024Provider
} from './ratchet.mjs';

export const HQC_128_NAME = 'X25519+HQC-128';
export const HQC_128_PUB_BYTES = 2249;
export const HQC_128_SEC_BYTES = 2305;
export const HQC_128_CT_BYTES = 4433;
export const HQC_128_SS_BYTES = 64;
// 24 KB uniform frame gives > 4 KB headroom even for 4-suite RATCHET_RESYNC_CHALLENGE
export const HQC_WIRE_FRAME_BYTES = 24576;

/**
 * Creates a hybrid classical X25519 + NIST code-based HQC-128 KEM provider
 * backed by @oqs/liboqs-js WebAssembly (Hamming Quasi-Cyclic codes, non-lattice PQ math).
 */
export async function createHybridX25519Hqc128Provider() {
  const hqc = await createHQC128();
  let destroyed = false;

  const assertAlive = () => {
    if (destroyed) throw new Error('X25519+HQC-128 provider has been destroyed.');
  };

  return Object.freeze({
    name: HQC_128_NAME,
    publicKeyBytes: 4 + 44 + HQC_128_PUB_BYTES,
    cipherTextBytes: 4 + 44 + HQC_128_CT_BYTES,
    validatePublicKey(pk) {
      const { first: xPubDer, second: hqcPub, cleanup } = unpackPairOwned(pk);
      try {
        assertCanonicalX25519Spki(xPubDer, 'hybrid X25519+HQC-128 public key');
        if (hqcPub.length !== HQC_128_PUB_BYTES) {
          throw new Error(`Invalid hybrid HQC-128 public key length: got ${hqcPub.length}, expected ${HQC_128_PUB_BYTES}.`);
        }
      } finally {
        zeroize(cleanup);
      }
    },
    validateSecretKey(sk) {
      const { first: xSecDer, second: hqcPair, cleanup } = unpackPairOwned(sk);
      let innerCleanup = null;
      try {
        const keyObj = crypto.createPrivateKey({ key: xSecDer, format: 'der', type: 'pkcs8' });
        if (keyObj.asymmetricKeyType !== 'x25519') {
          throw new Error('Invalid hybrid X25519+HQC-128 secret key type.');
        }
        const unpacked = unpackPairOwned(hqcPair);
        innerCleanup = unpacked.cleanup;
        if (unpacked.first.length !== HQC_128_SEC_BYTES) {
          throw new Error(`Invalid hybrid HQC-128 secret key length: got ${unpacked.first.length}, expected ${HQC_128_SEC_BYTES}.`);
        }
        if (unpacked.second.length !== HQC_128_PUB_BYTES) {
          throw new Error(`Invalid hybrid HQC-128 cached public key length: got ${unpacked.second.length}, expected ${HQC_128_PUB_BYTES}.`);
        }
      } finally {
        zeroize(innerCleanup);
        zeroize(cleanup);
      }
    },
    keygen() {
      assertAlive();
      const xk = crypto.generateKeyPairSync('x25519');
      let xSec = null;
      let hqcSec = null;
      let hqcPackedSec = null;
      try {
        const xPub = xk.publicKey.export({ type: 'spki', format: 'der' });
        xSec = xk.privateKey.export({ type: 'pkcs8', format: 'der' });
        const kp = hqc.generateKeyPair();
        hqcSec = kp.secretKey;
        const hqcPub = kp.publicKey;
        if (hqcPub.length !== HQC_128_PUB_BYTES || hqcSec.length !== HQC_128_SEC_BYTES) {
          throw new Error('Unexpected HQC-128 keygen output length.');
        }
        hqcPackedSec = packPair(hqcSec, hqcPub);
        return {
          publicKey: packPair(xPub, hqcPub),
          secretKey: packPair(xSec, hqcPackedSec)
        };
      } finally {
        zeroize(xSec);
        zeroize(hqcSec);
        zeroize(hqcPackedSec);
      }
    },
    encapsulate(publicKey) {
      assertAlive();
      const { first: xPubDer, second: hqcPub, cleanup } = unpackPairOwned(publicKey);
      let xSs = null;
      let hqcSs = null;
      let ikm = null;
      try {
        const peerX = assertCanonicalX25519Spki(xPubDer, 'hybrid X25519+HQC-128 peer public key');
        if (hqcPub.length !== HQC_128_PUB_BYTES) {
          throw new Error(`Invalid hybrid HQC-128 public key length: got ${hqcPub.length}, expected ${HQC_128_PUB_BYTES}.`);
        }
        const eph = crypto.generateKeyPairSync('x25519');
        const ephPubDer = eph.publicKey.export({ type: 'spki', format: 'der' });
        xSs = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: peerX });
        if (xSs.every((b) => b === 0)) {
          throw new Error('Rejected all-zero X25519 shared secret.');
        }
        const enc = hqc.encapsulate(new Uint8Array(hqcPub));
        hqcSs = enc.sharedSecret;
        const hqcCtBuf = Buffer.from(enc.ciphertext);
        if (hqcCtBuf.length !== HQC_128_CT_BYTES || hqcSs.length !== HQC_128_SS_BYTES) {
          throw new Error('Unexpected HQC-128 encapsulate output length.');
        }
        const txHash = sha384Hex(lengthPrefixedConcat([ephPubDer, xPubDer, hqcCtBuf, hqcPub]));
        ikm = Buffer.concat([xSs, asUint8View(hqcSs)]);
        const combined = hkdfSha384(
          ikm,
          Buffer.alloc(48),
          `tptp/1.0|hybrid-x25519-hqc128|${txHash}`,
          32
        );
        return {
          cipherText: packPair(ephPubDer, hqcCtBuf),
          sharedSecret: combined
        };
      } finally {
        zeroize(cleanup);
        zeroize(xSs);
        zeroize(hqcSs);
        zeroize(ikm);
      }
    },
    decapsulate(cipherText, secretKey) {
      assertAlive();
      const { first: ephPubDer, second: hqcCt, cleanup: ctCleanup } = unpackPairOwned(cipherText);
      const { first: xSecDer, second: hqcPair, cleanup: skCleanup } = unpackPairOwned(secretKey);
      let innerCleanup = null;
      let xSs = null;
      let hqcSs = null;
      let ikm = null;
      try {
        if (hqcCt.length !== HQC_128_CT_BYTES) {
          throw new Error(`Invalid hybrid HQC-128 ciphertext length: got ${hqcCt.length}, expected ${HQC_128_CT_BYTES}.`);
        }
        const unpacked = unpackPairOwned(hqcPair);
        innerCleanup = unpacked.cleanup;
        const hqcSec = unpacked.first;
        const hqcPub = unpacked.second;
        if (hqcSec.length !== HQC_128_SEC_BYTES) {
          throw new Error(`Invalid hybrid HQC-128 secret key length: got ${hqcSec.length}, expected ${HQC_128_SEC_BYTES}.`);
        }
        if (hqcPub.length !== HQC_128_PUB_BYTES) {
          throw new Error(`Invalid hybrid HQC-128 cached public key length: got ${hqcPub.length}, expected ${HQC_128_PUB_BYTES}.`);
        }
        const ephX = assertCanonicalX25519Spki(ephPubDer, 'hybrid X25519+HQC-128 ephemeral public key');
        const myX = crypto.createPrivateKey({ key: xSecDer, format: 'der', type: 'pkcs8' });
        if (myX.asymmetricKeyType !== 'x25519') {
          throw new Error('Invalid hybrid X25519+HQC-128 key type on decapsulate.');
        }
        const myXPubDer = crypto.createPublicKey(myX).export({ type: 'spki', format: 'der' });
        xSs = crypto.diffieHellman({ privateKey: myX, publicKey: ephX });
        if (xSs.every((b) => b === 0)) {
          throw new Error('Rejected all-zero X25519 shared secret.');
        }
        hqcSs = hqc.decapsulate(new Uint8Array(hqcCt), new Uint8Array(hqcSec));
        if (hqcSs.length !== HQC_128_SS_BYTES) {
          throw new Error('Unexpected HQC-128 decapsulate output length.');
        }
        const txHash = sha384Hex(lengthPrefixedConcat([ephPubDer, myXPubDer, hqcCt, hqcPub]));
        ikm = Buffer.concat([xSs, asUint8View(hqcSs)]);
        return hkdfSha384(
          ikm,
          Buffer.alloc(48),
          `tptp/1.0|hybrid-x25519-hqc128|${txHash}`,
          32
        );
      } finally {
        zeroize(innerCleanup);
        zeroize(ctCleanup);
        zeroize(skCleanup);
        zeroize(xSs);
        zeroize(hqcSs);
        zeroize(ikm);
      }
    },
    destroy() {
      if (!destroyed) {
        destroyed = true;
        try { hqc.destroy(); } catch {}
      }
    }
  });
}

/**
 * Returns a 4-suite diverse Layer B pool combining:
 * - Lattice + Classical: X25519+ML-KEM-1024
 * - Code-based + Classical: X25519+HQC-128 (non-lattice backup family!)
 * - Lattice Level 5: ML-KEM-1024
 * - Lattice Level 3: ML-KEM-768
 */
export async function createDiverseLayerBPool() {
  const hqcProvider = await createHybridX25519Hqc128Provider();
  return {
    pool: Object.freeze([
      hybridX25519MlKem1024Provider,
      hqcProvider,
      mlKem1024Provider,
      mlKem768Provider
    ]),
    hqcProvider,
    destroy() {
      hqcProvider.destroy();
    }
  };
}
