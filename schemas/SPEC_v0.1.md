# TPTP v0.1 — Truth Pipeline Transfer Protocol (`tptp/1.0`)

A lean, content-addressed, post-quantum evidence wire protocol separating ingestion, verification, and sealing from any single web host or UI.

## Core Design
- **Canonicalization:** RFC 8785 (JCS) deterministic JSON prior to hashing and signing.
- **Content Addressing:** `sha384:<96-lowercase-hex>` (`artifact_id`, `record_id`, `custody_prev`, `merkle_root`, `render_hash`).
- **Signatures:** Real **FIPS 204 `ML-DSA-65`** (1,952-byte public key, 3,309-byte signature). Strict `alg` binding — no fallback or downgrade.
- **Domain Separation:** Signing preimage is:
  ```
  tptp/1.0|<TYPE>|epoch:<EPOCH>|alg:ML-DSA-65\n<JCS(record_without_sig)>
  ```
- **Merkle Trees:** Domain-separated `SHA-384` (`0x00 || record_id` leaves, `0x01 || left || right` nodes; odd sibling duplicated). Proof depth is capped at `32` (`MAX_MERKLE_PROOF_DEPTH`), verified against `leaf_count` when present, and `seal.seq_from <= rec.seq <= seal.seq_to` is enforced. One `ML-DSA-65` signature seals an entire batch.
- **Fail-Closed States:** `SEALED` | `VERIFIED` | `UNVERIFIED` | `CHALLENGED` | `QUARANTINED`. Any missing/invalid proof or signature drops immediately to `QUARANTINED`. Any valid `CHALLENGE` holds status at `CHALLENGED` (never `SEALED`).

## Verbs
- `ANNOUNCE` — Declares an `artifact_id`, `origin`, and structured `subject_keys`.
- `VERIFY_REPORT` — Attaches verification checks + verdict (`VERIFIED` | `UNVERIFIED` | `QUARANTINED`) + structured `subject_keys`.
- `CHALLENGE` — Publishes a signed contradiction or provenance gap (`reason_code`).
- `SEAL` — Commits a batch `merkle_root`, `leaf_count`, `seq_from..seq_to`, and optional external anchor ref.
- `CLIP_REF` — Non-destructive slice descriptor (`artifact_id`, `start_ms`, `end_ms`, `render_hash`).

## Relay Endpoints (`/tptp/v1/`)
Served via a zero-dependency `node:http` relay with atomic SQLite append transactions, bounded rate-limiting, `64 KB` body cap (`413` + `Connection: close`), `408` timeout, sanitized `500` errors, `nosniff`/`no-store` headers, and bounded SSE (`maxSseClients = 64`):
- `GET /tptp/v1/health` — Protocol stats, head `seq`, sealed counts, latest seal.
- `GET /tptp/v1/keys` — Registered `ML-DSA-65` public keys.
- `HEAD|GET /tptp/v1/has/:hash` — Edge dedup existence check.
- `GET /tptp/v1/proof/:hash` — Complete offline-verifiable proof bundle (`?download=1` for attachment).
- `GET /tptp/v1/seal/latest`, `GET /tptp/v1/seals` — Signed Merkle seals.
- `GET /tptp/v1/records?since_seq=N&limit=M` — Cursor-based JSON or NDJSON catch-up.
- `GET /tptp/v1/stream?since_seq=N` — Cursor-resumable SSE firehose.
- `POST /tptp/v1/{announce,verify-report,challenge,clip-ref}` — Control-plane write endpoints (64 KB max, strict `ML-DSA-65` signature check, default-closed non-loopback peer auth).

## Offline Verification
```bash
node bin/tptp-verify.mjs proof.tptp.json
curl -sS https://truthpipeline.com/tptp/v1/proof/<sha384> | node bin/tptp-verify.mjs -
# Pin trusted signer keys (fail closed if signer key is untrusted or duplicated):
node bin/tptp-verify.mjs proof.tptp.json --trusted-keys keys.json
```
Exits `0` on `PASS`, `1` on `FAIL`. Makes **zero network calls**.
