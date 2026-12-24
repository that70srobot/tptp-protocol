# TPTP v1.0 — Truth Pipeline Transfer Protocol (`tptp/1.0`)

**A lean, content-addressed, post-quantum evidence wire protocol designed for L2-first storage, canonical L1 pointer finality on `chainWare v12`, and offline zero-trust verification.**

- **Live Portal & Proof Explorer:** https://truthpipeline.com/tptp
- **Live Relay Health:** https://truthpipeline.com/tptp/v1/health
- **8-Page `chainWare v12` White Paper PDF:** [docs/TPTP_v1_chainWare_v12_Whitepaper.pdf](docs/TPTP_v1_chainWare_v12_Whitepaper.pdf)
- **Wire Spec & JSON Schema:** [schemas/SPEC_v0.1.md](schemas/SPEC_v0.1.md) · [schemas/tptp-v1.schema.json](schemas/tptp-v1.schema.json)
- **Golden Vector:** [vectors/golden_v0.1.json](vectors/golden_v0.1.json)

![TPTP v1.0 — 5-Layer Protocol Stack](docs/assets/fig1_tptp_architecture.jpg)

## Quickstart (30 Seconds)

Requires **Node.js 22+** (uses built-in `node:sqlite` + `node:crypto`, plus only `express` and `@noble/post-quantum`).

```bash
npm install
npm test
node --no-warnings=ExperimentalWarning bin/tptp-verify.mjs vectors/golden_v0.1.json
```

### Verify a Live Proof Bundle Offline (Zero Network Calls)

```bash
curl -sS "https://truthpipeline.com/tptp/v1/proof/<record_id>" | node bin/tptp-verify.mjs -
```

Expected output:

```text
PASS [SEALED] — ANNOUNCE sha384:... (ML-DSA-65)
  ✓ keys_valid
  ✓ record_shape_valid
  ✓ record_signature_valid
  ✓ verify_reports_valid
  ✓ seal_signature_valid
  ✓ merkle_inclusion_valid
```

## Core Architecture

- **Deterministic Canonicalization:** RFC 8785 (JCS) JSON before hashing and signing.
- **Content Addressing:** `sha384:<96-hex>` digests (`artifact_id`, `record_id`, `custody_prev`, `merkle_root`, `render_hash`).
- **Post-Quantum Signatures:** Real **FIPS 204 `ML-DSA-65`** (`1,952`-byte public key, `3,309`-byte signature) with domain separation (`tptp/1.0|<TYPE>|epoch:<EPOCH>|alg:ML-DSA-65`) and strict anti-downgrade binding.
- **Batch Merkle Sealing:** Domain-separated `SHA-384` trees (`0x00` leaves / `0x01` internal nodes). One `ML-DSA-65` signature seals an entire batch; each record needs only a ~480-byte inclusion proof (at 1,024 leaves).
- **Five Wire Verbs:** `ANNOUNCE`, `VERIFY_REPORT`, `CHALLENGE`, `SEAL`, `CLIP_REF`.
- **Fail-Closed States:** `SEALED` | `VERIFIED` | `UNVERIFIED` | `CHALLENGED` | `QUARANTINED`. Missing proofs, broken signatures, or downgraded `alg` values drop immediately to `QUARANTINED`.

## `chainWare v12` L2 → L1 Finality Integration

![TPTP v1.0 × chainWare v12 — L2 Evidence to L1 Finality](docs/assets/fig2_chainware_l2_l1_bridge.jpg)

TPTP operates as a complementary **L2-first evidence plane** aligned with `chainWare v12`:
- **L2 write first → canonical `L1_RECORD_POINTER` finality** (L2-only writes are non-canonical until L1 settles).
- **12-decimal integer accounting:** `1 cWc = 1,000,000,000,000` atomic units; L1 pointer fee target `0.0004 cWc` (`400,000,000` atomic); L2 storage target `1 cWc/GB/mo/replica` (`5 cWc/GB/mo` @ 5 replicas, reporting actual availability).
- **Clout-weighted `dripWallet` consensus** (threshold-based, not fixed 3-of-5) with lowest `transHex` deterministic tie-break.
- **Generic escrow:** `chainware:generic-escrow:v1` (`UNBOUND_AT_CREATION`, `1 cWc` escrowed initiation fee).
- **AI strictly advisory:** Never placed in consensus, balances, validity, escrow release, or canonical ordering.

*(Internal service accounting reference is `$0.025/cWc`; external market prices may differ, and no price floor, buyback, or permanent treasury market-making inventory is implied.)*

## Open-Source Pre-YouTube Custody Chrome Extension

YouTube strips camera EXIF/QuickTime GPS metadata on upload. The included Manifest V3 extension ([chrome-custody-extension/](chrome-custody-extension/)) inspects raw `.mov`/`.mp4` files **locally in browser RAM** on YouTube Studio:
- **0 video bytes uploaded**
- **Zero Google/YouTube account permissions** (only `storage` + `https://truthpipeline.com/*`)
- Auto-links the resulting `youtu.be/<ID>` URL to the custody receipt via `PATCH /api/consensus/custody/:receiptId/link-youtube`.

Download packaged zip: https://truthpipeline.com/downloads/truthpipeline-custody-chrome-extension.zip

## Q Weave — Perpetual Staggered-Offset PQ Ratchet (`src/ratchet.mjs`, `bin/qweave-wg.mjs`)

For WireGuard `PresharedKey` rotation without hard "reset to 1 layer" dips, see [src/ratchet.mjs](src/ratchet.mjs), [bin/qweave-wg.mjs](bin/qweave-wg.mjs), and [schemas/RATCHET_v0.1.md](schemas/RATCHET_v0.1.md):
- Interleaves **Layer A (`ML-KEM-768`, `120s/+0s`)** and **Layer B (allowlisted dynamic-tier hopping across `X25519+ML-KEM-1024`, `ML-KEM-1024`, `ML-KEM-768`, or pluggable Rosenpass/McEliece/HQC adapters with random timing jitter)** perpetually via `HKDF-SHA-384`.
- Enforces `ML-DSA-65`-authenticated lockstep two-phase commits (`RATCHET_PROPOSE` → `RATCHET_ACK` with `confirm_mac`) inside **uniform-padded `12,288`-byte `AES-256-GCM` `RATCHET_FRAME` envelopes** so wire observers are blind to algorithm and size transitions.
- **`qweave-wg` WireGuard daemon:** Applies each rotated PSK atomically via `onBeforeCommit` before advancing ratchet state (AppArmor-compatible ephemeral `0600` file in `/etc/wireguard/`, zero-overwritten and unlinked in `finally`), persists committed state in an `AES-256-GCM` `QWEAVE_STATE_V1` file (`0600`, atomic write + `fsync` + rename) so single-node restarts resume seamlessly, and automatically heals wiped or drifted peers via an `ML-DSA-65`-authenticated monotonic-generation PQ resync (`RATCHET_RESYNC_INIT` ↔ `RATCHET_RESYNC_ACK`, `409 DESYNC` trigger). Verified live with `0%` packet loss across staggered rotations, single-node restarts, and state-file wipe recovery.

```bash
qweave-wg init --out /etc/qweave/node.secret.json --pub /etc/qweave/node.pub.json --signer node:peer-a
qweave-wg run --config /etc/qweave/daemon.json
qweave-monitor --local <local-status-url> --peer <peer-status-url> --ping-host <peer-tunnel-host> --log /var/log/qweave/monitor.ndjson --alerts-log /var/log/qweave/alerts.ndjson --metrics-out /var/log/qweave/qweave.prom
qweave-monitor --summary /var/log/qweave/monitor.ndjson --alerts-log /var/log/qweave/alerts.ndjson --ping-log /var/log/qweave/soak-ping-24h.log
```

## License

Apache License 2.0 — Copyright 2026 SuperStack Solutions, LLC. See [LICENSE](LICENSE).
