# TPTP v1.0.1 — Truth Pipeline Transfer Protocol (`tptp/1.0`)

**A lean, content-addressed, post-quantum evidence wire protocol designed for L2-first storage, canonical L1 pointer finality on `chainWare v12`, and offline zero-trust verification.**

- **SuperStack Solutions Portal:** https://superstack.solutions/tptp · https://superstack.solutions/qweave
- **TruthPipeline Live Portal & Proof Explorer:** https://truthpipeline.com/tptp
- **StackChain Sovereign Git Mirror:** https://stackchain.net/#repos (`https://stackchain.net/repos/tptp-protocol.git`)
- **Live Relay Health:** https://truthpipeline.com/tptp/v1/health
- **Q Weave v0.3.2 Spec:** [schemas/RATCHET_v0.2.md](schemas/RATCHET_v0.2.md)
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

## Q Weave v0.3 — Hardened Perpetual PQ Ratchet (`src/ratchet.mjs`, `bin/qweave-wg.mjs`, `bin/qweave-monitor.mjs`)

For WireGuard `PresharedKey` rotation without hard "reset to 1 layer" dips, see [src/ratchet.mjs](src/ratchet.mjs), [bin/qweave-wg.mjs](bin/qweave-wg.mjs), [bin/qweave-monitor.mjs](bin/qweave-monitor.mjs), [schemas/RATCHET_v0.2.md](schemas/RATCHET_v0.2.md) (superseding [schemas/RATCHET_v0.1.md](schemas/RATCHET_v0.1.md)), and [deploy/](deploy/):
- Interleaves **Layer A (`ML-KEM-768`)** and **Layer B (allowlisted dynamic-tier hopping across `X25519+ML-KEM-1024`, optional code-based **`X25519+HQC-128`** via `@oqs/liboqs-js@0.15.1`, `ML-KEM-1024`, `ML-KEM-768`, or pluggable Rosenpass/McEliece adapters)** perpetually via `HKDF-SHA-384`, scheduled by a single memoryless Poisson timer (`50%` A / `20%` B / `30%` asymmetric `RATCHET_DECOY`).
- Enforces `ML-DSA-65`-authenticated lockstep two-phase commits with FIPS 203 §7.2 modulus validation, canonical RFC 8410 X25519 SPKI validation, and direction-separated `proposeMac`/`ackMac` inside **uniform `20,480`-byte** (`24,576`-byte with `--with-hqc`) salted `AES-256-GCM` `RATCHET_FRAME` envelopes served via one unified endpoint (`POST /qweave/v1/frame`) with constant-deadline pacing and `2,048`-byte padded redacted `/status` responses.
- **Least-privilege out-of-band TLS 1.3 mTLS control + split sockets:** Pinned SHA-256 peer certs isolate control traffic outside WireGuard; optional read-only monitor cert restricts monitoring strictly to `GET /qweave/v1/status` (`403` on `/frame`). Local read-only monitoring uses `status.sock` (`0660`, `GET /status` only); privileged `/rotate` and `/resync` live on `admin.sock` (`0600`) or loopback TCP with a `0600` Bearer token. Systemd units run unprivileged with `CAP_NET_ADMIN` only and isolated `/etc/wireguard/qweave-psk/`.
- **Persistence (`QWEAVE_STATE_V2`) & clock-free 3-message framed PQ resync:** Salted `QWEAVE_STATE_V2` encrypted state enables seamless single-node restarts (`QWEAVE_STATE_V1` explicitly rejected); deferred-commit framed `INIT` → `CHALLENGE` → `COMPLETE` → `OK` recovers wiped or split-brain peers with zero wall-clock dependence and single-use challenge replay immunity.

```bash
# 4-step bootstrap (zero secrets on CLI argv)
qweave-wg setup init --signer node:peer-a --role initiator --listen-host <oob-host-a> --with-monitor
qweave-wg setup pair --peer-invite <peer-b-invite.pub.json> --session-id wg-pq-01 --generate-root-secret /etc/qweave/shared.root
qweave-wg setup install-systemd --peer-tunnel-host <tunnel-host-b> --apply
qweave-wg setup doctor --live
```

Integration test suite covers TPTP canonicalization/signing ([test/tptp.test.mjs](test/tptp.test.mjs)), Q Weave v0.3 cryptographic/state-machine regressions ([test/ratchet.test.mjs](test/ratchet.test.mjs)), end-to-end TLS 1.3 mTLS daemon tests ([test/qweave-wg.test.mjs](test/qweave-wg.test.mjs)), and the bootstrap CLI ([test/setup.test.mjs](test/setup.test.mjs)).

## License

Apache License 2.0 — Copyright 2026 SuperStack Solutions, LLC. See [LICENSE](LICENSE).
