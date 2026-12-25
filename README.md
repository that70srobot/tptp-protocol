# TPTP v1.0.2 — Truth Pipeline Transfer Protocol (`tptp/1.0`)

**A lean, content-addressed, post-quantum evidence wire protocol designed for L2-first storage, canonical L1 pointer finality on `chainWare v12`, and offline zero-trust verification.**

- **TruthPipeline Live Portal & Proof Explorer:** https://truthpipeline.com/tptp
- **SuperStack Solutions Mirror:** https://superstack.solutions/tptp
- **StackChain Sovereign Git Mirror:** https://stackchain.net/#repos (`https://stackchain.net/repos/tptp-protocol.git`)
- **Live Relay Health:** https://truthpipeline.com/tptp/v1/health
- **8-Page `chainWare v12` White Paper PDF:** [docs/TPTP_v1_chainWare_v12_Whitepaper.pdf](docs/TPTP_v1_chainWare_v12_Whitepaper.pdf)
- **Wire Spec & JSON Schema:** [schemas/SPEC_v0.1.md](schemas/SPEC_v0.1.md) · [schemas/tptp-v1.schema.json](schemas/tptp-v1.schema.json)
- **Golden Vector:** [vectors/golden_v0.1.json](vectors/golden_v0.1.json)

![TPTP v1.0 — 5-Layer Protocol Stack](docs/assets/fig1_tptp_architecture.jpg)

## Quickstart (30 Seconds)

Requires **Node.js 22.13+** (uses built-in `node:sqlite`, `node:http`, and `node:crypto`, with only a single runtime dependency: `@noble/post-quantum` — zero `express`).

```bash
npm install
npm test
node --no-warnings=ExperimentalWarning bin/tptp-verify.mjs vectors/golden_v0.1.json
```

### Verify a Live Proof Bundle Offline (Zero Network Calls)

```bash
curl -sS "https://truthpipeline.com/tptp/v1/proof/<record_id>" | node bin/tptp-verify.mjs -
# Or pin trusted signer public keys:
curl -sS "https://truthpipeline.com/tptp/v1/keys" > keys.json
curl -sS "https://truthpipeline.com/tptp/v1/proof/<record_id>" | node bin/tptp-verify.mjs - --trusted-keys keys.json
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

## Companion Transport: Q Weave

**Q Weave** (our universal post-quantum rolling WireGuard PSK ratchet) now lives in its own standalone repository so it can secure any WireGuard tunnel or overlay network independently of TPTP:

- **GitHub:** https://github.com/that70srobot/q-weave
- **Portal:** https://superstack.solutions/qweave
- **StackChain Mirror:** `https://stackchain.net/repos/q-weave.git`

TPTP nodes can optionally run over a Q Weave–protected WireGuard tunnel for post-quantum transport confidentiality.

## License

Apache License 2.0 — Copyright 2026 SuperStack Solutions, LLC. See [LICENSE](LICENSE).
