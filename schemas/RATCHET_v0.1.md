# Q Weave — Perpetual Staggered-Offset PQ Ratchet (v0.1)

**Q Weave** is a **staggered-offset, continuous rolling key ratchet** for post-quantum WireGuard `PresharedKey` (256-bit) rotation — avoiding hard "reset to 1 layer" dips while guaranteeing forward secrecy, post-compromise self-healing, and desync-free two-phase commits.

## Why Staggered Offsets Beat a Hard Reset

Instead of accumulating keys for 8 minutes and resetting back down to a single key, independent cryptographic layers rotate on **staggered cadences** and fold perpetually into one 256-bit WireGuard PSK via `HKDF-SHA-384`:

- **Layer A (Fast Lattice KEM):** `ML-KEM-768` (FIPS 203) — default every `120s`, offset `+0s`
- **Layer B (Medium Hybrid / Swappable PQ Family):** `X25519 + ML-KEM-1024` (or a pluggable Rosenpass / Classic McEliece / HQC adapter) — default every `300s`, offset `+60s`
- **Perpetual Chain Accumulator:** Advances on every tick `t`:

```text
chain_t = HKDF-SHA-384(salt = chain_{t-1}, ikm = A_i || B_j, info = "tptp/1.0|ratchet-chain|<sid>|A:<i>:<algA>|B:<j>:<algB>|t:<t>")
PSK_t   = HKDF-SHA-384(salt = chain_t,     ikm = A_i || B_j, info = "tptp/1.0|wg-psk|<sid>|A:<i>|B:<j>|t:<t>")
```

Because `A` and `B` are staggered (`120s/+0s` vs `300s/+60s`), at every second `PSK_t` blends **WireGuard's Curve25519 + active Layer A + active Layer B + the rolling chain accumulator**.

## Lockstep Two-Phase Commit (Zero Desync Blackholes)

Peers **never** swap WireGuard PSKs on bare wall-clock time alone. Every rotation completes an `ML-DSA-65`-authenticated handshake:

1. **`RATCHET_PROPOSE`** — Initiator encapsulates fresh secret to peer's current public key for `layer`, generates a fresh ephemeral keypair for its next turn, computes candidate `nextPsk` and `confirm_mac` (without mutating `activePsk`), and signs with `ML-DSA-65`.
2. **`RATCHET_ACK`** — Responder verifies the `ML-DSA-65` signature, exact `(epoch_a, epoch_b, tick)` tuple, and `alg_suite`; decapsulates and confirms identical `confirm_mac`; commits `activePsk`; zeroizes old secrets; rotates its own keypair; and returns a signed `RATCHET_ACK`.
3. **Finalize** — Initiator verifies the `RATCHET_ACK` signature, tuple, and `confirm_mac`, commits `activePsk`, zeroizes old secrets, and calls `wg set wg0 peer <pub> preshared-key <file>`.

Any invalid signature, replayed proposal, downgraded `alg`, or tampered ciphertext **fails closed** without altering the existing `activePsk`.

## Dynamic Layer B Hopping, Timing Jitter & Blind Wire Frames
- **Allowlisted Layer B Hopping (`enableLayerBHopping: true`):** Layer B randomly rotates across approved NIST PQ suites (`X25519+ML-KEM-1024`, `ML-KEM-1024`, `ML-KEM-768`, or pluggable Rosenpass/McEliece/HQC adapters). Any unapproved or downgraded suite is rejected fail-closed.
- **Timing Jitter (`buildJitteredSchedule`):** Places Layer B rotations at cryptographically random intervals (default `[210s, 390s]`) so stopwatch timing analysis cannot predict transition windows.
- **Uniform-Padded Encrypted Wire Frames (`proposeSealed` / `acceptSealed` / `finalizeSealed`):** Wraps signed `RATCHET_PROPOSE` and `RATCHET_ACK` messages in **`AES-256-GCM`** (keyed from `HKDF-SHA-384(chainState)`) with random padding to an exact uniform **`12,288`-byte** ciphertext frame (`RATCHET_FRAME`). Passive observers see identical encrypted frames on every tick — zero plaintext `alg_suite`, zero `layer` tags, and zero packet-size transitions.

## Encrypted State Persistence (`QWEAVE_STATE_V1`) & Authenticated PQ Resync
- **Atomic On-Disk Persistence (`exportSealedState` / `importSealedState`):** After every committed tick or resync, the daemon atomically writes (`wx` mode `0600`, `fsync`, rename) an `AES-256-GCM` envelope (`QWEAVE_STATE_V1`) keyed from `HKDF-SHA-384(identity_secret || root_seed, info="tptp/1.0|qweave-state-wrap|<session_id>|<key_id>")` with matching AAD. Single-node restarts restore exact `(generation, epoch_a, epoch_b, tick, chainState, activePsk, ephemeral keys)` and immediately re-apply the WireGuard PSK with zero resync required. Any tampered, mismatched, or corrupt envelope fails closed.
- **Authenticated Generation Resync (`RATCHET_RESYNC_INIT` ↔ `RATCHET_RESYNC_ACK`):** If a peer loses its state file or drifts out of sync, `/qweave/v1/propose` returns HTTP `409 DESYNC` with its current `(peer_generation, peer_tick)`. The initiator automatically executes a fresh `ML-DSA-65`-signed post-quantum resync with monotonic `generation` (`|gen:<n>` HKDF domain separation), dual 256-bit nonces (`nonce_i`, `nonce_r`), replay-nonce cache, clock-skew guard, fresh Layer A + Layer B KEM encapsulations, `confirm_mac`, and atomic `onBeforeCommit` WireGuard PSK application.

## Properties Verified in `test/ratchet.test.mjs`
- Perpetual interleaved schedule (`0s A`, `60s B`, `120s A`, `240s A`, `360s A+B`, …) and random Layer B timing jitter
- Bit-identical 256-bit (44-char base64) WireGuard `PSK_t` on both peers across alternating turns and dynamic Layer B suite hops
- Exact uniform `12,288`-byte encrypted `RATCHET_FRAME` payloads hiding algorithm & size transitions (1-bit wire tamper rejected)
- Atomic `onBeforeCommit` rollback leaving `tick` and `activePsk` untouched when WireGuard updates fail
- Encrypted `QWEAVE_STATE_V1` persistence round-trip and fail-closed tamper/identity mismatch rejection
- Authenticated `ML-DSA-65` PQ resync recovering a wiped peer under monotonic generations while rejecting tampered signatures, clock-skewed messages, and replayed `RATCHET_RESYNC_INIT` envelopes
- Irreversible forward secrecy (`chain_t` cannot reconstruct earlier `PSK_1..PSK_{t-1}`)
- Post-compromise self-healing without a hard reset
- Fail-closed tamper, replay, and downgrade rejection
- Swappable Layer B provider interface for Rosenpass / Classic McEliece / HQC adapters
