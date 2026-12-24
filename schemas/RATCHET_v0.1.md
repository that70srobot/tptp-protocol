> **SUPERSEDED:** This document describes the legacy `v0.1`/`v0.2` design (`12,288`-byte frames, `QWEAVE_STATE_V1`). For the current **Q Weave v0.3** wire protocol, domain separation, framed resync, and hardened deployment spec, see [RATCHET_v0.2.md](RATCHET_v0.2.md).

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

## Encrypted State Persistence (`QWEAVE_STATE_V1`) & Clock-Free 3-Message PQ Resync
- **Atomic On-Disk Persistence (`exportSealedState` / `importSealedState`):** After every committed tick or resync, the daemon atomically writes (`O_CREAT|O_EXCL|O_NOFOLLOW` mode `0600`, looped `writeSync`, `fsync`, rename, directory `fsync`) an `AES-256-GCM` envelope (`QWEAVE_STATE_V1`) with a **fresh per-export 32-byte HKDF salt** (`saved_at` inside ciphertext, `salt_b64` bound in AAD) keyed from `HKDF-SHA-384(identity_secret || root_seed, salt, info="tptp/1.0|qweave-state-wrap|<session_id>|<key_id>")`. Supports `{ requireMonotonic: true }` rollback defense, validates all KEM key lengths and counter invariants, and zeroizes all temporary secret buffers on error.
- **Clock-Free 3-Message Authenticated Generation Resync (`RATCHET_RESYNC_INIT` → `RATCHET_RESYNC_CHALLENGE` → `RATCHET_RESYNC_COMPLETE`):** Zero wall-clock dependence (no `issued_at` skew check, no unauthenticated `min_generation` steering). Cheap envelope/key/challenge checks run **before** `ML-DSA-65` signature verification. Responder holds up to 8 bounded single-use challenges with monotonic TTL (`30 s`) and **never** commits or mutates WireGuard PSKs on `INIT` alone (eliminating wipe-and-replay blackholes). Initiator encapsulates fresh Layer A + Layer B entropy to single-use resync KEM keys, binds a transcript `SHA-384` hash with a **key-separated `confirm_mac`** (never hashing `nextPsk`), and both peers commit atomically under monotonic safe-integer `generation` (`|gen:<n>` HKDF domain separation).

## Swarm-Hardened Transport & Controls (v0.2)
- **Out-of-Band TLS 1.3 mTLS Control Plane:** Runs outside the rotated WireGuard interface with pinned SHA-256 peer certificates (`checkServerIdentity` + per-request socket check) so a mismatched WireGuard PSK can never sever the healing channel. Admin routes (`/rotate`, manual `/resync`) bind strictly to loopback.
- **Layer A + Layer B Jitter & Decoy Traffic:** Both Layer A (`90–150 s`, staggered off WireGuard's `120 s` rekey) and Layer B (`210–390 s`) use chained jittered `setTimeout` scheduling. Periodic `RATCHET_DECOY` frames (`150–300 s`) emit uniform `12,288`-byte encrypted `RATCHET_FRAME` envelopes with per-frame 32-byte HKDF salts and direction-bound AAD (`propose`/`ack`/`decoy`).
- **Cryptographic & Operational Hygiene:** Strict canonical base64 decoding, `sessionId` delimiter validation, self-peering rejection (`local.key_id !== remote.key_id`), `recipient_key_id` + `sig.signer` verification, mandatory `initialRootSecret` (`>= 32` bytes), transcript-bound `X25519+ML-KEM-1024` combiner (rejecting all-zero X25519 outputs), deterministic simultaneous-proposal tie-breaking, `keygen()` before `onBeforeCommit`, `destroy()` memory zeroization, per-IP token-bucket rate limiting (`429`), bounded request queue (`503`), Slowloris HTTP timeouts, hardened `systemd` sandboxing, and `O_NOFOLLOW` + in-place overwrite ephemeral PSK handling.

## Properties Verified in `test/ratchet.test.mjs`
- Perpetual interleaved schedule (`0s A`, `60s B`, `120s A`, `240s A`, `360s A+B`, …) and random Layer A/B timing jitter
- Bit-identical 256-bit (44-char base64) WireGuard `PSK_t` on both peers across alternating turns and dynamic Layer B suite hops
- Exact uniform `12,288`-byte salted encrypted `RATCHET_FRAME` payloads hiding algorithm & size transitions (1-bit tamper, cross-direction replay, and wrong frame sizes rejected) + uniform `RATCHET_DECOY` frames
- Atomic `onBeforeCommit` rollback leaving `tick` and `activePsk` untouched when WireGuard updates fail
- Encrypted `QWEAVE_STATE_V1` persistence round-trip, tamper/identity mismatch rejection, and monotonic rollback protection
- Clock-free 3-message `ML-DSA-65` PQ resync recovering a wiped peer while blocking wipe-replay on `INIT`, single-use challenge replay on `COMPLETE`, and saturated IEEE-754 generations
- Security regressions: self-peering, delimiter `sessionId`, missing `initialRootSecret`, non-canonical base64 signatures, truncated KEM keys, and `destroy()` secret zeroization
- `qweave-monitor` alert evaluation (including `started_at` stale fallback and session/Layer B mismatch), Prometheus metrics, and soak summary
- Irreversible forward secrecy, post-compromise self-healing, and swappable Layer B provider interface
