# Q Weave v0.3 — Hardened Perpetual Staggered-Offset PQ Ratchet (`RATCHET_v0.2`)

**Q Weave v0.3** is a post-quantum rolling `PresharedKey` (256-bit) ratchet for WireGuard that supersedes [RATCHET_v0.1.md](RATCHET_v0.1.md). It fixes every CRITICAL, HIGH, and key MEDIUM finding from two independent 8-Sentinel security audits (`QWEAVE_STATE_V2`, `20,480`-byte uniform wire framing, framed 3-message resync, direction-separated `confirm_mac`, strict FIPS 203 & RFC 8410 key validation, single memoryless Poisson scheduler, constant-deadline response pacing, and least-privilege `systemd` deployment).

> **Wire-breaking upgrade:** `v0.3` is intentionally incompatible with `v0.1`/`v0.2` (`QWEAVE_STATE_V1` files are explicitly rejected with an upgrade error, `sessionScope` always includes `|gen:<n>`, and `DEFAULT_WIRE_FRAME_BYTES` is `20,480` bytes).

## 1. Cryptographic Layers & Key Validation

- **Layer A (Fast Lattice KEM):** `ML-KEM-768` (FIPS 203, Level 3).
- **Layer B (Allowlisted Dynamic-Tier Pool):** Randomly hops across approved suites:
  - `X25519+ML-KEM-1024` (default primary hybrid, Level 5 + classical Curve25519)
  - **`X25519+HQC-128`** (optional non-lattice **code-based** NIST backup KEM via `@oqs/liboqs-js@0.15.1` WASM + classical Curve25519; enabled with `--with-hqc` / `enable_hqc: true`, using uniform **`24,576`-byte** wire frames and HKDF info `tptp/1.0|hybrid-x25519-hqc128|<txHash>`)
  - `ML-KEM-1024` (FIPS 203, Level 5)
  - `ML-KEM-768` (FIPS 203, Level 3)
  - Pluggable adapter interface (`name`, `publicKeyBytes`, `secretKeyBytes`, `cipherTextBytes`, `validatePublicKey`, `validateSecretKey`, `keygen`, `encapsulate`, `decapsulate`).
- **FIPS 203 §7.2 Modulus Validation:** Every `ML-KEM-768` and `ML-KEM-1024` public key is checked byte-by-byte so every 12-bit polynomial coefficient is strictly `< 3329`.
- **Canonical RFC 8410 X25519 SPKI Validation:** Hybrid `X25519` public keys must be exact 44-byte canonical DER with the RFC 8410 header, MSB bit 255 clear, `u < 2^255 - 19`, none of the 5 canonical low-order Curve25519 u-coordinates, and DER round-trip equality. All-zero X25519 Diffie-Hellman outputs are rejected.
- **Length-Prefixed Hybrid Combiner:**
  ```text
  txHash = SHA-384(len(ephPubDer)||ephPubDer || len(peerXPubDer)||peerXPubDer || len(mqCt)||mqCt || len(mqPub)||mqPub)
  ss     = HKDF-SHA-384(ikm = xSs || mqSs, salt = 0^48, info = "tptp/1.0|hybrid-x25519-mlkem1024|<txHash>", len = 32)
  ```
- **Identity Signatures:** FIPS 204 `ML-DSA-65` (`tptp/1.0`), strict canonical base64 decoding (no whitespace, exact length, round-trip equality), mandatory `sig.signer` and `recipient_key_id` equality, and domain separation binding `type`, `session_id`, `generation` (strictly `initiator_gen` on `RATCHET_RESYNC_INIT`), `tick`, and `alg`.

## 2. Perpetual Key Schedule & Direction-Separated Confirmation

Every tick `t` under generation `g` uses `scope = "<session_id>|gen:<g>"` (initialized at genesis via `HKDF-SHA-384(ikm = rootSeed, salt = 0^48, info = "tptp/1.0|ratchet-genesis|<session_id>", 48)`):

```text
chain_t    = HKDF-SHA-384(ikm = A_i || B_j, salt = chain_{t-1}, info = "tptp/1.0|ratchet-chain|<scope>|A:<i>:<algA>|B:<j>:<algB>|t:<t>", 48)
PSK_t      = HKDF-SHA-384(ikm = A_i || B_j, salt = chain_t,     info = "tptp/1.0|wg-psk|<scope>|A:<i>:<algA>|B:<j>:<algB>|t:<t>", 32)
confirmKey = HKDF-SHA-384(ikm = A_i || B_j, salt = chain_t,     info = "tptp/1.0|ratchet-confirm-key|<scope>|A:<i>:<algA>|B:<j>:<algB>|t:<t>", 32)
```

- **`proposeTxHash`** commits `scope`, `(epoch_a, epoch_b, tick)`, `layer`, `alg_suite`, `ciphertext_b64`, `next_public_key_b64`, and `recipient_key_id` via RFC 8785 JCS + SHA-384.
- **`proposeMac`** = `HMAC-SHA-384(confirmKey, "tptp/1.0|ratchet-confirm-propose|<proposeTxHash>")`.
- **`ackMac`** = `HMAC-SHA-384(confirmKey, "tptp/1.0|ratchet-confirm-ack|<proposeTxHash>|<SHA-384(ackNextPubB64)>")` — prevents PCS MITM key substitution and cross-direction echo.
- **`psk_fingerprint`** = `sha384:` + first 16 hex chars of `HMAC-SHA-384(activePsk, "tptp/1.0|psk-fp|<session_id>|gen:<g>|tick:<t>")` + `…` (`U+2026`).

## 3. Uniform `20,480`-Byte Framed Transport (`/qweave/v1/frame`)

Every peer control message — Layer A rotation, Layer B hop, decoy request/response, resync `INIT`/`CHALLENGE`/`COMPLETE`/`OK`, and error signals (`DESYNC`, `BUSY`, `PROPOSE_CONFLICT`) — is sent through a **single endpoint** (`POST /qweave/v1/frame`) as an identical **`20,480`-byte** salted `AES-256-GCM` `RATCHET_FRAME`:

- **Random per-frame 32-byte HKDF salt** (`salt_b64`) and 12-byte IV (`iv_b64`).
- **Direction-bound AAD:** `tptp/1.0|RATCHET_FRAME|<keyLabel>|<scopeOrSession>|<dirTag>|<frameBytes>|<salt_b64>`.
- **Key labels & `dirTag` separation:**
  - Normal rotation (`ratchet-frame-key`): `propose`, `ack`
  - Asymmetric decoy (`ratchet-frame-key`): `decoy-req`, `decoy-resp` (with 16-byte echoed `nonce_b64` and bounded 512-salt replay cache)
  - Resync & signals (`resync-frame-key` from `_rootSeed`): `resync-init`, `resync-challenge`, `resync-complete`, `resync-ok`, `signal`
- **Traffic-analysis defenses:**
  - Single memoryless Poisson scheduler on initiator (exponential inter-arrival `mean_event_sec: 55`, clamped `[15, 180]`, `50%` Layer A / `20%` Layer B / `30%` Decoy).
  - Constant-deadline response pacing (`response_floor_ms: 120` + `[0, 14]` ms jitter).
  - Redacted peer `GET /qweave/v1/status` padded to **`2,048` bytes** (omits `layer_b_alg`, `last_layer`, `last_alg_suite`, and `last_error`).

## 4. Clock-Free 3-Message Framed PQ Resync (Deferred Commit)

1. **`RATCHET_RESYNC_INIT`** (Initiator → Responder): Signed with `ML-DSA-65`, carries `initiator_gen`, 32-byte `nonce_i_b64`, chosen `layer_b_alg`, and fresh post-resync public keys. Zero wall-clock timestamps.
2. **`RATCHET_RESYNC_CHALLENGE`** (Responder → Initiator): Enforces duplicate-active `nonce_i` rejection, `maxGenJump = 1,000,000`, and bounded single-use challenge table (`MAX_PENDING_CHALLENGES = 8`, monotonic TTL `30 s`). Never mutates active PSK on `INIT` alone.
3. **`RATCHET_RESYNC_COMPLETE`** (Initiator → Responder): Derives `resyncSalt = HKDF-SHA-384(ikm = rootSeed, salt = nonce_i || nonce_r, info = "tptp/1.0|ratchet-resync-salt|<scope>", 48)` and `confirm_mac = HMAC-SHA-384(confirmKey, "tptp/1.0|ratchet-resync-confirm|<txHash>")`. Initiator calls `prepareResyncComplete()` (verifying `layer_b_alg` matches), retries `COMPLETE` up to 3× inside the 30 s TTL, and calls `commitPreparedResync()` **only after** receiving authenticated `RATCHET_RESYNC_OK`. Responder enforces `ch.generation > this.generation`, clears all stale pending challenges on commit, and caches the result (keyed by full message SHA-384 digest) for 30 s to absorb retries idempotently.

## 5. Persistence (`QWEAVE_STATE_V2`) & Memory Hygiene

- `QWEAVE_STATE_V2` envelopes encrypt state with `AES-256-GCM` keyed via `HKDF-SHA-384(identity_secret || root_seed, salt, "tptp/1.0|qweave-state-wrap|<session_id>|<key_id>")` with `salt_b64` bound in AAD.
- Validates **both** public and secret KEM key formats on constructor and `importSealedState`.
- Written asynchronously (`fsp.open` `O_CREAT|O_EXCL|O_NOFOLLOW` `0600`, `fsync`, rename, dir `fsync`). Post-commit persist errors increment `state_persist_failed` without rolling back WireGuard.
- State load failures quarantine up to 2 `.corrupt.*` files; WireGuard `wg set` failures **never** quarantine valid state.
- Daemon passes `includePsk: false` to commit methods, zeroizes bootstrap/root/temp/PSK buffers immediately, stores identity secret solely in zeroizable `_identitySecBuf`, and calls `ratchet.destroy()` last on `SIGTERM`.
- `exportDebugStateForTest()` throws unless `allowDebugExportForTest: true`.

## 6. Out-of-Band TLS 1.3 mTLS & Least-Privilege Deployment

- Hardened units live in [deploy/](../deploy/): `qweave-vpn.service`, `qweave-monitor.service`, `qweave-monitor.timer`, and `qweave-logrotate`.
- **`qweave-vpn.service`:** Runs as `User=qweave` with only `CAP_NET_ADMIN`, `root:root` `/opt/qweave`, `ReadOnlyPaths=/etc/qweave`, `ReadWritePaths=/etc/wireguard/qweave-psk /var/lib/qweave`, `InaccessiblePaths=-/etc/wireguard/wg0.conf -/etc/wireguard/wg-qweave.conf`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (required for `wg set`), `NoNewPrivileges=yes`, `ProtectSystem=strict`, `LimitCORE=0`, `MemoryMax=256M`. Does **not** enable `MemoryDenyWriteExecute=yes` (required for V8 JIT).
- **Split Admin vs. Read-Only Status Sockets:**
  - `admin_socket_path` (`/run/qweave/admin.sock`, default mode **`0600`**): privileged `POST /rotate` & `POST /resync` + `GET /status` (or loopback TCP with required `0600` Bearer token file and `Content-Type: application/json`).
  - `status_socket_path` (`/run/qweave/status.sock`, default mode **`0660`**): strictly read-only **`GET /qweave/v1/status`** (`403` on all other methods/paths), isolating `qweave-mon` from write operations.
  - Both sockets are created with restrictive `process.umask`, validated octal modes (no world bits `0o007`), and `isSocket()` checks before unlink.
- **Read-Only Monitor Certificate:** Optional `tls.monitor_fingerprint256` restricts monitoring clients strictly to `GET /qweave/v1/status` (`403` on `POST /qweave/v1/frame`).
- **Ephemeral PSK Hygiene:** Temp files live strictly inside `/etc/wireguard/qweave-psk/` (`.qweave-psk-<iface>-<pid>-<hex>`), zero-overwritten before `unlink`, with PID-aware startup sweeping.
