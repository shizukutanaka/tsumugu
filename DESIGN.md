# Tsumugu — Design (stage-1 core)

Author: Shizuku Tanaka. Licence: MIT (see `LICENSE`).

## What this is

The stage-1 core of Tsumugu: the round trip inside one device.
File → encrypt with a passphrase-derived key → split the ciphertext into
N shards with Reed-Solomon erasure coding (any K restore it) → restore
byte-identically. Platform-independent Kotlin/JVM, JDK standard library
only (`javax.crypto`, `java.security`, `java.util.Base64`); no external
dependencies, no network, no Android dependencies. Shard transfer between
devices is stage 2 and is not in this code yet.

## Layout

```
core/src/main/kotlin/tsumugu/core/
  GF256.kt        GF(2^8) arithmetic, polynomial 0x11D, generator 2
  ReedSolomon.kt  systematic erasure coding via polynomial interpolation
  Crypto.kt       PBKDF2-HMAC-SHA256 key derivation, AES-256-GCM, SHA-256
  Json.kt         minimal JSON writer/parser for the two formats
  Format.kt       versioned JSON manifest and shard formats (v1)
  Tsumugu.kt      protect/restore API, reasoned failures (TsumuguException)
core/src/test/kotlin/tsumugu/core/
  TestMain.kt     dependency-free test harness (plain main + assertions)
```

## How it works

- **Payload**: before encryption, the file is packed as
  `[4-byte big-endian name length][name UTF-8][file bytes]`. The file name
  therefore only exists inside the encryption — it appears in no shard and
  in no manifest.
- **Key**: PBKDF2WithHmacSHA256, 600,000 iterations (OWASP 2023
  recommendation), 16-byte random salt, 256-bit key. Salt and iteration
  count are recorded in the manifest.
- **Encryption**: AES/GCM/NoPadding, 12-byte random nonce, 128-bit tag.
  The GCM tag is the authenticity boundary for the whole ciphertext.
- **Coding**: the ciphertext is the value of a degree < K polynomial at
  points 1..K (systematic: shards 0..K-1 are the data chunks themselves,
  zero-padded to a common chunk length); parity shards are its values at
  points K+1..N. Restore interpolates at the data points from any K
  shards. Defaults N=5, K=3; the implementation accepts any
  1 <= K <= N <= 255.
- **Manifest** (owner keeps it): format/version, set id, creation time,
  KDF parameters, GCM nonce, erasure parameters, ciphertext length, and
  the SHA-256 checksum of every shard. No plaintext name, no key material.
- **Shard** (handed to a peer): format/version, set id, index, N, K,
  payload length, payload checksum, and the Base64 payload chunk.

## Failure doctrine

Restore never pretends success. Failures stop with a
`TsumuguException.Reason`:

- `NOT_ENOUGH_SHARDS` — fewer than K usable shards.
- `TAMPERED_SHARD` — a shard's checksum (or the manifest's recorded
  checksum for it) does not match its payload. If enough intact shards
  remain, the damaged one is set aside and restore proceeds; otherwise
  restore stops with this reason.
- `AUTHENTICATION_FAILED` — the GCM tag rejected the restored
  ciphertext. GCM cannot distinguish a wrong passphrase from corrupted
  data, so both report this reason.
- `SET_MISMATCH` — a shard belongs to a different protected set.
- `INVALID_FORMAT` / `UNSUPPORTED_VERSION` / `UNSUPPORTED` — malformed
  JSON, a newer format version, or an algorithm this build does not read.
- `INVALID_ARGUMENT` — empty passphrase, impossible N/K, etc.

The per-shard checksum is an integrity locator (it identifies *which*
shard is damaged); it is not the security boundary. A shard whose
checksum field was recomputed to match altered data is still caught
against the manifest's checksum list, and a forgery that rewrites both
is caught by the GCM tag. All three layers are pinned by tests.

## Decisions taken where the spec left room

- PBKDF2 iteration count: 600,000 (not named in the spec; OWASP 2023
  value for PBKDF2-HMAC-SHA256). Stored per-set in the manifest, so it
  can change without a format break.
- GF(256) uses polynomial 0x11D with generator 2 (the QR-code / zfec
  convention), pinned by the standard power-of-2 table in the tests
  (1, 2, 4, ..., 128, 29, 58, ...; the value 29 at 2^8 pins 0x11D).
- The manifest also carries every shard's checksum (the spec required
  checksums for tamper detection and a versioned manifest; placing the
  checksum list in the manifest as well makes a recomputed shard
  checksum detectable before decoding).
- Shard payloads are Base64 inside JSON (the spec fixes both formats as
  versioned JSON); binary sidecar files are not used in stage 1.
- An empty passphrase is rejected with `INVALID_ARGUMENT` rather than
  silently deriving a weak key.
- Duplicate shards with the same index: the first intact one wins;
  later duplicates are ignored.
