# Tsumugu — Feature Map

Stage 1 core only (platform-independent Kotlin/JVM, JDK standard library only, no external dependencies). Shard transfer between devices (stage 2) and app shells (stage 3) are not part of this delivery.

Stage 2a update (2026-12-22): the sentence above describes the stage-1 baseline at main `6fbe29f`. This stage adds the transport-independent deposit package, acceptance logic, directory storage implementation, and deletion-request format to the core delivery. Network transfer, device discovery, QR generation/reading, real-device verification, deletion execution, and app shells remain outside this stage.

| Feature | Where | How it is reached (identifier) |
|---|---|---|
| GF(256) arithmetic (mul/div/inverse/pow via exp/log tables, poly 0x11D, generator 2) | `core/src/main/kotlin/tsumugu/core/GF256.kt` | `GF256.mul`, `GF256.div`, `GF256.inverse`, `GF256.pow`, `GF256.exp`, `GF256.log` |
| Reed-Solomon erasure coding, systematic, any K of N restore (defaults N=5, K=3) | `ReedSolomon.kt` | `ReedSolomon.encode(data, n, k)`, `ReedSolomon.decode(shards, dataLength, n, k)`, `ReedSolomon.chunkLength`, `ReedSolomon.lagrangeCoefficients` |
| Passphrase key derivation (PBKDF2-HMAC-SHA256, 600k iterations, 256-bit key) | `Crypto.kt` | `Crypto.deriveKey(passphrase, salt, iterations)`, `Crypto.DEFAULT_ITERATIONS` |
| Authenticated encryption (AES-256-GCM, 12-byte nonce, 128-bit tag) | `Crypto.kt` | `Crypto.encrypt(key, nonce, plaintext)`, `Crypto.decrypt(key, nonce, ciphertext)` (throws `AEADBadTagException` on wrong key / tampering) |
| Versioned JSON manifest (KDF/cipher/erasure parameters, per-shard checksums; never the plaintext file name) | `Format.kt` | `Manifest.toJson()`, `Manifest.fromJson(text)`, `Format.MANIFEST_FORMAT`, `Format.VERSION` |
| Versioned JSON shard format (set id, index, N/K, SHA-256 payload checksum, Base64 payload) | `Format.kt` | `Shard.toJson()`, `Shard.fromJson(text)` (verifies the payload checksum; mismatch throws `TAMPERED_SHARD`) |
| Minimal JSON writer/parser (no dependency) | `Json.kt` | `Json.stringify(value)`, `Json.parse(text)`, `Json.parseObject(text)` |
| Protect: file → encrypt → split → manifest + shard JSONs | `Tsumugu.kt` | `Tsumugu.protect(name, data, passphrase, n, k, iterations)` → `ProtectedSet(manifestJson, shardJsons)` |
| Restore: any K shards + manifest + passphrase → original name and bytes | `Tsumugu.kt` | `Tsumugu.restore(manifestJson, shardJsons, passphrase)` → `RestoredFile(name, data)` |
| Reasoned failures (never fake success) | `Tsumugu.kt` | `TsumuguException` with `Reason`: `NOT_ENOUGH_SHARDS`, `TAMPERED_SHARD`, `SET_MISMATCH`, `AUTHENTICATION_FAILED`, `INVALID_FORMAT`, `UNSUPPORTED_VERSION`, `UNSUPPORTED`, `INVALID_ARGUMENT` |
| Versioned deposit package embedding a stage-1 shard unchanged, with set id, shard index, and SHA-256 checksum | `Deposit.kt` | `DepositPackage.create(shardJson)`, `DepositPackage.fromJson(text)`, `DepositPackage.toJson()`, `DepositFormat.PACKAGE_FORMAT` |
| Six-character confirmation code (Crockford Base32 without I/L/O/U) derived from the package checksum | `Deposit.kt` | `ConfirmationCode.derive(checksum)`, `ConfirmationCode.matches(expected, supplied)` |
| Transport-independent deposit acceptance: version/checksum/code validation, mandatory receiver-declared capacity, idempotent duplicate handling, storage behind an interface | `Deposit.kt` | `DepositAcceptor.evaluate(...)`, `DepositReceiver.receive(...)`, `DepositStorage`, `DirectoryDepositStorage` |
| Versioned deletion-request format definition only (no execution path in stage 2a) | `Deposit.kt` | `DepositDeleteRequest.forPackage(pkg)`, `DepositDeleteRequest.toJson()`, `DepositDeleteRequest.fromJson(text)` |

## 確かめ方 (Verification)

Exact commands (JDK 21 is under `~/tools/jdk21` in this VM; `java` is not on the default PATH):

```sh
export PATH=$HOME/tools/jdk21/bin:$PATH JAVA_HOME=$HOME/tools/jdk21
cd ~/workspace/tsumugu
~/tools/kotlinc/bin/kotlinc core/src/main/kotlin/tsumugu/core/*.kt core/src/test/kotlin/tsumugu/core/*.kt -include-runtime -d /tmp/tsumugu-test.jar
~/tools/jdk21/bin/java -jar /tmp/tsumugu-test.jar
```

Measured result (2026-12-22): compile exit 0; test harness exit 0 — **33 assertion groups passed, 0 failed (`RESULT passed=33 failed=0 total=33`)**, covering GF(256) known vectors (power-of-2 table for poly 0x11D, inverse/division over the whole field), Reed-Solomon systematic form, linearity, the k=1 known vector, byte-identical restoration from **every** K-subset for (N,K) = (5,3), (4,2), (6,4), (3,3), (3,1), end-to-end round trips (small / Japanese-named 5 KB / empty / 1-byte / 100 KB / default parameters), the file name appearing in neither manifest nor shards, and every failure condition: K−1 shards, wrong passphrase, tampered shard (set aside when intact shards suffice; `TAMPERED_SHARD` when they do not), checksum-recomputed forgery (caught against the manifest, then at the GCM tag when the manifest is rewritten too), cross-set shard, unsupported version, malformed JSON, empty passphrase, impossible N/K.

Notes: kotlinc compilation takes about a minute in this VM. No Gradle, no JUnit, no network dependencies are used. Real-device verification (Android / Windows) belongs to stage 2 and later, and is not claimed here.

### Stage 2a verification addendum

Run from the repository root with the same JDK environment. The second compile includes `TestMain.kt` because the stage-2a harness reuses its small assertion helpers; each harness is then invoked explicitly:

```sh
export PATH=$HOME/tools/jdk21/bin:$PATH JAVA_HOME=$HOME/tools/jdk21
~/tools/kotlinc/bin/kotlinc core/src/main/kotlin/tsumugu/core/*.kt core/src/test/kotlin/tsumugu/core/TestMain.kt core/src/test/kotlin/tsumugu/deposit/Stage2aTestMain.kt -include-runtime -d /tmp/tsumugu-test2a.jar
~/tools/jdk21/bin/java -cp /tmp/tsumugu-test2a.jar tsumugu.core.TestMainKt
~/tools/jdk21/bin/java -cp /tmp/tsumugu-test2a.jar tsumugu.core.Stage2aTestMainKt
```

Measured result (2026-12-22): compile exit 0; stage-1 harness unchanged at **33 assertion groups passed, 0 failed (`RESULT passed=33 failed=0 total=33`)**; stage-2a harness **21 assertion groups passed, 0 failed (`RESULT-2A passed=21 failed=0 total=21`)**. The added groups cover the package round trip and secrecy of the plaintext file name/passphrase, confirmation-code known vectors, unsupported/malformed/tampered package rejection, confirmation mismatch, undeclared and exceeded capacity rejection with no writes, exact-capacity acceptance, cumulative capacity accounting, idempotent duplicate deposit, the brief's first successful two-storage round trip including deletion of device-A shard files, unchanged `SET_MISMATCH` and `TAMPERED_SHARD` restore reasons, and the versioned deletion-request format. Real-device verification is not claimed here.
