package tsumugu.core

import java.nio.ByteBuffer
import java.time.Instant
import javax.crypto.AEADBadTagException

/**
 * A restore/protect failure with an explicit reason. Tsumugu never
 * pretends success: every failure path stops with one of these reasons.
 */
class TsumuguException(val reason: Reason, message: String) : Exception(message) {
    enum class Reason {
        /** Fewer than K usable shards were supplied. */
        NOT_ENOUGH_SHARDS,

        /** At least one shard failed its checksum and the rest were not enough. */
        TAMPERED_SHARD,

        /** A shard belongs to a different protected set. */
        SET_MISMATCH,

        /**
         * AES-GCM rejected the restored ciphertext. GCM cannot distinguish
         * a wrong passphrase from corrupted data, so both report this reason.
         */
        AUTHENTICATION_FAILED,

        /** The manifest or a shard is not well-formed Tsumugu JSON. */
        INVALID_FORMAT,

        /** The format version is newer than this build understands. */
        UNSUPPORTED_VERSION,

        /** A named algorithm/parameter in the manifest is not supported. */
        UNSUPPORTED,

        /** Invalid arguments (empty passphrase, impossible N/K, ...). */
        INVALID_ARGUMENT
    }
}

data class ProtectedSet(
    val manifestJson: String,
    val shardJsons: List<String>
)

data class RestoredFile(
    val name: String,
    val data: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RestoredFile) return false
        return name == other.name && data.contentEquals(other.data)
    }

    override fun hashCode(): Int = 31 * name.hashCode() + data.contentHashCode()
}

/**
 * Stage-1 core: the round trip inside one device.
 *
 * protect: file -> (passphrase-derived key) AES-GCM encrypt ->
 * Reed-Solomon split into N shards -> versioned JSON manifest + shards.
 * restore: any K shards + manifest + passphrase -> the original bytes.
 *
 * The plaintext payload is [4-byte big-endian name length][name UTF-8]
 * [file bytes], so the file name only ever exists inside the encryption —
 * never in a shard, never in the manifest.
 */
object Tsumugu {
    const val DEFAULT_N = 5
    const val DEFAULT_K = 3

    fun protect(
        name: String,
        data: ByteArray,
        passphrase: CharArray,
        n: Int = DEFAULT_N,
        k: Int = DEFAULT_K,
        iterations: Int = Crypto.DEFAULT_ITERATIONS
    ): ProtectedSet {
        if (passphrase.isEmpty()) {
            throw TsumuguException(
                TsumuguException.Reason.INVALID_ARGUMENT,
                "passphrase must not be empty"
            )
        }
        try {
            ReedSolomon.validateParams(n, k)
        } catch (e: IllegalArgumentException) {
            throw TsumuguException(
                TsumuguException.Reason.INVALID_ARGUMENT, e.message ?: "invalid n/k"
            )
        }
        if (iterations <= 0) {
            throw TsumuguException(
                TsumuguException.Reason.INVALID_ARGUMENT,
                "iterations must be positive"
            )
        }

        val salt = Crypto.randomBytes(Crypto.SALT_BYTES)
        val nonce = Crypto.randomBytes(Crypto.NONCE_BYTES)
        val setId = Crypto.randomBytes(Format.SET_ID_BYTES)
        val key = Crypto.deriveKey(passphrase, salt, iterations)

        val plaintext = packPayload(name, data)
        val ciphertext = Crypto.encrypt(key, nonce, plaintext)
        val chunks = ReedSolomon.encode(ciphertext, n, k)
        val chunkLength = ReedSolomon.chunkLength(ciphertext.size, k)

        val shardJsons = chunks.mapIndexed { index, chunk ->
            Shard(setId, index, n, k, chunk).toJson()
        }
        val manifest = Manifest(
            setId = setId,
            createdAt = Instant.now().toString(),
            kdfIterations = iterations,
            salt = salt,
            nonce = nonce,
            n = n,
            k = k,
            cipherLength = ciphertext.size,
            chunkLength = chunkLength,
            shardChecksums = chunks.mapIndexed { index, chunk ->
                ShardChecksum(index, Crypto.sha256Hex(chunk))
            }
        )
        return ProtectedSet(manifest.toJson(), shardJsons)
    }

    fun restore(manifestJson: String, shardJsons: List<String>, passphrase: CharArray): RestoredFile {
        if (passphrase.isEmpty()) {
            throw TsumuguException(
                TsumuguException.Reason.INVALID_ARGUMENT,
                "passphrase must not be empty"
            )
        }
        val manifest = Manifest.fromJson(manifestJson)
        try {
            ReedSolomon.validateParams(manifest.n, manifest.k)
        } catch (e: IllegalArgumentException) {
            throw TsumuguException(
                TsumuguException.Reason.INVALID_FORMAT,
                "manifest erasure parameters are impossible: ${e.message}"
            )
        }
        if (manifest.chunkLength != ReedSolomon.chunkLength(manifest.cipherLength, manifest.k)) {
            throw TsumuguException(
                TsumuguException.Reason.INVALID_FORMAT,
                "manifest chunkLength ${manifest.chunkLength} is inconsistent with " +
                    "cipherLength ${manifest.cipherLength} and k ${manifest.k}"
            )
        }

        var tampered = 0
        val usable = LinkedHashMap<Int, ByteArray>()
        for (json in shardJsons) {
            val shard = try {
                Shard.fromJson(json)
            } catch (e: TsumuguException) {
                if (e.reason == TsumuguException.Reason.TAMPERED_SHARD) {
                    tampered++
                    continue
                }
                throw e
            }
            if (!shard.setId.contentEquals(manifest.setId)) {
                throw TsumuguException(
                    TsumuguException.Reason.SET_MISMATCH,
                    "shard ${shard.index} belongs to a different set"
                )
            }
            if (shard.n != manifest.n || shard.k != manifest.k) {
                throw TsumuguException(
                    TsumuguException.Reason.INVALID_FORMAT,
                    "shard ${shard.index} has n/k ${shard.n}/${shard.k}, " +
                        "manifest says ${manifest.n}/${manifest.k}"
                )
            }
            if (shard.index !in 0 until manifest.n) {
                throw TsumuguException(
                    TsumuguException.Reason.INVALID_FORMAT,
                    "shard index out of range: ${shard.index}"
                )
            }
            if (shard.payload.size != manifest.chunkLength) {
                throw TsumuguException(
                    TsumuguException.Reason.INVALID_FORMAT,
                    "shard ${shard.index} payload is ${shard.payload.size} bytes, " +
                        "manifest chunkLength is ${manifest.chunkLength}"
                )
            }
            // The manifest carries every shard's checksum: a shard whose own
            // checksum field was rewritten to match altered data is still
            // caught here, before decoding.
            val expected = manifest.shardChecksums.firstOrNull { it.index == shard.index }
            if (expected == null || expected.checksum != shard.checksum) {
                tampered++
                continue
            }
            if (!usable.containsKey(shard.index)) {
                usable[shard.index] = shard.payload
            }
        }

        if (usable.size < manifest.k) {
            if (tampered > 0) {
                throw TsumuguException(
                    TsumuguException.Reason.TAMPERED_SHARD,
                    "$tampered shard(s) failed checksum verification and only " +
                        "${usable.size} usable shard(s) remain (need ${manifest.k})"
                )
            }
            throw TsumuguException(
                TsumuguException.Reason.NOT_ENOUGH_SHARDS,
                "need ${manifest.k} shards to restore, got ${usable.size} usable"
            )
        }

        val ciphertext = ReedSolomon.decode(usable, manifest.cipherLength, manifest.n, manifest.k)
        val key = Crypto.deriveKey(passphrase, manifest.salt, manifest.kdfIterations)
        val plaintext = try {
            Crypto.decrypt(key, manifest.nonce, ciphertext)
        } catch (e: AEADBadTagException) {
            throw TsumuguException(
                TsumuguException.Reason.AUTHENTICATION_FAILED,
                "authentication failed: wrong passphrase or corrupted data"
            )
        }
        return unpackPayload(plaintext)
    }

    private fun packPayload(name: String, data: ByteArray): ByteArray {
        val nameBytes = name.toByteArray(Charsets.UTF_8)
        val buffer = ByteBuffer.allocate(4 + nameBytes.size + data.size)
        buffer.putInt(nameBytes.size)
        buffer.put(nameBytes)
        buffer.put(data)
        return buffer.array()
    }

    private fun unpackPayload(plaintext: ByteArray): RestoredFile {
        if (plaintext.size < 4) {
            throw TsumuguException(
                TsumuguException.Reason.INVALID_FORMAT,
                "decrypted payload is too short to contain a name"
            )
        }
        val buffer = ByteBuffer.wrap(plaintext)
        val nameLength = buffer.int
        if (nameLength < 0 || nameLength > plaintext.size - 4) {
            throw TsumuguException(
                TsumuguException.Reason.INVALID_FORMAT,
                "decrypted payload has an impossible name length: $nameLength"
            )
        }
        val nameBytes = ByteArray(nameLength)
        buffer.get(nameBytes)
        val data = ByteArray(buffer.remaining())
        buffer.get(data)
        return RestoredFile(String(nameBytes, Charsets.UTF_8), data)
    }
}
