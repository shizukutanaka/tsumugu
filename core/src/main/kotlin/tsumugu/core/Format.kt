package tsumugu.core

import java.util.Base64

/**
 * The versioned JSON formats (format version 1).
 *
 * Manifest — kept by the owner. Everything restore needs except the
 * shards themselves and the passphrase: key-derivation parameters, the
 * GCM nonce, the erasure parameters, and the checksum of every shard.
 * It never contains the plaintext file name (the name lives inside the
 * encrypted payload).
 *
 * Shard — the piece handed to a peer's device. It carries only a chunk
 * of ciphertext plus the metadata needed to place it (set id, index,
 * erasure parameters) and a SHA-256 checksum of its payload so a damaged
 * shard can be identified before decoding. The checksum is an integrity
 * locator, not the security boundary: authenticity comes from the
 * AES-GCM tag over the whole ciphertext.
 */
object Format {
    const val MANIFEST_FORMAT = "tsumugu-manifest"
    const val SHARD_FORMAT = "tsumugu-shard"
    const val VERSION = 1
    const val SET_ID_BYTES = 16
}

data class ShardChecksum(val index: Int, val checksum: String)

data class Manifest(
    val setId: ByteArray,
    val createdAt: String,
    val kdfIterations: Int,
    val salt: ByteArray,
    val nonce: ByteArray,
    val n: Int,
    val k: Int,
    val cipherLength: Int,
    val chunkLength: Int,
    val shardChecksums: List<ShardChecksum>
) {
    fun toJson(): String {
        val obj = linkedMapOf<String, Any?>(
            "format" to Format.MANIFEST_FORMAT,
            "version" to Format.VERSION,
            "set" to Crypto.toHex(setId),
            "createdAt" to createdAt,
            "kdf" to linkedMapOf<String, Any?>(
                "algorithm" to Crypto.KDF_ALGORITHM,
                "iterations" to kdfIterations,
                "salt" to Base64.getEncoder().encodeToString(salt),
                "keyBits" to Crypto.KEY_BITS
            ),
            "cipher" to linkedMapOf<String, Any?>(
                "transformation" to Crypto.CIPHER_TRANSFORMATION,
                "nonce" to Base64.getEncoder().encodeToString(nonce),
                "tagBits" to Crypto.TAG_BITS
            ),
            "erasure" to linkedMapOf<String, Any?>(
                "n" to n,
                "k" to k,
                "chunkLength" to chunkLength
            ),
            "cipherLength" to cipherLength,
            "shards" to shardChecksums.map {
                linkedMapOf<String, Any?>("index" to it.index, "checksum" to it.checksum)
            }
        )
        return Json.stringify(obj)
    }

    companion object {
        fun fromJson(text: String): Manifest {
            val root = parseChecked(text, Format.MANIFEST_FORMAT)
            val kdf = root.reqObject("kdf")
            val algorithm = kdf.reqString("algorithm")
            if (algorithm != Crypto.KDF_ALGORITHM) {
                throw TsumuguException(
                    TsumuguException.Reason.UNSUPPORTED,
                    "unsupported kdf algorithm: $algorithm"
                )
            }
            val keyBits = kdf.reqInt("keyBits")
            if (keyBits != Crypto.KEY_BITS) {
                throw TsumuguException(
                    TsumuguException.Reason.UNSUPPORTED,
                    "unsupported key size: $keyBits"
                )
            }
            val cipher = root.reqObject("cipher")
            val transformation = cipher.reqString("transformation")
            if (transformation != Crypto.CIPHER_TRANSFORMATION) {
                throw TsumuguException(
                    TsumuguException.Reason.UNSUPPORTED,
                    "unsupported cipher: $transformation"
                )
            }
            val tagBits = cipher.reqInt("tagBits")
            if (tagBits != Crypto.TAG_BITS) {
                throw TsumuguException(
                    TsumuguException.Reason.UNSUPPORTED,
                    "unsupported gcm tag size: $tagBits"
                )
            }
            val erasure = root.reqObject("erasure")
            val checksums = root.reqArray("shards").map { entry ->
                if (entry !is Map<*, *>) {
                    throw TsumuguException(
                        TsumuguException.Reason.INVALID_FORMAT,
                        "manifest shard entry is not an object"
                    )
                }
                @Suppress("UNCHECKED_CAST")
                val e = entry as Map<String, Any?>
                ShardChecksum(e.reqInt("index"), e.reqString("checksum"))
            }
            return Manifest(
                setId = parseSetId(root),
                createdAt = root.reqString("createdAt"),
                kdfIterations = kdf.reqInt("iterations"),
                salt = decodeBase64(kdf.reqString("salt"), "kdf.salt"),
                nonce = decodeBase64(cipher.reqString("nonce"), "cipher.nonce"),
                n = erasure.reqInt("n"),
                k = erasure.reqInt("k"),
                cipherLength = root.reqInt("cipherLength"),
                chunkLength = erasure.reqInt("chunkLength"),
                shardChecksums = checksums
            )
        }
    }
}

data class Shard(
    val setId: ByteArray,
    val index: Int,
    val n: Int,
    val k: Int,
    val payload: ByteArray
) {
    val checksum: String get() = Crypto.sha256Hex(payload)

    fun toJson(): String {
        val obj = linkedMapOf<String, Any?>(
            "format" to Format.SHARD_FORMAT,
            "version" to Format.VERSION,
            "set" to Crypto.toHex(setId),
            "index" to index,
            "n" to n,
            "k" to k,
            "dataLength" to payload.size,
            "checksum" to checksum,
            "payload" to Base64.getEncoder().encodeToString(payload)
        )
        return Json.stringify(obj)
    }

    companion object {
        /**
         * Parses the shard and verifies its payload checksum. A checksum
         * mismatch throws [TsumuguException] with reason TAMPERED_SHARD so
         * restore can set that shard aside and work with the intact ones.
         */
        fun fromJson(text: String): Shard {
            val root = parseChecked(text, Format.SHARD_FORMAT)
            val declaredLength = root.reqInt("dataLength")
            val payload = decodeBase64(root.reqString("payload"), "payload")
            if (payload.size != declaredLength) {
                throw TsumuguException(
                    TsumuguException.Reason.INVALID_FORMAT,
                    "shard payload length $declaredLength does not match actual ${payload.size}"
                )
            }
            val declaredChecksum = root.reqString("checksum")
            val shard = Shard(
                setId = parseSetId(root),
                index = root.reqInt("index"),
                n = root.reqInt("n"),
                k = root.reqInt("k"),
                payload = payload
            )
            if (declaredChecksum != shard.checksum) {
                throw TsumuguException(
                    TsumuguException.Reason.TAMPERED_SHARD,
                    "shard ${shard.index} checksum mismatch (declared $declaredChecksum, actual ${shard.checksum})"
                )
            }
            return shard
        }
    }
}

// ---- shared parsing helpers -------------------------------------------------

private fun parseChecked(text: String, expectedFormat: String): Map<String, Any?> {
    val root = try {
        Json.parseObject(text)
    } catch (e: JsonException) {
        throw TsumuguException(
            TsumuguException.Reason.INVALID_FORMAT,
            "invalid JSON: ${e.message}"
        )
    }
    val format = root["format"] as? String
        ?: throw TsumuguException(
            TsumuguException.Reason.INVALID_FORMAT,
            "missing 'format' field"
        )
    if (format != expectedFormat) {
        throw TsumuguException(
            TsumuguException.Reason.INVALID_FORMAT,
            "expected format '$expectedFormat', got '$format'"
        )
    }
    val version = root["version"]
        ?: throw TsumuguException(
            TsumuguException.Reason.INVALID_FORMAT,
            "missing 'version' field"
        )
    if (version !is Long) {
        throw TsumuguException(
            TsumuguException.Reason.INVALID_FORMAT,
            "'version' is not an integer"
        )
    }
    if (version != Format.VERSION.toLong()) {
        throw TsumuguException(
            TsumuguException.Reason.UNSUPPORTED_VERSION,
            "unsupported format version: $version (this build reads version ${Format.VERSION})"
        )
    }
    return root
}

private fun parseSetId(root: Map<String, Any?>): ByteArray {
    val hex = root.reqString("set")
    val bytes = try {
        Crypto.fromHex(hex)
    } catch (e: IllegalArgumentException) {
        throw TsumuguException(
            TsumuguException.Reason.INVALID_FORMAT,
            "'set' is not valid hex: ${e.message}"
        )
    }
    if (bytes.size != Format.SET_ID_BYTES) {
        throw TsumuguException(
            TsumuguException.Reason.INVALID_FORMAT,
            "'set' must be ${Format.SET_ID_BYTES} bytes, got ${bytes.size}"
        )
    }
    return bytes
}

private fun decodeBase64(value: String, field: String): ByteArray {
    return try {
        Base64.getDecoder().decode(value)
    } catch (e: IllegalArgumentException) {
        throw TsumuguException(
            TsumuguException.Reason.INVALID_FORMAT,
            "field '$field' is not valid base64"
        )
    }
}

internal fun Map<String, Any?>.reqString(field: String): String {
    val v = this[field] ?: throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "missing field '$field'"
    )
    return v as? String ?: throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "field '$field' is not a string"
    )
}

internal fun Map<String, Any?>.reqInt(field: String): Int {
    val v = this[field] ?: throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "missing field '$field'"
    )
    if (v !is Long) throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "field '$field' is not an integer"
    )
    if (v < Int.MIN_VALUE || v > Int.MAX_VALUE) throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "field '$field' is out of range"
    )
    return v.toInt()
}

internal fun Map<String, Any?>.reqObject(field: String): Map<String, Any?> {
    val v = this[field] ?: throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "missing field '$field'"
    )
    if (v !is Map<*, *>) throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "field '$field' is not an object"
    )
    @Suppress("UNCHECKED_CAST")
    return v as Map<String, Any?>
}

internal fun Map<String, Any?>.reqArray(field: String): List<Any?> {
    val v = this[field] ?: throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "missing field '$field'"
    )
    return v as? List<*> ?: throw TsumuguException(
        TsumuguException.Reason.INVALID_FORMAT, "field '$field' is not an array"
    )
}
