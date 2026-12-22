package tsumugu.core

import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/**
 * Stage-2a deposit package formats and acceptance logic.
 *
 * This layer is independent of the transport: a package is only versioned
 * JSON. It embeds the stage-1 shard unchanged (semantically and in its
 * canonical JSON form), adds no plaintext file name, and derives its short
 * confirmation code from the package checksum rather than a new secret.
 */
object DepositFormat {
    const val PACKAGE_FORMAT = "tsumugu-deposit-package"
    const val DELETE_REQUEST_FORMAT = "tsumugu-delete-request"
    const val VERSION = 1
    const val CONFIRMATION_CODE_LENGTH = 6
    private const val CHECKSUM_HEX_LENGTH = 64

    internal fun requireChecksumFormat(checksum: String, field: String = "checksum"): String {
        if (checksum.length != CHECKSUM_HEX_LENGTH || checksum.any { it !in '0'..'9' && it !in 'a'..'f' }) {
            throw DepositException(
                DepositException.Reason.INVALID_FORMAT,
                "field '$field' must be a lowercase SHA-256 hex string"
            )
        }
        return checksum
    }

    internal fun fixedTimeEquals(a: String, b: String): Boolean {
        val aa = a.toByteArray(Charsets.UTF_8)
        val bb = b.toByteArray(Charsets.UTF_8)
        if (aa.size != bb.size) return false
        var difference = 0
        for (i in aa.indices) difference = difference or (aa[i].toInt() xor bb[i].toInt())
        return difference == 0
    }

    internal fun parseVersioned(text: String, expectedFormat: String): Map<String, Any?> {
        val root = try {
            Json.parseObject(text)
        } catch (e: JsonException) {
            throw DepositException(
                DepositException.Reason.INVALID_FORMAT,
                "invalid JSON: ${e.message}"
            )
        }
        val format = root["format"] as? String
            ?: throw DepositException(DepositException.Reason.INVALID_FORMAT, "missing 'format' field")
        if (format != expectedFormat) {
            throw DepositException(
                DepositException.Reason.INVALID_FORMAT,
                "expected format '$expectedFormat', got '$format'"
            )
        }
        val version = root["version"]
            ?: throw DepositException(DepositException.Reason.INVALID_FORMAT, "missing 'version' field")
        if (version !is Long) {
            throw DepositException(DepositException.Reason.INVALID_FORMAT, "'version' is not an integer")
        }
        if (version != VERSION.toLong()) {
            throw DepositException(
                DepositException.Reason.UNSUPPORTED_VERSION,
                "unsupported format version: $version (this build reads version $VERSION)"
            )
        }
        return root
    }
}

class DepositException(val reason: Reason, message: String, cause: Throwable? = null) : Exception(message, cause) {
    enum class Reason {
        /** The package or deletion request is not well-formed Tsumugu JSON. */
        INVALID_FORMAT,

        /** The package or deletion request version is newer than this build understands. */
        UNSUPPORTED_VERSION,

        /** The package checksum or embedded metadata does not match the embedded shard. */
        TAMPERED_PACKAGE
    }
}

/** Confirmation codes use Crockford Base32 without I, L, O, or U. */
object ConfirmationCode {
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /**
     * Derives six characters from the leading bits of the binary package
     * checksum. This introduces no new secret: both sides derive the same
     * code from the package they are already comparing.
     */
    fun derive(checksumHex: String): String {
        val bytes = try {
            Crypto.fromHex(checksumHex)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("checksum must be hex", e)
        }
        val out = StringBuilder(DepositFormat.CONFIRMATION_CODE_LENGTH)
        var accumulator = 0
        var bitCount = 0
        for (byte in bytes) {
            accumulator = (accumulator shl 8) or (byte.toInt() and 0xFF)
            bitCount += 8
            while (bitCount >= 5 && out.length < DepositFormat.CONFIRMATION_CODE_LENGTH) {
                bitCount -= 5
                out.append(ALPHABET[(accumulator ushr bitCount) and 0x1F])
            }
            if (out.length == DepositFormat.CONFIRMATION_CODE_LENGTH) break
        }
        if (out.length != DepositFormat.CONFIRMATION_CODE_LENGTH) {
            throw IllegalArgumentException("checksum is too short to derive a confirmation code")
        }
        return out.toString()
    }

    /** Fixed-work comparison for equal-length codes; lengths here are public and fixed. */
    fun matches(expected: String, supplied: String): Boolean =
        DepositFormat.fixedTimeEquals(expected, supplied)
}

class DepositPackage private constructor(
    val shard: Shard,
    val canonicalShardJson: String,
    val checksum: String
) {
    val setHex: String get() = Crypto.toHex(shard.setId)
    val index: Int get() = shard.index
    val confirmationCode: String get() = ConfirmationCode.derive(checksum)

    fun toJson(): String {
        val obj = linkedMapOf<String, Any?>(
            "format" to DepositFormat.PACKAGE_FORMAT,
            "version" to DepositFormat.VERSION,
            "set" to setHex,
            "index" to index,
            "checksum" to checksum,
            "shard" to Json.parseObject(canonicalShardJson)
        )
        return Json.stringify(obj)
    }

    companion object {
        /** Creates a package from a stage-1 shard JSON without changing that shard format. */
        fun create(shardJson: String): DepositPackage {
            return fromVerifiedShard(Shard.fromJson(shardJson))
        }

        fun fromJson(text: String): DepositPackage {
            val root = DepositFormat.parseVersioned(text, DepositFormat.PACKAGE_FORMAT)
            val declaredSet = parseSetHex(root.reqString("set"))
            val declaredIndex = root.reqInt("index")
            val declaredChecksum = DepositFormat.requireChecksumFormat(root.reqString("checksum"))
            val shardObject = root.reqObject("shard")
            val embeddedShardJson = Json.stringify(shardObject)
            val shard = try {
                Shard.fromJson(embeddedShardJson)
            } catch (e: TsumuguException) {
                val reason = when (e.reason) {
                    TsumuguException.Reason.TAMPERED_SHARD -> DepositException.Reason.TAMPERED_PACKAGE
                    TsumuguException.Reason.UNSUPPORTED_VERSION -> DepositException.Reason.UNSUPPORTED_VERSION
                    else -> DepositException.Reason.INVALID_FORMAT
                }
                throw DepositException(reason, "embedded shard is invalid: ${e.message}", e)
            }
            val pkg = fromVerifiedShard(shard)
            if (!declaredSet.contentEquals(shard.setId) || declaredIndex != shard.index) {
                throw DepositException(
                    DepositException.Reason.TAMPERED_PACKAGE,
                    "outer set/index does not match the embedded shard"
                )
            }
            if (!DepositFormat.fixedTimeEquals(declaredChecksum, pkg.checksum)) {
                throw DepositException(
                    DepositException.Reason.TAMPERED_PACKAGE,
                    "package checksum does not match the embedded shard"
                )
            }
            return pkg
        }

        private fun fromVerifiedShard(shard: Shard): DepositPackage {
            val canonical = shard.toJson()
            return DepositPackage(
                shard = shard,
                canonicalShardJson = canonical,
                checksum = Crypto.sha256Hex(canonical.toByteArray(Charsets.UTF_8))
            )
        }

        private fun parseSetHex(hex: String): ByteArray {
            val bytes = try {
                Crypto.fromHex(hex)
            } catch (e: IllegalArgumentException) {
                throw DepositException(
                    DepositException.Reason.INVALID_FORMAT,
                    "'set' is not valid hex: ${e.message}"
                )
            }
            if (bytes.size != Format.SET_ID_BYTES) {
                throw DepositException(
                    DepositException.Reason.INVALID_FORMAT,
                    "'set' must be ${Format.SET_ID_BYTES} bytes, got ${bytes.size}"
                )
            }
            return bytes
        }
    }
}

/** Versioned deletion-request format only; stage 2a intentionally has no execution path. */
data class DepositDeleteRequest(
    val setHex: String,
    val index: Int,
    val packageChecksum: String
) {
    fun toJson(): String {
        return Json.stringify(
            linkedMapOf<String, Any?>(
                "format" to DepositFormat.DELETE_REQUEST_FORMAT,
                "version" to DepositFormat.VERSION,
                "set" to setHex,
                "index" to index,
                "packageChecksum" to packageChecksum
            )
        )
    }

    companion object {
        fun forPackage(pkg: DepositPackage): DepositDeleteRequest =
            DepositDeleteRequest(pkg.setHex, pkg.index, pkg.checksum)

        fun fromJson(text: String): DepositDeleteRequest {
            val root = DepositFormat.parseVersioned(text, DepositFormat.DELETE_REQUEST_FORMAT)
            val set = root.reqString("set")
            try {
                val bytes = Crypto.fromHex(set)
                if (bytes.size != Format.SET_ID_BYTES) throw IllegalArgumentException("wrong length")
            } catch (e: IllegalArgumentException) {
                throw DepositException(
                    DepositException.Reason.INVALID_FORMAT,
                    "'set' is not a ${Format.SET_ID_BYTES}-byte hex identifier"
                )
            }
            return DepositDeleteRequest(
                setHex = set,
                index = root.reqInt("index"),
                packageChecksum = DepositFormat.requireChecksumFormat(
                    root.reqString("packageChecksum"), "packageChecksum"
                )
            )
        }
    }
}

/** Storage behind an interface so tests and products can use different devices/backends. */
interface DepositStorage {
    fun read(key: String): String?
    fun writeIfAbsent(key: String, contents: String): Boolean
    fun usedBytes(): Long
}

/** A plain directory implementation of [DepositStorage]; package keys contain no plaintext names. */
class DirectoryDepositStorage(private val directory: Path) : DepositStorage {
    init {
        Files.createDirectories(directory)
    }

    override fun read(key: String): String? {
        val path = pathFor(key)
        if (!Files.isRegularFile(path)) return null
        return String(Files.readAllBytes(path), Charsets.UTF_8)
    }

    override fun writeIfAbsent(key: String, contents: String): Boolean {
        return try {
            Files.write(
                pathFor(key), contents.toByteArray(Charsets.UTF_8),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE
            )
            true
        } catch (e: FileAlreadyExistsException) {
            false
        }
    }

    override fun usedBytes(): Long {
        val files = directory.toFile().listFiles() ?: return 0L
        return files.filter { it.isFile }.sumOf { it.length() }
    }

    private fun pathFor(key: String): Path {
        if (!SAFE_KEY.matches(key)) throw IOException("unsafe deposit storage key")
        return directory.resolve(key).normalize()
    }

    companion object {
        private val SAFE_KEY = Regex("[A-Za-z0-9][A-Za-z0-9._-]*")
    }
}

enum class DepositRejectionReason {
    INVALID_FORMAT,
    UNSUPPORTED_VERSION,
    TAMPERED_PACKAGE,
    CONFIRMATION_MISMATCH,
    CAPACITY_UNDECLARED,
    CAPACITY_EXCEEDED
}

enum class DepositDecisionKind {
    STORE,
    ALREADY_STORED,
    REJECTED
}

data class DepositDecision(
    val kind: DepositDecisionKind,
    val rejectionReason: DepositRejectionReason? = null,
    val message: String = ""
)

/** Pure acceptance decision: no file or network I/O happens here. */
object DepositAcceptor {
    fun evaluate(
        pkg: DepositPackage,
        packageBytes: Int,
        confirmationCode: String,
        declaredCapacityBytes: Long?,
        usedBytes: Long,
        alreadyStored: Boolean
    ): DepositDecision {
        if (!ConfirmationCode.matches(pkg.confirmationCode, confirmationCode)) {
            return DepositDecision(
                DepositDecisionKind.REJECTED,
                DepositRejectionReason.CONFIRMATION_MISMATCH,
                "confirmation code does not match the package"
            )
        }
        if (alreadyStored) {
            return DepositDecision(
                DepositDecisionKind.ALREADY_STORED,
                message = "the same shard is already stored; the existing copy is retained"
            )
        }
        if (declaredCapacityBytes == null) {
            return DepositDecision(
                DepositDecisionKind.REJECTED,
                DepositRejectionReason.CAPACITY_UNDECLARED,
                "the receiver has not declared a capacity limit"
            )
        }
        val remaining = declaredCapacityBytes - usedBytes
        if (usedBytes > declaredCapacityBytes || packageBytes.toLong() > remaining) {
            return DepositDecision(
                DepositDecisionKind.REJECTED,
                DepositRejectionReason.CAPACITY_EXCEEDED,
                "storing $packageBytes byte(s) would exceed the declared capacity of " +
                    "$declaredCapacityBytes byte(s) (used: $usedBytes)"
            )
        }
        return DepositDecision(DepositDecisionKind.STORE, message = "package accepted")
    }
}

enum class DepositReceiveStatus {
    STORED,
    ALREADY_STORED,
    REJECTED
}

data class DepositReceipt(
    val status: DepositReceiveStatus,
    val rejectionReason: DepositRejectionReason? = null,
    val message: String,
    val storageKey: String? = null
)

/** Applies the pure acceptance decision to a storage implementation. */
class DepositReceiver(private val storage: DepositStorage) {
    fun receive(packageJson: String, confirmationCode: String, declaredCapacityBytes: Long?): DepositReceipt {
        val pkg = try {
            DepositPackage.fromJson(packageJson)
        } catch (e: DepositException) {
            val reason = when (e.reason) {
                DepositException.Reason.INVALID_FORMAT -> DepositRejectionReason.INVALID_FORMAT
                DepositException.Reason.UNSUPPORTED_VERSION -> DepositRejectionReason.UNSUPPORTED_VERSION
                DepositException.Reason.TAMPERED_PACKAGE -> DepositRejectionReason.TAMPERED_PACKAGE
            }
            return DepositReceipt(DepositReceiveStatus.REJECTED, reason, e.message ?: "package rejected")
        }

        val canonicalJson = pkg.toJson()
        val key = storageKey(pkg)
        val decision = DepositAcceptor.evaluate(
            pkg = pkg,
            packageBytes = canonicalJson.toByteArray(Charsets.UTF_8).size,
            confirmationCode = confirmationCode,
            declaredCapacityBytes = declaredCapacityBytes,
            usedBytes = storage.usedBytes(),
            alreadyStored = storage.read(key) != null
        )
        return when (decision.kind) {
            DepositDecisionKind.REJECTED -> DepositReceipt(
                DepositReceiveStatus.REJECTED, decision.rejectionReason, decision.message, key
            )
            DepositDecisionKind.ALREADY_STORED -> DepositReceipt(
                DepositReceiveStatus.ALREADY_STORED, message = decision.message, storageKey = key
            )
            DepositDecisionKind.STORE -> {
                val written = storage.writeIfAbsent(key, canonicalJson)
                if (written) {
                    DepositReceipt(DepositReceiveStatus.STORED, message = decision.message, storageKey = key)
                } else {
                    DepositReceipt(
                        DepositReceiveStatus.ALREADY_STORED,
                        message = "the same shard is already stored; the existing copy is retained",
                        storageKey = key
                    )
                }
            }
        }
    }

    companion object {
        fun storageKey(pkg: DepositPackage): String = "${pkg.setHex}-${pkg.index}.tsumugu-package.json"
    }
}
