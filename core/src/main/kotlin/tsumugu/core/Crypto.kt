package tsumugu.core

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Standard cryptography only: PBKDF2-HMAC-SHA256 for key derivation from
 * the passphrase, AES-256-GCM for authenticated encryption. Nothing
 * home-grown — the only self-implemented part of Tsumugu is the erasure
 * coding, which is not cryptography.
 */
object Crypto {
    const val KDF_ALGORITHM = "PBKDF2WithHmacSHA256"

    /** OWASP-recommended iteration count for PBKDF2-HMAC-SHA256 (2023). */
    const val DEFAULT_ITERATIONS = 600_000

    const val KEY_BITS = 256
    const val SALT_BYTES = 16
    const val NONCE_BYTES = 12
    const val TAG_BITS = 128
    const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"

    private val random = SecureRandom()

    fun randomBytes(count: Int): ByteArray {
        val out = ByteArray(count)
        random.nextBytes(out)
        return out
    }

    fun deriveKey(passphrase: CharArray, salt: ByteArray, iterations: Int): SecretKeySpec {
        require(iterations > 0) { "iterations must be positive" }
        val spec = PBEKeySpec(passphrase, salt, iterations, KEY_BITS)
        try {
            val factory = SecretKeyFactory.getInstance(KDF_ALGORITHM)
            val encoded = factory.generateSecret(spec).encoded
            return SecretKeySpec(encoded, "AES")
        } finally {
            spec.clearPassword()
        }
    }

    /** Returns ciphertext with the GCM tag appended (the JCE default layout). */
    fun encrypt(key: SecretKeySpec, nonce: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
        return cipher.doFinal(plaintext)
    }

    /**
     * Throws [AEADBadTagException] when the key is wrong or the ciphertext
     * was altered — GCM cannot (and does not) distinguish the two.
     */
    fun decrypt(key: SecretKeySpec, nonce: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
        return cipher.doFinal(ciphertext)
    }

    fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    fun sha256Hex(bytes: ByteArray): String = toHex(sha256(bytes))

    fun toHex(bytes: ByteArray): String {
        val digits = "0123456789abcdef"
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(digits[v shr 4])
            sb.append(digits[v and 0x0F])
        }
        return sb.toString()
    }

    fun fromHex(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "hex string must have even length" }
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[2 * i], 16)
            val lo = Character.digit(hex[2 * i + 1], 16)
            require(hi >= 0 && lo >= 0) { "invalid hex character" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
