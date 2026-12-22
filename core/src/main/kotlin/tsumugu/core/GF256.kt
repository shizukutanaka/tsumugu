package tsumugu.core

/**
 * Arithmetic in GF(2^8), the finite field used by Reed-Solomon coding.
 *
 * Irreducible polynomial: x^8 + x^4 + x^3 + x^2 + 1 (0x11D), generator 2.
 * This is the same field used by QR codes and by common Reed-Solomon
 * implementations (e.g. zfec / Backblaze). Coding is not encryption; the
 * field choice is a coding convention, fixed here and pinned by known
 * vectors in the tests (the powers of 2: 1, 2, 4, ..., 128, 29, 58, ...).
 */
object GF256 {
    private const val POLY = 0x11D

    /** EXP[i] = 2^i in the field, duplicated over 0..511 so sums of logs index directly. */
    private val EXP = IntArray(512)

    /** LOG[a] = i such that 2^i = a. LOG[0] is unused (0 has no logarithm). */
    private val LOG = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            EXP[i] = x
            LOG[x] = i
            x = x shl 1
            if (x and 0x100 != 0) x = x xor POLY
        }
        for (i in 255 until 512) EXP[i] = EXP[i - 255]
    }

    fun exp(i: Int): Int {
        var m = i % 255
        if (m < 0) m += 255
        return EXP[m]
    }

    fun log(a: Int): Int {
        require(a in 1..255) { "log is undefined for 0" }
        return LOG[a]
    }

    fun mul(a: Int, b: Int): Int =
        if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]

    fun div(a: Int, b: Int): Int {
        require(b != 0) { "division by zero in GF(256)" }
        return if (a == 0) 0 else EXP[LOG[a] - LOG[b] + 255]
    }

    fun inverse(a: Int): Int {
        require(a != 0) { "0 has no inverse in GF(256)" }
        return EXP[255 - LOG[a]]
    }

    /** a^p in the field. 0^0 is defined as 1 (used for polynomial evaluation at 0). */
    fun pow(a: Int, p: Int): Int {
        require(p >= 0) { "negative exponent" }
        if (p == 0) return 1
        if (a == 0) return 0
        return EXP[(LOG[a] * (p % 255)) % 255]
    }

    /** Addition and subtraction are both XOR in GF(2^8). */
    fun add(a: Int, b: Int): Int = a xor b
}
