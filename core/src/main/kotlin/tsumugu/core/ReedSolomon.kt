package tsumugu.core

/**
 * Systematic Reed-Solomon erasure coding over GF(256).
 *
 * The data is seen as the values of a polynomial of degree < K at the
 * points 1..K. Shard i (0-based) holds the polynomial's value at point
 * i+1, so shards 0..K-1 are the data chunks themselves (systematic) and
 * shards K..N-1 are parity. Any K distinct points determine the
 * polynomial, so any K shards restore the data — this is plain polynomial
 * interpolation over a field, with no probabilistic step.
 *
 * Encoding and decoding both go through one primitive: for a set of
 * points and a target point, the Lagrange basis coefficients that express
 * the polynomial's value at the target as a combination of its values at
 * the given points.
 */
object ReedSolomon {

    fun validateParams(n: Int, k: Int) {
        require(k >= 1) { "k must be >= 1" }
        require(n >= k) { "n must be >= k" }
        require(n <= 255) { "n must be <= 255 (one point per non-zero field element)" }
    }

    /** Bytes per shard for a payload of [dataLength] split with threshold [k]. */
    fun chunkLength(dataLength: Int, k: Int): Int {
        require(dataLength >= 0) { "dataLength must be >= 0" }
        require(k >= 1) { "k must be >= 1" }
        return maxOf(1, (dataLength + k - 1) / k)
    }

    /** Evaluation point of shard [index] (0-based): points are 1..N. */
    fun pointOf(index: Int): Int = index + 1

    /**
     * Coefficients of shard [index] over the K data chunks: shard bytes are
     * sum_j coeff[j] * dataChunk[j] (byte-wise in GF(256)).
     * Data shards get a unit row (systematic); parity shards get the
     * Lagrange basis of the data points evaluated at the shard's point.
     */
    fun encodeRow(index: Int, k: Int): IntArray {
        if (index < k) {
            val row = IntArray(k)
            row[index] = 1
            return row
        }
        val dataPoints = IntArray(k) { pointOf(it) }
        return lagrangeCoefficients(dataPoints, pointOf(index))
    }

    /**
     * Coefficients c such that for every polynomial f of degree < points.size,
     * f(target) = sum_t c[t] * f(points[t]) in GF(256).
     */
    fun lagrangeCoefficients(points: IntArray, target: Int): IntArray {
        val m = points.size
        val coeffs = IntArray(m)
        for (t in 0 until m) {
            var num = 1
            var den = 1
            for (s in 0 until m) {
                if (s == t) continue
                num = GF256.mul(num, GF256.add(target, points[s]))
                den = GF256.mul(den, GF256.add(points[t], points[s]))
            }
            coeffs[t] = GF256.div(num, den)
        }
        return coeffs
    }

    /**
     * Split [data] into [n] shards, any [k] of which restore it.
     * Every shard has exactly chunkLength(data.size, k) bytes; data chunks
     * are zero-padded up to that length.
     */
    fun encode(data: ByteArray, n: Int, k: Int): List<ByteArray> {
        validateParams(n, k)
        val chunk = chunkLength(data.size, k)
        val dataChunks = Array(k) { j ->
            val out = ByteArray(chunk)
            val start = j * chunk
            val len = minOf(chunk, data.size - start).coerceAtLeast(0)
            if (len > 0) data.copyInto(out, 0, start, start + len)
            out
        }
        return (0 until n).map { i ->
            if (i < k) {
                dataChunks[i]
            } else {
                val row = encodeRow(i, k)
                val out = ByteArray(chunk)
                for (p in 0 until chunk) {
                    var acc = 0
                    for (j in 0 until k) {
                        if (row[j] != 0 && dataChunks[j][p] != 0.toByte()) {
                            acc = acc xor GF256.mul(row[j], dataChunks[j][p].toInt() and 0xFF)
                        }
                    }
                    out[p] = acc.toByte()
                }
                out
            }
        }
    }

    /**
     * Restore the original bytes from [shards] (shard index -> shard bytes).
     * Requires at least [k] shards of equal length. The result is truncated
     * to [dataLength] (the length before splitting, padding removed).
     *
     * Throws IllegalArgumentException on insufficient or malformed input;
     * callers that need reasoned failures validate before calling.
     */
    fun decode(shards: Map<Int, ByteArray>, dataLength: Int, n: Int, k: Int): ByteArray {
        validateParams(n, k)
        require(shards.size >= k) { "need at least $k shards, got ${shards.size}" }
        val chunk = chunkLength(dataLength, k)
        val selected = shards.entries.sortedBy { it.key }.take(k)
        for ((index, bytes) in selected) {
            require(index in 0 until n) { "shard index out of range: $index" }
            require(bytes.size == chunk) { "shard $index has length ${bytes.size}, expected $chunk" }
        }
        val points = IntArray(k) { pointOf(selected[it].key) }
        // Recover each data chunk j by interpolating the polynomial at the
        // data point j+1 from the selected shard points.
        val result = ByteArray(dataLength)
        for (j in 0 until k) {
            val coeffs = lagrangeCoefficients(points, pointOf(j))
            val start = j * chunk
            val len = minOf(chunk, dataLength - start).coerceAtLeast(0)
            for (p in 0 until len) {
                var acc = 0
                for (t in 0 until k) {
                    val b = selected[t].value[p].toInt() and 0xFF
                    if (coeffs[t] != 0 && b != 0) {
                        acc = acc xor GF256.mul(coeffs[t], b)
                    }
                }
                result[start + p] = acc.toByte()
            }
        }
        return result
    }
}
