package tsumugu.core

import java.util.Base64
import kotlin.random.Random
import kotlin.system.exitProcess

var passed = 0
var failed = 0

fun check(name: String, cond: Boolean) {
    if (cond) { passed++; println("PASS $name") } else { failed++; println("FAIL $name") }
}

fun eq(name: String, a: Any?, b: Any?) = check(name, a == b)

/** Runs [block], expecting a TsumuguException with the given reason. */
fun expectFailure(name: String, reason: TsumuguException.Reason, block: () -> Unit) {
    try {
        block()
        check("$name (expected $reason, but nothing was thrown)", false)
    } catch (e: TsumuguException) {
        if (e.reason == reason) {
            check(name, true)
        } else {
            println("  got reason ${e.reason}: ${e.message}")
            check("$name (expected $reason)", false)
        }
    }
}

fun combinations(items: List<Int>, choose: Int): List<List<Int>> {
    if (choose == 0) return listOf(emptyList())
    if (items.size < choose) return emptyList()
    val head = items.first()
    val rest = items.drop(1)
    return combinations(rest, choose - 1).map { listOf(head) + it } + combinations(rest, choose)
}

fun deterministicBytes(size: Int, seed: Int): ByteArray {
    val rng = Random(seed)
    return ByteArray(size) { rng.nextInt(256).toByte() }
}

/** Decodes a shard JSON, flips one payload byte, re-encodes (checksum left stale or fixed). */
fun tamperShardJson(shardJson: String, fixChecksum: Boolean): Pair<String, Int> {
    val root = LinkedHashMap(Json.parseObject(shardJson))
    val payload = Base64.getDecoder().decode(root["payload"] as String)
    payload[0] = (payload[0].toInt() xor 0x01).toByte()
    root["payload"] = Base64.getEncoder().encodeToString(payload)
    if (fixChecksum) root["checksum"] = Crypto.sha256Hex(payload)
    return Json.stringify(root) to (root["index"] as Long).toInt()
}

/** Rewrites the manifest's recorded checksum for one shard index. */
fun tamperManifestChecksum(manifestJson: String, index: Int, newChecksum: String): String {
    val root = LinkedHashMap(Json.parseObject(manifestJson))
    @Suppress("UNCHECKED_CAST")
    val shards = (root["shards"] as List<Map<String, Any?>>).map { entry ->
        val e = LinkedHashMap(entry)
        if ((e["index"] as Long).toInt() == index) e["checksum"] = newChecksum
        e
    }
    root["shards"] = shards
    return Json.stringify(root)
}

fun main() {
    val fast = 10_000 // PBKDF2 iterations for the bulk of the tests (defaults are covered separately)

    // ---- GF(256) known vectors -------------------------------------------
    // Powers of 2 under polynomial 0x11D (the standard QR-code field table).
    // exp[8] = 29 is the value that pins 0x11D (AES's 0x11B would give 27).
    val expectedExp = listOf(1, 2, 4, 8, 16, 32, 64, 128, 29, 58, 116, 232, 205, 135, 19, 38)
    eq("gf exp table first 16 (known vector)", (0..15).map { GF256.exp(it) }, expectedExp)
    check(
        "gf mul known vectors",
        GF256.mul(2, 128) == 29 && GF256.mul(16, 16) == 29 &&
            GF256.mul(0x53, 1) == 0x53 && GF256.mul(0x53, 0) == 0 && GF256.mul(0, 0xCA) == 0
    )
    check("gf inverse for all non-zero", (1..255).all { GF256.mul(it, GF256.inverse(it)) == 1 })
    check(
        "gf exp/log round trip",
        (1..255).all { GF256.exp(GF256.log(it)) == it } && (0..254).all { GF256.log(GF256.exp(it)) == it }
    )
    check(
        "gf div consistency",
        listOf(1, 2, 3, 7, 0x53, 0xCA, 255).all { b ->
            (1..255).all { a -> GF256.mul(GF256.div(a, b), b) == a }
        }
    )

    // ---- Reed-Solomon -----------------------------------------------------
    run {
        val data = deterministicBytes(1000, 42)
        val shards = ReedSolomon.encode(data, 5, 3)
        val chunk = ReedSolomon.chunkLength(data.size, 3)
        check(
            "rs systematic: data shards are the data chunks",
            shards[0].contentEquals(data.copyOfRange(0, chunk)) &&
                shards[1].contentEquals(data.copyOfRange(chunk, 2 * chunk)) &&
                shards[2].size == chunk
        )
        val combos = combinations((0 until 5).toList(), 3)
        eq("rs combination count C(5,3)", combos.size, 10)
        check(
            "rs all C(5,3) combinations restore byte-identical",
            combos.all { combo ->
                val picked = combo.associateWith { shards[it] }
                ReedSolomon.decode(picked, data.size, 5, 3).contentEquals(data)
            }
        )
    }
    run {
        // k = 1: the polynomial is constant, so every shard equals the data.
        val data = byteArrayOf(0x41, 0x42)
        val shards = ReedSolomon.encode(data, 3, 1)
        check("rs k=1 known vector: all shards equal data", shards.all { it.contentEquals(data) })
    }
    run {
        // Linearity: parity of (a xor b) is parity(a) xor parity(b).
        val a = deterministicBytes(64, 7)
        val b = deterministicBytes(64, 8)
        val xored = ByteArray(64) { (a[it].toInt() xor b[it].toInt()).toByte() }
        val ea = ReedSolomon.encode(a, 5, 3)
        val eb = ReedSolomon.encode(b, 5, 3)
        val ex = ReedSolomon.encode(xored, 5, 3)
        check(
            "rs parity is linear",
            (3 until 5).all { i ->
                (0 until ea[i].size).all { p ->
                    (ea[i][p].toInt() xor eb[i][p].toInt()) == ex[i][p].toInt()
                }
            }
        )
    }
    run {
        var allOk = true
        for ((n, k, size, seed) in listOf(
            listOf(4, 2, 100, 11), listOf(6, 4, 999, 12), listOf(3, 3, 50, 13), listOf(3, 1, 17, 14)
        )) {
            val data = deterministicBytes(size, seed)
            val shards = ReedSolomon.encode(data, n, k)
            val combos = combinations((0 until n).toList(), k)
            if (!combos.all { combo ->
                    ReedSolomon.decode(combo.associateWith { shards[it] }, data.size, n, k)
                        .contentEquals(data)
                }
            ) allOk = false
        }
        check("rs all combinations restore for (4,2), (6,4), (3,3), (3,1)", allOk)
    }

    // ---- JSON --------------------------------------------------------------
    run {
        val tricky = linkedMapOf<String, Any?>(
            "s" to "quote \" backslash \\ newline \n tab \t japanese 秘密",
            "n" to 123456789L,
            "neg" to -42L,
            "b" to true,
            "z" to null,
            "list" to listOf(1L, "二", false),
            "obj" to linkedMapOf<String, Any?>("inner" to "値")
        )
        val roundTripped = Json.parseObject(Json.stringify(tricky))
        eq("json round trip preserves values", roundTripped.toString(), tricky.toString())
    }

    // ---- protect/restore round trips ---------------------------------------
    run {
        val data = "hello tsumugu".toByteArray(Charsets.UTF_8)
        val set = Tsumugu.protect("report.pdf", data, "correct horse".toCharArray(), iterations = fast)
        val restored = Tsumugu.restore(set.manifestJson, set.shardJsons, "correct horse".toCharArray())
        check("round trip small file", restored.name == "report.pdf" && restored.data.contentEquals(data))
    }
    run {
        val name = "秘密のファイル.txt"
        val data = deterministicBytes(5_000, 99)
        val set = Tsumugu.protect(name, data, "パスフレーズ".toCharArray(), iterations = fast)
        val combos = combinations((0 until 5).toList(), 3)
        check(
            "round trip: all C(5,3) shard combinations restore byte-identical (incl. name)",
            combos.all { combo ->
                val restored = Tsumugu.restore(
                    set.manifestJson, combo.map { set.shardJsons[it] }, "パスフレーズ".toCharArray()
                )
                restored.name == name && restored.data.contentEquals(data)
            }
        )
        check(
            "plaintext file name appears in neither manifest nor shards",
            !set.manifestJson.contains(name) && set.shardJsons.none { it.contains(name) }
        )
    }
    run {
        val pw = "pw".toCharArray()
        val empty = Tsumugu.protect("empty.bin", ByteArray(0), pw, iterations = fast)
        val rEmpty = Tsumugu.restore(empty.manifestJson, empty.shardJsons.take(3), pw)
        check("round trip empty file", rEmpty.name == "empty.bin" && rEmpty.data.isEmpty())
        val one = Tsumugu.protect("one.bin", byteArrayOf(0x7F), pw, iterations = fast)
        val rOne = Tsumugu.restore(one.manifestJson, one.shardJsons.takeLast(3), pw)
        check("round trip 1-byte file", rOne.data.contentEquals(byteArrayOf(0x7F)))
    }
    run {
        val data = deterministicBytes(100_000, 1234)
        val set = Tsumugu.protect("big.bin", data, "big pw".toCharArray(), iterations = fast)
        val restored = Tsumugu.restore(
            set.manifestJson, listOf(set.shardJsons[0], set.shardJsons[2], set.shardJsons[4]),
            "big pw".toCharArray()
        )
        check("round trip 100KB from shards 0,2,4", restored.data.contentEquals(data))
    }
    run {
        // Default parameters (N=5, K=3, default PBKDF2 iterations) work as shipped.
        val data = deterministicBytes(2_048, 5)
        val set = Tsumugu.protect("defaults.bin", data, "default pw".toCharArray())
        val restored = Tsumugu.restore(set.manifestJson, set.shardJsons.take(3), "default pw".toCharArray())
        check("round trip with default parameters", restored.data.contentEquals(data))
        val manifest = Manifest.fromJson(set.manifestJson)
        check(
            "manifest fields are consistent",
            manifest.n == 5 && manifest.k == 3 &&
                manifest.kdfIterations == Crypto.DEFAULT_ITERATIONS &&
                manifest.chunkLength == ReedSolomon.chunkLength(manifest.cipherLength, 3) &&
                manifest.shardChecksums.size == 5
        )
    }

    // ---- failure conditions (never fake success) ---------------------------
    run {
        val set = Tsumugu.protect("a.bin", deterministicBytes(300, 21), "pw".toCharArray(), iterations = fast)
        expectFailure("k-1 shards fail as NOT_ENOUGH_SHARDS", TsumuguException.Reason.NOT_ENOUGH_SHARDS) {
            Tsumugu.restore(set.manifestJson, set.shardJsons.take(2), "pw".toCharArray())
        }
        expectFailure("wrong passphrase fails as AUTHENTICATION_FAILED", TsumuguException.Reason.AUTHENTICATION_FAILED) {
            Tsumugu.restore(set.manifestJson, set.shardJsons, "wrong pw".toCharArray())
        }
    }
    run {
        val data = deterministicBytes(300, 22)
        val set = Tsumugu.protect("b.bin", data, "pw".toCharArray(), iterations = fast)
        val (tamperedJson, tamperedIndex) = tamperShardJson(set.shardJsons[1], fixChecksum = false)
        val withTampered = set.shardJsons.mapIndexed { i, s -> if (i == 1) tamperedJson else s }
        // With all 5 shards present, the damaged one is set aside and restore succeeds.
        val restored = Tsumugu.restore(set.manifestJson, withTampered, "pw".toCharArray())
        check("tampered shard is set aside when enough intact shards remain", restored.data.contentEquals(data))
        // With only K shards including the damaged one, restore stops with the tamper reason.
        val onlyK = listOf(tamperedJson, set.shardJsons[0], set.shardJsons[2])
        expectFailure("tampered shard within only-K shards fails as TAMPERED_SHARD", TsumuguException.Reason.TAMPERED_SHARD) {
            Tsumugu.restore(set.manifestJson, onlyK, "pw".toCharArray())
        }
        check("tampered index reported by helper matches", tamperedIndex == 1)
    }
    run {
        // Attacker rewrites the payload AND the shard's own checksum field:
        // the manifest's recorded checksum still catches it before decoding.
        val set = Tsumugu.protect("c.bin", deterministicBytes(300, 23), "pw".toCharArray(), iterations = fast)
        val (forgedJson, _) = tamperShardJson(set.shardJsons[0], fixChecksum = true)
        val onlyK = listOf(forgedJson, set.shardJsons[1], set.shardJsons[2])
        expectFailure(
            "shard with recomputed checksum is caught against the manifest",
            TsumuguException.Reason.TAMPERED_SHARD
        ) {
            Tsumugu.restore(set.manifestJson, onlyK, "pw".toCharArray())
        }
        // If the manifest's checksum is rewritten too, the AES-GCM tag is the
        // final authority and restore fails as AUTHENTICATION_FAILED.
        val forgedManifest = tamperManifestChecksum(
            set.manifestJson, 0, Crypto.sha256Hex(Base64.getDecoder().decode(Json.parseObject(forgedJson)["payload"] as String))
        )
        expectFailure(
            "forgery that also rewrites the manifest fails at the GCM tag",
            TsumuguException.Reason.AUTHENTICATION_FAILED
        ) {
            Tsumugu.restore(forgedManifest, onlyK, "pw".toCharArray())
        }
    }
    run {
        val setA = Tsumugu.protect("a.bin", deterministicBytes(100, 31), "pw".toCharArray(), iterations = fast)
        val setB = Tsumugu.protect("b.bin", deterministicBytes(100, 32), "pw".toCharArray(), iterations = fast)
        val mixed = listOf(setA.shardJsons[0], setA.shardJsons[1], setB.shardJsons[2])
        expectFailure("shard from another set fails as SET_MISMATCH", TsumuguException.Reason.SET_MISMATCH) {
            Tsumugu.restore(setA.manifestJson, mixed, "pw".toCharArray())
        }
    }
    run {
        val set = Tsumugu.protect("v.bin", deterministicBytes(10, 41), "pw".toCharArray(), iterations = fast)
        val root = LinkedHashMap(Json.parseObject(set.manifestJson))
        root["version"] = 2L
        val futureManifest = Json.stringify(root)
        expectFailure("manifest version 2 fails as UNSUPPORTED_VERSION", TsumuguException.Reason.UNSUPPORTED_VERSION) {
            Tsumugu.restore(futureManifest, set.shardJsons, "pw".toCharArray())
        }
        expectFailure("garbage manifest fails as INVALID_FORMAT", TsumuguException.Reason.INVALID_FORMAT) {
            Tsumugu.restore("{not json", set.shardJsons, "pw".toCharArray())
        }
    }
    run {
        expectFailure("empty passphrase rejected at protect", TsumuguException.Reason.INVALID_ARGUMENT) {
            Tsumugu.protect("x.bin", byteArrayOf(1), CharArray(0), iterations = fast)
        }
        val set = Tsumugu.protect("x.bin", byteArrayOf(1), "pw".toCharArray(), iterations = fast)
        expectFailure("empty passphrase rejected at restore", TsumuguException.Reason.INVALID_ARGUMENT) {
            Tsumugu.restore(set.manifestJson, set.shardJsons, CharArray(0))
        }
        expectFailure("impossible n/k rejected", TsumuguException.Reason.INVALID_ARGUMENT) {
            Tsumugu.protect("x.bin", byteArrayOf(1), "pw".toCharArray(), n = 2, k = 3, iterations = fast)
        }
    }

    println("RESULT passed=$passed failed=$failed total=${passed + failed}")
    exitProcess(if (failed == 0) 0 else 1)
}
