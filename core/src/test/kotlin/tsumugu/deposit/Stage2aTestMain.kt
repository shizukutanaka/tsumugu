package tsumugu.core

import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import kotlin.system.exitProcess

private fun expectDepositFailure(
    name: String,
    reason: DepositException.Reason,
    block: () -> Unit
) {
    try {
        block()
        check("$name (expected $reason, but nothing was thrown)", false)
    } catch (e: DepositException) {
        if (e.reason == reason) {
            check(name, true)
        } else {
            println("  got reason ${e.reason}: ${e.message}")
            check("$name (expected $reason)", false)
        }
    }
}

private fun expectRejection(
    name: String,
    receipt: DepositReceipt,
    reason: DepositRejectionReason
) {
    check(
        name,
        receipt.status == DepositReceiveStatus.REJECTED && receipt.rejectionReason == reason
    )
}

private class RecordingStorage(private val delegate: DepositStorage) : DepositStorage {
    var writeAttempts = 0
        private set

    override fun read(key: String): String? = delegate.read(key)

    override fun writeIfAbsent(key: String, contents: String): Boolean {
        writeAttempts++
        return delegate.writeIfAbsent(key, contents)
    }

    override fun usedBytes(): Long = delegate.usedBytes()
}

private fun fileCount(directory: Path): Int = directory.toFile().listFiles()?.size ?: 0

private fun replaceTopLevelVersion(json: String, version: Long): String {
    val root = LinkedHashMap(Json.parseObject(json))
    root["version"] = version
    return Json.stringify(root)
}

@Suppress("UNCHECKED_CAST")
private fun embeddedShardJson(packageJson: String): String {
    val shard = Json.parseObject(packageJson)["shard"] as Map<String, Any?>
    return Json.stringify(shard)
}

@Suppress("UNCHECKED_CAST")
private fun tamperEmbeddedShard(packageJson: String): String {
    val root = LinkedHashMap(Json.parseObject(packageJson))
    val shard = LinkedHashMap(root["shard"] as Map<String, Any?>)
    val payload = Base64.getDecoder().decode(shard["payload"] as String)
    payload[0] = (payload[0].toInt() xor 0x01).toByte()
    shard["payload"] = Base64.getEncoder().encodeToString(payload)
    root["shard"] = shard
    return Json.stringify(root)
}

private fun mutatedCode(code: String): String =
    (if (code[0] == '0') '1' else '0') + code.substring(1)

fun main() {
    val fast = 10_000

    // ---- deposit package format ------------------------------------------
    run {
        val set = Tsumugu.protect(
            "秘密の書類.pdf", deterministicBytes(700, 101), "合言葉".toCharArray(), iterations = fast
        )
        val pkg = DepositPackage.create(set.shardJsons[1])
        val parsed = DepositPackage.fromJson(pkg.toJson())
        check(
            "deposit package round trip embeds canonical shard and metadata",
            parsed.index == 1 && parsed.setHex == pkg.setHex &&
                parsed.checksum == pkg.checksum &&
                parsed.canonicalShardJson == Shard.fromJson(set.shardJsons[1]).toJson() &&
                Json.parseObject(pkg.toJson())["format"] == DepositFormat.PACKAGE_FORMAT &&
                Json.parseObject(pkg.toJson())["version"] == 1L
        )
        check(
            "plaintext file name and passphrase are absent from deposit package",
            !pkg.toJson().contains("秘密の書類.pdf") && !pkg.toJson().contains("合言葉")
        )
    }

    // ---- confirmation code -------------------------------------------------
    run {
        val zero = "0".repeat(64)
        val ascending = "000102030405060708090a0b0c0d0e0f" + "0".repeat(32)
        val ff = "f".repeat(64)
        check(
            "confirmation code Crockford Base32 known vectors",
            ConfirmationCode.derive(zero) == "000000" &&
                ConfirmationCode.derive(ascending) == "000G40" &&
                ConfirmationCode.derive(ff) == "ZZZZZZ"
        )
        val set = Tsumugu.protect("code.bin", deterministicBytes(100, 102), "pw".toCharArray(), iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        check(
            "package confirmation code derives from package checksum alphabet",
            pkg.confirmationCode == ConfirmationCode.derive(pkg.checksum) &&
                pkg.confirmationCode.length == 6 &&
                pkg.confirmationCode.all { it in "0123456789ABCDEFGHJKMNPQRSTVWXYZ" }
        )
    }

    // ---- package rejection at parse/validate time ---------------------------
    run {
        val set = Tsumugu.protect("reject.bin", deterministicBytes(120, 103), "pw".toCharArray(), iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        val packageJson = pkg.toJson()
        val dir = Files.createTempDirectory("tsumugu-reject")
        val receiver = DepositReceiver(DirectoryDepositStorage(dir))

        val future = replaceTopLevelVersion(packageJson, 2L)
        expectRejection(
            "unsupported deposit package version rejected",
            receiver.receive(future, pkg.confirmationCode, 1_000_000),
            DepositRejectionReason.UNSUPPORTED_VERSION
        )
        expectRejection(
            "malformed deposit package rejected",
            receiver.receive("{not json", pkg.confirmationCode, 1_000_000),
            DepositRejectionReason.INVALID_FORMAT
        )

        val wrongChecksumRoot = LinkedHashMap(Json.parseObject(packageJson))
        val oldChecksum = wrongChecksumRoot["checksum"] as String
        wrongChecksumRoot["checksum"] = (if (oldChecksum[0] == '0') '1' else '0') + oldChecksum.substring(1)
        expectRejection(
            "deposit package with stale checksum rejected",
            receiver.receive(Json.stringify(wrongChecksumRoot), pkg.confirmationCode, 1_000_000),
            DepositRejectionReason.TAMPERED_PACKAGE
        )

        val wrongIndexRoot = LinkedHashMap(Json.parseObject(packageJson))
        wrongIndexRoot["index"] = (wrongIndexRoot["index"] as Long) + 1L
        expectRejection(
            "deposit package outer metadata mismatch rejected",
            receiver.receive(Json.stringify(wrongIndexRoot), pkg.confirmationCode, 1_000_000),
            DepositRejectionReason.TAMPERED_PACKAGE
        )
        check("rejected malformed or tampered packages write nothing", fileCount(dir) == 0)
    }

    // ---- acceptance failures -------------------------------------------------
    run {
        val set = Tsumugu.protect("capacity.bin", deterministicBytes(500, 104), "pw".toCharArray(), iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        val packageJson = pkg.toJson()
        val dir = Files.createTempDirectory("tsumugu-capacity")
        val receiver = DepositReceiver(DirectoryDepositStorage(dir))

        expectRejection(
            "confirmation code mismatch rejected",
            receiver.receive(packageJson, mutatedCode(pkg.confirmationCode), 1_000_000),
            DepositRejectionReason.CONFIRMATION_MISMATCH
        )
        expectRejection(
            "undeclared capacity rejected",
            receiver.receive(packageJson, pkg.confirmationCode, null),
            DepositRejectionReason.CAPACITY_UNDECLARED
        )
        val packageBytes = packageJson.toByteArray(Charsets.UTF_8).size
        expectRejection(
            "capacity limit exceeded rejected",
            receiver.receive(packageJson, pkg.confirmationCode, packageBytes - 1L),
            DepositRejectionReason.CAPACITY_EXCEEDED
        )
        check("acceptance failures write nothing", fileCount(dir) == 0)
    }

    // ---- successful acceptance and idempotent duplicate ----------------------
    run {
        val set = Tsumugu.protect("store.bin", deterministicBytes(500, 105), "pw".toCharArray(), iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        val packageJson = pkg.toJson()
        val packageBytes = packageJson.toByteArray(Charsets.UTF_8).size
        val dir = Files.createTempDirectory("tsumugu-store")
        val recording = RecordingStorage(DirectoryDepositStorage(dir))
        val receiver = DepositReceiver(recording)

        val first = receiver.receive(packageJson, pkg.confirmationCode, packageBytes.toLong())
        val key = first.storageKey
        val storedCopy = key?.let { recording.read(it) }
        check(
            "package at exact capacity boundary is stored",
            first.status == DepositReceiveStatus.STORED &&
                key == DepositReceiver.storageKey(pkg) &&
                storedCopy == packageJson &&
                fileCount(dir) == 1
        )
        val duplicate = receiver.receive(packageJson, pkg.confirmationCode, packageBytes.toLong())
        val copyAfterDuplicate = key?.let { recording.read(it) }
        check(
            "duplicate deposit is idempotent and retains the existing copy",
            duplicate.status == DepositReceiveStatus.ALREADY_STORED &&
                recording.writeAttempts == 1 &&
                copyAfterDuplicate == packageJson &&
                fileCount(dir) == 1
        )
        val anotherPackage = DepositPackage.create(set.shardJsons[1])
        val cumulative = receiver.receive(
            anotherPackage.toJson(), anotherPackage.confirmationCode, packageBytes.toLong()
        )
        check(
            "capacity accounting is cumulative across stored packages",
            cumulative.status == DepositReceiveStatus.REJECTED &&
                cumulative.rejectionReason == DepositRejectionReason.CAPACITY_EXCEEDED &&
                fileCount(dir) == 1
        )
    }

    // ---- the first successful round trip from the stage-2 brief --------------
    run {
        val dirA = Files.createTempDirectory("tsumugu-device-a")
        val dirB = Files.createTempDirectory("tsumugu-device-b")
        val outsideA = Files.createTempDirectory("tsumugu-outside-a")
        val name = "災害メモ.txt"
        val data = deterministicBytes(4_000, 106)
        val passphrase = "restore words".toCharArray()
        val protectedSet = Tsumugu.protect(name, data, passphrase, iterations = fast)

        protectedSet.shardJsons.forEachIndexed { index, shardJson ->
            Files.write(dirA.resolve("shard-$index.json"), shardJson.toByteArray(Charsets.UTF_8))
        }
        listOf(1, 2).forEach { index ->
            Files.write(
                outsideA.resolve("shard-$index.json"),
                protectedSet.shardJsons[index].toByteArray(Charsets.UTF_8)
            )
        }

        val pkg = DepositPackage.create(String(Files.readAllBytes(dirA.resolve("shard-0.json")), Charsets.UTF_8))
        val storageB = DirectoryDepositStorage(dirB)
        val receipt = DepositReceiver(storageB).receive(pkg.toJson(), pkg.confirmationCode, 1_000_000)

        dirA.toFile().listFiles()?.forEach { Files.delete(it.toPath()) }
        val remainingOutside = listOf(1, 2).map {
            String(Files.readAllBytes(outsideA.resolve("shard-$it.json")), Charsets.UTF_8)
        }
        val storedPackage = receipt.storageKey?.let { storageB.read(it) }
        val bShard = storedPackage?.let { embeddedShardJson(it) }
        val restored = if (bShard == null) null else Tsumugu.restore(
            protectedSet.manifestJson,
            listOf(bShard) + remainingOutside,
            passphrase
        )
        check(
            "first success round trip: B-held shard plus K-1 outside shards restores byte-identical file",
            receipt.status == DepositReceiveStatus.STORED &&
                fileCount(dirA) == 0 &&
                restored != null && restored.name == name && restored.data.contentEquals(data)
        )
    }

    // ---- stage-1 failure reasons remain unchanged through deposited shards ---
    run {
        val setA = Tsumugu.protect("set-a.bin", deterministicBytes(300, 107), "pw".toCharArray(), iterations = fast)
        val setB = Tsumugu.protect("set-b.bin", deterministicBytes(300, 108), "pw".toCharArray(), iterations = fast)
        val dir = Files.createTempDirectory("tsumugu-cross-set")
        val storage = DirectoryDepositStorage(dir)
        val pkgB = DepositPackage.create(setB.shardJsons[2])
        val receipt = DepositReceiver(storage).receive(pkgB.toJson(), pkgB.confirmationCode, 1_000_000)
        val foreignShard = embeddedShardJson(storage.read(receipt.storageKey!!)!!)
        expectFailure("deposited shard from another set remains SET_MISMATCH", TsumuguException.Reason.SET_MISMATCH) {
            Tsumugu.restore(
                setA.manifestJson,
                listOf(setA.shardJsons[0], setA.shardJsons[1], foreignShard),
                "pw".toCharArray()
            )
        }
    }
    run {
        val set = Tsumugu.protect("tamper.bin", deterministicBytes(300, 109), "pw".toCharArray(), iterations = fast)
        val dir = Files.createTempDirectory("tsumugu-tampered-store")
        val storage = DirectoryDepositStorage(dir)
        val pkg = DepositPackage.create(set.shardJsons[0])
        val receipt = DepositReceiver(storage).receive(pkg.toJson(), pkg.confirmationCode, 1_000_000)
        val stored = storage.read(receipt.storageKey!!)!!
        val tamperedStoredPackage = tamperEmbeddedShard(stored)
        val tamperedShard = embeddedShardJson(tamperedStoredPackage)
        expectFailure("tampered deposited shard remains TAMPERED_SHARD at restore", TsumuguException.Reason.TAMPERED_SHARD) {
            Tsumugu.restore(
                set.manifestJson,
                listOf(tamperedShard, set.shardJsons[1], set.shardJsons[2]),
                "pw".toCharArray()
            )
        }
    }

    // ---- deletion request format only ----------------------------------------
    run {
        val set = Tsumugu.protect("delete.bin", deterministicBytes(100, 110), "pw".toCharArray(), iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        val request = DepositDeleteRequest.forPackage(pkg)
        val parsed = DepositDeleteRequest.fromJson(request.toJson())
        check(
            "deletion request versioned format round trip",
            parsed.setHex == pkg.setHex && parsed.index == pkg.index &&
                parsed.packageChecksum == pkg.checksum &&
                Json.parseObject(request.toJson())["format"] == DepositFormat.DELETE_REQUEST_FORMAT &&
                Json.parseObject(request.toJson())["version"] == 1L
        )
        expectDepositFailure(
            "future deletion request version rejected",
            DepositException.Reason.UNSUPPORTED_VERSION
        ) {
            DepositDeleteRequest.fromJson(replaceTopLevelVersion(request.toJson(), 2L))
        }
    }

    println("RESULT-2A passed=$passed failed=$failed total=${passed + failed}")
    exitProcess(if (failed == 0) 0 else 1)
}
