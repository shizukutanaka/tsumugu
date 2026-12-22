package tsumugu.core

import java.io.BufferedReader
import java.io.Closeable
import java.io.DataOutputStream
import java.io.InputStreamReader
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import kotlin.system.exitProcess

private class RecordingDeletableStorage(private val delegate: DeletableDepositStorage) : DeletableDepositStorage {
    @Volatile var writeAttempts = 0
        private set

    override fun read(key: String): String? = delegate.read(key)

    override fun writeIfAbsent(key: String, contents: String): Boolean {
        writeAttempts++
        return delegate.writeIfAbsent(key, contents)
    }

    override fun usedBytes(): Long = delegate.usedBytes()

    override fun delete(key: String): Boolean = delegate.delete(key)
}

private class LoopbackFixture(
    val directory: Path,
    val storage: RecordingDeletableStorage,
    val server: TransferServer
) : Closeable {
    override fun close() = server.close()
}

private fun startLoopbackFixture(
    confirmationCode: String,
    capacityBytes: Long = 1_000_000,
    deleteConfirmation: (DepositDeleteRequest) -> Boolean
): LoopbackFixture {
    val directory = Files.createTempDirectory("tsumugu-2b-receiver")
    val storage = RecordingDeletableStorage(TransferDirectoryStorage(directory))
    val server = TransferServer(
        storage = storage,
        confirmationCode = confirmationCode,
        declaredCapacityBytes = capacityBytes,
        deleteConfirmation = deleteConfirmation,
        bindHost = "127.0.0.1"
    )
    return LoopbackFixture(directory, storage, server)
}

private fun fileCount(directory: Path): Int = directory.toFile().listFiles()?.size ?: 0

@Suppress("UNCHECKED_CAST")
private fun embeddedShardJson(packageJson: String): String {
    val shard = Json.parseObject(packageJson)["shard"] as Map<String, Any?>
    return Json.stringify(shard)
}

private fun mutatedCode(code: String): String =
    (if (code[0] == '0') '1' else '0') + code.substring(1)

private fun tamperOnePayloadByte(packageJson: String): String {
    val marker = "\"payload\":\""
    val markerAt = packageJson.indexOf(marker)
    require(markerAt >= 0) { "package JSON does not contain a payload string" }
    val position = markerAt + marker.length
    val original = packageJson[position]
    val replacement = if (original == 'A') 'B' else 'A'
    return packageJson.replaceRange(position, position + 1, replacement.toString())
}

private fun requestOversizedFrame(port: Int): TransferResponse {
    Socket("127.0.0.1", port).use { socket ->
        val output = DataOutputStream(socket.getOutputStream())
        output.writeInt(TransferFormat.MAX_FRAME_BYTES + 1)
        output.flush()
        val line = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8)).readLine()
            ?: throw IllegalStateException("server closed without a response line")
        return TransferResponse.fromJson(line)
    }
}

fun main() {
    val fast = 10_000

    run {
        val dirA = Files.createTempDirectory("tsumugu-2b-device-a")
        val outsideA = Files.createTempDirectory("tsumugu-2b-outside-a")
        val name = "被災時の連絡先.txt"
        val data = deterministicBytes(4_000, 201)
        val passphrase = "loopback words".toCharArray()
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

        val pkg = DepositPackage.create(protectedSet.shardJsons[0])
        startLoopbackFixture(pkg.confirmationCode, deleteConfirmation = { false }).use { fixture ->
            val response = TransferClient.sendPackage("127.0.0.1", fixture.server.port, pkg.toJson())
            dirA.toFile().listFiles()?.forEach { Files.delete(it.toPath()) }

            val key = DepositReceiver.storageKey(pkg)
            val storedPackage = fixture.storage.read(key)
            val depositedShard = storedPackage?.let { embeddedShardJson(it) }
            val outsideShards = listOf(1, 2).map {
                String(Files.readAllBytes(outsideA.resolve("shard-$it.json")), Charsets.UTF_8)
            }
            val restored = depositedShard?.let {
                Tsumugu.restore(protectedSet.manifestJson, listOf(it) + outsideShards, passphrase)
            }
            check(
                "loopback transfer then sender deletion restores byte-identical from deposited shard plus K-1",
                response.status == TransferFormat.STATUS_STORED && response.reason == null &&
                    fileCount(dirA) == 0 && storedPackage == pkg.toJson() &&
                    restored != null && restored.name == name && restored.data.contentEquals(data)
            )
        }
    }

    run {
        val set = Tsumugu.protect("code-2b.bin", deterministicBytes(200, 202), "pw".toCharArray(), iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        startLoopbackFixture(mutatedCode(pkg.confirmationCode), deleteConfirmation = { false }).use { fixture ->
            val response = TransferClient.sendPackage("127.0.0.1", fixture.server.port, pkg.toJson())
            check(
                "confirmation code mismatch is rejected with a reason and writes nothing",
                response.status == TransferFormat.STATUS_REJECTED &&
                    response.reason == "confirmation_mismatch" &&
                    response.message.isNotBlank() &&
                    fixture.storage.writeAttempts == 0 &&
                    fixture.storage.usedBytes() == 0L &&
                    fileCount(fixture.directory) == 0
            )
        }
    }

    run {
        val set = Tsumugu.protect("tamper-2b.bin", deterministicBytes(300, 203), "pw".toCharArray(), iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        val original = pkg.toJson()
        val tampered = tamperOnePayloadByte(original)
        val changedBytes = original.indices.count { original[it] != tampered[it] }
        startLoopbackFixture(pkg.confirmationCode, deleteConfirmation = { false }).use { fixture ->
            val response = TransferClient.sendPackage("127.0.0.1", fixture.server.port, tampered)
            check(
                "one-byte payload tampering in the transferred package is rejected as TAMPERED_PACKAGE",
                changedBytes == 1 && original.length == tampered.length &&
                    response.status == TransferFormat.STATUS_REJECTED &&
                    response.reason == "tampered_package" &&
                    response.message.isNotBlank() &&
                    fixture.storage.writeAttempts == 0 &&
                    fileCount(fixture.directory) == 0
            )
        }
    }

    run {
        val name = "削除確認.txt"
        val data = deterministicBytes(800, 204)
        val passphrase = "delete words".toCharArray()
        val set = Tsumugu.protect(name, data, passphrase, iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        val allowDeletion = java.util.concurrent.atomic.AtomicBoolean(false)
        startLoopbackFixture(pkg.confirmationCode, deleteConfirmation = { allowDeletion.get() }).use { fixture ->
            val storedResponse = TransferClient.sendPackage("127.0.0.1", fixture.server.port, pkg.toJson())
            val key = DepositReceiver.storageKey(pkg)
            val beforeRefusal = fixture.storage.read(key)
            val request = DepositDeleteRequest.forPackage(pkg)
            val refusal = TransferClient.sendDeleteRequest("127.0.0.1", fixture.server.port, request)
            check(
                "deletion refusal returns refused and retains the package",
                storedResponse.status == TransferFormat.STATUS_STORED &&
                    refusal.status == TransferFormat.STATUS_REFUSED &&
                    refusal.reason == TransferFormat.REASON_REFUSED &&
                    beforeRefusal != null && fixture.storage.read(key) == beforeRefusal &&
                    fileCount(fixture.directory) == 1
            )

            val depositedShard = beforeRefusal?.let { embeddedShardJson(it) }
            val restoreBeforeDeletion = depositedShard?.let {
                Tsumugu.restore(set.manifestJson, listOf(it, set.shardJsons[1], set.shardJsons[2]), passphrase)
            }
            allowDeletion.set(true)
            val acceptance = TransferClient.sendDeleteRequest("127.0.0.1", fixture.server.port, request)
            check(
                "deletion acceptance returns accepted and erases only the stored package",
                restoreBeforeDeletion != null && restoreBeforeDeletion.name == name &&
                    restoreBeforeDeletion.data.contentEquals(data) &&
                    acceptance.status == TransferFormat.STATUS_ACCEPTED &&
                    acceptance.reason == null &&
                    fixture.storage.read(key) == null &&
                    fileCount(fixture.directory) == 0
            )
            expectFailure(
                "restore that needed the deleted shard stops as NOT_ENOUGH_SHARDS",
                TsumuguException.Reason.NOT_ENOUGH_SHARDS
            ) {
                Tsumugu.restore(set.manifestJson, listOf(set.shardJsons[1], set.shardJsons[2]), passphrase)
            }
        }
    }

    run {
        val set = Tsumugu.protect("duplicate-2b.bin", deterministicBytes(250, 205), "pw".toCharArray(), iterations = fast)
        val pkg = DepositPackage.create(set.shardJsons[0])
        startLoopbackFixture(pkg.confirmationCode, deleteConfirmation = { false }).use { fixture ->
            val first = TransferClient.sendPackage("127.0.0.1", fixture.server.port, pkg.toJson())
            val key = DepositReceiver.storageKey(pkg)
            val firstCopy = fixture.storage.read(key)
            val duplicate = TransferClient.sendPackage("127.0.0.1", fixture.server.port, pkg.toJson())
            check(
                "duplicate transfer returns already_stored and is idempotent",
                first.status == TransferFormat.STATUS_STORED &&
                    duplicate.status == TransferFormat.STATUS_ALREADY_STORED &&
                    fixture.storage.writeAttempts == 1 &&
                    fixture.storage.read(key) == firstCopy &&
                    fileCount(fixture.directory) == 1
            )
        }
    }

    run {
        startLoopbackFixture("000000", deleteConfirmation = { false }).use { fixture ->
            val response = requestOversizedFrame(fixture.server.port)
            check(
                "frame above the 64 MiB limit is rejected with a reason",
                response.status == TransferFormat.STATUS_REJECTED &&
                    response.reason == TransferFormat.REASON_FRAME_TOO_LARGE &&
                    response.message.contains(TransferFormat.MAX_FRAME_BYTES.toString()) &&
                    fixture.storage.writeAttempts == 0 &&
                    fixture.storage.usedBytes() == 0L
            )
        }
    }

    println("RESULT-2B passed=$passed failed=$failed total=${passed + failed}")
    exitProcess(if (failed == 0) 0 else 1)
}
