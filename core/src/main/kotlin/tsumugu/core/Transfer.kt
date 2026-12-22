package tsumugu.core

import java.io.BufferedReader
import java.io.Closeable
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path

object TransferFormat {
    const val RESPONSE_FORMAT = "tsumugu-transfer-response"
    const val VERSION = 1
    const val MAX_FRAME_BYTES = 64 * 1024 * 1024

    const val STATUS_STORED = "stored"
    const val STATUS_ALREADY_STORED = "already_stored"
    const val STATUS_REJECTED = "rejected"
    const val STATUS_ACCEPTED = "accepted"
    const val STATUS_REFUSED = "refused"

    const val REASON_INVALID_FRAME = "invalid_frame"
    const val REASON_FRAME_TOO_LARGE = "frame_too_large"
    const val REASON_INVALID_FORMAT = "invalid_format"
    const val REASON_REFUSED = "refused"
    const val REASON_NOT_STORED = "not_stored"
    const val REASON_CHECKSUM_MISMATCH = "checksum_mismatch"
    const val REASON_STORED_PACKAGE_INVALID = "stored_package_invalid"
    const val REASON_IO_ERROR = "io_error"
}

data class TransferResponse(
    val status: String,
    val reason: String?,
    val message: String
) {
    fun toJson(): String {
        val obj = linkedMapOf<String, Any?>(
            "format" to TransferFormat.RESPONSE_FORMAT,
            "version" to TransferFormat.VERSION,
            "status" to status
        )
        if (reason != null) obj["reason"] = reason
        obj["message"] = message
        return Json.stringify(obj)
    }

    companion object {
        fun fromJson(text: String): TransferResponse {
            val root = try {
                Json.parseObject(text)
            } catch (e: JsonException) {
                throw IOException("invalid transfer response JSON (${e.message}): $text", e)
            }
            if (root["format"] != TransferFormat.RESPONSE_FORMAT) {
                throw IOException("invalid transfer response format: ${root["format"]}")
            }
            if (root["version"] != TransferFormat.VERSION.toLong()) {
                throw IOException("unsupported transfer response version: ${root["version"]}")
            }
            val status = root["status"] as? String
                ?: throw IOException("transfer response is missing string field 'status'")
            val reason = root["reason"] as? String
            val message = root["message"] as? String
                ?: throw IOException("transfer response is missing string field 'message'")
            return TransferResponse(status, reason, message)
        }

        fun rejected(reason: String, message: String): TransferResponse =
            TransferResponse(TransferFormat.STATUS_REJECTED, reason, message)

        fun refused(reason: String, message: String): TransferResponse =
            TransferResponse(TransferFormat.STATUS_REFUSED, reason, message)
    }
}

interface DeletableDepositStorage : DepositStorage {
    fun delete(key: String): Boolean
}

class TransferDirectoryStorage(private val directory: Path) : DeletableDepositStorage {
    private val delegate = DirectoryDepositStorage(directory)

    override fun read(key: String): String? = delegate.read(key)

    override fun writeIfAbsent(key: String, contents: String): Boolean =
        delegate.writeIfAbsent(key, contents)

    override fun usedBytes(): Long = delegate.usedBytes()

    override fun delete(key: String): Boolean {
        if (!SAFE_KEY.matches(key)) throw IOException("unsafe deposit storage key")
        return Files.deleteIfExists(directory.resolve(key).normalize())
    }

    companion object {
        private val SAFE_KEY = Regex("[A-Za-z0-9][A-Za-z0-9._-]*")
    }
}

object TransferClient {
    fun sendPackage(host: String, port: Int, packageJson: String): TransferResponse =
        sendFrame(host, port, packageJson)

    fun sendDeleteRequest(host: String, port: Int, request: DepositDeleteRequest): TransferResponse =
        sendFrame(host, port, request.toJson())

    fun sendFrame(host: String, port: Int, json: String): TransferResponse {
        val payload = json.toByteArray(Charsets.UTF_8)
        if (payload.size > TransferFormat.MAX_FRAME_BYTES) {
            throw IllegalArgumentException(
                "frame is ${payload.size} byte(s), above the ${TransferFormat.MAX_FRAME_BYTES}-byte limit"
            )
        }
        Socket(host, port).use { socket ->
            val output = DataOutputStream(socket.getOutputStream())
            output.writeInt(payload.size)
            output.write(payload)
            output.flush()
            val line = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8)).readLine()
                ?: throw EOFException("connection closed before a transfer response line")
            return TransferResponse.fromJson(line)
        }
    }
}

class TransferServer(
    storage: DeletableDepositStorage,
    private val confirmationCode: String,
    private val declaredCapacityBytes: Long,
    private val deleteConfirmation: (DepositDeleteRequest) -> Boolean,
    bindHost: String,
    port: Int = 0
) : Closeable {
    private val storage: DeletableDepositStorage = storage
    private val receiver = DepositReceiver(storage)
    private val operationLock = Any()
    private val serverSocket = ServerSocket(port, 50, InetAddress.getByName(bindHost))
    @Volatile private var closed = false

    val port: Int get() = serverSocket.localPort
    val host: String get() = serverSocket.inetAddress.hostAddress

    private val acceptThread = Thread {
        acceptLoop()
    }.apply {
        isDaemon = true
        name = "tsumugu-transfer-accept"
        start()
    }

    override fun close() {
        if (!closed) {
            closed = true
            serverSocket.close()
        }
        acceptThread.join(1000)
    }

    private fun acceptLoop() {
        while (!closed) {
            try {
                val socket = serverSocket.accept()
                Thread {
                    handleConnection(socket)
                }.apply {
                    isDaemon = true
                    name = "tsumugu-transfer-connection"
                    start()
                }
            } catch (e: IOException) {
                if (!closed) return
            }
        }
    }

    private fun handleConnection(socket: Socket) {
        socket.use {
            val response = try {
                dispatch(readFrame(socket.getInputStream()))
            } catch (e: FrameRejection) {
                TransferResponse.rejected(e.wireReason, e.message ?: "transfer frame rejected")
            } catch (e: IOException) {
                TransferResponse.rejected(TransferFormat.REASON_IO_ERROR, e.message ?: "transfer I/O error")
            }
            try {
                socket.getOutputStream().write((response.toJson() + "\n").toByteArray(Charsets.UTF_8))
                socket.getOutputStream().flush()
            } catch (e: IOException) {
                return
            }
        }
    }

    private fun readFrame(input: InputStream): String {
        val lengthBytes = readExact(input, 4)
        if (lengthBytes.size < 4) {
            throw FrameRejection(TransferFormat.REASON_INVALID_FRAME, "incomplete frame length")
        }
        val length = ByteBuffer.wrap(lengthBytes).int.toLong() and 0xFFFFFFFFL
        if (length == 0L) {
            throw FrameRejection(TransferFormat.REASON_INVALID_FRAME, "frame length must be positive, got $length")
        }
        if (length > TransferFormat.MAX_FRAME_BYTES) {
            throw FrameRejection(
                TransferFormat.REASON_FRAME_TOO_LARGE,
                "frame length $length exceeds the ${TransferFormat.MAX_FRAME_BYTES}-byte limit"
            )
        }
        val lengthInt = length.toInt()
        val payload = readExact(input, lengthInt)
        if (payload.size < lengthInt) {
            throw FrameRejection(
                TransferFormat.REASON_INVALID_FRAME,
                "incomplete frame body: ${payload.size} of $lengthInt byte(s)"
            )
        }
        return String(payload, Charsets.UTF_8)
    }

    private fun readExact(input: InputStream, length: Int): ByteArray {
        val buffer = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val count = input.read(buffer, offset, length - offset)
            if (count < 0) break
            offset += count
        }
        return if (offset == length) buffer else buffer.copyOf(offset)
    }

    private fun dispatch(text: String): TransferResponse {
        val format = try {
            Json.parseObject(text)["format"] as? String
        } catch (e: JsonException) {
            null
        }
        return when (format) {
            DepositFormat.PACKAGE_FORMAT -> receivePackage(text)
            DepositFormat.DELETE_REQUEST_FORMAT -> deletePackage(text)
            else -> TransferResponse.rejected(
                TransferFormat.REASON_INVALID_FORMAT,
                "request is not a recognized versioned Tsumugu JSON document"
            )
        }
    }

    private fun receivePackage(text: String): TransferResponse = synchronized(operationLock) {
        val receipt = receiver.receive(text, confirmationCode, declaredCapacityBytes)
        TransferResponse(
            status = receipt.status.name.lowercase(),
            reason = receipt.rejectionReason?.name?.lowercase(),
            message = receipt.message
        )
    }

    private fun deletePackage(text: String): TransferResponse = synchronized(operationLock) {
        val request = try {
            DepositDeleteRequest.fromJson(text)
        } catch (e: DepositException) {
            return@synchronized TransferResponse.rejected(
                e.reason.name.lowercase(), e.message ?: "deletion request rejected"
            )
        }
        if (!deleteConfirmation(request)) {
            return@synchronized TransferResponse.refused(
                TransferFormat.REASON_REFUSED,
                "the receiver refused the deletion request; the package is retained"
            )
        }
        executeDelete(request)
    }

    private fun executeDelete(request: DepositDeleteRequest): TransferResponse {
        val key = storageKey(request.setHex, request.index)
        return try {
            val stored = storage.read(key)
            if (stored == null) {
                TransferResponse.refused(
                    TransferFormat.REASON_NOT_STORED,
                    "the requested package is not stored here"
                )
            } else {
                val pkg = try {
                    DepositPackage.fromJson(stored)
                } catch (e: DepositException) {
                    null
                }
                when {
                    pkg == null -> TransferResponse.refused(
                        TransferFormat.REASON_STORED_PACKAGE_INVALID,
                        "the stored package no longer validates; it is retained"
                    )
                    !DepositFormat.fixedTimeEquals(pkg.checksum, request.packageChecksum) ->
                        TransferResponse.refused(
                            TransferFormat.REASON_CHECKSUM_MISMATCH,
                            "the deletion request checksum does not match the stored package"
                        )
                    storage.delete(key) -> TransferResponse(
                        TransferFormat.STATUS_ACCEPTED,
                        null,
                        "the stored package was deleted"
                    )
                    else -> TransferResponse.refused(
                        TransferFormat.REASON_NOT_STORED,
                        "the requested package disappeared before deletion"
                    )
                }
            }
        } catch (e: IOException) {
            TransferResponse.refused(
                TransferFormat.REASON_IO_ERROR,
                e.message ?: "storage I/O error during deletion"
            )
        }
    }

    private class FrameRejection(val wireReason: String, message: String) : Exception(message)

    companion object {
        fun storageKey(setHex: String, index: Int): String = "$setHex-$index.tsumugu-package.json"
    }
}
