// Ported from Stellar's ADB client (MPL-2.0).
// See LICENSES/Stellar-MPL-2.0.txt in this repository.
package com.sukisu.nova.adb

import android.util.Log
import com.sukisu.nova.adb.AdbProtocol.ADB_AUTH_RSAPUBLICKEY
import com.sukisu.nova.adb.AdbProtocol.ADB_AUTH_SIGNATURE
import com.sukisu.nova.adb.AdbProtocol.ADB_AUTH_TOKEN
import com.sukisu.nova.adb.AdbProtocol.A_AUTH
import com.sukisu.nova.adb.AdbProtocol.A_CLSE
import com.sukisu.nova.adb.AdbProtocol.A_CNXN
import com.sukisu.nova.adb.AdbProtocol.A_MAXDATA
import com.sukisu.nova.adb.AdbProtocol.A_OKAY
import com.sukisu.nova.adb.AdbProtocol.A_OPEN
import com.sukisu.nova.adb.AdbProtocol.A_STLS
import com.sukisu.nova.adb.AdbProtocol.A_STLS_VERSION
import com.sukisu.nova.adb.AdbProtocol.A_VERSION
import com.sukisu.nova.adb.AdbProtocol.A_WRTE
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.net.ssl.SSLSocket

private const val TAG = "AdbClient"
private const val CONNECT_TIMEOUT_MILLIS = 4_000
private const val AUTH_TIMEOUT_MILLIS = 6_000
private const val MAX_PAYLOAD = 1024 * 1024

class AdbClient(
    private val host: String,
    private val port: Int,
    private val key: AdbKey,
) : Closeable {

    private var socket: Socket? = null
    private var plainInputStream: DataInputStream? = null
    private var plainOutputStream: DataOutputStream? = null

    private var nextLocalId = 1

    private var useTls = false
    private var tlsSocket: SSLSocket? = null
    private var tlsInputStream: DataInputStream? = null
    private var tlsOutputStream: DataOutputStream? = null

    @Volatile
    private var closed = false

    private val inputStream: DataInputStream
        get() = (if (useTls) tlsInputStream else plainInputStream)
            ?: throw IOException("ADB socket is not connected")

    private val outputStream: DataOutputStream
        get() = (if (useTls) tlsOutputStream else plainOutputStream)
            ?: throw IOException("ADB socket is not connected")

    fun connect() {
        if (closed) throw IOException("ADB client already closed")
        val raw = Socket()
        socket = raw
        raw.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MILLIS)
        raw.tcpNoDelay = true
        raw.soTimeout = AUTH_TIMEOUT_MILLIS
        plainInputStream = DataInputStream(raw.getInputStream())
        plainOutputStream = DataOutputStream(raw.getOutputStream())

        write(A_CNXN, A_VERSION, A_MAXDATA, "host::")

        var message = read()
        if (message.command == A_STLS) {
            if (!BuildUtils.atLeast29) {
                error("Android 9 之前不支持 TLS ADB 连接")
            }
            write(A_STLS, A_STLS_VERSION, 0)

            val ssl = key.sslContext.socketFactory.createSocket(raw, host, port, true) as SSLSocket
            tlsSocket = ssl
            ssl.soTimeout = AUTH_TIMEOUT_MILLIS
            ssl.startHandshake()
            tlsInputStream = DataInputStream(ssl.inputStream)
            tlsOutputStream = DataOutputStream(ssl.outputStream)
            useTls = true
            Log.d(TAG, "ADB TLS handshake ok")

            message = read()
        }

        var authRounds = 0
        while (message.command == A_AUTH) {
            if (authRounds++ >= 2) {
                throw AdbAuthPendingException("ADB 认证未完成，请在设备上允许调试授权")
            }
            if (message.arg0 != ADB_AUTH_TOKEN) {
                throw AdbException(IllegalStateException("A_AUTH without token"))
            }
            // First try the signature for an already-authorized key.
            write(A_AUTH, ADB_AUTH_SIGNATURE, 0, key.sign(message.data))
            message = read()
            if (message.command != A_AUTH) break
            if (message.arg0 != ADB_AUTH_TOKEN) {
                throw AdbAuthPendingException("ADB 授权待确认")
            }
            // Device did not know the key: send the public key; adbd will ask
            // the user to approve it, and the next reconnect can use it.
            write(A_AUTH, ADB_AUTH_RSAPUBLICKEY, 0, key.adbPublicKey)
            message = read()
        }

        if (message.command != A_CNXN) {
            throw AdbAuthPendingException(
                "ADB 握手失败：command=0x${Integer.toHexString(message.command)}",
            )
        }

        raw.soTimeout = 0
        tlsSocket?.soTimeout = 0
    }

    fun shellCommand(command: String, listener: ((ByteArray) -> Unit)?) {
        val localId = nextLocalId++
        write(A_OPEN, localId, 0, "shell:$command")

        var message = read()
        when (message.command) {
            A_OKAY -> {
                while (true) {
                    message = read()
                    val remoteId = message.arg0
                    if (message.command == A_WRTE) {
                        if (message.data_length > 0) {
                            message.data?.let { listener?.invoke(it) }
                        }
                        write(A_OKAY, localId, remoteId)
                    } else if (message.command == A_CLSE) {
                        write(A_CLSE, localId, remoteId)
                        break
                    } else {
                        error("ADB shell 收到意外消息: 0x${Integer.toHexString(message.command)}")
                    }
                }
            }
            A_CLSE -> {
                val remoteId = message.arg0
                write(A_CLSE, localId, remoteId)
            }
            else -> {
                error("ADB 无法打开 shell: 0x${Integer.toHexString(message.command)}")
            }
        }
    }

    /** Runs a shell command and returns all merged stdout/stderr bytes as UTF-8. */
    fun shellCapture(command: String): String {
        val out = ByteArrayOutputStream()
        shellCommand(command) { out.write(it) }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun write(command: Int, arg0: Int, arg1: Int, data: ByteArray? = null) =
        write(AdbMessage(command, arg0, arg1, data))

    private fun write(command: Int, arg0: Int, arg1: Int, data: String) =
        write(AdbMessage(command, arg0, arg1, data))

    private fun write(message: AdbMessage) {
        if (closed) throw IOException("ADB client closed")
        outputStream.write(message.toByteArray())
        outputStream.flush()
    }

    private fun read(): AdbMessage {
        val header = ByteArray(AdbMessage.HEADER_LENGTH)
        inputStream.readFully(header, 0, header.size)

        val buffer = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        val command = buffer.int
        val arg0 = buffer.int
        val arg1 = buffer.int
        val dataLength = buffer.int
        val checksum = buffer.int
        val magic = buffer.int

        if (dataLength < 0 || dataLength > MAX_PAYLOAD) {
            throw IOException("Invalid ADB payload length: $dataLength")
        }
        val data = if (dataLength > 0) {
            ByteArray(dataLength).also { inputStream.readFully(it, 0, dataLength) }
        } else {
            ByteArray(0)
        }
        val message = AdbMessage(command, arg0, arg1, dataLength, checksum, magic, data)
        message.validateOrThrow()
        return message
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching { plainInputStream?.close() }
        runCatching { plainOutputStream?.close() }
        runCatching { tlsInputStream?.close() }
        runCatching { tlsOutputStream?.close() }
        runCatching { tlsSocket?.close() }
        runCatching { socket?.close() }
    }
}
