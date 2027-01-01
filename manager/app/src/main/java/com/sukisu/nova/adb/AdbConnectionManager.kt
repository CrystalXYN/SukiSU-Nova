// ADB wireless / TCP transport for the temporary-root page.
// Ported/adapted from Stellar (MPL-2.0); see LICENSES/Stellar-MPL-2.0.txt.
package com.sukisu.nova.adb

import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLException

private const val TAG = "AdbConnectionManager"

object AdbConnectionManager {
    enum class Transport { NONE, WIRELESS, TCP }

    data class State(
        val transport: Transport = Transport.NONE,
        val host: String = "127.0.0.1",
        val port: Int = 0,
    ) {
        val connected: Boolean get() = transport != Transport.NONE && port > 0
    }

    private const val PREFS = "temp_root_adb_connection"
    private const val KEY_PREFS = "temp_root_adb_key"
    private const val KEY_TRANSPORT = "transport"
    private const val KEY_HOST = "host"
    private const val KEY_PORT = "port"
    private const val KEY_STORE_KEY = "adbkey"
    private const val WRITE_CHUNK_RAW = 1536
    private const val MARKER = "__SUKISU_OK__"

    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var cachedKey: AdbKey? = null

    var state by mutableStateOf(State())
        private set

    fun refresh(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val transport = runCatching {
            Transport.valueOf(prefs.getString(KEY_TRANSPORT, Transport.NONE.name) ?: Transport.NONE.name)
        }.getOrDefault(Transport.NONE)
        val host = prefs.getString(KEY_HOST, "127.0.0.1") ?: "127.0.0.1"
        val port = prefs.getInt(KEY_PORT, 0)
        val next = if (transport != Transport.NONE && port in 1..65535) {
            State(transport, host, port)
        } else {
            State()
        }
        updateState(next)
    }

    fun adbKey(context: Context): AdbKey {
        cachedKey?.let { return it }
        synchronized(this) {
            cachedKey?.let { return it }
            val app = context.applicationContext
            val store = object : AdbKeyStore {
                private val prefs = app.getSharedPreferences(KEY_PREFS, Context.MODE_PRIVATE)
                override fun put(bytes: ByteArray) {
                    prefs.edit().putString(KEY_STORE_KEY, Base64.encodeToString(bytes, Base64.NO_WRAP)).apply()
                }
                override fun get(): ByteArray? {
                    val value = prefs.getString(KEY_STORE_KEY, null) ?: return null
                    return runCatching { Base64.decode(value, Base64.NO_WRAP) }.getOrNull()
                }
            }
            return AdbKey(store, "SukiSU-Nova").also { cachedKey = it }
        }
    }

    fun connectTcp(
        context: Context,
        hostInput: String,
        port: Int,
        onStatus: (String) -> Unit,
    ): Result<Unit> {
        val host = hostInput.trim().ifBlank { "127.0.0.1" }
        if (port !in 1..65535) return Result.failure(AdbException("端口无效：$port"))
        return connectAndVerify(
            context = context,
            transport = Transport.TCP,
            host = host,
            port = port,
            timeoutMs = 30_000L,
            refusedRetryMs = 1_500L,
            onStatus = onStatus,
        )
    }

    fun connectWireless(
        context: Context,
        port: Int,
        onStatus: (String) -> Unit,
    ): Result<Unit> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return Result.failure(AdbException("无线调试需要 Android 11 及以上"))
        }
        if (port !in 1..65535) return Result.failure(AdbException("端口无效：$port"))
        return connectAndVerify(
            context = context,
            transport = Transport.WIRELESS,
            host = "127.0.0.1",
            port = port,
            timeoutMs = 20_000L,
            refusedRetryMs = 12_000L,
            onStatus = onStatus,
        )
    }

    private fun connectAndVerify(
        context: Context,
        transport: Transport,
        host: String,
        port: Int,
        timeoutMs: Long,
        refusedRetryMs: Long,
        onStatus: (String) -> Unit,
    ): Result<Unit> {
        val app = context.applicationContext
        val key = adbKey(app)
        val start = SystemClock.elapsedRealtime()
        var lastError: Exception? = null
        var attempt = 0
        var toldAuth = false

        while (true) {
            attempt++
            onStatus("正在连接 $host:$port（第 $attempt 次）…")
            try {
                AdbClient(host, port, key).use { client ->
                    client.connect()
                    val uidOut = client.shellCapture("id -u").trim()
                    val uid = uidOut.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }.orEmpty()
                    if (uid != "2000") {
                        return Result.failure(
                            AdbException(
                                when (uid) {
                                    "0" -> "adbd 当前以 root(uid=0) 运行；98260 需要 shell(uid=2000) 通道"
                                    "" -> "无法读取 ADB shell uid（输出为空）"
                                    else -> "ADB shell uid=$uid；98260 需要 uid=2000"
                                },
                            ),
                        )
                    }
                    save(app, transport, host, port)
                    updateState(State(transport, host, port))
                    onStatus("已连接 $host:$port（shell uid=2000）")
                    return Result.success(Unit)
                }
            } catch (e: Exception) {
                lastError = e
                Log.d(TAG, "ADB connect $host:$port attempt $attempt failed: ${e.javaClass.simpleName}: ${e.message}")

                if (e is AdbException && e !is AdbAuthPendingException) {
                    return Result.failure(e)
                }
                if (e is AdbInvalidPairingCodeException) {
                    return Result.failure(e)
                }
                // TLS handshake failures on a wireless-debugging connect port
                // mean the key is not trusted yet; retrying alone won't help.
                if (e is SSLException) {
                    return Result.failure(
                        AdbException(
                            "无线调试 TLS 握手失败：请确认已用当前设备完成配对，并在无线调试中保持开启（${e.message ?: "SSL error"}）",
                        ),
                    )
                }

                val now = SystemClock.elapsedRealtime()
                val elapsed = now - start
                val isRefused = e is ConnectException
                val isAuthPending = e is AdbAuthPendingException ||
                    e is EOFException ||
                    e is SocketTimeoutException ||
                    (e is IOException && !isRefused)
                if (isRefused && elapsed >= refusedRetryMs) {
                    val hint = if (transport == Transport.TCP) {
                        "连接被拒绝：请确认 adbd 已在 TCP 监听（可先在已有 adb 中执行 adb tcpip 5555），端口 $port 可访问"
                    } else {
                        "连接被拒绝：无线调试连接端口 $port 未就绪，请重新搜索后重试"
                    }
                    return Result.failure(AdbException(hint))
                }
                if (!isRefused && !isAuthPending && e is AdbException) {
                    return Result.failure(e)
                }
                if (elapsed >= timeoutMs) {
                    val base = lastError?.message ?: lastError?.javaClass?.simpleName ?: "未知错误"
                    val hint = if (transport == Transport.TCP) {
                        "等待 ADB 授权超时：请查看手机上的“允许 USB 调试”弹窗后重试（$base）"
                    } else {
                        "连接无线调试端口超时：请确认无线调试仍开启后重试（$base）"
                    }
                    return Result.failure(AdbException(hint))
                }

                if (isAuthPending && !toldAuth) {
                    toldAuth = true
                    onStatus("等待手机授权：请查看弹窗并点“允许 USB 调试”…")
                } else if (isRefused) {
                    onStatus("端口尚未就绪，等待重试…")
                } else {
                    onStatus("连接重试中：${e.message ?: e.javaClass.simpleName}")
                }
                Thread.sleep(800L)
            }
        }
    }

    fun disconnect(context: Context) {
        val app = context.applicationContext
        app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
        updateState(State())
    }

    private fun save(context: Context, transport: Transport, host: String, port: Int) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_TRANSPORT, transport.name)
            .putString(KEY_HOST, host)
            .putInt(KEY_PORT, port)
            .apply()
    }

    private fun updateState(next: State) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            state = next
        } else {
            mainHandler.post { state = next }
        }
    }

    /** Runs one shell command over a fresh ADB connection and returns merged output. */
    fun shellCapture(context: Context, command: String): Result<String> {
        val current = state
        if (!current.connected) return Result.failure(AdbException("尚未连接无线调试或 TCP 端口"))
        return runCatching {
            AdbClient(current.host, current.port, adbKey(context)).use { client ->
                client.connect()
                client.shellCapture(command)
            }
        }
    }

    /**
     * Stages a file through the ADB shell. Uses base64 chunks over one ADB
     * connection so the command payload always fits within ADB's
     * A_MAXDATA=4096 limit.
     */
    fun writeFile(
        context: Context,
        path: String,
        bytes: ByteArray,
        mode: String = "644",
        onStatus: (String) -> Unit = {},
    ): Result<Unit> {
        val current = state
        if (!current.connected) return Result.failure(AdbException("尚未连接无线调试或 TCP 端口"))
        val dir = path.substringBeforeLast('/', "")
        val quotedPath = shellQuote(path)
        return try {
            AdbClient(current.host, current.port, adbKey(context)).use { client ->
                client.connect()
                val setup = client.shellCapture(
                    if (dir.isNotEmpty()) {
                        "mkdir -p ${shellQuote(dir)} && rm -f $quotedPath && echo $MARKER"
                    } else {
                        "rm -f $quotedPath && echo $MARKER"
                    },
                )
                if (!setup.contains(MARKER)) {
                    return Result.failure(AdbException("创建远程文件失败：${setup.trim().take(200)}"))
                }
                var offset = 0
                while (offset < bytes.size) {
                    val end = minOf(offset + WRITE_CHUNK_RAW, bytes.size)
                    val b64 = Base64.encodeToString(bytes.copyOfRange(offset, end), Base64.NO_WRAP)
                    val out = client.shellCapture("printf '%s' '$b64' | base64 -d >> $quotedPath && echo $MARKER")
                    if (!out.contains(MARKER)) {
                        return Result.failure(
                            AdbException("写入第 ${offset / WRITE_CHUNK_RAW + 1} 块失败：${out.trim().take(200)}"),
                        )
                    }
                    offset = end
                    if (bytes.size > WRITE_CHUNK_RAW) {
                        onStatus("正在传输 ${offset * 100 / bytes.size}%")
                    }
                }
                val finish = client.shellCapture(
                    "chmod $mode $quotedPath && test -s $quotedPath && echo $MARKER",
                )
                if (!finish.contains(MARKER)) {
                    return Result.failure(AdbException("校验远程文件失败：${finish.trim().take(200)}"))
                }
            }
            Result.success(Unit)
        } catch (e: Exception) {
            Result.failure(AdbException("ADB 写入失败：${e.message ?: e.javaClass.simpleName}"))
        }
    }

    private fun shellQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    /**
     * Opens a cancellable shell stream using the currently selected ADB
     * connection. Call [AdbShellSession.execute] on a background thread.
     */
    fun openShell(
        context: Context,
        command: String,
        onChunk: (ByteArray) -> Unit,
        onEnd: () -> Unit = {},
    ): AdbShellSession? {
        val current = state
        if (!current.connected) return null
        return AdbShellSession(
            host = current.host,
            port = current.port,
            key = adbKey(context),
            command = command,
            onChunk = onChunk,
            onEnd = onEnd,
        )
    }

    class AdbShellSession internal constructor(
        private val host: String,
        private val port: Int,
        private val key: AdbKey,
        private val command: String,
        private val onChunk: (ByteArray) -> Unit,
        private val onEnd: () -> Unit,
    ) {
        @Volatile
        private var client: AdbClient? = null

        @Volatile
        private var cancelled = false

        /** Returns true when the stream ran to EOF normally. */
        fun execute(): Boolean {
            val c = AdbClient(host, port, key)
            client = c
            if (cancelled) {
                runCatching { c.close() }
                return false
            }
            var ok = false
            try {
                c.connect()
                c.shellCommand(command) { bytes ->
                    if (!cancelled) onChunk(bytes)
                }
                ok = true
            } catch (_: Exception) {
            } finally {
                client = null
                runCatching { c.close() }
                if (!cancelled) runCatching { onEnd() }
            }
            return ok
        }

        fun cancel() {
            cancelled = true
            runCatching { client?.close() }
        }
    }

    /** Collects UTF-8 lines from raw ADB shell chunks. */
    class ByteLineDecoder(
        private val onLine: (String) -> Unit,
    ) {
        private val pending = ByteArrayOutputStream()

        fun feed(data: ByteArray) {
            for (b in data) {
                if (b == '\n'.code.toByte()) {
                    emitPending()
                } else {
                    pending.write(b.toInt())
                }
            }
        }

        fun flush() {
            if (pending.size() > 0) emitPending()
        }

        private fun emitPending() {
            var bytes = pending.toByteArray()
            pending.reset()
            if (bytes.isNotEmpty() && bytes.last() == '\r'.code.toByte()) {
                bytes = bytes.copyOfRange(0, bytes.size - 1)
            }
            onLine(String(bytes, Charsets.UTF_8))
        }
    }
}
