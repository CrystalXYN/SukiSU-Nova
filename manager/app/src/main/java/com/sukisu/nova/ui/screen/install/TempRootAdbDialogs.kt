package com.sukisu.nova.ui.screen.install

import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sukisu.nova.R
import com.sukisu.nova.adb.AdbConnectionManager
import com.sukisu.nova.adb.AdbMdns
import com.sukisu.nova.adb.AdbPairingClient
import com.sukisu.nova.adb.LocalNetwork
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class TempRootAdbDialogType { WIRELESS, TCP }

@Composable
fun TempRootAdbDialog(type: TempRootAdbDialogType?, onDismiss: () -> Unit) {
    when (type) {
        TempRootAdbDialogType.WIRELESS -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                WirelessAdbDialog(onDismiss)
            } else {
                SimpleInfoDialog(
                    title = stringResource(R.string.temp_root_adb_wireless_title),
                    message = stringResource(R.string.temp_root_adb_unsupported),
                    onDismiss = onDismiss,
                )
            }
        }
        TempRootAdbDialogType.TCP -> TcpAdbDialog(onDismiss)
        null -> Unit
    }
}

@Composable
private fun SimpleInfoDialog(title: String, message: String, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(message) },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.temp_root_adb_close))
            }
        },
    )
}

@RequiresApi(Build.VERSION_CODES.R)
@Composable
private fun WirelessAdbDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val mainHandler = remember { Handler(Looper.getMainLooper()) }

    var status by remember { mutableStateOf("") }
    var pairingPort by remember { mutableStateOf("") }
    var pairingCode by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var connected by remember { mutableStateOf(false) }
    var pairingMdns by remember { mutableStateOf<AdbMdns?>(null) }
    var connectMdns by remember { mutableStateOf<AdbMdns?>(null) }

    fun setStatus(message: String) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            status = message
        } else {
            mainHandler.post { status = message }
        }
    }

    fun stopDiscovery() {
        pairingMdns?.destroy()
        pairingMdns = null
        connectMdns?.destroy()
        connectMdns = null
    }

    fun connectWirelessNow(port: Int) {
        if (busy || connected) return
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                AdbConnectionManager.connectWireless(context, port) { setStatus(it) }
            }
            busy = false
            result.onSuccess {
                connected = true
                status = context.getString(
                    R.string.temp_root_adb_connected_to,
                    "127.0.0.1:$port",
                )
            }.onFailure {
                status = it.message ?: "连接失败"
            }
        }
    }

    fun startConnectDiscovery() {
        connectMdns?.destroy()
        connectMdns = AdbMdns(
            context = context,
            serviceType = AdbMdns.TLS_CONNECT,
            onPort = { port ->
                if (port > 0) {
                    connectMdns?.stop()
                    connectWirelessNow(port)
                }
            },
            onMaxRefresh = {
                busy = false
                setStatus("未发现无线调试连接端口，请确认无线调试仍开启后点“重新搜索”")
            },
            onPermissionRequired = {
                setStatus(context.getString(R.string.temp_root_adb_local_network_denied))
            },
        ).also {
            it.start()
            setStatus(context.getString(R.string.temp_root_adb_searching_connect))
        }
    }

    fun startPairingDiscovery() {
        pairingMdns?.destroy()
        pairingMdns = AdbMdns(
            context = context,
            serviceType = AdbMdns.TLS_PAIRING,
            onPort = { port ->
                if (port > 0) {
                    pairingPort = port.toString()
                    setStatus("已发现配对端口 $port，请输入手机显示的 6 位配对码")
                }
            },
            onMaxRefresh = {
                setStatus("未发现无线调试配对服务，可手动填写无线调试页面显示的端口")
            },
            onPermissionRequired = {
                setStatus(context.getString(R.string.temp_root_adb_local_network_denied))
            },
        ).also {
            it.start()
            setStatus(context.getString(R.string.temp_root_adb_searching_pairing))
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            startPairingDiscovery()
        } else {
            setStatus(context.getString(R.string.temp_root_adb_local_network_denied))
        }
    }

    fun beginSearch() {
        stopDiscovery()
        if (LocalNetwork.hasAccess(context)) {
            startPairingDiscovery()
        } else if (LocalNetwork.isRequired()) {
            permissionLauncher.launch(LocalNetwork.PERMISSION)
        } else {
            startPairingDiscovery()
        }
    }

    fun startPairing() {
        val port = pairingPort.trim().toIntOrNull()
        if (port == null || port !in 1..65535) {
            status = context.getString(R.string.temp_root_adb_invalid_port)
            return
        }
        val code = pairingCode.trim()
        if (code.length != 6 || code.any { !it.isDigit() }) {
            status = context.getString(R.string.temp_root_adb_invalid_code)
            return
        }
        if (busy) return
        busy = true
        status = context.getString(R.string.temp_root_adb_pairing_starting)
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val key = AdbConnectionManager.adbKey(context)
                    AdbPairingClient("127.0.0.1", port, code, key).use { client ->
                        if (!client.start()) {
                            error("配对失败：配对码错误或配对端口已失效")
                        }
                    }
                }
            }
            if (result.isSuccess) {
                status = context.getString(R.string.temp_root_adb_paired)
                busy = false
                startConnectDiscovery()
            } else {
                busy = false
                status = result.exceptionOrNull()?.message ?: "配对失败"
            }
        }
    }

    DisposableEffect(Unit) {
        beginSearch()
        onDispose {
            stopDiscovery()
            mainHandler.removeCallbacksAndMessages(null)
        }
    }

    LaunchedEffect(connected) {
        if (connected) {
            delay(1_000)
            stopDiscovery()
            onDismiss()
        }
    }

    AlertDialog(
        onDismissRequest = {
            if (!busy) {
                stopDiscovery()
                onDismiss()
            }
        },
        title = { Text(stringResource(R.string.temp_root_adb_wireless_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = stringResource(R.string.temp_root_adb_wireless_hint),
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = pairingPort,
                    onValueChange = { pairingPort = it.filter(Char::isDigit).take(5) },
                    label = { Text(stringResource(R.string.temp_root_adb_pairing_port)) },
                    enabled = !busy && !connected,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = pairingCode,
                    onValueChange = { pairingCode = it.filter(Char::isDigit).take(6) },
                    label = { Text(stringResource(R.string.temp_root_adb_pairing_code)) },
                    enabled = !busy && !connected,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (status.isNotBlank()) {
                    Text(
                        text = status,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (connected) MaterialTheme.colorScheme.primary
                        else MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 6,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (AdbConnectionManager.state.transport == AdbConnectionManager.Transport.WIRELESS) {
                    TextButton(
                        onClick = {
                            AdbConnectionManager.disconnect(context)
                            connected = false
                            status = "已断开"
                        },
                        enabled = !busy,
                    ) {
                        Text(stringResource(R.string.temp_root_adb_disconnect))
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { startPairing() }, enabled = !busy && !connected) {
                Text(stringResource(R.string.temp_root_adb_pair_and_connect))
            }
        },
        dismissButton = {
            Row {
                TextButton(onClick = { beginSearch() }, enabled = !busy && !connected) {
                    Text(stringResource(R.string.temp_root_adb_research))
                }
                TextButton(
                    onClick = {
                        stopDiscovery()
                        onDismiss()
                    },
                ) {
                    Text(
                        stringResource(
                            if (connected) R.string.temp_root_adb_close
                            else R.string.temp_root_adb_cancel,
                        ),
                    )
                }
            }
        },
    )
}

@Composable
private fun TcpAdbDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val initial = AdbConnectionManager.state

    var host by remember {
        mutableStateOf(if (initial.transport == AdbConnectionManager.Transport.TCP) initial.host else "127.0.0.1")
    }
    var port by remember {
        mutableStateOf(
            (if (initial.transport == AdbConnectionManager.Transport.TCP && initial.port > 0) initial.port else 5555).toString(),
        )
    }
    var status by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var connected by remember { mutableStateOf(false) }

    fun setStatus(message: String) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            status = message
        } else {
            mainHandler.post { status = message }
        }
    }

    DisposableEffect(Unit) {
        onDispose { mainHandler.removeCallbacksAndMessages(null) }
    }

    LaunchedEffect(connected) {
        if (connected) {
            delay(1_000)
            onDismiss()
        }
    }

    fun startConnect() {
        val portValue = port.trim().toIntOrNull()
        if (portValue == null || portValue !in 1..65535) {
            status = context.getString(R.string.temp_root_adb_invalid_port)
            return
        }
        if (busy) return
        busy = true
        status = "正在连接 $host:$portValue…"
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                AdbConnectionManager.connectTcp(context, host, portValue) { setStatus(it) }
            }
            busy = false
            result.onSuccess {
                connected = true
                status = context.getString(
                    R.string.temp_root_adb_connected_to,
                    "$host:$portValue",
                )
            }.onFailure {
                status = it.message ?: "连接失败"
            }
        }
    }

    AlertDialog(
        onDismissRequest = {
            if (!busy) onDismiss()
        },
        title = { Text(stringResource(R.string.temp_root_adb_tcp_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = stringResource(R.string.temp_root_adb_tcp_hint),
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it.trim() },
                    label = { Text(stringResource(R.string.temp_root_adb_host)) },
                    enabled = !busy && !connected,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it.filter(Char::isDigit).take(5) },
                    label = { Text(stringResource(R.string.temp_root_adb_port)) },
                    enabled = !busy && !connected,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (status.isNotBlank()) {
                    Text(
                        text = status,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (connected) MaterialTheme.colorScheme.primary
                        else MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 6,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (AdbConnectionManager.state.transport == AdbConnectionManager.Transport.TCP) {
                    TextButton(
                        onClick = {
                            AdbConnectionManager.disconnect(context)
                            connected = false
                            status = "已断开"
                        },
                        enabled = !busy,
                    ) {
                        Text(stringResource(R.string.temp_root_adb_disconnect))
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { startConnect() }, enabled = !busy && !connected) {
                Text(stringResource(R.string.temp_root_adb_connect))
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    if (!busy) onDismiss()
                },
            ) {
                Text(
                    stringResource(
                        if (connected) R.string.temp_root_adb_close
                        else R.string.temp_root_adb_cancel,
                    ),
                )
            }
        },
    )
}
