package com.sukisu.nova.ui.screen.install

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import com.sukisu.nova.adb.AdbConnectionManager
import com.uhidroot.app.shizuku.ShizukuAccess
import com.uhidroot.app.domain.model.ShizukuStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.lsposed.lsprivilege.data.ota.OtaPayloadExtractor
import moe.shizuku.server.IShizukuService
import rikka.shizuku.Shizuku
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicReference

/**
 * Runs the user's own CVE-2026-98260 exploit (cve-2026-98260-crystal).
 *
 * - One `libc98260_<id>.so` executable is built per `devices/<uname -r>/target.h`
 *   table; at runtime we pick the binary whose TARGET_RELEASE exactly matches
 *   `uname -r`.
 * - If the user selects a local `boot.img`, the same repo's
 *   `bootimg_to_profile` C tool parses it into a HOCON profile. We validate that
 *   the profile's release equals the running kernel, push it to the fixed path
 *   `/data/local/tmp/98260/profile.conf`, and the exploit auto-loads it at
 *   startup (no command-line flag).
 * - The exploit itself is always invoked with NO arguments: calibration, UAF,
 *   SELinux/cred takeover and ksud late-load all run automatically.
 * - Execution happens as the shell user through Shizuku; the keeper/worker log
 *   at `/data/local/tmp/98260-logs/98260-run.log` is streamed into FlashScreen.
 */
internal object Cve98260Runner {
    private const val WorkDirName = "cve98260"
    private const val LastRunLogName = "cve98260_last_run.log"

    private const val DeviceWorkDir = "/data/local/tmp/cve98260"
    private const val DeviceExploitPath = "$DeviceWorkDir/98260"
    private const val DeviceProfilePath = "/data/local/tmp/98260/profile.conf"
    private const val DeviceRunLogPath = "/data/local/tmp/98260-logs/98260-run.log"

    private const val PermissionRequestCode = 4821
    private const val DoneTimeoutMs = 30 * 60 * 1000L

    private const val PROFILE_TOOL_ASSET = "libbootimg_to_profile.so"
    private const val CachedProfileName = "cached_profile.conf"

    /** Mirrors CVE98260_PROFILE_0..5 in cpp/cve98260/CMakeLists.txt (same order). */
    private val TARGET_RELEASES = listOf(
        "6.1.134-android14-11-o-g5b336363ebad",
        "6.1.138-android14-11-g6ab8c9a86a33-ab14396278",
        "6.1.157-android14-11-o-gac098c5fe3f2",
        "6.1.157-android14-11-o-gc2dad16af736",
        "6.1.162-android14-11-gddab21e1a7ae-ab16416853",
        "6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k",
    )

    // bootimg_to_profile --strict 必须产出的字段（见其 REQUIRED_IDX）+ page_offset。
    private val REQUIRED_PROFILE_KEYS = listOf(
        "page_offset",
        "timer_link", "cred_link", "selinux_link",
        "user_ns", "root_user", "groups", "ucounts",
        "task_cred", "task_struct_size", "cred_uid", "cred_size", "kitimer_node", "kitimer_size",
    )

    private val DONE_RE = Regex("""\[done\]\s+rc=(-?\d+)""")
    private val RELEASE_RE = Regex("""(?m)^\s*release\s*=\s*"([^"]+)"""")
    private val KEY_RE = Regex("""(?m)^\s*([A-Za-z0-9_]+)\s*=""")

    fun hasBuiltinFor(release: String): Boolean = release in TARGET_RELEASES

    /** True when a previously parsed profile exists for the running kernel. */
    fun hasCachedProfile(context: Context, release: String): Boolean {
        if (release.isBlank()) return false
        return runCatching {
            val file = File(File(context.applicationContext.filesDir, WorkDirName), CachedProfileName)
            if (!file.isFile || file.length() == 0L) return@runCatching false
            validateProfileText(file.readText(StandardCharsets.UTF_8), release) == null
        }.getOrDefault(false)
    }

    private fun validateProfileText(text: String, release: String): String? {
        val parsedRelease = RELEASE_RE.find(text)?.groupValues?.getOrNull(1)?.trim()
        if (parsedRelease.isNullOrEmpty()) return "profile has no release field"
        if (parsedRelease != release) {
            return "profile kernel is $parsedRelease, running kernel is $release"
        }
        val keys = KEY_RE.findAll(text).map { it.groupValues[1] }.toSet()
        val missing = REQUIRED_PROFILE_KEYS.filter { it !in keys }
        if (missing.isNotEmpty()) return "profile is incomplete, missing: ${missing.joinToString()}"
        return null
    }

    private fun loadCachedProfile(
        workDir: File,
        release: String,
        onLog: (String) -> Unit,
    ): ByteArray? {
        val file = File(workDir, CachedProfileName)
        if (!file.isFile || file.length() == 0L) return null
        val text = runCatching { file.readText(StandardCharsets.UTF_8) }.getOrNull()
        if (text == null) {
            onLog("<w> saved offsets unreadable; ignoring\n")
            return null
        }
        val error = validateProfileText(text, release)
        if (error != null) {
            onLog("<w> saved offsets ignored: $error\n")
            return null
        }
        onLog("<k> loaded saved offsets: ${file.absolutePath} (${file.length()} bytes)\n")
        return text.toByteArray(StandardCharsets.UTF_8)
    }

    private fun saveCachedProfile(
        workDir: File,
        bytes: ByteArray,
        onLog: (String) -> Unit,
    ) {
        val out = File(workDir, CachedProfileName)
        val tmp = File(workDir, "$CachedProfileName.tmp")
        runCatching {
            tmp.writeBytes(bytes)
            if (!tmp.renameTo(out)) {
                out.writeBytes(bytes)
                tmp.delete()
            }
            onLog("<k> saved offsets: ${out.absolutePath} (${bytes.size} bytes)\n")
        }.onFailure { error ->
            runCatching { tmp.delete() }
            onLog("<w> failed to save offsets: ${error.message}\n")
        }
    }

    suspend fun run(
        context: Context,
        bootUri: Uri?,
        otaUrl: String,
        xblUri: Uri?,
        uefiUri: Uri?,
        vendorBootUri: Uri?,
        onLog: (String) -> Unit,
    ): Int = withContext(Dispatchers.IO) {
        val appContext = context.applicationContext
        val workDir = File(appContext.filesDir, WorkDirName).apply { mkdirs() }
        val logBuffer = StringBuilder()
        val sink: (String) -> Unit = { line ->
            synchronized(logBuffer) {
                logBuffer.append(line)
                onLog(line)
            }
        }
        var code = 1
        try {
            code = runInternal(appContext, workDir, bootUri, otaUrl.trim(), xblUri, uefiUri, vendorBootUri, sink)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            sink("<-> error: ${e.javaClass.simpleName}: ${e.message}\n")
            code = 1
        } finally {
            runCatching {
                File(workDir, LastRunLogName).writeText(
                    synchronized(logBuffer) { logBuffer.toString() },
                )
            }
        }
        code
    }

    private suspend fun runInternal(
        context: Context,
        workDir: File,
        bootUri: Uri?,
        otaUrl: String,
        xblUri: Uri?,
        uefiUri: Uri?,
        vendorBootUri: Uri?,
        onLog: (String) -> Unit,
    ): Int {
        val release = System.getProperty("os.version", "").trim()
        if (release.isEmpty()) {
            onLog("<-> error: cannot read kernel release\n")
            return 1
        }
        onLog("<k> kernel release: $release\n")

        var profileBytes: ByteArray? = null
        var usingCachedProfile = false
        val hasInput = bootUri != null || otaUrl.isNotEmpty()
        if (!hasInput) {
            loadCachedProfile(workDir, release, onLog)?.let {
                profileBytes = it
                usingCachedProfile = true
            }
        }
        var bootFile: File? = null
        var bootFileIsTempCopy = false
        var fallbackXbl: File? = null
        if (bootUri != null) {
            val copied = File(workDir, "boot_input.img")
            copied.delete()
            val input = context.contentResolver.openInputStream(bootUri)
                ?: throw IOException("cannot open selected boot.img")
            input.use { src -> FileOutputStream(copied).use { dst -> src.copyTo(dst) } }
            onLog("<k> boot.img copied: ${copied.length()} bytes\n")
            bootFile = copied
            bootFileIsTempCopy = true
        } else if (otaUrl.isNotEmpty()) {
            val local = File(otaUrl)
            if (local.isFile) {
                onLog("<k> local boot/OTA image: ${local.absolutePath}\n")
                bootFile = local
            } else {
                onLog("<k> OTA: $otaUrl\n")
                val otaDir = File(workDir, "ota").apply { mkdirs() }
                val extracted = OtaPayloadExtractor.extractPartitions(otaUrl, otaDir, onLog)
                bootFile = extracted.bootFile
                fallbackXbl = extracted.xblConfigFile
                onLog("<k> OTA boot extracted: ${extracted.bootFile.absolutePath}\n")
            }
        }
        try {
            if (bootFile != null) {
                val parsed = parseBootProfile(
                    context, workDir, bootFile, xblUri, uefiUri, vendorBootUri,
                    fallbackXbl, release, onLog,
                ) ?: return 1
                profileBytes = parsed
                saveCachedProfile(workDir, parsed, onLog)
            }
        } finally {
            if (bootFileIsTempCopy) runCatching { bootFile?.delete() }
        }

        val targetId = if (profileBytes != null) {
            TARGET_RELEASES.indexOf(release).let { if (it >= 0) it else 0 }
        } else {
            TARGET_RELEASES.indexOf(release)
        }
        if (profileBytes == null && targetId < 0) {
            onLog("<-> error: no built-in target table for $release\n")
            onLog("<s> select a matching boot.img on the install page (parsed profile overrides the table)\n")
            onLog("<s> bundled: ${TARGET_RELEASES.joinToString()}\n")
            return 1
        }
        if (profileBytes != null) {
            onLog(
                if (usingCachedProfile) "<b> using saved offsets for $release\n"
                else "<b> using runtime profile parsed from boot.img/OTA\n",
            )
        } else {
            onLog("<b> using built-in target table: ${TARGET_RELEASES[targetId]}\n")
        }

        val nativeDir = context.applicationInfo.nativeLibraryDir
        val binary = File(nativeDir, "libc98260_$targetId.so")
        if (!binary.isFile || binary.length() == 0L) {
            onLog("<-> error: bundled executable missing: ${binary.name}\n")
            onLog("<s> rebuild with cve98260 enabled (default) instead of -PksuExploits=none\n")
            return 1
        }

        // Prefer an explicitly connected ADB wireless/TCP transport when the
        // user set one up from the temporary-root section. Otherwise fall back
        // to the existing Shizuku shell channel.
        if (AdbConnectionManager.state.connected) {
            return runViaAdb(context, binary, profileBytes, onLog)
        }

        ShizukuBridge.attach()
        when (ShizukuAccess.status()) {
            ShizukuStatus.NOT_RUNNING -> {
                val uid = ShizukuAccess.serverUid()
                if (uid >= 0 && uid != 2000) {
                    onLog("<s> Shizuku must run as shell (current uid=$uid)\n")
                } else {
                    onLog("<s> Shizuku is not running; start it and grant shell permission\n")
                }
                return 1
            }

            ShizukuStatus.PERMISSION_REQUIRED -> {
                onLog("<s> Shizuku permission is required; approve it and retry\n")
                ShizukuAccess.requestPermission(PermissionRequestCode)
                return 1
            }

            ShizukuStatus.READY, ShizukuStatus.NOT_REQUIRED -> Unit
        }

        val svc = runCatching {
            IShizukuService.Stub.asInterface(Shizuku.getBinder())
        }.getOrNull()
        if (svc == null) {
            onLog("<s> Shizuku binder is unavailable\n")
            return 1
        }

        onLog("<k> staging ${binary.name} (${binary.length()} bytes) -> $DeviceExploitPath\n")
        if (!shellWriteFile(svc, DeviceExploitPath, binary.readBytes())) {
            onLog("<-> error: failed to stage exploit through Shizuku shell\n")
            return 1
        }

        if (profileBytes != null) {
            onLog("<k> staging parsed profile -> $DeviceProfilePath\n")
            if (!shellWriteFile(svc, DeviceProfilePath, profileBytes)) {
                onLog("<-> error: failed to stage profile through Shizuku shell\n")
                return 1
            }
        } else {
            // Never let an old profile override the selected built-in target table.
            runCatching {
                svc.newProcess(
                    arrayOf("/system/bin/sh", "-c", "rm -f $DeviceProfilePath"),
                    null, null,
                )?.waitFor()
            }
            onLog("<k> cleared runtime profile (using built-in table)\n")
        }

        runCatching {
            svc.newProcess(
                arrayOf("/system/bin/sh", "-c", "rm -f $DeviceRunLogPath"),
                null, null,
            )?.waitFor()
        }

        onLog("<b> launching 98260 with no arguments (auto calibration + ksud late-load)\n")
        val exploit = try {
            svc.newProcess(
                arrayOf("/system/bin/sh", "-c", "cd $DeviceWorkDir && $DeviceExploitPath"),
                null, null,
            )
        } catch (e: Exception) {
            onLog("<s> failed to start exploit process: ${e.message}\n")
            null
        }
        if (exploit == null) {
            onLog("<s> Shizuku returned an empty process\n")
            return 1
        }

        val doneRc = AtomicReference<Int?>(null)
        val outPump = Thread({ pump(ParcelFileDescriptor.AutoCloseInputStream(exploit.inputStream), onLog, doneRc) }, "cve98260-out")
            .apply { isDaemon = true; start() }
        val errPump = Thread({ pump(ParcelFileDescriptor.AutoCloseInputStream(exploit.errorStream), onLog, doneRc) }, "cve98260-err")
            .apply { isDaemon = true; start() }

        val launcherExit = try {
            exploit.waitFor()
        } catch (e: Exception) {
            onLog("<s> waiting exploit launcher failed: ${e.message}\n")
            1
        } finally {
            runCatching { outPump.join(1_000) }
            runCatching { errPump.join(1_000) }
            runCatching { exploit.destroy() }
        }
        doneRc.get()?.let { return it }
        if (launcherExit != 0) {
            onLog("<s> exploit launcher exited with code $launcherExit\n")
            return launcherExit
        }

        // Keeper mode: the launcher exits immediately and the worker writes its
        // output (including the final "[done] rc=N" line) to the run log.
        val done = CompletableDeferred<Int>()
        onLog("<k> following $DeviceRunLogPath\n")
        val tail = try {
            svc.newProcess(
                arrayOf(
                    "/system/bin/sh", "-c",
                    "i=0; while [ ! -f $DeviceRunLogPath ] && [ \$i -lt 30 ]; do i=\$((i+1)); sleep 1; done; " +
                        "tail -n +1 -f $DeviceRunLogPath",
                ),
                null, null,
            )
        } catch (e: Exception) {
            onLog("<s> failed to follow run log: ${e.message}\n")
            null
        }
        if (tail == null) {
            onLog("<s> Shizuku returned an empty tail process\n")
            return 1
        }

        val ref = AtomicReference<Int?>(null)
        val tailPump = Thread(
            {
                pump(ParcelFileDescriptor.AutoCloseInputStream(tail.inputStream), onLog, ref) { rc ->
                    if (!done.isCompleted) done.complete(rc)
                }
                val rc = ref.get()
                if (rc != null && !done.isCompleted) done.complete(rc)
                else if (!done.isCompleted) done.complete(1)
            },
            "cve98260-tail",
        ).apply { isDaemon = true; start() }

        val result = try {
            withTimeoutOrNull(DoneTimeoutMs) { done.await() }
        } finally {
            runCatching { tail.destroy() }
        }
        if (result == null) {
            onLog("<s> timed out waiting for 98260 run log (worker may still be running; check device)\n")
            runCatching { tailPump.join(500) }
            return 1
        }
        runCatching { tailPump.join(500) }
        if (result == 0) {
            onLog("<b> CVE-2026-98260 finished successfully\n")
        } else {
            onLog("<s> CVE-2026-98260 finished with code $result\n")
        }
        return result
    }


    private suspend fun runViaAdb(
        context: Context,
        binary: File,
        profileBytes: ByteArray?,
        onLog: (String) -> Unit,
    ): Int {
        val state = AdbConnectionManager.state
        val transportLabel = if (state.transport == AdbConnectionManager.Transport.WIRELESS) {
            "wireless debugging"
        } else {
            "TCP"
        }
        onLog("<b> using ADB $transportLabel connection ${state.host}:${state.port}\n")

        val uidResult = AdbConnectionManager.shellCapture(context, "id -u")
        val uidOutput = uidResult.getOrNull()?.trim()
            ?.lineSequence()?.map { it.trim() }?.firstOrNull { it.isNotEmpty() }
        if (uidResult.isFailure || uidOutput != "2000") {
            val detail = uidResult.exceptionOrNull()?.message
                ?: uidOutput?.takeIf { it.isNotEmpty() }
                ?: "empty output"
            onLog("<s> ADB shell must run as uid=2000 (got: $detail)\n")
            if (detail.contains("refused", ignoreCase = true) ||
                detail.contains("failed", ignoreCase = true) ||
                detail.contains("closed", ignoreCase = true)
            ) {
                onLog("<s> reconnect wireless debugging or TCP port from the temporary-root section and retry\n")
            }
            return 1
        }

        onLog("<k> staging ${binary.name} (${binary.length()} bytes) -> $DeviceExploitPath via ADB\n")
        val exploitResult = AdbConnectionManager.writeFile(
            context = context,
            path = DeviceExploitPath,
            bytes = binary.readBytes(),
            mode = "755",
            onStatus = { onLog("<k> ADB transfer: $it\n") },
        )
        if (exploitResult.isFailure) {
            onLog("<-> error: failed to stage exploit through ADB: ${exploitResult.exceptionOrNull()?.message}\n")
            return 1
        }

        if (profileBytes != null) {
            onLog("<k> staging parsed profile -> $DeviceProfilePath via ADB\n")
            val profileResult = AdbConnectionManager.writeFile(
                context = context,
                path = DeviceProfilePath,
                bytes = profileBytes,
                mode = "644",
            )
            if (profileResult.isFailure) {
                onLog("<-> error: failed to stage profile through ADB: ${profileResult.exceptionOrNull()?.message}\n")
                return 1
            }
        } else {
            val clearProfile = AdbConnectionManager.shellCapture(context, "rm -f $DeviceProfilePath")
            if (clearProfile.isFailure) {
                onLog("<s> failed to clear runtime profile through ADB: ${clearProfile.exceptionOrNull()?.message}\n")
                return 1
            }
            onLog("<k> cleared runtime profile (using built-in table)\n")
        }

        val clearLog = AdbConnectionManager.shellCapture(context, "rm -f $DeviceRunLogPath")
        if (clearLog.isFailure) {
            onLog("<s> failed to clear run log through ADB: ${clearLog.exceptionOrNull()?.message}\n")
            return 1
        }

        val done = CompletableDeferred<Int>()
        val doneRc = AtomicReference<Int?>(null)

        fun handleLine(line: String) {
            val clean = line.trimEnd('\r')
            if (clean.isEmpty()) return
            onLog("$clean\n")
            val m = DONE_RE.find(clean) ?: return
            val rc = m.groupValues[1].toIntOrNull() ?: 1
            if (doneRc.compareAndSet(null, rc) && !done.isCompleted) {
                done.complete(rc)
            }
        }

        val tailDecoder = AdbConnectionManager.ByteLineDecoder { handleLine(it) }
        val tailSession = AdbConnectionManager.openShell(
            context = context,
            command = "i=0; while [ ! -f $DeviceRunLogPath ] && [ \$i -lt 30 ]; do i=\$((i+1)); sleep 1; done; " +
                "tail -n +1 -f $DeviceRunLogPath",
            onChunk = { tailDecoder.feed(it) },
            onEnd = { tailDecoder.flush() },
        )
        if (tailSession == null) {
            onLog("<s> failed to open ADB run-log stream\n")
            return 1
        }
        val tailThread = Thread({
            val ok = tailSession.execute()
            tailDecoder.flush()
            if (!ok) {
                onLog("<s> ADB run-log stream ended unexpectedly\n")
            }
            val rc = doneRc.get()
            if (rc != null) {
                if (!done.isCompleted) done.complete(rc)
            } else if (!done.isCompleted) {
                done.complete(1)
            }
        }, "cve98260-adb-tail").apply {
            isDaemon = true
            start()
        }

        onLog("<b> launching 98260 with no arguments (auto calibration + ksud late-load) via ADB\n")
        val launchDecoder = AdbConnectionManager.ByteLineDecoder { handleLine(it) }
        val launchSession = AdbConnectionManager.openShell(
            context = context,
            command = "cd $DeviceWorkDir && $DeviceExploitPath",
            onChunk = { launchDecoder.feed(it) },
            onEnd = { launchDecoder.flush() },
        )
        if (launchSession == null) {
            tailSession.cancel()
            onLog("<s> failed to open ADB exploit launcher stream\n")
            return 1
        }
        val launchThread = Thread({
            val ok = launchSession.execute()
            launchDecoder.flush()
            if (!ok) {
                onLog("<s> ADB exploit launcher stream failed or was closed\n")
            }
        }, "cve98260-adb-launch").apply {
            isDaemon = true
            start()
        }

        val result = try {
            withTimeoutOrNull(DoneTimeoutMs) { done.await() }
        } finally {
            runCatching { tailSession.cancel() }
            runCatching { launchSession.cancel() }
            runCatching { tailThread.join(700) }
            runCatching { launchThread.join(700) }
        }
        if (result == null) {
            onLog("<s> timed out waiting for 98260 run log (worker may still be running; check device)\n")
            return 1
        }
        if (result == 0) {
            onLog("<b> CVE-2026-98260 finished successfully\n")
        } else {
            onLog("<s> CVE-2026-98260 finished with code $result\n")
        }
        return result
    }

    private fun parseBootProfile(
        context: Context,
        workDir: File,
        bootInput: File,
        xblUri: Uri?,
        uefiUri: Uri?,
        vendorBootUri: Uri?,
        fallbackXbl: File?,
        runningRelease: String,
        onLog: (String) -> Unit,
    ): ByteArray? {
        val outFile = File(workDir, "boot_parse.conf")
        val xblFile = File(workDir, "sidecar_xbl.img")
        val uefiFile = File(workDir, "sidecar_uefi.img")
        val vendorBootFile = File(workDir, "sidecar_vendor_boot.img")
        try {
            outFile.delete()
            xblFile.delete(); uefiFile.delete(); vendorBootFile.delete()

            val tool = File(context.applicationInfo.nativeLibraryDir, PROFILE_TOOL_ASSET)
            if (!tool.isFile || tool.length() == 0L) {
                onLog("<-> error: bundled boot.img parser missing (${tool.name})\n")
                return null
            }
            val cmd = mutableListOf(tool.absolutePath, "--strict")
            val explicitXbl = xblUri?.let { uri ->
                copyUriToFile(context, uri, xblFile)
                onLog("<k> attached xbl_config: ${xblFile.absolutePath}\n")
                xblFile.absolutePath
            }
            val effectiveXbl = explicitXbl ?: fallbackXbl?.takeIf { it.isFile }?.absolutePath
            if (explicitXbl == null && effectiveXbl != null) {
                onLog("<k> using xbl_config extracted from OTA: $effectiveXbl\n")
            }
            if (effectiveXbl != null) {
                cmd += listOf("--xbl-config", effectiveXbl)
            }
            uefiUri?.let { uri ->
                copyUriToFile(context, uri, uefiFile)
                onLog("<k> attached uefi: ${uefiFile.absolutePath}\n")
                cmd += listOf("--uefi", uefiFile.absolutePath)
            }
            vendorBootUri?.let { uri ->
                copyUriToFile(context, uri, vendorBootFile)
                onLog("<k> attached vendor_boot: ${vendorBootFile.absolutePath}\n")
                cmd += listOf("--vendor-boot", vendorBootFile.absolutePath)
            }
            cmd += listOf("-o", outFile.absolutePath, bootInput.absolutePath)

            val pb = ProcessBuilder(cmd)
            pb.redirectErrorStream(true)
            val proc = pb.start()
            proc.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { line -> onLog("<k> [bootcfg] $line\n") }
            }
            val exit = proc.waitFor()
            if (exit != 0) {
                onLog("<-> error: boot.img parse failed (code=$exit)\n")
                return null
            }
            if (!outFile.isFile || outFile.length() == 0L) {
                onLog("<-> error: boot.img parser produced no profile\n")
                return null
            }

            val text = outFile.readText(StandardCharsets.UTF_8)
            val parsedRelease = RELEASE_RE.find(text)?.groupValues?.getOrNull(1)?.trim()
            if (parsedRelease.isNullOrEmpty()) {
                onLog("<-> error: generated profile has no release field\n")
                return null
            }
            if (parsedRelease != runningRelease) {
                onLog("<-> error: boot.img kernel is $parsedRelease, running kernel is $runningRelease\n")
                return null
            }
            val keys = KEY_RE.findAll(text).map { it.groupValues[1] }.toSet()
            val missing = REQUIRED_PROFILE_KEYS.filter { it !in keys }
            if (missing.isNotEmpty()) {
                onLog("<-> error: generated profile is incomplete, missing: ${missing.joinToString()}\n")
                return null
            }
            onLog("<b> boot.img parsed: release=$parsedRelease, profile ${outFile.length()} bytes\n")
            return text.toByteArray(StandardCharsets.UTF_8)
        } catch (e: Exception) {
            onLog("<-> error: boot.img parse failed: ${e.message}\n")
            return null
        } finally {
            runCatching { outFile.delete() }
            runCatching { xblFile.delete() }
            runCatching { uefiFile.delete() }
            runCatching { vendorBootFile.delete() }
        }
    }

    private fun copyUriToFile(context: Context, uri: Uri, dest: File) {
        dest.delete()
        val input = context.contentResolver.openInputStream(uri)
            ?: throw IOException("cannot open selected file: $uri")
        input.use { src -> FileOutputStream(dest).use { dst -> src.copyTo(dst) } }
    }

    private fun shellWriteFile(svc: IShizukuService, path: String, bytes: ByteArray): Boolean {
        val dir = path.substringBeforeLast('/')
        val cmd = "mkdir -p $dir && rm -f $path && cat > $path && chmod 755 $path && test -s $path"
        val process = runCatching {
            svc.newProcess(arrayOf("/system/bin/sh", "-c", cmd), null, null)
        }.getOrNull() ?: return false
        return try {
            ParcelFileDescriptor.AutoCloseOutputStream(process.outputStream).use { it.write(bytes) }
            process.waitFor() == 0
        } catch (e: Exception) {
            false
        } finally {
            runCatching { process.destroy() }
        }
    }

    private fun pump(
        stream: InputStream,
        onLog: (String) -> Unit,
        doneRc: AtomicReference<Int?>,
        onDone: (Int) -> Unit = {},
    ) {
        try {
            InputStreamReader(stream, StandardCharsets.UTF_8).buffered().use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    val clean = line.trimEnd('\r')
                    if (clean.isEmpty()) continue
                    onLog("$clean\n")
                    val m = DONE_RE.find(clean)
                    if (m != null) {
                        val rc = m.groupValues[1].toIntOrNull() ?: 1
                        doneRc.compareAndSet(null, rc)
                        onDone(rc)
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    /** Keeps Shizuku binder/permission listeners attached for this process. */
    private object ShizukuBridge {
        private val binderReceived = Shizuku.OnBinderReceivedListener { }
        private val binderDead = Shizuku.OnBinderDeadListener { }
        private val permissionResult = Shizuku.OnRequestPermissionResultListener { _, _ -> }

        init {
            runCatching {
                Shizuku.addBinderReceivedListenerSticky(binderReceived)
                Shizuku.addBinderDeadListener(binderDead)
                Shizuku.addRequestPermissionResultListener(permissionResult)
            }
        }

        fun attach() = Unit
    }
}
