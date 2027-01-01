package com.sukisu.nova.ui.screen.install

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import com.uhidroot.app.backend.CalibRunner
import com.uhidroot.app.backend.CpuProbe
import com.uhidroot.app.backend.Cve99491Command
import com.uhidroot.app.backend.KernelFamily
import com.uhidroot.app.backend.ProfileStore
import com.uhidroot.app.backend.ReleaseGate
import com.uhidroot.app.backend.TimeStamps
import com.uhidroot.app.data.ota.OtaPayloadExtractor
import com.uhidroot.app.domain.model.ImportResult
import com.uhidroot.app.domain.model.ShizukuStatus
import com.uhidroot.app.shizuku.ShizukuAccess
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import moe.shizuku.server.IShizukuService
import org.json.JSONObject
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets

/**
 * Runs uhidroot (CVE-2026-99491 / CVE-2026-98499) bundled into this manager.
 *
 * The bundled `tool` needs the shell's input-device group, so it is launched
 * through a Shizuku shell process. The matching kernel profile is selected
 * from the built-in catalog by `uname -r`, or generated from an OTA link when
 * supplied. The exploit late-loads this manager's own ksud through the
 * bundled `late-load.sh`.
 */
internal object UhidrootRunner {
    private const val WorkDirName = "uhidroot"
    private const val LastRunLogName = "uhidroot_last_run.log"
    private const val PermissionRequestCode = 4815

    private val stagedAssets = listOf("tool", "late-load.sh")

    /** True when the bundled 99491 profile catalog has an exact entry for [release]. */
    fun hasBuiltinFor(context: Context, release: String): Boolean =
        release.isNotBlank() && runCatching {
            ProfileStore(context.applicationContext).builtinMatch(release) != null
        }.getOrDefault(false)

    /** True when a previously parsed/imported 99491 profile matches [release]. */
    fun hasCachedProfile(context: Context, release: String): Boolean =
        release.isNotBlank() && runCatching {
            hasActiveSavedProfile(ProfileStore(context.applicationContext), release)
        }.getOrDefault(false)

    private fun hasActiveSavedProfile(store: ProfileStore, release: String): Boolean {
        if (store.activeName() == ProfileStore.BUILTIN) return false
        return runCatching {
            JSONObject(store.activeText()).optString("release", "").trim() == release
        }.getOrDefault(false)
    }

    suspend fun run(
        context: Context,
        otaUrl: String,
        bootUri: Uri?,
        onLog: (String) -> Unit,
    ): Int =
        withContext(Dispatchers.IO) {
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
                code = runInternal(appContext, workDir, otaUrl.trim(), bootUri, sink)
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
        otaUrl: String,
        bootUri: Uri?,
        onLog: (String) -> Unit,
    ): Int {
        val release = System.getProperty("os.version", "").trim()
        if (release.isEmpty()) throw IOException("cannot read kernel release")

        val store = ProfileStore(context)
        when {
            bootUri != null -> parseBootProfile(context, workDir, store, bootUri, onLog)
            otaUrl.isEmpty() -> {
                when {
                    hasActiveSavedProfile(store, release) ->
                        onLog("<i> using saved profile for $release (skip OTA/boot parse)\n")
                    store.builtinMatch(release) != null -> {
                        if (store.activeName() != ProfileStore.BUILTIN) {
                            store.select(ProfileStore.BUILTIN)
                        }
                        onLog("<i> using built-in profile for $release\n")
                    }
                    else -> throw IOException(
                        "no built-in or saved profile for $release; provide a boot.img or OTA link to calibrate",
                    )
                }
            }
            else -> parseOtaProfile(context, workDir, store, otaUrl, onLog)
        }

        val uptimeSec = SystemClock.elapsedRealtime() / 1000L
        if (uptimeSec < 90L) {
            onLog("<s> system booted ${uptimeSec}s ago; wait two minutes before running\n")
            return 2
        }
        if (uptimeSec < 180L) {
            onLog("<w> system only ${uptimeSec}s old; retries may fail while it is busy\n")
        }

        val profileRelease = runCatching {
            JSONObject(store.activeText()).optString("release", "")
        }.getOrDefault("")
        if (ReleaseGate.evaluate(release, profileRelease) == ReleaseGate.Verdict.MISMATCH) {
            onLog("<s> profile kernel $profileRelease does not match running kernel $release\n")
            return 3
        }
        if (!KernelFamily.isValidated(release)) {
            val family = KernelFamily.of(release) ?: "unknown"
            onLog("<s> kernel family $family is not validated for this exploit\n")
            return 5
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
                onLog("<s> Shizuku permission is required; approve the system dialog and retry\n")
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

        val stageDir = stage(context, store, svc, onLog) ?: run {
            onLog("<s> staging directory is not writable\n")
            return 1
        }

        val raw = store.settings()
        val autoCore = runCatching { CpuProbe.primeCore() }.getOrDefault(0)
        val settings = (if (raw.cpu >= 0) raw else raw.copy(cpu = autoCore))
            .copy(managerPackage = context.packageName)
        val onlineCpus = runCatching { CpuProbe.onlineCpus() }.getOrDefault(emptyList())
        // The packaged ksud library gets a randomized name on CI builds; keep the
        // literal here so the workflow rewrites it, and hand the resolved path
        // to late-load.sh (which cannot see build-time renames in assets).
        val ksudHint = File(context.applicationInfo.nativeLibraryDir, "libksud.so")
            .takeIf { it.isFile }?.absolutePath.orEmpty()
        val command = runCatching {
            Cve99491Command.build(
                stageDir,
                settings,
                onlineCpus = onlineCpus,
                ksudHint = ksudHint,
            )
        }.getOrElse { error ->
            onLog("<s> invalid command: ${error.message ?: error.javaClass.simpleName}\n")
            return 1
        }

        onLog("<b> launching uhidroot through Shizuku shell\n")
        val process = runCatching {
            svc.newProcess(arrayOf("/system/bin/sh", "-c", command), null, null)
        }.getOrElse { error ->
            onLog("<s> failed to start shell process: ${error.message}\n")
            return 1
        }
        if (process == null) {
            onLog("<s> Shizuku returned an empty process\n")
            return 1
        }

        val out = Thread(
            { pump(android.os.ParcelFileDescriptor.AutoCloseInputStream(process.inputStream), onLog) },
            "uhidroot-out",
        ).apply { isDaemon = true; start() }
        val err = Thread(
            { pump(android.os.ParcelFileDescriptor.AutoCloseInputStream(process.errorStream), onLog) },
            "uhidroot-err",
        ).apply { isDaemon = true; start() }

        val code = try {
            runInterruptible { process.waitFor() }
        } finally {
            runCatching { out.join(2_000) }
            runCatching { err.join(2_000) }
            runCatching { process.destroy() }
        }
        when (code) {
            0 -> onLog("<b> finished\n")
            4 -> onLog("<w> finished with unreachable targets; see warnings above\n")
            else -> onLog("<s> exited with code=$code\n")
        }
        return code
    }

    private suspend fun parseOtaProfile(
        context: Context,
        workDir: File,
        store: ProfileStore,
        url: String,
        onLog: (String) -> Unit,
    ) {
        val otaDir = File(workDir, "ota").apply { mkdirs() }
        onLog("<k> OTA: $url\n")
        val bootFile = OtaPayloadExtractor.extractBoot(url, otaDir, onLog)
        calibrateBoot(context, store, bootFile, onLog)
    }

    private suspend fun parseBootProfile(
        context: Context,
        workDir: File,
        store: ProfileStore,
        bootUri: Uri,
        onLog: (String) -> Unit,
    ) {
        val bootFile = File(workDir, "boot_parse.img")
        try {
            bootFile.delete()
            val input = context.contentResolver.openInputStream(bootUri)
                ?: throw IOException("cannot open selected boot.img")
            input.use { src ->
                FileOutputStream(bootFile).use { dst -> src.copyTo(dst) }
            }
            onLog("<k> boot.img copied: ${bootFile.length()} bytes\n")
            calibrateBoot(context, store, bootFile, onLog)
        } finally {
            runCatching { bootFile.delete() }
        }
    }

    private suspend fun calibrateBoot(
        context: Context,
        store: ProfileStore,
        bootFile: File,
        onLog: (String) -> Unit,
    ) {
        val fallbackTemplate = store.builtinText()
        val outcome = CalibRunner(context).run(
            bootFile,
            fallbackTemplate,
            onLog,
        ) { releaseForTemplate ->
            store.builtinMatch(releaseForTemplate)?.let {
                CalibRunner.TemplateSource(it.text, "built-in profile")
            } ?: store.familyTemplate(releaseForTemplate)?.let {
                CalibRunner.TemplateSource(it, "family template")
            }
        }
        if (!outcome.ok || outcome.json == null) {
            throw IOException(outcome.problems.joinToString("；").ifBlank { "OTA calibration failed" })
        }

        val safeRelease = outcome.release.replace(Regex("[^A-Za-z0-9._-]"), "_")
        val name = "parsed-$safeRelease-${TimeStamps.fileStamp()}.json"
        when (val result = store.import(name, outcome.json, outcome.meta)) {
            is ImportResult.Ok -> store.select(result.name)
            is ImportResult.Failed -> throw IOException(result.reason)
        }
        onLog("<s> calibrated profile: ${outcome.release}\n")
    }

    private fun stage(
        context: Context,
        store: ProfileStore,
        svc: IShizukuService,
        onLog: (String) -> Unit,
    ): String? {
        val externalDir = context.getExternalFilesDir(null)
        if (externalDir != null && (externalDir.exists() || externalDir.mkdirs())) {
            if (stageToExternal(context, externalDir, store, onLog)) {
                return externalDir.absolutePath
            }
            onLog("<w> external private dir staging failed; falling back to shell staging\n")
        }
        return stageViaShell(context, store, svc, onLog)
    }

    private fun stageToExternal(
        context: Context,
        dir: File,
        store: ProfileStore,
        onLog: (String) -> Unit,
    ): Boolean {
        for (name in stagedAssets) {
            val out = File(dir, name)
            val ok = runCatching {
                context.assets.open(name).use { input ->
                    out.outputStream().use { output -> input.copyTo(output) }
                }
                out.setReadable(true, false)
                out.setExecutable(true, false)
            }.isSuccess
            if (!ok) {
                onLog("<s> cannot stage asset $name\n")
                return false
            }
        }
        val activeText = store.activeText()
        if (activeText.isBlank()) {
            onLog("<s> active profile is empty\n")
            return false
        }
        return runCatching {
            File(dir, "profile.json").writeText(activeText, StandardCharsets.UTF_8)
            File(dir, "profile.json").setReadable(true, false)
        }.isSuccess
    }

    private fun stageViaShell(
        context: Context,
        store: ProfileStore,
        svc: IShizukuService,
        onLog: (String) -> Unit,
    ): String? {
        val dir = Cve99491Command.WORK_DIR + "/.stage"
        for (name in stagedAssets) {
            val bytes = runCatching {
                context.assets.open(name).use { it.readBytes() }
            }.getOrNull() ?: run {
                onLog("<s> cannot read asset $name\n")
                return null
            }
            val mode = if (name == "tool" || name.endsWith(".sh")) "755" else "644"
            val cmd = "mkdir -p $dir && cat > $dir/$name && chmod $mode $dir/$name"
            val ok = runCatching {
                val process = svc.newProcess(arrayOf("/system/bin/sh", "-c", cmd), null, null)
                    ?: return@runCatching false
                android.os.ParcelFileDescriptor.AutoCloseOutputStream(process.outputStream).use {
                    it.write(bytes)
                }
                process.waitFor() == 0
            }.getOrDefault(false)
            if (!ok) {
                onLog("<s> cannot stage $name through shell\n")
                return null
            }
        }

        val activeText = store.activeText()
        if (activeText.isBlank()) {
            onLog("<s> active profile is empty\n")
            return null
        }
        val cmd = "mkdir -p $dir && cat > $dir/profile.json && chmod 644 $dir/profile.json"
        val ok = runCatching {
            val process = svc.newProcess(arrayOf("/system/bin/sh", "-c", cmd), null, null)
                ?: return@runCatching false
            android.os.ParcelFileDescriptor.AutoCloseOutputStream(process.outputStream).use {
                it.write(activeText.toByteArray(StandardCharsets.UTF_8))
            }
            process.waitFor() == 0
        }.getOrDefault(false)
        if (!ok) {
            onLog("<s> cannot write profile.json through shell\n")
            return null
        }
        return dir
    }

    private fun pump(stream: InputStream?, onLog: (String) -> Unit) {
        if (stream == null) return
        runCatching {
            BufferedReader(InputStreamReader(stream, StandardCharsets.UTF_8)).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    onLog(line + "\n")
                }
            }
        }
    }

    /** Keeps the Shizuku binder/permission listeners attached for this process. */
    private object ShizukuBridge {
        private val binderReceived = Shizuku.OnBinderReceivedListener { }
        private val binderDead = Shizuku.OnBinderDeadListener { }
        private val permissionResult = Shizuku.OnRequestPermissionResultListener { _, _ -> }

        init {
            Shizuku.addBinderReceivedListenerSticky(binderReceived)
            Shizuku.addBinderDeadListener(binderDead)
            Shizuku.addRequestPermissionResultListener(permissionResult)
        }

        fun attach() = Unit
    }
}
