package com.sukisu.nova.ui.screen.install

import android.content.Context
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.lsposed.lsprivilege.data.AndroidProfileConfigController
import org.lsposed.lsprivilege.data.EnvironmentProbe
import org.lsposed.lsprivilege.data.AssetConfigLoader
import org.lsposed.lsprivilege.data.BuiltinProfileCatalog
import org.lsposed.lsprivilege.data.DirtyBootRecord
import org.lsposed.lsprivilege.data.DirtyBootStateCodec
import org.lsposed.lsprivilege.data.DirtyWrapArtifactStager
import org.lsposed.lsprivilege.data.ManagerScanner
import org.lsposed.lsprivilege.data.UserProfileStore
import org.lsposed.lsprivilege.data.ota.OtaPayloadExtractor
import org.lsposed.lsprivilege.data.component.BackendKind
import org.lsposed.lsprivilege.data.profile.DeviceFacts
import org.lsposed.lsprivilege.data.profile.StrategyRanker
import org.lsposed.lsprivilege.domain.model.CpuPair
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

/**
 * Runs ghostlock-app (LSPrivilege, CVE-2026-43499) bundled into this manager.
 *
 * The OTA link is resolved to boot/xbl_config by the pure-Kotlin OTA extractor
 * and turned into a PRIV1 profile by the bundled Rust extractor
 * (libextract.so). The profile is imported into the LSPrivilege user-profile
 * store, resolved through the copied profile-core controller, and handed to
 * liblsprivilege.so over stdin. liblsprivilege late-loads this manager's own
 * libksud.so as root.
 */
internal object GhostlockRunner {
    private const val WorkDirName = "ghostlock"
    private const val DirtyWrapWorkDirName = "dirtywrap"
    private const val PrefsName = "ghostlock_prefs"
    private const val NativeBinary = "liblsprivilege.so"
    private const val ExtractBinary = "libextract.so"
    private const val KsuLogPrefix = "lsprivilege-ksu-"
    private const val LastRunLogName = "ghostlock_last_run.log"
    private const val DirtyWrapLastRunLogName = "dirtywrap_last_run.log"
    private const val DirtyBootFileName = ".lsprivilege_dirty_boot.json"
    private const val NativeLogFileName = ".lsprivilege_native.log"

    private const val StatusMarker = "\u001ePRIV_STATUS"
    private const val StatusAck = "\u001ePRIV_STATUS_ACK\n"
    private const val StatusDisabled = "\u001ePRIV_STATUS_DISABLED"

    /** Clean contract from LSPrivilege: safe to retry without reboot. */
    private const val CleanSkipExitCode = 6
    private const val CleanFailureExitCode = 7

    private const val NativeTimeoutSeconds = 300L
    private const val ExtractTimeoutSeconds = 1800L

    /** True when a previously parsed 43499 profile exists for the running kernel. */
    fun hasCachedProfile(context: Context, release: String): Boolean {
        if (release.isBlank()) return false
        return runCatching {
            val appContext = context.applicationContext
            val workDir = File(appContext.filesDir, WorkDirName)
            val userProfiles = UserProfileStore(
                File(workDir, "user_profiles"),
                AssetConfigLoader(appContext),
            )
            findCachedProfileName(userProfiles, release) != null
        }.getOrDefault(false)
    }

    private fun findCachedProfileName(userProfiles: UserProfileStore, release: String): String? =
        userProfiles.list().firstOrNull { !it.parseError && release in it.releases }?.name

    suspend fun run(
        context: Context,
        otaUrl: String,
        onLog: (String) -> Unit,
    ): Int = run(context, otaUrl, null, null, null, null, onLog)

    suspend fun run(
        context: Context,
        otaUrl: String,
        bootUri: Uri?,
        xblUri: Uri?,
        uefiUri: Uri?,
        vendorBootUri: Uri?,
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
                code = runInternal(
                    appContext, workDir, otaUrl.trim(),
                    bootUri, xblUri, uefiUri, vendorBootUri, sink,
                )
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

    /**
     * Runs the built-in DirtyWrap strategy (CVE-2026-145930) bundled as the
     * `dirtywrap-default` profile. No OTA/boot image is needed: the native
     * backend selects the matching `dirtywrap-<kmi>.ko` asset and the helper
     * staged from APK assets.
     */
    suspend fun runDirtyWrap(
        context: Context,
        onLog: (String) -> Unit,
    ): Int =
        withContext(Dispatchers.IO) {
            val appContext = context.applicationContext
            val workDir = File(appContext.filesDir, DirtyWrapWorkDirName).apply { mkdirs() }
            val logBuffer = StringBuilder()
            val sink: (String) -> Unit = { line ->
                synchronized(logBuffer) {
                    logBuffer.append(line)
                    onLog(line)
                }
            }
            var code = 1
            try {
                code = runInternalDirtyWrap(appContext, workDir, sink)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                sink("<-> error: ${e.javaClass.simpleName}: ${e.message}\n")
                code = 1
            } finally {
                runCatching {
                    File(workDir, DirtyWrapLastRunLogName).writeText(
                        synchronized(logBuffer) { logBuffer.toString() },
                    )
                }
            }
            code
        }

    private suspend fun runInternalDirtyWrap(
        context: Context,
        workDir: File,
        onLog: (String) -> Unit,
    ): Int {
        val release = System.getProperty("os.version", "").orEmpty().trim()
        if (release.isEmpty()) throw IOException("cannot read kernel release")

        val prefs = context.getSharedPreferences(PrefsName, Context.MODE_PRIVATE)
        val assetLoader = AssetConfigLoader(context)
        val builtin = BuiltinProfileCatalog(context)
        val userProfiles = UserProfileStore(File(workDir, "user_profiles"), assetLoader)
        val controller = AndroidProfileConfigController(context, workDir, userProfiles, prefs)
        val pair = detectCpuPair()
        onLog("<k> DirtyWrap ${release} cpu_pair=${pair.primary},${pair.consumer}\n")

        val dirtyFile = File(workDir, DirtyBootFileName)
        val bootId = DirtyBootStateCodec.readCurrentBootId()
        val activeDirty = DirtyBootStateCodec.activeForBoot(
            dirtyFile.takeIf { it.isFile }?.let { runCatching { it.readText() }.getOrNull() },
            bootId,
        )
        if (activeDirty != null) {
            onLog("<s> blocked: previous dirty exit (${activeDirty.reason}); reboot required\n")
            return 1
        }
        dirtyFile.takeIf { it.isFile }?.delete()

        val facts = DeviceFacts(
            unameRelease = release,
            sdkInt = Build.VERSION.SDK_INT,
            securityPatch = Build.VERSION.SECURITY_PATCH.orEmpty(),
            brand = Build.BRAND.orEmpty(),
            socName = resolveSocName(),
            satisfiedRequirements = EnvironmentProbe.satisfiedRequirements,
        )
        val evaluated = StrategyRanker.evaluateAll(
            descriptors = builtin.strategyDescriptors() + userProfiles.strategyDescriptors(),
            facts = facts,
        )
        val candidate = evaluated.firstOrNull { candidate ->
            candidate.descriptor.backend == BackendKind.Cve2026_145930
        }
        if (candidate == null) {
            onLog("<s> no bundled DirtyWrap strategy found\n")
            return 1
        }
        if (!candidate.isRunnable) {
            val unmet = candidate.unmetRequirements.joinToString(", ") { it.token }
            val reason = if (unmet.isNotEmpty()) "requires $unmet" else candidate.matchReason
            onLog("<s> DirtyWrap strategy rejected: $reason\n")
            return 1
        }
        onLog(
            "<k> DirtyWrap strategy: id=${candidate.descriptor.id} " +
                "tier=${candidate.descriptor.tier.token} match=${candidate.matchReason}\n",
        )
        val config = controller.loadStrategy(candidate.descriptor, release, pair)
        if (!config.hasProfile) {
            throw IOException("no DirtyWrap profile resolved for $release")
        }
        if (config.invalidPaths.isNotEmpty()) {
            throw IOException(
                "DirtyWrap profile has ${config.invalidPaths.size} invalid field(s): " +
                    config.invalidPaths.take(6).joinToString(),
            )
        }
        val blob = controller.nativeDocument(config)
            ?: throw IOException("native DirtyWrap profile blob is unavailable for $release")
        onLog(
            "<k> profile ready: id=${config.profileId} backend=${config.backend} " +
                "schema=${config.schemaVersion} bytes=${blob.size}\n",
        )

        val staged = DirtyWrapArtifactStager(context)
            .stageIfNeeded(workDir, BackendKind.Cve2026_145930, blob)
        if (!staged) throw IOException("DirtyWrap profile did not select the DirtyWrap backend")
        onLog("<k> DirtyWrap helper/module staged in ${workDir.absolutePath}\n")

        val ksud = resolveKsuDaemon(context, workDir, onLog)
        val exitCode = runNative(context, workDir, ksud, blob, onLog)
        if (exitCode == 0) {
            dirtyFile.delete()
            onLog("<s> temporary root succeeded\n")
        } else if (exitCode == CleanSkipExitCode || exitCode == CleanFailureExitCode) {
            onLog("<s> clean failure (exit $exitCode); safe to retry\n")
        } else {
            markDirtyBoot(dirtyFile, bootId, release, "exit code $exitCode")
            onLog("<s> dirty exit ($exitCode); reboot required before retrying\n")
        }
        return exitCode
    }

    private suspend fun runInternal(
        context: Context,
        workDir: File,
        otaUrl: String,
        bootUri: Uri?,
        xblUri: Uri?,
        uefiUri: Uri?,
        vendorBootUri: Uri?,
        onLog: (String) -> Unit,
    ): Int {
        val release = System.getProperty("os.version", "").orEmpty().trim()
        if (release.isEmpty()) throw IOException("cannot read kernel release")

        val prefs = context.getSharedPreferences(PrefsName, Context.MODE_PRIVATE)
        val assetLoader = AssetConfigLoader(context)
        val builtin = BuiltinProfileCatalog(context)
        val userProfiles = UserProfileStore(File(workDir, "user_profiles"), assetLoader)
        val controller = AndroidProfileConfigController(context, workDir, userProfiles, prefs)
        val pair = detectCpuPair()

        onLog("<k> LSPrivilege ${release} cpu_pair=${pair.primary},${pair.consumer}\n")

        val dirtyFile = File(workDir, DirtyBootFileName)
        val bootId = DirtyBootStateCodec.readCurrentBootId()
        val activeDirty = DirtyBootStateCodec.activeForBoot(
            dirtyFile.takeIf { it.isFile }?.let { runCatching { it.readText() }.getOrNull() },
            bootId,
        )
        if (activeDirty != null) {
            onLog("<s> blocked: previous dirty exit (${activeDirty.reason}); reboot required\n")
            return 1
        }
        dirtyFile.takeIf { it.isFile }?.delete()

        val hasInput = otaUrl.isNotEmpty() || bootUri != null
        val cachedName = findCachedProfileName(userProfiles, release)
        if (cachedName != null && !hasInput) {
            onLog("<k> using saved offsets: $cachedName (skip OTA/boot parse)\n")
        }
        val storedName = when {
            cachedName != null && !hasInput -> cachedName
            hasInput -> parseOtaProfile(
                context, workDir, userProfiles, otaUrl,
                bootUri, xblUri, uefiUri, vendorBootUri, release, onLog,
            )
            else -> throw IOException(
                "OTA link and boot.img are both empty, and no saved offsets exist for $release",
            )
        }

        // Verify the device is actually matched by the resolved strategy queue.
        val facts = DeviceFacts(
            unameRelease = release,
            sdkInt = Build.VERSION.SDK_INT,
            securityPatch = Build.VERSION.SECURITY_PATCH.orEmpty(),
            brand = Build.BRAND.orEmpty(),
            socName = resolveSocName(),
            satisfiedRequirements = EnvironmentProbe.satisfiedRequirements,
        )
        val evaluated = org.lsposed.lsprivilege.data.profile.StrategyRanker.evaluateAll(
            descriptors = builtin.strategyDescriptors() + userProfiles.strategyDescriptors(),
            facts = facts,
        )
        val matched43499 = evaluated.any { candidate ->
            candidate.isRunnable &&
                candidate.descriptor.backend.token == "cve_2026_43499" &&
                candidate.descriptor.source == org.lsposed.lsprivilege.data.profile.StrategySource.USER_IMPORTED
        }
        if (!matched43499) {
            onLog("<s> warning: no runnable cve_2026_43499 strategy matched $release\n")
        }

        val config = controller.selectUserProfile(storedName, release, pair)
        if (!config.hasProfile) {
            throw IOException("no profile matched $release after import")
        }
        if (config.invalidPaths.isNotEmpty()) {
            throw IOException(
                "profile has ${config.invalidPaths.size} invalid field(s): " +
                    config.invalidPaths.take(6).joinToString(),
            )
        }
        val blob = controller.nativeDocument(config)
            ?: throw IOException("native profile blob is unavailable for $release")
        onLog(
            "<k> profile ready: id=${config.profileId} backend=${config.backend} " +
                "schema=${config.schemaVersion} bytes=${blob.size}\n",
        )

        val ksud = resolveKsuDaemon(context, workDir, onLog)
        val exitCode = runNative(context, workDir, ksud, blob, onLog)
        if (exitCode == 0) {
            dirtyFile.delete()
            onLog("<s> temporary root succeeded\n")
        } else if (exitCode == CleanSkipExitCode || exitCode == CleanFailureExitCode) {
            onLog("<s> clean failure (exit $exitCode); safe to retry\n")
        } else {
            markDirtyBoot(dirtyFile, bootId, release, "exit code $exitCode")
            onLog("<s> dirty exit ($exitCode); reboot required before retrying\n")
        }
        return exitCode
    }

    private suspend fun parseOtaProfile(
        context: Context,
        workDir: File,
        userProfiles: UserProfileStore,
        otaUrl: String,
        bootUri: Uri?,
        xblUri: Uri?,
        uefiUri: Uri?,
        vendorBootUri: Uri?,
        runningRelease: String,
        onLog: (String) -> Unit,
    ): String {
        val extractBin = File(context.applicationInfo.nativeLibraryDir, ExtractBinary)
        if (!extractBin.isFile) {
            throw IOException("missing ${extractBin.absolutePath} (libextract.so)")
        }
        val parsedFile = File(workDir, "offsets_parse.tmp")
        var bootFile: File? = null
        var xblFile: File? = null
        var uefiFile: File? = null
        var vendorBootFile: File? = null
        try {
            val inputPath: String
            val xblPath: String?
            val uefiPath: String?
            val vendorBootPath: String?
            val isRemote = otaUrl.startsWith("http://", ignoreCase = true) ||
                otaUrl.startsWith("https://", ignoreCase = true)
            if (bootUri != null) {
                // Local boot.img selected on the install page. Optional sidecar
                // images (xbl_config / uefi / vendor_boot) are attached to the
                // extractor so LSPrivilege can recover the physical load address.
                val copiedBoot = copyUriToWork(context, bootUri, workDir, "temp-root-boot.img")
                bootFile = copiedBoot
                inputPath = copiedBoot.absolutePath
                xblPath = xblUri?.let {
                    xblFile = copyUriToWork(context, it, workDir, "temp-root-xbl_config.img")
                    xblFile!!.absolutePath
                }
                uefiPath = uefiUri?.let {
                    uefiFile = copyUriToWork(context, it, workDir, "temp-root-uefi.img")
                    uefiFile!!.absolutePath
                }
                vendorBootPath = vendorBootUri?.let {
                    vendorBootFile = copyUriToWork(context, it, workDir, "temp-root-vendor_boot.img")
                    vendorBootFile!!.absolutePath
                }
                onLog("<k> local boot.img: $inputPath\n")
                if (xblPath != null) onLog("<k> attached xbl_config: $xblPath\n")
                if (uefiPath != null) onLog("<k> attached uefi: $uefiPath\n")
                if (vendorBootPath != null) onLog("<k> attached vendor_boot: $vendorBootPath\n")
            } else if (isRemote) {
                onLog("<k> OTA: $otaUrl\n")
                val extracted = OtaPayloadExtractor.extractPartitions(otaUrl, workDir, onLog)
                bootFile = extracted.bootFile
                xblFile = extracted.xblConfigFile
                inputPath = extracted.bootFile.absolutePath
                xblPath = extracted.xblConfigFile?.absolutePath
                uefiPath = null
                vendorBootPath = null
            } else {
                val local = File(otaUrl)
                if (!local.isFile) throw IOException("OTA file not found: $otaUrl")
                inputPath = local.absolutePath
                xblPath = null
                uefiPath = null
                vendorBootPath = null
            }

            parsedFile.delete()
            val command = mutableListOf<String>()
            command += extractBin.absolutePath
            command += inputPath
            if (xblPath != null) {
                command += "--xbl-config"
                command += xblPath
            }
            if (uefiPath != null) {
                command += "--uefi"
                command += uefiPath
            }
            if (vendorBootPath != null) {
                command += "--vendor-boot"
                command += vendorBootPath
            }
            command += listOf(
                "--format", "conf",
                "--out", parsedFile.absolutePath,
                "--work-dir", workDir.absolutePath,
            )
            onLog("<k> extract: $inputPath\n")
            val code = runProcess(command, workDir, ExtractTimeoutSeconds, onLog)
            onLog("<k> extract exit code=$code\n")
            if (code != 0 || !parsedFile.isFile) {
                throw IOException("profile extractor failed (exit code $code)")
            }

            val document = parsedFile.readText(StandardCharsets.UTF_8)
            val entries = userProfiles.parseEntries(document)
            val filtered = entries.filter {
                (it["release"] as? String).orEmpty().isNotEmpty()
            }
            if (filtered.isEmpty()) throw IOException("extractor output has no release profile")
            val releases = filtered.mapNotNull { it["release"] as? String }.distinct()
            if (runningRelease !in releases) {
                throw IOException(
                    "OTA profile is for ${releases.joinToString()}, not running kernel $runningRelease",
                )
            }

            val conflictNames = userProfiles.list()
                .filter { stored -> stored.releases.any { it in releases } }
                .map { it.name }
            val storedName = userProfiles.save("${releases.first()}.conf", document)
            // Drop older documents for the same release(s); newest wins anyway,
            // but this avoids stale duplicates piling up across OTA updates.
            conflictNames.filter { it != storedName }.forEach { name ->
                runCatching { File(userProfiles.directory, name).delete() }
            }
            onLog("<k> profile stored: $storedName\n")
            return storedName
        } finally {
            parsedFile.delete()
            bootFile?.delete()
            xblFile?.delete()
            uefiFile?.delete()
            vendorBootFile?.delete()
        }
    }

    private fun copyUriToWork(context: Context, uri: Uri, workDir: File, name: String): File {
        val out = File(workDir, name)
        val input = context.contentResolver.openInputStream(uri)
            ?: throw IOException("cannot open $uri")
        input.use { src ->
            FileOutputStream(out).use { dst -> src.copyTo(dst) }
        }
        if (out.length() <= 0L) throw IOException("selected file is empty: $uri")
        return out
    }

    private fun resolveKsuDaemon(
        context: Context,
        workDir: File,
        onLog: (String) -> Unit,
    ): File? {
        val nativeDir = File(context.applicationInfo.nativeLibraryDir)
        val source = listOf("libksud.so", "libapd.so")
            .map { File(nativeDir, it) }
            .firstOrNull { it.isFile }
            ?: ManagerScanner.findDaemonBinary(context.packageName, nativeDir.path)
        if (source == null) {
            onLog("<k> warning: libksud.so/libapd.so not found in ${nativeDir.absolutePath}\n")
            return null
        }
        val isApatch = source.name == "libapd.so"
        val staged = File(workDir, if (isApatch) "apd" else "ksud")
        FileInputStream(source).use { input ->
            FileOutputStream(staged).use { output -> input.copyTo(output) }
        }
        if (!staged.setExecutable(true, false)) {
            throw IOException("setExecutable failed: ${staged.absolutePath}")
        }
        onLog("<k> ${if (isApatch) "apd" else "ksud"} staged: ${staged.absolutePath}\n")
        return staged
    }

    private fun runNative(
        context: Context,
        workDir: File,
        ksud: File?,
        profileBlob: ByteArray,
        onLog: (String) -> Unit,
    ): Int {
        val binary = File(context.applicationInfo.nativeLibraryDir, NativeBinary)
        if (!binary.isFile) throw IOException("missing ${binary.absolutePath}")
        val ksuLog = File(workDir, "$KsuLogPrefix${System.currentTimeMillis()}.log")
        val nativeLog = File(workDir, NativeLogFileName)

        val command = listOf(
            binary.absolutePath,
            "--lsprivilege-app-call",
            "--enable-status-record",
        )
        val process = ProcessBuilder(command)
            .directory(workDir)
            .redirectErrorStream(true)
            .redirectOutput(nativeLog)
            .apply {
                environment()["LSPRIVILEGE_HOME"] = workDir.absolutePath
                environment()["TMPDIR"] = workDir.absolutePath
                environment()["HOME"] = workDir.absolutePath
                environment()["LSPRIVILEGE_KSU_LOG"] = ksuLog.absolutePath
                if (ksud != null) environment()["LSPRIVILEGE_KSUD"] = ksud.absolutePath
            }
            .start()

        val stdin = process.outputStream
        try {
            val length = profileBlob.size
            stdin.write(
                byteArrayOf(
                    (length ushr 24).toByte(),
                    (length ushr 16).toByte(),
                    (length ushr 8).toByte(),
                    length.toByte(),
                ),
            )
            stdin.write(profileBlob)
            stdin.flush()
        } catch (e: IOException) {
            runCatching { process.destroyForcibly() }
            throw IOException("failed to write profile frame to native process: ${e.message}")
        }

        onLog("<b> starting native: ${binary.absolutePath}\n")
        // The native process redirects its output to nativeLog and waits for a
        // status ACK on stdin; tail the file in-process to answer ACKs and log.
        val stop = java.util.concurrent.atomic.AtomicBoolean(false)
        var nativeOffset = 0L
        var ksuOffset = 0L
        val tailer = Thread {
            try {
                while (!stop.get()) {
                    nativeOffset = pumpLog(
                        nativeLog, nativeOffset,
                        onLine = { line ->
                            if (!handleStatusLine(line, stdin)) onLog(line + "\n")
                        },
                    )
                    ksuOffset = pumpLog(
                        ksuLog, ksuOffset,
                        onLine = { line -> onLog("<k> $line\n") },
                    )
                    Thread.sleep(150)
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }.apply {
            name = "ghostlock-log-tailer"
            isDaemon = true
            start()
        }

        val finished = process.waitFor(NativeTimeoutSeconds, TimeUnit.SECONDS)
        if (!finished) {
            onLog("<s> native process timeout after ${NativeTimeoutSeconds}s\n")
            process.destroy()
            if (!process.waitFor(5, TimeUnit.SECONDS)) process.destroyForcibly()
        }
        stop.set(true)
        tailer.interrupt()
        runCatching { tailer.join(2000) }
        // Final drain after the process exited.
        pumpLog(nativeLog, nativeOffset) { line ->
            if (!handleStatusLine(line, stdin)) onLog(line + "\n")
        }
        pumpLog(ksuLog, ksuOffset) { line -> onLog("<k> $line\n") }
        runCatching { stdin.close() }
        val code = if (finished) process.exitValue() else -1
        onLog("<b> native exited code=$code\n")
        return code
    }

    private fun handleStatusLine(line: String, stdin: java.io.OutputStream): Boolean {
        if (!line.startsWith(StatusMarker)) return false
        if (line.contains(StatusDisabled)) return true
        val parts = line.removePrefix(StatusMarker).trim().split(' ')
        if (parts.size >= 2) {
            runCatching {
                stdin.write(StatusAck.toByteArray(StandardCharsets.UTF_8))
                stdin.flush()
            }
        }
        return true
    }

    private fun pumpLog(file: File, offset: Long, onLine: (String) -> Unit): Long {
        if (!file.isFile) return offset
        val length = file.length()
        if (length <= offset) return offset
        return runCatching {
            java.io.RandomAccessFile(file, "r").use { raf ->
                raf.seek(offset)
                var position = offset
                val bytes = java.io.ByteArrayOutputStream()
                while (position < length) {
                    val b = raf.read()
                    if (b < 0) break
                    position++
                    when (b) {
                        '\n'.code -> {
                            onLine(bytes.toString(StandardCharsets.UTF_8.name()))
                            bytes.reset()
                        }
                        '\r'.code -> Unit
                        else -> bytes.write(b)
                    }
                }
                // Leave an incomplete trailing line for the next poll.
                position - bytes.size()
            }
        }.getOrDefault(offset)
    }

    private fun runProcess(
        command: List<String>,
        workDir: File,
        timeoutSeconds: Long,
        onLog: (String) -> Unit,
    ): Int {
        val builder = ProcessBuilder(command)
            .directory(workDir)
            .redirectErrorStream(true)
            .apply {
                environment()["LSPRIVILEGE_HOME"] = workDir.absolutePath
                environment()["TMPDIR"] = workDir.absolutePath
                environment()["HOME"] = workDir.absolutePath
            }
        val process = builder.start()
        val reader = Thread {
            try {
                process.inputStream.bufferedReader(StandardCharsets.UTF_8).useLines { lines ->
                    lines.forEach { onLog(it + "\n") }
                }
            } catch (_: IOException) {
            }
        }.apply {
            name = "ghostlock-extract-reader"
            isDaemon = true
            start()
        }
        val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
        if (!finished) {
            process.destroy()
            if (!process.waitFor(5, TimeUnit.SECONDS)) process.destroyForcibly()
        }
        runCatching { reader.join(3000) }
        return if (finished) process.exitValue() else -1
    }

    private fun markDirtyBoot(dirtyFile: File, bootId: String?, strategyId: String, reason: String) {
        val id = bootId ?: return
        val record = DirtyBootRecord(
            bootId = id,
            strategyId = strategyId,
            reason = reason,
            recordedAt = System.currentTimeMillis(),
        )
        runCatching {
            dirtyFile.writeText(
                DirtyBootStateCodec.encode(record),
                StandardCharsets.UTF_8,
            )
        }
    }

    private fun detectCpuPair(): CpuPair {
        val online = parseCpuList(readSysFile("/sys/devices/system/cpu/online"))
        val pairs = online
            .groupBy { readMaxFreq(it) }
            .filterKeys { it > 0L }
            .toSortedMap(compareByDescending { it })
        for ((_, cluster) in pairs) {
            val pair = cluster.sorted().chunked(2).firstOrNull { it.size == 2 } ?: continue
            return CpuPair(pair[0], pair[1])
        }
        return CpuPair(0, 1)
    }

    private fun parseCpuList(value: String): List<Int> = value.split(',').flatMap { part ->
        val range = part.trim().split('-').mapNotNull { it.toIntOrNull() }
        when (range.size) {
            1 -> range
            2 -> (range[0]..range[1]).toList()
            else -> emptyList()
        }
    }

    private fun readMaxFreq(cpu: Int): Long =
        readSysFile("/sys/devices/system/cpu/cpu$cpu/cpufreq/cpuinfo_max_freq").toLongOrNull() ?: -1L

    private fun readSysFile(path: String): String =
        File(path).takeIf { it.isFile }?.useLines { it.firstOrNull()?.trim().orEmpty() } ?: ""

    private fun resolveSocName(): String {
        fun prop(key: String): String = try {
            val properties = Class.forName("android.os.SystemProperties")
            properties.getMethod("get", String::class.java).invoke(null, key) as? String ?: ""
        } catch (_: Throwable) {
            ""
        }
        fun valid(value: String?): String? =
            value?.trim()?.takeIf { it.isNotEmpty() && !it.contains("unknown", true) && !it.contains("null", true) }

        return listOf(
            prop("ro.soc.manufacturer"),
            prop("ro.soc.model"),
        ).mapNotNull(::valid).joinToString(" ").ifBlank { "unknown" }
    }
}
