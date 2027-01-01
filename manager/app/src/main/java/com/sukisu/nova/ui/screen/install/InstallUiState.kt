package com.sukisu.nova.ui.screen.install

import androidx.compose.runtime.Immutable
import com.sukisu.nova.ui.kernelFlash.KpmPatchOption
import com.sukisu.nova.ui.util.LkmSelection
import com.sukisu.nova.ui.util.vermagicMatchesKernel

internal const val TEMP_ROOT_EXPLOIT_DIRTYFRAG_INDEX = 1
internal const val TEMP_ROOT_EXPLOIT_CVE98260_INDEX = 2
internal const val TEMP_ROOT_EXPLOIT_GHOSTLOCK_INDEX = 3
internal const val TEMP_ROOT_EXPLOIT_UHIDROOT_INDEX = 4
internal const val TEMP_ROOT_EXPLOIT_DIRTYWRAP_INDEX = 5

@Immutable
internal data class InstallUiState(
    val installMethod: InstallMethod?,
    val lkmSelection: LkmSelection,
    val partitionSelectionIndex: Int,
    val displayPartitions: List<String>,
    val remotePartitionSelectionIndex: Int,
    val remoteDisplayPartitions: List<String>,
    val currentKmi: String,
    val slotSuffix: String,
    val installMethodOptions: List<InstallMethod>,
    val canSelectPartition: Boolean,
    val advancedOptionsShown: Boolean,
    val allowShell: Boolean,
    val enableAdb: Boolean,
    val forceBackup: Boolean,
    val canForceBackup: Boolean,
    val kpmPatchOption: KpmPatchOption,
    val kpmBootExpanded: Boolean,
    val kpmBootUri: android.net.Uri?,
    val kpmKernelModuleEnabled: Boolean,
    val kpmKernelModuleUri: android.net.Uri?,
    val kpmKernelModuleAvailable: Boolean,
    val kpmBundledModuleAvailable: Boolean,
    /** `vermagic=` release of the selected kpm.ko, null when it cannot be read. */
    val kpmModuleVermagic: String? = null,
    /** Running `uname -r`, shown next to a mismatched module. */
    val kpmKernelRelease: String = "",
    val canPatchKpm: Boolean,
    val rootAvailable: Boolean,
    val blockModulesEnabled: Boolean,
    val blockModules: String,
    val blockModulesValid: Boolean,
    val spoofEnabled: Boolean = false,
    val spoofRelease: String,
    val spoofVersion: String,
    val tempRootShown: Boolean = false,
    val tempRootWirelessSummary: String = "",
    val tempRootTcpSummary: String = "",
    val tempRootExploitIndex: Int = 0,
    val tempRootExploitOptions: List<String> = emptyList(),
    val tempRootOtaUrl: String = "",
    val tempRootBootUri: android.net.Uri? = null,
    val tempRootXblUri: android.net.Uri? = null,
    val tempRootUefiUri: android.net.Uri? = null,
    val tempRootVendorBootUri: android.net.Uri? = null,
    /** True when CVE-2026-98260 has a built-in profile for the running kernel. */
    val tempRootCve98260Builtin: Boolean = false,
    /** True when CVE-2026-99491 has a built-in profile for the running kernel. */
    val tempRootUhidrootBuiltin: Boolean = false,
    /** True when a previously parsed profile for the running kernel is cached. */
    val tempRootCve98260Cached: Boolean = false,
    val tempRootGhostlockCached: Boolean = false,
    val tempRootUhidrootCached: Boolean = false,
    /** Exploit index with a persisted success record for the running kernel. */
    val tempRootRecommendedIndex: Int = 0,
) {
    val kpmEnabled: Boolean get() = kpmPatchOption.enabled
    val tempRootCachedProfile: Boolean
        get() = when (tempRootExploitIndex) {
            TEMP_ROOT_EXPLOIT_UHIDROOT_INDEX -> tempRootUhidrootCached
            TEMP_ROOT_EXPLOIT_CVE98260_INDEX -> tempRootCve98260Cached
            TEMP_ROOT_EXPLOIT_GHOSTLOCK_INDEX -> tempRootGhostlockCached
            else -> false
        }
    val tempRootReady: Boolean
        get() = when (tempRootExploitIndex) {
            0 -> false
            TEMP_ROOT_EXPLOIT_DIRTYFRAG_INDEX -> true
            TEMP_ROOT_EXPLOIT_DIRTYWRAP_INDEX -> true
            TEMP_ROOT_EXPLOIT_UHIDROOT_INDEX ->
                tempRootBootUri != null || tempRootOtaUrl.isNotBlank() ||
                    tempRootUhidrootBuiltin || tempRootUhidrootCached
            TEMP_ROOT_EXPLOIT_CVE98260_INDEX ->
                tempRootBootUri != null || tempRootOtaUrl.isNotBlank() ||
                    tempRootCve98260Builtin || tempRootCve98260Cached
            TEMP_ROOT_EXPLOIT_GHOSTLOCK_INDEX ->
                tempRootBootUri != null || tempRootOtaUrl.isNotBlank() ||
                    tempRootGhostlockCached
            else -> false
        }
    val canInstall: Boolean
        get() = if (installMethod == null) {
            tempRootReady || (canPatchKpm && rootAvailable &&
                (kpmEnabled || (kpmKernelModuleAvailable && kpmKernelModuleEnabled)))
        } else blockModulesValid
    val canSelectKpmBoot: Boolean
        get() = rootAvailable && kpmEnabled && !kpmKernelModuleEnabled &&
            installMethod !is InstallMethod.HorizonKernel
    val kpmModuleVermagicMatches: Boolean?
        get() = kpmModuleVermagic?.let { vermagicMatchesKernel(it, kpmKernelRelease) }
}

@Immutable
internal data class InstallScreenActions(
    val onBack: () -> Unit,
    val onDownloadFile: () -> Unit,
    val onSelectMethod: (InstallMethod) -> Unit,
    val onSelectBootImage: (InstallMethod) -> Unit,
    val onUploadLkm: () -> Unit,
    val onClearLkm: () -> Unit,
    val onSelectPartition: (Int) -> Unit,
    val onNext: () -> Unit,
    val onAdvancedOptionsClicked: () -> Unit,
    val onPatchKpmFile: () -> Unit,
    val onKpmOptionChange: (KpmPatchOption) -> Unit,
    val onToggleKpmBoot: () -> Unit,
    val onClearKpmBoot: () -> Unit,
    val onToggleKpmKernelModule: (Boolean) -> Unit,
    val onSelectKpmKernelModule: () -> Unit,
    val onClearKpmKernelModule: () -> Unit,
    val onSelectAllowShell: (Boolean) -> Unit,
    val onSelectEnableAdb: (Boolean) -> Unit,
    val onSelectForceBackup: (Boolean) -> Unit,
    val onHorizonKernelSelected: (InstallMethod.HorizonKernel) -> Unit = {},
    val onReopenSlotDialog: (InstallMethod.HorizonKernel) -> Unit = {},
    val onSelectBlockModules: (Boolean) -> Unit,
    val onBlockModulesChange: (String) -> Unit,
    val onSpoofEnabledChange: (Boolean) -> Unit,
    val onSpoofReleaseChange: (String) -> Unit,
    val onSpoofVersionChange: (String) -> Unit,
    val onTestKpmKernelModule: () -> Unit = {},
    val onRemoveKpmKernelModule: () -> Unit = {},
    val onTempRootClicked: () -> Unit = {},
    val onTempRootWirelessClicked: () -> Unit = {},
    val onTempRootTcpClicked: () -> Unit = {},
    val onTempRootExploitSelected: (Int) -> Unit = {},
    val onTempRootOtaUrlChange: (String) -> Unit = {},
    val onSelectTempRootBoot: () -> Unit = {},
    val onClearTempRootBoot: () -> Unit = {},
    val onSelectTempRootXbl: () -> Unit = {},
    val onClearTempRootXbl: () -> Unit = {},
    val onSelectTempRootUefi: () -> Unit = {},
    val onClearTempRootUefi: () -> Unit = {},
    val onSelectTempRootVendorBoot: () -> Unit = {},
    val onClearTempRootVendorBoot: () -> Unit = {},
)
