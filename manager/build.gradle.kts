plugins {
    alias(libs.plugins.agp.app) apply false
    alias(libs.plugins.agp.library) apply false
    alias(libs.plugins.kotlin) apply false
    alias(libs.plugins.compose.compiler) apply false
}

extra["androidMinSdkVersion"] = 24
extra["androidTargetSdkVersion"] = 37
extra["androidCompileSdkVersion"] = 37
extra["androidCompileSdkVersionMinor"] = 2
extra["androidBuildToolsVersion"] = "37.0.0"
extra["androidCompileNdkVersion"] = libs.versions.ndk.get()
extra["androidSourceCompatibility"] = JavaVersion.VERSION_21
extra["androidTargetCompatibility"] = JavaVersion.VERSION_21
extra["managerVersionCode"] = getVersionCode()
extra["managerVersionName"] = getVersionName()

fun getGitCommitCount(): Int {
    val process = Runtime.getRuntime().exec(arrayOf("git", "rev-list", "--count", "HEAD"))
    return process.inputStream.bufferedReader().use { it.readText().trim().toInt() }
}

private fun git(vararg args: String): String =
    Runtime.getRuntime().exec(arrayOf("git") + args)
        .inputStream.bufferedReader().use { it.readText().trim() }

fun getGitDescribe(): String {
    // Only strict semantic version tags such as v3.0.0 are used as the manager
    // version name. Release-asset tags like v3.0.0-arm64 and the rolling
    // `manager-ci` tag must not become the displayed version.
    val versionTag = Regex("^v\\d+\\.\\d+\\.\\d+$")
    val described = git("describe", "--tags", "--always", "--abbrev=0", "--match", "v[0-9]*")
    if (described.matches(versionTag)) {
        return described
    }
    return git("tag", "--list", "v*", "--sort=-v:refname")
        .lineSequence()
        .map { it.trim() }
        .firstOrNull { it.matches(versionTag) }
        ?: "dev"
}

fun getVersionCode(): Int {
    val commitCount = getGitCommitCount()
    val major = 3
    val end = 996
    return major * 10000 + commitCount + end
}

fun getVersionName(): String {
    val base = getGitDescribe()
    // This fork ships temporary-root support; keep the semantic base tag visible and mark
    // the build clearly in the manager UI.
    return if (base == "dev") base else "$base-临时root"
}