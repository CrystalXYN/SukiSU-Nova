# Protobuf
-shrinkunusedprotofields

# Commons-compress
-dontwarn com.github.luben.zstd.**

# WebView reflects into @JavascriptInterface methods.
-keepclassmembers class com.sukisu.nova.ui.component.background.DynamicWallpaperBridge {
    @android.webkit.JavascriptInterface <methods>;
}

# TypeSafe Config (HOCON parser used by ghostlock/LSPrivilege profiles)
-keep class com.typesafe.config.** { *; }
-dontwarn com.typesafe.config.**

# Shizuku binder API used by uhidroot
-keep class rikka.shizuku.** { *; }
-keep class moe.shizuku.server.** { *; }
-dontwarn rikka.shizuku.**
-dontwarn moe.shizuku.server.**
