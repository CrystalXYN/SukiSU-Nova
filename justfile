alias bk := build_ksud
alias bm := build_manager

# 国内网络下 rustup 默认走 rsproxy 镜像；显式 export 过就以环境变量为准
export RUSTUP_DIST_SERVER := env("RUSTUP_DIST_SERVER", "https://rsproxy.cn")
export RUSTUP_UPDATE_ROOT := env("RUSTUP_UPDATE_ROOT", "https://rsproxy.cn/rustup")

# 装 stable + Android target + riscv64 用的 nightly（含 rust-src）
setup-rust:
    bash scripts/dev/setup-rust.sh

build_ksud:
    cross build --target aarch64-linux-android --release

build_manager: build_ksud
    cp target/aarch64-linux-android/release/ksud manager/app/src/main/jniLibs/arm64-v8a/libksud.so
    cd manager && ./gradlew aDebug

clippy:
    cargo fmt
    cross clippy --target aarch64-linux-android --release

# 只编 arm64-v8a 的 debug APK（不重编 ksud），用于验证 APK 功能；
# exploits 可传 dirtyfrag / ghostlock / cve98260 / none（默认全编）：just apk-fast cve98260
apk-fast exploits="dirtyfrag,ghostlock,cve98260":
    cd manager && ./gradlew :app:assembleDebug -PksuAbi=arm64-v8a -PksuExploits={{exploits}}
