# SukiSU-Nova 构建说明（build.md）

本文说明在本仓库里构建 **manager APK**（管理器）和它依赖的 **LKM 内核模块 / ksuinit / ksud**（C/Rust）需要哪些工具、怎么一步步编出来。仓库不再内置预编译的 8 个 LKM `.ko`、`ksuinit` 和 `libksud.so`，全部改为从源码构建；也可以直接运行 GitHub Actions 工作流 `.github/workflows/build-arm64-release.yml` 一键构建 arm64 release 全套产物。GitHub Actions 使用官方源（不配置国内镜像），KPM 工具/模块已直接放进源码树，不联网下载。

---

## 一、需要装什么

### 1. 基础工具

| 工具 | 版本/要求 | 用途 |
| --- | --- | --- |
| JDK | **21**（`JAVA_HOME` 指向 21） | Gradle、Kotlin、AGP |
| Python 3 | 任意 3.x | 生成 `.cargo/config.toml`、部分收尾脚本 |
| git | 带 `.git` 历史的仓库 | Gradle 读 `git rev-list --count HEAD` 算 versionCode、读 tag 算 versionName |
| curl / unzip | 任意 | 初始化脚本 |

> 注意：从 tar 包解出来没有 `.git` 时 Gradle 会在配置阶段失败。若是解压得到的目录，先在仓库根目录执行 `git init && git add -A && git commit -m init`（或重新 `git clone`）。

### 2. Android SDK / NDK（直连下载即可，不进镜像）

用 Android Studio 的 SDK Manager 或 `sdkmanager` 装这些（版本在 `manager/build.gradle.kts`、`manager/gradle/libs.versions.toml` 里固定）：

| 组件 | 版本 |
| --- | --- |
| Platform | `platforms;android-37.2`（`compileSdk = 37`，`minorApiLevel = 2`；`android-37.0` 可作兜底） |
| Build-Tools | `build-tools;37.0.0` |
| NDK | `ndk;30.0.16248370` |
| CMake | `cmake;3.22.1`（或更新，AGP 9.5 要求 ≥ 3.22；装 SDK 的 cmake 包会自带 Ninja） |
| Platform-Tools | 随意（`adb` 用） |

环境变量：`ANDROID_HOME`（或 `ANDROID_SDK_ROOT`）指向 SDK 根目录，`ANDROID_NDK_HOME=$ANDROID_HOME/ndk/30.0.16248370`。

### 3. Rust 工具链

- stable（≥ 1.85，Cargo workspace 用 `edition = "2024"`）
- target：`aarch64-linux-android`、`armv7-linux-androideabi`、`x86_64-linux-android`（编 riscv64 时额外需要 `nightly-2026-09-23` + `rust-src`）

仓库自带脚本 `scripts/dev/setup-rust.sh` 会一次装好，并且默认走 `rsproxy.cn`：

```bash
bash scripts/dev/setup-rust.sh
# 脚本把 ~/.cargo/bin 加了默认 PATH 但不改 shell 配置，如未加入请自行：
export PATH="$HOME/.cargo/bin:$PATH"
```

它做的事：设置 `RUSTUP_DIST_SERVER=https://rsproxy.cn`、`RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup` → 没 rustup 就用 rsproxy 的 `rustup-init.sh` 安装 → 装 `stable`（含 clippy/rustfmt）和 3 个 Android target → 装 `nightly-2026-09-23`（带 `rust-src`）并补 nightly 的 target → `rustup default stable`。

### 4. 生成 `.cargo/config.toml`（crates.io 镜像 + NDK 链接器）

```bash
cd <仓库根目录>
python3 scripts/dev/setup_cargo_config.py --ndk-root "$ANDROID_NDK_HOME"
```

会生成 `.cargo/config.toml`（该文件在 `.gitignore` 里，每次新环境都要生成一次），内容包含：

- `aarch64-linux-android` / `x86_64-linux-android` 的 NDK clang 链接器、`CC_*`/`CXX_*`/`AR_*`/`BINDGEN_EXTRA_CLANG_ARGS_*`
- crates.io 替换为 **rsproxy**（`sparse+https://rsproxy.cn/index/`）和 `net.git-fetch-with-cli = true`

---

## 二、网络与镜像说明

| 环节 | 源 |
| --- | --- |
| Gradle 插件 / 依赖 | `manager/settings.gradle.kts`：阿里云 `google`、`gradle-plugin`、`central`、`public` 排最前，官方源在后兜底 |
| Gradle 发行包 | `manager/gradle/wrapper/gradle-wrapper.properties` 指向腾讯云镜像 `gradle-9.9.3-bin.zip` |
| crates.io | 上述 `.cargo/config.toml` 里的 rsproxy |
| GitHub git 依赖（libc、adb_client、android-bootimg、java-properties、ksu_props、rustix、kernlog、payload_extract_rs） | `Cargo.toml` / `Cargo.lock` / `.gitmodules` 直连 `https://github.com/`（GitHub Actions runner 在国外，不走代理） |
| Rustup 下载 | `scripts/dev/setup-rust.sh`、`.github/scripts/setup-rust-build.sh` 默认设 rsproxy 变量 |
| KPM | **完全本地**：`manager/app/src/main/jniLibs/arm64-v8a/libkptools.so`、`assets/kpm/kpimg`、`assets/kpm/modules/kpm-*.ko`（9 个，含 android17-6.18 的 kg5/kg6 两个变体），构建时没有任何下载任务 |

仍会访问外网/无国内镜像的两处：Gradle 的 `com.github.topjohnwu.libsu`（只在 JitPack，首次解析成功后走 Gradle 缓存，可 `--offline`）；Android SDK/NDK 组件本身（直连下载即可）。

---

## 三、构建 LKM / ksuinit / ksud（全部从源码）

仓库不再包含任何预编译的 LKM、ksuinit 或 ksud。ksud 编好后以 `libksud.so` 的名字放进 manager 的 `jniLibs`；同时 ksud 会把 `userspace/ksud/bin/<arch>/` 下的 LKM `.ko` 和 `ksuinit` 通过 rust-embed 内嵌进二进制，所以**必须先准备好这两类文件再编 ksud**。

### 0. 构建 arm64 LKM 内核模块（`kernelsu.ko`）

当前源码按 KMI 生成 8 个 arm64 模块：`android12-5.10`、`android13-5.10`、`android13-5.15`、`android14-5.15`、`android14-6.1`、`android15-6.6`、`android16-6.12`、`android17-6.18`。

不依赖 DDK 镜像，直接从官方 AOSP GKI 源码构建：对每个 KMI 浅克隆一份 `common-<KMI>` 源码，准备独立的 KDIR，调用 `kernel/` 目录的 Kbuild 构建 `kernelsu.ko`，构建完成后脚本会自动删除 GKI 源码和 KDIR，避免占用磁盘。

```bash
# 单独构建某个 KMI（输出到 out/<KMI>_kernelsu.ko）
kernel/build-gki-lkm.sh android15-6.6 out/android15-6.6_kernelsu.ko
```

需要本机具备：`git`、`repo`（脚本会自动下载官方 repo 启动器）、`make`、`clang`（优先使用 GKI 源码树里的 `prebuilts/clang`）、`flex`、`bison`、`bc`、`libssl-dev`、`libelf-dev`、`cpio`、`rsync`。工作流 `.github/workflows/build-arm64-release.yml` 会自动构建全部 8 个 KMI。

### 1. 构建 arm64 ksuinit 并准备内嵌文件

```bash
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/30.0.16248370"
source .github/scripts/setup-rust-build.sh aarch64-linux-android 26
builtins="$($CLANG_PATH --print-resource-dir)/lib/linux/libclang_rt.builtins-aarch64-android.a"
test -f "$builtins"
export RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wno-unused-command-line-argument -C link-arg=$builtins"
cargo build --package ksuinit --target aarch64-linux-android --release
mkdir -p userspace/ksud/bin/aarch64
cp target/aarch64-linux-android/release/ksuinit userspace/ksud/bin/aarch64/ksuinit
# 把上一步生成的 8 个 arm64 *_kernelsu.ko 也拷进同一个目录
cp out/*.ko userspace/ksud/bin/aarch64/
```

`userspace/ksud/bin/aarch64/` 里应至少有 `ksuinit` 和 8 个 `*_kernelsu.ko`（此外还有仓库自带的 busybox/waitsys/bootctl）。这些文件都受 `.gitignore` 保护，不会提交到仓库。

### 2. 构建 ksud（Rust）

ksud 是管理器运行时需要的守护进程，编好后以 `libksud.so` 的名字放进 manager 的 `jniLibs`。至少需要 **arm64-v8a**，要出完整多架构 APK 则同编 armv7 / x86_64（riscv64 可选）；本仓库的 Release 工作流只构建 arm64。

### 方式 A：手动 cargo（等价 CI 做法，最稳）

每个 target 都先 `source` 仓库的环境脚本，它导出 `CC_* / CXX_* / AR_* / CARGO_TARGET_*_LINKER / BINDGEN_EXTRA_CLANG_ARGS_*`（API level 与 CI 一致）：

```bash
cd <仓库根目录>
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/30.0.16248370"

# arm64（aarch64）
source .github/scripts/setup-rust-build.sh aarch64-linux-android 26
cargo build --target aarch64-linux-android --release --manifest-path ./userspace/ksud/Cargo.toml

# armv7
source .github/scripts/setup-rust-build.sh armv7-linux-androideabi 26
cargo build --target armv7-linux-androideabi --release --manifest-path ./userspace/ksud/Cargo.toml

# x86_64
source .github/scripts/setup-rust-build.sh x86_64-linux-android 26
cargo build --target x86_64-linux-android --release --manifest-path ./userspace/ksud/Cargo.toml

# riscv64（可选；无预编译 std，必须 nightly + build-std，API 35）
source .github/scripts/setup-rust-build.sh riscv64-linux-android 35
BUILTINS="$($CLANG_PATH --print-resource-dir)/lib/linux/libclang_rt.builtins-riscv64-android.a"
test -f "$BUILTINS"
cargo +nightly-2026-09-23 build --config .github/riscv64-cargo.toml \
  -Z build-std=std,panic_abort --target riscv64-linux-android --release \
  --manifest-path ./userspace/ksud/Cargo.toml
```

产物：`target/<triple>/release/ksud`。

### 方式 B：`just` + `cross`

`justfile` 里已有 `build_ksud` / `build_manager` / `clippy`，走 `cross build`（需要先 `cargo install cross --locked`，并已在 justfile 里默认导出 rsproxy 的 rustup 变量）：

```bash
just build_ksud     # cross build --target aarch64-linux-android --release
```

### 把 ksud 放进 manager

```bash
cp target/aarch64-linux-android/release/ksud      manager/app/src/main/jniLibs/arm64-v8a/libksud.so
cp target/armv7-linux-androideabi/release/ksud    manager/app/src/main/jniLibs/armeabi-v7a/libksud.so   # 按需
cp target/x86_64-linux-android/release/ksud       manager/app/src/main/jniLibs/x86_64/libksud.so        # 按需
```

> `jniLibs/.gitignore` 里有 `*.so`，所以这些 `.so` 不会出现在 `git status` 里；只要文件在工作区就行。CI 在打包前还会把 `"libksud.so"` 这个名字随机化，本地构建不需要，保留 `libksud.so` 即可（`DirtyFragRunner`、`UhidrootRunner` 都会从 `nativeLibraryDir` 找它）。

### 其他架构的 ksuinit

`workflow` 只构建 arm64；如需 arm / x86_64 / riscv64，按 `.github/workflows/ksuinit.yml` 的循环用同样方式编译，产物放进 `userspace/ksud/bin/<arch>/` 后重新编对应架构的 ksud 才会内嵌。

---

## 四、构建 manager APK（Gradle + NDK/CMake）

`manager/` 是一个独立 Gradle 工程（AGP 9.5.3、Kotlin 2.5.0、JDK 21、Gradle 9.9.3）。原生部分（`libkernelsu.so`、`libadbroot.so`，以及仅 arm64 的 DirtyFrag `libdfroot.so` / `libbootstrap.so`、Ghostlock `liblsprivilege.so`，和 uhidroot 预编译资产）由 Gradle 调 NDK 的 CMake 编译，无需手动编。

> 在构建 APK 前，必须先把按第三节编好的 `libksud.so`（以及内嵌在它里面的 LKM/ksuinit）放到 `manager/app/src/main/jniLibs/arm64-v8a/libksud.so`；仓库不再提供预编译的 `libksud.so`。

### 1. 配置签名

`apksign` 插件从 Gradle 属性读签名，不配就无法正确出 release 包。先造一个本地 keystore：

```bash
keytool -genkeypair -v -keystore manager/key.jks -storetype PKCS12 \
  -alias key0 -keyalg RSA -keysize 2048 -validity 10000 \
  -storepass 123456 -keypass 123456 -dname "CN=SukiSU-Nova, OU=Dev, O=Dev, L=CN, ST=CN, C=CN"
```

把下面四项写进 `manager/gradle.properties`（格式见 `manager/sign.example.properties`，`KEYSTORE_FILE` 相对 `manager/` 目录）：

```properties
KEYSTORE_FILE=key.jks
KEYSTORE_PASSWORD=123456
KEY_ALIAS=key0
KEY_PASSWORD=123456
```

### 2. 构建

```bash
cd manager
# Release 包（非 debug）
./gradlew assembleRelease
# 只出 arm64 的 Release 包（与 GitHub Action 一致）
./gradlew assembleRelease -PksuAbi=arm64-v8a
# 只想要 debug 包（不用配签名）：
./gradlew assembleDebug
```

产物：

- release：`manager/app/build/outputs/apk/release/*.apk`
- debug：`manager/app/build/outputs/apk/debug/*.apk`

可选参数（`-P` 或环境变量）：

- `-PIS_PR_BUILD=true`：改包名 `com.sukisu.nova.pr`、应用名 "SukiSU PR"
- `-PKSU_PACKAGE_NAME=...` / `-PKSU_NAME=...`：自定义包名/应用名
- `-PksuAbi=arm64-v8a`：只编 arm64 ABI（默认 4 个 ABI）
- 离线构建（首次依赖已缓存后）：`./gradlew --offline assembleRelease`

也可以用 Android Studio 直接打开 `manager/` 目录，Gradle JDK 选 21，先按上面放好 `libksud.so` 再 Run/Build。

---

## 五、一键流程（最小可用）

```bash
# 0) 环境
export ANDROID_HOME=/path/to/sdk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/30.0.16248370"
export JAVA_HOME=/path/to/jdk-21
export PATH="$JAVA_HOME/bin:$HOME/.cargo/bin:$PATH"

# 1) Rust 工具链 + cargo 配置
bash scripts/dev/setup-rust.sh
python3 scripts/dev/setup_cargo_config.py --ndk-root "$ANDROID_NDK_HOME"

# 2) 准备内嵌资产：ksuinit + LKM .ko（见第三节，LKM 需先用 kernel/build-gki-lkm.sh 从 GKI 源码构建）
source .github/scripts/setup-rust-build.sh aarch64-linux-android 26
builtins="$($CLANG_PATH --print-resource-dir)/lib/linux/libclang_rt.builtins-aarch64-android.a"
export RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wno-unused-command-line-argument -C link-arg=$builtins"
cargo build --package ksuinit --target aarch64-linux-android --release
mkdir -p userspace/ksud/bin/aarch64
cp target/aarch64-linux-android/release/ksuinit userspace/ksud/bin/aarch64/ksuinit
cp out/*.ko userspace/ksud/bin/aarch64/

# 3) 编 ksud 并放进 manager（至少 arm64）
source .github/scripts/setup-rust-build.sh aarch64-linux-android 26
cargo build --package ksud --target aarch64-linux-android --release
mkdir -p manager/app/src/main/jniLibs/arm64-v8a
cp target/aarch64-linux-android/release/ksud manager/app/src/main/jniLibs/arm64-v8a/libksud.so

# 4) 签名 + 编 APK（arm64 release）
keytool -genkeypair -keystore manager/key.jks -storetype PKCS12 -alias key0 \
  -keyalg RSA -keysize 2048 -validity 10000 -storepass 123456 -keypass 123456 \
  -dname "CN=SukiSU-Nova, OU=Dev, O=Dev, L=CN, ST=CN, C=CN"
cat >> manager/gradle.properties <<'EOF'
KEYSTORE_FILE=key.jks
KEYSTORE_PASSWORD=123456
KEY_ALIAS=key0
KEY_PASSWORD=123456
EOF
cd manager && ./gradlew assembleRelease -PksuAbi=arm64-v8a
```

---

## 六、常见问题

- **Gradle 报 `git rev-list` / versionCode 相关错误**：仓库不是 git 工作区或没有提交，见第一节。
- **`.cargo/config.toml` 缺失或指向旧 NDK**：重跑 `python3 scripts/dev/setup_cargo_config.py --ndk-root "$ANDROID_NDK_HOME"`（脚本默认不覆盖已有文件，加 `--force`）。
- **CMake 报 `Missing variable CMAKE_ASM_COMPILE_OBJECT` / C++ 头冲突**：确认 NDK 是 `30.0.16248370`、CMake 是 SDK 里的 `cmake;3.22.1` 及以上；仓库里 `cpp/CMakeLists.txt` 已写 `project("kernelsu" LANGUAGES C CXX ASM)`，`ghostlock/CMakeLists.txt` 已用 `set_property(DIRECTORY PROPERTY LINK_LIBRARIES "")` 隔离父目录的 libc++。
- **KPM 相关**：现在没有 `downloadKpmTools` / `bundleKpmModules` 任务了，KPM 工具与 `.ko` 随源码一起打包；要替换版本就直接改 `manager/app/src/main/jniLibs/arm64-v8a/libkptools.so`、`assets/kpm/kpimg`、`assets/kpm/modules/kpm-*.ko`。
- **libsu 拉不到**：它只在 JitPack，国内没有可用镜像；首次需要直连或已有 Gradle 缓存（`GRADLE_USER_HOME`）。
- **CI 参考**：GitHub Actions 一键构建看 `.github/workflows/build-arm64-release.yml`（输出 `ksuinit`、`ksud`、全部 KMI 的 `.ko` 和 arm64 release APK，并汇总成 `sukisu-nova-arm64-release.zip`）。配置仓库 Secrets `KEYSTORE`（base64 的 JKS/PKCS12）、`KEY_ALIAS`、`KEYSTORE_PASSWORD`、`KEY_PASSWORD` 可正式签名；未配置时会为本次运行生成一把临时 release 签名。

> **签名必须与内核模块匹配**：KernelSU 内核模块会把管理器证书的 size 和 SHA-256 编译进 `kernelsu.ko`。工作流现在先用同一把 key 导出证书指纹，再通过 `KSU_EXPECTED_SIZE` / `KSU_EXPECTED_HASH` 传给 8 个 LKM 构建任务，因此同一次运行产出的 APK 和 `.ko` 是匹配的。如果临时 root 后只卸载/重装管理器（换了一把签名不同的 APK），却没有同步更新正在使用的 `kernelsu.ko`，就会出现 `lsmod` 能看到 `kernelsu`、但管理器内核 `is_manager_apk()` 验签失败、界面显示“未安装”的现象；此时必须更新为签名匹配的模块，或配置固定的 `KEYSTORE` Secrets 重新构建整套产物。

---

## 七、只验证功能时怎么快

完整 release 包慢主要慢在：R8 代码压缩 + 资源压缩、4 个 ABI 的原生编译、Release 原生开启的 `-flto`/`-Oz`，以及每次用 `just build_manager` 顺带重编 ksud。只验证功能（例如临时 root 的界面/日志/利用流程）时：

```bash
# 1) 仓库不再内置预编译 libksud.so：首次或改 Rust 后按第三节准备 ksuinit + 8 个 .ko，
#    再编译 ksud 并放进 manager：
source .github/scripts/setup-rust-build.sh aarch64-linux-android 26
cargo build --package ksud --target aarch64-linux-android --release
cp target/aarch64-linux-android/release/ksud manager/app/src/main/jniLibs/arm64-v8a/libksud.so

# 2) 只编 arm64 的 debug 包：不跑 R8/资源压缩/LTO，跳过 armeabi-v7a/x86_64/riscv64
cd manager
./gradlew :app:assembleDebug -PksuAbi=arm64-v8a --offline
```

- 产物在 `manager/app/build/outputs/apk/debug/`。
- `-PksuAbi=arm64-v8a` 是 `build.gradle.kts` 里新增的开关，只限制 `abiFilters`；不传就是原来 4 个 ABI。要验证其它架构换名字即可（`armeabi-v7a` / `x86_64` / `riscv64`，但 dirtyfrag/ghostlock/cve98260 原生只有 arm64）。
- `--offline` 依赖首次已缓存时有效，能省掉 Gradle 每次检查阿里云源和 JitPack 的时间；改了依赖版本就去掉。
- 不要 `./gradlew clean`，也不要换目录从 tar 包重新解压后构建——保留同一份工作目录，Kotlin 增量编译和 `app/.cxx` 里的 CMake 目标文件都能复用，第二次起只重编改过的文件。拿到新的源码包时要**覆盖解压到同一个目录**（`tar -xf 包.tar.gz -C 已有目录的父目录` 覆盖 `SukiSU-Nova/`），不要另建新目录，否则 Gradle/CMake 缓存全部失效、回到全量构建。
- 只验证界面/日志/参数拼装等 APK 功能、不跑利用原生代码时，再加 `-PksuExploits=none`（跳过 DirtyFrag、Ghostlock、CVE-2026-98260 的全部原生代码）；只测某一个漏洞时用 `-PksuExploits=dirtyfrag`、`ghostlock` 或 `cve98260`，其它不会编译（Ghostlock 的 C++23 文件最多，跳过它最省时间）。不传默认 `dirtyfrag,ghostlock,cve98260` 全编。注意 `none` 时 APK 里没有 `libdfroot.so`/`liblsprivilege.so`/`libcve98260.so`，临时 root 利用本身不可用，只能验证界面/流程。
- 临时 root 页新增本地 `boot.img` 选择：Ghostlock/LSPrivilege、CVE-2026-98260、CVE-2026-99491 都支持本地 boot.img；Ghostlock 与 98260 还可附加 `xbl_config.img`、`uefi.img`、`vendor_boot.img`（98260 的 `bootimg_to_profile` 已支持 `--xbl-config/--uefi/--vendor-boot` 恢复 PHYS_OFFSET 并重算 `page_offset`）。98260 也支持 OTA 链接：先用 `OtaPayloadExtractor` 提取 boot/xbl_config，再用 `bootimg_to_profile` 生成 HOCON profile，写入 `/data/local/tmp/98260/profile.conf` 后由 98260 启动时自动加载，不传 `--profile`。99491 可用本地 boot.img 走 `CalibRunner` 校准 profile，也可继续用 OTA 链接；OTA 输入框只对 98260/Ghostlock/99491 显示，DirtyFrag/DirtyWrap 不再显示无用的 OTA 输入。`cpp/cve98260/devices/` 内置 6 张内核偏移表（每张编一个 `libc98260_N.so` 可执行文件，按 `uname -r` 精确匹配），命中内置表时不需要 boot.img。98260 本身永远无参数启动（自动校准 A/B、UAF、关 SELinux、提权、ksud late-load；日志写入 `/data/local/tmp/98260-logs/98260-run.log` 并实时回显到 Flash 页面）。
- 临时 root 页新增 `CVE-2026-145930`（DirtyWrap）入口：不需要 boot.img/OTA，直接使用内置策略 `assets/kernel_profiles/dirtywrap-default.conf`。所需的 8 个 KMI 模块 `dirtywrap-android*.ko` 与 `dirtywrap-crash-dump-helper` 已放入 `manager/app/src/main/assets/dirtywrap/`，运行时由 `DirtyWrapArtifactStager` 按当前内核 KMI 暂存到 `filesDir/dirtywrap`；不重新构建这些资产时无需安装 Android NDK 之外的任何东西，也不联网。若需重建这些 `.ko`，用 `ghostlock-app` 的 `python3 build.py kernel --module cve_2026_145930`（GKI TUNA 镜像源码构建）后把产物复制回 `assets/dirtywrap/`。
- 等价命令：
  ```bash
  cd manager
  ./gradlew :app:assembleDebug -PksuAbi=arm64-v8a -PksuExploits=dirtyfrag --offline
  # 或
  just apk-fast               # 默认三个漏洞都编
  just apk-fast ghostlock     # 只编 ghostlock
  just apk-fast cve98260      # 只编 cve98260
  just apk-fast none          # 只验证 APK 功能
  ```
- 改的是 Rust（ksud）才需要回到第 1 步；只改 Kotlin/资源/原生 C++ 时直接第 2 步即可。C++ 只改了一个漏洞的目录时，传只编那个漏洞的 `-PksuExploits=...` 可避免 CMake 去重编另一个。
