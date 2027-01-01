#!/usr/bin/env bash
# Build one KernelSU built-in LKM (kernel/kernelsu.ko) against a GKI source tree.
#
# Usage: kernel/build-gki-lkm.sh <KMI> <output.ko>
#
# The GKI source is shallow-cloned from the official AOSP kernel manifest,
# prepared in a separate output directory, used to build kernel/, and then
# deleted when this script exits (success or failure) to save runner disk space.
set -euo pipefail

KMI="${1:?usage: $0 <kmi> <output.ko>}"
OUT_KO="${2:?usage: $0 <kmi> <output.ko>}"
OUT_KO="$(realpath -m -- "$OUT_KO")"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JOBS="${JOBS:-$(nproc)}"
GKI_WORK_ROOT="${GKI_WORK_ROOT:-${RUNNER_TEMP:-/tmp}}"
WORK_DIR="$GKI_WORK_ROOT/gki-lkm-$KMI"

cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/src" "$(dirname "$OUT_KO")"

if ! command -v repo >/dev/null 2>&1; then
  mkdir -p "$WORK_DIR/bin"
  curl -fsSL https://storage.googleapis.com/git-repo-downloads/repo -o "$WORK_DIR/bin/repo"
  chmod +x "$WORK_DIR/bin/repo"
  export PATH="$WORK_DIR/bin:$PATH"
fi

cd "$WORK_DIR/src"
repo init --depth=1 \
  -u https://android.googlesource.com/kernel/manifest \
  -b "common-${KMI}" \
  --repo-url=https://gerrit.googlesource.com/git-repo
# 只同步内核源码，不拉 manifest 里的 prebuilt clang/其他工具链；clang 用系统 apt 安装的。
repo sync -c --no-tags -j"$JOBS" common

COMMON="$WORK_DIR/src/common"
echo "[gki-lkm] GKI source synced to $WORK_DIR/src"
if [ ! -f "$COMMON/Makefile" ]; then
  echo "[gki-lkm] missing $COMMON/Makefile" >&2
  ls -la "$WORK_DIR/src" >&2 || true
  find "$WORK_DIR/src" -maxdepth 2 -name Makefile >&2 | head -n 20 || true
  exit 1
fi

CLANG_ROOT="$WORK_DIR/src/prebuilts/clang/host/linux-x86"
CLANG_BIN=""
if [ -d "$CLANG_ROOT" ]; then
  CLANG_VERSION=""
  for cfg in "$COMMON/build.config.constants" "$COMMON/build.config.common"; do
    if [ -f "$cfg" ]; then
      CLANG_VERSION="$(sed -n 's/^CLANG_VERSION=//p' "$cfg" | head -n 1)"
      [ -n "$CLANG_VERSION" ] && break
    fi
  done
  CLANG_DIR=""
  if [ -n "$CLANG_VERSION" ] && [ -x "$CLANG_ROOT/clang-${CLANG_VERSION}/bin/clang" ]; then
    CLANG_DIR="$CLANG_ROOT/clang-${CLANG_VERSION}"
  else
    CLANG_DIR="$(find "$CLANG_ROOT" -maxdepth 1 -type d -name 'clang-*' | sort -V | tail -n 1 || true)"
  fi
  if [ -n "$CLANG_DIR" ] && [ -x "$CLANG_DIR/bin/clang" ]; then
    CLANG_BIN="$CLANG_DIR/bin"
    export PATH="$CLANG_BIN:$PATH"
    echo "[gki-lkm] using GKI prebuilt clang: $CLANG_BIN"
  fi
fi
if [ -z "$CLANG_BIN" ]; then
  echo "[gki-lkm] GKI prebuilt clang not found; falling back to system clang/LLVM"
fi
if ! command -v clang >/dev/null 2>&1; then
  echo "[gki-lkm] clang not found in PATH" >&2
  exit 1
fi
if ! command -v llvm-strip >/dev/null 2>&1; then
  for strip_bin in /usr/lib/llvm-*/bin/llvm-strip; do
    if [ -x "$strip_bin" ]; then
      export PATH="$(dirname "$strip_bin"):$PATH"
      break
    fi
  done
fi
if ! command -v llvm-strip >/dev/null 2>&1; then
  echo "[gki-lkm] llvm-strip not found in PATH" >&2
  exit 1
fi
echo "[gki-lkm] toolchain: $(command -v clang) | $(clang --version | head -n 1) | $(command -v llvm-strip)"

KDIR="$WORK_DIR/kdir/$KMI"
mkdir -p "$KDIR"
MAKE=(make -C "$COMMON" "O=$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- LLVM=1)
"${MAKE[@]}" gki_defconfig
"$COMMON/scripts/config" --file "$KDIR/.config" \
  -d LTO_CLANG -e LTO_NONE \
  -d LTO_CLANG_THIN -d LTO_CLANG_FULL -d THINLTO \
  -d RUST
case "$KMI" in
  android16-6.12|android17-6.18)
    "$COMMON/scripts/config" --file "$KDIR/.config" -e CONFIG_CFI_ICALL_NORMALIZE_INTEGERS
    ;;
esac
"${MAKE[@]}" olddefconfig
"${MAKE[@]}" -j"$JOBS" modules_prepare
"${MAKE[@]}" -j"$JOBS" security/selinux/built-in.a

KERNEL_DIR="$REPO_ROOT/kernel"
KSU_MAKE_ARGS=(
  "CONFIG_KSU=m"
  "CONFIG_KPM=y"
  "KBUILD_MODPOST_WARN=1"
  "KSU_VERSION=${KSU_VERSION_CODE:-30997}"
  "KSU_RELEASE_VER=3.0.0"
  "RELEASE_COMMITS=0"
  "KSU_BUILD_REF=release"
)
if [ -n "${KSU_EXPECTED_SIZE:-}" ]; then
  KSU_MAKE_ARGS+=("KSU_EXPECTED_SIZE=$KSU_EXPECTED_SIZE")
fi
if [ -n "${KSU_EXPECTED_HASH:-}" ]; then
  KSU_MAKE_ARGS+=("KSU_EXPECTED_HASH=$KSU_EXPECTED_HASH")
fi
echo "[gki-lkm] signature size=${KSU_EXPECTED_SIZE:-<default>} hash=${KSU_EXPECTED_HASH:-<default>}"
if [ "$KMI" = "android17-6.18" ]; then
  "${MAKE[@]}" -j"$JOBS" "M=$KERNEL_DIR" "MO=$KERNEL_DIR" "${KSU_MAKE_ARGS[@]}" modules
else
  "${MAKE[@]}" -j"$JOBS" "M=$KERNEL_DIR" "${KSU_MAKE_ARGS[@]}" modules
fi

BUILT="$KERNEL_DIR/kernelsu.ko"
test -s "$BUILT"
cp "$BUILT" "$OUT_KO"
llvm-strip -d "$OUT_KO"
test -s "$OUT_KO"
echo "[gki-lkm] built $OUT_KO ($(stat -c %s "$OUT_KO") bytes) for $KMI"
