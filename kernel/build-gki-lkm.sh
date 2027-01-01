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
repo sync -c --depth=1 --no-tags -j"$JOBS"

COMMON="$WORK_DIR/src/common"
test -f "$COMMON/Makefile"

CLANG_BIN=""
if [ -d "$WORK_DIR/src/prebuilts/clang/host/linux-x86" ]; then
  CLANG_DIR="$(find "$WORK_DIR/src/prebuilts/clang/host/linux-x86" -maxdepth 1 -type d -name 'clang-*' | sort -V | tail -n 1)"
  if [ -n "$CLANG_DIR" ] && [ -x "$CLANG_DIR/bin/clang" ]; then
    CLANG_BIN="$CLANG_DIR/bin"
    export PATH="$CLANG_BIN:$PATH"
  fi
fi
command -v clang >/dev/null
command -v llvm-strip >/dev/null

KDIR="$WORK_DIR/kdir/$KMI"
mkdir -p "$KDIR"
MAKE=(make -C "$COMMON" "O=$KDIR" ARCH=arm64 LLVM=1)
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
  "KSU_VERSION=${KSU_VERSION_CODE:-30997}"
  "KSU_RELEASE_VER=3.0.0"
  "RELEASE_COMMITS=0"
  "KSU_BUILD_REF=release"
)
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
echo "Built $OUT_KO ($(stat -c %s "$OUT_KO") bytes) for $KMI"
