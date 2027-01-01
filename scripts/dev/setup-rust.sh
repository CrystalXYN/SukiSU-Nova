#!/usr/bin/env bash
# 在国内网络安装 ksud / ksuinit 所需的 Rust 工具链（默认走 rsproxy 镜像）。
#
# 用法：
#   bash scripts/dev/setup-rust.sh
#
# 做三件事：
#   1. 导出 RUSTUP_DIST_SERVER / RUSTUP_UPDATE_ROOT（已显式设置则保留用户值）
#   2. 没有 rustup 时用 rsproxy 的 rustup-init.sh 安装（不修改 PATH）
#   3. 装 stable（aarch64 / armv7 / x86_64）和 riscv64 -Z build-std 用的
#      nightly-2026-09-23（含 rust-src），清单与 .github/image/Dockerfile、
#      .github/workflows/ksud.yml 保持一致
#
# 只影响 rustup 的下载源；crates.io 镜像在 .cargo/config.toml 里，由
# scripts/dev/setup_cargo_config.py 生成。
set -euo pipefail

export RUSTUP_DIST_SERVER="${RUSTUP_DIST_SERVER:-https://rsproxy.cn}"
export RUSTUP_UPDATE_ROOT="${RUSTUP_UPDATE_ROOT:-https://rsproxy.cn/rustup}"

NIGHTLY="nightly-2026-09-23"
STABLE_TARGETS=(
	aarch64-linux-android
	armv7-linux-androideabi
	x86_64-linux-android
)
NIGHTLY_TARGETS=(
	aarch64-linux-android
	armv7-linux-androideabi
	x86_64-linux-android
	riscv64-linux-android
)

if ! command -v rustup >/dev/null 2>&1; then
	if [ -x "$HOME/.cargo/bin/rustup" ]; then
		export PATH="$HOME/.cargo/bin:$PATH"
	else
		echo "== installing rustup from $RUSTUP_DIST_SERVER"
		curl --proto '=https' --tlsv1.2 -sSf https://rsproxy.cn/rustup-init.sh |
			sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path
		export PATH="$HOME/.cargo/bin:$PATH"
	fi
fi

echo "== RUSTUP_DIST_SERVER=$RUSTUP_DIST_SERVER"
echo "== RUSTUP_UPDATE_ROOT=$RUSTUP_UPDATE_ROOT"

echo "== installing stable toolchain"
rustup toolchain install stable --profile minimal
rustup component add --toolchain stable clippy rustfmt
rustup target add --toolchain stable "${STABLE_TARGETS[@]}"

echo "== installing $NIGHTLY (rust-src for riscv64 -Z build-std)"
rustup toolchain install "$NIGHTLY" --profile minimal --component rust-src
# riscv64 没有预编译 std，个别 target 的 rustup target add 失败不影响 build-std
for t in "${NIGHTLY_TARGETS[@]}"; do
	rustup target add --toolchain "$NIGHTLY" "$t" || true
done
rustup default stable

echo "== done"
rustup toolchain list
rustup target list --toolchain stable --installed
