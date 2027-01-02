#!/bin/sh
# 构建发布包：宿主原生库、核心组件、release 插件与客户端 mod，组装到 dist/ 下。
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
mod_version=$(sed -n 's/^mod_version=//p' mod/gradle.properties | head -n 1)
if [ -z "$version" ] || [ "$version" != "$mod_version" ]; then
    echo "Cargo.toml 的版本（$version）与 mod/gradle.properties 的 mod_version（$mod_version）不一致。" >&2
    exit 1
fi

case $(uname -s) in
    Linux*) os=linux ;;
    Darwin*) os=macos ;;
    MINGW*|MSYS*|CYGWIN*) os=windows ;;
    *) echo "不支持的构建系统：$(uname -s)" >&2; exit 1 ;;
esac
case $(uname -m) in
    aarch64|arm64) arch=arm64 ;;
    x86_64|amd64) arch=x86_64 ;;
    *) echo "不支持的处理器架构：$(uname -m)" >&2; exit 1 ;;
esac
platform="$os-$arch"
case $os in
    windows) native_name=radionoise_host_ffi.dll ;;
    macos) native_name=libradionoise_host_ffi.dylib ;;
    *) native_name=libradionoise_host_ffi.so ;;
esac

if ! command -v cargo >/dev/null 2>&1; then
    echo "找不到 cargo。先安装 Rust 1.101.0（见 rust-toolchain.toml）。" >&2
    exit 1
fi
if ! rustup target list --installed 2>/dev/null | grep -qx wasm32-wasip3; then
    echo "缺少 wasm32-wasip3 目标：rustup target add wasm32-wasip3" >&2
    exit 1
fi
for tool in java; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "找不到 $tool。构建客户端 mod 需要 JDK 25。" >&2
        exit 1
    fi
done

echo "== 宿主原生库（$platform）"
cargo build --release -p radionoise-host-ffi
echo "== 核心组件"
cargo build --release --target wasm32-wasip3 -p radionoise-core --features guest
echo "== 插件（release）"
cargo build --release --target wasm32-wasip3 -p radionoise-plugin-pumpkin
echo "== 客户端 mod"
(cd mod && ./gradlew build --console=plain)

stage="dist/radionoise-$version-$platform"
rm -rf "$stage"
mkdir -p "$stage/mod" "$stage/plugin"
install -m 644 "mod/build/libs/radionoise-$version.jar" "$stage/mod/"
install -m 644 target/wasm32-wasip3/release/radionoise_plugin_pumpkin.wasm "$stage/plugin/radionoise.wasm"
install -m 644 LICENSE "$stage/LICENSE"
install -m 644 tools/release/README.md "$stage/README.md"

jar="$stage/mod/radionoise-$version.jar"
if ! jar tf "$jar" | grep -q "radionoise/native/$platform/$native_name"; then
    echo "mod jar 里没有 $platform 的原生库。" >&2
    exit 1
fi
check=$(mktemp -d)
(cd "$check" && jar xf "$root/$jar" "radionoise/native/$platform/$native_name" radionoise/native/radionoise_core.wasm)
cmp "$check/radionoise/native/$platform/$native_name" "target/release/$native_name"
cmp "$check/radionoise/native/radionoise_core.wasm" target/wasm32-wasip3/release/radionoise_core.wasm
rm -rf "$check"

(cd "$stage" && sha256sum README.md LICENSE mod/radionoise-"$version".jar plugin/radionoise.wasm > SHA256SUMS)

echo
echo "发布包在 $stage："
ls -l "$stage" "$stage/mod" "$stage/plugin" | sed 's/^/  /'
