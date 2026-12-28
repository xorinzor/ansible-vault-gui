#!/bin/bash
# Builds a .deb, .rpm and .tar.gz in dist/. Pass x86_64 (default) or aarch64.
# Zig links against an old glibc, so the result also runs on older distributions.
set -euo pipefail
cd "$(dirname "$0")/.."

name=ansible-vault-gui
glibc=2.28
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

architecture="${1:-x86_64}"
case "$architecture" in
    x86_64) package_architecture=amd64 ;;
    aarch64) package_architecture=arm64 ;;
    *)
        echo "Unknown architecture $architecture. Use x86_64 or aarch64." >&2
        exit 1
        ;;
esac

zig_version=0.17.1
zigbuild_version=0.25.1
nfpm_version=2.49.2
case "$(uname -m)" in
    x86_64)
        zig_checksum=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
        zigbuild_checksum=58b40e7992d49d967f0f024577d608524ef10dc125ea6edc5aa9ab5828c80ecd
        nfpm_platform=x86_64
        nfpm_checksum=494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15
        ;;
    aarch64)
        zig_checksum=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795
        zigbuild_checksum=87ebabb438bd71cc31c1a8602dd9e1d7c227f84aa120f85d57b3477d3bab9c38
        nfpm_platform=arm64
        nfpm_checksum=c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde
        ;;
    *)
        echo "Cannot build on $(uname -m). Use x86-64 or ARM64." >&2
        exit 1
        ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# download <directory> <checksum> <url>
download() {
    [[ -d $1 ]] && return
    local archive="$work/${3##*/}" staging="$work/${1##*/}"
    curl --proto '=https' --retry 5 --retry-all-errors -fsSL -o "$archive" "$3"
    echo "$2  $archive" | sha256sum --check --quiet
    mkdir "$staging"
    tar -xf "$archive" -C "$staging"
    mkdir -p "$(dirname "$1")"
    mv "$staging" "$1"
}

tools="$PWD/target/tools"
zig="$tools/zig-$zig_version"
zigbuild="$tools/cargo-zigbuild-$zigbuild_version"
nfpm="$tools/nfpm-$nfpm_version"
download "$zig" "$zig_checksum" \
    "https://ziglang.org/download/$zig_version/zig-$(uname -m)-linux-$zig_version.tar.xz"
download "$zigbuild" "$zigbuild_checksum" \
    "https://github.com/rust-cross/cargo-zigbuild/releases/download/v$zigbuild_version/cargo-zigbuild-$(uname -m)-unknown-linux-gnu.tar.xz"
download "$nfpm" "$nfpm_checksum" \
    "https://github.com/goreleaser/nfpm/releases/download/v$nfpm_version/nfpm_${nfpm_version}_Linux_$nfpm_platform.tar.gz"
export PATH="$zig/zig-$(uname -m)-linux-$zig_version:$zigbuild/cargo-zigbuild-$(uname -m)-unknown-linux-gnu:$nfpm:$PATH"

target="$architecture-unknown-linux-gnu"
rustup target add "$target"
CARGO_PROFILE_RELEASE_STRIP=true cargo zigbuild --release --locked --target "$target.$glibc"

stage="$work/$name-$version-linux-$architecture"
mkdir -p dist "$stage"
cp "target/$target/release/$name" packaging/$name.{desktop,svg} README.md LICENSE "$stage"
tar -czf "dist/${stage##*/}.tar.gz" --owner=0 --group=0 -C "$work" "${stage##*/}"

export VERSION="$version" ARCHITECTURE="$package_architecture" BINARY="$stage/$name"
for format in deb rpm; do
    nfpm package --config packaging/nfpm.yaml --packager "$format" --target dist/
done
