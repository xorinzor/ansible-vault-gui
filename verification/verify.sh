#!/bin/bash
# Proves the guarantees listed in src/vault/envelope.rs. Downloads Verus into target/ once.
set -euo pipefail
cd "$(dirname "$0")/.."

version=0.2026.12.20.7c69201
case "$(uname -m)" in
    x86_64)
        platform=x86-linux
        checksum=eadaef1792343e7bb8c220d63411d228d898085f5a66bca79e15754cf443b365
        ;;
    aarch64)
        platform=arm64-linux
        checksum=56a7e8e065e86b8fb0532f5543c7290061f8c86b0788d15df8b6a8b1f22bb8aa
        ;;
    *)
        echo "Verus has no Linux build for $(uname -m). Use x86-64 or ARM64." >&2
        exit 1
        ;;
esac

directory="target/verus/$version"
verus="$directory/verus-$platform/verus"
if [[ ! -x $verus ]]; then
    staging=$(mktemp -d)
    trap 'rm -rf "$staging"' EXIT
    curl --proto '=https' -fsSL -o "$staging/verus.zip" \
        "https://github.com/verus-lang/verus/releases/download/release/$version/verus-$version-$platform.zip"
    echo "$checksum  $staging/verus.zip" | sha256sum --check --quiet
    mkdir -p "$directory"
    unzip -q -o "$staging/verus.zip" -d "$directory"
fi

"$verus" --crate-type=lib --edition=2024 --triggers-mode silent "$@" src/vault/envelope.rs
