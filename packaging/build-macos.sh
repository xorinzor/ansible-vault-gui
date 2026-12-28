#!/bin/bash
# Builds a .dmg for Apple silicon and Intel in dist/. Runs on macOS and needs the
# Xcode command line tools.
set -euo pipefail
cd "$(dirname "$0")/.."

name=ansible-vault-gui
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
export MACOSX_DEPLOYMENT_TARGET=11.0
export CARGO_PROFILE_RELEASE_STRIP=true

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
contents="$stage/Ansible Vault.app/Contents"
mkdir -p dist "$contents/MacOS" "$contents/Resources"

binaries=()
for target in aarch64-apple-darwin x86_64-apple-darwin; do
    rustup target add "$target"
    cargo build --release --locked --target "$target"
    binaries+=("target/$target/release/$name")
done
lipo -create -output "$contents/MacOS/$name" "${binaries[@]}"
cp "packaging/$name.icns" "$contents/Resources/"

cat > "$contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDisplayName</key>
    <string>Ansible Vault</string>
    <key>CFBundleExecutable</key>
    <string>$name</string>
    <key>CFBundleIconFile</key>
    <string>$name</string>
    <key>CFBundleIdentifier</key>
    <string>cloud.xorinzor.$name</string>
    <key>CFBundleName</key>
    <string>Ansible Vault</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>$version</string>
    <key>CFBundleVersion</key>
    <string>$version</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>LSMinimumSystemVersion</key>
    <string>$MACOSX_DEPLOYMENT_TARGET</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

# An ad hoc signature makes the bundle valid, but only a paid Apple certificate and
# notarization stop macOS from warning about it.
codesign --force --sign - "$stage/Ansible Vault.app"

cp LICENSE "$stage/"
ln -s /Applications "$stage/Applications"
hdiutil create -volname "Ansible Vault" -srcfolder "$stage" -format UDZO -ov \
    "dist/$name-$version-macos-universal.dmg"
