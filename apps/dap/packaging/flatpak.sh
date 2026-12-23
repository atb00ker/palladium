#!/usr/bin/env bash
# Builds target/packages/palladium-VERSION-x86_64.flatpak from a finished release build.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

version="$1"
id=io.github.atb00ker.palladium
runtime=org.gnome.Platform/x86_64/51
build=target/packages/flatpak
rm -rf "$build"
umask 022
mkdir -p "$build/var"
install -D -m 755 target/release/palladium "$build/files/bin/palladium"
install -d "$build/files/share/licenses/$id"
install -m 644 LICENSE target/packages/THIRD-PARTY-LICENSES "$build/files/share/licenses/$id/"
install -D -m 644 apps/dap/icon.svg "$build/files/share/icons/hicolor/scalable/apps/$id.svg"
install -d "$build/files/share/applications"
sed "s/^Icon=.*/Icon=$id/" apps/dap/packaging/palladium.desktop >"$build/files/share/applications/$id.desktop"

# `flatpak build-init` writes the same file, but only with the runtime installed.
cat >"$build/metadata" <<EOF
[Application]
name=$id
runtime=$runtime
sdk=${runtime/Platform/Sdk}
command=palladium
EOF

# A window, the network for the assistant, and one service outside the sandbox. No files, no other
# bus names.
flatpak build-finish "$build" \
  --socket=wayland --socket=fallback-x11 --share=ipc --device=dri \
  --share=network \
  --talk-name=io.github.atb00ker.PalladiumHost

flatpak build-export --no-update-summary "$build/repo" "$build" "$version"
flatpak build-bundle --runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo \
  "$build/repo" "target/packages/palladium-$version-x86_64.flatpak" "$id" "$version"
