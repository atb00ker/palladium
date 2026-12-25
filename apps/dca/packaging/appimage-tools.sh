#!/usr/bin/env bash
# Downloads the tools of the AppImage build with fixed checksums. Tauri takes a tool from this
# folder when it is there and downloads it unchecked otherwise. The names are those of
# `prepare_tools` in tauri-bundler, so compare them after an update of `@tauri-apps/cli`.
# Usage: appimage-tools.sh FOLDER
set -euo pipefail

folder="$1"
fetch() {
  local file="$folder/$1"
  mkdir -p "$(dirname "$file")"
  if ! sha256sum --check --status <<<"$2  $file" 2>/dev/null; then
    curl --fail --silent --show-error --location --retry 3 --output "$file" "https://github.com/$3"
    sha256sum --check --quiet <<<"$2  $file"
  fi
  chmod 755 "$file"
}

fetch AppRun-x86_64 \
  f30140a43a0a59e46db21bdefdf749b9e9f2c6946e92afabbacf98b8ae73fb4f \
  tauri-apps/binary-releases/releases/download/apprun-old/AppRun-x86_64
fetch linuxdeploy-07333c6-x86_64/linuxdeploy-07333c6-x86_64.AppImage \
  36a2d7e274d12e1050d0e9ecfe11d339ed54720b2bec464c286d53f8b07f5c62 \
  tauri-apps/binary-releases/releases/download/linuxdeploy-07333c6/linuxdeploy-x86_64.AppImage
fetch linuxdeploy-plugin-appimage-x86_64/linuxdeploy-plugin-appimage.AppImage \
  992d502a248e14ab185448ddf6f6e7d25558cb84d4623c354c3af350c25fccb3 \
  linuxdeploy/linuxdeploy-plugin-appimage/releases/download/1-alpha-20250213-1/linuxdeploy-plugin-appimage-x86_64.AppImage
fetch runtime-x86_64 \
  2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d \
  AppImage/type2-runtime/releases/download/20251108/runtime-x86_64
