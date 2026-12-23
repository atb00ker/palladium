#!/usr/bin/env bash
# Starts an AppImage without and with the separately installed helper. Run as root in a disposable
# container only. Arch has no helper package, so there the test ends without one.
# Usage: scripts/tests/appimage.sh APPIMAGE [HELPER_PACKAGE]
set -euo pipefail
trap 'echo "Failed at line $LINENO: $BASH_COMMAND" >&2' ERR

image=/opt/palladium.AppImage
install -m 755 "$1" "$image"
helper="${2:+$(realpath "$2")}"

# Only what every desktop brings along, which an AppImage leaves out on purpose. The WebKitGTK of the
# system is not among it.
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends \
    dbus fonts-dejavu-core fuse3 libegl1 libfontconfig1 libfreetype6 libfribidi0 libgbm1 libgl1 libgles2 \
    libcom-err2 libgmp10 libgpg-error0 libharfbuzz0b libwayland-client0 libx11-xcb1 util-linux xauth xdotool xvfb >/dev/null
  install_helper() { apt-get install -y -qq --no-install-recommends "$helper" >/dev/null; }
elif command -v zypper >/dev/null; then
  zypper --quiet --non-interactive refresh
  zypper --quiet --non-interactive install --no-recommends \
    dbus-1-daemon dejavu-fonts fontconfig fuse3 libcom_err2 libfreetype6 libfribidi0 libgbm1 libgmp10 \
    libgpg-error0 libharfbuzz0 libwayland-client0 libX11-xcb1 Mesa-libEGL1 Mesa-libGL1 Mesa-libGLESv2-2 util-linux xauth \
    xdotool xorg-x11-server-Xvfb xvfb-run >/dev/null
  install_helper() {
    zypper --quiet --non-interactive install --no-recommends --allow-unsigned-rpm "$helper" >/dev/null
  }
elif command -v pacman >/dev/null; then
  pacman -Syu --noconfirm --needed \
    dbus e2fsprogs fontconfig freetype2 fribidi fuse3 gmp harfbuzz libgpg-error libx11 mesa ttf-dejavu \
    util-linux wayland xdotool xorg-server-xvfb xorg-xauth >/dev/null
else
  dnf install -y -q dbus-daemon dejavu-sans-fonts fontconfig freetype fribidi fuse3 gmp harfbuzz libgpg-error \
    libX11-xcb libcom_err libglvnd-gles libwayland-client mesa-libEGL mesa-libGL mesa-libgbm util-linux xdotool \
    xorg-x11-server-Xvfb xorg-x11-xauth >/dev/null
  install_helper() { dnf install -y -q "$helper" >/dev/null; }
fi
useradd --create-home palladium-test 2>/dev/null || true
as_user() { runuser -u palladium-test -- "$@"; }

# Leaves the window open until the timeout ends it. Arguments are variables for its start.
start() {
  local folder
  folder="$(as_user mktemp -d)"
  # shellcheck disable=SC2016 # The inner shell reads the image from its own $0.
  as_user env TMPDIR="$folder" "$@" timeout --kill-after=5 20 xvfb-run -a dbus-run-session -- \
    sh -c 'timeout 15 "$0" & xdotool search --sync --onlyvisible --name "^Palladium$" && echo SHOWN; wait' \
    "$image" >/tmp/window.log 2>&1 || true
  cat /tmp/window.log
  grep -q '^SHOWN$' /tmp/window.log
  if grep -qE "dap\.app\.failed|panicked|error while loading" /tmp/window.log; then
    echo "The window failed" >&2
    exit 1
  fi
}

unpacked="$(mktemp -d)"
(cd "$unpacked" && "$image" --appimage-extract 'usr/share/doc/palladium/*' >/dev/null)
for file in copyright THIRD-PARTY-LICENSES; do
  test -s "$unpacked/squashfs-root/usr/share/doc/palladium/$file"
done

[[ ! -e /usr/lib/palladium/apply ]]
if [[ -c /dev/fuse ]]; then
  start
fi
# Without FUSE the same file unpacks itself.
start APPIMAGE_EXTRACT_AND_RUN=1

if [[ -z "$helper" ]]; then
  echo "APPIMAGE PASSED without a helper"
  exit 0
fi
install_helper
[[ "$(stat -c '%u:%g %a' /usr/lib/palladium/apply)" == "0:0 755" ]]
[[ "$(as_user palladiumctl setup)" == *'{"step":"helper","is_done":true}'* ]]
start APPIMAGE_EXTRACT_AND_RUN=1
echo "APPIMAGE PASSED"
