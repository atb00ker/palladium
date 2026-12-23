#!/usr/bin/env bash
# Starts an AppImage without and with the separately installed helper. Run as root in a disposable
# container only. Usage: scripts/tests/appimage.sh APPIMAGE HELPER_PACKAGE
set -euo pipefail
trap 'echo "Failed at line $LINENO: $BASH_COMMAND" >&2' ERR

image=/opt/palladium.AppImage
install -m 755 "$1" "$image"
helper="$(realpath "$2")"

# Only what every desktop brings along, which an AppImage leaves out on purpose. The WebKitGTK of the
# system is not among it.
if [[ "$helper" == *.deb ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends \
    dbus fonts-dejavu-core fuse3 libegl1 libfontconfig1 libfreetype6 libfribidi0 libgbm1 libgl1 \
    libcom-err2 libgmp10 libgpg-error0 libharfbuzz0b libwayland-client0 libx11-xcb1 util-linux xauth xdotool xvfb >/dev/null
  install_helper() { apt-get install -y -qq --no-install-recommends "$helper" >/dev/null; }
else
  dnf install -y -q dbus-daemon dejavu-sans-fonts fontconfig freetype fribidi fuse3 gmp harfbuzz libgpg-error \
    libX11-xcb libcom_err libwayland-client mesa-libEGL mesa-libGL mesa-libgbm util-linux xdotool \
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

[[ ! -e /usr/lib/palladium/apply ]]
if [[ -c /dev/fuse ]]; then
  start
fi
# Without FUSE the same file unpacks itself.
start APPIMAGE_EXTRACT_AND_RUN=1

install_helper
[[ "$(stat -c '%u:%g %a' /usr/lib/palladium/apply)" == "0:0 755" ]]
[[ "$(as_user palladiumctl setup)" == *'{"step":"helper","is_done":true}'* ]]
start APPIMAGE_EXTRACT_AND_RUN=1
echo "APPIMAGE PASSED"
