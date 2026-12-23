#!/usr/bin/env bash
# Installs, starts and removes a package. Run as root in a disposable container only.
# The helper package comes first, so the package has to take its place.
# Usage: scripts/tests/package.sh PACKAGE HELPER_PACKAGE
set -euo pipefail
trap 'echo "Failed at line $LINENO: $BASH_COMMAND" >&2' ERR

package="$(realpath "$1")"
helper="$(realpath "$2")"
if [[ "$package" == *.deb ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends xvfb xauth util-linux >/dev/null
  install_package() { apt-get install -y -qq --no-install-recommends --reinstall "$package" >/dev/null; }
  install_helper() { apt-get install -y -qq --no-install-recommends "$helper" >/dev/null; }
  remove_package() { apt-get remove -y -qq palladium >/dev/null; }
else
  dnf install -y -q xorg-x11-server-Xvfb xorg-x11-xauth util-linux >/dev/null
  install_package() { dnf install -y -q --allowerasing "$package" >/dev/null || dnf reinstall -y -q "$package" >/dev/null; }
  install_helper() { dnf install -y -q "$helper" >/dev/null; }
  remove_package() { dnf remove -y -q palladium >/dev/null; }
fi

install_helper
test -x /usr/lib/palladium/apply
test ! -e /usr/bin/palladium
install_package
# A rule someone added must survive an upgrade and a removal.
mkdir -p /etc/apparmor.d/local
printf '/srv/kept r,\n' >/etc/apparmor.d/local/palladium-test
install_package

for file in /usr/lib/palladium/apply /usr/lib/palladium/host /usr/bin/palladiumctl /usr/bin/palladium; do
  [[ "$(stat -c '%u:%g %a' "$file")" == "0:0 755" ]]
done
test -f /usr/share/polkit-1/actions/io.github.atb00ker.palladium.policy

useradd --create-home palladium-test 2>/dev/null || true
as_user() { runuser -u palladium-test -- "$@"; }
[[ "$(as_user palladiumctl list)" == '{"profiles":['* ]]
[[ "$(as_user palladiumctl review <<<'[{"kind": "network", "access": "block"}]')" == *'audit deny network inet,'* ]]
if /usr/lib/palladium/apply </dev/null; then
  echo "The helper accepted an empty request" >&2
  exit 1
fi

# The window stays open until the timeout ends it.
status=0
as_user timeout 20 xvfb-run -a palladium >/tmp/window.log 2>&1 || status=$?
cat /tmp/window.log
[[ "$status" == 124 ]]
if grep -qE "dap\.app\.failed|panicked" /tmp/window.log; then
  echo "The window failed" >&2
  exit 1
fi

remove_package
test ! -e /usr/lib/palladium/apply
grep -q /srv/kept /etc/apparmor.d/local/palladium-test
echo "PACKAGE PASSED: $(basename "$package")"
