#!/usr/bin/env bash
# Installs, upgrades, starts and removes a package. Run as root in a disposable container only.
# The helper package comes first, so the package has to take its place.
# Usage: scripts/tests/package.sh PACKAGE HELPER_PACKAGE PREVIOUS_PACKAGE
set -euo pipefail
trap 'echo "Failed at line $LINENO: $BASH_COMMAND" >&2' ERR

package="$(realpath "$1")"
helper="$(realpath "$2")"
previous="$(realpath "$3")"
if [[ "$package" == *.deb ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends desktop-file-utils xvfb xauth util-linux >/dev/null
  install_package() { apt-get install -y -qq --no-install-recommends --reinstall "$1" >/dev/null; }
  remove_package() { apt-get remove -y -qq palladium >/dev/null; }
  installed_version() { dpkg-query --show --showformat='${Version}' palladium; }
else
  installed_version() { rpm -q --queryformat '%{VERSION}' palladium; }
  if command -v zypper >/dev/null; then
    scripts/tests/refresh-zypper.sh
    zypper --quiet --non-interactive install --no-recommends \
      desktop-file-utils util-linux xauth xorg-x11-server-Xvfb xvfb-run >/dev/null
    install_package() {
      zypper --quiet --non-interactive install --no-recommends --allow-unsigned-rpm --force \
        --force-resolution "$1" >/dev/null
    }
    remove_package() { zypper --quiet --non-interactive remove palladium >/dev/null; }
  else
    dnf install -y -q desktop-file-utils xorg-x11-server-Xvfb xorg-x11-xauth util-linux >/dev/null
    install_package() { dnf install -y -q --allowerasing "$1" >/dev/null || dnf reinstall -y -q "$1" >/dev/null; }
    remove_package() { dnf remove -y -q palladium >/dev/null; }
  fi
fi

check_web_disabled() {
  test -x /usr/bin/palladium-firewall-web
  test -f /usr/lib/systemd/system/palladium-firewall-web.service
  getent passwd palladium-web >/dev/null
  [[ "$(id -u palladium-web)" != 0 ]]
  [[ " $(id -nG palladium-web) " != *" palladium "* ]]
  [[ "$(palladium-firewall-web status)" == disabled ]]
  test ! -e /var/lib/palladium-web/gate/enabled
  test ! -e /etc/systemd/system/multi-user.target.wants/palladium-firewall-web.service
}

check_inventory() {
  [[ "$(stat -c '%u:%g %a' /usr/bin/palladium-inventory)" == "0:0 755" ]]
  test -f /usr/lib/systemd/system/palladium-inventory.socket
  test -f /usr/lib/systemd/system/palladium-inventory@.service
  test ! -e /run/palladium-inventory.sock
}

check_rootful_artifacts() {
  [[ "$(stat -c '%u:%g %a' /usr/lib/palladium/palladium-rootful)" == "0:0 755" ]]
  for object in egress.o dispatcher.o; do
    [[ "$(stat -c '%u:%g %a' "/usr/lib/palladium/$object")" == "0:0 644" ]]
    test -s "/usr/lib/palladium/$object"
  done
  test ! -e /run/palladium-rootful
  test ! -e /etc/palladium/rootful-restore
}

install_package "$helper"
check_web_disabled
check_inventory
check_rootful_artifacts
test -x /usr/lib/palladium/apply
test -x /usr/bin/palladium-firewalld
getent group palladium >/dev/null
test ! -e /run/palladium/firewall.sock
test ! -e /etc/systemd/system/sysinit.target.wants/palladium-firewalld.service
test ! -e /usr/bin/palladium
install_package "$previous"
[[ "$(installed_version)" == 0.0.1 ]]
# A rule someone added must survive an upgrade and a removal.
mkdir -p /etc/apparmor.d/local
printf '/srv/kept r,\n' >/etc/apparmor.d/local/palladium-test
install_package "$package"
[[ "$(basename "$package")" == palladium[-_]"$(installed_version)"[-_]* ]]
install_package "$package"
check_web_disabled
check_inventory
check_rootful_artifacts

for file in /usr/lib/palladium/apply /usr/lib/palladium/host /usr/bin/palladiumctl /usr/bin/palladium /usr/bin/palladium-firewalld /usr/bin/palladium-firewall-web; do
  [[ "$(stat -c '%u:%g %a' "$file")" == "0:0 755" ]]
done
test -f /usr/lib/systemd/system/palladium-firewalld.service
test ! -e /run/palladium/firewall.sock
test ! -e /etc/systemd/system/sysinit.target.wants/palladium-firewalld.service
test -f /usr/share/polkit-1/actions/io.github.atb00ker.palladium.policy
desktop-file-validate /usr/share/applications/palladium.desktop
test -f /usr/share/icons/hicolor/scalable/apps/palladium.svg
licenses=/usr/share/licenses/palladium/THIRD-PARTY-LICENSES
[[ -e "$licenses" ]] || licenses=/usr/share/doc/palladium/copyright
grep -q "^Palladium contains these open source components" "$licenses"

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
if grep -qE "dca\.app\.failed|panicked|error while loading" /tmp/window.log; then
  echo "The window failed" >&2
  exit 1
fi

remove_package
test ! -e /usr/bin/palladium-inventory
test ! -e /usr/lib/systemd/system/palladium-inventory.socket
test ! -e /usr/lib/systemd/system/palladium-inventory@.service
test ! -e /usr/lib/palladium/apply
test ! -e /usr/lib/palladium/palladium-rootful
test ! -e /usr/lib/palladium/egress.o
test ! -e /usr/lib/palladium/dispatcher.o
test ! -e /usr/bin/palladium-firewalld
test ! -e /usr/bin/palladium-firewall-web
test ! -e /usr/lib/systemd/system/palladium-firewall-web.service
test ! -e /usr/lib/systemd/system/palladium-firewalld.service
grep -q /srv/kept /etc/apparmor.d/local/palladium-test
echo "PACKAGE PASSED: $(basename "$package")"
