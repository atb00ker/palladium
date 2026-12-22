#!/usr/bin/env bash
# Builds target/packages/palladium_VERSION_amd64.deb from a finished release build.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

version="$1"
root="target/packages/deb"
rm -rf "$root"
umask 022
make --no-print-directory install DESTDIR="$PWD/$root"
install -D -m 644 LICENSE "$root/usr/share/doc/palladium/copyright"
mkdir "$root/DEBIAN"
cat >"$root/DEBIAN/control" <<EOF
Package: palladium
Version: $version
Section: admin
Priority: optional
Architecture: amd64
Installed-Size: $(du -k -s "$root/usr" | cut -f1)
Depends: libc6 (>= 2.39), libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, apparmor (>= 3.0), pkexec | policykit-1
Maintainer: Palladium <noreply@github.com>
Homepage: https://github.com/atb00ker/palladium
Description: Desktop editor for AppArmor permissions
 Shows AppArmor profiles in plain language and adds reviewed rules to them.
 Changes need administrator authorization and go through a small root helper.
EOF
dpkg-deb --root-owner-group --build "$root" "target/packages/palladium_${version}_amd64.deb"
