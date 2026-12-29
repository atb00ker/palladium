#!/usr/bin/env bash
# Builds target/packages/palladium_VERSION_amd64.deb from a finished release build, and
# palladium-helper_VERSION_amd64.deb with the same root helper for the
# AppImage and the Flatpak.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

version="$1"
umask 022

# Usage: package NAME INSTALL_TARGET. Reads the fields that differ from standard input.
package() {
  local root="target/packages/$1-deb"
  rm -rf "$root"
  make --no-print-directory "$2" DESTDIR="$PWD/$root"
  mkdir -p "$root/usr/share/doc/$1"
  # Minimal systems leave out every other file of this folder.
  { cat LICENSE && echo && cat apps/firewall/NOTICE && echo && cat target/packages/THIRD-PARTY-LICENSES; } >"$root/usr/share/doc/$1/copyright"
  mkdir "$root/DEBIAN"
  {
    cat <<EOF
Package: $1
Version: $version
Section: admin
Priority: optional
Architecture: amd64
Installed-Size: $(du -k -s "$root/usr" | cut -f1)
Maintainer: Palladium <noreply@github.com>
Homepage: https://github.com/atb00ker/palladium
EOF
    cat
  } >"$root/DEBIAN/control"
  for hook in postinst prerm postrm; do
    install -m 755 "apps/firewall/packaging/deb-$hook" "$root/DEBIAN/$hook"
  done
  dpkg-deb --root-owner-group --build "$root" "target/packages/$1_${version}_amd64.deb"
}

package palladium install <<EOF
Depends: libc6 (>= 2.39), libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, apparmor (>= 3.0), pkexec | policykit-1, nftables, iproute2, passwd, acl
Provides: palladium-helper (= $version)
Conflicts: palladium-helper
Replaces: palladium-helper
Description: Desktop editor for AppArmor permissions
 Shows AppArmor profiles in plain language and adds reviewed rules to them.
 Changes need administrator authorization and go through a small root helper.
EOF

package palladium-helper install-helper <<EOF
Depends: apparmor (>= 3.0), pkexec | policykit-1, nftables, iproute2, passwd, acl
Conflicts: palladium
Replaces: palladium
Description: Root helper of Palladium without its window
 Lets the Palladium AppImage or Flatpak change AppArmor rules after administrator
 authorization. The palladium package already contains this helper.
EOF
