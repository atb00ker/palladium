Name: palladium
Version: %{package_version}
Release: 1
Summary: Desktop editor for AppArmor permissions
License: MIT
URL: https://github.com/atb00ker/palladium
BuildArch: x86_64

# AppArmor itself is only recommended: Fedora has no package for it, and practice mode works
# without one.
Requires: glibc >= 2.39
# Fedora and openSUSE name these packages differently, and the libraries the same.
Requires: libgtk-3.so.0()(64bit)
Requires: libwebkit2gtk-4.1.so.0()(64bit)
Requires: /usr/bin/pkexec
Requires: nftables, acl
Requires: (iproute or iproute2)
Requires: (shadow-utils or shadow)
Recommends: apparmor-parser
Conflicts: palladium-helper
AutoReqProv: no

# The binaries come finished and stripped from `make build`.
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}

%description
Shows AppArmor profiles in plain language and adds reviewed rules to them.
Changes need administrator authorization and go through a small root helper.

%package -n palladium-helper
Summary: Root helper of Palladium without its window
Requires: /usr/bin/pkexec
Recommends: apparmor-parser
Conflicts: palladium
Requires: nftables, acl
Requires: (iproute or iproute2)
Requires: (shadow-utils or shadow)
AutoReqProv: no

%description -n palladium-helper
Lets the Palladium AppImage or Flatpak change AppArmor rules after administrator
authorization. The palladium package already contains this helper.

%install
make -C %{checkout} --no-print-directory install DESTDIR=%{buildroot}
install -d %{buildroot}/usr/share/licenses/palladium
install -m 644 %{checkout}/LICENSE %{checkout}/apps/firewall/NOTICE %{checkout}/target/packages/THIRD-PARTY-LICENSES %{buildroot}/usr/share/licenses/palladium/

%post
/usr/lib/palladium/firewall-after-install

%preun
if [ "$1" -eq 0 ] && ! rpm -q palladium-helper >/dev/null 2>&1; then
    /usr/lib/palladium/firewall-before-remove
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

%post -n palladium-helper
/usr/lib/palladium/firewall-after-install

%preun -n palladium-helper
if [ "$1" -eq 0 ] && ! rpm -q palladium >/dev/null 2>&1; then
    /usr/lib/palladium/firewall-before-remove
fi

%postun -n palladium-helper
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

%files
%defattr(-,root,root)
/usr/bin/palladium
/usr/bin/palladiumctl
/usr/bin/palladium-firewalld
/usr/bin/palladium-firewall-web
/usr/bin/palladium-inventory
/usr/lib/systemd/system/palladium-firewalld.service
/usr/lib/systemd/system/palladium-firewall-web.service
/usr/lib/systemd/system/palladium-inventory.socket
/usr/lib/systemd/system/palladium-inventory@.service
/usr/lib/sysusers.d/palladium.conf
/usr/lib/sysusers.d/palladium-web.conf
/usr/share/doc/palladium-firewall/NOTICE
/usr/lib/palladium
/usr/share/applications/palladium.desktop
/usr/share/icons/hicolor/*/apps/palladium.*
/usr/share/dbus-1/services/io.github.atb00ker.PalladiumHost.service
/usr/share/polkit-1/actions/io.github.atb00ker.palladium.policy
%license /usr/share/licenses/palladium

%files -n palladium-helper
%defattr(-,root,root)
/usr/bin/palladiumctl
/usr/bin/palladium-firewalld
/usr/bin/palladium-firewall-web
/usr/bin/palladium-inventory
/usr/lib/systemd/system/palladium-firewalld.service
/usr/lib/systemd/system/palladium-firewall-web.service
/usr/lib/systemd/system/palladium-inventory.socket
/usr/lib/systemd/system/palladium-inventory@.service
/usr/lib/sysusers.d/palladium.conf
/usr/lib/sysusers.d/palladium-web.conf
/usr/share/doc/palladium-firewall/NOTICE
/usr/lib/palladium
/usr/share/dbus-1/services/io.github.atb00ker.PalladiumHost.service
/usr/share/polkit-1/actions/io.github.atb00ker.palladium.policy
%license /usr/share/licenses/palladium
