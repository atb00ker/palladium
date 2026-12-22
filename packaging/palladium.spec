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
Requires: gtk3
Requires: webkit2gtk4.1
Requires: /usr/bin/pkexec
Recommends: apparmor-parser
AutoReqProv: no

# The binaries come finished and stripped from `make build`.
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}

%description
Shows AppArmor profiles in plain language and adds reviewed rules to them.
Changes need administrator authorization and go through a small root helper.

%install
make -C %{checkout} --no-print-directory install DESTDIR=%{buildroot}
install -D -m 644 %{checkout}/LICENSE %{buildroot}/usr/share/licenses/palladium/LICENSE

%files
%defattr(-,root,root)
/usr/bin/palladium
/usr/bin/palladiumctl
/usr/lib/palladium
/usr/share/applications/palladium.desktop
/usr/share/icons/hicolor/*/apps/palladium.*
/usr/share/polkit-1/actions/io.github.atb00ker.palladium.policy
%license /usr/share/licenses/palladium/LICENSE
