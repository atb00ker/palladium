# Tested Distributions

Every change to the code runs these checks in CI. A release repeats all of them on the files it publishes. Everything is for x86-64.

| Distribution | `.deb` or `.rpm` | AppImage | Rules on this system |
| --- | --- | --- | --- |
| Debian 13 | Tested | Tested | AppArmor is on by default |
| Debian 12 | Too old, needs glibc 2.39 | Tested | AppArmor is on by default |
| Ubuntu 26.04 | Tested | Tested | AppArmor is on by default |
| Ubuntu 24.04 | Tested | Expected to work | **Tested** with the Flatpak and the helper `.deb` |
| Ubuntu 22.04 | Too old, needs glibc 2.39 | Tested | AppArmor is on by default |
| Fedora 45 | Tested | Tested | Practice Mode only, see [Fedora](#fedora-and-selinux) |
| Fedora 44 | Tested | Expected to work | Practice Mode only, see [Fedora](#fedora-and-selinux) |
| openSUSE Tumbleweed | Tested | Tested | New installations start with SELinux, older ones may use AppArmor |
| Arch Linux | None, build from source | Tested, without the helper | Needs AppArmor set up by you |

The Flatpak brings its own libraries, so the distribution matters less. It is tested on Ubuntu 24.04.

## What Tested Means

- **`.deb` and `.rpm`**, in a container: the package takes the place of the helper package, upgrades an older version, installs again, has the right owners and modes and a valid menu entry, opens its window as a normal user and is removed. A rule in `/etc/apparmor.d/local` stays the same throughout.
- **AppImage**, in a container: the window opens as a normal user, mounted and unpacked, before and after the helper package is installed.
- **Rules**, in a virtual machine with AppArmor and polkit: an app is added and a blocked file stays closed. A polkit rule stands in for the password. Separately, [every kind of rule](verification.md#verification-record) runs against Ubuntu kernels.

A container has no AppArmor, no polkit prompt and no real desktop. Those still need [checks by hand](verification.md#verification-record) on Debian, Fedora, openSUSE and Arch, in KDE Plasma and in GNOME.

## Fedora and SELinux

Fedora uses SELinux and has no AppArmor packages. The packages install, the window opens and Practice Mode works. **This Machine** should say that AppArmor is not running, which has not been checked on a real Fedora with SELinux. Changing rules needs a kernel started with AppArmor, and nobody has tested that on Fedora. Palladium does not read or change SELinux rules.
