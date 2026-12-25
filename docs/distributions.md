# Tested Distributions

Every change to the code runs these checks in CI. A release repeats all of them on the files it publishes. Everything is for x86-64.

| Distribution | `.deb` or `.rpm` | AppImage | Rules on this system |
| --- | --- | --- | --- |
| Debian 13 | Tested | Tested | **Tested** with the native `.deb` in GNOME and Plasma |
| Debian 12 | Too old, needs glibc 2.39 | Tested | AppArmor is on by default |
| Ubuntu 26.04 | Tested | Tested | AppArmor is on by default |
| Ubuntu 24.04 | Tested | Expected to work | **Tested** with the Flatpak and the helper `.deb` |
| Ubuntu 22.04 | Too old, needs glibc 2.39 | Tested | AppArmor is on by default |
| Fedora 45 | Tested | Tested | Practice Mode only, see [Fedora](#fedora-and-selinux) |
| Fedora 44 | Tested | Expected to work | **Tested** in Practice Mode with SELinux enforcing |
| openSUSE Tumbleweed | Tested | Tested | New installations start with SELinux, older ones may use AppArmor |
| Arch Linux | None, build from source | Tested, without the helper | Needs AppArmor set up by you |

The Flatpak brings its own libraries, so the distribution matters less. It is tested on Ubuntu 24.04.

## What Tested Means

- **`.deb` and `.rpm`**, in a container: the package takes the place of the helper package, upgrades an older version, installs again, has the right owners and modes and a valid menu entry, opens its window as a normal user and is removed. A rule in `/etc/apparmor.d/local` stays the same throughout.
- **AppImage**, in a container: the window opens as a normal user, mounted and unpacked, before and after the helper package is installed.
- **Rules**, in a virtual machine with AppArmor and polkit: an app is added and a blocked file stays closed. A polkit rule stands in for the password. Separately, [every kind of rule](verification.md#verification-record) runs against Ubuntu kernels.

The Debian 13.8 VM launched the native `.deb` from its installed desktop entry on GNOME Shell 48.7 and Plasma 6.3.6. Both desktop sessions authorized an edit to a disposable AppArmor profile. The [verification record](verification.md#verification-record) lists the versions, checks and screenshots.

## Fedora and SELinux

Standard Fedora uses SELinux. The Fedora 44 Cloud VM ran kernel `6.19.10-300.fc44.x86_64` with SELinux enforcing. The native RPM opened from its installed desktop entry, **This Machine** identified SELinux and marked AppArmor off, and **Practice Mode** opened with example apps. The VM used Xvfb with software rendering. [Fedora system status](desktop-fedora.png)

The VM also installed the helper, replaced it with the older full package, upgraded to 0.1.0, reinstalled, and removed the package. The package-owned launchers and binaries were removed. The test policy file was preserved and SELinux was enforcing at the end.

Editing system rules on Fedora requires a kernel running AppArmor and the AppArmor userspace tools. Fedora hosts configured that way still need an end-to-end AppArmor edit check.
