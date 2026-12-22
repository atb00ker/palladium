# Palladium

A Linux desktop editor for AppArmor permissions. Choose a profile, add a file, folder or IP socket rule, then review the exact policy before authorizing a reload.

![Palladium in practice mode showing permissions for an example photo viewer](docs/practice.png)

## Try It Safely

Use a normal Linux desktop account. [Install a package](#install) and start **Palladium** from the menu, or run it from this checkout with Rust, Python 3.10 or newer, PyGObject, GTK 3 and a symbolic icon theme such as Adwaita.

```sh
make run
```

1. Select **Practice Mode**. The example apps and changes exist only in this session.
2. Select **Photo Viewer**. Open **Existing Rules** for permissions outside the editor. Look under **Permission Rules** for changes managed by Palladium.
3. Choose **Add Rule**, select **Folder**, then **Browse Folders**. Pick a folder and decide how far the permission should reach.
4. Open **Review Changes**. Compare the plain-language list with the generated AppArmor rules. Cancel to keep editing or apply to the example.
5. Choose **Back to System Profiles** to see the installed policy files. A read-only explanation appears for unsupported profiles.

| If you want the app to… | Choose |
| --- | --- |
| List the names in a folder | **Folder Only** and **Allow Read** |
| Read files in that folder without adding access inside subfolders | **Folder and Direct Files** and **Allow Read** |
| Read an entire tree and prevent writes | **Folder and All Subfolders** and **Read Only** |
| Keep one subfolder private within an allowed tree | Add **Block Access** for that subfolder and all its subfolders |

![Folder chooser controls with a plain-language explanation of the selected scope](docs/folder.png)

**Allow Read** adds read permission and keeps existing write grants. **Read Only** also blocks writing. Folder names can still appear in the parent listing. The [guide](docs/apparmor.md) explains the other choices.

![Palladium change review with a plain-language summary and generated AppArmor policy](docs/review.png)

## Install

The desktop always runs as your normal user. Applying a system change starts a small root-owned helper through `pkexec` and your desktop's polkit agent, which asks for an administrator password each time. No daemon, network service or standing permission is installed.

Every [Code quality workflow run](https://github.com/atb00ker/palladium/actions/workflows/code-quality.yml) on `main` attaches `palladium-packages` with a `.deb`, an `.rpm` and their checksums. Both hold static x86-64 binaries.

| Linux setup | Install | What to know |
| --- | --- | --- |
| Debian 13, Ubuntu 24.04 and derivatives | `sudo apt install ./palladium_*_amd64.deb` | AppArmor is on by default. |
| Fedora | `sudo dnf install ./palladium-*.x86_64.rpm` | Fedora uses SELinux and has no AppArmor packages. Practice mode works. Real changes need a kernel started with AppArmor. |
| Arch, openSUSE and others | `make build && sudo make install` | Needs the dependencies above, AppArmor 3 or newer and polkit. openSUSE Tumbleweed starts new installations with SELinux. |

Real edits need AppArmor enabled in the kernel, mounted securityfs, readable profiles under `/etc/apparmor.d` and a root-owned `local` directory. Check `sudo aa-status`. Follow your distribution's instructions if AppArmor is inactive. Palladium leaves boot and service settings alone.

Select a profile that already confines your app. Apply the smallest change and retry the operation. **Changes affect all users of that profile.** An allow adds a grant. Existing denies, file permissions and other restrictions may still prevent access. A block can break an app. Prefer a specific file over an entire folder. Remove a rule and apply again to undo that addition.

The editor handles one enforcing top-level profile per file with a matching final local include. Hats and child profiles inside it are shown and left alone. It leaves vendor files intact. It does not create profiles for unconfined apps or show a complete effective permission list. Read the [AppArmor guide](docs/apparmor.md) for diagnostics, setup and limitations. See [verification and recovery](docs/verification.md) before changing a critical service.

Remove unwanted rules in the editor before uninstalling. Uninstalling removes the program and preserves policy.

## Rules Beyond the Window

The window covers files, folders and network sockets. The engine also writes rules for running programs, Unix sockets, D-Bus, signals, process inspection, capabilities, mounts, user namespaces, io_uring, resource limits and shared abstractions. Use [`palladiumctl`](docs/palladiumctl.md) for those until the window supports them. The [coverage matrix](docs/coverage.md) lists what each kind needs and what is left out.

## Development

| Path | Job |
| --- | --- |
| `packages/domain` | Rules, policy text, conflicts and explanations. No IO |
| `packages/native` | Profile files, the AppArmor parser, kernel features, applying and recovery |
| `apps/helper` | The program that runs as root |
| `apps/ctl` | `palladiumctl` |
| `palladium` | The GTK window, a client of `palladiumctl` |
| `tests/enforcement` | Checks each kind of rule against a real kernel |
| `packaging` | `.deb` and `.rpm` |

`make help` lists the commands. `make check` needs only Rust. `make test-desktop` needs GTK and a display, or `xvfb-run -a`. `make test-enforcement` starts a disposable virtual machine and needs QEMU, `apparmor` and `dbus-daemon` on Debian or Ubuntu.

The original [MIT license](LICENSE) applies.
