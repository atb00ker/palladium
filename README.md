# Palladium

A Linux desktop editor for AppArmor permissions. Choose a profile, add a rule in plain language, then review the exact policy before authorizing a reload.

![Palladium in practice mode showing permissions for an example photo viewer](docs/practice.png)

## Try It Safely

Use a normal Linux desktop account. [Install a package](#install) and start **Palladium** from the menu, or [run it from this checkout](#development).

1. Select **Practice Mode**. The example apps and changes exist only in this session.
2. Select **Photo Viewer**. **Your Rules** lists what Palladium manages. **Existing Rules** explains the rest of the profile, and **Source Text** shows it as written.
3. Choose **Add Rule**, select **Folder**, then **Browse**. Pick a folder and decide how far the permission should reach. The form explains the effect as you fill it in.
4. Choose **Review Changes**. Compare the list with the generated AppArmor rules. Keep editing or apply to the example.
5. Choose **Leave Practice Mode** to see the installed policy files. A profile that cannot be edited says why. **AppArmor Support** shows what the running kernel enforces and what to do when something does not work.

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

Every [Code quality workflow run](https://github.com/atb00ker/palladium/actions/workflows/code-quality.yml) on `main` attaches `palladium-packages` with a `.deb`, an `.rpm` and their checksums. The window uses the WebKitGTK of the distribution. The root helper is a static binary that loads no libraries.

| Linux setup | Install | What to know |
| --- | --- | --- |
| Debian 13, Ubuntu 24.04 and derivatives | `sudo apt install ./palladium_*_amd64.deb` | AppArmor is on by default. |
| Fedora | `sudo dnf install ./palladium-*.x86_64.rpm` | Fedora uses SELinux and has no AppArmor packages. Practice mode works. Real changes need a kernel started with AppArmor. |
| Arch, openSUSE and others | `make build && sudo make install` | Needs WebKitGTK 4.1, the [build tools](apps/dap/README.md), AppArmor 3 or newer and polkit. openSUSE Tumbleweed starts new installations with SELinux. |

Real edits need AppArmor enabled in the kernel, mounted securityfs, readable profiles under `/etc/apparmor.d` and a root-owned `local` directory. Check `sudo aa-status`. Follow your distribution's instructions if AppArmor is inactive. Palladium leaves boot and service settings alone.

Select a profile that already confines your app. Apply the smallest change and retry the operation. **Changes affect all users of that profile.** An allow adds a grant. Existing denies, file permissions and other restrictions may still prevent access. A block can break an app. Prefer a specific file over an entire folder. Remove a rule and apply again to undo that addition.

The editor handles one enforcing top-level profile per file with a matching final local include. Hats and child profiles inside it are shown and left alone. It leaves vendor files intact. It does not create profiles for unconfined apps or show a complete effective permission list. Read the [AppArmor guide](docs/apparmor.md) for diagnostics, setup and limitations. See [verification and recovery](docs/verification.md) before changing a critical service.

Remove unwanted rules in the editor before uninstalling. Uninstalling removes the program and preserves policy.

## What a Rule Can Cover

Files, folders and network sockets come first. The window also guides running programs, shared rule files, D-Bus, Unix sockets, signals, process inspection, capabilities, mounts, user namespaces, io_uring and resource limits. A kind of rule that the running kernel would ignore cannot be picked. Rules that can undo much of a profile are marked **High Impact** and need a separate confirmation. The [coverage matrix](docs/coverage.md) lists what each kind needs and what is left out. [`palladiumctl`](docs/palladiumctl.md) does the same from scripts.

## Development

| Path | Job |
| --- | --- |
| `packages/domain` | Rules, policy text, conflicts and explanations. No IO |
| `packages/native` | Profile files, the AppArmor parser, kernel features, applying and recovery |
| `apps/helper` | The program that runs as root |
| `apps/ctl` | `palladiumctl` |
| `apps/web` | The screens, in React |
| `apps/dap` | The desktop window, in [Tauri](apps/dap/README.md) |
| `tests/enforcement` | Checks each kind of rule against a real kernel |
| `packaging` | `.deb` and `.rpm` |

Install the [system libraries](apps/dap/README.md#linux-setup), Rust and Node.js 22 with pnpm. Then run `make install-deps` once and `make dev` to start the window with hot reload. `make help` lists the other commands. `make test-enforcement` starts a disposable virtual machine and needs QEMU, `apparmor` and `dbus-daemon` on Debian or Ubuntu.

The original [MIT license](LICENSE) applies.
