# Palladium

Decide what each app on your Linux desktop may touch: your files, the internet and the rest of the system. Palladium writes and loads the AppArmor rules, so you do not have to know its language. An info button next to every permission explains what it is and what allowing or blocking it does.

![The overview in Practice Mode with counts, Default Rules and the apps that have no rules yet](docs/overview.png)

## Try It Safely

Use a normal Linux desktop account. [Install a package](#install) and start **Palladium** from the menu, or [run it from this checkout](#development).

1. Select **Practice Mode**. The example apps and changes exist only in this session.
2. Tick an app under **Your Apps Without Rules** and choose **Add App**. It starts with your **Default Rules** and can still do everything else.
3. Open the app and choose **Add Rule**. Pick **Folder**, then **Browse**. The form explains the effect as you fill it in.
4. Choose **Review Changes**, compare the list and apply it to the example.
5. Choose **Leave Practice Mode** to see your own apps.

![A photo viewer with Default Rules, no internet and read-only pictures](docs/app.png)

## Your Apps and System Apps

**Yours** are the apps you installed. **System** apps came with the distribution or were pulled in by something else. On Debian and Ubuntu this follows the package records. Elsewhere it follows where the program is stored, so a package from the distribution counts as a system app.

Choose the plus next to **Apps** to add an app from the list or any program by its path, such as an AppImage in your home folder. An added app is allowed everything except what your rules block. The blocks also reach the programs it starts. **Remove App** takes it out again. If an app came with rules of its own, yours are added to them.

Palladium lists newly installed applications. Add one to start managing its AppArmor permissions.

## When an App Does Not Work

**Blocked Actions** lists what your rules stopped in the last day, in plain language: "Tried to open /srv/media/Holiday.mkv". Choose **Allow**, pick how much, and review the change like any other. **Undo This Change** takes it back.

Not sure what an app needs? Set it to **Watch Only** and use it for a while. Nothing is blocked, and Palladium shows what would have been. Allow what it needs, then turn its limits on. **Off** keeps the rules without using them.

![Blocked Actions with a changed picture, a film the Files app would not have opened and a blocked SSH key](docs/blocked.png)

Palladium reads the system log as your normal user and keeps no copy. If your account may not read it, the page shows the command that lets it. **This Machine** checks whether AppArmor is on and shows what to run when something is missing.

## Rule Sets

A rule set holds rules once for many apps. Changing the set changes every app that follows it. Mark a set as default and each app you add starts with it. **Default Rules** suggests blocking the folders with your SSH keys, GPG keys and saved passwords. **No Internet** and **Protected Documents** are ready to use too.

![The explanation of user namespaces, with what happens when they are allowed or blocked](docs/lesson.png)

## Firewall

The [firewall design](docs/adr/001-firewall.md) adds per-application internet rules to Linux and Android. When a user enables the firewall, its service runs in the background. Disabling it stops enforcement and keeps saved firewall rules. Firewall blocks preserve local and private network access. AppArmor's **No Internet** rule set also restricts IPv4 and IPv6 sockets on loopback and local networks.

The [Android app](apps/apk/README.md) uses Android's VPN permission to filter
application traffic on Android 10 and later.

The [Windows application](docs/windows.md) has per-application firewall rules and Activity.

## Ask an AI

Choose **Assistant** from the three-dot menu next to **Palladium**. Connect your own AI provider and say what you want, such as "keep my photo viewer off the internet". It can read your rules and propose changes, never apply them. You see each rule in plain language and decide. Read [what the provider sees](docs/assistant.md#what-your-provider-sees) first. Without a provider Palladium makes no network request.

AI apps you already use can do the same through [MCP](docs/mcp.md).

![A question to the assistant and its proposal, with buttons to apply or dismiss it](docs/assistant.png)

## Install

The desktop always runs as your normal user. Applying an AppArmor change starts a small root-owned helper through `pkexec` and your desktop's polkit agent, which asks for an administrator password each time.

There is no published release yet. Until then, open the latest [Code quality run](https://github.com/atb00ker/palladium/actions/workflows/code-quality.yml?query=branch%3Amain) on `main` that built the packages and download `release`. It holds a `.deb`, an `.rpm`, the [Flatpak](#flatpak), the [AppImage](#appimage), the [helper](#helper-for-the-appimage-and-the-flatpak) and a manifest. Check the download with `sha256sum --check SHA256SUMS` in its folder.

The window of the packages uses the WebKitGTK of the distribution. The root helper is a static binary that loads no libraries.

| Linux setup | Install | What to know |
| --- | --- | --- |
| Debian 13, Ubuntu 24.04 or newer and derivatives | `sudo apt install ./palladium_[0-9]*_amd64.deb` | AppArmor is on by default. |
| Fedora | `sudo dnf install ./palladium-[0-9]*.x86_64.rpm` | Fedora uses SELinux and has no AppArmor packages. Practice mode works. Real changes need a kernel started with AppArmor. |
| openSUSE Tumbleweed | `sudo zypper install --allow-unsigned-rpm ./palladium-[0-9]*.x86_64.rpm` | New installations start with SELinux. Real changes need AppArmor. |
| Arch and others | `make build && sudo make install` | Needs WebKitGTK 4.1, the [build tools](apps/dca/README.md), AppArmor 3 or newer and polkit. |

[Tested distributions](docs/distributions.md) says what was tried where. To update, install the newer file the same way. Your rules stay.

### AppImage

The AppImage brings its own WebKitGTK and runs on systems with glibc 2.35 or newer, such as Ubuntu 22.04. Make it executable and start it as your normal user, never with `sudo`.

On its own it shows your rules and has Practice Mode. An AppImage is a file that you own, so Palladium never gives it administrator rights. To change rules, install the [helper](#helper-for-the-appimage-and-the-flatpak).

If the AppImage says that it cannot mount itself, install `fuse3` or start it with `--appimage-extract-and-run`.

### Flatpak

```sh
flatpak install --user ./palladium-*-x86_64.flatpak
flatpak run io.github.atb00ker.palladium
```

The window runs in a sandbox without access to your files or to AppArmor. On its own it has Practice Mode. To see and change the rules of your machine, install the [helper](#helper-for-the-appimage-and-the-flatpak). [Flatpak and its host service](docs/flatpak.md) explains what the sandbox can reach.

### Helper for the AppImage and the Flatpak

A small package without a window. Install it once.

| Linux setup | Helper |
| --- | --- |
| Debian, Ubuntu and derivatives | `sudo apt install ./palladium-helper_*_amd64.deb` |
| Fedora | `sudo dnf install ./palladium-helper-*.x86_64.rpm` |
| openSUSE Tumbleweed | `sudo zypper install --allow-unsigned-rpm ./palladium-helper-*.x86_64.rpm` |
| Arch and others | `make build-helper && sudo make install-helper` in this checkout |

Install the helper that matches the window. Palladium checks compatibility before asking for authorization and shows any mismatch in **This Machine**. The `palladium` package already contains it and takes its place.

### Before You Change Rules

Real edits need AppArmor enabled in the kernel, mounted securityfs, readable profiles under `/etc/apparmor.d` and a root-owned `local` directory. Check `sudo aa-status`. **This Machine** names what is missing. AppArmor setup guidance shows the commands for changing its boot and service settings.

Apply the smallest change, restart the app and retry the operation. **Changes affect every user of the machine.** An allow adds a grant. Existing denies, file permissions and other restrictions may still prevent access. A block can break an app. Prefer a specific file over an entire folder. Remove a rule and apply again to undo that addition.

Open **Applications → Your Rules** to edit a profile. For simple administrator-written files with several profiles, choose a profile and use **Add Rule** under **Only This Profile**. Follow **Open Shared Rules** to change an included abstraction for all its users. Vendor files stay intact. Ordinary single-profile edits still use the matching final local include. It does not show a complete effective permission list. Read the [AppArmor guide](docs/apparmor.md) for diagnostics, setup and limitations. See [verification and recovery](docs/verification.md) before changing a critical service.

Choose **Remove App** for added apps and remove unwanted rules before uninstalling. Uninstalling removes Palladium and keeps every rule in force.

## What a Rule Can Cover

Files, folders and network sockets come first. The window also guides running programs, rule sets, shared rule files, D-Bus, Unix sockets, signals, process inspection, capabilities, mounts, user namespaces, io_uring and resource limits. A kind of rule that the running kernel would ignore cannot be picked. Rules that can undo much of a profile are marked **High Impact** and need a separate confirmation. The [coverage matrix](docs/coverage.md) lists what each kind needs and what is left out. [`palladiumctl`](docs/palladiumctl.md) does the same from scripts.

## Development

| Path | Job |
| --- | --- |
| `packages/domain` | Rules, rule sets, policy text, conflicts, denials and explanations. No IO |
| `packages/native` | Installed apps, profile files, the AppArmor parser, kernel features, the system log, applying and recovery |
| `packages/enforcement` | Checks each kind of rule against a real kernel |
| `packages/tools` | What an AI may read and propose, and the MCP server |
| `packages/assistant` | The conversation with the AI provider. The only code that uses the network |
| `packages/host` | What the window can ask of the machine, here or from inside the Flatpak |
| `apps/helper` | The program that runs as root |
| `apps/host` | The service that answers the Flatpak, as the normal user |
| `apps/ctl` | `palladiumctl` |
| `apps/web` | The screens, in React |
| `apps/dca` | The desktop window, in [Tauri](apps/dca/README.md), and the packages |

Install the [system libraries](apps/dca/README.md#linux-setup), Rust and Node.js 22 with pnpm. Then run `make install-deps` once and `make dev` to start the window with hot reload. `make help` lists the other commands. `make test-enforcement` starts a disposable virtual machine and needs QEMU, `apparmor` and `dbus-daemon` on Debian or Ubuntu.

The original [MIT license](LICENSE) applies.

## License

[MIT](LICENSE). See [BRANDING.md](BRANDING.md) for logo and icon reuse, including in forks.
