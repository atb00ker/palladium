# Palladium

A Linux desktop editor for AppArmor permissions. Choose a profile, add a file, folder or IP socket rule, then review the exact policy before authorizing a reload.

![Palladium in practice mode showing permissions for an example photo viewer](docs/practice.png)

## Try it safely

Use a normal Linux desktop account with Python 3.10 or newer, PyGObject, GTK 3 and a symbolic icon theme such as Adwaita. From this checkout run the following command.

```sh
/usr/bin/python3 -m palladium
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

## Install for system changes

Use a trusted checkout and review the installer and helper before installing. The desktop always runs as your normal user. Applying a system change uses the installed root-owned helper through `pkexec` and your desktop's polkit agent. No daemon, network service or custom authorization grant is installed.

| Linux setup | What to check |
| --- | --- |
| Debian, Ubuntu and derivatives | Install `python3-gi gir1.2-gtk-3.0 adwaita-icon-theme apparmor apparmor-utils pkexec make`. Older releases may package pkexec in `policykit-1`. |
| Arch and derivatives | Install `python-gobject gtk3 adwaita-icon-theme apparmor polkit make`. Check the active LSM list and AppArmor service. |
| openSUSE and SUSE | Use the distribution's Python GObject and GTK 3 typelib packages, AppArmor parser, profiles and utilities, polkit and Make. Check which security module the installed release uses. |
| Other AppArmor-enabled Linux systems | Check the same capabilities and paths below. Init system and package manager are independent of the editor. |

Real edits need AppArmor enabled in the kernel, mounted securityfs, readable profiles under `/etc/apparmor.d`, a root-owned `local` directory, `apparmor_parser` with AppArmor 3 or 4 style compiler options, `/usr/bin/pkexec` and `/usr/bin/python3`. Check `sudo aa-status`. Follow your distribution's instructions if AppArmor is inactive. Palladium leaves boot and service settings alone.

```sh
sudo make install
palladium
```

Select a profile that already confines your app. Apply the smallest change and retry the operation. **Changes affect all users of that profile.** An allow adds a grant. Existing denies, file permissions and other restrictions may still prevent access. A block can break an app. Prefer a specific file over an entire folder. Remove a rule and apply again to undo that addition.

The editor handles one ordinary enforcing profile per file with a matching final local include. It leaves vendor files intact. It does not create profiles for unconfined apps or show a complete effective permission list. Read the [AppArmor guide](docs/apparmor.md) for diagnostics, setup, coverage and limitations. See [verification and recovery](docs/verification.md) before changing a critical service.

To uninstall, use `sudo make uninstall` from the checkout. This removes the program and preserves policy. Remove unwanted rules in the editor before uninstalling.

## Development

On a Linux desktop with the dependencies above and `desktop-file-utils`, run `make test`. For a headless run install Xvfb and xauth and use `xvfb-run -a make test`. Tests use temporary policy trees. The compiler test skips if the parser is missing. The GTK tests require a display. Linux CI provides both and stages the installation as an artifact.

The original [MIT license](LICENSE) applies.
