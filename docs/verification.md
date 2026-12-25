# Verification and Recovery

## What Apply Does

The UI reads profile files as the desktop user. An installed file is a candidate. The root helper checks live state only after authorization. The window compiles a change with the installed parser as the normal user before it offers to apply it. The desktop sends one typed change to a fixed helper: the rules of an app, programs to add, an app to remove, limits to turn on or off, or a rule set to save or delete. It carries the revision of the files it was made from and whether new high-impact rules were confirmed. The helper accepts no user-provided command, policy folder or raw policy. For an added program it resolves the path itself and writes the profile. Use normal system administration permissions for installation. All parents of the installation must be trusted.

1. Lock changes by this helper. Check ownership, links, modes, the exact include, the existing generated section and the revision. Refuse unsupported metadata on existing local files. Check that the exact label is loaded in the mode the files say. Check securityfs for every kernel feature the rules need, and that named target profiles are loaded and included abstractions are root-owned.
2. Ask the parser for the names in the original and proposed policies. Require the same single profile in both, with its own hats and child profiles. Compile both with cache access and loading disabled, and compile the changed rules once more on their own, treating warnings about unenforced and downgraded rules as errors. The preview substitutes the proposed local contents at the final include.
3. Recheck the sources and loaded mode. Atomically replace the local file. Keep an empty managed section after the last rule is removed so the AppArmor startup loader invalidates the previous cached policy. Preserve the existing administrator prefix and ordinary permissions. Removing an app that Palladium added still removes its managed profile and local file. Sync the containing directory.
4. Load the compiled replacement and check the label and mode. If reload fails, restore the earlier local contents and reload the compiled original disk policy. The UI reads back the local rules on success.
5. Saving a rule set validates dependent profiles with the proposed text. A profile that is inactive or cannot be safely edited can be checked without reloading it. Its next load uses the new set. A dependency that cannot be checked or compiled is named before anything is written.
6. If a change fails, Palladium attempts to restore every affected file and marker. It reloads previous profiles only where their inputs were restored, and names files or profiles that need manual recovery.

**Apply reloads the whole profile from disk.** Coordinating with other administrators is important. Disk contents can differ from active kernel policy. Recovery uses the old disk sources. The helper does not snapshot the running kernel policy. It checks the vendor and local files for stale changes. The lock does not cover other tools or transitive includes. Use a dedicated local include and avoid concurrent package upgrades. A local file referenced by other policies may also affect them when they reload.

The desktop compares the kernel's reported mode with the saved mode. A label and mode identify the active profile but do not prove that the loaded rule contents match the disk. If records cannot be read, Palladium shows an unknown state. When it sees conflicting declarations for a label, it lists the affected policy files and disables editing those profiles.

A review expands named rule sets and sends their revisions with the requested app change. The helper checks those revisions again before applying it. A shared set's own save review lists its additions, removals and affected apps. A removed restriction is marked because it can restore access.

## Review Handwritten Policy

The desktop sends the profile filename and label or the abstraction name with the revision, typed rules and any path edits. A path edit identifies an existing entry by position. The helper derives its original pattern and owner qualifier from disk. The authorization summary identifies the target and includes a digest of the request.

The helper checks package ownership and snapshots profile sources, startup markers, local files, abstractions, feature ABIs and tunables. The proposed includes resolve in a private directory. AppArmor preprocesses each loadable root against both trees, then checks the names and compiles each affected file. A private edit must affect exactly the selected label. A shared edit must have at least one affected profile. Review the list, current text and proposed text before applying.

The helper refuses a stale revision, unknown ownership, unresolved include or incompatible loaded mode. It prepares the original and replacement policies before writing. A new private include is installed after its local file. Recovery restores the previous files in reverse order and reloads the original policies for the affected active profiles.

## Recover an Interrupted Change

After a profile file disappears, the Apps page lists the saved local rules and suggests matching profiles. Choose the app and review the recovered rules as a normal draft. The local file stays available for inspection.

Rule Sets lists damaged files and missing sets. If a set is missing, recreate its rules using a backup or your own review. Palladium verifies the affected profiles with the replacement and saves it for the next AppArmor reload. A currently running profile keeps its loaded policy until that reload. Ask an administrator to review a file edited outside Palladium.

A filesystem update and a kernel load cannot form one atomic transaction. A crash or power loss in between can leave them out of sync. Stop editing, save a copy of the affected local and vendor files somewhere outside the policy tree, and check the exact application label with `sudo aa-status`. Compare the local file to the intended policy. Preserve any administrator content. The final managed section starts with `# Palladium rules v1`. If another editor changed that section, have an administrator reconcile it before retrying.

An administrator can check a reviewed file without loading it, then intentionally reload that one complete profile. Replace the example filename with the actual vendor profile. Do not load a local fragment on its own.

```sh
sudo apparmor_parser -Q -K /etc/apparmor.d/usr.bin.example
# Only after a successful check and review
sudo apparmor_parser -r -K /etc/apparmor.d/usr.bin.example
sudo aa-status
```

Retest both the intended operation and an operation that should remain blocked. Avoid disabling AppArmor globally to troubleshoot one application.

## Verification Record

| Environment | Scope |
| --- | --- |
| Virtual machine, Ubuntu kernels 6.8.0-163 and 7.0.0-44, AppArmor 4.0.1 | 30 cases through the installed root helper. Every kind of rule, tried before, with and after the rule, against a real kernel. A program added by path, with a rule set, inherited by the program it starts, changed and removed again. Two refusals of rules that an older feature ABI would ignore. A confined program that is only watched, whose logged read turns into a rule, whose limits then go on, off and on again while another file stays blocked. CI repeats this on each change. |
| Cached policy reload in the Ubuntu VM | An ordinary account tries a permitted read and a blocked read after reloading the policy directory with a populated cache. The test removes the test profile from the kernel before reloading and verifies that removing the last managed rule still takes effect. |
| Authorization check in the Ubuntu VM | The installed helper refuses a request when its approval summary describes a different app. |
| Rust tests with a temporary policy tree | Stale and concurrent edits, preserved bytes and permissions, untrusted files, malformed requests, failed compilation, failed reload, incomplete recovery, missing features, high-impact confirmation, added and removed apps, rule sets that several apps use, rollback of all of them and authorization outcomes. Log messages of every kind, hidden characters in them, profiles that cannot be told apart, and limits that go back to where they were when a load fails. |
| Rust tests of the assistant and MCP server | Proposals never carry a high-impact confirmation, stale and invalid ones are refused, private file modes, conversations with a fake provider in both formats, addresses that need `https`. |
| Web tests in Node | Every option of every rule form, compared with a file that the Rust tests give to the engine. Pending changes, undo and profiles that changed on disk. Warnings for unknown enforcement state, missing rule sets and unavailable audit history. |
| Virtual machine in CI: Ubuntu 24.04 with its own AppArmor and polkit | The installed Flatpak without the helper, then with it. What the sandbox cannot reach, a refused version, a refused and a cancelled authorization, and an app added from inside the sandbox whose blocked file stays closed. A polkit rule stands in for the password. |
| By hand on Xvfb with the KDE 5.27 and GNOME 46 portals | The file picker of the Flatpak: a chosen file with a space in its name, and cancel. |
| Debian 12 userspace in a virtual machine with kernel 6.12.117 and polkit 122 | The GTK GNOME agent 0.105 and KDE Plasma agent 5.27.5 both showed the app name and action in a real `pkexec` prompt. Both prompts were dismissed without making a change. See the [GNOME agent prompt](authorization-gnome.png) and the [KDE agent prompt](authorization-kde.png). |
| Native Debian package in a Debian 13.8 virtual machine with Linux 6.12.117 and polkit 126 | GNOME Shell 48.7 and Plasma 6.3.6 in X11 sessions. Both kept the editor controls visible at 100% scale on 1440 × 900 in light mode and 1024 × 768 in dark mode. Tab moved focus to the Folder choice in both desktops. Both opened the installed desktop entry, returned a folder with spaces from the GTK chooser, and showed the recursive scope in the review. Dismissing either prompt left the test policy intact. Entering the fixture password through each desktop's own agent saved the recursive read rule and reloaded the test profile in Watch Only mode. [GNOME saved rule](desktop-gnome.png), [Plasma small display](desktop-plasma.png) |
| Desktop sandbox launch in a Debian 13.8 virtual machine with Linux 6.12.117 | Electron 45.8.2 rendered a test page with its renderer sandbox enabled before and after the helper loaded an enforcing profile with **Protect the Folder Location**. |
| Debian `dbus-broker` 37-2 linked with AppArmor, in a Debian 13.8 virtual machine with Ubuntu Linux 6.8.0-163 | On a session bus with AppArmor required, an object, interface and member rule denied `ListNames`. `GetId` remained callable, and removing the rule restored `ListNames`. |
| Containers in CI, for the [tested distributions](distributions.md) | The AppImage shows its window as a normal user, mounted through FUSE and unpacked without it, before and after the separate helper package is installed. |
| Containers in CI, for the [tested distributions](distributions.md) | Package install in place of the helper package, upgrade from an older version, repeat install, file ownership and modes, window start as a normal user, removal without policy loss. |

The Debian 13 desktop sessions used Xvfb and elogind. Display-manager logins and Wayland remain to be verified. Other remaining checks include a real provider key in the desktop password store and system edits on Fedora, openSUSE and Arch systems with AppArmor enabled.

Run the virtual machine test with `make test-enforcement`. It has no network and shares nothing with your system. Pass `KERNEL=/path/to/vmlinuz` to try another kernel with AppArmor built in.

## Repeat the Checks by Hand in a Disposable VM

Use an isolated AppArmor-enabled Linux guest with a fresh snapshot and no user data. Never replace a system utility's profile on a working machine. Use a dedicated copy of a small test program with its own path and profile.

1. Prepare two readable sample files. Load a single enforcing profile for the test program with its loader, libraries, the first file and a final matching optional local include. Confirm the program can read the first file and receives a permission error on the second.
2. In Palladium, allow reading the second file. Confirm that both reads succeed. Refresh another window, edit in the first, then try to apply the stale draft in the other. It must fail without losing the newer change.
3. Block the first file. Verify the first read fails and the second succeeds. Remove all managed rules. Confirm the starting behavior and an empty managed section. Reload through the distribution startup loader with caching enabled and confirm the same behavior. Repeat with a pre-existing administrator comment and grant, then compare the administrator prefix byte for byte.
4. For a separate confined probe that calls `socket(AF_INET, SOCK_STREAM, 0)` and `socket(AF_INET6, SOCK_STREAM, 0)`, check both decisions. With no initial grants, the observed successful call counts were **0, 2, 0, 0** for baseline, Allow, Block and removal. No outbound connection is required.
5. Test a directory containing one file and a subfolder with a second file. Verify listing, immediate read, nested listing and nested read for each scope, a private subfolder exception, an individually granted child and restoration. On a separate file initially granted read, write and lock, check actual reads, writes, append opens and locks under Read Only, Block and restoration. These cases passed 44 kernel checks.
6. On a graphical guest, cancel the authorization prompt, verify the draft is still visible and the local file unchanged, then authorize a reviewed change and confirm the result with a fresh process. Revert the VM snapshot afterwards.
