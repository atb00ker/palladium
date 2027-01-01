# AppArmor Coverage

What Palladium can write, what has to support it, and what it leaves out. The kernel, the parser and the profile's feature ABI must all know a kind of rule. If one does not, AppArmor loads the profile without that protection. Palladium refuses the change instead.

## Rules

| Kind | Example | Kernel feature | Effect to keep in mind | Safe way to try it |
| --- | --- | --- | --- | --- |
| Files and folders | `"/srv/photos/**" r,` | `file/mask` | Follows the path the program sees. A block also covers running and mapping | Read a sample file |
| Owned files only | `owner "/srv/photos/**" rwk,` | `file/mask` | Limits the rule to files of the user running the program | Read a file of another user |
| Running programs | `"/usr/bin/convert" Px -> "convert",` | `file/mask` with `exec` | Same profile, another profile, unconfined, or blocked | Run a copy of a small tool |
| IP sockets | `network inet6 stream,` | `af_mask` in `network`, `network_v8` or `network_v9` | By address family and type. No addresses or ports | Create a socket without connecting |
| Abstract Unix sockets | `unix (connect, send, receive) peer=(addr="@name"),` | `af_unix` in the same folders | Allow only. Sockets with a file path follow file rules | Connect to a test listener |
| D-Bus | `dbus send bus=session peer=(name="org.example.App"),` | `dbus/mask` and Unix socket mediation | Needs AppArmor mediation in the running bus. A name rule matches the addressed name. Object and interface blocks cover matching calls to any destination | Ask the bus for its names |
| Signals | `signal send set=(term) peer="other",` | `signal/mask` | Both profiles must agree when both are confined | Send `SIGCONT` to a sleeping process |
| Process inspection | `ptrace read peer="other",` | `ptrace/mask` | Reading and controlling are separate. Both sides must agree | Read another test process's environment |
| Capabilities | `capability chown,` | `caps/mask` | Only limits a process that already holds the capability | Change the owner of a test file as root |
| Mounts | `mount fstype=tmpfs "tmpfs" -> "/srv/x/",` | `mount/mask` | Can change what other path rules cover. Also needs `sys_admin` | Mount a tmpfs in a disposable machine |
| User namespaces | `userns create,` | `namespaces/mask` with `userns_create` | Needs a 4.0 feature ABI. Browsers use them for their own sandbox | `unshare` in a disposable machine |
| io_uring | `io_uring sqpoll,` | `io_uring/mask` | Polling threads and stored credentials only. The virtual machine test covers polling threads, not yet stored credentials. The installed 4.0 ABI predates it, so ordinary profiles refuse it | Set up a ring with a polling thread |
| Resource limits | `set rlimit nofile <= 1024,` | `rlimit/mask` | A ceiling set on entering the profile. No allow or deny | Read the limit from a new process |
| Abstractions | `include <abstractions/fonts>` | none | Adds a whole shared file, including later updates to it | Read a file that only the abstraction allows |
| Rule sets | `include <abstractions/palladium/default-rules>` | as the rules in the set | Applies to every app that follows the set. A set cannot hold another set | Block a sample file in a set that two test programs use |

`palladiumctl features` shows what the running kernel reports.

## High-Impact Rules

Some allow rules can undo much of a profile. These are running a program unconfined, controlling other processes, broad capabilities such as `sys_admin` or `dac_override`, mounts, user namespaces, io_uring options, abstractions, and rule sets that hold any of these. D-Bus permissions for known launchers, terminal services and session-bus activation also get this review. A call to an unrecognized service gets a warning because the service may start another program under different rules.

1. The form and the review mark them **High Impact** and explain the effect. `palladiumctl review` prints `high`.
2. **Review Changes** or `palladiumctl check` compiles the change with the installed parser and loads nothing.
3. The root helper refuses a new high-impact rule unless the request confirms it, with the checkbox in the review or with `accept_high_impact`. Rules already in place need no second confirmation.

## Distributions

| Distribution | Setup | What follows |
| --- | --- | --- |
| Ubuntu 24.04 | AppArmor on. Kernel 6.8 and 7.0 report every feature above | All rules, except io_uring in profiles pinned to the 4.0 ABI |
| Debian 13 | AppArmor on, mainline kernel | No Unix socket or D-Bus rules before Linux 6.17. From 6.17 the kernel reports them, but the AppArmor 4 parser cannot turn on the new Unix socket interface, and Palladium refuses both. The parser also warns about its own base abstraction there, so only the rules you add are checked for warnings |
| Fedora | SELinux, no AppArmor packages | Practice mode. System edits only on a kernel started with AppArmor |
| openSUSE | Leap 15 uses AppArmor. Tumbleweed has started new installations with SELinux since February 2025 | Check `palladiumctl list` for the reason when edits are unavailable |
| Arch | AppArmor is optional and must be on the kernel's LSM list | Follow the distribution's setup, then as on Debian |

Ubuntu's column comes from the virtual machine test. The others come from documentation and from running the parser with a matching feature list, and still need a check on a real installation.

## Left Out

| Feature | Why |
| --- | --- |
| Blocking one abstract Unix socket | The AppArmor 4.0 parser reports every such block as not enforced, even where it works, so Palladium cannot tell the cases apart |
| Addresses and ports in network rules | Not offered yet. They need `af_inet` in the kernel's network features, which many kernels lack |
| Message queues, `pivot_root` with operands, `remount`, `change_profile`, link rules, mount flags beyond a bind | Shown in the source text. Need an expert editor |
| Hats and child profiles | Shown and preserved. Editing applies to the parent profile only |
| A list of everything an unknown app needs | Added apps start with everything allowed, see [the guide](apparmor.md#apps-that-palladium-adds) |
| Snap and Flatpak apps | They have a sandbox of their own, which Palladium does not change |
| Profile flags | They live in the vendor file, which Palladium never changes. Limits On, Watch Only and Off use the links that AppArmor reads instead. Unconfined, kill and prompt profiles stay read-only |
| Rule priorities, `all`, conditionals, variables in paths | Unfamiliar declarations are listed as needing expert review and stay as they are |

## Sources

- [AppArmor policy language](https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html) and the `apparmor.d(5)` manual of AppArmor 4.0.1.
- [Linux 6.17 AppArmor changes](https://www.phoronix.com/news/Linux-6.17-AppArmor) and [the pull request](https://kernsec.org/pipermail/linux-security-module-archive/2025-August/052126.html) for upstream Unix socket mediation.
- [Debian report on D-Bus rules that load without effect](https://go.mail-archive.com/debian-bugs-dist@lists.debian.org/msg2086233.html).
- [openSUSE Tumbleweed's change to SELinux](https://lists.opensuse.org/archives/list/factory@lists.opensuse.org/thread/G3W5NIY3OKRBHPHWTPYEUPSS4LKZN77N).
- [ArchWiki on AppArmor](https://wiki.archlinux.org/title/AppArmor) and [Debian wiki](https://wiki.debian.org/AppArmor).
