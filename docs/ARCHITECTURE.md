# Architecture

How Palladium is built today, checked against the code on 2026-12-29. What it should be is in the [idea](IDEA.md). Parts marked **planned** do not exist yet, and their issue number says where they are tracked. Engineering choices here are not requests from the owner.

## Priorities

1. **The smallest trusted path.** Changes reach every user of the machine, so little code runs as root and it trusts no caller.
2. **What the screen says is true.** A rule that would not take effect is refused, and unknown state is shown as unknown.
3. **Usable without AppArmor words.** Titles, effects and lessons are part of the product.
4. **Nothing leaves the machine unasked.** The assistant is the only network user.

## Constraints

The rules every change keeps are under [Palladium Rules](../CLAUDE.md#palladium-rules). The [architecture rules](../.claude/skills/code-quality/ARCHITECTURE.md) place new code. Before `1.0.0` there is no backward compatibility.

## Context

| Outside | How Palladium Meets It |
| --- | --- |
| Person | The desktop window or `palladiumctl` |
| AppArmor | Profile files, `apparmor_parser` and securityfs |
| polkit | `pkexec` asks for an administrator password for each change |
| Desktop | Menu entries, package records, the system log, the password store and the file picker |
| AI provider | HTTPS from the assistant, or a local Ollama |
| AI apps | MCP over standard input and output, no port |
| ZTNET (**planned**, [ztnet #131](https://github.com/host39/ztnet/issues/131)) | Another client of the firewall socket. Palladium does not depend on it |

## Domain Model

| Record | Rules |
| --- | --- |
| Rule | A typed value with a kind and fields. `packages/domain` turns it into policy text, a title, an effect and an impact |
| Profile | One AppArmor file with its revision. Palladium manages a marked section in the file's local include, or a whole file for an added app |
| Rule set | An abstraction that profiles include. Saving it reloads every app that follows it. It cannot be deleted while in use |
| Mode | Limits On, Watch Only or Off, set with the links AppArmor reads at start |
| Change | One typed request with the revisions it was made from. A stale revision is refused |
| Proposal | A change that waits for a person, stored for the user. At most 20 wait |
| Denial | A logged block with rules that would allow it. Held in memory only |

[Verification and recovery](verification.md#what-apply-does) says how a change is applied and undone.

## Apps and Packages

| Path | Purpose | Why Separate | May Depend On |
| --- | --- | --- | --- |
| `packages/domain` | Rules, rule sets, policy text, conflicts, denials, explanations. No IO | Every other Rust part runs these rules | Approved libraries only |
| `packages/native` | Apps, profile files, parser, kernel features, log, apply and recovery | Keeps platform calls and root code in one place | `domain` |
| `packages/tools` | What an AI may read and propose, and the MCP server | Shared by the command line and the window | `domain`, `native` |
| `packages/assistant` | The conversation with the provider and the key | Keeps network libraries away from everything else | `tools` |
| `packages/host` | The typed questions the window may ask, answered here or over D-Bus from the Flatpak | Shared by the window and the host service | `domain`, `native`, `tools` |
| `packages/enforcement` | Tries each kind of rule against a real kernel | Runs only inside a test virtual machine | `domain`, `native` |
| [`packages/firewall-guard`](container-guard.md) | Stages a frozen address policy on a dedicated Linux cgroup before launch | Keeps BPF access outside the daemon, inventory and client layers | `firewall`, Linux platform and serialization libraries |
| `packages/firewall-inventory` | Checks local inventory identity and pinned runtime observations | Shares Linux socket and Podman profile checks without granting launch authority | Linux platform, serialization and local HTTP libraries |
| `packages/firewall-oci` | Checks common OCI isolation and created process placement on Linux | Keeps process checks separate from engine control, policy and BPF attachment | Linux platform and serialization libraries |
| `packages/firewall-windows` | Owns WFP filters, observes DNS and reads WFP Activity events | Isolates Windows filtering and event APIs | `firewall`, Windows APIs |
| `packages/firewall-windows-control` | Runs the service entry point, protects its data directory and authenticates named-pipe callers | Isolates Windows control APIs from the daemon and desktop client | `firewall`, Windows APIs |
| `packages/firewall-android` | Filters and forwards Android VPN packets using the shared rule vectors | Go engine for Palladium and VPN hosts | gVisor, Go libraries |
| `apps/helper` | Runs one privileged AppArmor request per start | Separate privilege | `native` |
| `apps/host` | Answers the Flatpak as the normal user and ends when idle | Separate process outside the sandbox | `host` |
| [`apps/rootful`](rootful-launch.md) | Checks a dedicated Docker or Podman OCI launch against a host assignment | Keeps engine inspection and start authority out of the service and inventory | `firewall`, `firewall-guard`, `firewall-oci`, Linux platform and serialization libraries |
| [`apps/rootless`](container-rootless.md) | Checks delegated owner and OCI wrapper identity and holds protected host approvals | Keeps launch and inhibition decisions outside inventory | `firewall`, `firewall-guard`, `firewall-oci`, Linux platform and serialization libraries. The debug create fixture also uses `firewall-inventory` and local HTTP libraries |
| `apps/inventory` | Local Docker and Podman inventory on Linux | Keeps runtime socket access and HTTP parsing outside the firewall service | `firewall-inventory`, Linux platform and serialization libraries |
| `apps/ctl` | `palladiumctl`, the engine without a window | Separate program | `domain`, `native`, `tools` |
| `apps/dca` | The Tauri window, its commands and the packages | Desktop shell | `assistant`, `domain`, `host`, `native` |
| `apps/web` | Screens in React, including Practice Mode | Runs in the web view | Tauri commands only |

[`boundaries.config.mjs`](../boundaries.config.mjs) keeps window and network code out of the root helper and IO out of the domain.

## Data

- AppArmor policy under `/etc/apparmor.d` is the record. Palladium has no database. Profiles of added apps, local includes, rule sets and the mode links live there.
- Proposals are private files under `~/.local/share/palladium/proposals`. Assistant settings are in `~/.config/palladium/assistant.json`, and the key is in the desktop's password store, or in memory without one. The conversation is not saved.
- Concurrent edits are caught by revisions and a lock. A failed load restores the earlier files.
- Palladium has no backup of its own, and uninstalling keeps the rules in force. [Recovery](verification.md#recover-an-interrupted-change) covers interrupted changes.

## Interfaces

- `apps/web` calls Tauri commands. Its types in `api.ts` mirror the engine's JSON by hand, and a test feeds the options of the rule forms to the engine.
- The window reaches the machine only through `palladium_host::ask`. It answers in process, or sends the same question to the [host service](flatpak.md#the-host-api) with a format version. The window's own file picker is the exception outside the Flatpak.
- The helper takes one typed request and the authorization summary. It accepts no command, policy path or raw policy text, and checks everything again.
- Scripts use [`palladiumctl`](palladiumctl.md), and AI apps use [MCP](mcp.md). The [assistant](assistant.md) gets the same tools.
- There is no sign-in. The operating system user and polkit are the identity.

## Shared Concerns

- **Security.** Every value written into policy goes through `rule/literal.rs`. The helper is a static binary. The window has a strict content security policy, and keys never reach it.
- **Privacy.** See [what the provider sees](assistant.md#what-your-provider-sees). Blocked actions reach no AI tool or log line.
- **Errors and logs.** Refusals are sentences for a person. The window logs with `tracing` to standard error.
- **Tests.** Rust tests run against a temporary policy tree, web tests run in Node, and CI tries rules against a real kernel and the packages in containers and virtual machines. The [verification record](verification.md#verification-record) lists what was never tried.
- **Languages and accessibility.** English only. No accessibility check is recorded.

## Deployment

AppArmor packages provide the user window and the privileged helper. The firewall design adds a service that runs while the firewall is on ([#102](https://github.com/atb00ker/palladium/issues/102)). The AppImage and Flatpak use a [separate helper package](../README.md#helper-for-the-appimage-and-the-flatpak). [Releasing](releasing.md) is manual and nothing is published yet. [Tested distributions](distributions.md) lists what was tried.

## Planned Firewall

The [firewall decision record](adr/001-firewall.md) defines a native installation with an opt-in firewall on Linux, Android and Windows. Linux also supports AppArmor.

| Part | Planned Design | Issue |
| --- | --- | --- |
| Decision record | [ADR 001](adr/001-firewall.md) | [#101](https://github.com/atb00ker/palladium/issues/101) |
| Rule model | Pure rules and verdicts with shared Rust and Go [fixtures](../spec/firewall/README.md). Version 2 uses one decision for private, link-local, VPN and public workload destinations. Version 1 remains the default for unversioned rules | [#102](https://github.com/atb00ker/palladium/issues/102), [#130](https://github.com/atb00ker/palladium/issues/130) |
| [Linux container inventory](container-inventory.md) | The standalone `palladium-inventory` diagnostic in `apps/inventory` reads explicitly configured Docker and Podman Unix sockets and reports verified bindings separately from enforcement | [#136](https://github.com/atb00ker/palladium/issues/136) |
| Linux adapter and service | nftables, netlink and `/proc` in an adapter. `palladium-firewalld` runs as root with its own table `inet palladium`, socket, rules file, systemd unit and `palladium` group, inside Palladium's own `.deb` and `.rpm`. It starts when the firewall is turned on and stops when it is turned off. No window, AI or outbound network code reaches it | [#102](https://github.com/atb00ker/palladium/issues/102) |
| Window | Internet part of the app page and an Activity page, reached through `palladium_host::ask` | [#103](https://github.com/atb00ker/palladium/issues/103) |
| Log | SQLite on the device with the service as its only writer, root readable, kept out of the system log. Kept 7 days unless the person chooses otherwise, within a size limit | [#104](https://github.com/atb00ker/palladium/issues/104) |
| Windows service | `palladium-firewalld` runs under SCM and owns its WFP provider, sublayer and protected local named pipe | [#112](https://github.com/atb00ker/palladium/issues/112) |
| Windows app | The window with the firewall pages and no AppArmor pages, in one installer with the service | [#113](https://github.com/atb00ker/palladium/issues/113) |
| Site names | Explicit address rules and visible names in each TLS ClientHello, with policy for unknown names | [#105](https://github.com/atb00ker/palladium/issues/105), [#109](https://github.com/atb00ker/palladium/issues/109) |
| Android engine | One Go module with its own packet interface and a dialer the caller can pass in, free of Tailscale modules | [#106](https://github.com/atb00ker/palladium/issues/106) |
| Android app | `apps/apk` with a local VPN service and no root, with screens in a library that ZTNET can also build | [#107](https://github.com/atb00ker/palladium/issues/107), [#108](https://github.com/atb00ker/palladium/issues/108) |

ZTNET's side is [ztnet #129 to #138](https://github.com/host39/ztnet/issues/129). Its full Android build takes the engine and screens from a pinned commit of Palladium. Android holds its own implementation of the rule model that Linux and Windows share, and the test vectors hold the two together.

Each adapter identifies the workload and captures its traffic before applying shared policy. An unresolved identity requires the adapter's restrictive-policy handling. Adapters establish essential maintenance and service control at the platform boundary. Each platform documents its reach over loopback and host-local paths and gates version 2 activation on verified coverage. AppArmor's No Internet rule set can block IPv4 and IPv6 sockets, including loopback and LAN traffic.

The shared preview compares decisions for example flows before and after a policy change. The service owns activation, confirmation, the saved original and recovery. Platform adoption is tracked on [Linux #134](https://github.com/atb00ker/palladium/issues/134), [Android #132](https://github.com/atb00ker/palladium/issues/132) and [Windows #133](https://github.com/atb00ker/palladium/issues/133).

## Decisions

Checked against the code and open issues on 2026-12-29. No decision records exist yet, and library versions and support status were not checked online.

| # | Choice | Reason | Rejected |
| --- | --- | --- | --- |
| 1 | A helper started by `pkexec` for each change | A change is occasional, and the helper ends with it | Not recorded |
| 2 | Typed rules cross every privilege border | The helper can check what it is asked | Sending policy text or paths to policy |
| 3 | Rules in AppArmor's own files | They hold without Palladium | A database as the source of truth |
| 4 | Added apps start with everything allowed | A safe list for an unknown app cannot be guessed, see [the guide](apparmor.md#apps-that-palladium-adds) | Deny by default |
| 5 | A Tauri window and a Rust engine | One language for the helper and the engine | Not recorded |
| 6 | The Flatpak asks a user service | The sandbox gets no view of the machine | Wider sandbox permissions |

## Risks

- AppArmor support differs between kernels, parsers and distributions, and several are untried. The [coverage matrix](coverage.md) says which.
- A rule limits what AppArmor mediates and no more. The [guide](apparmor.md) explains the limits.
- Source editing ([#96](https://github.com/atb00ker/palladium/issues/96)) needs its own authorization design, because the helper takes no raw policy today.
- The planned firewall services run with high privileges for as long as the firewall is on, so what can reach them needs its own care.
- Site rules depend on reading names that encrypted DNS and encrypted TLS can hide.
- Desktop apps, a reboot and a phone need a person to test them ([#110](https://github.com/atb00ker/palladium/issues/110)).
