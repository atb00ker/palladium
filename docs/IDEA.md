# Idea

## The Idea

Palladium helps a person decide what a program may access without learning AppArmor syntax or operating-system firewall details. The Linux desktop manages both AppArmor and its own firewall. Android and Windows offer platform-specific firewalls. A Linux administrator can manage a headless installation from the CLI or optionally from Palladium's web interface. Palladium operates independently of ZTNET or Headquarter. Optional clients share Palladium's scoped local service and live data. See [the feature specification](FEATURE.md) for what each platform supports and what remains to deliver.

## Who Uses It

| Role | May Do |
| --- | --- |
| Person at the desktop, as a normal user | Read apps, rules and blocked actions, draft changes, review and apply proposals |
| Administrator, by password prompt | Authorize every AppArmor change. It counts for every user of the machine |
| AI app over MCP, or the built-in assistant | Read apps and rules and propose changes. Never apply one |
| Phone owner | Set firewall rules for each app without root |
| Windows user | Set firewall rules for each app |
| Linux server administrator | Manage device-local rules from the CLI or optional web interface |

## What It Does

The AppArmor and firewall outcomes below define the product. Verify available operations and destination coverage for each platform against [the feature specification](FEATURE.md).

1. Palladium must list system apps and the person's own apps, and filter them by that origin.
2. It must let a person add any program by its path as well as from the app list, and remove it again.
3. It must list apps that have no rules, including newly installed ones, and wait for the person to approve adding them.
4. It must let a person build rules from forms that say the effect in plain words, and show every added and removed rule before applying.
5. It must show an "i" lesson beside every permission that says what it is and what allowing or blocking it does.
6. It must hold reusable rule sets that many apps follow, mark sets as default for newly added apps, and offer a default set that keeps apps away from keys and saved passwords.
7. It must list what was blocked in the last day in plain words and let the person allow it.
8. It must switch an app between Limits On, Watch Only and Off.
9. It must warn before a High Impact rule and ask for separate confirmation.
10. It must offer a built-in assistant that uses the person's own AI provider and key, and an MCP server for AI apps they already have.
11. It must let a person try everything in Practice Mode without touching the machine.
12. It must say what is missing on the machine and show the command, and offer a command line for scripts.
13. An app's page must offer Allow Everything, Only These Sites and Block Everything for the internet, beside its AppArmor rules ([#103](https://github.com/atb00ker/palladium/issues/103)).
14. An Activity page must show blocked attempts with an Allow button ([#103](https://github.com/atb00ker/palladium/issues/103)).
15. Activity must also show what each app reached and what changed on the network, with filters and a Clear button, for as long as the person chooses ([#104](https://github.com/atb00ker/palladium/issues/104), [#108](https://github.com/atb00ker/palladium/issues/108)).
16. Site rules must hold for two sites on one address and for browsers with their own DNS, and gain Everything Except These Sites ([#105](https://github.com/atb00ker/palladium/issues/105), [#109](https://github.com/atb00ker/palladium/issues/109)).
17. An Android app must set rules for each app, including Wi-Fi and mobile data, and say when another VPN app took over ([#107](https://github.com/atb00ker/palladium/issues/107)).
18. Rules must be exported and imported for backups ([#102](https://github.com/atb00ker/palladium/issues/102), [#107](https://github.com/atb00ker/palladium/issues/107), [#113](https://github.com/atb00ker/palladium/issues/113)).
19. Windows uses one installer for the firewall window and service ([#112](https://github.com/atb00ker/palladium/issues/112), [#113](https://github.com/atb00ker/palladium/issues/113)).

## Rules

- Only a person in the window applies a change that an AI proposed, and an AI cannot confirm a High Impact rule.
- The desktop never runs as root. Every AppArmor change needs an administrator password.
- A background service is welcome wherever it is the efficient and right way. The firewall runs one, which starts when a person turns the firewall on.
- An app that Palladium adds starts with everything allowed except what its rules block, and the blocks reach the programs it starts.
- A rule that the machine would silently ignore is refused.
- Vendor files and administrator text stay as they were. Uninstalling Palladium keeps every AppArmor rule in force.
- Palladium shows commands for AppArmor setup. The firewall's explicit enable and disable actions control its own service.
- What was blocked can hold private paths. It stays on the device, and no AI tool gets it unless the person sends a question that names one action.
- Palladium works alone. No part of it may need ZTNET, Headquarter or Proton Pack, and those three must not come to need Palladium. Optional ZTNET and Headquarter access uses explicitly enabled grants. The device remains authoritative. Remote reads and edits require a live connection. Headquarter may cache live responses temporarily, with an administrator-configurable lifetime and no durable firewall database. Cached Activity can include retained device history where the device grant allows it.
- An app without a firewall rule is allowed. Version 2 applies Block Everything and the site modes to private and public destinations alike on supported paths. Existing deployments use version 1 until they preview and confirm an upgrade on an adapter with version 2 support. Linux blocks survive a daemon crash. On Android, protection while the service is down requires Always-on VPN with Block Connections Without VPN. [Firewall decision record](adr/001-firewall.md)
- The firewall needs no separate package. No firewall service runs until the firewall is turned on, and removing Palladium leaves no firewall service, table or filter behind.
- The firewall logs allowed and blocked connections on the device only, also when ZTNET shows them. The person chooses how long to keep them, 7 days by default, with a size limit and separate room for allowed and blocked entries. The log is SQLite with the service as its only writer ([#104](https://github.com/atb00ker/palladium/issues/104)), never reaches the system log, the assistant or MCP, and never costs an app its internet.

## Platforms and Constraints

- Linux desktop first. AppArmor features depend on the [distribution and kernel](coverage.md#distributions). The firewall pages must stay usable without AppArmor, as on Fedora.
- Android 10 or later for the firewall. Windows 11 x64 supports the firewall with current Windows-specific destination handling.
- Linux packages are `.deb`, `.rpm`, AppImage and Flatpak, with a separate helper for the last two. The Linux firewall ships in the native `.deb` and `.rpm` and the headless helper packages. Windows uses an unsigned installer.
- Local administration works offline. The optional assistant contacts the configured provider only when used. Optional remote access is administrator-enabled on the device and has no hosted control plane.
- The license is MIT. The firewall code from ZTNET becomes MIT too, commercial use included, and may be copied here ([#102](https://github.com/atb00ker/palladium/issues/102)).

## Container and headless goals

Apply explicit device policy to eligible rootful and rootless Docker and Podman workloads from outside the container. Keep inventory, saved rules and verified enforcement distinct. A restrictive rule is useful only when the device can bind it to the correct live workload. The standalone optional web service offers local administration when a monitor is impractical. Available distribution and production coverage are covered in [the feature specification](FEATURE.md).

## Not Doing

- AppArmor on Android, which has nothing like it for apps.
- A firewall on macOS.
- Changing the sandbox of Snap and Flatpak apps.
- Letting an AI apply changes or read the system log.
- Downloading block lists in the firewall.
- Reading firewall rules from ZTNET's file.

## Later

- An editor for the source text of handwritten profiles and abstractions ([#96](https://github.com/atb00ker/palladium/issues/96)).
- Graphical editing of more handwritten AppArmor statements ([#95](https://github.com/atb00ker/palladium/issues/95)).
- A first published release ([#14](https://github.com/atb00ker/palladium/issues/14)).

## Assumptions

These are inferred, not stated by the owner.

- The interface is English only.
- "Comprehensive" means the kinds of rule in the [coverage matrix](coverage.md), with its listed gaps.

## Words

| Term | Meaning |
| --- | --- |
| Profile | The AppArmor rules of one program |
| Rule set | Rules written once and followed by many apps |
| Added app | A program that Palladium gave a profile |
| Watch Only | Nothing is blocked, and what would be is shown |
| Proposal | A change from an AI that waits for a person |
| Helper | The small program that applies a change as root |
| Firewall rule | One app's network access mode and sites |

## What to Validate

1. A person adds a photo viewer with Default Rules and no internet, sees it fail to open a file, allows exactly that from Blocked Actions and undoes it.
2. A person asks the assistant to keep an app off the internet, reads the proposal and applies it with the administrator password.
3. A person installs Palladium and finds the firewall service inactive. They turn the firewall on, limit one app to a site, restart the machine and remove Palladium again.
4. A phone owner blocks one app on mobile data and limits another without ZTNET installed.
5. A Windows user installs one app, blocks one program and limits another to a site without ZTNET installed using Windows-supported destination modes.
