# Idea

## The Idea

Palladium is a comprehensive, good looking permission manager for a Linux desktop. A person decides what each app may touch (files, the internet and the rest of the system) without learning AppArmor words, and Palladium writes and loads the rules. The decided next direction adds the per-app network firewall that is in [ZTNET](https://github.com/host39/ztnet) today, on Linux and in a new Android app, so that an app's internet rule and its other permissions are set in one place. [How it is built](ARCHITECTURE.md) is a separate page.

## Who Uses It

| Role | May Do |
| --- | --- |
| Person at the desktop, as a normal user | Read apps, rules and blocked actions, draft changes, review and apply proposals |
| Administrator, by password prompt | Authorize every AppArmor change. It counts for every user of the machine |
| AI app over MCP, or the built-in assistant | Read apps and rules and propose changes. Never apply one |
| Phone owner (planned) | Set firewall rules for each app without root |

## What It Does

The abilities up to 12 work today unless an open issue is named beside them. The [README](../README.md) shows them in use.

Abilities 13 and later belong to the firewall and are planned.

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
15. Activity must also show what each app reached and what changed on the network, with filters and a Clear button, if logging allowed connections is approved ([#104](https://github.com/atb00ker/palladium/issues/104), [#108](https://github.com/atb00ker/palladium/issues/108)).
16. Site rules must hold for two sites on one address and for browsers with their own DNS, and gain Everything Except These Sites ([#105](https://github.com/atb00ker/palladium/issues/105), [#109](https://github.com/atb00ker/palladium/issues/109)).
17. An Android app must set rules for each app, including Wi-Fi and mobile data, and say when another VPN app took over ([#107](https://github.com/atb00ker/palladium/issues/107)).
18. Rules must be exported and imported for backups ([#102](https://github.com/atb00ker/palladium/issues/102), [#107](https://github.com/atb00ker/palladium/issues/107)).

## Rules

- Only a person in the window applies a change that an AI proposed, and an AI cannot confirm a High Impact rule.
- The desktop never runs as root. The AppArmor part runs no background root service, and every AppArmor change needs an administrator password.
- An app that Palladium adds starts with everything allowed except what its rules block, and the blocks reach the programs it starts.
- A rule that the machine would silently ignore is refused.
- Vendor files and administrator text stay as they were. Uninstalling Palladium keeps every AppArmor rule in force.
- Boot and service settings are never changed for the person. Palladium shows the command.
- What was blocked can hold private paths. It stays on the device, and no AI tool gets it unless the person sends a question that names one action.
- Palladium works alone. No part of it may need ZTNET, Headquarter or Proton Pack, and those three must not come to need Palladium. ZTNET only adds another place to change the same firewall rules.
- The firewall takes over ZTNET's [rule model, always open traffic and failure behavior](https://github.com/host39/ztnet/blob/d3b6858888ca/docs/adr/003-firewall-enforcement.md) ([#101](https://github.com/atb00ker/palladium/issues/101)). An app without a firewall rule is allowed, Block Everything leaves the local and private network open, and blocking stays on when the Linux service stops.
- Removing the Linux firewall package leaves no firewall table behind, and installing only the AppArmor package adds no service.
- A firewall log never costs an app its internet. Its planned limit is 7 days, with separate limits for allowed and blocked entries, and it never reaches the system log, the assistant or MCP.

## Platforms and Constraints

- Linux desktop first. AppArmor features depend on the [distribution and kernel](coverage.md#distributions). The firewall pages must stay usable without AppArmor, as on Fedora.
- Android 10 or later second, for the firewall only (planned).
- Packages are `.deb`, `.rpm`, AppImage and Flatpak, with a separate helper for the last two.
- It works offline. The only network use is the assistant, after the person set a provider up. No account or server of ours exists.
- The license is MIT.

## Not Doing

- AppArmor on Android, which has nothing like it for apps.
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
- Windows and macOS are not planned for Palladium.
- "Comprehensive" means the kinds of rule in the [coverage matrix](coverage.md), with its listed gaps.

## Open Questions

[#101](https://github.com/atb00ker/palladium/issues/101) asks the owner these, and proposes yes to each. They block the firewall work.

1. May the optional firewall package run a background service? This reverses the earlier goal of no background service.
2. May the firewall code, which ZTNET publishes under PolyForm Noncommercial, become MIT here? Publishing it cannot be taken back.
3. Do AppArmor and the firewall share one repository and one window, with two separate installs?
4. May the firewall log allowed connections on the device itself and send them nowhere?

## Words

| Term | Meaning |
| --- | --- |
| Profile | The AppArmor rules of one program |
| Rule set | Rules written once and followed by many apps |
| Added app | A program that Palladium gave a profile |
| Watch Only | Nothing is blocked, and what would be is shown |
| Proposal | A change from an AI that waits for a person |
| Helper | The small program that applies a change as root |
| Firewall rule | One app's internet mode and sites |

## What to Validate

1. A person adds a photo viewer with Default Rules and no internet, sees it fail to open a file, allows exactly that from Blocked Actions and undoes it.
2. A person asks the assistant to keep an app off the internet, reads the proposal and applies it with the administrator password.
3. A person installs only the AppArmor package and finds no new service. They add the firewall package, limit one app to a site, restart the machine and remove the package again (planned).
4. A phone owner blocks one app on mobile data and limits another without ZTNET installed (planned).
