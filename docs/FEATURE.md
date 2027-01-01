# Features

## Scope and Shared Rules

Palladium is a local permission manager. Linux provides AppArmor editing and an independent firewall. Android 10 and later provides local firewall control with Android VPN consent. The Windows 11 x64 application includes a firewall window and service; its destination-policy differences are below. Components and rules can work without ZTNET, Headquarter, Proton Pack or an AI provider. There is no macOS firewall.

The Linux desktop runs as the person signed in. Applying AppArmor rules needs an administrator through polkit and affects every user of the machine. Linux firewall settings likewise apply device-wide and use separate local administrative or scoped grants. Uninstall preserves AppArmor rules and removes Palladium-owned firewall enforcement objects. Practice uses examples and applies no host changes.

## Feature Index

| ID | Outcome | Status |
| --- | --- | --- |
| [F-001](#f-001-discover-system-apps-and-user-apps) | Discover system apps and user apps | Supported |
| [F-002](#f-002-give-a-selected-program-a-managed-profile) | Give a selected program a managed profile | Supported |
| [F-003](#f-003-draft-permissions-with-explanations) | Draft permissions with explanations | Supported |
| [F-004](#f-004-review-and-authorize-a-precise-profile-edit) | Review and authorize a precise profile edit | Supported |
| [F-005](#f-005-preserve-vendor-and-handwritten-policy) | Preserve vendor and handwritten policy | Supported |
| [F-006](#f-006-reuse-rules-and-maintain-defaults) | Reuse rules and maintain defaults | Supported |
| [F-007](#f-007-change-enforcement-mode-and-recover-from-denials) | Change enforcement mode and recover from denials | Supported |
| [F-008](#f-008-use-practice-mode-and-diagnose-machine-readiness) | Use Practice Mode and diagnose machine readiness | Supported |
| [F-009](#f-009-script-apparmor-operations-through-the-same-permission-checks) | Script AppArmor operations through the same permission checks | Supported |
| [F-010](#f-010-edit-additional-handwritten-source-safely) | Edit additional handwritten source safely | Required |
| [F-011](#f-011-report-accurate-guarantees-for-file-and-d-bus-protection) | Report accurate guarantees for file and D-Bus protection | Required |
| [F-012](#f-012-enable-or-disable-the-local-firewall) | Enable or disable the local firewall | Supported |
| [F-013](#f-013-apply-application-destination-rules) | Apply application destination rules | Supported |
| [F-014](#f-014-trial-a-new-scope-or-remote-rule-with-rollback) | Trial a new scope or remote rule with rollback | Supported |
| [F-015](#f-015-export-or-replace-rules-without-activity) | Export or replace rules without Activity | Supported |
| [F-016](#f-016-view-and-retain-local-firewall-activity) | View and retain local firewall Activity | Supported |
| [F-017](#f-017-read-and-edit-through-scoped-linux-interfaces) | Read and edit through scoped Linux interfaces | Supported |
| [F-018](#f-018-provide-consistent-scoped-recovery-and-trial-behavior) | Provide consistent scoped recovery and trial behavior | Required |
| [F-019](#f-019-discover-container-inventory-and-show-coverage-honestly) | Discover container inventory and show coverage honestly | Supported |
| [F-020](#f-020-save-and-migrate-eligible-workload-or-image-rules) | Save and migrate eligible workload or image rules | Supported |
| [F-021](#f-021-enforce-supported-container-egress-policies-across-lifecycle-changes) | Enforce supported container egress policies across lifecycle changes | Required |
| [F-022](#f-022-run-the-optional-headless-web-interface) | Run the optional headless web interface | Supported |
| [F-023](#f-023-browse-or-manage-policy-by-web-role) | Browse or manage policy by web role | Supported |
| [F-024](#f-024-deliver-complete-container-controls-and-headless-recovery-coverage) | Deliver complete container controls and headless recovery coverage | Required |
| [F-025](#f-025-activate-android-protection-and-report-vpn-interruption) | Activate Android protection and report VPN interruption | Supported |
| [F-026](#f-026-set-app-and-network-specific-android-rules) | Set app and network-specific Android rules | Supported |
| [F-027](#f-027-inspect-android-activity-and-adjust-retention) | Inspect Android Activity and adjust retention | Supported |
| [F-028](#f-028-install-and-use-the-independent-windows-firewall) | Install and use the independent Windows firewall | Supported |
| [F-029](#f-029-offer-windows-version-2-destination-coverage) | Offer Windows version 2 destination coverage | Required |
| [F-030](#f-030-configure-a-personal-assistant-provider) | Configure a personal assistant provider | Supported |
| [F-031](#f-031-propose-apparmor-changes-through-the-assistant-or-mcp) | Propose AppArmor changes through the assistant or MCP | Supported |

## Linux AppArmor

### F-001 Discover system apps and user apps

**Supported**. List existing profiles, newly installed apps without rules and the program behind a managed profile. Filter user- and system-origin programs. Debian-family classification uses package records; other environments use program provenance by location. An app arriving after installation appears eligible for review with no automatically imposed rule. Preserve visibility of vendor and administrator profiles.

### F-002 Give a selected program a managed profile

**Supported**. Add a listed app or a literal executable path. The CLI allows up to 50 per request and refuses protected targets such as shells, sign-in/session tools and Palladium itself. Start from applicable default rule sets and otherwise allow activity until restricted; inherited restrictions apply to child processes. Remove profiles created by Palladium with an authorized change and leave pre-existing vendor profiles intact.

### F-003 Draft permissions with explanations

**Supported**. Form controls describe file, directory, immediate-child and recursive folder permissions, optional owner matching, program execution, IPv4/IPv6 socket family and type, abstract Unix socket grants, D-Bus, signals, process inspection, capabilities, mount/bind/unmount, user namespaces, io_uring, resource limits and shared abstractions. File selections distinguish read, read-only, write and block; process execution accepts inherit, transition to another profile, unconfined and block. Resource limits use seconds for CPU, bytes for sizes or counts as appropriate. The lesson beside each permission explains the effect. Literal input rejects inappropriate markup or wildcard expressions. Rules unsupported by the running kernel, parser or effective ABI cannot apply.

### F-004 Review and authorize a precise profile edit

**Supported**. Show added and removed rules, readable effects and profile revision. Check compiles with the installed parser and changes no loaded rules. Apply with the matching revision and administrator authorization. Independently confirm a new High Impact grant such as unconfined execution, broad capabilities, dangerous mounts, namespaces, process control or a shared rule set containing one. Changed revisions, parser rejection and declined authorization preserve current policy. An existing deny or OS restriction may still override a new allow.

### F-005 Preserve vendor and handwritten policy

**Supported**. Use the designated local include for standard profiles, and a supported profile-specific local include or shared abstraction for eligible handwritten configurations. Show source and unfamiliar constructs for review, preserve administrator text, vendor profiles, hats and child profiles, and identify which other profiles use shared rules. Show unsupported constructs as unavailable and refuse a request that cannot target the correct profile. AppArmor rules remain effective after Palladium is uninstalled; remove the applicable managed change first if you intend to stop its effect.

### F-006 Reuse rules and maintain defaults

**Supported**. Create, edit or remove named rule sets and mark which apply when adding an app. Include suggestions for protecting saved keys/passwords, No Internet and Protected Documents. One edited rule set affects every app that follows it, so list those apps during review and validate revisions. Refuse nested sets and removal while referenced. Adding two apps with one default then changing that default rule set updates each follower.

### F-007 Change enforcement mode and recover from denials

**Supported**. Limits On enforces the profile, Watch Only records what would be denied and Off retains the rules without applying them. Require High Impact approval for reducing enforcement. Read permitted AppArmor journal entries for the last day, with plain-language action, affected app, and restart guidance. Missing or incomplete journal access shows the issue. Allow from a specific recorded action produces a reviewable change; Undo generates its reverse. Palladium does not copy the system journal to a second store.

### F-008 Use Practice Mode and diagnose machine readiness

**Supported**. Practice Mode uses examples, supports rule drafting, review and sample application, and drops the practice state on exit. This Machine identifies missing kernel support, securityfs, parser or helper compatibility, permissions and applicable setup commands. AppImage and Flatpak can practice without host privileges; live edits require the matching installed host helper. Flatpak host access is restricted to the host bridge. Fedora with SELinux alone remains usable for Practice and independently eligible firewall capabilities.

### F-009 Script AppArmor operations through the same permission checks

**Supported**. `palladiumctl` provides list, show, features, review, check, apply, apps, sets, activity, setup, change and MCP. Read structured output and supply revisioned JSON when replacing rules or editing a set; omitted rules in a replacement are removed. Include revisions of referenced sets. Apply/change authorize as needed; review/check do not load. A refused operation writes the reason to stderr and exits 1.

### F-010 Edit additional handwritten source safely

**Required**. Provide reviewed edits for additional handwritten statements and source in eligible profiles or abstractions, preserving unrelated text and compiling before any privileged change. Show the exact profile and how shared usage changes. Failed validation or stale source cannot replace the live profile.

### F-011 Report accurate guarantees for file and D-Bus protection

**Required**. On supported configurations, enforce the declared file restriction or clearly mark the coverage limitation before confirmation. For D-Bus show when name-based matching cannot establish the requested denial and offer only verified alternatives. An unavailable guarantee must never be labeled effective. Current rule generation and enforcement verification vary by kernel, parser, ABI and bus configuration.

## Linux Firewall and Policy

### F-012 Enable or disable the local firewall

**Supported** on eligible Linux systems with systemd, unified cgroup v2, nftables and kernel 5.13 or later. Fresh install leaves the firewall off. Administrator enable starts enforcement and enables it at boot. Disable stops enforcement and keeps saved policy. Existing kernel blocks survive daemon crash. Reinstall or update preserves saved rules and uninstall clears Palladium-owned filters. Root and members of the `palladium` group can manage device-wide rules and Activity after permissions are refreshed.

### F-013 Apply application destination rules

**Supported**. Identify an app by desktop application ID or executable path. The modes are Allow Everything, Block Everything, Only These Sites and Everything Except These Sites. Accept valid domains including subdomains, IP addresses and CIDRs, validating input against the mode. No rule permits access. Version 1 retains essential local/private exceptions; version 2 includes private, VPN, link-local, public and app DNS paths on supported IPv4/IPv6. A domain match requires a visible connection name; a DNS answer by itself never authorizes a shared address. QUIC, non-TLS, hidden or incomplete names are unknown. The app can wait up to two seconds or 8 KiB for a partial TCP TLS handshake. Terminal children normally follow the terminal rule; palladium-firewalld run uses the explicitly selected program scope. Separate AppArmor network rules can still restrict the app. Skip Exit Node maintains private routing while eligible internet traffic follows the ordinary gateway. Physical exit-node verification remains open.

| Connection in the selected coverage | Only These Sites | Everything Except These Sites |
| --- | --- | --- |
| Explicit IP or CIDR matches | Allow | Block |
| Known visible site matches, address unlisted | Allow | Block |
| Unknown name or nonmatching site, address unlisted | Block | Allow |

Test two sites sharing one IP. A visible hostname-only rule distinguishes their names, while an explicit IP entry applies to both.

### F-014 Trial a new scope or remote rule with rollback

**Supported**. Preview changing between legacy and version 2 destination coverage. Show pending and effective policy and trial deadline. Confirm or roll back the exact pending revision before the deadline, up to 60 seconds. A caller using versioned sessions must confirm through the authorized session that requested the change. Expiry or service restart without recoverable authorization restores last confirmed policy. Conflicting writes wait or fail. Headless administrators can reserve necessary management and DHCP service traffic by explicit root configuration and use the console for recovery.

### F-015 Export or replace rules without Activity

**Supported**. Export last confirmed rules and the saved policy version; Activity, sign-ins, live bindings and pending trials are absent. Versioned imports preview the proposed policy against the latest revision and reject unsupported types, implicit rule loss, stale bindings or inadequate permission. A complete versioned backup can keep eligible application, workload and image rules. A migration between policy versions requires confirmation even when local. An explicit empty image set clears image rules if authorized.

### F-016 View and retain local firewall Activity

**Supported**. Show allowed connections, blocked attempts and network, VPN or policy changes, grouping repeated entries. Filter by supported fields, check timestamps, or search app and permitted destination details. Retention accepts 1–30 days, default seven. Hold at most 2,000 allowed entries, 1,000 blocked entries and 256 changes. If the Activity database is damaged, set it aside, start a new history and report that earlier records may be missing. Disable recording of allowed connections or explicitly clear history while filtering still runs. Activity is device-local and omitted from rules exports, system logs and AI tools.

### F-017 Read and edit through scoped Linux interfaces

**Supported**. Root or the Palladium group has full local access. A root-owned grants file can authorize individual UIDs for status, policy, destinations, Activity or management. The Unix peer identity is authoritative. Version 2 uses one newline-terminated JSON request/response of at most 1 MiB per line. Negotiate available operations. Redacted responses omit destination details and avoid matching them in search. Policy export requires complete reads. Sessions expire after an hour and do not survive service restart. Activity cursor pages expire after 60 seconds while older retained records remain available through a new read. Explicitly confirm clearing against the current Activity generation. An unauthorized or unknown write never falls back or retransmits automatically.

### F-018 Provide consistent scoped recovery and trial behavior

**Required**. Scoped status needs the useful CLI recovery diagnostics without widening access. Every remote service session must enforce the appropriate trial for an eligible policy change, with expiry and authoritative rollback. Verify a remote session cannot claim local-console privileges or confirm through an unrelated session. Track any still-uncovered paths beyond F-014 and F-017.

## Container Policy and Headless Web

### F-019 Discover container inventory and show coverage honestly

**Supported** when an authorized Linux inventory service monitors configured Docker and Podman runtimes. Expose device-local ID, runtime, owner, name and live incarnation separately. Separate inventory unavailable, workload stopped, saved, pending and effective states. Duplicate names must never select the wrong workload. Reject stale references after a break in inventory or a changed incarnation. Saved rules can remain visible when runtime status is unavailable.

### F-020 Save and migrate eligible workload or image rules

**Supported** with restricted coverage. A verified live workload can save Allow Everything; a valid restrictive per-container request reports unavailable activation and leaves confirmed policy unchanged on unsupported paths. A saved rule for a stopped workload can be removed when the runtime verifies that state; unreachable inventory cannot verify removal. Save confirmed image policy by canonical repository; tags, digests and workload display names do not create separate image rule identities. The migration preview groups agreeing workload rules by repository, shows conflicts and unmapped targets, and does not mutate rules. Saved image policy alone does not claim active protection. Image editing through web requires removal or migration of legacy per-workload rules.

### F-021 Enforce supported container egress policies across lifecycle changes

**Required** for shipping rootful and rootless Docker and Podman management. A restricted workload launches only with a verified current binding and effective policy, or the product reports protection unavailable and follows the approved admission rule. Confirm separate containers and owners retain separate policies through start, restart, recreation, service restart and recovery. Expose supported destination modes, exact coverage and authoritative Activity attribution. Disposable guest results and experimental admission paths are evidence for selected configurations, with packaged production acceptance still open.

### F-022 Run the optional headless web interface

**Supported** with the Linux package or helper. Fresh installs leave both services off. An administrator enables the firewall and web independently. Web defaults to loopback at port 24817 and can be served by a configured HTTPS proxy with a base path. The local command shows the initial administrator key, supports named reader keys and revocation, and can recover by rotating the admin key and invalidating prior sessions. Sessions expire within 30 minutes; browser mutations require same-origin credentials and CSRF checks. Disabling the web service ends sessions and their trials without turning off independent firewall enforcement.

### F-023 Browse or manage policy by web role

**Supported** for exposed operations. Readers see permitted status, redacted policy, eligible inventory and redacted retained Activity. Administrators can inspect fuller authorized data and preview and confirm supported saved policy operations. A reader cannot invoke a management write or export full rules. Pending policy is staged or applied according to reported scope; cancellation, expiry or loss of session rolls it back as applicable. Verify coverage separately from saved rule data.

### F-024 Deliver complete container controls and headless recovery coverage

**Required**. Extend desktop and web operations through the scoped interfaces for validated rule management, authorized workload Activity and explicit recovery. Document currently packaged and verified runtime combinations so an administrator can distinguish “saved” from “enforced.” Verify boot, service failure, inconsistent inventory and upgrade, and require local authority for sensitive recovery. F-019 through F-023 cover the present subset.

## Android and Windows

### F-025 Activate Android protection and report VPN interruption

**Supported** on Android 10 or newer. Enable the firewall and accept Android VPN consent. Use Android VPN settings to configure Always-on VPN and Block Connections Without VPN where desired. One VPN can occupy the slot per profile. If another VPN takes it, show the lost protection state and offer Take Back VPN. An explicit force-stop requires reopening and re-enabling. A host app can embed the engine and screens in its own VPN when it supplies compatible capture and lifecycle controls.

### F-026 Set app and network-specific Android rules

**Supported**. Choose eligible apps, rule modes and Wi-Fi/mobile permissions. Version 1 limits public internet; preview the rule impact on private, link-local, VPN and DNS traffic before activating version 2, and retain the original policy for reviewed restoration. Version 2 applies to captured TCP and UDP for both IP families. Traffic outside VPN capture is outside protection. Apps sharing a UID must satisfy all applicable rules. Rules for visible names never infer a domain solely from DNS. Export active version and rules and preview a valid import before replacing the active policy.

### F-027 Inspect Android Activity and adjust retention

**Supported**. Search and filter allowed, blocked and network/rule activity, with duplicate counts. The default is 7 days, selectable 1–30 days, with maximum 2,000 allowed entries, 1,000 blocked entries and 256 changes. Changing only retention keeps relayed connections open. Changing whether allowed connections are recorded resets them. A sudden process exit can lose an unsaved batch; recovery from damaged storage is reported. Clear Activity deletes the records, and neither Android backup nor rules export includes them.

### F-028 Install and use the independent Windows firewall

**Supported** as unsigned Windows 11 x64 package artifacts where available. Installation requires administrator approval and WebView2, installs the window and service and begins with the firewall off. Update preserves saved rules and active protection; uninstall removes Palladium-owned WFP objects and service while retaining saved rules. Identify ordinary programs by exact path and packaged apps by package identity. The rules apply to all device users; if an update moves an executable, review its new path and update the rule. Remote edits need confirmation within 60 seconds or revert. Save supported allow/block/site modes and see attributed Activity, retention, clear and rules backup controls. Site names use DNS-derived addresses; separate sites on one address can share that destination match. DNS grants disappear if the service stops, while explicit address rules and blocks remain. Activity only lists events Windows can attribute. Verify confirming a live remote test before the deadline and leaving another to revert. Current rules preserve essentials such as private traffic and DNS. Verify stricter private/public destination parity separately.

### F-029 Offer Windows version 2 destination coverage

**Required**. Let an eligible Windows user preview, apply and confirm full supported destination scope including private, VPN, local and public traffic. Preserve legacy behavior until a confirmed migration. Show unimplemented coverage as unavailable. Verify rollback and device restart, including appropriate management connectivity.

## Assistant and Automation

### F-030 Configure a personal assistant provider

**Supported**. Opt in through Assistant and choose Anthropic, OpenAI, Gemini, OpenRouter, local Ollama or an OpenAI Chat Completions-compatible address. Remote endpoints require HTTPS. Discover available models with Load Models and choose one that supports tools. The key is scoped to the provider and stored in the desktop credential store when available, otherwise in memory until closing. Turning the provider off clears credentials and settings, or reports a credential-store deletion error for retry. Chats are never persisted. The provider sees sent questions and the rules and paths needed to answer. Explicitly sending a question about one blocked event shares that event only.

### F-031 Propose AppArmor changes through the assistant or MCP

**Supported**. The built-in assistant or `palladiumctl mcp` over stdio can read apps, rules, descriptions and rule sets and propose app rule edits, adding or removing an app, and creating, updating or removing a rule set. The person reviews and dismisses or authorizes the proposal, with normal High Impact review. The installed parser checks proposals; a stale proposal cannot apply. Keep up to 20 pending MCP proposals in the user's private local store and identify the self-reported proposer. AI has no apply, high-impact approval, journal reading or program-execution tool.

## Open Questions

- F-003 to F-011. Confirm which handwritten edits, distribution/kernel combinations and AppArmor rule coverage guarantees are ready for a published release. Keep the reviewed known file and D-Bus limitations visible.
- F-013, F-021 and F-024. Confirm real-device exit behavior, full enforcement and Activity coverage for independently configured runtimes, exact packaged recovery contracts, and rootful published-service controls before defaults change.
- F-018 and F-024. Determine the final scoped health diagnostics, remote confirmation parity and headless support matrix.
- F-025 to F-029. Verify real Android and Windows network behavior beyond fixture workloads, including site visibility and Android embedded/standalone differences. Windows signed distribution and stricter destination semantics remain separate decisions.
