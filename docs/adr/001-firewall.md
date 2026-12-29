# ADR 001: Per-Application Firewall

## Status

Accepted in [#101](https://github.com/atb00ker/palladium/issues/101). Linux and Android are the original implementation targets. The Windows [service](https://github.com/atb00ker/palladium/issues/112) and [installer](https://github.com/atb00ker/palladium/issues/113) land separately.

[#130](https://github.com/atb00ker/palladium/issues/130) supersedes the blanket private-network exemption for the version 2 policy. Existing adapters use version 1 until their platform adoption work is verified.

## Product Boundary

Palladium is one application with one native installation per platform. The firewall works alone on Linux and Android. Linux can also manage AppArmor on systems that support it. Palladium works without an account and independently of ZTNET, Headquarter and Proton Pack.

ZTNET can use the Palladium service as a client on Linux. An optional ZTNET Android build can reuse a pinned Palladium engine and its firewall screens inside ZTNET's own VPN service. Move the ZTNET Linux and Android integrations only after the standalone Palladium components pass their own acceptance checks. The public integration work is tracked in [ZTNET #130](https://github.com/host39/ztnet/issues/130), [#131](https://github.com/host39/ztnet/issues/131) and [#132](https://github.com/host39/ztnet/issues/132).

Use the owner-approved MIT grant for the firewall code moved from [ZTNET at d3b6858](https://github.com/host39/ztnet/tree/d3b6858888ca). Record source attribution and keep third-party notices and licenses intact.

## Rules and Enforcement

- Version 2 applies Allow Everything, Only These Sites, Everything Except These Sites and Block Everything to all attributable workload traffic. The same decisions cover IPv4 and IPv6 private, link-local, VPN and public destinations, including connections to DNS resolvers. Site rules match explicit addresses, CIDRs and peer names observed on that flow, including subdomains. An unknown peer name can match only an explicit address or CIDR. Wi-Fi and mobile data restrictions take precedence where the adapter knows the medium. Route classification and Skip Exit Node control routing independently of destination matching. Rust and Go use the same [contract and fixtures](../../spec/firewall/README.md).
- An unmatched workload is allowed after the adapter establishes its identity and finds no applicable rule. An explicitly disabled firewall allows traffic. Unresolved attribution retains the adapter's safe handling for restrictive policies.
- An adapter can preserve individually verified essential host maintenance and service control, such as DHCP or IPv6 neighbor discovery from the host network stack. It must distinguish that traffic from application data. A resolver, system-user identity or VPN route alone gives no exemption in version 2. Loopback and other host-local traffic require a capture point that can see and attribute them.
- An unversioned document uses version 1, which retains the exemptions inherited from [ZTNET ADR 003](https://github.com/host39/ztnet/blob/d3b6858888ca/docs/adr/003-firewall-enforcement.md). Upgrading to version 2 requires a preview of the old and proposed decisions, including new blocks on private services and application DNS. Retain the original document, let the administrator add explicit entries for desired access, and require confirmation before activation. Preserve the active confirmed policy on invalid, unsupported or unconfirmed changes and keep local recovery available.
- On Linux, an explicit enable action starts the privileged service and enables restoration at boot. It owns only its own nftables table. A crash leaves active blocks in the kernel. With restrictive rules in force, defer unknown applications until they can be classified. Keep the last confirmed policy after invalid changes. An explicit disable clears the table, stops the service and keeps saved rules. Uninstall clears Palladium's firewall table. The user window stays unprivileged and communicates through the host bridge. Local control uses peer credentials and limits membership. Remote mutations require confirmation within 60 seconds or roll back.
- On Android, the user grants consent to the local VPN service. The Android VPN slot is exclusive. Always-on with Block Connections Without VPN is required for protection while the service is down. The UI shows whether filtering is active, whether lockdown is enabled and when the VPN slot was lost.
- On Windows, the SCM service owns a separate Windows Filtering Platform provider and sublayer. It saves confirmed rules under its private ProgramData directory. Static blocks and address allowances stay in the kernel after the service stops. DNS grants and detected local-route exceptions use a dynamic session and disappear when it closes. Windows uses an executable path or an application package family name. The service rejects Everything Except These Sites, interface-specific rules and Skip Exit Node.
- The Windows service exposes one local named pipe. It applies changes made from the active console immediately. Other eligible callers have 60 seconds to confirm a staged change from the same logon session. The active console can also confirm the change. The confirmed policy stays active while a change waits and across a service restart. Cleanup after service shutdown removes only Palladium's filters, sublayer and provider.
- A Windows executable rule targets its exact path on a local volume. The service derives the WFP identity without opening that path as LocalSystem. If an upgrade moves an application to a new executable path, update its rule. A package family rule can cover versions that retain the same family identity.

## Standalone Web Access

The optional Linux web service is a separate, unprivileged adapter. The
local service owns firewall policy and native sessions. Web readers receive
only their daemon-enforced scope. State changes use remote trials even
over a loopback connection. Web access begins with a local activation
command and can be disabled persistently without stopping the firewall.
The local CLI remains the recovery path. See the [headless guide](../firewall-web.md).

## Activity

Allowed connections, blocked attempts and network or rule changes are stored only on the device. Provide filters, Blocked Only, a clear action and adjustable retention with seven days as the default. Keep the rules separate from the log. Storage failure leaves enforcement independent and is visible in Activity. Exclude these records from the system journal, assistant, MCP, rules exports and off-device backups. Authorized clients can view retained records on demand through opt-in access. Any off-device copy is a volatile view tied to the live session and permissions. Discard it on logout, disconnect or access loss. The managed device owns the only durable Activity store.

On Windows, connection Activity contains events that Windows Filtering Platform attributes to Palladium. Allowed events depend on the Windows event configuration and have partial coverage. Palladium reports availability without changing Windows audit settings.
