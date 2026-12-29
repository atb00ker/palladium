# The Linux Firewall

The firewall works with the Linux desktop application and the command line.
It needs systemd, unified cgroup v2, nftables and kernel 5.13 or later. Whether
AppArmor is installed does not affect firewall enforcement.

## Turn the Firewall On

A fresh installation leaves the service stopped. An administrator can start
it now and enable it for boot with:

```sh
sudo palladium-firewalld enable
```

The service loads saved rules and exposes its control socket to root and the
`palladium` group. An administrator can add a local user to that group. The
group grants access to device-wide firewall rules and activity. Sign out and
back in after adding a user. An administrator can stop the service with
`sudo palladium-firewalld disable`. Disabling preserves saved rules. Existing
blocks stay in the kernel when the service crashes. Removal clears
Palladium's own table.

## Rules and Backups

An application can allow internet access, block it, allow only listed sites,
or block only listed sites. A site list accepts CIDRs and domain names,
including their subdomains. A rule uses a
desktop application ID or the full path of a program. Terminal programs can
use their own scope with `palladium-firewalld run <app> -- <command>`.

The current Linux service uses version 1. Loopback, DNS, DHCP, local LAN,
private-network routes and system services have exemptions under these rules.
AppArmor's **No Internet** permission also covers IPv4 and IPv6 loopback and
LAN sockets. With a Tailscale exit node active, **Skip Exit
Node** sends the application's internet connections over the ordinary
gateway once its application scope is identified. Private-network routes
stay available. Physical exit-node verification is tracked in
[#110](https://github.com/atb00ker/palladium/issues/110).

Use `palladium-firewalld status` for current enforcement and confirmation
status, `palladium-firewalld export > firewall.json` for a rules-only backup,
and `palladium-firewalld import firewall.json` to replace the current rules.
Changes from outside a local session roll back after 60 seconds unless an
authorized user runs `palladium-firewalld confirm`.

## Version 2 Destination Rules

Version 2 applies the four modes to private, link-local, VPN and public
destinations on IPv4 and IPv6. Allow Everything permits all destinations.
Block Everything denies all destinations. Only These Sites permits listed
destinations, and Everything Except These Sites denies listed destinations.
An explicit address, CIDR or visible peer name can cover a local service as
well as a public one. DNS uses the same rules as other application traffic.
An app without a rule is allowed. Turning off the firewall keeps saved rules
and lets applications connect.

Before upgrading, keep a backup and review the preview for each restrictive
rule. For example, an app limited to a public site may use a private DNS
resolver today. Add that resolver's address to the app's Only These Sites
list if the app still needs it. Add individual addresses, narrow ranges or
names of other needed peers, then confirm the edited policy. Use the original
backup to restore version 1. Keep a local recovery session available during
remote changes, which remain subject to timed confirmation.

Loopback and other host-local paths depend on each platform's ability to see
and identify the connection. Android's VPN sees traffic routed into its
tunnel, so a connection that stays on the device may be outside its reach.
Inspect platform support before activating a version 2 policy. The shared
policy is available for adapter integration. Activation is tracked for
[Linux #134](https://github.com/atb00ker/palladium/issues/134),
[Android #132](https://github.com/atb00ker/palladium/issues/132) and
[Windows #133](https://github.com/atb00ker/palladium/issues/133).

## Site Rules and Activity

Only These Sites permits listed addresses and visible TLS names.
Everything Except These Sites blocks listed addresses and visible TLS names.
An address or CIDR entry applies to every connection to that address. A DNS
answer never makes the address match a domain entry.

Palladium reads the visible name in the first TCP TLS ClientHello, including
when it spans several packets. Inspection can buffer up to 8 KiB and waits
up to two seconds for a partial ClientHello. TCP may start its handshake
before the name is available. The firewall uses the name offered by the
client during that handshake. Requests that reuse the connection share its
decision while the policy is unchanged.

QUIC, other protocols, ECH offers including GREASE, and incomplete
ClientHellos can have an unknown name. Only These Sites denies unknown
names unless the address is listed. Everything Except These Sites allows
unknown names unless the address is listed. Separate hosts can therefore
share the decision of an explicit address rule. Palladium leaves DNS, TLS
and ECH settings and protocol bytes intact. Encrypted resolver connections
follow the same site and address rules as other internet connections.

Activity shows allowed connections, blocked attempts and recent network,
VPN and firewall changes. The service folds repeats and keeps seven days
of history by default. Allowed connections have a separate entry limit
from blocked attempts. Activity stays on the device in a root-only SQLite
database, outside rules backups, the system journal, the Assistant and MCP.
The service reports when it sets aside a damaged Activity database and
starts a new one.

Use `palladium-firewalld activity --blocked` to show blocked attempts,
`palladium-firewalld activity-settings 7 off` to stop recording allowed
connections, and `palladium-firewalld activity-clear` to clear the history.
Retention accepts 1 to 30 days.
