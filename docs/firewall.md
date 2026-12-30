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

For a helper-only installation and separate firewall and web startup
checks, use the [headless guide](firewall-web.md).

## Rules and Backups

An application can allow internet access, block it, allow only listed sites,
or block only listed sites. A site list accepts CIDRs and domain names,
including their subdomains. A rule uses a
desktop application ID or the full path of a program. Terminal programs can
use their own scope with `palladium-firewalld run <app> -- <command>`.

Linux keeps existing policies on version 1 until you change the network scope. Loopback, DNS, DHCP, local LAN,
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
The export preserves the saved network scope. Import a version 2 backup through the [versioned CLI](firewall-local-api.md#cli-parity) so you can preview and confirm it. Changes from outside a local session roll back after 60 seconds unless an authorized user confirms the pending change.

## Version 2 Destination Rules

Version 2 applies the four modes to private, link-local, VPN and public
destinations on IPv4 and IPv6. Allow Everything permits all destinations.
Block Everything denies all destinations. Only These Sites permits listed
destinations, and Everything Except These Sites denies listed destinations.
An explicit address, CIDR or visible peer name can cover a local service as
well as a public one. DNS uses the same rules as other application traffic.
An app without a rule is allowed. Turning off the firewall keeps saved rules
and lets applications connect.

In the Linux **Firewall** page, open **Change Network Scope** to review how
your rules will apply to private destinations. An app limited to a public
site may use a private DNS resolver today. Add the resolver's address if
that access should continue. Palladium tries the new scope for up to 60
seconds. Check the connections you need and select **Keep Scope**. Choosing
**Restore Previous Scope** or letting the trial expire restores access under
the previously confirmed policy. Use the same control to return to the
legacy exemptions.

For headless use, send the same operations through the [versioned CLI](firewall-local-api.md#cli-parity).
Open a session, read the current rules revision, and export the rules-only
backup. Set its nested `policy.version` to `2`, then send `validate_replace`
and `replace` using the reviewed rules revision. Use the same session token
to send `confirm` or `rollback` with the pending revision. A versioned backup
with policy version 1 can restore legacy semantics. The service retains the
last confirmed policy if it stops during a trial.

### Management and network maintenance

Version 2 applies workload rules to DNS and loopback. It permits kernel
IPv6 neighbor discovery and multicast membership needed to deliver allowed
IPv6 traffic. If your host relies on SSH or DHCP, you can reserve the
necessary service traffic explicitly before activating the new scope.
Create `/etc/palladium/firewall-host-control.json` as root. Use your actual
system service names and ports.

```json
{
  "management": [{ "service": "sshd.service", "port": 22 }],
  "dhcp": ["systemd-networkd.service"]
}
```

Restart `palladium-firewalld` after saving the file and test usage from a
local recovery session. SSH allowances cover replies from the configured
listener in the named service, including its initial handshake. The
listener must belong to that cgroup. A socket held by another service or by
systemd itself does not qualify. DHCP allowances cover the assigned client
and server port pairs in the configured cgroup. The service refreshes
these allowances when the cgroups appear or change. Keep a working console
session when testing remote access.

To reproduce an unconfirmed trial in a disposable Debian QEMU guest with
Palladium and OpenSSH installed, run the SSH recovery fixture as root.
It uses private network and PID namespaces. The fixture checks that a
trial interrupts an authenticated SSH session, blocks a new handshake,
and restores access to the same endpoint after the rollback deadline.

```sh
sudo python3 scripts/tests/firewall-headless-ssh.py --disposable-guest /usr/bin/palladium-firewalld
```

Android applies rules to traffic captured by its VPN. Connections that stay
outside the VPN can fall outside Android enforcement. Windows activation
is tracked in [#133](https://github.com/atb00ker/palladium/issues/133).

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
