# Standalone Firewall Web Access

Install the `palladium-helper` DEB or RPM on a headless Linux machine. It
includes the firewall daemon and CLI, the optional web service, and the
local inventory reader. The native desktop package includes the same
components. The web service runs under its own unprivileged account, and
the local firewall service owns policy, trial deadlines, rollback and
retained Activity.

Check the [Linux kernel requirements](firewall.md) and
[local access configuration](firewall-local-api.md#access-and-transport)
before enabling the services. Follow the [inventory setup](container-inventory.md)
to configure and start the rootless user runtime. If the inventory reader
cannot reach the configured socket, it reports the runtime as unavailable.

## Start Locally

A fresh installation leaves both services off. If you have a saved policy
from an earlier installation, keep console access available before enabling
the firewall. This command turns on enforcement and enables startup at boot.

```sh
sudo palladium-firewalld enable
```

The firewall daemon can run with web access disabled. Enable the optional
listener separately on the managed machine.

```sh
sudo palladium-firewall-web enable
```

The web command creates the activation marker required by
`palladium-firewall-web.service`. Save the administrator access key shown
the first time. Open `http://127.0.0.1:24817/` on the machine, or use SSH
forwarding from your workstation.

The command creates a missing `/etc/palladium` as `root:root` with mode
`0711` and a missing `/var/lib/palladium-web` as `root:palladium-web` with
mode `0710`. If enablement reports a blocked directory, check the service
account's search permission on that directory and its ancestors. Existing
parent permissions are managed by the host administrator.

```sh
ssh -N -L 24817:127.0.0.1:24817 administrator@managed-host
```

Create or revoke a reader key from the managed machine. A reader can see
status, redacted rules and retained Activity. Use a distinct name per reader.

```sh
sudo palladium-firewall-web grant-reader review
sudo palladium-firewall-web revoke-reader review
```

Use `sudo palladium-firewall-web recover` to replace the administrator key and reopen web access.
The prior key and its sessions become invalid. Use
`sudo palladium-firewall-web status` for current availability.

## Manage Saved Container Rules

Open **Rules** as an administrator. Use **Add Image Rule** to save a policy
for a repository such as `docker.io/atb00ker/palladium`. Use the repository's
edit control to change its access or review removal. Review the change, try
it, and keep it before the trial expires. The previous rules return if the
trial expires or you choose **Roll Back**. The key stays the same across tags,
digests and container names. Check the enforcement status separately to
see whether the firewall can apply the saved policy.

Image editing and restore are available after legacy per-workload rules
have been resolved. To remove a legacy **Allow Everything** rule, open its
workload details. **Try Removing Saved Rule** appears when fresh inventory
reports the workload stopped or missing. Review the workload identity,
start the trial and confirm the removal. Try again after refreshing if the
inventory changed. For other legacy rules, use the
[migration preview](firewall-local-api.md#preview-a-migration-to-image-rules)
to review their repository mappings and conflicts.

## Check Startup and Recovery

After a reboot or package upgrade, check the firewall's boot setting,
running state and policy status separately from web access.

```sh
systemctl is-enabled palladium-firewalld.service
systemctl is-active palladium-firewalld.service
sudo palladium-firewalld status
sudo palladium-firewall-web status
```

Package upgrades restart services that are already active and preserve
your enablement choices. The firewall daemon loads the saved policy when
it starts. If you administer the machine over SSH, keep console access
available and verify the actual listener and service against the
[management settings](firewall.md#management-and-network-maintenance)
before trying a restrictive policy remotely.

### Check Container Protection From SSH

The local CLI works with the Web service off. Read the host status, discovered
workloads and saved policies through the versioned API.

```sh
for operation in status workloads rules; do
  printf '{"version":2,"op":"%s"}\n' "$operation" | sudo palladium-firewalld api
done
```

Check that each reply has `ok: true`. Match a container's `target.id` across
the Workloads and Rules replies. Use the runtime, owner and display name to find
the container. An absent inventory revision means discovery is unavailable.
If the rules, status or inventory revisions disagree between replies that
include them, read again before drawing a conclusion.

`enforcing: true` describes the host firewall. Check the container's own
`coverage`, `reason` and `effective_mode` to see what applies to that workload.
A saved mode with `unsupported` or `offline` coverage gives no evidence that
container traffic is restricted. The local daemon currently refuses to activate
restrictive container rules whose first packet protection is unverified.
See the [local API](firewall-local-api.md#cli-parity) for the available operations.

### Save an Image Repository Rule From SSH

Use the fully qualified repository, such as `docker.io/atb00ker/palladium`.
The key is shared by Docker and Podman. It stays the same across tags,
digests and container names. A different registry has its own key.

1. Read `rules`, export the confirmed policy with `export`, then read `rules`
   again. Use the backup only if the `rules_revision` matches across both
   reads. Keep an unchanged copy on the managed device for recovery.
2. In a copy of the exported backup, add or update the repository under
   `image_policy.image_rules`. Preserve all other repository, application
   and container entries. For example, an image policy with one rule may
   contain the following object as its `image_policy` field.

   ```json
   {
     "version": 1,
     "image_rules": {
       "docker.io/atb00ker/palladium": {
         "mode": "limit",
         "sites": ["updates.example.org"]
       }
     }
   }
   ```

3. Review the edited backup with `validate_replace`, using the same
   `expected_revision` and any required `container_incarnations`. A changed
   image policy reports `image_policy_effective: false`.
4. Open a session and send `replace` with the reviewed revision, backup and
   any required incarnations. Use `confirm` with the returned pending
   revision and the same session before its deadline. Use `rollback` with
   those same identifiers to discard the change. Close the session when done.
5. Read `rules` and `export` again. After confirmation the repository appears
   in `image_rules` with its saved mode. The export carries that rule in
   `image_policy`. A null `effective_mode` and `unsupported` coverage mean
   Palladium has saved the rule but cannot enforce it on containers yet.

If a command reports a stale revision, start with a fresh export and review.
For existing workload rules, use the
[migration preview](firewall-local-api.md#preview-a-migration-to-image-rules).

### Package Verification

The helper-only packages built in [PR #188](https://github.com/atb00ker/palladium/pull/188)
passed this startup sequence in separate offline Debian 13 and Fedora 44
guests, with SELinux enforcing on Fedora. Fresh installs left both
services off. After enabling the firewall and rebooting, enforcement
resumed with Web access off. Enabling Web opened the loopback listener,
and disabling Web left local enforcement active.

In a disposable Debian or Fedora QEMU guest with only loopback and the
helper dependencies installed, verify rules-only backup and restore,
helper package replacement and removal of the active services. Keep
SELinux enforcing in the Fedora guest.

```sh
sudo python3 scripts/tests/firewall-headless-package.py --disposable-guest OLD_HELPER.deb REPLACEMENT_HELPER.deb
sudo python3 scripts/tests/firewall-headless-package.py --disposable-guest OLD_HELPER.rpm REPLACEMENT_HELPER.rpm
```

The helper builds from [PR #188](https://github.com/atb00ker/palladium/pull/188)
and [PR #193](https://github.com/atb00ker/palladium/pull/193) have the same
package version. This pair checks replacement across builds. The fixture
checks that the package restarts the running service, checks the confirmed
rules after the restart and verifies that helper removal leaves the unrelated
nftables table in place. It also checks that a separate unprivileged systemd
service keeps its PID and invocation and can use the same TCP connection before
installation, after replacement, and before and after removal. Keep loopback
port 24818 free for this control. The fixture stops its transient control unit
when it exits, and systemd limits the unit to 15 minutes. Discard the guest if
the package operation is interrupted.

### Verify Restart With a Pending Trial

In a fresh no-NIC Debian or Fedora QEMU guest with the helper dependencies,
run the restart fixture using one official helper package and its SHA-256
from the artifact manifest. Keep SELinux enforcing on Fedora. The fixture accepts
Fedora’s packaged systemd timeout drop-in after checking its file digest.

```sh
sudo python3 scripts/tests/firewall-headless-restart.py --disposable-guest --sha256 CHECKSUM HELPER.deb
sudo python3 scripts/tests/firewall-headless-restart.py --disposable-guest --sha256 CHECKSUM HELPER.rpm
```

The fixture starts the packaged firewall with Web access off, saves an
application rule through the versioned CLI and stages a change from policy
version 1 to 2. It restarts the daemon while the trial is still effective and
before the original deadline. A successful run verifies the confirmed rules
and good copy, the restored kernel rule and network scope, a new daemon
invocation and API epoch, and rejection of the old confirmation. The daemon
reloads the last confirmed policy because trial sessions end at restart.
Discard the guest after the check.

### Recover From the Console

If a pending rule interrupts SSH, let the 60-second trial expire and open a
new SSH connection. From the console, run `sudo palladium-firewalld status`
and check that enforcement is on and the trial has ended. To verify the
rules, compare `sudo palladium-firewalld export` with a known backup. If
the daemon restarted during the trial, reconnect and review the change
again before submitting it. The previous session can no longer confirm it.

If the confirmed policy still blocks management, use the console to run
`sudo palladium-firewalld disable`. This turns off enforcement and its boot
unit while preserving the saved policy. Before enabling it again, review the
[management allowances](firewall.md#management-and-network-maintenance).
Keep the console open while you verify a fresh SSH connection.

For a planned removal, export a rules-only backup through the
[versioned CLI](firewall-local-api.md#cli-parity) before disabling the daemon
or removing the helper. Use the removal command for your distribution.

```sh
# Debian
sudo dpkg -r palladium-helper
# Fedora
sudo rpm -e palladium-helper
```

Check that both Palladium services are stopped and that the Web listener
is closed. The removal fixture above also checks that Palladium's own
firewall table is removed and an unrelated service stays connected.

### Verify Web Disable Across a Reboot

Use a disposable no-NIC Debian or Fedora guest with the official helper
installed. Enable the firewall with `palladium-firewalld enable` and leave
Web access off. Keep SELinux enforcing on Fedora.

```sh
sudo python3 scripts/tests/firewall-web.py "$ACTIVITY_DB" --disposable-guest --before-reboot /var/tmp/palladium-web-reboot.json
# Power the guest off, then boot the same guest disk.
sudo python3 scripts/tests/firewall-web.py --disposable-guest --after-reboot /var/tmp/palladium-web-reboot.json
```

`ACTIVITY_DB` is the installed firewall's Activity database. The first phase
uses an authenticated Web request to disable Web with a policy change pending.
It saves the boot ID and the digest of the restored rules. Run the second phase
without manually starting either service. It checks for a new boot, an inactive
Web unit with no recorded start when sampled, no Web gate or listener, and
matching enforced rules from the local firewall CLI. Discard the guest after
the check.

## HTTPS and a Base Path

For an explicit HTTPS listener, install a certificate chain and its private
key readable by the `palladium-web` account. Keep both files owned by root,
with the private key readable only by root and the service group. This
example serves `https://firewall.example.test:8443/palladium/`.

```json
{
  "bind": "192.0.2.10:8443",
  "origin": "https://firewall.example.test:8443",
  "base": "/palladium",
  "tls": {
    "certificate": "/etc/palladium/web.crt",
    "private_key": "/etc/palladium/web.key"
  }
}
```

Save the configuration at `/etc/palladium/firewall-web.json`. Restart
`palladium-firewall-web.service` after updating it. Use the configured
origin exactly. Remote listeners require HTTPS. The default local HTTP
listener is suitable for the local machine and an SSH tunnel.

## Open Container Inventory

Open the configured Palladium base URL with a trailing slash and the
`#containers` fragment. For the HTTPS example above, the link is
`https://firewall.example.test:8443/palladium/#containers`. Palladium
opens Containers after its own sign-in when the session can read workloads.
The view shows inventory, coverage and the reason a workload is offline
or unsupported.

Build the link from the administrator-configured URL. Use only the fixed
fragment and omit query parameters, credentials and workload identifiers.
For a link from another application, open it directly without an opener
or referrer.

### Verify Inventory Across a Runtime Outage

In a disposable Linux guest with only loopback, configure two stopped
workloads from local images with networking disabled, one in each rootful
engine. Keep Docker's default bridge off in the guest. Use a shared display
and deployment name, distinct instances and each exact full ID as described
in [Container Inventory](container-inventory.md). Sign in with an ephemeral
reader at `http://127.0.0.1:24817/#containers`. Use a browser inside the guest
or a private test channel that preserves the loopback origin.

1. Verify both rows show `Offline · Container stopped` and have different
   opaque workload IDs.
2. Stop the Podman API socket and service. Verify the same Podman row shows
   `Offline · Runtime unavailable` while Docker still shows `Container stopped`.
3. Start the Podman socket again. Verify both original IDs and stopped
   reasons return. Sign out, revoke the reader and disable Web access.

This sequence passed in an offline Debian 13 guest running stock Docker
and Podman. The guest used the helper package's service layout and local
builds of Web, the daemon and inventory from commit `6141b0c`. Host Chromium
loaded the verified assets over a private test channel. The sampled policy
revisions matched before, during and after the outage.

## API

Requests start at the configured base path. To sign in, POST a JSON
`token` to `/api/v1/auth/login`, with the configured `Origin` header
and `X-Palladium-CSRF: login`. Keep the returned same-origin session cookie
and use the returned `csrf` value on later POST requests. Session cookies
use HttpOnly and SameSite Strict. HTTPS adds the Secure attribute.
A session expires within 30 minutes. POST to `/api/v1/auth/logout` to
end it.

| Method | Path after the base |
| --- | --- |
| GET | `/api/v1/firewall/capabilities` |
| GET | `/api/v1/firewall/status` |
| GET | `/api/v1/firewall/workloads` |
| GET | `/api/v1/firewall/rules` |
| GET | `/api/v1/firewall/export` |
| GET | `/api/v1/firewall/activity-settings` |
| POST | `/api/v1/firewall/activity` |
| POST | `/api/v1/firewall/activity-changes` |
| POST | `/api/v1/firewall/activity-settings` |
| POST | `/api/v1/firewall/clear-activity` |
| POST | `/api/v1/firewall/validate` |
| POST | `/api/v1/firewall/validate-replace` |
| POST | `/api/v1/firewall/apply` |
| POST | `/api/v1/firewall/remove` |
| POST | `/api/v1/firewall/replace` |
| POST | `/api/v1/firewall/switch` |
| POST | `/api/v1/firewall/confirm` |
| POST | `/api/v1/firewall/rollback` |

Send the operation fields from the [local firewall contract](firewall-local-api.md)
in each POST body, including `op`. The web service attaches the authorized
device-side session. For example, an Activity read uses
`{"op":"activity","limit":40}`. Put search terms and destinations in JSON
bodies. The web service rejects query parameters.

GET responses contain the same authorized result objects as the local API.
Reader sessions cannot manage policy or access rules-only exports. Read the
current revision before editing. A remote trial must be confirmed from the
same session before its device-owned deadline. Responses use
`Cache-Control: no-store`. The web daemon may reuse an authorized volatile
read while its session and relevant revisions are current. Add the
`X-Palladium-Refresh: 1` header to bypass reuse. Activity pages and cursor
updates are delivered from the live device. The device remains the only
durable Activity store.

## Stop Web Access

An administrator can disable web access from the browser. Confirming closes
the web sessions, attempts to roll back their pending trials, and persists the
disabled state. The same action is available to authorized API clients at
`POST /api/v1/auth/disable` with `{"confirm":true}`. If the firewall daemon
is unavailable during shutdown, its pending-change deadline remains the
recovery boundary.

Run `sudo palladium-firewall-web disable` to close access locally. The
firewall service and CLI remain available. Run
`sudo palladium-firewall-web enable` on the managed machine to reopen web access.
