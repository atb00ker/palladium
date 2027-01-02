# Local Firewall API

The [contract fixtures](../spec/firewall/local-api-v2.json) include proposed operations for [#135](https://github.com/atb00ker/palladium/issues/135) and [#146](https://github.com/atb00ker/palladium/issues/146). Linux serves capability negotiation, status, application inventory, revisioned rule edits, rules-only export or replacement, and authorized historical Activity reads. Use the capability response's `operations` to discover the operations available to the authenticated caller. The examples also cover future container inventory and Activity. The [container research](https://github.com/atb00ker/palladium/issues/131) records the verified packet paths for container enforcement.

## Access and Transport

Version 2 uses the existing local Unix socket framing. Each connection carries one newline-terminated JSON request and response, with each line limited to 1 MiB including the newline. Version 2 requests include `version: 2` and an operation. Unversioned requests retain their wire format and string errors. Both versions use the same authorization boundary. Negotiate capabilities before sending a version 2 mutation. A denial, timeout or unknown result cannot trigger a fallback write or an automatic replay.

The daemon derives caller identity from the authenticated local connection and configured grants. One logical session can span multiple socket connections. The service binds it to the verified principal and current grant. A caller cannot grant itself access or identify itself as a console session in a request body. The web and agent adapters need opt-in grants and use remote confirmation even when their socket connection is local. The web adapter remains separate from the privileged daemon.

| Grant | Operations or data |
| --- | --- |
| `status.read` | `status` |
| `policy.read` | `workloads`, `rules` |
| `destinations.read` | Destinations in an authorized policy or Activity read |
| `policy.manage` | `validate`, `apply`, `remove`, `confirm`, `rollback`, `switch` |
| `activity.read` | `activity`, `activity_changes`, Activity metadata on an authorized status read |
| `activity.manage` | `set_activity`, `clear_activity` |
| `lifecycle.manage` | Start, stop and recovery through the local helper |

Any eligible local session can negotiate capabilities. The response includes the cache policy, grant generation and current revision markers for the caller's authorized resources. Consumers can use this lightweight check without requiring access to other resources. Export requires policy and destination reads. Whole-set replacement or import requires policy management and access to review the full policy. A redacted policy view cannot be exported or used as a replacement. Clearing Activity is destructive. Require explicit confirmation and the current Activity generation before clearing.

Do not return destination details to callers without the relevant grant. Omit those fields and restrict search to fields the caller can see. Return an explicit authorization error when the entire operation is unavailable. The CLI and authorized clients read the same underlying records. Rules exports contain only policy data.

Linux status readers receive `"damaged": "copy"` when the daemon is using the
last good rules after a rules-file load failure. A successful save repairs the
file and clears the field. It shares the
existing status revision, which changes after repair. The legacy CLI alone
reports `cgroups`, a live count of cached process matches that can change
between policy revisions.

### Scoped Linux Clients

Root and members of the `palladium` group retain administrator access. Give a local adapter a dedicated Linux account outside this group. A root-owned, non-symlink file at `/etc/palladium/firewall-grants.json` can grant this account specific permissions. It must be a regular file writable only by root. Install updates by replacing the file atomically with another root-owned file.

```json
{
  "version": 1,
  "principals": [
    { "uid": 1201, "grants": ["status.read", "policy.read"] }
  ]
}
```

The service adds a named access entry for the UID to the existing Unix socket. The socket filesystem must support POSIX access control lists. Palladium packages include the system ACL utility as a dependency. The daemon checks the peer UID and current grants independently of the filesystem entry. Invalid configuration disables scoped access. Grant changes take effect on the next access check, and the daemon refreshes the socket entries once per second. Scoped callers use version 2. They receive destination details only with `destinations.read`.

A local server can create a restricted session with `open_scoped_session` and a list of distinct `grants` that the server's Unix account already holds. The returned token preserves that narrower scope for capabilities, rules, status, Activity and every write. Send the token on each delegated request, and close it when the remote session ends. The service refuses stale or closed tokens and refuses to open another session through an attached token. A scoped token cannot grant its bearer Unix socket access.

### Require a Remote Trial

A service that requires device-managed rollback first checks that its
capabilities advertise `open_remote_session`. Send that operation with the
required grants and use the returned session only when the reply includes
`"remote_trials": true`. Keep policy controls disabled if enrollment is
unavailable or denied. The token stays remote-only even when used from the
device console by an administrator.

Policy writes return a pending revision and the device-owned deadline. Confirm
or roll back with the same token and pending revision. Expiry and closing the
session restore the last confirmed policy. Remote trial sessions support
policy management and read grants. Manage Activity settings and deletion using
a separately authorized `activity.manage` session. Service lifecycle remains
a local administrator operation.

## Workloads and Changes

When configured, the installed Linux daemon reads the inventory worker's
versioned feed from a root-owned Unix socket accessible only to root. The
worker runs in a separate sandbox so it can reach selected rootless runtimes.
A manual installation without the systemd socket unit can still use the
fixed root-owned `palladium-inventory --stream` binary over an inherited Unix
stream. Sequence gaps, invalid frames, missing heartbeats or a disconnected
feed discard its live references. The `workloads` and `rules` responses include
an inventory revision when a current snapshot is available. The response
omits engine socket paths and raw runtime identifiers.

A target is a typed, device-local identifier. The container inventory projects the runtime, owner, display name and current incarnation separately. A name, address or runtime event alone does not establish a binding. Rule reads include saved mode, effective mode and coverage. A container rule also includes the current inventory reason, or null when no matching workload is observed. Status reports enforcement and any reason for degraded availability. Rules, workload inventory and status share revision markers so clients can detect a change between reads. An unavailable or unsupported workload cannot report active protection.

Container rules can be saved as **Allow Everything** against a live bound workload while the restrictive enforcement backend is unavailable. For a current, authorized container target, `validate` and `apply` return `invalid_request` if the site list conflicts with the mode or contains an invalid domain, IP address or CIDR. For a valid restrictive rule, `validate` reports `can_activate: false` with `first_packet_unverified` and `apply` returns `unsupported`. Neither changes the confirmed policy. A container trial requires the same reviewed incarnation at confirmation. Use `remove` with a null incarnation when a reachable local runtime reports that the saved container stopped or is missing. Unavailable inventory cannot verify an offline removal. If the inventory reports the runtime offline or the target becomes ineligible during a pending removal, the caller must review it again even if the same target later returns. Changes to unrelated targets leave the trial intact. A container-only trial is staged and reports `effective: false`. In a mixed trial, `effective` describes its application and host switch changes.

The installed daemon sandbox does not give its watcher access to user runtime directories. Installed rootless discovery needs the separately confined inventory route and package verification tracked in [#142](https://github.com/atb00ker/palladium/issues/142).

Before downgrading to a daemon that predates container policy, export the policy and remove saved container rules with the current daemon. Older versions do not recognize container rules in the policy file.

A rule revision identifies the authoritative policy snapshot. For a change, send the revision used to prepare the request and the current incarnation of the affected container. Use a null incarnation only when requesting an operation that can apply to a saved rule for an offline container. The daemon checks the revision, target binding, current incarnation and authorization together before changing any policy. A live incarnation expires when the daemon observes a break in the binding, even if the same runtime state later returns. Heartbeats, renames and unrelated inventory changes preserve a continuously observed binding’s incarnation. A stale reference returns an error and the client reloads before retrying. An older client can edit its application rules without changing container rules. A replacement or restore that would silently discard policy is refused.

Open a logical session with `{"version":2,"op":"open_session"}`. The response contains an opaque `session`. Include it alongside `version` and `op` on each write. The service binds it to the authenticated UID and current grants. Non-administrator callers use remote confirmation. Use `open_remote_session` to require a trial for a session independently of the caller’s console status. Call `close_session` with that token when the client signs out. Closing or revoking the originating session rolls back its trial. Session tokens expire one hour after issuance and never survive a service restart.

A remote change has one pending revision and a server-owned confirmation deadline of at most 60 seconds. Status distinguishes staged rules from any rules already being tried. Confirm or roll back the exact pending revision through the authorized session. Reject competing writes while a change waits. An unversioned confirmation cannot approve a version 2 change. On expiry, or if a restart cannot recover the pending session safely, restore the last confirmed policy and advance the affected revisions.

Lifecycle operations that must work while the daemon is stopped use the local administrator helper. Its fixed operations are `palladium-firewalld enable`, `disable` and `cleanup`, including when the daemon socket is unreachable. The lifecycle capability is separate from socket policy management. The API does not expose the CLI's launch-program operation or general shell or filesystem access.

### Rules-Only Backup

`export` returns the last confirmed rules document. Version 2 backups have an envelope with `version: 2`, the shared `policy` document and a `containers` array. The policy's own version selects destination semantics independently of the backup format. Both formats carry rules only. Include a `container_incarnations` object keyed by target ID when previewing or restoring a backup with container rules. Remove a saved container rule explicitly before restoring a backup that omits it. `validate_replace` and `replace` accept this envelope or the legacy version 1 rules-only backup in the `backup` field. A service refuses a backup whose policy version or workloads it cannot preserve. Send `expected_revision` for both operations and a session token for `replace`.

On Linux, status and rules report the current `policy_version` and the last confirmed `saved_policy_version`. `validate_replace` reports the proposed version, previous version and `destination_scope` without activating the backup. A version change requires a trial even from a local session. An unversioned whole-set replacement is refused while the service uses version 2. Use the nested policy version in a versioned backup to choose the semantics explicitly.

Version 2 backups can also include an `image_policy` document with
`version: 1` and an `image_rules` object keyed by canonical image repository.
The local API requires an explicit image policy when replacing a backup that
already has saved image rules. Use an explicit, empty `image_rules` object
to clear them. An image policy change requires confirmation from any
session. `validate_replace` reports `image_policy_effective: false` when the
image policy differs. Confirmed image rules are saved and backed up. Managed
launch integration is required before those rules can enforce traffic.

The Rules response lists saved image modes in `image_rules` with
`coverage: "unsupported"`. The `destinations.read` grant controls access to
their sites. Use `palladium-firewalld api` for image-policy replacement and
confirmation. The standalone Web interface can import a backup that includes
image rules or edit one image rule through the same preview and confirmation
flow. This editing flow is available when there are no legacy per-container
rules. The preview and trial identify image enforcement as unavailable.

### Preview a Migration to Image Rules

On Linux, assemble a JSON file with two fields. Set `backup` to the version 2
rules-only export. Set `repositories` to an array that associates each reviewed
legacy `target` ID with its canonical `repository`. Use the [image repository
diagnostic](container-inventory.md#inspect-an-image-repository) to review the
repository for a workload before adding that mapping.

```sh
palladium-firewalld preview-image-policy preview.json
```

The preview reads only the supplied file or standard input when the source
is `-`. Its versioned `candidate` contains `image_rules` for repositories
whose legacy rules agree, with their existing target IDs listed under `sources`. Conflicting
rules are listed under `conflicts` for review. Targets without a repository
mapping appear under `unresolved`. The output is a proposal. The service
keeps the confirmed policy and still needs a verified image binding and a
confirmed migration before activating image rules.

## Activity and Consumer Caches

Open a session and send its token with each Activity read. Linux serves retained records in bounded pages. Pass the same filter and the returned `older_cursor` to continue. A page cursor expires after 60 seconds. A periodic sweep purges its snapshot from managed-device memory. Clear, retention deletion, lost permission, or session expiry invalidates the cursor. An expired page cursor does not prevent starting a new read of older records. The initial page also returns a `changes_cursor` on services that advertise `activity_changes`. Retain that cursor while paging.

An authorized `activity` page can report `recovered: true` when the service has recovered from Activity storage damage. Earlier entries may be missing. The flag may persist after recovery and does not indicate the time of the incident. Earlier service versions can omit it.

Use an activity-management session to update recording and retention with `set_activity`. Read or reconcile the effective settings with `activity_settings`. Both operations return settings without Activity records. To clear records, obtain `activity_generation` through capability negotiation, then send it as `expected_generation` with `clear_activity`, `confirm: true`, and the session token. The service rechecks the grant and generation at the storage worker before deletion. A stale generation requires a fresh review.

The managed device owns the durable Activity store, retention and event folding. Authorize every live read irrespective of its age. A cursor is opaque and can only be used on the same live device session, with the same authorization, projection and filter. Older pages are tied to the initial snapshot so events folded while paging cannot move between pages. Send the most recent `changes_cursor` and the session token to `activity_changes`. It returns new and changed records in `upserts`, removed IDs in `deleted`, and the next cursor. Apply records by ID. An unchanged view returns empty arrays and the same cursor. Continue while `has_more` is true even when the current changes are outside the filter. Finish paging a snapshot before applying its buffered deltas, or overlay the newer changes and tombstones on later pages. A change cursor expires within one hour and can expire sooner when its session ends or the service evicts its bounded live projection. The on-device journal retains at most 8,192 changes independently of Activity retention. On Linux, SQLite provides up to 16 MiB for retained records, stable IDs and this journal. An expired cursor, a missed range or an Activity reset returns `cursor_reset` and requires a fresh authorized read.

The service publishes separate policy and status revisions and an Activity generation and sequence. A generation changes when Activity is cleared or the store is replaced. Compare the sequence as an opaque string to detect a changed Activity view within a generation. A different sequence tells the client to fetch deltas. Revisions and cursors have meaning only to the issuing service.

Status includes the current inventory revision when the caller has `policy.read` and a fresh inventory is available. Compare it with the revision in Rules before showing a container rule's inventory reason.

The cache policy is administered on the device. Consumer caches are volatile. Rules responses depend on the rules, enforcement and optional inventory revisions. Status responses include the Activity revision when the caller can read Activity. Check each revision that affects the response being reused. Check the live session, current authorization and applicable revisions before serving a hit or delivering a response. Scope entries and concurrent reads to the device, live session, principal, grant generation, resource, projection, filter and page or cursor. Writes and manual refresh bypass cached reads. Do not queue writes. Invalidate affected entries after changes from any client, enforcement changes, rollback, event expiry and retention changes. Purge on logout, disconnect, revocation, restart or cache-policy change. Discard later replies from invalidated sessions. A hit does not renew its original lifetime. Do not log request payloads, sensitive filters or activity records, or keep durable copies outside the device.

| Device setting | Default |
| --- | --- |
| `PALLADIUM_CACHE_ENABLED` | `true` |
| `PALLADIUM_CACHE_STATUS_TTL_SECONDS` | `3600` |
| `PALLADIUM_CACHE_RULES_TTL_SECONDS` | `3600` |
| `PALLADIUM_CACHE_ACTIVITY_TTL_SECONDS` | `3600` |
| `PALLADIUM_CACHE_MAX_MEMORY_MB` | `64` |

Set these values on the managed device in a systemd override and restart the firewall service. For example, `sudo systemctl edit palladium-firewalld` opens the override editor.

```ini
[Service]
Environment=PALLADIUM_CACHE_ACTIVITY_TTL_SECONDS=300
Environment=PALLADIUM_CACHE_MAX_MEMORY_MB=32
```

Run `sudo systemctl restart palladium-firewalld` after saving the override. Capability negotiation reports the effective settings and a fresh generation. The TTL values are seconds and the memory limit is in MiB. A malformed override stops service startup before replacing any confirmed policy. Remove or correct the invalid value and restart the service to recover access.

A false value disables caching and a zero lifetime disables its category. Evict least recently used entries across categories within the device budget and any smaller consumer limit. Reject invalid or overflowing settings without discarding confirmed firewall policy. Cache lifetime does not change local history retention or the range an authorized client can request.

## CLI Parity

On Linux, `palladium-firewalld api` reads one typed version 2 request from standard input and writes the service's JSON reply to standard output. It authenticates the local service and uses the same grants as a connected client.

```sh
printf '%s\n' '{"version":2,"op":"status"}' | palladium-firewalld api
```

| CLI operation | Version 2 operation or boundary |
| --- | --- |
| Status and list | `status`, `workloads`, `rules` |
| Allow, block, limit and except | `validate`, `apply` |
| Reset | `remove` |
| Set and import | `validate_replace`, then `replace` |
| Export | `export` with rules only |
| On and off | `switch` |
| Confirm and rollback | `confirm`, `rollback` |
| Activity and filters | `activity`, `activity_changes` |
| Activity settings and clear | `set_activity`, `clear_activity` |
| Enable, disable and recovery | Authorized local lifecycle helper |
| Run a program | Local CLI only |
