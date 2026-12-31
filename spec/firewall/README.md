# Firewall Destination Policy

The shared Rust and Go evaluators consume the same [legacy vectors](vectors.json)
and [version 2 and migration vectors](policy-v2.json). The policy has no device
I/O. It takes an app rule and facts about a connection and produces a decision.

The Android adapter also consumes [Android route fixtures](android-routes-v2.json).
They associate package rules with Android UIDs and describe direct, raw VPN,
name-validated VPN, and denied outcomes for captured traffic. The Android
engine and optional embedded hosts can run the same cases.

The [container image policy cases](container-image-policy-cases.json) describe
repository matching and migration for [ADR 002](../../docs/adr/002-container-enforcement.md#image-repository-policy).
They are acceptance fixtures for the planned image policy. They assume that
each non-null observed repository has already been verified for the exact
image and workload. The fixture fields describe adapter observations and
expected decisions.

## Rules Document

The optional top-level `version` field has integer values `1` or `2`. A document
without `version` uses version 1. Version 1 exports omit the field so legacy
readers can import them. Version 2 exports include `"version": 2`. Readers
reject unknown versions. Existing unversioned readers reject version 2
documents. The `apps` entries use the existing rule fields `app`, `mode`, `sites`,
`networks` and `skip_exit`. The app identity format still depends on the platform.

## Version 2 Decisions

An explicitly disabled firewall and a positively identified workload with
no applicable rule both use the unrestricted decision. An unresolved
workload identity goes through the adapter's restrictive-policy handling.

For a matched rule, an explicitly denied Wi-Fi or mobile medium takes
precedence over every mode. A missing medium leaves the decision to the mode.

| Mode | Decision after the medium check |
| --- | --- |
| `allow` | Allow all workload destinations |
| `block` | Deny all workload destinations |
| `limit` | Allow listed destinations |
| `except` | Deny listed destinations |

A listed destination matches an explicit address or CIDR in the same address
family, or a peer name observed on that flow. Domain matches are
case-insensitive, ignore a trailing dot, and include the listed name and
its subdomains. Resolver answers and caches can't establish the identity of
another flow. An application's DNS question identifies a name to look up.
The DNS connection's peer is the resolver and its address can be listed.

The decision exposes `allow`, the existing denial `reason`, and the routing
hint `exit`. When a version 2 rule evaluates a site list, it also exposes
`destination_match`.

| Destination match | Meaning |
| --- | --- |
| `listed` | An explicit address, CIDR or visible peer name matched |
| `unmatched` | An address missed and the site list has no domain entries, or a usable peer name also missed |
| `unresolved` | An address missed and no usable peer name is available to check the domain entries |

Both misses deny `limit` with reason `sites` and allow `except`. The
`destination_match` field is absent if a site list wasn't evaluated.
An adapter that can inspect a pending flow can use the unresolved result
to decide when to wait for a name before forwarding application data.

The route hint is `use` or `skip` for the `internet` path and `none` for
`lan`, `link_local`, `tailnet` and `dns`. A DNS connection can use the
internet path if it is routed that way. Changing routes can change this
hint and leaves destination matching independent of path. Essential host
maintenance and daemon control are adapter responsibilities. Workload
traffic to resolvers, local services or VPN peers still receives a verdict.

## Upgrade and Recovery

Preview a legacy policy by evaluating representative connections against the
current document and a version 2 copy with the same rules. Preserve the
original document for rollback. Review new denials and add explicit addresses,
CIDRs or peer names to allow required access or adjust the denial list,
then preview the edited candidate. The migration vectors show both passes and
the result after restoring the legacy rules.

Only the platform service can activate a policy. It requires explicit
confirmation after preview, keeps the last confirmed policy on failure, and
preserves local recovery and timed rollback of remote changes. Importing,
validating and evaluating a rules document are side-effect-free operations.
