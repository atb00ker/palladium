# Android firewall engine

The Go module filters packets from an Android VPN using app ownership and
network information provided by the host. It checks the rule vectors in
[`spec/firewall/vectors.json`](../../spec/firewall/vectors.json) alongside the
Linux engine.

The host supplies a `PacketDevice` for raw IP packets. With the default dialer,
it supplies Android's `VpnService.protect` callback so socket traffic leaves
outside the local VPN. A host can provide `Options.DialContext` to direct
allowed flows through its own route. The engine requests connected TCP and UDP
connections and passes the numeric destination with its port. The dialer must
honor cancellation and preserve datagram boundaries for UDP. A TCP connection
can implement `CloseWrite` to support a half-close.

Unversioned rules use version 1. Unknown app ownership is denied on public
internet paths while restrictive rules are active. Version 2 extends the
same UID rule decisions to every TCP and UDP destination the VPN captures.
Version 1 keeps the legacy exemption for system UIDs. Version 2 evaluates
every UID with attributable packages, and apps sharing a UID must satisfy
each applicable rule. While restrictive version 2 rules are active, the
engine drops captured connections whose owner Android cannot attribute.
The package-less Android resolver UID retains access for plain DNS, DNS
over TLS and DNS over HTTP/3. The host's protected transport stays outside
the filter.

Test from this directory with `go test -race ./...`. The tests use an in-memory
IP stack and temporary loopback fixtures.

The engine and its tests are derived from [ZTNET's firewall package at
`d3b6858`](https://github.com/host39/ztnet/tree/d3b6858888ca794633d4df7006173e808d889f16/apps/apk/libtailscale/firewall).
The move uses the [owner-approved MIT
license grant](https://github.com/atb00ker/palladium/issues/102). See [LICENSE](LICENSE).

## Site Rules

Only These Sites allows an explicit IP range or a listed visible name in the connection's TLS ClientHello. Everything Except These Sites blocks matches. The engine cannot identify a hidden name, and an app can claim a visible name. DNS answers are not used to authorize connections because several sites can share one address. A connection without a visible name uses the address rules. Without an address match, Only These Sites denies it and Everything Except These Sites permits it.

The Android packet forwarder completes the local TCP handshake before checking
a bounded initial TLS message. It keeps the original bytes and opens the
upstream connection after a decision. App-owned DNS connections have their own
destination verdict. Private DNS settings and encrypted ClientHello behavior
remain under Android and the app.

## Version 2 host integration

Pin the merged Palladium revision containing the
[Android route fixtures](../../spec/firewall/android-routes-v2.json) from
[issue #132](https://github.com/atb00ker/palladium/issues/132). This is the first
revision that offers `Options.DestinationPolicyV2` and
`Options.TailnetDialContext`. The library also evaluates the
[shared policy vectors](../../spec/firewall/policy-v2.json). From a checkout
containing the fixtures, locate the minimum compatible revision with:

```bash
git log --diff-filter=A -1 --format=%H -- spec/firewall/android-routes-v2.json
```

An embedded VPN host, including an optional ZTNET build, can use the engine
with a version 1 policy by default. To enable version 2:

1. Capture both IP families and verify that the host sends app traffic for its
   local, private, tailnet, accepted subnet and public routes through
   `Firewall.Wrap`. Android split tunneling exclusions must be enforced inside
   the wrapped routes when policy coverage is advertised. Keep the VPN
   transport protected outside the filter through the platform's VPN controls.
2. Set `Options.DestinationPolicyV2` only after verifying that coverage.
   Continue to update `Routes` whenever the underlying network or secondary
   routes change. `LinkLocalInterface` supplies the IPv6 scope for direct
   link-local sockets when the physical interface is known.
3. Preview the proposed document using the shared evaluator, and call
   `Firewall.ConfirmRules` with the reviewed current and proposed documents
   after the user confirms. Preview the saved original from
   `Firewall.LegacyRules` to restore version 1. Rules can be imported and
   previewed without enabling filtering.
4. Provide `TailnetDialContext` for traffic that must be held for a visible
   name and then dialed through tailnet or subnet routes. Provide
   `ExitDialContext` for the same case through an exit node. The engine
   denies an allowed name decision if the required routed dialer is missing.
   Address and CIDR matches can use the raw secondary packet route.
5. Exercise the Android route fixture with two real app UIDs on the host's
   IPv4, IPv6, private and public routes, and repeat after reconnect and
   network changes. Report the routes Android or the host keeps outside
   the VPN. Local loopback, system services, other Android profiles and
   scoped multicast can stay outside the packet device.

Without opting into version 2, the host can keep using legacy documents
and the existing routing behavior. A host that has not opted in rejects a
version 2 document. The shared engine does not own the other app's VPN
configuration or UI, so the embedded host must implement the opt-in locally.
