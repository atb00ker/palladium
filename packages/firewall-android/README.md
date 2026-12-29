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

While restrictive rules are active, the engine drops public internet packets
whose Android ownership is unresolved. Confirmed system UIDs and local or private destinations
keep their usual routes. Encrypted DNS follows the same routing and rule
checks as other traffic. Only These Sites uses observed names or listed IP
addresses and ranges to allow destinations.

Test from this directory with `go test -race ./...`. The tests use an in-memory
IP stack and temporary loopback fixtures.

The engine and its tests are derived from [ZTNET's firewall package at
`d3b6858`](https://github.com/host39/ztnet/tree/d3b6858888ca794633d4df7006173e808d889f16/apps/apk/libtailscale/firewall).
The move uses the [owner-approved MIT
license grant](https://github.com/atb00ker/palladium/issues/102). See [LICENSE](LICENSE).

## Site Rules

Only These Sites allows an explicit IP range or a listed visible name in the connection's TLS ClientHello. Everything Except These Sites blocks matches. The engine cannot identify a hidden name, and an app can claim a visible name. DNS answers are not used to authorize connections because several sites can share one address. A connection without a visible name uses the address rules. Without an address match, Only These Sites denies it and Everything Except These Sites permits it.

The Android packet forwarder completes the local TCP handshake before checking a bounded initial TLS message. It keeps the original bytes and opens the upstream connection only after a decision. Name-filtered TCP traffic using an exit node requires the host's `ExitDialContext` callback. If it is unavailable, those flows stop at the device. Explicit address rules and private-network traffic keep their normal routes. Private DNS and encrypted ClientHello remain unchanged.
