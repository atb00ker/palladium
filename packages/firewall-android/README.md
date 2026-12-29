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
