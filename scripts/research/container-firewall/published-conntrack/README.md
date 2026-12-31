# Passive Conntrack Observation for Published Services

Use the [published-services fixture](../../../../docs/rootful-flows.md#reproduce)
in a fresh, disposable Debian 13 QEMU guest with Podman 5.4.2 and Netavark.
Keep the existing pinned image, standalone guard driver, and private
dual-stack `pd131` receiver. Disconnect external networking. The guest host
must have no IPv4 or IPv6 default route. The receiver namespace can still
route over the private fixture link.

Build the two observation artifacts with clang, Linux UAPI and libbpf 1.5
headers on x86-64. The BPF object uses the zone-aware 16-byte conntrack
kfunc ABI tested on Debian `6.12.122+deb13-amd64`.

```sh
cd scripts/research/container-firewall/published-conntrack
clang-19 -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
  -c observe.bpf.c -o pd138-observe-ct.bpf.o
cc -std=gnu11 -O2 -Wall -Wextra -Werror observe.c -lbpf -o pd138-observe-ct
```

Copy the driver and existing fixture files at their repository-relative
paths. Install the two build outputs in the guest as root.

```sh
sudo install -o root -g root -m755 pd138-observe-ct /usr/lib/palladium/pd138-observe-ct
sudo install -o root -g root -m644 pd138-observe-ct.bpf.o /usr/lib/palladium/pd138-observe-ct.bpf.o
```

From the copied repository root, run one permitted Podman first-start trial
as the ordinary guest verifier with passwordless sudo.

```sh
timeout --signal=INT --kill-after=10 180 python3 -B \
  scripts/research/container-firewall/published-conntrack/probe.py --disposable-offline-guest
```

The probe checks the exact workload cgroup and both sides of the veth before
observing it. It keeps the original guard, fixture traffic and nftables
counters. TCX returns `TCX_NEXT`. The cgroup observer returns `1` under the
original multi-attach guard. The observation links expire when the loader
exits and have no persistent pins.

The IPv4 UDP request, socket delivery, reply and independent send must have
the expected tuples and order. The three socket observations must share one
nonzero cookie. The reverse of the translated request must identify the
reply direction of a confirmed zone 0 DNAT entry with the exact original
and reply tuples. The same lookup in zone 1 must miss. The existing fixture
also checks that both sends reached the peer under the permitted policy.
This measurement creates no reply exception.

## Observe IPv6 UDP DNAT

The default probe observes IPv4. For a separate IPv6 trial, build both
artifacts with the same IPv6 option from the directory above and install
them in a fresh guest under their own names.

```sh
clang-19 -O2 -g -Wall -Werror -DPD138_IPV6 -target bpf -I/usr/include/x86_64-linux-gnu \
  -c observe.bpf.c -o pd138-observe-ct6.bpf.o
cc -std=gnu11 -O2 -Wall -Wextra -Werror -DPD138_IPV6 observe.c -lbpf -o pd138-observe-ct6
sudo install -o root -g root -m755 pd138-observe-ct6 /usr/lib/palladium/pd138-observe-ct6
sudo install -o root -g root -m644 pd138-observe-ct6.bpf.o /usr/lib/palladium/pd138-observe-ct6.bpf.o
```

From the copied repository root, run the same permitted first-start trial.

```sh
timeout --signal=INT --kill-after=10 180 python3 -B \
  scripts/research/container-firewall/published-conntrack/probe.py --disposable-offline-guest --family 6
```

The observer accepts only a fixed IPv6 header followed directly by UDP
with the fixture's two-byte payload length. It skips extension headers and
fragments. The original tuple must run from `fdab::2` to `[fdab::1]:28150`.
The reply must run from port 28152 of the workload's sole global-scope
IPv6 address to the same client and source port. Both use the full
128-bit addresses. The zone 0 lookup must return the confirmed DNAT
entry in the reply direction. The same key in zone 1 must return
`ENOENT`. The driver checks IPv6 forwarding counters independently of
the IPv4 traffic in the same trial.

## Observe Excluded IPv4 UDP Sends

Use the same artifacts and guest to run both first-start policies with a
userspace receipt marker enabled in the fixture. The marker records the
socket's own `SO_COOKIE` and monotonic time immediately after `recvfrom`.

```sh
timeout --signal=INT --kill-after=10 180 python3 -B \
  scripts/research/container-firewall/published-conntrack/shadow.py --disposable-offline-guest
```

The kernel observer must report both egress attempts even when the installed
guard denies them. The driver joins their cookie to the userspace receipt
and replays one candidate with a one-second observation window after the
socket calls finish. The exact reverse-tuple send consumes the candidate.
The subsequent send to the extra port has no remaining candidate. The
permitted control must deliver both
sends. The excluded policy must return `EPERM` for both sends, with neither
packet observed at the peer. The original published harness checks the
actual guard and forwarding counts for each policy.

## Observe the First IPv4 TCP Response

Use the same fresh, offline guest and repository paths. Copy `probe.py`,
`handshake.py` and the matching published fixture and test driver.
Build the TCP pair in the observation directory with BPF v3 atomic
instructions to keep distinct slots for retransmissions.

```sh
clang-19 -O2 -g -Wall -Werror -DPD138_TCP -target bpf -mcpu=v3 -I/usr/include/x86_64-linux-gnu \
  -c observe.bpf.c -o pd138-observe-tcp.bpf.o
cc -std=gnu11 -O2 -Wall -Wextra -Werror -DPD138_TCP observe.c -lbpf -o pd138-observe-tcp
sudo install -o root -g root -m755 pd138-observe-tcp /usr/lib/palladium/pd138-observe-tcp
sudo install -o root -g root -m644 pd138-observe-tcp.bpf.o /usr/lib/palladium/pd138-observe-tcp.bpf.o
```

From the copied repository root, run one Podman first start per policy.

```sh
timeout --signal=INT --kill-after=10 180 python3 -B \
  scripts/research/container-firewall/published-conntrack/handshake.py --disposable-offline-guest
```

The same three passive hooks retain up to 16 segments each. The driver
rejects overflow. Only the first host-veth SYN triggers the zone 0 lookup
and the zone 1 negative control. The original TCP tuple must target
`10.211.0.1:28150` and the reply must originate at the container's IPv4
address on port 28152. The test joins the incoming SYN and first attempted
SYN-ACK to the controlled service's listening socket by cookie and state.

The permitted case requires a matching third ACK, an accept on that
listener and the echo on a distinct established child socket. The
excluded case requires a dropped response, no reverse forwarding, a
client connection timeout and no accept. Retransmissions can produce
different packet counts across the hooks. The ordinary driver still
checks both families, guard counters and actual client results.

Missing socket attribution fails the trial. The service's own logs
provide test evidence only. This experiment grants no reply permission
and cannot establish a trusted kernel link from a request socket to an
accepted child. It does not test active opens, tuple reuse, simultaneous
opens, SYN cookies or TCP Fast Open.

## Correlate Kernel TCP Requests

Use a fresh disposable QEMU guest with **no network adapter**. This optional
variant adds two guest-wide function entry hooks to the IPv4 TCP trial.
Keep the same offline setup and copied fixture files. Build a separate
artifact pair with both options in the observation directory.

```sh
clang-19 -O2 -g -Wall -Werror -DPD138_TCP -DPD138_PROVENANCE -target bpf -mcpu=v3 \
  -I/usr/include/x86_64-linux-gnu -c observe.bpf.c -o pd138-observe-provenance.bpf.o
cc -std=gnu11 -O2 -Wall -Wextra -Werror -DPD138_TCP -DPD138_PROVENANCE \
  observe.c -lbpf -o pd138-observe-provenance
sudo install -o root -g root -m755 pd138-observe-provenance /usr/lib/palladium/pd138-observe-provenance
sudo install -o root -g root -m644 pd138-observe-provenance.bpf.o /usr/lib/palladium/pd138-observe-provenance.bpf.o
```

From the copied repository root, run the opt-in trial.

```sh
timeout --signal=INT --kill-after=10 180 python3 -B \
  scripts/research/container-firewall/published-conntrack/handshake.py --disposable-offline-guest --kernel-provenance
```

The trace hooks need the first SYN from the workload cgroup before
recording anything. They match its listener cookie, translated tuple
and client sequence number. The ephemeral map holds at most 16 samples
of timestamps, socket cookies, initial sequence numbers and event types.
It stores no kernel addresses or packet data.

Each attempted SYN-ACK must match a normal `tcp_make_synack` call.
The permitted case requires one `inet_csk_complete_hashdance` call
with `own_req` true between the third ACK and accept. On the tested
Debian kernel this hook receives the listener, child and request before
queue insertion. The child cookie must match the accepted socket and
the echo. The excluded case requires zero matching handoffs. Function
entry observes an attempt. The later accept and echo show what completed. Correlating fields across calls cannot establish request
object identity across reuse. These observations grant no permission.

Discard the guest after either result. A timeout or a missing observation
leaves this configuration unverified.

## Measure published edge and separate app traffic

Use the no-NIC request-correlation guest above with the provenance observer
pair and the [guard test driver](../../../../docs/container-guard.md#reproduce-the-isolated-test)
built from the same revision as this fixture. Keep the existing `pd131` receiver
namespace and Podman bridge. Run the measurement with no other containers.

```sh
timeout --signal=INT --kill-after=10 180 python3 -B \
  scripts/research/container-firewall/published-conntrack/edge_app.py --disposable-offline-guest
```

The synthetic edge publishes a single IPv4 TCP port and opens a separate
connection to a guarded app on the same bridge. Before any published request,
each original workload attempts ordinary TCP connections to both controlled
receiver addresses in separate sampling intervals. A timeout counts as a
denial only when the original workload's existing IPv4 TCP guard drop counter
rises and the independent receiver sees zero SYNs. The trial verifies each
workload's original init and distinct effective guard. A permitted publication
must show the exact DNAT handshake and passive socket lineage as well as an
independently observed app connection. Excluding the client from the edge
policy must block both the
published SYN-ACK and the edge's new outgoing connection to that client.
The fixture uses the existing address guard and passive observation links. The
launch interlock continues to refuse publication.

## Match two accepted children to their kernel request cookies

Build an additional IPv4 provenance pair for the same disposable no-NIC edge
and app trial. Keep the existing observer artifacts under their original names.

```sh
clang-19 -O2 -g -Wall -Werror -DPD138_TCP -DPD138_PROVENANCE -DPD138_REQUEST_COOKIE \
  -target bpf -mcpu=v3 -I/usr/include/x86_64-linux-gnu \
  -c observe.bpf.c -o pd138-observe-request-cookie.bpf.o
cc -std=gnu11 -O2 -Wall -Wextra -Werror -DPD138_TCP -DPD138_PROVENANCE -DPD138_REQUEST_COOKIE \
  observe.c -lbpf -o pd138-observe-request-cookie
sudo install -o root -g root -m755 pd138-observe-request-cookie /usr/lib/palladium/pd138-observe-request-cookie
sudo install -o root -g root -m644 pd138-observe-request-cookie.bpf.o /usr/lib/palladium/pd138-observe-request-cookie.bpf.o
```

From the copied repository root, add `--kernel-request-cookie` to the
`edge_app.py` invocation above. The opt-in observer uses the kernel's socket
cookie helper on the matched request during normal SYN-ACK construction. It
reads the request and inherited child cookies at the owned handoff. Linux
copies the request cookie to the child during the passive clone. The check
requires equality through accept and the actual echo, with separate client
ports and request cookies on the original listener. Each exchange uses fresh
observer links and validates the same DNAT and guard evidence. The active
receiver checks and excluded publication trial still run. [Linux v6.12 passive clone](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/inet_connection_sock.c#L1268)

## Try a one-shot published reply in the guest

Keep the no-NIC guest, pinned image, existing request-cookie observer and
standalone guard driver. From this directory, build a separate trial object
and loader. The trial object includes the existing address decision from
`packages/firewall-guard/egress.c`.

```sh
clang-19 -O2 -g -Wall -Werror -DPD138_TCP -DPD138_PROVENANCE \
  -DPD138_REQUEST_COOKIE -DPD138_PUBLISHED_REPLY -target bpf -mcpu=v3 \
  -I/usr/include/x86_64-linux-gnu -I../../../../packages/firewall-guard \
  -c observe.bpf.c -o pd138-reply-trial.bpf.o
cc -std=gnu11 -O2 -Wall -Wextra -Werror -DPD138_TCP -DPD138_PROVENANCE \
  -DPD138_REQUEST_COOKIE -DPD138_PUBLISHED_REPLY observe.c -lbpf -o pd138-reply-trial
sudo install -o root -g root -m755 pd138-reply-trial /usr/lib/palladium/pd138-reply-trial
sudo install -o root -g root -m644 pd138-reply-trial.bpf.o /usr/lib/palladium/pd138-reply-trial.bpf.o
```

From the copied repository root, run the disposable guest fixture.

```sh
timeout --signal=INT --kill-after=10 180 python3 -B \
  scripts/research/container-firewall/published-conntrack/reply_trial.py --disposable-offline-guest
```

The original excluded policy must drop the published response and the edge's
new connection to the same client. The trial then installs its sole egress
guard on a fresh empty parent. The address policy only becomes eligible for
the reply exception after inspecting the exact running edge, direct host
publication, cgroup and reciprocal veth links. The binding is immutable and
expires after five seconds. The kernel alone records phases for the matching
translated request, listener, SYN-ACK, passive child and received data. The
test spends one SYN-ACK grant and one echo grant and matches a denied active
SYN to the independent receiver check while the published connection is open.
The edge must also reach the separately guarded app before it echoes.
Before arming the reply exception, the same app must fail to reach the client
and reach the alternate destination. The independent receiver and app guard
counters verify both decisions, and the app's active socket cookies must differ
from the observed edge sockets.

The direct egress attachment lasts until the disposable parent is removed.
This trial covers one ordinary exchange and leaves retransmissions, FIN and
lifecycle behavior outside the result. The launch interlock continues to
refuse publication. The kernel verifier and the guest packet sequence require
separate native confirmation.
