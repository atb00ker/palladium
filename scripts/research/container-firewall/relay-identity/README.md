# Measure TCP relay identity before reaching a destination

This isolated experiment informs [#139](https://github.com/atb00ker/palladium/issues/139). It checks whether a host-owned listener can recover the verified workload and original destination after a local TCP redirect. It installs no relay in Palladium.

## Reproduce

Use the disposable [ADR 002 Debian guest](../README.md#guest) with `/run/pd131` from its preparation step. This test makes two new network namespaces and one private link. It leaves engine and host firewall rules outside the test namespaces alone. It requires x86-64, a kernel supporting cgroup socket address hooks, bpffs, bpftool, nftables, iproute2 and Python 3.

From this directory, compile the object on a Linux system with Clang and the Linux UAPI and libbpf headers.

```sh
clang-19 -O2 -Wall -Werror -g -target bpf -I/usr/include/x86_64-linux-gnu -c connect.c -o connect.o
```

Copy `connect.o`, `proof.py` and `run.sh` to an empty root-owned `/run/pd139` directory in the isolated guest, then run `sudo bash /run/pd139/run.sh`. The test refuses to start if its namespaces, cgroup or bpffs paths already exist. It removes its namespace, cgroup and pin state after the run. Discard the isolated guest when finished.

## Kernel observations

Two disposable workload cgroups share one source namespace. Clients drop to UID 65534 before opening a socket. The host-installed IPv4 and IPv6 connect hooks record the original address, port, cgroup, namespace cookie and timestamp under the client socket cookie. They then redirect the socket to a local listener. A direct connect to that listener from the guarded cgroup and a failed map insertion are refused.

The listener queries the kernel for the exact reverse of the accepted TCP tuple. The reply returns the client socket's cookie and cgroup. The listener checks those values against the connect hook's record and verifies the network namespace. It consumes the record and checks the live client socket again before connecting to the recorded destination. The fixture serializes all reads and admissions.

## Results

Debian 13 with Linux 6.12.122 passed four independent receiver controls and four authorized relays across both address families. Both workloads used different destination ports under opposite policies. Four wrong-policy attempts, two unmapped listener connections and two direct listener attempts produced no additional receiver SYNs. Each allowed receiver counter ended at two SYNs, one control and one relayed connection. Authorized connections delivered the original payload and received an echo. The map was empty at the end and cleanup removed the test namespaces, cgroups and pins.

The proof covers ordinary TCP in an isolated namespace. Concurrent tuple reuse, atomic one-shot admission, listener loss, existing egress guard integration, runtime forwarding and lifecycle changes remain unverified. #139 also needs the same-address TLS name matrix, fragmented handshakes, ECH, QUIC, explicit IP and CIDR precedence and policy revision tests. The per-read bpftool invocation belongs to this measurement. Do not use it to estimate production latency.

## Visible TLS names at one shared address

The optional `--tls` run uses the same isolated identity experiment. Each family has one server address and one TCP port, 28140. Workload A uses Only These Sites for `alpha.test`, workload B for `beta.test`. Both names and the address itself appear in the receiver's ephemeral certificate. The client trusts that certificate for this test alone and connects to the numeric address directly. The relay never opens the certificate or private key and never terminates TLS.

From the repository root, build the test-only reader and both kernel objects on a Linux x86-64 system compatible with the guest. Use an empty staging directory. The reader links the workspace firewall library without adding a shipped binary.

```sh
set -eu
source_dir=scripts/research/container-firewall/relay-identity
stage=$(mktemp -d)
cargo build --locked -p palladium-firewall
deps=${CARGO_TARGET_DIR:-target}/debug
rustc --edition 2024 -D warnings "$source_dir/decide.rs" \
    --extern palladium_firewall="$deps/libpalladium_firewall.rlib" \
    -L dependency="$deps/deps" -o "$stage/decide"
for name in connect gate; do
    clang-19 -O2 -Wall -Werror -g -target bpf -I/usr/include/x86_64-linux-gnu \
        -c "$source_dir/$name.c" -o "$stage/$name.o"
done
cp "$source_dir"/run.sh "$source_dir"/proof.py "$source_dir"/visible.py \
    scripts/tests/firewall-net.py "$stage/"
```

Copy the seven files from `$stage` into an empty, root-owned `/run/pd139` directory in the same kind of disposable guest as above. Keep `decide` executable. The guest also needs the OpenSSL command-line tool to generate a temporary local certificate and key. If the guest mounts `/run` with `noexec`, install the reader in an executable location and link it from the test directory. In the disposable guest use this root shell procedure before the first run. It refuses to overwrite an existing reader.

```sh
set -eu
cd /run/pd139
reader=/usr/lib/palladium/pd139-classifier
test ! -e "$reader" && test ! -L "$reader" || exit 1
install -D -m700 decide "$reader"
mv decide decide.original
ln -s "$reader" decide
```

Run `sudo bash /run/pd139/run.sh --tls`. The test removes its private `tls-state` directory on exit. Discard the isolated guest, including any installed reader, after the runs.

1. Unrestricted clients validate both names and the numeric address against the receiver. The server sends back the name it observed over the authenticated TLS connection.
2. Each workload tries the other name first, then a numeric destination without SNI, then its allowed name. The test pauses the sender inside the name, or inside the record header for the numeric case. Before releasing the remainder it requires an incomplete parse and unchanged receiver SYN counters.
3. The relay passes at most 8192 contiguous bytes to [the existing ClientHello parser](../../../../packages/firewall/src/tls.rs) through a private pipe. The reader uses the validated [address and site rule](../../../../packages/firewall/src/verdict.rs) selected by the kernel-proven workload. The fixture fails if inspection exceeds two seconds. A missing identity or reader error aborts the trial.
4. Before dialing, the relay checks the live client tuple, cookie and cgroup again. It connects only to the recorded endpoint for an allowed name, sends the original buffered bytes once and forwards opaque bytes in both directions. Each permitted trial must complete certificate verification and receive the correct name. A denial must close the client connection and add zero receiver SYNs.
5. The host removes each family's connect hook from workload A and repeats a direct connection. A separate parent cgroup egress program permits only TCP to the loopback relay port. The trial requires zero additional receiver SYNs. A successful run ends with an empty cookie map and receiver counts `[5, 0, 5, 0]`, including three direct controls and two allowed relays per family.

The disposable Debian guest completed six authenticated controls and four allowed relays. Four wrong-name and four no-SNI attempts added no SYNs. Neither missing-redirect trial reached the receiver. The final counters were `[5, 0, 5, 0]`, and the test removed its namespaces, cgroups and pins.

The experiment uses fixed policies and serial admissions. It measures the visible name supplied by the client. It cannot establish the identity of a later request on a reused connection. The loopback gate is specific to this fixture and cannot carry general UDP traffic. The experiment establishes no QUIC behavior and makes no protocol changes. It does not activate container rules or modify an engine, an image or the system trust store.

Production still requires the launch and recovery guarantees in [ADR 002](../../../../docs/adr/002-container-enforcement.md), one-shot consumption under concurrency, timeouts and saturation, trusted listener ownership and failure handling, policy changes on established flows, and actual engine and routing tests. ECH, private DNS and unknown-name decisions across transports remain separate acceptance checks.

## Explicit addresses and visible names

In a fresh disposable QEMU guest with no network adapter or default route,
use the same staged files and run `sudo bash /run/pd139/run.sh --tls-policy`.
The source and receiver communicate over the fixture veth. The connect hooks,
cookie attestation and parent egress gate are the same as in `--tls`.

The two attested cgroups use opposite V2 rules, Only These Sites and
Everything Except These Sites, with the same `alpha.test` entry. Each
documentation address pair contains an exact listed IP. Each private
pair contains the final address inside a CIDR and the next address outside
it. The reader evaluates the two families and uses the V2 LAN scope for
the private addresses. Wrong-name and no-SNI attempts at listed addresses
must receive the address verdict before the client releases TLS bytes.
At adjacent unlisted destinations, matching names, wrong names and no SNI
must wait for the rest of the ClientHello. Separate fixed Allow and Block
trials classify before TLS bytes as well.

The same adjacent unlisted destinations also receive an address-only
profile. With no domain entries, Only These Sites denies and Everything
Except These Sites allows before the client releases any TLS bytes. The
allowed client still completes verified TLS for `alpha.test`.

Every decision is bracketed by receiver SYN counters keyed by destination
and port. Each permitted trial completes verified TLS, sends a fixture
payload and receives the server's actual local address and observed name.
Each refused trial adds zero receiver SYNs. Expect eight direct controls,
26 permitted relays, 26 refused relays and zero receiver SYNs on port 28141.
The variant covers serial TLS
connections from disposable cgroups. Container, production routing and
other transport coverage are outside this fixture.

## Two clients waiting on the same name

Stage the same seven files in a fresh disposable QEMU guest with only
loopback and no default routes. Run `sudo bash /run/pd139/run.sh --tls-overlap`.
The guest needs GNU `timeout` for the 90-second relay limit.

Both cgroups connect to the same unlisted address and port 28140 from
the same UID and namespace. Both send part of a ClientHello for the same
name. The listener checks the two distinct live tuples in reverse accept
order. It compares each kernel-attested client cookie with the value the
corresponding child reported over its own pipe. Both parsers must return
`waiting` before either child can finish sending its ClientHello.

The shared two-second inspection deadline covers both verdicts. For
`alpha.test` only A can proceed. For `wrong.test` only B can proceed.
The fixture requires unchanged receiver SYN counts through both decisions
and closure of the denied connection. It rechecks the allowed client before
forwarding and requires one new SYN and the expected authenticated
address and name. Each family should have four receiver SYNs, two direct
controls and two allowed relays. Missing redirects must still add none.
The cookie map must be empty at the end.

This measures overlapping connections with one reader consuming the
records serially. It leaves atomic consumption by multiple readers,
policy changes during a connection and Docker or Podman attribution unverified.
