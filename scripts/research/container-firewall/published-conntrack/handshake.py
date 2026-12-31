"""Observe the first IPv4 TCP response under both original Podman guard policies."""

import argparse
import socket
from typing import NamedTuple

from probe import CLIENT, SERVICE, guest_fixture, host, observe, require, verify_conntrack


SYN, PSH, ACK = 2, 8, 16
ESTABLISHED, LISTEN = 1, 10  # Linux BPF TCP socket states.


class Segment(NamedTuple):
    time: int
    cookie: int
    state: int
    path: tuple
    sequence: int
    ack: int
    flags: int
    payload: int


class RequestLineage(NamedTuple):
    listener: int
    client_port: int
    request: int
    child: int


def read_segments(rows):
    hooks = ([], [], [])
    for line in rows.splitlines():
        hook, index, when, cookie, state, src, sport, dst, dport, seq, ack, flags, size = line.split()
        require(hook in ("0", "1", "2"), "Unknown packet hook")
        packets = hooks[int(hook)]
        require(int(index) == len(packets) < 16 and int(when) > 0, "Incomplete TCP observation")
        packets.append(Segment(int(when), int(cookie), int(state), (src, int(sport), dst, int(dport)),
                               int(seq), int(ack), int(flags), int(size)))
    require(all(hooks), "Missing host SYN, socket delivery or response attempt")
    return hooks


def advance(sequence, amount=1):
    return (sequence + amount) & 0xFFFFFFFF


def check_accept(accepts, listener, syn, synack, forwarded, sends):
    [receipt] = accepts
    _, when, parent, child, local, port, remote, peer = receipt
    cookie = int(child)
    require(int(parent) == listener and cookie > 0 and cookie != listener
            and (local, int(port), remote, int(peer)) == synack.path,
            "The accepted socket did not match the listener and exact TCP tuple")
    require(len(forwarded) >= 2, "Missing third handshake packet")
    third = forwarded[1]
    require(third.flags == ACK and not third.payload and third.sequence == advance(syn.sequence)
            and third.ack == advance(synack.sequence) and synack.time < third.time < int(when),
            "The client did not acknowledge the observed SYN-ACK before accept")
    [echo] = [packet for packet in sends if packet.payload]
    require(echo.time > int(when) and echo.cookie == cookie and echo.state == ESTABLISHED
            and echo.flags in (ACK, ACK | PSH) and echo.payload == 2
            and echo.sequence == third.ack and echo.ack == advance(third.sequence, 2),
            "The echo did not come from the established accepted socket")
    print(f"PASS third ACK and accept on listener {listener}, echo on child {cookie}", flush=True)


def check_requests(rows, delivered, sends, forwarded, accepts, listener, allowed, *, request_cookie=False):
    attempts = []
    handoffs = []
    for line in rows:
        label, handoff, kind, when, parent, child, client, server, *cookie_column = line.split()
        require(label == "request" and handoff in ("0", "1") and kind == "0"
                and int(parent) == listener and int(client) == delivered[0].sequence,
                "Unexpected request, listener or SYN-ACK type")
        require(len(cookie_column) == int(request_cookie), "Unexpected request cookie field")
        cookie = int(cookie_column[0]) if request_cookie else None
        if request_cookie:
            require(0 < cookie < 1 << 64 and cookie != listener, "Missing or ambiguous request cookie")
        if handoff == "1":
            handoffs.append((int(when), int(child), int(server), cookie))
        else:
            require(child == "0", "Unexpected child at SYN-ACK construction")
            attempts.append((int(when), int(server), cookie))
    replies = [packet for packet in sends if packet.flags == SYN | ACK]
    previous = delivered[0].time
    for (when, server, _), packet in zip(attempts, replies, strict=True):
        require(previous < when < packet.time and server == packet.sequence,
                "The kernel request did not precede the matching SYN-ACK")
        previous = packet.time
    lineage = None
    if allowed:
        require(len(handoffs) == 1, "Missing or duplicate owned TCP request handoff")
        [(when, child, server, cookie)] = handoffs
        [receipt] = accepts
        require(forwarded[1].time < when < int(receipt[1]) and child == int(receipt[3])
                and server == replies[0].sequence,
                "The owned request handoff did not match the acknowledged request and accepted child")
        if request_cookie:
            require(attempts[0][2] == cookie == child,
                    "The accepted child did not inherit the original request cookie")
            lineage = RequestLineage(listener, delivered[0].path[1], cookie, child)
    else:
        require(not handoffs, "Unexpected owned request handoff under exclusion")
    print(f"PASS kernel listener {listener}, {len(attempts)} SYN-ACK constructions, "
          f"{len(handoffs)} owned request handoffs", flush=True)
    return lineage


def verify_handshake(output, service, counts, logs, allowed, *, provenance=False, request_cookie=False):
    require(not request_cookie or provenance, "Request cookies require TCP provenance")
    rows, separator, last = output.rpartition("\nct ")
    require(separator, "Missing the initial SYN conntrack record")
    forwarded, delivered, sends = read_segments(rows)
    syn, ingress, synack = forwarded[0], delivered[0], sends[0]
    peer = syn.path[1]
    request = (CLIENT, peer, service, SERVICE)
    reply = (service, SERVICE, CLIENT, peer)
    require(0 < peer <= 65535 and all(packet.path == request for packet in forwarded + delivered)
            and all(packet.path == reply for packet in sends), "Unexpected TCP path or tuple reuse")
    record, *requests = last.splitlines()
    require(bool(requests) == provenance, "Missing or unexpected request observations")
    verify_conntrack(record, service, peer, 4, socket.IPPROTO_TCP)
    require(len(counts) == 14 and counts[0] > 0 and (counts[1] > 0) == allowed,
            "Independent TCP forwarding counters do not match the policy")
    [marker] = [line.split() for line in logs if line.startswith("listener ")]
    _, raw_cookie, raw_time = marker
    listener = int(raw_cookie)
    require(0 < int(raw_time) < syn.time < ingress.time < synack.time,
            "Expected the listener, forwarded SYN, socket SYN and SYN-ACK in order")
    require(syn.flags == SYN and not syn.payload and not syn.ack
            and ingress.flags == SYN and not ingress.payload and not ingress.ack
            and ingress.sequence == syn.sequence and listener > 0
            and ingress.cookie == listener and ingress.state == LISTEN,
            "No matching SYN on the exact listening socket")
    require(synack.flags == SYN | ACK and not synack.payload and synack.ack == advance(syn.sequence)
            and synack.cookie == listener and synack.state == LISTEN,
            "No exact first SYN-ACK attributed to the listening socket")
    accepts = [line.split() for line in logs if line.startswith("accept ")]
    if allowed:
        require(not any(packet.flags & SYN for packet in forwarded[1:] + delivered[1:] + sends[1:]),
                "Unexpected additional SYN in the permitted handshake")
        check_accept(accepts, listener, syn, synack, forwarded, sends)
    else:
        require(not accepts and all(packet.flags == SYN and not packet.payload and not packet.ack
                                    and packet.sequence == syn.sequence for packet in forwarded + delivered),
                "Unexpected acceptance or changed SYN under exclusion")
        require(all(packet.cookie == listener and packet.state == LISTEN and syn.time < packet.time
                    for packet in delivered), "Unexpected SYN delivery under exclusion")
        # A repeated SYN can elicit a fresh server ISN. Timers can repeat either response.
        for packet in sends:
            matched = any(received.time < packet.time and packet.ack == advance(received.sequence)
                          for received in delivered)
            require(packet.flags == SYN | ACK and not packet.payload and packet.cookie == listener
                    and packet.state == LISTEN and matched,
                    "No preceding listener SYN for the excluded response attempt")
        print(f"PASS {len(sends)} SYN-ACK attempts on listener {listener}, no third ACK or accept", flush=True)
    if provenance:
        return check_requests(requests, delivered, sends, forwarded, accepts, listener, allowed,
                              request_cookie=request_cookie)
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-offline-guest", action="store_true", required=True)
    parser.add_argument("--kernel-provenance", action="store_true")
    args = parser.parse_args()
    fixture = guest_fixture(tcp=True, provenance=args.kernel_provenance)
    failures = []

    def observer(fields):
        def finish(output, service, counts):
            logs = host("podman", "logs", fields["CONTAINER"]).splitlines()
            try:
                verify_handshake(output, service, counts, logs, fields["SIDE"] == 0,
                                 provenance=args.kernel_provenance)
            except (RuntimeError, ValueError) as error:
                # Keep the existing guard and receiver checks even when attribution fails.
                failures.append(fields["SIDE"])
                markers = [line for line in logs if line.startswith(("listener ", "accept "))]
                print(f"TCP observation failed for side {fields['SIDE']} ({error})\n{markers}\n{output}", flush=True)

        return observe(fields, check=finish, tcp=True, provenance=args.kernel_provenance)

    for side in (0, 1):
        fixture["trial"]("podman", side, phases=("first",), observer=observer, mark_tcp=True)
    require(not failures, f"TCP evidence incomplete for policies {failures}")
    print("PASS passive TCP observations and unchanged guard and peer checks for both policies", flush=True)


if __name__ == "__main__":
    main()
