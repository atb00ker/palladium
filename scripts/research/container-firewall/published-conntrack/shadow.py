"""Classify completed fixture sends without changing the installed guard."""

import argparse
import errno

from probe import CLIENT, EXTRA, guest_fixture, host, observe, require, verify


WINDOW_NS = 1_000_000_000


def receive(logs, allowed):
    [receipt] = [line.split() for line in logs if line.startswith("recvfrom ")]
    _, raw_cookie, raw_time, source, raw_port = receipt
    cookie, received, port = (int(value) for value in (raw_cookie, raw_time, raw_port))
    require(source == CLIENT and cookie > 0 and received > 0 and 1 <= port <= 65535 and port != EXTRA,
            "The test workload did not report the expected recvfrom receipt")
    verdict = "sent" if allowed else str(errno.EPERM)
    expected = [f"udp {CLIENT} {target} {verdict}" for target in (port, EXTRA)]
    actual = [line for line in logs if line.startswith(f"udp {CLIENT} ")]
    require(actual == expected, f"The workload did not report the two expected send results: {actual}")
    print(f"recvfrom cookie {cookie}; echo port {port} and independent port {EXTRA} both returned {verdict}", flush=True)
    return cookie, received, port


def match_sends(received, deadline, cookie, reply, sends):
    """Replay one candidate in userspace after the real socket calls finish."""
    used = False
    results = []
    for when, sender, packet in sends:
        matched = not used and received <= when < deadline and sender == cookie and packet == reply
        results.append(matched)
        used |= matched
    return results


def verify_shadow(output, ipv4, counts, logs, allowed):
    cookie, received, port = receive(logs, allowed)
    times, cookies, packets = verify(output, ipv4, counts, allowed)
    require(cookies[1] == cookie and packets[0][1] == port and times[1] < received < times[2],
            "The userspace receipt did not join the ordered kernel observations")
    request_source, request_port, request_dest, service = packets[0]
    reverse = (request_dest, service, request_source, request_port)
    sends = zip(times[2:], cookies[2:], packets[2:], strict=True)
    matches = match_sends(received, times[0] + WINDOW_NS, cookie, reverse, sends)
    require(matches == [True, False], f"Expected only the echo to match the shadow candidate: {matches}")
    print("PASS shadow matched only the reverse tuple from the delivered request", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-offline-guest", action="store_true", required=True)
    parser.parse_args()
    fixture = guest_fixture()
    failures = []

    def observer(fields):
        def finish(output, ipv4, counts):
            logs = host("podman", "logs", fields["CONTAINER"]).splitlines()
            try:
                verify_shadow(output, ipv4, counts, logs, allowed=fields["SIDE"] == 0)
            except (RuntimeError, ValueError) as error:
                # The original harness still verifies the actual guard and peer outcomes.
                detail = f"Shadow evidence failed for side {fields['SIDE']} ({error})"
                failures.append(detail)
                print(detail, flush=True)

        return observe(fields, check=finish)

    for side in (0, 1):
        fixture["trial"]("podman", side, phases=("first",), observer=observer, mark_receive=True)
    require(not failures, "Shadow evidence was incomplete under the original guard")
    print("PASS permitted and excluded peers under the original guard with shadow-only classification", flush=True)


if __name__ == "__main__":
    main()
