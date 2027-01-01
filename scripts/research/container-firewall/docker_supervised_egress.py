#!/usr/bin/env python3
"""Verify first egress through the Docker supervisor in an offline QEMU guest."""

import argparse
import json
import os
import secrets
import time
from pathlib import Path

from docker_guard_recovery import (
    ADAPTER, CONFIG, INVENTORY, PINS, RESTORE, STAGED, check, create, docker, enroll,
    inventory, pinned, preflight, require_offline, run, save, verify_running,
)
from podman_supervised_start import (
    EGRESS_GATEWAY, EGRESS_SUBJECT, EGRESS_SUBNET, bridge_receivers, egress_client,
    tcp_guard_counts, verify_bridge_egress,
)


def supervised_egress():
    require_offline()
    preflight(True, Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    network, = json.loads(docker("network", "inspect", "pd131"))
    check(any(option["Subnet"] == EGRESS_SUBNET and option["Gateway"] == EGRESS_GATEWAY
              for option in network["IPAM"]["Config"]), "Expected the isolated fixture bridge subnet")
    os.umask(0o077)
    for directory in (STAGED, PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
    RESTORE.mkdir(mode=0o700)

    case = create("python", "-c", egress_client(), address=EGRESS_SUBJECT)
    subject, nonce = case["id"], case["nonce"]
    save(CONFIG, inventory([case]))
    rows = json.loads(run(INVENTORY))["workloads"]
    with bridge_receivers("pd131", nonce, engine=docker) as receiver_counts:
        peer, = docker("ps", "--quiet", "--no-trunc").splitlines()
        enroll(case, rows, rule={"mode": "limit", "sites": [EGRESS_GATEWAY]})
        group, program = pinned(case)
        before = receiver_counts()
        check(before == (0, 0), "Expected no subject SYNs before launch")
        counted = tcp_guard_counts(nonce)
        check(counted == (0, 0), "Expected no initial guard TCP counters")
        request = secrets.token_hex(32)
        check(run(ADAPTER, "supervised-start", request, "initial", subject) == "running",
              "Expected a supervised running subject")
        subject_state, = json.loads(docker("inspect", "--type=container", subject))
        verify_running(subject, subject_state["State"], group, program)
        verify_bridge_egress(subject, nonce, time.monotonic() + 25, receiver_counts, before, counted, engine=docker)
        check(pinned(case) == (group, program), "The original Docker guard changed")
        observed = receiver_counts()
        check(run(ADAPTER, "supervised-start", request, "initial", subject) == "replayed running",
              "Expected the original launch result on replay")
        replayed, = json.loads(docker("inspect", "--type=container", subject))
        check(replayed["Id"] == subject
              and all(replayed["State"][key] == subject_state["State"][key] for key in ("StartedAt", "Pid"))
              and pinned(case) == (group, program) and receiver_counts() == observed,
              "Replay changed the guarded init, guard or packet outcome")
        check(docker("stop", "--time", "1", subject) == subject and docker("rm", subject) == subject,
              "Expected cleanup of the exact subject")
        run(ADAPTER, "retire", subject)
        check(not (PINS / nonce).exists() and docker("ps", "--quiet", "--no-trunc") == peer,
              "Expected the unrelated peer to remain running after retirement")
    print("PASS Docker supervised first TCP egress denied the peer and allowed the gateway", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.parse_args()
    supervised_egress()
