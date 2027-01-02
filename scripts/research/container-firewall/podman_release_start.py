#!/usr/bin/env python3
"""Verify packaged Podman enrollment and first egress in an offline QEMU guest."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import subprocess
import tarfile
import tempfile
import time

import podman_acquisition_fixture as origin
import podman_supervised_start as proof

RECOVERY = proof.LAB / "enrolled-recovery.json"


def acquire(stack):
    scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="pd138-release-", dir="/var/lib")))
    source, archive = scratch / "seed.tar", scratch / "verified.tar"
    proof.podman("save", "--format=oci-archive", "--output", str(source), proof.IMAGE)
    manifest, blobs = origin.synthetic_image(source)
    identifier = origin.digest(manifest)
    key, cert = scratch / "key.pem", scratch / "cert.pem"
    proof.run("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
              "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
              "-keyout", str(key), "-out", str(cert), timeout=30)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    port = origin.serve_registry(stack, manifest, blobs, server)
    connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=10,
                                             context=ssl.create_default_context(cafile=str(cert)))
    stack.callback(connection.close)
    image = origin.verified_archive(connection, identifier, archive)
    proof.podman("load", "--input", str(archive))
    with tarfile.open(archive, "r") as contents:
        with contents.extractfile(origin.blob_path(identifier)) as manifest_document:
            manifest = manifest_document.read()
        with contents.extractfile(origin.blob_path(f"sha256:{image}")) as config_document:
            config = config_document.read()
    return origin.Acquisition(f"127.0.0.1:{port}/{origin.REPOSITORY}", image, identifier, manifest, config)


def confirmed_rule(pid, repository, rule):
    session = proof.public_read(pid, "open_session")["session"]
    status = proof.public_read(pid, "status")
    if not status["on"]:
        trial = proof.public_read(pid, "switch", session=session, on=True,
                                  expected_revision=status["rules_revision"])
        proof.public_read(pid, "confirm", session=session, pending_revision=trial["pending"]["revision"])
        status = proof.public_read(pid, "status")
    backup = proof.public_read(pid, "export")
    backup["image_policy"] = {"version": 1, "image_rules": {repository: rule}}
    trial = proof.public_read(pid, "replace", session=session, expected_revision=status["rules_revision"],
                              backup=backup)
    proof.public_read(pid, "confirm", session=session, pending_revision=trial["pending"]["revision"])
    status = proof.public_read(pid, "status")
    proof.check(status["on"] and status["enforcing"] and not status.get("pending"),
                "Expected the current confirmed firewall rule")


def refuse_enrollment(subject, manifest, receipt, pin):
    result = subprocess.run([proof.ADAPTER, "podman-enroll", manifest, subject], env=proof.ENV,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=35)
    proof.check(result.returncode != 0 and not result.stdout
                and not os.path.lexists(receipt) and not os.path.lexists(pin),
                "Refused enrollment must not emit a service or attach a guard")


def stopped_states(subject):
    local, = json.loads(proof.podman("inspect", "--type=container", subject))
    remote, = json.loads(proof.run(
        "/usr/bin/podman", "--remote", "--url", f"unix://{proof.SOCKET}",
        "inspect", "--type=container", subject,
    ))
    for record in (local, remote):
        proof.check(record["Id"] == subject and record["State"]["Pid"] == 0,
                    "The original Podman workload is not stopped")
    return local["State"], remote["State"]


def require_never_started(subject):
    proof.check(all(state["Status"] == "created" and state["StartedAt"] == "0001-01-01T00:00:00Z"
                    for state in stopped_states(subject)),
                "The original Podman workload is no longer never-started")


def require_reconciled(subject, completion, seal):
    proof.check(all(state["Status"] in ("exited", "stopped")
                    and state["StartedAt"] == completion["started_at"]
                    and state["FinishedAt"] == seal["finished_at"]
                    for state in stopped_states(subject)), "The original stop has changed")


def create_phase(subject, plan, label):
    suffix = f"{label}-create" if plan.get("guard_profile") == "redundant" else "create"
    return f"{subject}.podman-{suffix}"


def wait_for_stopped_binding(subject, plan):
    command = [proof.INVENTORY, "--verify-rootful-stopped-binding", "podman",
               plan["instance"], plan["target"]["id"], subject]
    deadline = time.monotonic() + 60
    reason = "inventory readiness deadline expired"
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            probe = subprocess.run(command, env=proof.ENV, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=min(15, remaining))
        except subprocess.TimeoutExpired:
            reason = "inventory probe timed out"
        else:
            if probe.returncode == 0:
                return
            reason = probe.stderr.strip() or f"inventory verifier returned {probe.returncode}"
        time.sleep(0.25)
    raise RuntimeError(f"The original stopped Podman binding did not become ready: {reason}")


def interrupt_for_recovery(subject, unit, boot, nonce, parent, program, acquisition):
    attempt = proof.RESTORE / f"{subject}.attempt"
    receipt = proof.RESTORE / f"{subject}.podman-acquisition.json"
    result = proof.RESTORE / f"{subject}.podman-result"
    proof.run("systemctl", "start", "--no-block", unit)
    deadline = time.monotonic() + 75
    while not attempt.exists():
        proof.check(time.monotonic() < deadline, "The owner did not publish an attempt")
        time.sleep(0.005)
    proof.private(attempt)
    original = attempt.read_bytes()
    record = json.loads(original)
    proof.check(record["version"] == 4 and record["boot"] == boot and record["id"] == subject
                and bytes(record["acquisition"]) == acquisition,
                "Expected the original packaged launch attempt")
    owner = record["controller"]["owner"]
    proc = Path(f"/proc/{owner['pid']}")
    with os.fdopen(os.pidfd_open(owner["pid"]), "rb") as descriptor:
        proof.check(owner["pid"] > 1 and proof.identity(proc) == owner["directory"]
                    and (proc / "exe").samefile(proof.ADAPTER)
                    and (proc / "cgroup").read_text().endswith(f"/system.slice/{unit}\n"),
                    "The original fixture owner changed")
        signal.pidfd_send_signal(descriptor.fileno(), signal.SIGKILL)
    while proof.run("systemctl", "show", unit, "-p", "ActiveState", "--value") not in ("failed", "inactive"):
        proof.check(time.monotonic() < deadline, "The original fixture owner did not stop")
        time.sleep(0.1)
    require_never_started(subject)
    create = create_phase(subject, proof.staged_assignment(subject), record["label"])
    proof.check(not result.exists() and not (proof.RESTORE / f".{result.name}.pending").exists()
                and not (proof.STAGED / create).exists() and not (proof.STAGED / f".{create}.pending").exists()
                and attempt.read_bytes() == original and not any(proof.guard_packet_counts(nonce)),
                "The interruption allowed a create or changed the attempt")
    proof.run(proof.ADAPTER, "podman-recover-guard", boot, subject, refused=True)
    proof.check(proof.pinned(parent, nonce) == program and attempt.read_bytes() == original,
                "Same-boot refusal changed the original guard or attempt")
    save_checkpoint(subject, boot, nonce, extra=())
    print("PASS interrupted original packaged Podman attempt before OCI creation")


def save_checkpoint(subject, boot, nonce, *, extra):
    protected = [proof.CONFIG, proof.ANCHOR / "store-id", proof.RESTORE / f"{subject}.attempt",
                 proof.RESTORE / f"{subject}.podman-acquisition.json",
                 proof.RESTORE / f"{subject}.assignment", proof.RESTORE / f"{subject}.podman",
                 *extra]
    proof.save(RECOVERY, {"subject": subject, "boot": boot, "nonce": nonce, "sealed": bool(extra),
                          "files": {str(path): [proof.identity(path), proof.digest(path)] for path in protected}})


def seal_for_recovery(subject, boot, nonce, parent, program, *, restarted):
    attempt = proof.RESTORE / f"{subject}.attempt"
    result = proof.RESTORE / f"{subject}.podman-result"
    record = json.loads(attempt.read_bytes())
    proof.check(record["version"] == (5 if restarted else 4), "Unexpected completed attempt version")
    seal = proof.RESTORE / f"{subject}.podman-{record['label']}-stopped"
    original = proof.launch_evidence(nonce)
    predecessor = proof.digest(result)
    command = [proof.ADAPTER, "podman-seal-stopped", boot]
    proof.run(*command, "0" * 64, subject, refused=True)
    proof.check(proof.launch_evidence(nonce) == original, "A wrong predecessor changed the records")
    proof.check(proof.run(*command, predecessor, subject).startswith("podman_stop_sealed "),
                "Expected a seal for the reconciled stop")
    proof.private(seal)
    sealed = proof.launch_evidence(nonce)
    proof.run(*command, predecessor, subject)
    proof.check(proof.launch_evidence(nonce) == sealed
                and set(sealed[0]) - set(original[0]) == {seal}
                and all(sealed[0].get(path) == stamp for path, stamp in original[0].items())
                and sealed[1] == original[1], "Sealing changed the original evidence or guard")
    require_reconciled(subject, json.loads(result.read_bytes()), json.loads(seal.read_bytes()))
    proof.run(proof.ADAPTER, "podman-recover-guard", boot, subject, refused=True)
    proof.check(proof.launch_evidence(nonce) == sealed
                and proof.pinned(parent, nonce) == program, "Same-boot rejection changed the sealed stop")
    save_checkpoint(subject, boot, nonce, extra=(result, seal))
    print(f"PASS sealed the exact reconciled version {record['version']} Podman stop")


def recover_after_reboot():
    proof.check(os.getuid() == os.geteuid() == 0 and proof.run("systemd-detect-virt", "--vm") == "qemu"
                and os.listdir("/sys/class/net") == ["lo"], "Expected the same offline QEMU guest")
    os.umask(0o077)
    proof.private(proof.LAB, directory=True)
    proof.private(RECOVERY)
    before = json.loads(RECOVERY.read_bytes())
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    subject, nonce = before["subject"], before["nonce"]
    proof.check(boot != before["boot"] and re.fullmatch("[0-9a-f]{64}", subject)
                and re.fullmatch("[0-9a-f]{32}", nonce), "Expected the exact subject after a new boot")
    parent = f"palladium{nonce}.slice"
    result = proof.RESTORE / f"{subject}.podman-result"
    receipt = proof.RESTORE / f"{subject}.podman-acquisition.json"
    attempt = proof.RESTORE / f"{subject}.attempt"
    record = json.loads(attempt.read_bytes())
    seal = proof.RESTORE / f"{subject}.podman-{record['label']}-stopped"
    restart = proof.RESTORE / f"{subject}.podman-{record['label']}-restart"
    completion = json.loads(result.read_bytes()) if before["sealed"] else None
    stop = json.loads(seal.read_bytes()) if before["sealed"] else None
    for directory in (proof.STAGED, proof.PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
        proof.private(directory, directory=True)
        proof.check(not any(directory.iterdir()), "Expected empty boot-local state")
    proof.run("systemctl", "start", parent)
    assignment = proof.RESTORE / f"{subject}.assignment"
    staged = proof.STAGED / f"{subject}.json"
    proof.save(staged, assignment.read_bytes())
    plan = proof.staged_assignment(subject)
    wait_for_stopped_binding(subject, plan)

    def unchanged():
        for filename, expected in before["files"].items():
            path = Path(filename)
            proof.check([proof.identity(path), proof.digest(path)] == expected,
                        "Recovery changed protected evidence")
        proof.check(list(proof.STAGED.iterdir()) == [staged] and staged.read_bytes() == assignment.read_bytes()
                    and result.exists() == before["sealed"]
                    and not (proof.RESTORE / f".{result.name}.pending").exists()
                    and not os.path.lexists(restart)
                    and not os.path.lexists(proof.RESTORE / f".{restart.name}.pending"),
                    "Recovery published launch state or changed staging")
        if before["sealed"]:
            require_reconciled(subject, completion, stop)
        else:
            require_never_started(subject)

    def refuse(boot_id):
        proof.run(proof.ADAPTER, "podman-recover-guard", boot_id, subject, refused=True)
        proof.check(not any(proof.PINS.iterdir()), "A refused check installed a guard")

    unchanged()
    refuse(before["boot"])
    create = create_phase(subject, plan, record["label"])
    for name in (create, f".{create}.pending"):
        phase_file = proof.STAGED / name
        proof.save(phase_file, b"fixture phase must inhibit recovery")
        try:
            refuse(boot)
        finally:
            phase_file.unlink()
    if before["sealed"]:
        held = seal.with_suffix(".original")
        seal.rename(held)
        try:
            refuse(boot)
            proof.save(seal, json.dumps({**stop, "finished_at": "changed"}, separators=(",", ":")).encode())
            refuse(boot)
        finally:
            held.replace(seal)
        pending = proof.RESTORE / f".{seal.name}.pending"
        proof.save(pending, b"fixture pending seal")
        try:
            refuse(boot)
        finally:
            pending.unlink()
    pid = proof.daemon_pid()
    confirmed_rule(pid, plan["image_repository"], {"mode": "block", "sites": []})
    refuse(boot)
    confirmed_rule(pid, plan["image_repository"], plan["rule"])
    preserved = receipt.with_suffix(".original")
    receipt.rename(preserved)
    try:
        proof.save(receipt, preserved.read_bytes())
        proof.private(receipt)
        proof.check(proof.identity(receipt) != proof.identity(preserved)
                    and proof.digest(receipt) == proof.digest(preserved),
                    "Expected a byte-identical receipt at a different inode")
        refuse(boot)
    finally:
        preserved.replace(receipt)
    unchanged()
    output = proof.run(proof.ADAPTER, "podman-recover-guard", boot, subject)
    proof.check(output.startswith("guard_installed "), "No guard recovery confirmation")
    program = proof.pinned(parent, nonce)
    proof.check(not any(proof.guard_packet_counts(nonce))
                and "populated 0" in (proof.CGROUP / parent / "cgroup.events").read_text(),
                "The recovered guard must remain empty")
    unchanged()
    proof.run(proof.ADAPTER, "podman-recover-guard", boot, subject, refused=True)
    proof.run(proof.ADAPTER, "podman-install-guard", boot, subject, refused=True)
    if before["sealed"]:
        proof.run(proof.ADAPTER, "podman-authorize-restart", boot, proof.digest(result), subject, refused=True)
    proof.check(proof.pinned(parent, nonce) == program, "A refused command changed the recovered guard")
    unchanged()
    print("PASS packaged Podman recovered the empty guard after reboot and retained the start barrier")


def main(*, redundant_guard=False, restart=False, recovery=False, seal=False):
    proof.require_guest()
    os.umask(0o077)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    with ExitStack() as stack:
        image = acquire(stack)
        nonce = secrets.token_hex(16)
        parent = f"palladium{nonce}.slice"
        networks = []
        proof.IMAGE = image.image_id
        subject = proof.prepare(nonce, parent, start_receivers=networks.append,
                                repository=image.repository, redundant_guard=redundant_guard)
        approval = hashlib.sha256(b"palladium.podman.approval.v2")
        for path in (proof.RESTORE / f"{subject}.assignment", proof.RESTORE / f"{subject}.podman",
                     proof.ANCHOR / "store-id", proof.CONFIG):
            approval.update(hashlib.sha256(path.read_bytes()).digest())
        image.stage_rootful_origin(proof.RESTORE, subject, approval.digest())
        receipt = proof.RESTORE / f"{subject}.podman-acquisition.json"
        pid = proof.daemon_pid()
        rule = proof.staged_assignment(subject)["rule"]
        confirmed_rule(pid, image.repository, {"mode": "block", "sites": []})
        refuse_enrollment(subject, image.manifest_digest, receipt, proof.PINS / nonce)
        confirmed_rule(pid, image.repository, rule)
        refuse_enrollment(subject, "sha256:" + "0" * 64, receipt, proof.PINS / nonce)
        authority_path = proof.RESTORE / f"{subject}.podman-origin.json"
        authority = authority_path.read_bytes()
        authority_path.write_bytes(origin.encode(json.loads(authority) | {"repository": image.repository + "-other"}))
        refuse_enrollment(subject, image.manifest_digest, receipt, proof.PINS / nonce)
        authority_path.write_bytes(authority)
        unit = f"palladium-podman-{subject}.service"
        unit_path = Path("/run/systemd/system") / unit
        configuration = proof.run(proof.ADAPTER, "podman-enroll", image.manifest_digest, subject)
        with unit_path.open("x", encoding="utf-8") as file:
            file.write(configuration + "\n")
        proof.run("systemctl", "daemon-reload")
        proof.check(proof.run("systemctl", "show", unit, "-p", "ActiveState", "--value") == "inactive",
                    "Enrollment must leave the generated service inactive")
        proof.private(receipt)
        acquisition = hashlib.sha256(
            b"palladium.podman.acquisition.v1"
            + json.dumps(list(proof.identity(receipt)), separators=(",", ":")).encode()
            + receipt.read_bytes()
        ).digest()
        program = proof.pinned(parent, nonce)
        proof.check(isinstance(program, tuple) == redundant_guard, "Enrollment used the wrong guard profile")
        if recovery:
            interrupt_for_recovery(subject, unit, boot, nonce, parent, program, acquisition)
            return
        network, = networks
        counters = stack.enter_context(proof.bridge_receivers(network, nonce))
        attempt = proof.RESTORE / f"{subject}.attempt"
        result = proof.RESTORE / f"{subject}.podman-result"
        sibling = proof.owner_loss(subject, boot, nonce, parent, program, unit, attempt, result,
                                   installed_unit=True, acquisition=acquisition,
                                   egress_evidence=(counters, counters(), proof.tcp_guard_counts(nonce)))
        evidence = proof.launch_evidence(nonce)
        refused = subprocess.run([proof.ADAPTER, "podman-reconcile-stopped", "wrong-boot", subject],
                                 env=proof.ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        proof.check(refused.returncode != 0 and not refused.stdout
                    and proof.launch_evidence(nonce) == evidence, "A stale boot changed launch evidence")
        predecessors = []
        for _ in range(2):
            output = proof.run(proof.ADAPTER, "podman-reconcile-stopped", boot, subject, timeout=60)
            proof.check(output.startswith("podman_stopped ") and proof.launch_evidence(nonce) == evidence,
                        "Reconciliation must preserve the guard and original launch evidence")
            if redundant_guard:
                token, = [line.split()[1] for line in output.splitlines() if line.startswith("podman_predecessor ")]
                proof.check(re.fullmatch("[0-9a-f]{64}", token), "Expected an exact predecessor reference")
                predecessors.append(token)
        if redundant_guard:
            proof.check(predecessors[0] == predecessors[1], "Reconciliation changed the same predecessor reference")
        previous = attempt.read_bytes()
        replay = subprocess.run(["/usr/bin/systemctl", "start", "--wait", unit],
                                env=proof.ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        proof.check(replay.returncode != 0 and attempt.read_bytes() == previous
                    and proof.pinned(parent, nonce) == program, "A second launch changed the durable barrier or guard")
        print("PASS packaged Podman enrollment, first-packet rule, owner loss, reconciliation and replay refusal")
        if restart:
            preceding = predecessors[0]
            command = [proof.ADAPTER, "podman-authorize-restart", boot]
            refused = subprocess.run([*command, "0" * 64, subject], env=proof.ENV,
                                     stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
            proof.check(refused.returncode != 0 and not refused.stdout
                        and proof.launch_evidence(nonce) == evidence, "A wrong predecessor changed launch evidence")
            original = json.loads(previous)
            started = json.loads(result.read_bytes())["started_at"]
            original_phases = {path: stamped for path, stamped in evidence[0].items()
                               if f".podman-{original['label']}-" in path.name}
            proof.check(len(original_phases) == 5, "Expected the original completed journal")
            output = proof.run(*command, preceding, subject, timeout=60)
            proof.check(output.startswith("podman_restart_authorized ")
                        and attempt.read_bytes() == previous, "Authorization changed the current attempt")
            approved = proof.launch_evidence(nonce)
            acquisition_bytes = receipt.read_bytes()
            backup = receipt.with_suffix(".original")
            proof.check(not os.path.lexists(backup), "Expected an unused receipt backup")
            receipt.rename(backup)
            try:
                proof.save(receipt, acquisition_bytes)
                refused = subprocess.run(["/usr/bin/systemctl", "start", "--wait", unit],
                                         env=proof.ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
                proof.check(refused.returncode != 0 and attempt.read_bytes() == previous,
                            "An inode-replaced receipt authorized a start")
            finally:
                backup.replace(receipt)
            proof.check(proof.launch_evidence(nonce) == approved,
                        "A replaced receipt changed the existing journal or authorization")
            since = datetime.now(timezone.utc).isoformat()
            proof.owner_loss(subject, boot, nonce, parent, program, unit, attempt, result,
                             installed_unit=True, acquisition=acquisition, predecessor=preceding,
                             sibling=sibling, egress_evidence=(counters, counters(),
                                                             proof.tcp_guard_counts(nonce), since))
            second = attempt.read_bytes()
            reconciled_evidence = proof.launch_evidence(nonce)[0]
            proof.check(second != previous and json.loads(result.read_bytes())["started_at"] != started
                        and all(reconciled_evidence.get(path) == stamped
                                for path, stamped in original_phases.items()),
                        "The successor failed to preserve the original phases or start a fresh init")
            output = proof.run(proof.ADAPTER, "podman-reconcile-stopped", boot, subject, timeout=60)
            proof.check("podman_predecessor " in output and f"podman_predecessor {preceding}" not in output,
                        "The same predecessor became available twice")
            refused = subprocess.run([*command, preceding, subject], env=proof.ENV,
                                     stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
            proof.check(refused.returncode != 0 and not refused.stdout and attempt.read_bytes() == second,
                        "The consumed predecessor authorized another start")
            print("PASS a fresh one-use Podman restart preserved first-packet enforcement and the original journal")
        if seal:
            seal_for_recovery(subject, boot, nonce, parent, program, restarted=restart)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--redundant-guard", action="store_true")
    parser.add_argument("--restart", action="store_true")
    recovery_modes = parser.add_mutually_exclusive_group()
    recovery_modes.add_argument("--interrupt-for-recovery", action="store_true")
    recovery_modes.add_argument("--recover-after-reboot", action="store_true")
    recovery_modes.add_argument("--seal-stopped", action="store_true")
    args = parser.parse_args()
    if args.restart and not args.redundant_guard:
        parser.error("--restart requires --redundant-guard")
    if args.seal_stopped and not args.redundant_guard:
        parser.error("--seal-stopped requires --redundant-guard")
    if args.restart and (args.interrupt_for_recovery or args.recover_after_reboot):
        parser.error("recovery uses a separate guest from the restart trial")
    if args.recover_after_reboot:
        recover_after_reboot()
    else:
        main(redundant_guard=args.redundant_guard, restart=args.restart,
             recovery=args.interrupt_for_recovery, seal=args.seal_stopped)
