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
import ssl
import subprocess
import tarfile
import tempfile

import podman_acquisition_fixture as origin
import podman_supervised_start as proof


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


def main(*, redundant_guard=False, restart=False):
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--redundant-guard", action="store_true")
    parser.add_argument("--restart", action="store_true")
    args = parser.parse_args()
    if args.restart and not args.redundant_guard:
        parser.error("--restart requires --redundant-guard")
    main(redundant_guard=args.redundant_guard, restart=args.restart)
