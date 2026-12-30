"""Check the live exchange controller with scripted frames and real local locks."""

import copy
import fcntl
import importlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

proof = importlib.import_module("private-installed-live-exchange")
ACCOUNT = SimpleNamespace(pw_uid=1201)
SUBJECT = "a" * 64
BOOT = "guest-boot"
SENDER = (55, 0, 0)
CONFIG = {"version": 1, "instances": [{
    "id": "live", "runtime": "podman", "owner_uid": 1201, "socket": "/run/user/1201/podman/podman.sock",
    "bindings": [{"deployment": "live", "container_id": SUBJECT}],
}]}


class LiveController(unittest.TestCase):
    def test_guest_gate_precedes_runtime_inspection(self):
        args = ["fixture", "--disposable-guest", "--owner-uid", "1201", "--container-id", SUBJECT]
        with (patch("sys.argv", args), patch.dict(os.environ), patch.object(os, "getuid", return_value=1201),
              patch.object(proof.owners, "user_run") as runtime):
            with self.assertRaisesRegex(RuntimeError, "no-NIC QEMU guest"):
                proof.main()
            runtime.assert_not_called()

    def test_literal_config_and_independent_subject(self):
        self.assertEqual(len(proof.selected_config(CONFIG, ACCOUNT, SUBJECT)), 1)
        for field, value in (("socket", "/run/user/1201/podman//podman.sock"), ("owner_uid", 1202)):
            config = copy.deepcopy(CONFIG)
            config["instances"][0][field] = value
            with self.assertRaises(RuntimeError):
                proof.selected_config(config, ACCOUNT, SUBJECT)
        with self.assertRaises(RuntimeError):
            proof.selected_config(CONFIG, ACCOUNT, "b" * 64)

    def test_subject_requires_exact_stock_version_and_isolated_network(self):
        subject = {"Id": SUBJECT, "Name": proof.watcher.NAME, "Pod": "", "Image": proof.owners.IMAGE,
                   "HostConfig": {"NetworkMode": "none"}, "State": {"Status": "running", "Running": True, "Pid": 61}}
        with patch.object(proof.owners, "user_run", side_effect=["5.4.2 5.4.2", "true", SUBJECT,
                                                                json.dumps([subject])]):
            proof.check_subject(ACCOUNT, SUBJECT)
        with patch.object(proof.owners, "user_run", return_value="5.4.2 5.4.1") as read:
            with self.assertRaises(RuntimeError):
                proof.check_subject(ACCOUNT, SUBJECT)
            self.assertEqual(read.call_count, 1)
        subject["HostConfig"]["NetworkMode"] = "host"
        with patch.object(proof.owners, "user_run", side_effect=["5.4.2 5.4.2", "true", SUBJECT,
                                                                json.dumps([subject])]):
            with self.assertRaises(RuntimeError):
                proof.check_subject(ACCOUNT, SUBJECT)

    def trial(self, problem=None):
        sources = proof.selected_config(CONFIG, ACCOUNT, SUBJECT)
        target = {"kind": "container", "id": sources[0]["targets"][0]}
        common = {"target": target, "display_name": proof.watcher.NAME, "owner_uid": 1201,
                  "runtime": "podman", "instance": "live"}
        live = {"revision": "c" * 64, "endpoints": {"live": "online"}, "workloads": [
            {**common, "coverage": "unsupported", "reason": "first_packet_unverified", "incarnation": "d" * 64}
        ]}
        offline = {"revision": live["revision"] if problem == "stale" else "e" * 64,
                   "endpoints": {"live": "offline"}, "workloads": [
                       {**common, "coverage": "offline", "reason": "runtime_offline", "incarnation": None}
                   ]}
        connector = Mock()
        connector.getsockopt.return_value = proof.wire.CREDS.pack(1, 0, 0)
        held = {"generation": 3}
        release = {"version": 1, "boot": BOOT, "watcher": "worker", "owner": 1201,
                   "sources": sources, "held": held, "flushed": 1, "nonce": [1] * 16}
        challenge = {**release, "nonce": [2] * 16}

        def replies(reader_lock, witness_lock):
            yield SENDER, {"kind": "live_ready", "boot": BOOT, "watcher": "worker",
                           "frame": {"version": 1, "kind": "snapshot", "sequence": 1, "report": live}}
            self.assertEqual(json.loads(connector.sendall.call_args.args[0]), {"kind": "release", "request": release})
            fcntl.flock(reader_lock, fcntl.LOCK_UN)
            yield SENDER, {"kind": "released", "echo": challenge if problem == "release" else release}
            self.assertFalse(proof.acquire(witness_lock), "Controller must hold EX before asking for evidence")
            self.assertEqual(json.loads(connector.sendall.call_args.args[0]), challenge)
            sender = (56, 0, 0) if problem == "worker" else SENDER
            yield sender, {"kind": "evidence", "echo": challenge,
                           "frame": {"version": 1, "kind": "snapshot", "sequence": 2, "report": offline}}
            self.assertFalse(proof.acquire(witness_lock), "Controller must keep EX through done")
            connector.sendall.assert_called_with(b"done\n")
            yield None, None

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lease"
            path.touch()
            with path.open("rb") as lock, path.open("rb") as reader, path.open("rb") as witness:
                fcntl.flock(reader, fcntl.LOCK_SH)
                with (patch.object(proof.wire, "receive", side_effect=replies(reader, witness)),
                      patch.object(proof.wire, "inspect_worker", return_value=[4, 5]) as inspect,
                      patch.object(proof.wire, "wait_exit") as exited,
                      patch.object(proof.os, "pidfd_open", side_effect=lambda _: os.dup(reader.fileno())),
                      patch.object(proof.select, "select", return_value=([], [], [])),
                      patch.object(proof.secrets, "token_bytes", side_effect=[bytes([1] * 16), bytes([2] * 16)]),
                      patch.object(proof.owners, "user_run") as runtime,
                      patch("builtins.print")):
                    if problem:
                        reason = {"release": "exact release", "worker": "exact offline challenge",
                                  "stale": "fresh offline report revision"}[problem]
                        with self.assertRaisesRegex(RuntimeError, reason):
                            proof.exchange(connector, lock, ACCOUNT, sources, BOOT, lambda: held)
                        exited.assert_not_called()
                    else:
                        proof.exchange(connector, lock, ACCOUNT, sources, BOOT, lambda: held)
                        self.assertEqual(inspect.call_count, 2)
                        exited.assert_called_once()
                    runtime.assert_not_called()

    def test_live_handoff_keeps_exclusive_lock_until_done(self):
        self.trial()

    def test_wrong_release_echo_changed_worker_and_stale_offline_revision_fail(self):
        for problem in ("release", "worker", "stale"):
            with self.subTest(problem=problem):
                self.trial(problem)


if __name__ == "__main__":
    unittest.main()
