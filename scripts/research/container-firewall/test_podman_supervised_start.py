"""Check supervised Podman fixture gates without a guest or root."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import podman_supervised_start as proof


class SupervisedFixture(unittest.TestCase):
    def test_requires_root_and_qemu_before_provisioning(self):
        with patch.object(proof.os, "getuid", return_value=1000), patch.object(proof, "run") as run:
            self.assertRaises(RuntimeError, proof.require_guest)
            run.assert_not_called()
        with patch.object(proof.os, "getuid", return_value=0), patch.object(
            proof.os, "geteuid", return_value=0
        ), patch.object(proof, "run", return_value="none") as run:
            self.assertRaises(RuntimeError, proof.require_guest)
            run.assert_called_once_with("systemd-detect-virt", "--vm")

    def test_refuse_networked_guest_or_prior_records(self):
        with patch.object(proof.os, "getuid", return_value=0), patch.object(
            proof.os, "geteuid", return_value=0
        ), patch.object(proof, "run", return_value="qemu"), patch.object(
            proof, "private"
        ), patch.object(Path, "iterdir", return_value=[]), patch.object(
            proof.os, "listdir", return_value=["lo", "eth0"]
        ) as devices, patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=0o40700, st_uid=0)):
            self.assertRaisesRegex(RuntimeError, "loopback", proof.require_guest)
            devices.return_value = ["lo"]
            with patch.object(proof.os.path, "lexists", return_value=True):
                self.assertRaisesRegex(RuntimeError, "existing records", proof.require_guest)

    def test_no_provisioning_if_gate_fails(self):
        with patch("sys.argv", ["fixture", "--disposable-guest"]), patch.object(
            proof, "require_guest", side_effect=RuntimeError("refused")
        ), patch.object(proof, "prepare") as prepare:
            self.assertRaises(RuntimeError, proof.main)
            prepare.assert_not_called()

    def test_prepare_preserves_id_and_stages_exact_target(self):
        subject = "a" * 64
        nonce = "b" * 32
        target = {"kind": "container", "id": "c" * 64}
        report = {"workloads": [{
            "target": target, "instance": proof.INSTANCE,
            "display_name": f"pd138-supervised-{nonce[:12]}", "reason": "container_stopped",
        }]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            staged = root / "staged"
            with patch.multiple(proof, STAGED=staged, PINS=root / "pins", RESTORE=root / "restore",
                                ANCHOR=root / "anchor", CONFIG=root / "config"), patch.object(
                proof, "run", side_effect=["", json.dumps(report), "", "{}"]
            ), patch.object(proof, "podman", side_effect=["", subject]), patch.object(proof, "private") as private:
                self.assertEqual(proof.prepare(nonce, f"palladium{nonce}.slice"), subject)
                self.assertEqual(proof.staged_target(subject), target)
                assignment = staged / f"{subject}.json"
                private.assert_called_once_with(assignment)
                record = json.loads(assignment.read_bytes())
                record["container_id"] = "d" * 64
                assignment.write_text(json.dumps(record))
                self.assertRaisesRegex(RuntimeError, "does not match", proof.staged_target, subject)

    def test_service_exit_without_result_is_not_success(self):
        status = "MainPID=0\nExecMainPID=19\nExecMainStatus=0\nSubState=exited\nResult=success"
        with patch.object(proof, "run", return_value=status) as run, patch.object(
            Path, "is_file", return_value=False
        ) as result:
            self.assertRaises(RuntimeError, proof.wait_result, "unit", Path("result"))
            result.return_value = True
            self.assertEqual(proof.wait_result("unit", Path("result")), 19)
            run.return_value = status.replace("ExecMainStatus=0", "ExecMainStatus=1")
            self.assertRaises(RuntimeError, proof.wait_result, "unit", Path("result"))

    def test_receipt_requires_only_the_recorded_conmon_after_exit(self):
        receipt = {"monitor": {"pid": 53, "directory": [4, 44]}}
        with patch.object(Path, "stat", return_value=SimpleNamespace(st_dev=4, st_ino=44)), patch.object(
            Path, "read_text", return_value="53\n"
        ) as members, patch.object(Path, "samefile", return_value=True) as matches:
            proof.verify_monitor("unit", receipt)
            members.return_value = "53\n55\n"
            self.assertRaises(RuntimeError, proof.verify_monitor, "unit", receipt)
            members.return_value = "53\n"
            matches.return_value = False
            self.assertRaises(RuntimeError, proof.verify_monitor, "unit", receipt)

    def test_live_child_needs_exact_effective_egress(self):
        record = [{"Id": "id", "State": {"Pid": 55, "Running": True}}]
        child = "/sys/fs/cgroup/parent/libpod-id.scope/container"
        args = ("id", "parent", {"process": [55, 42, 42], "network": [3, 42]}, 91)
        with patch.object(proof, "podman", return_value=json.dumps(record)), patch.object(
            Path, "stat", return_value=SimpleNamespace(st_dev=3, st_ino=42)
        ), patch.object(Path, "read_text", return_value="0::/parent/libpod-id.scope/container\n"), patch.object(
            proof, "run"
        ) as run:
            for ids in ([], [90], [91, 92], [91]):
                run.return_value = json.dumps([{"attach_type": proof.EGRESS, "id": n} for n in ids])
                if ids == [91]:
                    proof.verify_child(*args)
                    run.assert_called_with("bpftool", "-j", "cgroup", "show", child, "effective")
                else:
                    self.assertRaises(RuntimeError, proof.verify_child, *args)
            args[2]["network"] = [3, 41]
            self.assertRaisesRegex(RuntimeError, "namespace", proof.verify_child, *args)

    def test_public_sample_requires_coherent_unsupported_workload(self):
        target = {"kind": "container", "id": "a" * 64}
        revisions = dict(zip(proof.REVISIONS, ("watcher:report", "daemon:rules", "daemon:status")))
        row = {
            "target": target, "instance": proof.INSTANCE, "runtime": "podman", "owner_uid": 0,
            "coverage": "unsupported", "reason": "first_packet_unverified", "incarnation": "watcher:" + "b" * 64,
        }
        caps = {"workload_kinds": ["application", "container"], "revisions": revisions}
        workloads = {**revisions, "workloads": [row]}
        rules = {**revisions, "rules": []}

        def sample(later=caps):
            with patch.object(proof, "public_read", side_effect=[caps, workloads, rules, later]):
                return proof.public_sample(42, target)

        self.assertEqual(sample(), (tuple(revisions.values()), row["incarnation"]))
        self.assertIsNone(sample({**caps, "revisions": {**revisions, "inventory_revision": "new:report"}}))
        rules["rules"].append({"target": target})
        self.assertRaisesRegex(RuntimeError, "public rules", sample)
        rules["rules"].clear()
        row["incarnation"] = "foreign-watcher:" + "b" * 64
        self.assertRaisesRegex(RuntimeError, "unsupported", sample)
        row["incarnation"] = "watcher:" + "b" * 64
        row["coverage"] = "active"
        self.assertRaisesRegex(RuntimeError, "unsupported", sample)
