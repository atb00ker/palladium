"""Check the disposable fixture's gates without a VM, root or Docker."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import docker_guard_recovery as proof

BOOT = "a5059be1-7cd0-4224-9c31-b7167c07759d"


class GuestSafety(unittest.TestCase):
    def test_refuse_unprivileged_or_non_qemu(self):
        with patch.object(proof.os, "getuid", return_value=1000), patch.object(proof, "run") as run:
            self.assertRaises(RuntimeError, proof.require_guest, True)
            run.assert_not_called()
        with patch.object(proof.os, "getuid", return_value=0), patch.object(
            proof.os, "geteuid", return_value=0
        ), patch.object(proof, "run", return_value="none") as run:
            self.assertRaises(RuntimeError, proof.require_guest, True)
            run.assert_called_once_with("systemd-detect-virt", "--vm")

    def test_no_writes_when_guest_missing_opt_in(self):
        with patch("sys.argv", ["fixture", "--disposable-guest", "prepare"]), patch.object(
            proof, "require_guest", side_effect=RuntimeError("no marker")
        ), patch.object(Path, "read_text", return_value=BOOT), patch.object(
            Path, "mkdir"
        ) as mkdir, patch.object(proof, "prepare") as prepare:
            self.assertRaisesRegex(RuntimeError, "no marker", proof.main)
            mkdir.assert_not_called()
            prepare.assert_not_called()

    def test_supervised_start_requires_offline_guest_before_writes(self):
        with patch("sys.argv", ["fixture", "--disposable-guest", "supervised-start"]), patch.object(
            proof, "preflight"
        ) as preflight, patch.object(Path, "read_text", return_value=BOOT), patch.object(
            Path, "iterdir", return_value=[]
        ), patch.object(proof, "run", side_effect=["[]", "[{}]"]), patch.object(
            Path, "mkdir"
        ) as mkdir, patch.object(proof, "supervised_start") as start:
            self.assertRaisesRegex(RuntimeError, "default route", proof.main)
            preflight.assert_called_once_with(True, BOOT)
            mkdir.assert_not_called()
            start.assert_not_called()

    def test_live_init_requires_only_the_expected_egress_program(self):
        group = Path("/sys/fs/cgroup/parent.slice")
        state = {"Pid": 55, "Running": True}
        expected = "0::/parent.slice/docker-id.scope\n"
        with patch.object(Path, "stat"), patch.object(Path, "read_text", return_value=expected), patch.object(
            proof, "run"
        ) as run:
            for programs in ([3], [], [4], [3, 4], [3, 3]):
                run.return_value = proof.json.dumps([
                    {"attach_type": "cgroup_inet_egress", "id": pid} for pid in programs
                ])
                if programs == [3]:
                    proof.verify_running("id", state, group, 3)
                else:
                    self.assertRaises(RuntimeError, proof.verify_running, "id", state, group, 3)
                run.assert_called_with("bpftool", "-j", "cgroup", "show",
                                       str(group / "docker-id.scope"), "effective")

    def test_refuse_existing_container_and_same_boot(self):
        with tempfile.TemporaryDirectory() as root, patch.object(
            proof, "STATE", Path(root) / "state"
        ), patch.object(proof, "require_guest"), patch.object(proof, "docker", return_value="a" * 64):
            self.assertRaisesRegex(RuntimeError, "unused Docker", proof.preflight, True, BOOT)
            proof.save(proof.STATE, {"boot": BOOT, "cases": []})
            self.assertRaisesRegex(RuntimeError, "real guest reboot", proof.preflight, False, BOOT)

    def test_never_replace_records_or_follow_symlinks(self):
        with tempfile.TemporaryDirectory() as root:
            marker = Path(root) / "marker"
            link = Path(root) / "link"
            proof.save(marker, b"original")
            link.symlink_to(marker)
            for path in (marker, link):
                self.assertRaises(FileExistsError, proof.save, path, b"changed")
            self.assertEqual(marker.read_bytes(), b"original")

    def test_changed_approval_or_boot_blocks_staging(self):
        with tempfile.TemporaryDirectory() as root, patch.object(proof, "RESTORE", Path(root)):
            subject = "a" * 64
            assignment = Path(root) / f"{subject}.assignment"
            seal = Path(root) / f"{subject}.json"
            proof.save(assignment, b"approved")
            intent = {"container_id": subject, "generation": 1,
                      "assignment": list(bytes.fromhex(proof.digest(assignment)))}
            proof.save(seal, intent)
            proof.save(Path(root) / f"{subject}.attempt", {
                "version": 1, "boot_id": BOOT, "instance": proof.INSTANCE,
                "subject": intent, "seal": list(bytes.fromhex(proof.digest(seal))),
            })
            proof.verify_record(subject, BOOT, assignment)
            self.assertRaises(RuntimeError, proof.verify_record, subject, "wrong", assignment)
            assignment.write_bytes(b"changed")
            self.assertRaises(RuntimeError, proof.verify_record, subject, BOOT, assignment)

    def test_only_normal_refusal_counts(self):
        with patch.object(proof.subprocess, "run") as run:
            for status in (0, 2, -9):
                run.return_value.returncode = status
                self.assertRaises(RuntimeError, proof.run, "adapter", refused=True)
