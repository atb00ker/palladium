"""Check the disposable fixture's gates without a VM, root or Docker."""

import io
import json
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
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

    def test_completed_boot_refuses_network_before_runner(self):
        with patch("sys.argv", ["fixture", "--disposable-guest", "completed-after-reboot"]), patch.object(
            Path, "read_text", return_value=BOOT
        ), patch.object(proof, "require_offline", side_effect=RuntimeError("default route")), patch.object(
            proof, "completed_after_reboot"
        ) as resume:
            self.assertRaisesRegex(RuntimeError, "default route", proof.main)
            resume.assert_not_called()

    def test_completed_metadata_reports_only_fixed_labels_and_refuses_drift(self):
        case = {"id": "a" * 64, "name": "pd138-fixture"}
        endpoint = {"NetworkID": "", "IPAddress": ""}
        record = {"Id": case["id"], "Name": "/" + case["name"], "Image": proof.IMAGE, "Created": "time",
                  "State": {"Status": "exited", "Pid": 0, "Running": False, "Restarting": False,
                            "Paused": False, "Dead": False},
                  "Config": {}, "HostConfig": {}, "NetworkSettings": {"Networks": {"pd131": endpoint}}}
        engine = {"ID": "engine", "ServerVersion": "26", "DockerRootDir": "/var/lib/docker", "Driver": "overlay2",
                  "CgroupDriver": "systemd", "CgroupVersion": "2", "Runtimes": {"palladium": {"path": proof.ADAPTER}}}
        network = {"Id": "network", "IPAM": {"Config": []}, "Containers": {}}
        projection = {"container": {"name": record["Name"], "created": record["Created"], "config": {},
                                    "host_config": {}, "endpoint": endpoint},
                      "engine": {"id": "engine", "version": "26", "data_root": "/var/lib/docker",
                                 "storage_driver": "overlay2", "cgroup_driver": "systemd", "cgroup_version": "2",
                                 "runtime": {"path": proof.ADAPTER}},
                      "network": {"Id": "network", "IPAM": {"Config": []}}}
        seal = {"metadata": list(bytes.fromhex(proof.canonical_hash(projection))), "target": {"id": "b" * 64}}
        with tempfile.TemporaryDirectory() as root:
            socket = Path(root) / "docker.sock"
            socket.touch()
            def responses():
                return iter([json.dumps([record]), json.dumps(engine), json.dumps([network])])

            with patch.object(proof, "DOCKER_SOCKET", socket), patch.object(
                proof, "docker", side_effect=lambda *args: next(replies)
            ), patch.object(proof, "run") as verify:
                replies = responses()
                _, earlier = proof.stopped_evidence(case, seal, None, "before-first-start")
                old_profile = {key: value for key, value in earlier.items() if key != "host_config_fields"}
                replies = responses()
                _, restored = proof.stopped_evidence(case, seal, old_profile, "after-reboot")
                self.assertEqual(restored, earlier)
                verify.reset_mock()
                endpoint["IPAddress"] = "192.0.2.9"
                replies = responses()
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertRaisesRegex(RuntimeError, "unverified metadata", proof.stopped_evidence,
                                           case, seal, earlier, "after-first-exit")
                self.assertEqual(output.getvalue(), "DOCKER_COMPLETION_METADATA_UNVERIFIED after-first-exit "
                                 "container.endpoint,endpoint.IPAddress\n")
                verify.assert_not_called()
                endpoint["IPAddress"] = ""
                record["HostConfig"] = {"Runtime": "value not to log", "unlisted_private_key": "secret value"}
                replies = responses()
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertRaisesRegex(RuntimeError, "unverified metadata", proof.stopped_evidence,
                                           case, seal, earlier, "after-first-exit")
                self.assertEqual(output.getvalue(), "DOCKER_COMPLETION_METADATA_UNVERIFIED after-first-exit "
                                 "container.host_config,host_config.Runtime:added,host_config.other:added\n")
                verify.assert_not_called()

    def test_completion_metadata_reports_only_fixed_categories(self):
        case = {"id": "a" * 64, "name": "known-subject"}
        bridge = "b" * 64
        endpoint = {"DNSNames": [case["name"], case["id"][:12]], "NetworkID": bridge}
        host = {"OomKillDisable": False, "PrivateField": "opaque"}
        record = {"HostConfig": host, "NetworkSettings": {"Networks": {"pd131": endpoint}}}
        self.assertEqual(proof.metadata_shape(record, case, bridge),
                         {"oom_kill_disable": "false", "network_id": "matching", "dns_names": "subject-only"})
        endpoint["DNSNames"] = ["unexpected-private-name"]
        endpoint["NetworkID"] = ""
        host["OomKillDisable"] = None
        self.assertEqual(proof.metadata_shape(record, case, bridge),
                         {"oom_kill_disable": "null", "network_id": "empty", "dns_names": "other"})
        endpoint.clear()
        host.clear()
        self.assertEqual(proof.metadata_shape(record, case, bridge),
                         {"oom_kill_disable": "missing", "network_id": "missing", "dns_names": "missing"})

    def test_completion_metadata_refuses_stale_created_readback_after_exit(self):
        case = {"id": "a" * 64, "name": "known-subject"}
        common = {"Id": case["id"], "Name": "/" + case["name"], "Created": "recorded"}
        cli = common | {"State": {"Status": "exited", "Pid": 0}}
        engine = common | {"State": {"Status": "created", "Pid": 0}}
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Path(directory) / "engine.sock"
            endpoint.touch()
            with patch.object(proof, "DOCKER_SOCKET", endpoint), patch.object(
                proof, "docker", side_effect=[json.dumps([{"Id": "b" * 64}]), json.dumps([cli])]
            ), patch.object(proof, "docker_engine_inspect", return_value=engine), redirect_stdout(io.StringIO()) as log:
                with self.assertRaisesRegex(RuntimeError, "lost the stopped subject"):
                    proof.observe_completion_metadata(case, "after-first-exit", 1, "prior start")
                self.assertEqual(log.getvalue(), "")

    def test_host_config_hashes_keep_types_presence_and_unknown_keys_distinct(self):
        before = proof.host_config_hashes({"ConsoleSize": [0, 0], "Mounts": [], "Runtime": "palladium",
                                          "PrivateOldField": {"count": 1}})
        after = proof.host_config_hashes({"Binds": [], "ConsoleSize": [False, 0], "Runtime": None,
                                         "PrivateNewField": {"count": 1}})
        self.assertEqual(set(before), {*proof.HOST_CONFIG_FIELDS, "other"})
        self.assertEqual(set(after), set(before))
        self.assertNotEqual(before["ConsoleSize"][1], after["ConsoleSize"][1])
        self.assertEqual(proof.host_config_changes(before, after), [
            "host_config.Binds:added",
            "host_config.ConsoleSize:different",
            "host_config.Mounts:removed",
            "host_config.Runtime:null",
            "host_config.other:different",
        ])
        self.assertEqual(proof.host_config_changes(None, after), [])
        self.assertEqual(proof.host_config_changes(after, after), [])

    def test_host_config_diagnostic_names_oom_drift_and_reads_older_snapshots(self):
        before = proof.host_config_hashes({"OomKillDisable": False, "Unknown": True})
        after = proof.host_config_hashes({"OomKillDisable": None, "Unknown": True})
        self.assertEqual(proof.host_config_changes(before, after), ["host_config.OomKillDisable:null"])

        # Earlier fixtures distilled unlisted fields into "other".
        before.pop("OomKillDisable")
        before["other"][1] = proof.canonical_hash({"OomKillDisable": False, "Unknown": True})
        self.assertEqual(proof.host_config_changes(before, after), ["host_config.other:different"])

    def test_completed_after_reboot_uses_real_command_return_types(self):
        for drift in (False, True):
            with self.subTest(drift=drift):
                self.check_completed_after_reboot(drift)

    def check_completed_after_reboot(self, drift):
        subject, nonce = "a" * 64, "b" * 32
        request, token = "c" * 64, "d" * 64
        successor, delayed = "e" * 64, "f" * 64
        case = {"id": subject, "nonce": nonce, "name": f"pd138-{nonce}"}
        new_boot = "b5059be1-7cd0-4224-9c31-b7167c07759d"
        marker, next_marker = [1, 2, token], [1, 3, "1" * 64]
        saved = {"mode": "completed", "boot": BOOT, "case": case, "approval": {},
                 "marker": marker, "request": request, "started": "old start", "profile": {}}
        before = {"Status": "exited", "StartedAt": "old start"}
        after = {"Status": "exited", "StartedAt": "new start", "FinishedAt": "new finish",
                 "ExitCode": 0, "Error": ""}
        docker = ("/usr/bin/docker", "--host", "unix:///run/docker.sock")
        start = (proof.ADAPTER, "supervised-start")
        commands = [
            (docker + ("ps", "--all", "--quiet", "--no-trunc"), 0, subject),
            (("systemctl", "start", f"palladium{nonce}.slice"), 0, ""),
            ((proof.ADAPTER, "stage-restore", subject), 0, ""),
            ((proof.ADAPTER, "restore-guard", subject), 0, ""),
            (start + (request, "initial", subject), 0, "replayed exited"),
            (start + (request, token, subject), 1, ""),
            (start + (successor, "initial", subject), 1, ""),
        ]
        if not drift:
            commands.extend([
                (start + (successor, token, subject), 0, "exited"),
                (start + (request, "initial", subject), 1, ""),
                (start + (delayed, token, subject), 1, ""),
                (docker + ("rm", subject), 0, subject),
                ((proof.ADAPTER, "retire", subject), 0, ""),
            ])
        expected = iter(commands)
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            paths = {"STATE": root / "state.json", "CONFIG": root / "inventory.json", "RESTORE": root / "records",
                     "STAGED": root / "staged", "PINS": root / "pins"}
            stack.enter_context(patch.multiple(proof, **paths))
            proof.RESTORE.mkdir()
            proof.save(proof.STATE, saved)
            proof.save(proof.CONFIG, proof.inventory([case]))
            proof.save(proof.RESTORE / f"{subject}.json", {})
            proof.save(proof.RESTORE / f"{subject}.assignment", b"original enrollment")

            def invoke(args, **kwargs):
                command, status, stdout = next(expected)
                self.assertEqual(args, command)
                self.assertTrue(kwargs["text"])
                if args[1] == "stage-restore":
                    proof.save(proof.STAGED / f"{subject}.json", b"original enrollment")
                if args[1] == "restore-guard":
                    (proof.PINS / nonce).mkdir()
                if args[1] == "retire":
                    (proof.PINS / nonce).rmdir()
                return SimpleNamespace(returncode=status, stdout=stdout + "\n")

            def observe(current_case, seal, profile, phase):
                if drift and phase == "before-successor":
                    raise RuntimeError("stopped metadata changed")
                return (after if phase in ("after-successor-exit", "after-delayed-requests") else before), {}

            for name, options in (
                ("require_guest", {}), ("private", {}), ("protected_approvals", {"return_value": {}}),
                ("stopped_evidence", {"side_effect": observe}), ("empty_block_guard", {"return_value": (1, 2)}),
                ("completed_evidence", {"side_effect": [marker, marker, next_marker, next_marker, next_marker]}),
            ):
                stack.enter_context(patch.object(proof, name, **options))
            stack.enter_context(patch.object(proof.secrets, "token_hex", side_effect=[successor, delayed]))
            stack.enter_context(patch.object(proof.subprocess, "run", side_effect=invoke))
            output = io.StringIO()
            with redirect_stdout(output):
                if drift:
                    self.assertRaisesRegex(RuntimeError, "metadata changed", proof.completed_after_reboot, new_boot)
                    self.assertTrue((proof.PINS / nonce).is_dir())
                else:
                    proof.completed_after_reboot(new_boot)
                    self.assertIn("stale requests refused and guard retired", output.getvalue())
            self.assertIsNone(next(expected, None))

    def test_completed_guard_requires_prefix_map_from_attached_program(self):
        case = {"nonce": "a" * 32}
        prefix_rows = [{"key": [f"0x{byte:02x}" for byte in
                                (8).to_bytes(4, proof.sys.byteorder) + bytes([family]) + bytes(19)],
                        "value": ["0x00"]} for family in (4, 6)]
        with tempfile.TemporaryDirectory() as root:
            group = Path(root)
            (group / "cgroup.events").write_text("populated 0\n")
            (group / "cgroup.stat").write_text("nr_descendants 0\n")
            with patch.object(proof, "pinned", return_value=(group, 6)), patch.object(proof, "run") as run:
                for maps in ([7, 8], [8, 9]):
                    run.side_effect = [
                        json.dumps({"id": 7, "type": "lpm_trie", "frozen": 1}),
                        json.dumps({"id": 6, "map_ids": maps}),
                        json.dumps(prefix_rows),
                    ]
                    if 7 in maps:
                        self.assertEqual(proof.empty_block_guard(case), (group.stat().st_ino, 6))
                    else:
                        self.assertRaisesRegex(RuntimeError, "original frozen", proof.empty_block_guard, case)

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
