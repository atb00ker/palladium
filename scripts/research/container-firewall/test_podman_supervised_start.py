"""Check supervised Podman fixture gates without a guest or root."""

import json
import os
import socket
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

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
        for flags in ([], ["--guard-window", "--installed-status"], ["--natural-exit", "--installed-status"]):
            with patch("sys.argv", ["fixture", "--disposable-guest", *flags]), patch.object(
                proof, "require_guest", side_effect=RuntimeError("refused")
            ), patch.object(proof, "prepare") as prepare, patch.object(proof, "daemon_pid") as daemon:
                self.assertRaises(RuntimeError, proof.main)
                prepare.assert_not_called()
                daemon.assert_not_called()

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

    def test_inventory_absence_requires_distinct_wire_forms(self):
        policy = ("rule", "status")
        revisions = dict(zip(proof.REVISIONS[1:], policy))
        caps = {"workload_kinds": ["application"], "revisions": revisions}
        workloads = {**revisions, "workloads": []}
        rules = {**revisions, "rules": [], "inventory_revision": None}
        target = {"kind": "container", "id": "a" * 64}

        def absent():
            with patch.object(proof, "public_read", side_effect=[caps, workloads, rules, caps]):
                return proof.inventory_absent(42, target, policy, 50)

        self.assertTrue(absent())
        workloads["inventory_revision"] = None
        self.assertFalse(absent())
        del workloads["inventory_revision"]
        del rules["inventory_revision"]
        self.assertFalse(absent())
        rules["status_revision"] = "changed"
        self.assertRaisesRegex(RuntimeError, "revision changed", absent)

    def test_validate_uses_exact_read_only_request(self):
        target = {"kind": "container", "id": "a" * 64}
        rule = {"mode": "block", "sites": []}
        with patch.object(proof, "public_request", return_value={"ok": False, "error": {"code": "stale_target"}}) as ask:
            proof.validate_block(42, target, rule, "rules", "incarnation", 50, error="stale_target")
            ask.assert_called_once_with(42, "validate", 50, target=target, rule=rule,
                                        expected_revision="rules", expected_incarnation="incarnation")
            self.assertRaisesRegex(RuntimeError, "unavailable", proof.validate_block,
                                   42, target, rule, "rules", "incarnation", 50, error="unavailable")

    def test_inventory_cycle_restores_socket_and_rejects_old_identity(self):
        target = {"kind": "container", "id": "a" * 64}
        rule = {"mode": "block", "sites": []}
        initial = (("old:report", "rules", "status"), "old:incarnation")
        restored = (("new:report", "rules", "status"), "new:incarnation")
        for fail in (True, False):
            with (
                self.subTest(fail=fail),
                patch.object(proof, "staged_assignment", return_value={"target": target, "rule": rule}),
                patch.object(proof, "public_sample", side_effect=[initial, restored, restored]),
                patch.object(proof, "inventory_absent", return_value=True),
                patch.object(proof, "public_read", return_value={"confirmed": "policy"}),
                patch.object(proof, "remaining", return_value=7),
                patch.object(proof, "validate_block") as validate,
                patch.object(proof, "run") as run,
            ):
                observer = Mock()
                args = (42, "subject", target, initial, 50, observer)
                if fail:
                    validate.side_effect = [None, RuntimeError("unexpected outage reply")]
                    self.assertRaisesRegex(RuntimeError, "unexpected outage reply", proof.inventory_cycle, *args)
                    observer.assert_not_called()
                else:
                    proof.inventory_cycle(*args)
                    validate.assert_has_calls([
                        call(42, target, rule, "rules", "old:incarnation", 50),
                        call(42, target, rule, "rules", "old:incarnation", 50, error="unavailable"),
                        call(42, target, rule, "rules", "old:incarnation", 50, error="stale_target"),
                        call(42, target, rule, "rules", "new:incarnation", 50),
                    ])
                    self.assertEqual(observer.call_args_list, [call(50), call(50)])
                self.assertEqual(run.call_args_list, [
                    call("systemctl", "stop", proof.INVENTORY_UNIT, timeout=7),
                    call("systemctl", "start", proof.INVENTORY_UNIT, timeout=10),
                ])


class NaturalExit(unittest.TestCase):
    def test_requires_the_original_init_exit_and_preserves_receipts_and_guard(self):
        target = {"kind": "container", "id": "a" * 64}
        subject = "b" * 64
        rule = {"mode": "block", "sites": []}
        initial = (("watcher:live", "rules", "status"), "watcher:incarnation")
        stopped = (("watcher:stopped", "rules", "status"), None)
        receipt = {"process": [55], "monitor": {"pid": 56}}
        started = "2026-12-30T00:00:00Z"
        refusal = SimpleNamespace(returncode=1, stdout="", stderr="Palladium: init_unverified observation failed")
        for failure, message in (
            ("timeout", "did not exit"), ("identity", "same supervised container"),
            ("observer", "private observation to refuse"), ("guard", "parent guard or records"),
            ("receipts", "parent guard or records"), (None, ""),
        ):
            with self.subTest(failure=failure), ExitStack() as stack:
                def mock(name, **kwargs):
                    return stack.enter_context(patch.object(proof, name, **kwargs))

                held, exited = Mock(), Mock()
                held.poll.side_effect = [[], [(7, proof.select.POLLIN)]]
                exited.poll.return_value = [] if failure == "timeout" else [(7, proof.select.POLLIN)]
                stack.enter_context(patch.object(proof.select, "poll", side_effect=[held, exited]))
                stack.enter_context(patch.object(proof.os, "pidfd_open", side_effect=[7, 8, 9], create=True))
                close = stack.enter_context(patch.object(proof.os, "close"))
                stack.enter_context(patch.object(Path, "read_text", return_value="populated 0\n"))
                mock("pin_endpoint", return_value=nullcontext((6, [1, 2])))
                mock("identity", return_value=[1, 2])
                mock("policy_sample", return_value=({}, {}, {}))
                mock("remaining", return_value=10)
                mock("staged_assignment", return_value={"rule": rule, "target": target, "nonce": [1] * 16})
                mock("public_sample", side_effect=[initial, stopped, stopped])
                mock("verify_remote", return_value={"StartedAt": started})
                mock("verify_monitor")
                mock("verify_child")
                validate = mock("validate_block")
                mock("observe_guard", return_value=True)
                mock("observe_init", return_value=refusal if failure != "observer" else
                     SimpleNamespace(returncode=0, stdout="init_guard_observed ", stderr=""))
                record = {"Id": subject, "State": {"Status": "exited", "Pid": 0, "Running": False,
                                                  "ExitCode": 0, "StartedAt": started}}
                mock("podman", return_value=json.dumps([record]))
                mock("remote_record", return_value={**record, "Id": "c" * 64} if failure == "identity" else record)
                mock("pinned", side_effect=[91, 92 if failure == "guard" else 91])
                mock("launch_evidence", side_effect=["original", "changed" if failure == "receipts" else "original"])
                args = (42, subject, target, initial, 50, receipt, 91)
                if failure:
                    self.assertRaisesRegex(RuntimeError, message, proof.natural_exit, *args)
                else:
                    proof.natural_exit(*args)
                    validate.assert_has_calls([
                        call(42, target, rule, "rules", "watcher:incarnation", 50),
                        call(42, target, rule, "rules", "watcher:incarnation", 50, error="stale_target"),
                    ])
                exited.register.assert_called_once_with(7, proof.select.POLLIN)
                self.assertEqual(close.call_args_list, [call(9), call(8), call(7)])


class EngineRestart(unittest.TestCase):
    target = {"kind": "container", "id": "a" * 64}
    rule = {"mode": "block", "sites": []}
    initial = (("watcher:online", "rules", "status"), "watcher:original")
    outage = (("watcher:offline", "rules", "status"), None)
    restored = (("watcher:recovered", "rules", "status"), "watcher:fresh")
    saved = ({}, {}, {"confirmed": "policy"})

    def test_flag_requires_installed_status_and_excludes_inventory_restart(self):
        for flags in (["--engine-restart"], ["--engine-restart", "--inventory-restart", "--installed-status"],
                      ["--guard-window"], ["--guard-window", "--inventory-restart", "--installed-status"],
                      ["--guard-window", "--engine-restart", "--installed-status"], ["--natural-exit"],
                      ["--natural-exit", "--guard-window", "--installed-status"]):
            with self.subTest(flags=flags), patch("sys.argv", ["fixture", "--disposable-guest", *flags]), patch(
                "sys.stderr"
            ), patch.object(proof, "require_guest") as guest:
                with self.assertRaises(SystemExit) as error:
                    proof.main()
                self.assertEqual(error.exception.code, 2)
                guest.assert_not_called()

    def test_offline_row_keeps_exact_owner_target_and_watcher(self):
        row = {"target": self.target, "instance": proof.INSTANCE, "runtime": "podman", "owner_uid": 0,
               "coverage": "offline", "reason": "runtime_offline", "incarnation": None}
        revisions = dict(zip(proof.REVISIONS, self.outage[0]))
        caps = {"workload_kinds": ["application", "container"], "revisions": revisions}
        workloads = {**revisions, "workloads": [row]}
        rules = {**revisions, "rules": []}

        def sample(later=caps, reason="runtime_offline"):
            with patch.object(proof, "public_read", side_effect=[caps, workloads, rules, later]):
                return proof.public_sample(42, self.target, 50, watcher="watcher", offline_reason=reason)

        self.assertEqual(sample(), self.outage)
        with self.assertRaisesRegex(RuntimeError, "watcher changed"):
            sample({**caps, "revisions": {**revisions, "inventory_revision": "new:offline"}})
        with self.assertRaisesRegex(RuntimeError, "Unexpected reason"):
            row["reason"] = "missing_container"
            sample()
        row["reason"] = "container_stopped"
        self.assertEqual(sample(reason="container_stopped"), self.outage)
        row["reason"] = "runtime_offline"
        row["owner_uid"] = 1000
        self.assertRaisesRegex(RuntimeError, "owner and instance", sample)

    def test_restores_socket_when_stop_outage_or_child_checks_fail(self):
        policy = self.initial[0][1:]
        for failure in ("stop", "watcher", "child", None):
            with (
                self.subTest(failure=failure),
                patch.object(proof, "run") as run,
                patch.object(proof.time, "monotonic", return_value=20),
                patch.object(proof, "public_sample", return_value=self.outage) as sample,
                patch.object(proof, "policy_sample", return_value=self.saved),
            ):
                verify = Mock()
                run.side_effect = ["", "inactive\n\ninactive", ""]
                if failure == "stop":
                    run.side_effect = [subprocess.TimeoutExpired("stop", 7), ""]
                    with self.assertRaises(subprocess.TimeoutExpired):
                        proof.cycle_podman(42, self.target, "watcher", policy, self.saved, 27, verify)
                    sample.assert_not_called()
                    verify.assert_not_called()
                elif failure == "watcher":
                    def expire(*args, **kwargs):
                        proof.time.monotonic.return_value = 27
                        return None

                    sample.side_effect = expire
                    with self.assertRaisesRegex(RuntimeError, "exceeded its deadline"):
                        proof.cycle_podman(42, self.target, "watcher", policy, self.saved, 27, verify)
                    verify.assert_not_called()
                elif failure == "child":
                    verify.side_effect = RuntimeError("Unexpected running init")
                    with self.assertRaisesRegex(RuntimeError, "Unexpected running init"):
                        proof.cycle_podman(42, self.target, "watcher", policy, self.saved, 27, verify)
                    verify.assert_called_once_with(27)
                else:
                    proof.cycle_podman(42, self.target, "watcher", policy, self.saved, 27, verify)
                    sample.assert_called_once_with(42, self.target, 27, watcher="watcher",
                                                   offline_reason="runtime_offline")
                    verify.assert_called_once_with(27)
                self.assertEqual(run.call_args_list[0],
                                 call("systemctl", "stop", proof.PODMAN_SOCKET, proof.PODMAN_SERVICE, timeout=7))
                self.assertEqual(run.call_args_list[-1],
                                 call("systemctl", "start", proof.PODMAN_SOCKET, timeout=proof.UNIT_TIMEOUT))

    def test_pin_keeps_unlinked_socket_inode_alive(self):
        fstat = os.fstat

        def root_socket(descriptor):
            entry = fstat(descriptor)
            return SimpleNamespace(st_mode=entry.st_mode, st_uid=0, st_nlink=entry.st_nlink,
                                   st_dev=entry.st_dev, st_ino=entry.st_ino)

        with tempfile.TemporaryDirectory() as directory:
            endpoint = Path(directory) / "podman.sock"
            with socket.socket(socket.AF_UNIX) as original, socket.socket(socket.AF_UNIX) as replacement:
                original.bind(str(endpoint))
                with patch.object(proof, "SOCKET", endpoint), patch.object(os, "fstat", side_effect=root_socket):
                    with proof.pin_endpoint() as (descriptor, held):
                        endpoint.unlink()
                        replacement.bind(str(endpoint))
                        self.assertNotEqual(proof.identity(endpoint), held)
                        self.assertEqual(fstat(descriptor).st_nlink, 0)
                        self.assertEqual([fstat(descriptor).st_dev, fstat(descriptor).st_ino], held)
                    self.assertRaises(OSError, fstat, descriptor)

    def test_remote_inspection_rejects_replaced_init(self):
        subject = "b" * 64
        endpoint = [4, 22]
        row = {"Id": subject, "State": {"Pid": 55, "Running": True}}
        with patch.object(proof, "run") as run, patch.object(
            proof.time, "monotonic", return_value=20
        ), patch.object(proof, "identity", return_value=endpoint):
            run.return_value = json.dumps([row])
            proof.verify_remote(7, endpoint, subject, 55, 27)
            run.assert_called_once_with("/usr/bin/podman", "--remote", "--url",
                                        f"unix:///proc/{os.getpid()}/fd/7", "inspect", "--type=container", subject,
                                        timeout=7)
            row["State"]["Pid"] = 56
            run.return_value = json.dumps([row])
            self.assertRaisesRegex(RuntimeError, "original live init",
                                   proof.verify_remote, 7, endpoint, subject, 55, 27)

    def test_reconnect_requires_distinct_inode_and_private_refusal(self):
        for current, stderr in (
            ([4, 22], "Palladium: records_unverified message"),
            ([4, 23], "Palladium: init_unverified message"),
            ([4, 23], "Palladium: records_unverified message"),
        ):
            with (
                self.subTest(current=current, stderr=stderr),
                patch.object(proof, "staged_assignment", return_value={"target": self.target, "rule": self.rule}),
                patch.object(proof, "public_sample", side_effect=[self.initial, self.restored, self.restored]),
                patch.object(proof, "policy_sample", return_value=self.saved),
                patch.object(proof.time, "monotonic", return_value=20),
                patch.object(proof, "identity", return_value=[4, 22]),
                patch.object(proof, "pin_endpoint", side_effect=[nullcontext((7, [4, 22])), nullcontext((8, current))]),
                patch.object(proof, "cycle_podman") as cycle,
                patch.object(proof, "validate_block") as validate,
                patch.object(proof, "verify_remote") as inspect,
                patch.object(proof, "run", return_value="init_guard_observed baseline"),
                patch.object(proof.subprocess, "run", return_value=SimpleNamespace(
                    returncode=1, stdout="", stderr=stderr
                )) as observe,
            ):
                verify = Mock()
                args = (42, "a" * 64, self.target, self.initial, 50, 55, verify)
                if current == [4, 22]:
                    with self.assertRaisesRegex(RuntimeError, "device and inode were reused"):
                        proof.engine_cycle(*args)
                    self.assertEqual(inspect.call_count, 1)
                    observe.assert_not_called()
                elif "init_unverified" in stderr:
                    with self.assertRaisesRegex(RuntimeError, "Expected records_unverified"):
                        proof.engine_cycle(*args)
                else:
                    proof.engine_cycle(*args)
                    validate.assert_has_calls([
                        call(42, self.target, self.rule, "rules", self.initial[1], 50),
                        call(42, self.target, self.rule, "rules", self.initial[1], 50, error="stale_target"),
                        call(42, self.target, self.rule, "rules", self.restored[1], 50),
                    ])
                    self.assertEqual(inspect.call_args_list, [
                        call(7, [4, 22], args[1], 55, 50),
                        call(8, [4, 23], args[1], 55, 50),
                        call(8, [4, 23], args[1], 55, 50),
                    ])
                cycle.assert_called_once_with(42, self.target, "watcher", ("rules", "status"), self.saved, 50, verify)


class GuardWindow(unittest.TestCase):
    def test_deadlines_close_even_after_a_late_positive(self):
        for start, finish, end, calls in [(14, 29, 100, 2), (36, 36, 100, 1),
                                           (31, 35, 100, 2), (15, 20, 20, 2)]:
            with self.subTest(start=start, finish=finish, end=end):
                self.check_deadline(start, finish, end, calls)

    def check_deadline(self, start, finish, end, calls):
        with patch.object(proof.time, "monotonic", return_value=10) as clock:
            probe = Mock(return_value=True)
            window = proof.ObservationWindow(end, probe)
            self.assertIs(window.sample(), True)
            clock.return_value = start

            def delayed(limit):
                self.assertEqual(limit, min(end, 35, start + 15))
                clock.return_value = finish
                return True

            probe.side_effect = delayed
            with self.assertRaisesRegex(RuntimeError, "exceeded its deadline"):
                window.sample()
            with self.assertRaisesRegex(RuntimeError, "already closed"):
                window.sample()
            self.assertEqual(probe.call_count, calls)

    def test_guard_refusal_is_terminal_and_distinct_from_unknown_errors(self):
        success = SimpleNamespace(returncode=0, stdout="init_guard_observed current", stderr="")
        for message in ("guard_unverified", "records_unverified", "init_unverified", "busy", "other"):
            failure = SimpleNamespace(returncode=1, stdout="", stderr=f"Palladium: {message} unverified")
            with self.subTest(message=message), patch.object(proof.time, "monotonic", return_value=10), patch.object(
                subprocess, "run", side_effect=[success, failure, success]
            ) as run:
                def probe(limit):
                    return proof.observe_guard("subject", limit)

                window = proof.ObservationWindow(100, probe)
                self.assertTrue(window.sample())
                if message == "guard_unverified":
                    self.assertIs(window.sample(), False)
                else:
                    with self.assertRaisesRegex(RuntimeError, "Unexpected private"):
                        window.sample()
                self.assertTrue(proof.ObservationWindow(100, probe).sample())
                with self.assertRaisesRegex(RuntimeError, "already closed"):
                    window.sample()
                self.assertEqual(run.call_count, 3)

    def test_receipt_identity_and_hook_checks_span_private_samples(self):
        for drift in ("receipt", "incarnation", "pidfd", "program", "timeout", None):
            with self.subTest(drift=drift):
                self.check_sample(drift)

    def check_sample(self, drift):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            nonce = "ab" * 16
            pin = root / nonce / ("a" * 64)
            pin.parent.mkdir()
            pin.touch()
            inode = pin.stat().st_ino
            subject = "c" * 64
            assignment = {"nonce": list(bytes.fromhex(nonce)), "target": "target",
                          "rule": {"mode": "block", "sites": []}}
            evidence = ({"result": ([1, 2], "bytes")}, {"pin": [3, inode]})
            receipt = {"process": [55, 12, 13], "monitor": {"pid": 56}}
            stack.enter_context(patch.object(proof, "PINS", root))
            stack.enter_context(patch.object(proof.time, "monotonic", return_value=10))
            stack.enter_context(patch.object(proof.os, "pidfd_open", side_effect=[7, 8, 9], create=True))
            close = stack.enter_context(patch.object(proof.os, "close"))
            poll = stack.enter_context(patch.object(proof.select, "poll", create=True)).return_value
            poll.poll.return_value = []

            def mock(name, value=None):
                return stack.enter_context(patch.object(proof, name, return_value=value))

            mock("pin_endpoint", nullcontext((6, [1, 4])))
            mock("identity", [1, 4])
            mock("staged_assignment", assignment)
            mock("policy_sample", ({}, {}, {"saved": "unchanged"}))
            mock("verify_monitor")
            child = mock("verify_child")
            mock("verify_remote")
            public = mock("public_sample", "baseline")
            records = mock("launch_evidence", evidence)
            program = mock("pinned", 91)
            samples = []

            def observe(current, limit):
                self.assertEqual((current, limit), (subject, 25))
                samples.append(pin.exists())
                if drift == "receipt":
                    records.return_value = ({"result": ([1, 8], "bytes")}, evidence[1])
                if drift == "incarnation":
                    public.return_value = "replacement"
                if drift == "pidfd":
                    poll.poll.return_value = [(7, 1)]
                if drift == "program":
                    program.return_value = 92
                if drift == "timeout" and not pin.exists():
                    raise subprocess.TimeoutExpired("observer", 10)
                return pin.exists()

            mock("observe_guard").side_effect = observe
            args = (42, subject, "target", "baseline", 80, receipt, 91, evidence)
            if drift:
                error = subprocess.TimeoutExpired if drift == "timeout" else RuntimeError
                self.assertRaises(error, proof.guard_window, *args)
                self.assertEqual(samples, [True, True, False] if drift == "timeout" else [True])
            else:
                proof.guard_window(*args)
                self.assertEqual(samples, [True, True, False, True])
                self.assertEqual(child.call_count, 4)
            self.assertEqual(pin.stat().st_ino, inode)
            self.assertEqual(close.call_args_list, [call(9), call(8), call(7)])
