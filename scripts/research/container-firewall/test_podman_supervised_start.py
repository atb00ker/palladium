"""Check supervised Podman fixture gates without a guest or root."""

import hashlib
import json
import os
import socket
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, nullcontext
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
        for flags in ([], ["--guard-window", "--installed-status"], ["--natural-exit", "--installed-status"],
                      ["--managed-lifetime", "--installed-status"], ["--managed-owner-loss"]):
            with patch("sys.argv", ["fixture", "--disposable-guest", *flags]), patch.object(
                proof, "require_guest", side_effect=RuntimeError("refused")
            ), patch.object(proof, "prepare") as prepare, patch.object(proof, "daemon_pid") as daemon:
                self.assertRaises(RuntimeError, proof.main)
                prepare.assert_not_called()
                daemon.assert_not_called()

    def test_owner_loss_requires_systemd_257_after_guest_gate(self):
        with (
            patch("sys.argv", ["fixture", "--disposable-guest", "--managed-owner-loss"]),
            patch.object(proof, "require_guest") as guest,
            patch.object(proof, "run", return_value="systemd 256 (256.9)\n+PAM"),
            patch.object(proof, "run_fixture") as fixture,
        ):
            self.assertRaisesRegex(RuntimeError, "requires systemd 257", proof.main)
            guest.assert_called_once_with()
            fixture.assert_not_called()

    def test_owner_loss_requires_unprefixed_singleton_stop_post_command(self):
        unit = f"palladium-podman-{'a' * 64}.service"
        argv = (proof.ADAPTER, proof.STOP_POST, "boot", "a" * 64)
        row = [proof.ADAPTER, list(argv), [], 1, 2, 3, 4, 53, 1, 0]
        for rows in ([row], [row, row], [[*row[:2], ["ignore-failure"], *row[3:]]]):
            with self.subTest(rows=rows), patch.object(proof, "remaining", return_value=7), patch.object(
                proof, "run", return_value=json.dumps({"type": "a(sasasttttuii)", "data": rows}),
            ):
                args = (unit, "ExecStopPostEx", argv, 50)
                if rows == [row]:
                    self.assertEqual(proof.stop_command(*args), row[3:])
                else:
                    self.assertRaisesRegex(RuntimeError, "[Oo]wner-loss unit command", proof.stop_command, *args)

    def test_owner_loss_refuses_replaced_process_after_pinning(self):
        owner_proc, expected = Path("/proc/41"), [6, 40]
        for directory, trusted in (([6, 41], True), (expected, False)):
            with (
                self.subTest(directory=directory, trusted=trusted),
                patch.object(proof, "identity", return_value=directory) as identity,
                patch.object(Path, "samefile", return_value=trusted),
                patch.object(proof.signal, "pidfd_send_signal") as kill,
            ):
                poll = Mock()
                self.assertRaisesRegex(RuntimeError, "original trusted owner", proof.signal_original_owner,
                                       53, owner_proc, expected, poll, 50)
                identity.assert_called_once_with(owner_proc)
                poll.poll.assert_not_called()
                kill.assert_not_called()

    def test_owner_loss_needs_exact_failed_owner_and_completed_stop_post(self):
        unit, owner, invocation = "unit", 41, "a" * 32
        argv = (proof.ADAPTER, proof.STOP_POST, "boot", "b" * 64)
        failed = {"ActiveState": "failed", "SubState": "failed", "Result": "signal", "MainPID": "0",
                  "ControlPID": "0", "ExecMainPID": str(owner), "ExecMainCode": "2", "ExecMainStatus": "9"}
        handler = [1, 2, 3, 4, 53, 1, 0]
        for state, command, output, error in (
            (failed, handler, proof.STOP_MESSAGE, None),
            (dict(failed, ExecMainPID="42"), handler, proof.STOP_MESSAGE, "original main process"),
            (failed, [*handler[:-1], 1], proof.STOP_MESSAGE, "successful completion"),
            (failed, handler, "Original init already gone", "exact init exit"),
        ):
            with (
                self.subTest(error=error),
                patch.object(proof, "stop_unit_state", return_value=state),
                patch.object(proof, "stop_command", return_value=command),
                patch.object(proof, "remaining", return_value=7),
                patch.object(proof, "run", return_value=output) as journal,
            ):
                args = (unit, owner, invocation, argv, 50)
                if error is None:
                    proof.await_stop_post(*args)
                    journal.assert_called_once_with("journalctl", "--quiet", "--no-pager", "--output=cat",
                                                    "_SYSTEMD_UNIT=unit", f"_SYSTEMD_INVOCATION_ID={invocation}",
                                                    "_PID=53", timeout=7)
                else:
                    self.assertRaisesRegex(RuntimeError, error, proof.await_stop_post, *args)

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

    def test_bridge_prepare_starts_receivers_before_creating_the_stopped_subject(self):
        subject = "a" * 64
        nonce = "b" * 32
        target = {"kind": "container", "id": "c" * 64}
        network = f"pd138-supervised-{nonce[:12]}"
        report = {"workloads": [{
            "target": target, "instance": proof.INSTANCE,
            "display_name": network, "reason": "container_stopped",
        }]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            staged = root / "staged"
            with patch.multiple(proof, STAGED=staged, PINS=root / "pins", RESTORE=root / "restore",
                                ANCHOR=root / "anchor", CONFIG=root / "config"), patch.object(
                proof, "run", side_effect=["", json.dumps(report), "", "{}"]
            ), patch.object(proof, "podman", side_effect=["", subject]) as podman:
                def start_receivers(name):
                    self.assertEqual(name, network)
                    podman.assert_called_once_with("network", "create", "--driver=bridge",
                                                   f"--subnet={proof.EGRESS_SUBNET}",
                                                   f"--gateway={proof.EGRESS_GATEWAY}", network)

                parent = f"palladium{nonce}.slice"
                self.assertEqual(proof.prepare(nonce, parent, start_receivers=start_receivers), subject)
                argv = podman.call_args.args
                self.assertEqual(argv[-3:], ("python", "-c", proof.egress_client()))
                self.assertIn(f"--ip={proof.EGRESS_SUBJECT}", argv)
                self.assertIn(f"--runtime={proof.ADAPTER}", argv)
                self.assertIn("--cap-drop=ALL", argv)
                self.assertIn("--restart=no", argv)
                record = json.loads((staged / f"{subject}.json").read_bytes())
                self.assertEqual(record["rule"], {"mode": "limit", "sites": [proof.EGRESS_GATEWAY]})

    def test_bridge_init_attempts_the_denied_peer_before_the_allowed_gateway(self):
        source = """
import json
import socket

def client_hello():
    return b"hello"
"""
        request = Mock(side_effect=["timeout", "reply"])
        sleep = Mock()
        with patch.object(proof, "CLIENT", source), patch("builtins.print") as output:
            exec(proof.egress_client(), {"request": request, "time": SimpleNamespace(sleep=sleep)})
        self.assertEqual(request.call_args_list, [
            call(proof.EGRESS_PEER, socket.SOCK_STREAM, proof.EGRESS_PORT, b"hello"),
            call(proof.EGRESS_GATEWAY, socket.SOCK_STREAM, proof.EGRESS_PORT, b"hello"),
        ])
        output.assert_called_once_with('["timeout", "reply"]', flush=True)
        sleep.assert_called_once_with(140)

    def test_bridge_receivers_require_both_positive_controls_before_launch(self):
        for connected in (True, False):
            with self.subTest(connected=connected), ExitStack() as stack:
                peer = "a" * 64
                host_listener = Mock()
                host_listener.poll.return_value = None
                podman = stack.enter_context(patch.object(proof, "podman", side_effect=[peer, "55", ""]))
                stack.enter_context(patch.object(proof.subprocess, "Popen", return_value=nullcontext(host_listener)))
                stack.enter_context(patch.object(proof, "receiver_syns", side_effect=[nullcontext(lambda: 0)] * 2))
                request = stack.enter_context(patch.object(proof, "request", side_effect=["reply", "reply" if connected else "timeout"]))
                stack.enter_context(patch.object(proof, "client_hello", return_value=b"hello"))
                stack.enter_context(patch.object(proof.time, "monotonic", side_effect=[0, 11]))
                if connected:
                    with proof.bridge_receivers("bridge", "b" * 32) as sample:
                        self.assertEqual(sample(), (0, 0))
                else:
                    with self.assertRaisesRegex(RuntimeError, "Both bridge listeners must reply"):
                        with proof.bridge_receivers("bridge", "b" * 32):
                            self.fail("Receivers became ready without both controls")
                self.assertEqual(request.call_args_list, [
                    call(proof.EGRESS_PEER, socket.SOCK_STREAM, proof.EGRESS_PORT, b"hello"),
                    call(proof.EGRESS_GATEWAY, socket.SOCK_STREAM, proof.EGRESS_PORT, b"hello"),
                ])
                podman.assert_called_with("rm", "-f", peer)
                host_listener.terminate.assert_called_once_with()

    def test_bridge_egress_requires_sender_guard_and_receiver_evidence(self):
        for client, receivers, guard, error in (
            (["timeout", "reply"], (0, 1), (1, 2), None),
            (["reply", "timeout"], (0, 1), (1, 2), "denial first"),
            (["timeout", "reply"], (1, 1), (1, 2), "no denied SYN"),
            (["timeout", "reply"], (0, 0), (1, 2), "allowed SYN"),
            (["timeout", "reply"], (0, 1), (0, 2), "Guard must count"),
            (["timeout", "reply"], (0, 1), (1, 0), "Guard must count"),
        ):
            with self.subTest(error=error, receivers=receivers, guard=guard), patch.multiple(
                proof, podman=Mock(return_value=json.dumps(client)), remaining=Mock(return_value=10),
                tcp_guard_counts=Mock(return_value=guard),
            ):
                args = ("subject", "nonce", 50, lambda: receivers, (0, 0), (0, 0))
                if error is None:
                    proof.verify_bridge_egress(*args)
                else:
                    self.assertRaisesRegex(RuntimeError, error, proof.verify_bridge_egress, *args)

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

    def test_completion_keeps_the_exact_phase_receipt_and_program(self):
        subject, boot, owner, program = "a" * 64, "test-boot", 19, 91
        attempt_record = {
            "version": 2, "boot": boot, "id": subject, "instance": proof.INSTANCE,
            "controller": {"owner": {"pid": owner}},
            "approval": {"persistent": [1] * 32, "live": [2] * 32}, "checksum": [3] * 32,
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            attempt, result = root / "attempt", root / "podman-result"
            attempt.write_text(json.dumps(attempt_record))
            client_digest = bytes.fromhex(proof.digest(attempt))
            client = {"digest": list(client_digest), "marker": proof.identity(attempt)}
            receipt = {"client": client, "process": [41, 42, 43]}
            for phase in ("client", "create", "created", "start", "started"):
                record = client if phase in ("client", "create") else receipt
                (root / f"{subject}.podman-{phase}").write_text(json.dumps(record))
            comparison = hashlib.sha256(b"palladium.guard.program.v1" + client_digest
                                        + program.to_bytes(8, "big")).digest()
            completion = {"version": 1, "receipt": receipt, "started_at": "2026-01-01T00:00:00Z",
                          "program": list(comparison)}
            with patch.multiple(proof, STAGED=root, private=Mock()):
                args = (subject, boot, owner, attempt, result, program)
                result.write_text(json.dumps(completion))
                self.assertEqual(proof.verify_records(*args), completion)
                for invalid, error in (
                    (receipt, "completion record"),
                    (dict(completion, version=2), "completion record"),
                    (dict(completion, program=[0] * 32), "guard comparison"),
                    (dict(completion, receipt=dict(receipt, process=[44, 42, 43])), "phase record"),
                ):
                    with self.subTest(error=error):
                        raw = json.dumps(invalid)
                        result.write_text(raw)
                        self.assertRaisesRegex(RuntimeError, error, proof.verify_records, *args)
                        self.assertEqual(result.read_text(), raw)
                attempt.write_text(json.dumps(dict(attempt_record, version=3, mode="stop_on_owner_death")))
                receipt = dict(receipt, pid_namespace=[6, 40])
                client["digest"] = list(bytes.fromhex(proof.digest(attempt)))
                for phase in ("client", "create", "created", "start", "started"):
                    record = client if phase in ("client", "create") else receipt
                    (root / f"{subject}.podman-{phase}").write_text(json.dumps(record))
                completion["receipt"] = receipt
                completion["program"] = list(hashlib.sha256(b"palladium.guard.program.v1" + bytes(client["digest"])
                                                             + program.to_bytes(8, "big")).digest())
                result.write_text(json.dumps(completion))
                self.assertEqual(proof.verify_records(*args, stop_on_owner_death=True), completion)
                self.assertRaisesRegex(RuntimeError, "Unrelated launch result", proof.verify_records, *args)
                del receipt["pid_namespace"]
                result.write_text(json.dumps(completion))
                self.assertRaisesRegex(RuntimeError, "v3 owner-loss evidence", proof.verify_records, *args,
                                       stop_on_owner_death=True)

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


class ActivityWindow(unittest.TestCase):
    def test_diagnostics_only_report_fixed_fields(self):
        saved = ({"rules": []}, {"activity_sequence": "1"}, {"policy": {}})
        changed = ({"rules": ["private"]}, {"activity_sequence": "2", "private": "secret"},
                   {"policy": {"secret": "private"}})
        with patch("builtins.print") as report:
            self.assertFalse(proof.policy_matches(saved, changed, "after exit"))
            self.assertEqual(report.call_args_list, [
                call("Changed", "after exit", "rules", "rules", flush=True),
                call("Changed", "after exit", "status", "activity_sequence", "other", flush=True),
                call("Changed", "after exit", "export", "policy", flush=True),
            ])

    def test_only_one_generic_network_record_can_advance(self):
        network = {"kind": "change", "change": "network", "id": "1", "count": 1, "first": 5, "last": 5}
        initial = {"entries": [network]}
        folded = {**network, "count": 2, "last": 6}
        self.assertEqual(proof.network_delta({"entries": []}, initial), (1, network))
        self.assertEqual(proof.network_delta(initial, {"entries": [folded]}), (1, folded))
        self.assertEqual(proof.network_delta(initial, initial), (0, None))
        for entries in ([], [folded, {**network, "id": "2"}], [folded, {"id": "2", "kind": "allowed"}],
                        [{**folded, "target": "any"}], [{**folded, "destination": "any"}],
                        [{**folded, "id": "2"}], [{**folded, "change": "rules"}],
                        [{**folded, "count": 1}], [{**folded, "count": 4}], [{**folded, "first": 4}]):
            with self.subTest(entries=entries):
                self.assertRaises(RuntimeError, proof.network_delta, initial, {"entries": entries})

    def test_every_advance_requires_one_matching_upsert_and_an_empty_tail(self):
        row = {"kind": "change", "change": "network", "id": "1", "count": 2, "first": 5, "last": 6}
        one = {"generation": "g", "changes_cursor": "next", "has_more": True, "upserts": [row], "deleted": []}
        two = {**one, "changes_cursor": "end", "has_more": False}
        tail = {**two, "upserts": []}
        read = Mock(side_effect=[one, two, tail])
        proof.check_journal(read, "g", "first", 2, row)
        self.assertEqual(read.call_args_list, [call("first"), call("next"), call("end")])
        for bad in ({"generation": "other"}, {"changes_cursor": "first"}, {"has_more": False},
                    {"upserts": []}, {"deleted": ["2"]}, {"upserts": [row, row]},
                    {"upserts": [{**row, "target": "any"}]}, {"upserts": [{**row, "count": 1}]}):
            with self.subTest(bad=bad):
                read = Mock(side_effect=[{**one, **bad}, two, tail])
                self.assertRaises(RuntimeError, proof.check_journal, read, "g", "first", 2, row)
        read = Mock(side_effect=[one, two, {**tail, "changes_cursor": "unexplained"}])
        self.assertRaises(RuntimeError, proof.check_journal, read, "g", "first", 2, row)

    def test_network_fold_requires_exact_scoped_and_status_sequence(self):
        start = {"activity_generation": "g", "activity_sequence": "7"}
        end = {**start, "activity_sequence": "8"}
        saved = ({"rules": []}, start, {"containers": []})
        network = {"kind": "change", "change": "network", "id": "1", "count": 1, "first": 5, "last": 5}
        page = {"generation": "g", "entries": [network], "changes_cursor": "original", "older_cursor": None}
        delta = {"generation": "g", "changes_cursor": "next", "has_more": False, "upserts": [network], "deleted": []}
        for change in (None, "rules", "status", "export", "sequence", "scope"):
            with self.subTest(change=change), patch.object(proof, "public_read") as read, patch("builtins.print"):
                after = ({"rules": [{}]} if change == "rules" else saved[0],
                         start if change == "sequence" else {**end, "on": True} if change == "status" else end,
                         {"containers": [{}]} if change == "export" else saved[2])
                caps = {"permissions": ["activity.read"], "revisions": start}
                read.side_effect = [
                    {"session": "reader"}, caps, {**page, "entries": []},
                    {**page, "changes_cursor": "fresh"}, delta, {**delta, "upserts": []},
                    {**caps, "revisions": start if change == "scope" else end}, {"closed": True},
                ]
                expected = self.assertRaises(RuntimeError) if change else nullcontext()
                with patch.object(proof, "policy_sample", side_effect=[saved, after]), expected, proof.activity_window(
                    42, 99, saved
                ):
                    pass
                self.assertIn(call(42, "activity_changes", 99, session="reader", cursor="original", limit=1),
                              read.call_args_list)

    def test_scoped_projection_and_original_journal_cursor_across_exit(self):
        capabilities = {"permissions": ["activity.read"],
                        "revisions": {"activity_generation": "g", "activity_sequence": "7"}}
        row = {"id": "1", "kind": "blocked", "target": {"kind": "application", "id": "test"}, "count": 1}
        page = {"generation": "g", "entries": [row], "older_cursor": None, "recovered": False}
        delta = {"generation": "g", "changes_cursor": "original", "has_more": False, "upserts": [], "deleted": []}
        for change, initial, later, journal, final in (
            (None, page, page, delta, capabilities),
            ("scope", page, page, delta, {**capabilities, "permissions": ["activity.read", "destinations.read"]}),
            ("redaction", {**page, "entries": [{**row, "domain": "private.test"}]}, page, delta, capabilities),
            ("truncated", {**page, "older_cursor": "page"}, page, delta, capabilities),
            ("generation", page, {**page, "generation": "other"}, delta, capabilities),
            ("retained", page, {**page, "entries": [{**row, "count": 2}]}, delta, capabilities),
            ("journal", page, page, {**delta, "upserts": [row]}, capabilities),
            ("cursor", page, page, {**delta, "changes_cursor": "advanced"}, capabilities),
            ("recovered", page, {**page, "recovered": True}, delta, capabilities),
            ("sequence", page, page, delta,
             {**capabilities, "revisions": {"activity_generation": "g", "activity_sequence": "8"}}),
            ("interrupted", page, page, delta, capabilities),
        ):
            with self.subTest(change=change), patch.object(proof, "public_request") as ask:
                replies = {"open_scoped_session": iter([{"session": "reader"}]),
                           "capabilities": iter([capabilities, final]),
                           "activity": iter([{**initial, "changes_cursor": "original"}, {**later, "changes_cursor": "fresh"}]),
                           "activity_changes": iter([journal]), "close_session": iter([{"closed": True}])}

                def reply(pid, operation, deadline, *, replies=replies, **fields):
                    self.assertEqual(pid, 42)
                    if operation == "open_scoped_session":
                        self.assertEqual(fields, {"grants": ["activity.read"]})
                    else:
                        self.assertEqual(fields["session"], "reader")
                    if operation == "activity_changes":
                        self.assertEqual(fields["cursor"], "original")
                    return {"ok": True, "result": next(replies[operation])}

                ask.side_effect = reply
                expected = self.assertRaises(RuntimeError) if change else nullcontext()
                saved = ({}, capabilities["revisions"], {})
                with patch.object(proof, "policy_sample", return_value=saved), expected, proof.activity_window(
                    42, 99, saved
                ):
                    self.assertNotIn(change, ("redaction", "truncated"))
                    self.assertEqual(ask.call_args.args[1], "activity")
                    if change == "interrupted":
                        raise RuntimeError("interrupted")
                self.assertEqual(ask.call_args.args[1], "close_session")
                if not change:
                    self.assertTrue(all(not list(values) for values in replies.values()))


class ManagedLifetime(unittest.TestCase):
    def test_result_requires_a_live_supervisor(self):
        live = {"MainPID": "19", "ExecMainPID": "19", "SubState": "running", "ActiveState": "active"}
        with patch.object(Path, "is_file", return_value=True), patch.object(proof, "service_status") as read:
            read.return_value = live
            self.assertEqual(proof.wait_result("unit", Path("result"), live=True), 19)
            read.return_value = {**live, "MainPID": "0", "SubState": "exited"}
            self.assertRaisesRegex(RuntimeError, "exited before", proof.wait_result, "unit", Path("result"), live=True)

    def test_completion_must_match_invocation_and_restart_barrier(self):
        done = {"MainPID": "0", "ExecMainPID": "19", "SubState": "exited", "ActiveState": "active",
                "InvocationID": "a" * 32, "Result": "success", "ExecMainStatus": "0", "Restart": "no", "NRestarts": "0"}
        with patch.object(proof, "service_status") as read:
            read.return_value = done
            proof.verify_managed_service("unit", 19, "a" * 32, 99, live=False)
            for change in ({"InvocationID": "b" * 32}, {"ExecMainPID": "20"}, {"ExecMainStatus": "1"},
                           {"Restart": "always"}, {"NRestarts": "1"}):
                read.return_value = {**done, **change}
                self.assertRaises(RuntimeError, proof.verify_managed_service, "unit", 19, "a" * 32, 99, live=False)

    def test_both_persistent_locks_are_sampled_without_waiting_on_flock(self):
        subject = "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / f"{subject}.{suffix}" for suffix in ("attempt", "lock")]
            for path in paths:
                path.write_bytes(b"original")
            with patch.object(proof, "RESTORE", root), patch.object(proof, "private") as private, patch.object(
                proof.fcntl, "flock"
            ) as flock, patch.object(proof, "remaining", return_value=2):
                proof.verify_released_locks(subject, 99)
                self.assertEqual(private.call_args_list, [call(path) for path in paths])
                self.assertEqual([sample.args[1] for sample in flock.call_args_list], [
                    proof.fcntl.LOCK_EX | proof.fcntl.LOCK_NB, proof.fcntl.LOCK_EX | proof.fcntl.LOCK_NB,
                ])
            self.assertTrue(all(path.read_bytes() == b"original" for path in paths))

    def test_early_owner_exit_cannot_complete_without_original_init_handle(self):
        with patch.object(proof.select, "poll") as factory, patch.object(proof, "remaining", return_value=2):
            poll = factory.return_value
            poll.poll.return_value = [(8, proof.select.POLLIN)]
            self.assertRaisesRegex(RuntimeError, "before the original init", proof.wait_original_exit, 7, 99, owner=8)
            poll.register.assert_has_calls([call(7, proof.select.POLLIN), call(8, proof.select.POLLIN)])
            poll.poll.return_value = [(7, proof.select.POLLIN)]
            proof.wait_original_exit(7, 99, owner=8)
            poll.poll.return_value = [(7, proof.select.POLLIN), (8, proof.select.POLLIN)]
            proof.wait_original_exit(7, 99, owner=8)


class NaturalExit(unittest.TestCase):
    def test_requires_the_original_init_exit_and_preserves_receipts_and_guard(self):
        target = {"kind": "container", "id": "a" * 64}
        subject = "b" * 64
        rule = {"mode": "block", "sites": []}
        initial = (("watcher:live", "rules", "status"), "watcher:incarnation")
        stopped = (("watcher:stopped", "rules", "status"), None)
        receipt = {"process": [55], "monitor": {"pid": 56}}
        started = "2026-12-30T00:00:00Z"
        different = "2026-12-30T00:00:01Z"
        completion = {"receipt": receipt, "started_at": started}
        refusal = SimpleNamespace(returncode=1, stdout="", stderr="Palladium: init_unverified observation failed")
        for scenario, message in (
            ("running_start", "remote init start time differs from the supervisor result"),
            ("stopped_start", "same supervised container"),
            ("timeout", "did not exit"), ("identity", "same supervised container"),
            ("observer", "private observation to refuse"), ("guard", "parent guard or records"),
            ("receipts", "parent guard or records"), ("policy", "policy or status changed after exit"),
            (None, ""), ("activity", ""),
        ):
            with self.subTest(scenario=scenario), ExitStack() as stack:
                def mock(name, **kwargs):
                    return stack.enter_context(patch.object(proof, name, **kwargs))

                held, exited = Mock(), Mock()
                held.poll.side_effect = [[], [(7, proof.select.POLLIN)]]
                exited.poll.return_value = [] if scenario == "timeout" else [(7, proof.select.POLLIN)]
                stack.enter_context(patch.object(proof.select, "poll", side_effect=[held, exited]))
                stack.enter_context(patch.object(proof.os, "pidfd_open", side_effect=[7, 8, 9], create=True))
                close = stack.enter_context(patch.object(proof.os, "close"))
                stack.enter_context(patch.object(Path, "read_text", return_value="populated 0\n"))
                mock("pin_endpoint", return_value=nullcontext((6, [1, 2])))
                mock("identity", return_value=[1, 2])
                policy = mock("policy_sample", return_value=({}, {}, {}))
                if scenario == "policy":
                    policy.side_effect = [({}, {}, {}), ({}, {"activity_sequence": "2"}, {})]
                    stack.enter_context(patch("builtins.print"))
                mock("remaining", return_value=10)
                mock("staged_assignment", return_value={"rule": rule, "target": target, "nonce": [1] * 16})
                mock("public_sample", side_effect=[initial, stopped, stopped])
                mock("verify_remote", return_value={"StartedAt": different if scenario == "running_start" else started})
                mock("verify_monitor")
                verify_child = mock("verify_child")
                validate = mock("validate_block")
                mock("observe_guard", return_value=True)
                mock("observe_init", return_value=refusal if scenario != "observer" else
                     SimpleNamespace(returncode=0, stdout="init_guard_observed ", stderr=""))
                stopped_start = different if scenario in ("running_start", "stopped_start") else started
                record = {"Id": subject, "State": {"Status": "exited", "Pid": 0, "Running": False,
                                                  "ExitCode": 0, "StartedAt": stopped_start}}
                mock("podman", return_value=json.dumps([record]))
                mock("remote_record", return_value={**record, "Id": "c" * 64} if scenario == "identity" else record)
                mock("pinned", side_effect=[91, 92 if scenario == "guard" else 91])
                mock("launch_evidence", side_effect=["original", "changed" if scenario == "receipts" else "original"])
                args = (42, subject, target, initial, 50, completion, 91)
                if message:
                    self.assertRaisesRegex(RuntimeError, message, proof.natural_exit, *args)
                else:
                    @contextmanager
                    def observe(pid, deadline, saved, *, validate=validate):
                        validate.assert_not_called()
                        yield
                        self.assertEqual(validate.call_count, 2)

                    with patch.object(proof, "activity_window", side_effect=observe) as window:
                        if scenario == "activity":
                            proof.natural_exit(*args, check_activity=True)
                            window.assert_called_once_with(42, 50, ({}, {}, {}))
                            self.assertEqual(policy.call_count, 1)
                        else:
                            proof.natural_exit(*args)
                            window.assert_not_called()
                    validate.assert_has_calls([
                        call(42, target, rule, "rules", "watcher:incarnation", 50),
                        call(42, target, rule, "rules", "watcher:incarnation", 50, error="stale_target"),
                    ])
                if scenario == "running_start":
                    verify_child.assert_not_called()
                    exited.register.assert_not_called()
                else:
                    verify_child.assert_called_once_with(
                        subject, f"palladium{'01' * 16}.slice", receipt, 91, deadline=50, started_at=started,
                    )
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
                      ["--natural-exit", "--guard-window", "--installed-status"], ["--managed-lifetime"],
                      ["--managed-lifetime", "--natural-exit", "--installed-status"],
                      ["--check-activity", "--installed-status"], ["--check-activity", "--natural-exit"]):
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
