"""Check the stopped replacement fixture without Podman, root or a guest."""

import unittest
from unittest.mock import patch

import podman_stopped_replacement as proof


class StoppedReplacement(unittest.TestCase):
    def test_refuses_a_networked_guest_before_any_podman_call(self):
        with patch.object(proof.Path, "samefile", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "guest system network namespace"):
                proof.require_offline()
        with (
            patch.object(proof.Path, "samefile", return_value=True),
            patch.object(proof.os, "listdir", return_value=["lo", "eth0"]),
            patch.object(proof, "run") as run,
        ):
            with self.assertRaisesRegex(RuntimeError, "loopback"):
                proof.require_offline()
            run.assert_not_called()
        for routes in (("default via 192.0.2.1 dev lo",), ("", "2001:db8::/32 dev lo")):
            with (
                self.subTest(routes=routes),
                patch.object(proof.Path, "samefile", return_value=True),
                patch.object(proof.os, "listdir", return_value=["lo"]),
                patch.object(proof, "run", side_effect=routes),
            ):
                with self.assertRaisesRegex(RuntimeError, "no routes"):
                    proof.require_offline()

    def test_removal_requires_the_exact_never_started_subject(self):
        container = "a" * 64
        row = {"Id": container, "Name": "/fixture", "Image": f"sha256:{proof.IMAGE}",
               "Config": {"Labels": {proof.LABEL: "test-token"}}, "HostConfig": {"NetworkMode": "none"},
               "State": {"Status": "created", "Pid": 0, "Running": False, "StartedAt": "0001-01-01T00:00:00Z"}}
        proof.verify_stopped(row, container, "fixture", "test-token")
        with self.assertRaisesRegex(RuntimeError, "exact never-started"):
            proof.verify_stopped(row, "b" * 64, "fixture", "test-token")
        with self.assertRaisesRegex(RuntimeError, "exact never-started"):
            proof.verify_stopped(row, container, "fixture", "different-token")
        row["State"]["StartedAt"] = "2026-01-02T03:04:05Z"
        with self.assertRaisesRegex(RuntimeError, "exact never-started"):
            proof.verify_stopped(row, container, "fixture", "test-token")

    def test_read_uses_one_coherent_installed_inventory_revision(self):
        revision = "d5665784-cbd0-40be-b324-249e1e81af38:" + "a" * 64
        revisions = dict(zip(proof.REVISIONS, (revision, "rules", "status")))
        caps = {"workload_kinds": ["application", "container"], "revisions": revisions}
        row = proof.offline_row("a" * 64, "fixture", "container_stopped")
        app = {"target": {"kind": "application", "id": "example"}}
        workloads = {**revisions, "workloads": [app, row]}
        with patch.object(proof, "public_read", side_effect=[caps, workloads, caps]):
            self.assertEqual(proof.read_workloads(42, 100), ((revision, "rules", "status"), [row]))
        changed = {**caps, "revisions": {**revisions, "inventory_revision": revision[:-1] + "b"}}
        with patch.object(proof, "public_read", side_effect=[caps, workloads, changed]):
            self.assertIsNone(proof.read_workloads(42, 100))

    def test_replacement_needs_new_revision_exact_offline_rows_and_unchanged_watcher(self):
        baseline = ("aaa:" + "b" * 64, "rules", "status")
        fresh = ("aaa:" + "c" * 64, *baseline[1:])
        old = proof.target_id(["bound", "slot", None])
        new = proof.target_id(["unbound", "f" * 64])
        stopped = proof.offline_row(old, "fixture", "container_stopped")
        missing = proof.offline_row(old, "slot", "missing_container")
        unbound = proof.offline_row(new, "fixture", "unbound")
        expected = (baseline, stopped, missing, unbound)
        self.assertFalse(proof.replacement_sample((baseline, [stopped]), *expected))
        self.assertFalse(proof.replacement_sample((fresh, [missing]), *expected))
        transient = {**missing, "reason": "runtime_offline"}
        self.assertFalse(proof.replacement_sample((fresh, [transient]), *expected))
        self.assertTrue(proof.replacement_sample((fresh, [unbound, missing]), *expected))
        for sample in (
            (baseline, [missing, unbound]),
            (fresh, [stopped]),
            (("ddd:" + "c" * 64, *baseline[1:]), [missing, unbound]),
            ((fresh[0], "changed-rules", fresh[2]), [missing, unbound]),
            (fresh, [missing, {**unbound, "target": missing["target"]}]),
            (fresh, [missing, {**unbound, "coverage": "active"}]),
            (fresh, [missing, {**unbound, "incarnation": "unexpected"}]),
        ):
            with self.subTest(sample=sample), self.assertRaises(RuntimeError):
                proof.replacement_sample(sample, *expected)


if __name__ == "__main__":
    unittest.main()
