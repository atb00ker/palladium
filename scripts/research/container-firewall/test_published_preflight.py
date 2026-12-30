"""Check the publication fixture gates and verdicts without engines or root."""

import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import published_preflight as proof


class PublicationFixture(unittest.TestCase):
    def test_require_existing_guest_gates_before_creation(self):
        for engine, module in [("docker", proof.docker), ("podman", proof.podman)]:
            with patch("sys.argv", ["fixture", "--disposable-guest", engine]), patch.object(
                module, "require_guest", side_effect=RuntimeError("refused")
            ), patch.object(proof, "create") as create, patch.object(proof, "prepare") as prepare:
                self.assertRaisesRegex(RuntimeError, "refused", proof.main)
                create.assert_not_called()
                prepare.assert_not_called()

    def test_docker_requires_an_unused_engine_and_isolated_bridges(self):
        with patch.object(proof.docker, "require_guest"), patch.object(
            proof.docker, "docker", return_value="existing"
        ) as docker, patch.object(Path, "iterdir") as devices:
            self.assertRaisesRegex(RuntimeError, "unused", proof.require_guest, "docker")
            devices.assert_not_called()
            docker.side_effect = ["", "26.1", "", "26.1"]
            devices.return_value = [Path("/sys/class/net/lo"), Path("/sys/class/net/eth0")]
            with patch.object(Path, "is_dir", return_value=False):
                self.assertRaisesRegex(RuntimeError, "loopback", proof.require_guest, "docker")
            with patch.object(Path, "is_dir", return_value=True):
                self.assertRaisesRegex(RuntimeError, "loopback", proof.require_guest, "docker")

    def test_distinguishes_automatic_publication_from_exposure(self):
        for engine in ("docker", "podman"):
            bindings = {} if engine == "docker" else {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "39103"}]}
            self.assertEqual(proof.expectation(engine, "publish-all", bindings, True, True), proof.REFUSAL)
            self.assertIsNone(proof.expectation(engine, "expose-only", {}, False, True))
            self.assertIsNone(proof.expectation(engine, "no-bind", {}, False, False))
            self.assertRaises(RuntimeError, proof.expectation, engine, "publish-all", bindings, False, True)
            self.assertRaises(RuntimeError, proof.expectation, engine, "expose-only", {}, True, True)
            self.assertRaises(RuntimeError, proof.expectation, engine, "no-bind", {}, False, True)

    def test_unguarded_requires_a_successful_empty_query_and_no_pin(self):
        with patch.object(proof.os.path, "lexists", return_value=False) as pin, patch.object(
            proof.subprocess, "run"
        ) as run:
            for output in (b"", b"[]\n"):
                run.return_value = CompletedProcess([], 0, output, b"")
                self.assertTrue(proof.unguarded("group", "nonce"))
            pin.return_value = True
            self.assertFalse(proof.unguarded("group", "nonce"))
            pin.return_value = False
            for output in (b'[{"id":1}]', b"null", b"false", b"{}"):
                run.return_value = CompletedProcess([], 0, output, b"")
                self.assertFalse(proof.unguarded("group", "nonce"))
            for output in (b" ", b"invalid"):
                run.return_value = CompletedProcess([], 0, output, b"")
                self.assertRaises(ValueError, proof.unguarded, "group", "nonce")
            for code, error in [(1, b""), (0, b"warning")]:
                run.return_value = CompletedProcess([], code, b"", error)
                self.assertRaises(RuntimeError, proof.unguarded, "group", "nonce")

    def test_refusal_requires_exact_error_and_unchanged_records(self):
        with patch.object(proof, "records", return_value={}) as records, patch.object(
            proof.subprocess, "run"
        ) as run:
            args = ("install", "id", proof.REFUSAL)
            for code, output, error in [
                (0, "", proof.REFUSAL), (1, "other", proof.REFUSAL), (1, "", "other"),
                (1, "", proof.REFUSAL + "extra"),
            ]:
                run.return_value = CompletedProcess([], code, output, error)
                self.assertRaisesRegex(RuntimeError, "exact refusal", proof.adapter, *args)
            run.return_value = CompletedProcess([], 1, "", proof.REFUSAL)
            proof.adapter(*args)
            records.side_effect = [{}, {"subject.attempt": "digest"}]
            self.assertRaisesRegex(RuntimeError, "attempt", proof.adapter, *args)
