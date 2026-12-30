"""Check the restart fixture against the legacy policy export shape."""

import importlib
import unittest
from unittest.mock import patch

fixture = importlib.import_module("firewall-headless-restart")


class ReachedRestore(Exception):
    pass


class RestartFixture(unittest.TestCase):
    def test_v1_omits_the_nested_version_on_the_wire(self):
        backup = {"version": 2, "policy": {"apps": []}, "containers": []}
        with (patch.object(fixture, "run"), patch.object(fixture, "require_web_off"),
              patch.object(fixture.package, "enforcing"), patch.object(fixture, "api", return_value=backup),
              patch.object(fixture.package, "restore_rules", side_effect=ReachedRestore) as restore):
            with self.assertRaises(ReachedRestore):
                fixture.exercise()
        restore.assert_called_once_with({
            "version": 2,
            "policy": {"apps": [{"app": fixture.APP, "mode": "limit", "sites": [fixture.CONFIRMED_SITE]}]},
            "containers": [],
        })

    def test_an_explicit_v2_policy_is_not_treated_as_legacy(self):
        backup = {"version": 2, "policy": {"version": 2, "apps": []}, "containers": []}
        with (patch.object(fixture, "run"), patch.object(fixture, "require_web_off"),
              patch.object(fixture.package, "enforcing"), patch.object(fixture, "api", return_value=backup),
              patch.object(fixture.package, "restore_rules") as restore):
            with self.assertRaisesRegex(RuntimeError, "Expected unused V1 firewall State"):
                fixture.exercise()
        restore.assert_not_called()


if __name__ == "__main__":
    unittest.main()
