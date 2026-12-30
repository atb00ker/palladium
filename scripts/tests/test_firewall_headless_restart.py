"""Check the restart fixture against the legacy policy export shape."""

import hashlib
import importlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

fixture = importlib.import_module("firewall-headless-restart")


class ReachedRestore(Exception):
    pass


class RestartFixture(unittest.TestCase):
    def test_v1_omits_the_nested_version_on_the_wire(self):
        backup = {"version": 2, "policy": {"apps": []}, "containers": []}
        with (
            patch.object(fixture, "run"),
            patch.object(fixture, "require_web_off"),
            patch.object(fixture.package, "enforcing"),
            patch.object(fixture, "api", return_value=backup),
            patch.object(
                fixture.package, "restore_rules", side_effect=ReachedRestore
            ) as restore,
            self.assertRaises(ReachedRestore),
        ):
            fixture.exercise()
        restore.assert_called_once_with(
            {
                "version": 2,
                "policy": {
                    "apps": [
                        {
                            "app": fixture.APP,
                            "mode": "limit",
                            "sites": [fixture.CONFIRMED_SITE],
                        }
                    ]
                },
                "containers": [],
            }
        )

    def test_an_explicit_v2_policy_is_not_treated_as_legacy(self):
        backup = {"version": 2, "policy": {"version": 2, "apps": []}, "containers": []}
        with (
            patch.object(fixture, "run"),
            patch.object(fixture, "require_web_off"),
            patch.object(fixture.package, "enforcing"),
            patch.object(fixture, "api", return_value=backup),
            patch.object(fixture.package, "restore_rules") as restore,
            self.assertRaisesRegex(RuntimeError, "Expected unused V1 firewall State"),
        ):
            fixture.exercise()
        restore.assert_not_called()

    def test_only_the_protected_vendor_drop_in_is_accepted_on_fedora(self):
        with TemporaryDirectory() as directory:
            unit = Path(directory, fixture.package.FIREWALL)
            vendor = Path(directory, "10-timeout-abort.conf")
            unit.touch()
            vendor.write_text("[Service]\nTimeoutStopFailureMode=abort\n")
            digest = hashlib.sha256(vendor.read_bytes()).hexdigest()
            properties = [str(unit), str(vendor)]
            package = ["systemd", f"{vendor}\t{digest}\n"]
            paths = [unit.parent, unit, vendor]

            def answers(*results):
                return [SimpleNamespace(stdout=result) for result in results]

            root_owner = SimpleNamespace(st_uid=0, st_mode=0o100644)
            with (
                patch.object(fixture, "Path", side_effect=paths),
                patch.object(Path, "lstat", return_value=root_owner),
                patch.object(
                    fixture, "run", side_effect=answers(*properties, *package)
                ),
            ):
                fixture.stock_unit(fixture.package.FIREWALL, rpm_guest=True)

            with (
                patch.object(fixture, "Path", side_effect=paths),
                patch.object(
                    fixture,
                    "run",
                    side_effect=answers(
                        str(unit), str(vendor), "systemd", f"{vendor}\t{'0' * 64}\n"
                    ),
                ),
                patch.object(Path, "lstat", return_value=root_owner),
                self.assertRaisesRegex(RuntimeError, "differs from its vendor package"),
            ):
                fixture.stock_unit(fixture.package.FIREWALL, rpm_guest=True)

            for rpm_guest, drop_in in [
                (False, str(vendor)),
                (True, "/etc/systemd/system/local.conf"),
            ]:
                with (
                    patch.object(fixture, "Path", side_effect=paths),
                    patch.object(
                        fixture, "run", side_effect=answers(str(unit), drop_in)
                    ),
                    self.assertRaisesRegex(RuntimeError, "Unexpected systemd drop-ins"),
                ):
                    fixture.stock_unit(fixture.package.FIREWALL, rpm_guest=rpm_guest)


if __name__ == "__main__":
    unittest.main()
