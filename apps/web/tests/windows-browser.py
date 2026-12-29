"""Exercise the Windows production bundle with strict, stateful Tauri IPC mocks."""

import argparse
from copy import deepcopy
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


DIST = Path(__file__).resolve().parents[1] / "dist-windows"
EXE = r"C:\Program Files\Example Browser\browser.exe"
BACKUP_APP = r"C:\Tools\editor.exe"


class Assets(SimpleHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        if path != "/" and not Path(path).suffix:
            self.path = "/index.html"
        super().do_GET()

    def log_message(self, *_):
        pass


class Firewall:
    def __init__(self):
        self.status = {
            "kind": "available",
            "on": False,
            "enforcing": False,
            "activity_allowed_supported": False,
            "activity_connections_available": True,
        }
        self.rules = []
        self.entries = [
            {
                "kind": "blocked",
                "reason": "app",
                "app": EXE,
                "destination": "192.0.2.1",
                "domain": "example.test",
                "first": 1,
                "last": 1,
                "count": 1,
            }
        ]
        self.settings = {"retention_days": 7, "allowed": False}
        self.calls = []
        self.unexpected = []
        self.executable_path = EXE
        self.import_result = "cancel"
        self.export_saved = False
        self.activity_problem = None
        self.stage_next = False
        self.staged = None

    def activity(self, entries):
        return {
            "entries": entries,
            "settings": self.settings,
            "recovered": False,
        }

    def snapshot(self):
        if self.status["kind"] != "available":
            return {"status": {"kind": self.status["kind"]}, "rules": [], "activity": None}
        return deepcopy({
            "status": self.status,
            "rules": self.rules,
            "activity": None if self.activity_problem else self.activity(self.entries),
            "activity_problem": self.activity_problem,
        })

    def change(self, operation):
        match operation:
            case {"op": "put", "rule": rule}:
                assert rule["mode"] in {"allow", "block", "limit"}
                self.rules = [item for item in self.rules if item["app"] != rule["app"]]
                self.rules.append(rule)
            case {"op": "remove", "app": app}:
                self.rules = [item for item in self.rules if item["app"] != app]
            case {"op": "set_activity", "settings": settings}:
                assert 1 <= settings["retention_days"] <= 30
                assert not settings["allowed"] or self.status["activity_allowed_supported"]
                self.settings = settings
            case {"op": "clear_activity"}:
                self.entries = []
            case {"op": "enable"} | {"op": "disable"}:
                if self.stage_next:
                    self.stage_next = False
                    self.staged = operation
                    self.status["pending"] = 60
                else:
                    self.status["on"] = self.status["enforcing"] = operation["op"] == "enable"
            case {"op": "confirm"}:
                assert self.staged is not None
                self.status.pop("pending")
                self.change(self.staged)
                self.staged = None
            case _:
                self.unexpected.append(operation)
                raise AssertionError(f"Unexpected firewall operation {operation}")
        return self.snapshot()

    def invoke(self, command, arguments):
        self.calls.append((command, arguments))
        match command, arguments:
            case "firewall_snapshot", {} if not arguments:
                return self.snapshot()
            case "firewall_change", {"operation": operation}:
                return self.change(operation)
            case "firewall_activity", {"filter": criteria}:
                kind = criteria.get("kind")
                search = criteria.get("search", "").lower()
                return self.activity([
                    row for row in self.entries
                    if (not kind or row["kind"] == kind) and search in str(row).lower()
                ])
            case "firewall_pick_executable", {} if not arguments:
                return self.executable_path
            case "firewall_export_rules", {} if not arguments:
                return self.export_saved
            case "firewall_import_rules", {} if not arguments:
                if self.import_result == "cancel":
                    return None
                if self.import_result == "invalid":
                    raise ValueError("Invalid rules backup.")
                self.rules = [{"app": BACKUP_APP, "mode": "limit", "sites": ["example.test"]}]
                return self.snapshot()
            case _:
                self.unexpected.append(command)
                raise AssertionError(f"Unexpected Tauri command {command}")


def routes(page, url, firewall):
    for route in ["/", "/firewall", "/firewall/applications", "/firewall/activity", "/apps", "/apps/profile", "/blocked", "/shared-rules/test", "/rule-sets", "/rule-sets/example", "/assistant", "/system"]:
        start = len(firewall.calls)
        page.goto(url + route)
        expect(page).to_have_title("Palladium | Firewall")
        expect(page.get_by_text("Firewall Off", exact=True)).to_be_visible()
        assert [command for command, _ in firewall.calls[start:]] == ["firewall_snapshot"], route
        expect(page.get_by_role("navigation").get_by_role("link")).to_have_text(["Applications", "Activity"])
        expect(page.get_by_text("AppArmor")).to_have_count(0)
        if route == "/firewall/activity":
            expect(page.get_by_role("heading", name="Activity", exact=True)).to_be_visible()
        elif route in {"/firewall", "/firewall/applications"}:
            expect(page.get_by_role("button", name="Choose Executable")).to_be_visible()
        else:
            expect(page).to_have_url(url + "/firewall")


def service_states(page, url, firewall, screenshot):
    for kind, message in [
        ("unavailable", "Install Palladium to add the firewall service."),
        ("permission", "Your Windows account cannot connect to the firewall service."),
        ("offline", "The firewall service is offline. Saved rules may still apply."),
    ]:
        firewall.status["kind"] = kind
        page.goto(url + "/firewall")
        expect(page.get_by_text(message)).to_be_visible()
        expect(page.get_by_role("button", name="Choose Executable")).to_have_count(0)
        screenshot(kind)
    firewall.status["kind"] = "available"
    page.get_by_role("button", name="Retry").click()
    expect(page.get_by_text("Firewall Off", exact=True)).to_be_visible()


def rules(page, firewall, screenshot):
    page.get_by_role("button", name="Choose Executable").click()
    expect(page.get_by_role("heading", name="browser.exe")).to_be_visible()
    mode = page.get_by_label("Internet Access")
    expect(mode.locator("option")).to_have_text(["Allow Everything", "Block Everything", "Only These Sites"])
    mode.select_option("limit")
    page.get_by_label("Sites and IP Ranges").fill("example.test\n192.0.2.0/24")
    screenshot("rule-editor")
    page.get_by_role("button", name="Review Change").click()
    expect(page.get_by_role("dialog")).to_contain_text("example.test, 192.0.2.0/24")
    assert firewall.rules == []
    screenshot("review-rule")
    page.get_by_role("button", name="Apply Rule").click()
    apps = page.get_by_role("list", name="Firewall Applications")
    expect(apps.get_by_role("button", name="browser.exe", exact=False)).to_contain_text("Only These Sites")
    assert firewall.rules == [{"app": EXE, "mode": "limit", "sites": ["example.test", "192.0.2.0/24"]}]
    page.reload()
    expect(apps.get_by_role("button", name="browser.exe", exact=False)).to_contain_text("Only These Sites")
    firewall.executable_path = EXE.lower()
    page.get_by_role("button", name="Choose Executable").click()
    expect(page.get_by_text(EXE, exact=True).first).to_be_visible()
    expect(mode).to_have_value("limit")
    expect(apps.get_by_role("button")).to_have_count(1)
    page.get_by_role("button", name="Add Packaged App").click()
    page.get_by_label("Package Family Name").fill("Example.StoreApp_abcdefghijklm")
    page.get_by_role("button", name="Choose App").click()
    expect(page.get_by_role("heading", name="Example.StoreApp_abcdefghijklm")).to_be_visible()
    firewall.stage_next = True
    page.get_by_role("button", name="Turn On").click()
    expect(page.get_by_text("Confirm this change before it expires.", exact=False)).to_be_visible()
    expect(page.get_by_role("button", name="Turn On")).to_be_disabled()
    assert not firewall.status["on"]
    screenshot("staged-change")
    page.get_by_role("button", name="Keep Change").click()
    expect(page.get_by_text("Firewall On", exact=True)).to_be_visible()
    page.get_by_role("button", name="Turn Off").click()
    page.get_by_role("dialog").get_by_role("button", name="Turn Off").click()
    expect(page.get_by_text("Firewall Off", exact=True)).to_be_visible()


def backup(page, firewall):
    page.get_by_role("button", name="Export Rules").click()
    expect(page.get_by_text("Rules exported.")).to_have_count(0)
    firewall.export_saved = True
    page.get_by_role("button", name="Export Rules").click()
    expect(page.get_by_text("Rules exported.")).to_be_visible()
    page.get_by_role("button", name="Import Rules").click()
    expect(page.get_by_text("Rules exported.")).to_have_count(0)
    assert firewall.rules[0]["app"] == EXE
    firewall.import_result = "invalid"
    page.get_by_role("button", name="Import Rules").click()
    expect(page.get_by_role("alert")).to_contain_text("Invalid rules backup.")
    assert firewall.rules[0]["app"] == EXE
    firewall.import_result = "confirm"
    page.get_by_role("button", name="Import Rules").click()
    expect(page.get_by_text("Rules imported.")).to_be_visible()
    apps = page.get_by_role("list", name="Firewall Applications")
    expect(apps.get_by_role("button")).to_have_count(1)
    apps.get_by_role("button", name="editor.exe", exact=False).click()
    page.get_by_role("button", name="Remove Rule").click()
    page.get_by_role("dialog").get_by_role("button", name="Remove Rule").click()
    expect(page.get_by_text("No application rules yet.")).to_be_visible()
    assert firewall.rules == []


def activity(page, firewall, screenshot):
    firewall.activity_problem = "Could not read the firewall activity log."
    page.reload()
    page.get_by_role("link", name="Activity").click()
    expect(page).to_have_url("/firewall/activity")
    expect(page.get_by_text(firewall.activity_problem)).to_be_visible()
    screenshot("activity-unavailable")
    firewall.activity_problem = None
    page.get_by_role("button", name="Retry Activity").click()
    expect(page.get_by_text("Windows is reporting blocked connections only.")).to_be_visible()
    expect(page.get_by_label("Filter Events").locator("option")).to_have_text(["All Events", "Blocked", "Changes"])
    page.get_by_text("Activity Settings", exact=True).click()
    screenshot("activity-settings")
    days = page.get_by_label("Keep Activity (Days)")
    days.fill("31")
    expect(page.get_by_role("button", name="Save", exact=True)).to_be_disabled()
    days.fill("14")
    page.get_by_role("button", name="Save", exact=True).click()
    expect(days).to_be_hidden()
    assert firewall.settings == {"retention_days": 14, "allowed": False}
    page.reload()
    page.get_by_text("Activity Settings", exact=True).click()
    expect(days).to_have_value("14")
    page.get_by_text("Activity Settings", exact=True).click()
    page.get_by_label("Search Activity").fill("example.test")
    expect(page.get_by_text("example.test", exact=False)).to_be_visible()
    assert firewall.calls[-1] == ("firewall_activity", {"filter": {"kind": None, "search": "example.test"}})
    page.get_by_role("button", name="Clear Activity").click()
    page.get_by_role("dialog").get_by_role("button", name="Clear Activity").click()
    expect(page.get_by_text("No matching activity.")).to_be_visible()
    assert not firewall.entries
    firewall.status["activity_connections_available"] = False
    page.get_by_role("button", name="Refresh", exact=True).click()
    expect(page.get_by_text("Windows is not reporting new connection events.", exact=False)).to_be_visible()
    expect(page.get_by_text("Activity Settings", exact=True)).to_be_visible()
    firewall.status.update(activity_connections_available=True, activity_allowed_supported=True)
    page.get_by_role("button", name="Refresh", exact=True).click()
    expect(page.get_by_label("Filter Events").locator("option")).to_have_text(["All Events", "Allowed", "Blocked", "Changes"])
    page.get_by_text("Activity Settings", exact=True).click()
    expect(page.get_by_role("checkbox", name="Blocked Only")).to_be_visible()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", help="Use an installed Chromium executable")
    parser.add_argument("--screenshots", type=Path, help="Save representative screen captures")
    args = parser.parse_args()
    if not (DIST / "index.html").is_file():
        parser.error("Build with pnpm --filter @palladium/web build:windows first")
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)

    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Assets, directory=DIST)) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=args.chromium)
                page = browser.new_page(base_url=url, viewport={"width": 960, "height": 680})
                problems = []
                page.on("pageerror", lambda error: problems.append(str(error)))
                firewall = Firewall()
                page.expose_function("mockInvoke", firewall.invoke)
                page.add_init_script("window.__TAURI_INTERNALS__ = { invoke: (command, args = {}) => mockInvoke(command, args) }")

                def screenshot(name):
                    if args.screenshots:
                        page.screenshot(path=args.screenshots / f"{name}.png")

                routes(page, url, firewall)
                service_states(page, url, firewall, screenshot)
                rules(page, firewall, screenshot)
                backup(page, firewall)
                activity(page, firewall, screenshot)
                assert not firewall.unexpected, firewall.unexpected
                assert not problems, problems
                browser.close()
        finally:
            server.shutdown()
    print("Windows browser checks passed")


if __name__ == "__main__":
    main()
