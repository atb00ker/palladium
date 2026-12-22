"""Interaction tests for the GTK editor with an unprivileged AppArmor adapter."""

import time
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import Mock, patch

from palladium.engine import Profile, Rule, render
from palladium.ui import Gdk, GLib, Gtk, PermissionsWindow, RuleDialog

DISPLAY_AVAILABLE, _ = Gtk.init_check()
PROFILE = Profile(
    "example.viewer",
    "Example Viewer",
    (Rule("file", "/srv/photos/index.txt", "read"),),
    "example-revision",
)


def descendants(widget, widget_type):
    if isinstance(widget, widget_type):
        yield widget
    if isinstance(widget, Gtk.Container):
        for child in widget.get_children():
            yield from descendants(child, widget_type)


@unittest.skipUnless(DISPLAY_AVAILABLE, "GTK requires a display")
class PermissionsTests(unittest.TestCase):
    def wait_until(self, condition):
        deadline = time.monotonic() + 3
        context = GLib.MainContext.default()
        while time.monotonic() < deadline:
            while context.pending():
                context.iteration(False)
            if condition():
                return
            time.sleep(0.01)
        self.fail("Timed out waiting for the GTK window")

    def make_window(self, *, practice=False, discover=None, apply=None):
        if discover is None:
            discover = Mock(return_value=([PROFILE], ""))
        if apply is None:
            apply = Mock()
        window = PermissionsWindow(discover, apply, start_in_practice=practice)
        self.addCleanup(window.destroy)
        window.show()
        self.wait_until(lambda: window.busy is None and window.get_mapped())
        return window

    def respond_to(self, name, show, result, inspect=None):
        failures = []

        def respond():
            for window in Gtk.Window.list_toplevels():
                if isinstance(window, Gtk.Dialog) and window.get_title() == name:
                    try:
                        if inspect is not None:
                            inspect(window)
                        window.response(result)
                    except Exception as error:  # noqa: BLE001
                        # GTK callbacks cannot propagate assertions through Dialog.run().
                        failures.append(error)
                        window.response(Gtk.ResponseType.CANCEL)
                    return GLib.SOURCE_REMOVE
            failures.append(AssertionError(f"Dialog did not open: {name}"))
            return GLib.SOURCE_REMOVE

        source = GLib.idle_add(respond)
        try:
            value = show()
        finally:
            if GLib.MainContext.default().find_source_by_id(source):
                GLib.source_remove(source)
                self.fail(f"Dialog did not open: {name}")
        if failures:
            raise failures[0]
        return value

    def check_review(self, dialog, expected_policy):
        preview = next(descendants(dialog, Gtk.TextView))
        self.assertFalse(preview.get_editable())
        buffer = preview.get_buffer()
        self.assertEqual(buffer.get_text(*buffer.get_bounds(), False), expected_policy)

    @staticmethod
    def visible_text(dialog):
        return " ".join(
            item.get_text()
            for item in descendants(dialog, Gtk.Label)
            if item.get_mapped()
        )

    def test_practice_add_edit_review_and_apply(self):
        discover = Mock()
        apply = Mock()
        window = self.make_window(practice=True, discover=discover, apply=apply)
        original = window.profile

        def choose_folder(dialog):
            kind, folder_scope, access = descendants(dialog, Gtk.ComboBoxText)
            kind.set_active_id("folder")
            self.assertEqual(folder_scope.get_active_id(), "folder")
            access.set_active_id("write")
            path = next(descendants(dialog, Gtk.Entry))
            path.set_text("/home/example/Exports")

        self.respond_to(
            "Add Rule", window.add_button.clicked, Gtk.ResponseType.OK, choose_folder
        )
        self.assertTrue(window.dirty)
        self.assertEqual(
            window.draft[-1], Rule("folder", "/home/example/Exports", "write")
        )

        def choose_block(dialog):
            _kind, _folder_scope, access = descendants(dialog, Gtk.ComboBoxText)
            access.set_active_id("block")
            self.assertIn("executable memory mapping", self.visible_text(dialog))

        edit = window.rule_list.get_children()[-1].get_children()[-2]
        self.respond_to("Edit Rule", edit.clicked, Gtk.ResponseType.OK, choose_block)
        draft = window.draft
        self.assertEqual(draft[-1], Rule("folder", "/home/example/Exports", "block"))

        def check_review(dialog):
            self.check_review(dialog, render(draft))
            text = self.visible_text(dialog)
            self.assertIn("No system changes will be made", text)
            self.assertIn("Folder and All Subfolders", text)

        self.respond_to(
            "Review Changes",
            window.review_button.clicked,
            Gtk.ResponseType.CANCEL,
            check_review,
        )
        self.assertEqual(window.draft, draft)
        self.assertEqual(window.profile, original)
        self.respond_to(
            "Review Changes", window.review_button.clicked, Gtk.ResponseType.OK
        )
        self.assertEqual(window.profile.rules, draft)
        self.assertFalse(window.dirty)
        self.assertIn("No system changes", window.feedback_detail.get_text())
        discover.assert_not_called()
        apply.assert_not_called()
        other = self.make_window(practice=True)
        self.assertEqual(other.profile, original)

    def test_folder_scope_read_only_and_resolved_browse_target(self):
        window = self.make_window(practice=True)
        with TemporaryDirectory() as temporary:
            target = Path(temporary, "photos")
            target.mkdir()
            link = Path(temporary, "link")
            link.symlink_to(target, target_is_directory=True)
            picker = Mock()
            picker.run.return_value = Gtk.ResponseType.ACCEPT
            picker.get_filename.return_value = str(link)

            def choose(dialog):
                kind, scope, access = descendants(dialog, Gtk.ComboBoxText)
                self.assertFalse(scope.get_mapped())
                kind.set_active_id("folder")
                self.assertTrue(scope.get_mapped())
                scope.set_active_id("children")
                self.assertIn("files immediately inside", self.visible_text(dialog))
                self.assertIn(
                    "Any existing write permission", self.visible_text(dialog)
                )
                access.set_active_id("readonly")
                self.assertIn(
                    "denies writes, appends, links, and locks",
                    self.visible_text(dialog),
                )
                browse = next(
                    item
                    for item in descendants(dialog, Gtk.Button)
                    if "Browse Folders" in item.get_label()
                )
                browse.clicked()
                self.assertEqual(
                    next(descendants(dialog, Gtk.Entry)).get_text(), str(target)
                )

            with patch(
                "palladium.ui.Gtk.FileChooserNative.new", return_value=picker
            ) as chooser:
                self.respond_to(
                    "Add Rule", window.add_button.clicked, Gtk.ResponseType.OK, choose
                )
                self.assertEqual(
                    chooser.call_args.args[2], Gtk.FileChooserAction.SELECT_FOLDER
                )
            self.assertEqual(
                window.draft[-1], Rule("children", str(target), "readonly")
            )

            def change_scope(dialog):
                kind, scope, access = descendants(dialog, Gtk.ComboBoxText)
                self.assertEqual(kind.get_active_id(), "folder")
                self.assertEqual(scope.get_active_id(), "children")
                self.assertEqual(access.get_active_id(), "readonly")
                scope.set_active_id("directory")
                self.assertIn("listing names", self.visible_text(dialog))

            edit = window.rule_list.get_children()[-1].get_children()[-2]
            self.respond_to(
                "Edit Rule", edit.clicked, Gtk.ResponseType.OK, change_scope
            )
            self.assertEqual(
                window.draft[-1], Rule("directory", str(target), "readonly")
            )

            def check_review(dialog):
                self.check_review(dialog, render(window.draft))
                text = self.visible_text(dialog)
                self.assertIn("Folder Only", text)
                self.assertIn("Existing execution permissions still apply.", text)

            self.respond_to(
                "Review Changes",
                window.review_button.clicked,
                Gtk.ResponseType.CANCEL,
                check_review,
            )

    def test_manual_path_types(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = root / "notes.txt"
            document.touch()
            with self.assertRaisesRegex(ValueError, "Choose Folder as the rule type"):
                RuleDialog.check_resource_type(Rule("file", str(root), "read"))
            with self.assertRaisesRegex(ValueError, "Choose File as the rule type"):
                RuleDialog.check_resource_type(Rule("children", str(document), "read"))
            RuleDialog.check_resource_type(
                Rule("folder", str(root / "future"), "readonly")
            )

    def test_existing_rules_show_summary_and_collapsed_source(self):
        window = self.make_window(practice=True)
        self.assertTrue(window.existing_button.get_visible())

        def check_existing(dialog):
            summary = self.visible_text(dialog)
            self.assertIn("/usr/share/icons", summary)
            self.assertIn("Includes, conditions and other security checks", summary)
            advanced = next(descendants(dialog, Gtk.Expander))
            self.assertFalse(advanced.get_expanded())
            advanced.set_expanded(True)
            self.check_review(dialog, window.profile.sources)

        self.respond_to(
            "Existing Rules",
            window.existing_button.clicked,
            Gtk.ResponseType.CANCEL,
            check_existing,
        )
        self.assertFalse(window.dirty)
        window.profiles_list.select_row(window.profiles_list.get_children()[1])
        self.assertFalse(window.existing_button.get_visible())

    def test_draft_survives_cancelled_navigation_and_close(self):
        window = self.make_window(practice=True)
        original = window.profile
        remove = window.rule_list.get_children()[0].get_children()[-1]
        remove.clicked()
        draft = window.draft

        other = window.profiles_list.get_children()[1]
        for action in (
            lambda: window.profiles_list.select_row(other),
            window.mode_button.clicked,
            window.on_close,
        ):
            self.respond_to("Discard Pending Changes?", action, Gtk.ResponseType.CANCEL)
            self.assertEqual(window.profile, original)
            self.assertEqual(window.draft, draft)

        self.respond_to(
            "Discard Pending Changes?",
            window.discard_button.clicked,
            Gtk.ResponseType.OK,
        )
        self.assertEqual(window.draft, original.rules)
        self.assertFalse(window.dirty)

    def test_unavailable_system_can_enter_and_leave_practice(self):
        window = self.make_window(discover=lambda: ([], "AppArmor is unavailable."))
        self.assertEqual(window.stack.get_visible_child_name(), "empty")
        self.assertIn("AppArmor is unavailable.", window.empty_body.get_text())
        self.assertTrue(window.empty_practice.get_visible())
        window.empty_practice.clicked()
        self.assertTrue(window.practice_banner.get_visible())
        self.assertEqual(window.profile.name, "Photo Viewer")
        window.mode_button.clicked()
        self.assertFalse(window.practice_banner.get_visible())
        self.assertEqual(window.stack.get_visible_child_name(), "empty")

    def test_search_keeps_selection_and_is_keyboard_accessible(self):
        window = self.make_window(practice=True)
        event = Gdk.Event.new(Gdk.EventType.KEY_PRESS)
        event.keyval = Gdk.KEY_f
        event.state = Gdk.ModifierType.CONTROL_MASK
        event.window = window.get_window()
        self.assertTrue(window.emit("key-press-event", event))
        self.assertIs(window.get_focus(), window.search)
        window.search.set_text("notes")
        rows = window.profiles_list.get_children()
        self.wait_until(
            lambda: [row.get_child_visible() for row in rows].count(True) == 1
        )
        self.assertEqual(window.profile.name, "Photo Viewer")
        window.profiles_list.select_row(rows[1])
        self.assertEqual(window.profile.name, "Notes")

    def test_read_only_profile_and_cancelled_refresh(self):
        disabled = Profile("legacy", "Legacy", problem="No supported local include.")
        discover = Mock(return_value=([PROFILE, disabled], ""))
        window = self.make_window(discover=discover)
        available, read_only = window.profiles_list.get_children()
        window.profiles_list.select_row(read_only)
        self.assertFalse(window.add_button.get_sensitive())
        self.assertEqual(window.profile_problem.get_text(), disabled.problem)
        self.assertNotIn("Use Add Rule", self.visible_text(window.rule_list))
        self.assertIn("Practice Mode", self.visible_text(window.rule_list))
        window.profiles_list.select_row(available)
        window.rule_list.get_children()[0].get_children()[-1].clicked()
        self.respond_to(
            "Discard Pending Changes?",
            window.refresh_button.clicked,
            Gtk.ResponseType.CANCEL,
        )
        self.assertEqual(discover.call_count, 1)
        self.assertTrue(window.dirty)

    def test_system_apply_keeps_draft_on_cancel_and_retries(self):
        confirm = Event()
        self.addCleanup(confirm.set)
        original = PROFILE
        attempts = []

        def apply(profile, rules):
            if not confirm.wait(3):
                raise ValueError("Test authorization timed out")
            attempts.append((profile, rules))
            if len(attempts) == 1:
                raise ValueError("Authorization cancelled. No changes were made.")
            return replace(profile, rules=rules, revision="next-revision")

        window = self.make_window(apply=apply)
        window.rule_list.get_children()[0].get_children()[-1].clicked()
        self.respond_to(
            "Review Changes",
            window.review_button.clicked,
            Gtk.ResponseType.OK,
        )
        self.assertEqual(window.busy, "apply")
        self.assertTrue(window.on_close())
        self.assertFalse(window.refresh_button.get_sensitive())
        confirm.set()
        self.wait_until(lambda: window.busy is None)
        self.assertEqual(window.feedback_title.get_text(), "Authorization Cancelled")
        self.assertTrue(window.dirty)
        self.assertEqual(window.profile, original)
        self.respond_to(
            "Review Changes", window.review_button.clicked, Gtk.ResponseType.OK
        )
        self.wait_until(lambda: window.busy is None)
        self.assertEqual(attempts, [(original, ()), (original, ())])
        self.assertEqual(window.feedback_title.get_text(), "Changes applied")
        self.assertFalse(window.dirty)
        self.assertEqual(window.profile.revision, "next-revision")
