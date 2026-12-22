"""Desktop editor for Palladium's managed AppArmor rules."""

import logging
from dataclasses import replace
from pathlib import Path
from threading import Thread

import gi

gi.require_version("Atk", "1.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Atk, Gdk, GLib, Gtk, Pango

from . import engine
from .engine import Profile, Rule, render

KINDS = {
    "file": "File",
    "folder": "Folder",
    "network": "Network sockets",
}
FOLDER_SCOPES = {
    "folder": (
        "Folder and All Subfolders",
        "Covers this folder and its contents at every level.",
    ),
    "children": (
        "Folder and Direct Files",
        "Covers this folder and files immediately inside it.",
    ),
    "directory": (
        "Folder Only",
        "Covers the folder entry itself, such as listing names.",
    ),
}
ICONS = {
    "file": "text-x-generic-symbolic",
    "folder": "folder-symbolic",
    "network": "network-wired-symbolic",
}
ACCESS = {
    "path": {
        "read": "Allow Read",
        "readonly": "Read Only",
        "write": "Allow Read and Write",
        "block": "Block Access",
    },
    "network": {"allow": "Allow Sockets", "block": "Block Sockets"},
}
SOCKETS = "IPv4 and IPv6 sockets"
SCOPE = (
    "Rules apply system-wide wherever this AppArmor profile is enforced. "
    "Vendor and administrator rules still apply. An allow rule can still be "
    "blocked by other restrictions."
)
AUDIT = "Explicit blocks generate audit events when they match."
FILE_BLOCK = (
    "File and folder blocks deny reads, writes, execution, executable memory mapping, "
    "links, and file locks."
)
READ = "Allow Read adds read permission. Any existing write permission still applies."
READ_ONLY = (
    "Read Only grants read permission and denies writes, appends, links, and locks. "
    "Existing execution permissions still apply."
)
RELOAD = (
    "Applying reloads this profile from disk, including other administrator edits. "
    "Restart the app if needed."
)
PRACTICE = (
    Profile(
        "practice.photo",
        "Photo Viewer",
        (
            Rule("folder", "/home/example/Pictures", "read"),
            Rule("file", "/home/example/Documents/photo-notes.txt", "write"),
            Rule("network", "", "block"),
        ),
        existing=(
            "Allow reading icons and themes in /usr/share/icons.",
            "Allow reading file type information in /usr/share/mime.",
            "Allow communication over Unix sockets.",
        ),
        sources='"/usr/share/icons/**" r,\n"/usr/share/mime/**" r,\nunix,\n',
    ),
    Profile(
        "practice.notes",
        "Notes",
        (Rule("folder", "/home/example/Documents/Notes", "write"),),
    ),
    Profile("practice.music", "Music Player"),
    Profile(
        "practice.backup",
        "Backup Utility",
        (Rule("folder", "/home/example/Backups", "write"),),
    ),
)
PRACTICE_ICONS = {
    "practice.photo": "image-x-generic-symbolic",
    "practice.notes": "accessories-text-editor-symbolic",
    "practice.music": "audio-x-generic-symbolic",
    "practice.backup": "drive-harddisk-symbolic",
}


def style(widget, *names):
    context = widget.get_style_context()
    for name in names:
        context.add_class(name)
    return widget


def column(spacing=0):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)


def row(spacing=0):
    return Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=spacing)


def label(content, *classes, wrap=False):
    widget = Gtk.Label(label=content, xalign=0)
    if wrap:
        widget.set_line_wrap(True)
        widget.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        widget.set_max_width_chars(72)
    return style(widget, *classes)


def fit(widget, text):
    widget.set_ellipsize(Pango.EllipsizeMode.END)
    widget.set_tooltip_text(text)
    return widget


def icon(name, size=18):
    widget = Gtk.Image.new_from_icon_name(name, Gtk.IconSize.MENU)
    widget.set_pixel_size(size)
    widget.set_valign(Gtk.Align.CENTER)
    return widget


def button(title, handler, *classes):
    widget = Gtk.Button.new_with_mnemonic(title)
    widget.connect("clicked", handler)
    return style(widget, *classes)


def scroller(child, *, minimum=0, maximum=None):
    widget = Gtk.ScrolledWindow()
    widget.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    widget.set_min_content_height(minimum)
    if maximum is not None:
        widget.set_max_content_height(maximum)
        widget.set_propagate_natural_height(True)
    widget.add(child)
    return widget


def policy_preview(policy, minimum=124):
    code = Gtk.TextView(editable=False, cursor_visible=False, monospace=True)
    code.set_wrap_mode(Gtk.WrapMode.CHAR)
    code.set_top_margin(12)
    code.set_bottom_margin(12)
    code.set_left_margin(12)
    code.set_right_margin(12)
    code.get_buffer().set_text(policy)
    return style(scroller(code, minimum=minimum), "code-panel")


def access_label(rule):
    return ACCESS["network" if rule.kind == "network" else "path"][rule.access]


def resource_kind(kind):
    return "folder" if kind in FOLDER_SCOPES else kind


def scope_label(kind):
    return FOLDER_SCOPES[kind][0] if kind in FOLDER_SCOPES else KINDS[kind]


def rule_target(rule):
    return SOCKETS if rule.kind == "network" else rule.path


def single_line(content):
    return " ".join(content.splitlines())


def dialog(parent, title, accept=None, width=520):
    widget = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    widget.set_destroy_with_parent(True)
    widget.set_default_size(width, -1)
    style(widget, "palladium", "editor-dialog")
    dismiss = style(
        widget.add_button("_Cancel" if accept else "_Close", Gtk.ResponseType.CANCEL),
        "secondary",
    )
    actions = style(dismiss.get_parent(), "dialog-actions")
    if accept:
        style(widget.add_button(accept, Gtk.ResponseType.OK), "primary")
        actions.set_child_non_homogeneous(dismiss, True)
    widget.set_default_response(Gtk.ResponseType.CANCEL)
    return widget


class RuleDialog:
    def __init__(self, parent, rules, index, practice):
        self.rules = rules
        self.index = index
        original = rules[index] if index is not None else Rule("file", "", "read")
        title = "Edit Rule" if index is not None else "Add Rule"
        self.dialog = dialog(parent, title, "_Save Rule")
        body = style(column(18), "dialog-body")
        self.dialog.get_content_area().pack_start(body, True, True, 0)
        body.add(label(title, "dialog-title"))
        if practice:
            body.add(label("Practice mode · Changes stay in this session.", "muted"))

        self.kind = Gtk.ComboBoxText()
        for key, name in KINDS.items():
            self.kind.append(key, name)
        self.kind.set_active_id(resource_kind(original.kind))
        self.field(body, "Rule _Type", self.kind, self.kind)

        self.path = Gtk.Entry(text=original.path)
        self.path.set_hexpand(True)
        path_line = row(8)
        path_line.add(self.path)
        self.browse = button("_Browse…", self.choose_path, "secondary")
        path_line.add(self.browse)
        self.path_field = self.field(body, "_Path", self.path, path_line)
        self.path_caption = label("", "muted", wrap=True)
        self.path_field.add(self.path_caption)

        self.folder_scope = Gtk.ComboBoxText()
        for key, (name, _) in FOLDER_SCOPES.items():
            self.folder_scope.append(key, name)
        self.folder_scope.set_active_id(
            original.kind if original.kind in FOLDER_SCOPES else "folder"
        )
        self.scope_field = self.field(
            body, "Folder _Scope", self.folder_scope, self.folder_scope
        )
        self.scope_caption = label("", "muted", wrap=True)
        self.scope_field.add(self.scope_caption)
        self.folder_scope.connect("changed", self.scope_changed)
        self.scope_changed()

        self.access = Gtk.ComboBoxText()
        self.field(body, "_Permission", self.access, self.access)
        self.access.connect("changed", self.access_changed)
        self.hint = label("", "muted", wrap=True)
        self.error = label("", "error-text", wrap=True)
        self.error.set_selectable(True)
        self.error.set_no_show_all(True)
        body.add(self.hint)
        body.add(self.error)
        self.path.connect("changed", lambda *_: self.error.hide())
        self.kind.connect("changed", self.kind_changed)
        self.kind_changed()
        self.access.set_active_id(original.access)

    @staticmethod
    def field(body, name, control, content):
        group = column(7)
        heading = label("", "field-label")
        heading.set_text_with_mnemonic(name)
        heading.set_mnemonic_widget(control)
        group.add(heading)
        group.add(content)
        body.add(group)
        return group

    def kind_changed(self, *_args):
        kind = self.kind.get_active_id()
        previous = self.access.get_active_id()
        choices = ACCESS["network" if kind == "network" else "path"]
        self.access.remove_all()
        for key, name in choices.items():
            self.access.append(key, name)
        self.access.set_active_id(
            previous if previous in choices else next(iter(choices))
        )
        self.path.set_placeholder_text(
            "/absolute/path/to/folder" if kind == "folder" else "/absolute/path/to/file"
        )
        resource = "folder" if kind == "folder" else "file"
        self.path_caption.set_text(f"Choose a {resource} or enter its full path.")
        self.browse.set_label(f"_Browse {resource.title()}s…")
        self.browse.set_use_underline(True)
        for field, visible in (
            (self.path_field, kind != "network"),
            (self.scope_field, kind == "folder"),
        ):
            field.set_no_show_all(not visible)
            if visible:
                field.show_all()
            else:
                field.hide()
        self.error.hide()
        self.access_changed()

    def scope_changed(self, *_args):
        self.scope_caption.set_text(FOLDER_SCOPES[self.folder_scope.get_active_id()][1])

    def access_changed(self, *_args):
        kind = self.kind.get_active_id()
        access = self.access.get_active_id()
        scope = (
            "This covers IPv4 and IPv6 sockets, including loopback. "
            if kind == "network"
            else ""
        )
        if access == "block":
            effect = f"{FILE_BLOCK} {AUDIT}" if kind != "network" else AUDIT
        elif access == "read":
            effect = f"{READ} Other restrictions can still block access."
        elif access == "readonly":
            effect = f"{READ_ONLY} {AUDIT}"
        else:
            effect = "Other restrictions can still block access."
        self.hint.set_text(scope + effect)

    def choose_path(self, _button):
        folder = self.kind.get_active_id() == "folder"
        action = (
            Gtk.FileChooserAction.SELECT_FOLDER
            if folder
            else Gtk.FileChooserAction.OPEN
        )
        chooser = Gtk.FileChooserNative.new(
            "Choose a Folder" if folder else "Choose a File",
            self.dialog,
            action,
            "_Choose",
            "_Cancel",
        )
        try:
            current = Path(self.path.get_text())
            if current.is_absolute() and not chooser.set_filename(str(current)):
                chooser.set_current_folder(str(current.parent))
            if chooser.run() == Gtk.ResponseType.ACCEPT:
                filename = chooser.get_filename()
                if filename:
                    self.path.set_text(str(Path(filename).resolve(strict=True)))
        except (OSError, RuntimeError):
            self.show_error(
                "This path could not be resolved. Choose an accessible file or folder."
            )
        finally:
            chooser.destroy()

    def show_error(self, message):
        self.error.set_text(message)
        self.error.show()
        if self.kind.get_active_id() != "network":
            self.path.grab_focus()

    @staticmethod
    def check_resource_type(rule):
        if rule.kind == "network":
            return
        path = Path(rule.path)
        try:
            is_directory = path.is_dir()
            exists = is_directory or path.exists()
        except OSError:
            return
        if is_directory and rule.kind == "file":
            raise ValueError("This path is a folder. Choose Folder as the rule type.")
        if exists and not is_directory and rule.kind in FOLDER_SCOPES:
            raise ValueError("This path is a file. Choose File as the rule type.")

    def run(self):
        self.dialog.show_all()
        self.kind.grab_focus()
        try:
            while self.dialog.run() == Gtk.ResponseType.OK:
                kind = self.kind.get_active_id()
                if kind == "folder":
                    kind = self.folder_scope.get_active_id()
                candidate = Rule(
                    kind,
                    "" if kind == "network" else self.path.get_text(),
                    self.access.get_active_id(),
                )
                updated = list(self.rules)
                if self.index is None:
                    updated.append(candidate)
                else:
                    updated[self.index] = candidate
                try:
                    render(tuple(updated))
                    self.check_resource_type(candidate)
                except ValueError as error:
                    self.show_error(str(error))
                    continue
                return tuple(updated)
        finally:
            self.dialog.destroy()
        return None


def review(parent, profile, rules, practice):
    try:
        policy = render(rules)
    except ValueError as error:
        parent.set_feedback("error", "Review needs attention", str(error))
        return False
    accept = "_Apply Practice Changes" if practice else "_Apply Changes"
    window = dialog(parent, "Review Changes", accept, width=700)
    window.set_default_size(700, 565)
    body = style(column(14), "dialog-body")
    window.get_content_area().pack_start(scroller(body, minimum=290), True, True, 0)
    body.add(label("Review Changes", "dialog-title"))
    body.add(label(profile.name, "review-profile", wrap=True))
    scope = (
        "Practice mode · Applying updates this example for this session only. "
        "No system changes will be made."
        if practice
        else f"{SCOPE} Applying requires administrator authorization."
    )
    body.add(
        style(
            label(scope, "review-scope", wrap=True),
            "practice" if practice else "notice",
        )
    )

    added = tuple(rule for rule in rules if rule not in profile.rules)
    removed = tuple(rule for rule in profile.rules if rule not in rules)
    changes = column(8)
    for group, heading in ((added, "Add"), (removed, "Remove")):
        for rule in group:
            line = row(10)
            badge = label(heading, "change-badge")
            badge.set_size_request(62, -1)
            badge.set_valign(Gtk.Align.START)
            line.add(badge)
            permission = access_label(rule)
            if rule.kind in FOLDER_SCOPES:
                permission = f"{scope_label(rule.kind)}  ·  {permission}"
            description = f"{permission}  ·  {rule_target(rule)}"
            text = fit(label(description), description)
            text.set_selectable(True)
            text.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
            line.pack_start(text, True, True, 0)
            changes.add(line)
    change_list = scroller(changes, maximum=114)
    change_list.set_overlay_scrolling(False)
    body.add(change_list)
    changed = added + removed
    scopes = {rule.kind for rule in changed}
    implications = [
        details for key, (_, details) in FOLDER_SCOPES.items() if key in scopes
    ]
    if any(rule.access == "block" and rule.kind != "network" for rule in changed):
        implications.append(FILE_BLOCK)
    if any(rule.access == "readonly" for rule in added):
        implications.append(READ_ONLY)
    if any(rule.access in ("block", "readonly") for rule in changed):
        implications.append(AUDIT)
    if any(rule.access == "read" for rule in added):
        implications.append(READ)
    if removed:
        implications.append(
            "Removing a rule leaves other rules for that resource in place."
        )
    if implications:
        body.add(label(" ".join(implications), "muted", wrap=True))
    if not practice:
        body.add(label(RELOAD, "muted", wrap=True))

    body.add(label("Generated AppArmor Rules", "field-label"))
    if not policy:
        body.add(
            label("This profile will have no Palladium rules.", "muted", wrap=True)
        )
    body.pack_start(policy_preview(policy), True, True, 0)
    window.show_all()
    window.get_widget_for_response(Gtk.ResponseType.CANCEL).grab_focus()
    try:
        return window.run() == Gtk.ResponseType.OK
    finally:
        window.destroy()


def existing_rules(parent, profile, practice):
    window = dialog(parent, "Existing Rules", width=660)
    body = style(column(14), "dialog-body")
    window.get_content_area().pack_start(body, True, True, 0)
    body.add(label("Existing Rules", "dialog-title"))
    body.add(label(profile.name, "review-profile", wrap=True))
    description = (
        "This practice example shows rules outside the Palladium editor."
        if practice
        else "These are rules written on disk outside Palladium."
    )
    body.add(
        style(
            label(
                f"{description} Includes, conditions and other security checks can change what works.",
                wrap=True,
            ),
            "notice",
        )
    )

    if profile.existing:
        contents = style(column(), "existing-list")
        for item in profile.existing:
            text = label(item, "existing-rule", wrap=True)
            text.set_selectable(True)
            contents.add(text)
        rules = scroller(contents, minimum=90, maximum=250)
        rules.set_overlay_scrolling(False)
        body.pack_start(rules, True, True, 0)
    else:
        body.add(
            label("Open the source text to inspect these rules.", "muted", wrap=True)
        )
    if profile.sources:
        advanced = Gtk.Expander(label="AppArmor Source Text")
        advanced.add(policy_preview(profile.sources, minimum=130))
        body.add(advanced)
    window.show_all()
    window.get_widget_for_response(Gtk.ResponseType.CANCEL).grab_focus()
    try:
        window.run()
    finally:
        window.destroy()


class PermissionsWindow(Gtk.Window):
    def __init__(
        self,
        discover_profiles=engine.discover,
        apply_rules=engine.apply,
        *,
        start_in_practice=False,
    ):
        super().__init__(title="Palladium App Permissions")
        self.set_default_size(1080, 710)
        self.set_size_request(670, 520)
        self.set_icon_name("security-high")
        self.discover_profiles = discover_profiles
        self.apply_rules = apply_rules
        self.practice = start_in_practice
        self.practice_profiles = PRACTICE
        self.system_profiles = ()
        self.system_problem = ""
        self.system_loaded = False
        self.profile = None
        self.draft = ()
        self.busy = None
        self.alive = True
        self.selecting = False

        provider = Gtk.CssProvider()
        provider.load_from_path(str(Path(__file__).with_name("style.css")))
        Gtk.StyleContext.add_provider_for_screen(
            self.get_screen(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        self.connect("destroy", self.on_destroy, provider)
        self.connect("delete-event", self.on_close)
        self.connect("key-press-event", self.on_key)
        style(self, "palladium")
        self.build()
        if self.practice:
            self.load_profiles()
        else:
            self.refresh()

    @property
    def dirty(self):
        return self.profile is not None and self.draft != self.profile.rules

    @property
    def writable(self):
        return (
            self.profile is not None
            and not self.profile.problem
            and (self.practice or not self.system_problem)
            and self.busy is None
        )

    def build(self):
        root = column()
        self.add(root)
        root.add(self.build_header())

        self.practice_banner = style(row(9), "practice", "practice-banner")
        self.practice_banner.add(icon("dialog-information-symbolic", 16))
        self.practice_banner.add(label("Practice Mode", "field-label"))
        self.practice_banner.pack_start(
            label(
                "Explore example profiles. No system changes will be made.", wrap=True
            ),
            True,
            True,
            0,
        )
        root.add(self.practice_banner)

        content = row()
        root.pack_start(content, True, True, 0)
        content.add(self.build_sidebar())
        content.add(
            style(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL), "divider")
        )

        workspace = style(column(), "workspace")
        content.pack_start(workspace, True, True, 0)
        self.feedback = style(row(10), "feedback")
        self.feedback.get_accessible().set_role(Atk.Role.ALERT)
        self.feedback_image = icon("dialog-information-symbolic")
        self.feedback.add(self.feedback_image)
        messages = column(3)
        self.feedback_title = label("", "field-label", wrap=True)
        self.feedback_detail = label("", wrap=True)
        self.feedback_detail.set_selectable(True)
        messages.add(self.feedback_title)
        messages.add(self.feedback_detail)
        self.feedback.pack_start(messages, True, True, 0)
        workspace.add(self.feedback)

        self.stack = Gtk.Stack()
        self.empty = self.build_empty()
        self.stack.add_named(self.empty, "empty")
        self.stack.add_named(scroller(self.build_profile()), "profile")
        workspace.pack_start(self.stack, True, True, 0)
        workspace.add(self.build_footer())
        root.show_all()
        self.feedback.hide()

    def build_header(self):
        header = style(row(12), "toolbar")
        mark = style(column(), "brand")
        mark.set_valign(Gtk.Align.CENTER)
        mark.add(icon("security-high-symbolic", 24))
        header.add(mark)
        name = column(2)
        name.add(label("Palladium", "brand-title"))
        name.add(label("AppArmor", "muted"))
        header.pack_start(name, True, True, 0)
        self.refresh_button = button(
            "_Refresh", lambda *_: self.on_refresh(), "secondary"
        )
        self.mode_button = button("_Practice Mode", self.switch_mode, "secondary")
        header.add(self.refresh_button)
        header.add(self.mode_button)
        return header

    def build_sidebar(self):
        sidebar = style(column(16), "sidebar")
        sidebar.set_size_request(246, -1)
        sidebar.add(label("AppArmor Profiles", "sidebar-title"))
        self.search = Gtk.SearchEntry()
        self.search.set_placeholder_text("Find a profile")
        self.search.get_accessible().set_name("Find a profile")
        self.search.connect("search-changed", self.filter_profiles)
        sidebar.add(self.search)

        self.profiles_list = Gtk.ListBox()
        self.profiles_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.profiles_list.set_filter_func(self.matches_search)
        self.profiles_list.connect("row-selected", self.select_profile)
        self.list_empty = label("", "muted", wrap=True)
        self.list_empty.set_margin_top(10)
        self.list_empty.set_margin_bottom(10)
        self.profiles_list.set_placeholder(self.list_empty)
        sidebar.pack_start(scroller(self.profiles_list), True, True, 0)
        self.sidebar_status = label("", "muted", wrap=True)
        sidebar.add(self.sidebar_status)
        return sidebar

    def build_empty(self):
        surface = column()
        center = style(column(13), "empty")
        center.set_valign(Gtk.Align.CENTER)
        center.set_halign(Gtk.Align.CENTER)
        mark = style(column(), "empty-icon")
        mark.set_halign(Gtk.Align.CENTER)
        mark.add(icon("security-high-symbolic", 27))
        center.add(mark)
        self.empty_title = label("", "page-title", wrap=True)
        self.empty_body = label("", "muted", wrap=True)
        self.empty_body.set_width_chars(32)
        self.empty_body.set_max_width_chars(50)
        for text in (self.empty_title, self.empty_body):
            text.set_xalign(0.5)
            text.set_justify(Gtk.Justification.CENTER)
            center.add(text)
        self.empty_practice = button("_Try Practice Mode", self.switch_mode, "primary")
        self.empty_practice.set_halign(Gtk.Align.CENTER)
        center.add(self.empty_practice)
        surface.pack_start(center, True, True, 0)
        return surface

    def build_profile(self):
        panel = style(column(19), "profile-panel")
        header = column(6)
        panel.add(header)
        self.profile_title = fit(label("", "page-title"), "")
        header.add(self.profile_title)
        metadata = row(10)
        self.profile_badge = style(label(""), "badge")
        self.profile_badge.set_valign(Gtk.Align.CENTER)
        metadata.add(self.profile_badge)
        self.profile_file = fit(label("", "muted", "small"), "")
        self.profile_file.set_valign(Gtk.Align.CENTER)
        metadata.pack_start(self.profile_file, True, True, 0)
        self.existing_button = button(
            "E_xisting Rules",
            lambda *_: existing_rules(self, self.profile, self.practice),
            "secondary",
        )
        metadata.pack_end(self.existing_button, False, False, 0)
        header.add(metadata)
        self.profile_scope = label("", "muted", wrap=True)
        header.add(self.profile_scope)
        self.profile_problem = style(label("", wrap=True), "notice")
        self.profile_problem.set_selectable(True)
        panel.add(self.profile_problem)

        rules = column(8)
        heading = row(12)
        titles = column(4)
        titles.add(label("Permission Rules", "section-title"))
        titles.add(
            label("Rules managed by Palladium for this profile.", "muted", wrap=True)
        )
        heading.pack_start(titles, True, True, 0)
        self.add_button = button("_Add Rule", lambda *_: self.edit_rule(), "primary")
        self.add_button.set_valign(Gtk.Align.CENTER)
        heading.add(self.add_button)
        rules.add(heading)
        self.rule_list = style(column(), "rule-list")
        rules.add(self.rule_list)
        panel.add(rules)
        return panel

    def build_footer(self):
        footer = style(row(10), "footer")
        self.footer_status = label("", "muted")
        self.footer_status.set_ellipsize(Pango.EllipsizeMode.END)
        self.footer_status.set_valign(Gtk.Align.CENTER)
        footer.pack_start(self.footer_status, True, True, 0)
        actions = row(10)
        actions.set_halign(Gtk.Align.END)
        actions.set_valign(Gtk.Align.CENTER)
        self.discard_button = button("_Discard Changes", self.discard, "secondary")
        self.review_button = button("Re_view Changes", self.review_changes, "primary")
        actions.add(self.discard_button)
        actions.add(self.review_button)
        footer.add(actions)
        footer.connect("size-allocate", self.resize_footer)
        self.footer = footer
        return footer

    @staticmethod
    def resize_footer(footer, allocation):
        orientation = (
            Gtk.Orientation.VERTICAL
            if allocation.width < 515
            else Gtk.Orientation.HORIZONTAL
        )
        if footer.get_orientation() != orientation:
            footer.set_orientation(orientation)

    def on_key(self, _window, event):
        if event.state & Gdk.ModifierType.CONTROL_MASK:
            if event.keyval == Gdk.KEY_f:
                self.search.grab_focus()
                return True
            if event.keyval == Gdk.KEY_r and self.refresh_button.get_visible():
                self.on_refresh()
                return True
        return False

    def on_destroy(self, _widget, provider):
        self.alive = False
        Gtk.StyleContext.remove_provider_for_screen(self.get_screen(), provider)

    def on_close(self, *_args):
        return self.busy == "apply" or not self.allow_discard(
            "Close Palladium and discard the pending changes?"
        )

    def current_profiles(self):
        return self.practice_profiles if self.practice else self.system_profiles

    def matches_search(self, item):
        query = self.search.get_text().strip().casefold()
        profile = item.profile
        return query in f"{profile.name} {profile.filename}".casefold()

    def filter_profiles(self, *_args):
        query = self.search.get_text().strip()
        self.list_empty.set_text(
            "No matching profiles." if query else "No profiles to show."
        )
        self.profiles_list.invalidate_filter()
        self.sidebar_status.set_text(
            "Example profiles" if self.practice else "Installed AppArmor profiles"
        )

    def load_profiles(self, preferred=None):
        self.selecting = True
        try:
            for item in self.profiles_list.get_children():
                item.destroy()
            selected = None
            for profile in self.current_profiles():
                item = Gtk.ListBoxRow()
                item.profile = profile
                contents = style(row(10), "profile-row")
                contents.add(
                    icon(
                        PRACTICE_ICONS.get(
                            profile.filename, "application-x-executable-symbolic"
                        ),
                        17,
                    )
                )
                title = fit(label(single_line(profile.name)), profile.name)
                contents.pack_start(title, True, True, 0)
                item.add(contents)
                self.profiles_list.add(item)
                if selected is None or profile.filename == preferred:
                    selected = item
            self.profiles_list.show_all()
            self.filter_profiles()
            if selected is not None and selected.get_child_visible():
                self.profiles_list.select_row(selected)
            self.set_profile(selected.profile if selected is not None else None)
        finally:
            self.selecting = False

    def select_profile(self, _list, item):
        if self.selecting or item is None or item.profile == self.profile:
            return
        if self.allow_discard("Open another profile and discard the pending changes?"):
            self.set_profile(item.profile)
            return
        self.selecting = True
        try:
            self.profiles_list.unselect_all()
            for previous in self.profiles_list.get_children():
                if previous.profile == self.profile and previous.get_child_visible():
                    self.profiles_list.select_row(previous)
                    break
        finally:
            self.selecting = False

    def set_profile(self, profile):
        self.profile = profile
        self.draft = profile.rules if profile else ()
        self.feedback.hide()
        self.update_profile()

    def update_profile(self):
        self.practice_banner.set_visible(self.practice)
        self.refresh_button.set_visible(not self.practice)
        self.mode_button.set_label(
            "_Back to System Profiles" if self.practice else "_Practice Mode"
        )
        self.mode_button.set_use_underline(True)
        self.mode_button.set_sensitive(self.busy is None)
        self.refresh_button.set_sensitive(self.busy is None)
        self.profiles_list.set_sensitive(self.busy is None)
        self.stack.set_visible_child_name("profile" if self.profile else "empty")
        self.footer.set_visible(self.profile is not None)

        if not self.profile:
            self.update_empty()
            return

        profile = self.profile
        problem = "" if self.practice else profile.problem or self.system_problem
        title = single_line(profile.name)
        self.profile_title.set_text(title)
        self.profile_title.set_tooltip_text(profile.name)
        self.profile_title.get_accessible().set_name(profile.name)
        self.profile_file.set_text("" if self.practice else profile.filename)
        self.profile_file.set_tooltip_text(None if self.practice else profile.filename)
        self.profile_file.set_visible(not self.practice)
        status = (
            "Example Profile"
            if self.practice
            else ("Read Only" if problem else "Installed Profile")
        )
        self.profile_badge.set_text(status)
        self.profile_scope.set_text(SCOPE)
        self.profile_scope.set_visible(not self.practice)
        self.profile_problem.set_text(problem)
        self.profile_problem.set_visible(bool(problem))
        self.existing_button.set_visible(bool(profile.existing or profile.sources))
        self.existing_button.set_sensitive(self.busy is None)
        self.update_rules()

    def update_empty(self):
        if self.busy == "refresh":
            title = "Looking for AppArmor profiles"
            details = "Palladium is checking the installed profiles."
        elif self.system_problem:
            title = "AppArmor profiles unavailable"
            details = self.system_problem
        else:
            title = "No AppArmor profiles found"
            details = "You can try the editor with example profiles in practice mode."
        self.empty_title.set_text(title)
        self.empty_body.set_text(details)
        self.empty_practice.set_visible(not self.practice and self.busy is None)

    def update_rules(self):
        for widget in self.rule_list.get_children():
            widget.destroy()
        for index, rule in enumerate(self.draft):
            line = style(row(12), "rule-row")
            mark = style(column(), "rule-icon")
            mark.set_valign(Gtk.Align.CENTER)
            mark.add(icon(ICONS[resource_kind(rule.kind)]))
            line.add(mark)

            text = column(4)
            text.set_valign(Gtk.Align.CENTER)
            title = fit(label(rule_target(rule), "rule-title"), rule_target(rule))
            title.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
            text.add(title)
            text.add(
                label(
                    f"{scope_label(rule.kind)}  ·  {access_label(rule)}",
                    "muted",
                    "small",
                    wrap=True,
                )
            )
            line.pack_start(text, True, True, 0)
            for title, action in (
                ("Edit", self.edit_rule),
                ("Remove", self.remove_rule),
            ):
                control = button(
                    title, lambda _, i=index, handler=action: handler(i), "rule-action"
                )
                control.get_accessible().set_name(
                    f"{title} rule for {rule_target(rule)}"
                )
                control.set_sensitive(self.writable)
                control.set_valign(Gtk.Align.CENTER)
                line.add(control)
            self.rule_list.add(line)

        if not self.draft:
            empty = style(column(5), "empty-rules")
            empty.add(label("No Palladium rules", "field-label"))
            empty.add(
                label(
                    "Use Add Rule to choose a file, folder, or network permission."
                    if self.practice
                    or not (self.profile.problem or self.system_problem)
                    else "Try Practice Mode to explore permissions without changing this profile.",
                    "muted",
                    wrap=True,
                )
            )
            self.rule_list.add(empty)
        self.rule_list.show_all()
        self.add_button.set_sensitive(self.writable)
        self.discard_button.set_sensitive(self.dirty and self.busy is None)
        self.review_button.set_sensitive(self.dirty and self.writable)
        self.footer_status.set_text(
            "Applying changes…"
            if self.busy == "apply"
            else "Unsaved changes"
            if self.dirty
            else "No pending changes"
        )

    def restore_rule_focus(self, index):
        lines = self.rule_list.get_children()
        if lines and self.draft:
            controls = lines[min(index, len(lines) - 1)].get_children()
            controls[-2].grab_focus()
        else:
            self.add_button.grab_focus()

    def edit_rule(self, index=None):
        if not self.writable:
            return
        form = RuleDialog(self, self.draft, index, self.practice)
        updated = form.run()
        if updated is not None:
            self.draft = updated
            self.feedback.hide()
            self.update_rules()
        if index is not None:
            self.restore_rule_focus(index)
        else:
            self.add_button.grab_focus()

    def remove_rule(self, index):
        if self.writable:
            self.draft = self.draft[:index] + self.draft[index + 1 :]
            self.feedback.hide()
            self.update_rules()
            self.restore_rule_focus(index)

    def discard(self, *_args):
        if self.allow_discard("Restore the saved rules for this profile?"):
            self.set_profile(self.profile)

    def allow_discard(self, description):
        if not self.dirty:
            return True
        window = dialog(self, "Discard Pending Changes?", "_Discard Changes")
        body = style(column(12), "dialog-body")
        window.get_content_area().add(body)
        body.add(label("Discard Pending Changes?", "dialog-title"))
        body.add(label(description, wrap=True))
        window.show_all()
        window.get_widget_for_response(Gtk.ResponseType.CANCEL).grab_focus()
        try:
            return window.run() == Gtk.ResponseType.OK
        finally:
            window.destroy()

    def switch_mode(self, *_args):
        if self.busy is not None or not self.allow_discard(
            "Switch modes and discard the pending changes?"
        ):
            return
        self.practice = not self.practice
        self.search.set_text("")
        if self.practice or self.system_loaded:
            self.load_profiles()
        else:
            self.set_profile(None)
            self.refresh()

    def on_refresh(self):
        if (
            self.busy is None
            and not self.practice
            and self.allow_discard(
                "Refresh installed profiles and discard the pending changes?"
            )
        ):
            self.refresh()

    def refresh(self):
        self.feedback.hide()
        self.run_worker("refresh", self.discover_profiles, self.finish_refresh)

    def finish_refresh(self, result, error):
        if error is not None:
            self.set_feedback("error", "Profiles could not be refreshed", error)
            self.update_profile()
            return
        profiles, self.system_problem = result
        self.system_profiles = tuple(profiles)
        self.system_loaded = True
        self.load_profiles(self.profile.filename if self.profile else None)

    def review_changes(self, *_args):
        if (
            not self.dirty
            or not self.writable
            or not review(self, self.profile, self.draft, self.practice)
        ):
            return
        profile, rules = self.profile, self.draft
        if self.practice:
            self.finish_apply(replace(profile, rules=rules), None)
        else:
            self.feedback.hide()
            self.run_worker(
                "apply", lambda: self.apply_rules(profile, rules), self.finish_apply
            )

    def finish_apply(self, result, error):
        if error is not None:
            canceled = error == "Authorization cancelled. No changes were made."
            self.set_feedback(
                "notice" if canceled else "error",
                "Authorization Cancelled" if canceled else "Apply needs attention",
                "Your draft is still available." if canceled else error,
            )
            self.update_profile()
            return
        profiles = tuple(
            result if item.filename == result.filename else item
            for item in self.current_profiles()
        )
        if self.practice:
            self.practice_profiles = profiles
        else:
            self.system_profiles = profiles
        self.load_profiles(result.filename)
        self.set_feedback(
            "success",
            "Practice changes applied" if self.practice else "Changes applied",
            "The example profile was updated for this session. No system changes were made."
            if self.practice
            else "AppArmor reloaded the profile. Restart the app if needed.",
        )

    def set_feedback(self, severity, title, detail):
        context = self.feedback.get_style_context()
        for name in ("error", "notice", "success"):
            context.remove_class(name)
        context.add_class(severity)
        self.feedback_image.set_from_icon_name(
            {
                "error": "dialog-error-symbolic",
                "notice": "dialog-information-symbolic",
                "success": "emblem-ok-symbolic",
            }[severity],
            Gtk.IconSize.MENU,
        )
        self.feedback_title.set_text(title)
        self.feedback_detail.set_text(detail)
        self.feedback.show()

    def run_worker(self, action, operation, callback):
        self.busy = action
        self.update_profile()

        def worker():
            try:
                result, error = operation(), None
            except ValueError as failure:
                result, error = None, str(failure)
            except Exception:
                logging.getLogger(__name__).exception("Palladium %s failed", action)
                result, error = None, "An unexpected error occurred."
            GLib.idle_add(self.complete_worker, callback, result, error)

        Thread(target=worker, daemon=True, name=f"palladium-{action}").start()

    def complete_worker(self, callback, result, error):
        if self.alive:
            self.busy = None
            callback(result, error)
        return GLib.SOURCE_REMOVE


def main():
    window = PermissionsWindow()
    window.connect("destroy", Gtk.main_quit)
    window.show()
    Gtk.main()
