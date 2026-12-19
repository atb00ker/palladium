import unittest

from palladium.model import Rule, render


class PolicyTests(unittest.TestCase):
    def test_quotes_literal_path_and_covers_folder(self):
        self.assertEqual(
            render(
                (
                    Rule("file", "/home/alex/My Notes", "read"),
                    Rule("folder", "/srv/public", "write"),
                )
            ),
            '"/home/alex/My Notes" r,\n"/srv/public/" rw,\n"/srv/public/**" rw,\n',
        )

    def test_block_and_allow_both_address_families(self):
        for choice, prefix in (("allow", ""), ("block", "audit deny ")):
            self.assertEqual(
                render((Rule("network", "", choice),)),
                f"{prefix}network inet,\n{prefix}network inet6,\n",
            )

    def test_rejects_policy_expressions_and_ambiguous_paths(self):
        for path in (
            "",
            "/",
            "here",
            "/a/../b",
            "/.",
            "/a//b",
            "//root",
            "/x/",
            "/a/**",
            "/f?",
            "/[12]",
            "/{a,b}",
            "/x\\n",
            "/@{HOME}",
            '/raw" rw,',
            "/a\nb",
            "/a\x00",
            "/x\u202e",
            "/long" * 900,
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                render((Rule("file", path, "read"),))

    def test_rejects_conflicts_and_unknown_intents(self):
        folder = Rule("folder", "/srv", "block")
        for rules in (
            (folder, folder),
            (folder, Rule("file", "/srv/data", "read")),
            (Rule("file", "/etc", "allow"),),
            (Rule("other", "", "write"),),
            (Rule("network", "host", "block"),),
            (Rule("network", "", "read"),),
        ):
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                render(rules)
        self.assertIn(
            'audit deny "/srv/**" rwklmx,',
            render((folder, Rule("file", "/srv2", "read"))),
        )

    def test_folder_reach(self):
        for kind, patterns in (
            ("directory", ("/",)),
            ("children", ("/", "/*")),
            ("folder", ("/", "/**")),
        ):
            self.assertEqual(
                render((Rule(kind, "/srv/Photos", "readonly"),)),
                "".join(
                    f'"/srv/Photos{pattern}" r,\naudit deny "/srv/Photos{pattern}" wlk,\n'
                    for pattern in patterns
                ),
            )

    def test_selected_children_and_block_exceptions(self):
        photo = Rule("file", "/photos/portrait", "read")
        private = Rule("folder", "/photos/private", "block")
        for outer in ("directory", "children", "folder"):
            parent = Rule(outer, "/photos", "read")
            self.assertIn('audit deny "/photos/private/**"', render((private, parent)))
            self.assertIn('audit deny "/photos/private/**"', render((parent, private)))
            if outer == "directory":
                self.assertIn('"/photos/portrait" r,', render((parent, photo)))
            else:
                with self.assertRaisesRegex(ValueError, "overlaps"):
                    render((parent, photo))
        with self.assertRaisesRegex(ValueError, "broader block"):
            render((Rule("file", "/photos/private/x", "read"), private))
