"""Exercise the relay controller without opening sockets or attaching hooks."""

import unittest
from pathlib import Path
from runpy import run_path
from unittest.mock import MagicMock, patch


def staged(name):
    directory = Path(__file__).resolve().parent
    if name == "firewall-net.py":
        directory = directory.parents[2] / "tests"
    return run_path(str(directory / name))


with patch("runpy.run_path", side_effect=staged):
    import visible


class Overlap(unittest.TestCase):
    def setUp(self):
        self.address = visible.MATRIX_HOSTS[1]
        self.children = {"a": MagicMock(), "b": MagicMock()}
        self.streams = [MagicMock(), MagicMock()]
        self.kernel = self.enterContext(patch.object(visible, "identity"))
        self.kernel.cookie.return_value = 3
        self.forward = self.enterContext(patch.object(visible, "forward"))
        self.classify = self.enterContext(patch.object(visible, "classify"))
        self.classify.side_effect = [b"waiting", b"waiting", b"allow", b"deny"]
        self.kernel.snapshot.return_value = [0]
        self.live = {}
        self.bound = {}
        self.groups = {}
        for index, (side, child) in enumerate(self.children.items()):
            stream = self.streams[index]
            stream.getpeername.return_value = ("127.0.0.1", 41000 + index)
            stream.recv.side_effect = [side.encode(), b"tail"]
            self.live[stream] = (10 + index, 100 + index, 65534)
            self.bound[stream] = (side, self.address, visible.PORT)
            self.groups[side] = MagicMock()
            self.groups[side].stat.return_value.st_ino = 100 + index
            child.wait.return_value = 0
        self.kernel.live_client.side_effect = self.live.__getitem__
        self.kernel.attest.side_effect = self.bound.__getitem__
        self.kernel.CG.__truediv__.side_effect = self.groups.__getitem__
        self.reports = self.enterContext(patch.object(visible, "line", side_effect=["10 1", "11 1"]))

    def run_pair(self):
        flows = visible.attest_pair(self.streams, self.children, self.address)
        visible.inspect_pair(flows, [0], {"a": "allow", "b": "deny"})

    def test_reverse_accept_order_preserves_buffers(self):
        self.run_pair()
        self.assertEqual(
            [call.args[1] for call in self.classify.call_args_list],
            [b"b", b"a", b"atail", b"btail"],
        )
        self.streams[1].close.assert_called_once()
        self.forward.assert_called_once_with(self.streams[0], self.bound[self.streams[0]], b"atail")

    def test_denial_first_preserves_second_client(self):
        self.classify.side_effect = [b"waiting", b"waiting", b"deny", b"allow"]
        flows = visible.attest_pair(self.streams[::-1], self.children, self.address)
        visible.inspect_pair(flows, [0], {"a": "deny", "b": "allow"})
        self.streams[0].close.assert_called_once()
        self.forward.assert_called_once_with(self.streams[1], self.bound[self.streams[1]], b"btail")

    def test_swapped_child_cookies_fail_before_reading(self):
        self.reports.side_effect = ["11 1", "10 1"]
        self.assertRaises(AssertionError, self.run_pair)
        self.classify.assert_not_called()

    def test_early_syn_stops_both_clients(self):
        self.kernel.snapshot.return_value = [1]
        self.assertRaisesRegex(AssertionError, "incomplete hellos", self.run_pair)
        for child in self.children.values():
            child.stdin.write.assert_not_called()
        self.forward.assert_not_called()

    def test_wrong_second_verdict_forwards_neither(self):
        self.classify.side_effect = [b"waiting", b"waiting", b"allow", b"allow"]
        self.assertRaises(AssertionError, self.run_pair)
        self.forward.assert_not_called()

    def test_changed_cookie_after_denial_stops_forwarding(self):
        def changed(_timeout):
            self.live[self.streams[0]] = (12, 100, 65534)
            return 0

        self.children["b"].wait.side_effect = changed
        self.assertRaises(AssertionError, self.run_pair)
        self.forward.assert_not_called()


class AddressOnly(unittest.TestCase):
    def check_verdict(self, side, verdict):
        bound = (side, visible.MATRIX_HOSTS[1], visible.PORT)
        stream, child = MagicMock(), MagicMock()
        live = (42, 100, 65534)
        expected = [0]
        with (patch.object(visible.identity, "live_client", return_value=live),
              patch.object(visible.identity, "attest", return_value=bound),
              patch.object(visible.identity, "snapshot", return_value=expected),
              patch.object(visible, "verify_live"),
              patch.object(visible, "classify") as classify,
              patch.object(visible, "forward") as forward):
            def decide(actual, data, _deadline, hosts, profile):
                self.assertEqual((actual, data, hosts, profile),
                                 (bound, b"", visible.MATRIX_HOSTS, "addresses"))
                child.stdin.write.assert_not_called()
                return verdict.encode()

            classify.side_effect = decide
            result = visible.inspect(
                stream, child, expected, visible.MATRIX_HOSTS, "addresses", "address", verdict,
            )

        self.assertEqual(result, (bound, verdict))
        classify.assert_called_once()
        stream.recv.assert_not_called()
        child.stdin.write.assert_called_once_with("continue\n")
        if verdict == "allow":
            forward.assert_called_once_with(stream, bound, b"")
        else:
            forward.assert_not_called()

    def test_decides_without_reading_client_bytes(self):
        for side, verdict in (("a", "deny"), ("b", "allow")):
            with self.subTest(side=side):
                self.check_verdict(side, verdict)


if __name__ == "__main__":
    unittest.main()
