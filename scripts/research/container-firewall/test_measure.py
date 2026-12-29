"""No privileges or runtimes needed for these evidence checks."""

import unittest

from measure import ADDRESSES, verified


class Evidence(unittest.TestCase):
    def setUp(self):
        self.reply = {
            address: (["reply", "reply"] if i % 2 == 0 else ["timeout", 1])
            for i, address in enumerate(ADDRESSES)
        }
        self.attempts = [1] * 10
        self.sink = [1, 1, 0, 0] * 2

    def test_matching_side_only(self):
        self.assertTrue(verified(0, self.reply, self.attempts, self.sink))
        self.assertFalse(verified(1, self.reply, self.attempts, self.sink))

    def test_missing_hook_or_name(self):
        for index in range(len(self.attempts)):
            sample = self.attempts.copy()
            sample[index] = 0
            self.assertFalse(verified(0, self.reply, sample, self.sink))

    def test_leak_or_missing_control(self):
        for index in range(len(self.sink)):
            sample = self.sink.copy()
            sample[index] ^= 1
            self.assertFalse(verified(0, self.reply, self.attempts, sample))

    def test_routing_failure(self):
        self.reply[ADDRESSES[1]] = [101, 101]
        self.assertFalse(verified(0, self.reply, self.attempts, self.sink))
