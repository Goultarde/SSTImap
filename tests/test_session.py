import unittest

from core.checks import _session_key


class SessionCacheKeyTests(unittest.TestCase):
    def test_key_is_stable_and_target_specific(self):
        args = {"url": "https://example.test/?q=*", "data": [], "headers": [], "cookies": []}

        self.assertEqual(_session_key(args), _session_key(dict(args)))
        changed = dict(args, url="https://other.example.test/?q=*")
        self.assertNotEqual(_session_key(args), _session_key(changed))


if __name__ == "__main__":
    unittest.main()
