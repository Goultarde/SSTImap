import unittest

from core.checks import _session_key
from data_types.http.form import Form


class SessionCacheKeyTests(unittest.TestCase):
    def test_key_is_stable_and_target_specific(self):
        args = {"url": "https://example.test/?q=*", "data": [], "headers": [], "cookies": []}

        self.assertEqual(_session_key(args), _session_key(dict(args)))
        self.assertEqual(_session_key(args), _session_key(dict(args, engine="java/jinja2", technique="R")))
        changed = dict(args, url="https://other.example.test/?q=*")
        self.assertNotEqual(_session_key(args), _session_key(changed))

    def test_form_cache_compacts_cli_arguments(self):
        form = Form({"module_params": {}}, "*")

        self.assertEqual(form._compact()["data_type"], "Form")


if __name__ == "__main__":
    unittest.main()
