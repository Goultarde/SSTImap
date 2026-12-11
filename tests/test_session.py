import unittest
import json
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

from core.checks import (_load_session, _save_session, _session_engine_matches,
                         _session_key, check_ruleset, get_ruleset)
from data_types.http.form import Form


class SessionCacheKeyTests(unittest.TestCase):
    def test_key_is_stable_and_target_specific(self):
        args = {"url": "https://example.test/?q=*", "data": [], "headers": [], "cookies": []}

        self.assertEqual(_session_key(args), _session_key(dict(args)))
        self.assertEqual(_session_key(args), _session_key(dict(args, engine="java/jinja2", technique="R")))
        changed = dict(args, url="https://other.example.test/?q=*")
        self.assertNotEqual(_session_key(args), _session_key(changed))

    def test_bare_language_matches_plugin_and_cache(self):
        plugin = {"plugin": "Freemarker", "group": "java", "language": "java"}

        self.assertTrue(_session_engine_matches(plugin, "java"))
        self.assertTrue(_session_engine_matches(plugin, "java:*"))
        self.assertFalse(_session_engine_matches(plugin, "python"))

    def test_default_wildcard_still_matches_plugins(self):
        plugin = type("Plugin", (), {
            "plugin": "Freemarker", "group": "java", "language": "java",
            "legacy_plugin": False, "generic_plugin": False,
        })()

        self.assertTrue(check_ruleset(get_ruleset("*"), plugin, False, False))

    def test_form_cache_compacts_cli_arguments(self):
        form = Form({"module_params": {}}, "*")

        self.assertEqual(form._compact()["data_type"], "Form")

    def test_session_file_keeps_multiple_discoveries(self):
        with tempfile.TemporaryDirectory() as directory:
            import core.checks as checks
            old_base_path = checks.config.base_path
            checks.config.base_path = directory
            try:
                first = type("Plugin", (), {"_compact": lambda self: {
                    "plugin": "First", "channel": {"injs": [1]}}})()
                second = type("Plugin", (), {"_compact": lambda self: {
                    "plugin": "Second", "channel": {"injs": [2]}}})()
                _save_session(first, {"url": "https://example.test"})
                _save_session(second, {"url": "https://example.test"})
                path = Path(checks._session_path({"url": "https://example.test"}))
                self.assertEqual(len(json.loads(path.read_text())["vulnerabilities"]), 2)
            finally:
                checks.config.base_path = old_base_path

    def test_invalid_session_is_replaced_on_save(self):
        with tempfile.TemporaryDirectory() as directory:
            import core.checks as checks
            old_base_path = checks.config.base_path
            checks.config.base_path = directory
            try:
                args = {"url": "https://example.test"}
                path = Path(checks._session_path(args))
                path.write_text("")
                plugin = type("Plugin", (), {"_compact": lambda self: {
                    "plugin": "Recovered", "channel": {"injs": []}}})()
                _save_session(plugin, args)
                self.assertEqual(len(json.loads(path.read_text())["vulnerabilities"]), 1)
            finally:
                checks.config.base_path = old_base_path

    def test_load_selects_requested_engine_or_first_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            import core.checks as checks
            old_base_path = checks.config.base_path
            checks.config.base_path = directory
            try:
                args = {"url": "https://example.test"}
                path = Path(checks._session_path(args))
                path.write_text(json.dumps({"vulnerabilities": [
                    {"plugin": "First", "group": "generic", "language": ""},
                    {"plugin": "Java_EL_generic", "group": "generic", "language": "java:script"},
                ]}))
                restore = lambda data, _: SimpleNamespace(
                    plugin=data["plugin"], channel=SimpleNamespace(args={}))
                with patch.object(checks, "restore_vuln_data", side_effect=restore):
                    self.assertEqual(checks._load_session(args).plugin, "First")
                    filtered = dict(args, engine="java:generic/java_el_generic")
                    self.assertEqual(checks._load_session(filtered).plugin, "Java_EL_generic")
            finally:
                checks.config.base_path = old_base_path

    def test_fresh_scan_ignores_and_flush_session_removes_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            import core.checks as checks
            old_base_path = checks.config.base_path
            checks.config.base_path = directory
            try:
                args = {"url": "https://example.test"}
                path = Path(checks._session_path(args))
                path.write_text("{}")
                self.assertIsNone(checks._load_session(dict(args, fresh_scan=True)))
                self.assertTrue(path.exists())
                self.assertIsNone(checks._load_session(dict(args, flush_session=True)))
                self.assertFalse(path.exists())
            finally:
                checks.config.base_path = old_base_path


if __name__ == "__main__":
    unittest.main()
