import unittest
from urllib.parse import parse_qs, urlencode

from data_types.http.form import Form


class FormInjectionEncodingTests(unittest.TestCase):
    def make_form(self, rounds=None):
        module_params = {}
        if rounds is not None:
            module_params["urlencode_injection"] = rounds
        form = Form({"module_params": module_params}, "*")
        injections = form.injection_points(
            ["api=http://truckapi.htb/?id=*"], all_injectable=False
        )
        return form, injections[0]

    def test_default_keeps_injection_unchanged(self):
        form, point = self.make_form()
        params = form.inject("{{7 * 7}}", point)

        self.assertEqual(params["api"][0], "http://truckapi.htb/?id={{7 * 7}}")

    def test_one_round_encodes_only_nested_injection(self):
        form, point = self.make_form("1")
        params = form.inject("{{7 * 7}}", point)

        self.assertEqual(
            params["api"][0],
            "http://truckapi.htb/?id=%7B%7B7%20%2A%207%7D%7D",
        )
        wire_body = urlencode(params, doseq=True)
        decoded_form = parse_qs(wire_body)["api"][0]
        self.assertEqual(decoded_form, params["api"][0])
        self.assertIn("%257B%257B7%2520%252A%25207%257D%257D", wire_body)

    def test_multiple_rounds_are_supported(self):
        form, point = self.make_form(2)
        params = form.inject("{{7*7}}", point)

        self.assertTrue(params["api"][0].endswith("%257B%257B7%252A7%257D%257D"))

    def test_invalid_round_count_is_rejected(self):
        for rounds in ("yes", -1):
            with self.subTest(rounds=rounds):
                form, point = self.make_form(rounds)
                with self.assertRaisesRegex(ValueError, "non-negative integer"):
                    form.inject("{{7*7}}", point)


if __name__ == "__main__":
    unittest.main()
