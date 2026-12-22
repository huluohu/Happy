"""Check the first-run acceptance script's own helpers without a Docker Engine."""
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
verified = runpy.run_path(str(ROOT / "scripts/verify-compose-first-run.py"), run_name="verified_module")
setup_code, passphrase = verified["setup_code"], verified["passphrase"]
claim_payload, field, Failure = verified["claim_payload"], verified["field"], verified["Failure"]


class Helpers(unittest.TestCase):
    def test_setup_code_comes_only_from_the_exact_service_line(self):
        code = "ABCDEFGH-23456723-JKLMNOPQ-RSTUVWXY"
        line = "2026/12/21 10:00:00 Happy first run setup code: " + code + "\n"
        self.assertEqual(setup_code(line), code.replace("-", ""))
        for text in ("", "Happy first run setup code: short\n", "Happy first run setup code: abcdefgh-23456723-JKLMNOPQ-RSTUVWXY\n",
                     "Happy first run: " + code + "\n", "setup code: " + code):
            self.assertIsNone(setup_code(text), text)

    def test_passphrase_is_long_varied_and_never_repeats(self):
        seen = {passphrase() for _ in range(50)}
        self.assertEqual(len(seen), 50)
        for value in seen:
            self.assertGreaterEqual(len(value), 15)
            self.assertLessEqual(len(value), 128)
            self.assertRegex(value, r"^[a-z]+-[a-z]+-[a-z]+-[a-z]+[0-9]{2}$")

    def test_claim_carries_exactly_the_five_fields(self):
        body = claim_payload("A" * 32, "alice", "Alice", passphrase())
        import json
        value = json.loads(body)
        self.assertEqual(set(value), {"ticket", "username", "displayName", "password", "confirm"})
        self.assertEqual(value["password"], value["confirm"])
        self.assertEqual(value["ticket"], "A" * 32)
        for refused in (("a" * 32, "alice", "Alice", "violet lantern river stone"),
                        ("A" * 31, "alice", "Alice", "violet lantern river stone"),
                        ("A" * 32, "Alice", "Alice", "violet lantern river stone"),
                        ("A" * 32, "alice", "   ", "violet lantern river stone"),
                        ("A" * 32, "alice", "A" * 81, "violet lantern river stone"),
                        ("A" * 32, "alice", "Alice", "short"),
                        ("A" * 32, "alice", "Alice", "x" * 129)):
            with self.assertRaisesRegex(Failure, "^invalid_claim$"):
                claim_payload(*refused)

    def test_single_field_responses_are_parsed_strictly(self):
        self.assertEqual(field(200, b'{"kind":"first-run"}\n', "kind"), "first-run")
        self.assertEqual(field(200, b'{"status":"setup"}', "status"), "setup")
        for status, raw in ((503, b'{"status":"ready"}'), (200, b'{"status":"ready","x":1}'), (200, b'{"status":7}'),
                            (200, b'not json'), (200, b'[]'), (200, b'{"status":"ready"}{"status":"setup"}')):
            self.assertIsNone(field(status, raw, "status"), raw)


if __name__ == "__main__":
    unittest.main()
