import contextlib
import io
import json
import pathlib
import runpy
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "render-project-metadata.py"
MODULE = runpy.run_path(str(SCRIPT))
metadata = MODULE["metadata"]
main = MODULE["main"]


class PackageProjectMetadataTest(unittest.TestCase):
    def test_exact_manifest_and_non_root_without_grants(self):
        members = metadata("1.2.3")
        self.assertEqual(tuple(members), ("manifest", "config/privilege", "config/resource"))
        self.assertEqual(dict(line.split("=", 1) for line in members["manifest"].splitlines()), {
            "appname": "Happy",
            "version": "1.2.3",
            "display_name": "Happy",
            "desc": "Happy native network management",
            "source": "thirdparty",
            "platform": "x86",
            "disable_authorization_path": "false",
        })
        self.assertEqual(json.loads(members["config/privilege"]), {
            "defaults": {"run-as": "package"},
            "username": "happy_fnos",
            "groupname": "happy_fnos",
        })
        self.assertEqual(json.loads(members["config/resource"]), {})

    def test_refuses_release_injection_and_unknown_members(self):
        for version in ("0.0.0", "1", "01.2.3", "99999.0.1", "1.2.3-debug",
                        "1.2.3\nservice_port=80"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                metadata(version)
        err = io.StringIO()
        out = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as rejected:
                main(["1.2.3", "cmd/main"])
        self.assertEqual(rejected.exception.code, 2)
        self.assertEqual(out.getvalue(), "")

    def test_cli_emits_only_one_reviewed_member(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["1.2.3", "config/resource"])
        self.assertEqual(out.getvalue(), "{}\n")


if __name__ == "__main__":
    unittest.main()
