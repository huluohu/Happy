"""Build orchestration only: never invokes Go, a release program or systemd."""
from pathlib import Path
import json
import runpy
import tempfile
import unittest
from unittest.mock import patch

native = runpy.run_path(str(Path(__file__).with_name("native-packages.py")))
build = native["restart_bundle_v2"]


class RestartBundle(unittest.TestCase):
    def test_separate_build_id_and_sequence(self):
        assemble = native["build_bundle"]
        commit = "c" * 40
        with patch.object(native["subprocess"], "run") as invoke:
            for options, prefix in [({}, "candidate-"), ({"restart_v2": True}, "candidate-v2-"),
                                    ({"restart_v2": True, "https": True}, "candidate-https-v2-")]:
                assemble("input", {"sourceCommit": commit}, "output", **options)
                args, = invoke.call_args.args
                self.assertEqual(args[args.index("--release-id"):],
                                 ["--release-id", prefix + commit, "--release-sequence", "1", "--out", "output"])
                self.assertTrue(invoke.call_args.kwargs["check"])

    def test_explicit_candidate_keeps_defaults_and_requires_exact_source(self):
        source = {"sourceCommit": "a" * 40, "sourceTree": "b" * 40}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            packages = root / "bin/packages"
            packages.mkdir(parents=True)
            original = packages / "happy-native-v1-linux-amd64.tar.gz"
            original.write_bytes(b"retained default")
            calls = []

            def assemble(path, before, out, **kwargs):
                self.assertEqual(source, before)
                self.assertEqual(json.loads(path.read_text())["format"], "happy-native-restart-inventory-v2")
                self.assertEqual(kwargs, {"restart_v2": True})
                calls.append(out.name)
                out.write_bytes(b"test-only staging output")

            with patch.dict(build.__globals__, ROOT=root, source_identity=lambda: source,
                            inventory=lambda *args: {"format": "happy-native-inventory-v1"},
                            build_bundle=assemble):
                for args in [("v1", "linux"), ("../v", "amd64"), ("v1", "amd64", "extra")]:
                    with self.assertRaises(ValueError):
                        build(args)
                self.assertEqual(calls, [])
                with patch("builtins.print") as printed:
                    build(("v1", "amd64"))
                printed.assert_called_once()
                self.assertEqual(calls, ["happy-native-restart-v2-v1-linux-amd64.tar.gz"])
                with self.assertRaises(ValueError):
                    build(("v1", "amd64"))
                with patch.dict(build.__globals__, source_identity=lambda i=iter([source, {}]): next(i)):
                    with self.assertRaises(ValueError):
                        build(("v1", "arm64"))
                self.assertFalse((packages / "happy-native-restart-v2-v1-linux-arm64.tar.gz").exists())
                self.assertEqual(original.read_bytes(), b"retained default")


if __name__ == "__main__":
    unittest.main()


class ReceiptStreams(unittest.TestCase):
    def test_only_explicit_v2_keeps_bundle_diagnostics_out_of_public_streams(self):
        import subprocess
        import sys
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            (root / "scripts/go.sh").write_text(
                'echo \'{"operation":"bundle","status":"built"}\'\n'
                'echo "$PWD/private-input" >&2\n'
                'test "$5" = input\n')
            run = ('import runpy,sys; from pathlib import Path; '
                   'b=runpy.run_path("native-packages.py")["build_bundle"]; '
                   'b.__globals__["ROOT"]=Path(sys.argv[1]); '
                   'b(sys.argv[2],dict(sourceCommit="c"*40),"output",restart_v2=sys.argv[3]=="v2"); '
                   'print("public receipt")')
            for mode, value in [("v1", "input"), ("v2", "input"), ("v2", "error")]:
                with self.subTest(mode=mode, value=value):
                    p = subprocess.run([sys.executable, "-IBc", run, directory, value, mode],
                                       cwd=Path(__file__).resolve().parent, capture_output=True, text=True)
                    self.assertEqual(p.returncode == 0, value == "input")
                    self.assertEqual("private-input" in p.stderr, mode == "v1")
                    self.assertEqual(p.stdout.splitlines(), [] if value == "error" else
                                     (['{"operation":"bundle","status":"built"}'] if mode == "v1" else []) +
                                     ["public receipt"])
