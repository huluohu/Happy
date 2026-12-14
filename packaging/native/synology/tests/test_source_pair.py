"""Real DSM stages and SPKs, synthetic compiler and source evidence."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

tool = runpy.run_path(str(Path(__file__).resolve().parents[1]/"build-pair.py"))
builder = tool["builder"]
spk = builder.spk


def icon(size, color):
    def chunk(kind, data):
        return struct.pack(">I", len(data))+kind+data+struct.pack(">I", zlib.crc32(kind+data))

    pixels = (b"\0"+bytes([color])*size)*size
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 0, 0, 0, 0))
            +chunk(b"IDAT", zlib.compress(pixels))+chunk(b"IEND", b""))


def product(machine, tag):
    raw = bytearray(128)
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, b"\x7fELF\x02\x01\x01", 2, machine, 1,
                     0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x400000, 0, 128, 128, 4096)
    raw[-1] = tag
    return bytes(raw)


class SourcePair(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.out = self.root/"pair"
        self.args = ["--from-source", "--icons", str(self.root), "--output", str(self.out)]
        self.web = self.root/"checkout"/"web"
        self.web.mkdir(parents=True)
        stack.enter_context(patch.object(builder, "ROOT", self.web.parent))
        entries = {"index.html": b'<div id="app"></div><script type="module" src="/assets/main.js"></script>'
                                 b'<link rel="stylesheet" href="/assets/main.css">',
                   "assets/main.js": b"ready", "assets/main.css": b"body{}"}
        pins = {name: spk.pinned(data) for name, data in entries.items()}
        self.args.insert(1, spk.pinned(json.dumps(pins, sort_keys=True).encode()))
        self.source = dict(sourceCommit="a"*40, sourceTree="b"*40)
        self.code = b"raise SystemExit(5)\n"
        real = spk.regular_at

        def small_scripts(path, *args, **kwargs):
            if Path(path).parent == Path(builder.stage.__file__).parent and Path(path).suffix == ".py":
                return self.code
            return real(path, *args, **kwargs)

        stack.enter_context(patch.object(spk, "regular_at", side_effect=small_scripts))
        stack.enter_context(patch.object(builder.native, "source_identity", return_value=self.source))
        stack.enter_context(patch.object(builder.native, "ROOT", self.web.parent))
        (self.web.parent/".go-version").write_text("1.27.4\n")
        self.revision = self.source["sourceCommit"]

        def simulated_go(cmd, **kw):
            self.assertEqual(cmd[:4], ["sh", "scripts/go.sh", "version", "-m"])
            machine = struct.unpack_from("<H", Path(cmd[-1]).read_bytes(), 18)[0]
            arch = {62: "amd64", 183: "arm64"}[machine]
            fields = {"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0", "vcs": "git",
                      "vcs.modified": "false", "vcs.revision": self.revision}
            fields.update({"GOAMD64": "v1"} if arch == "amd64" else {"GOARM64": "v8.0"})
            return ("happy: go1.27.4\n\tpath\thappy.local/happy/cmd/happy\n"
                    + "".join(f"\tbuild\t{k}={v}\n" for k, v in fields.items()))

        stack.enter_context(patch.object(builder.native, "metadata_output", side_effect=simulated_go))
        self.metadata = stack.enter_context(patch.object(builder.native, "build_metadata",
                                                         wraps=builder.native.build_metadata))
        stack.enter_context(patch.object(builder.native, "verified_program", side_effect=AssertionError))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        for name, size in spk.ICONS.items():
            (self.root/name).write_bytes(icon(size, 9))
        self.expected = {}
        for arch, target in (("amd64", "x86_64"), ("arm64", "armv8")):
            with tempfile.TemporaryDirectory(dir=self.root) as tmp:
                binary = Path(tmp)/"happy"
                binary.write_bytes(product(spk.MACHINES[arch], 1))
                binary.chmod(0o755)
                out = Path(tmp)/"stage-input"
                review = builder.stage.prepare(tool["argparse"].Namespace(
                    binary=binary, binary_sha256=spk.pinned(binary.read_bytes()), icons=self.root,
                    version="1.0-1", minimum_dsm="7.0-40314", dsm_arch=target,
                    revision=self.source["sourceCommit"], tree=self.source["sourceTree"], output=out))
                record = self.root/(arch+".json")
                record.write_bytes((out/"review.json").read_bytes())
                self.args.extend(["--"+arch, str(record), spk.pinned(record.read_bytes())])
                self.expected[arch] = spk.envelope_digest(spk.read_stage(out/"stage", review))
        self.changed = False

        def compile_fixture(cmd, **kw):
            self.assertTrue(kw["check"])
            if cmd[0] == "npm":
                self.assertIn(cmd[1:], [["ci", "--ignore-scripts"], ["run", "build"],
                                        ["ci", "--ignore-scripts", "--include=dev", "--include=optional"]])
                if cmd[1:] == ["run", "build"]:
                    for name, data in entries.items():
                        path = self.web/"dist"/name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(data)
                return
            self.assertEqual(cmd[:3], ["sh", "scripts/go.sh", "build"])
            self.assertEqual(cmd[-1], "./cmd/happy")
            arch = kw["env"]["GOARCH"]
            self.assertEqual(kw["env"]["GOOS"], "linux")
            tag = 2 if self.changed and arch == "arm64" else 1
            Path(cmd[cmd.index("-o")+1]).write_bytes(product(spk.MACHINES[arch], tag))

        self.compiler = stack.enter_context(patch.object(builder.subprocess, "run", side_effect=compile_fixture))

    def refuse(self, args, code=1):
        with self.assertRaises(SystemExit) as result:
            tool["main"](args)
        self.assertEqual(result.exception.code, code)
        self.assertFalse(self.out.exists())

    def test_from_source(self):
        tool["main"](self.args)
        rows = json.loads((self.out/"dsm-pair.json").read_bytes())["artifacts"]
        self.assertEqual([r["architecture"] for r in rows], ["amd64", "arm64"])
        for row in rows:
            self.assertEqual(row["sha256"], self.expected[row["architecture"]])
            self.assertEqual(spk.pinned(Path(row["path"]).read_bytes()), row["sha256"])
        self.assertEqual([call.args[2] for call in self.metadata.call_args_list], ["amd64", "arm64"])
        self.assertEqual(self.compiler.call_count, 4)
        first, second = [c.kwargs["env"] for c in self.compiler.call_args_list[2:]]
        self.assertNotEqual(first["GOCACHE"], second["GOCACHE"])
        for env in (first, second):
            self.assertFalse(Path(env["GOCACHE"]).exists())
            self.assertNotIn("GOCACHEPROG", env)
            self.assertEqual(env["GOFLAGS"], "")

    def test_production_install_includes_build_and_platform_dependencies(self):
        with patch.dict(builder.os.environ, NODE_ENV="production", npm_config_omit="dev optional"):
            tool["main"](self.args)
        self.assertEqual([c.args[0] for c in self.compiler.call_args_list if c.args[0][0] == "npm"],
                         [["npm", "ci", "--ignore-scripts", "--include=dev", "--include=optional"],
                          ["npm", "run", "build"]])

    def test_wrong_web_pin(self):
        self.args[1] = "d"*64
        self.refuse(self.args)
        self.assertEqual(self.compiler.call_count, 2)

    def test_web_changes_during_second_compile(self):
        run = self.compiler.side_effect

        def replace(cmd, **kw):
            run(cmd, **kw)
            if cmd[0] == "sh" and kw["env"]["GOARCH"] == "arm64":
                (self.web/"dist/assets/main.css").write_bytes(b"changed")

        self.compiler.side_effect = replace
        self.refuse(self.args)
        self.assertEqual(self.metadata.call_count, 1)

    def test_between_builds(self):
        def drift(program, system, arch, source, role):
            if arch == "amd64":
                (self.web/"dist/assets/main.js").write_bytes(b"changed")

        self.metadata.side_effect = drift
        self.refuse(self.args)
        self.assertEqual(self.compiler.call_count, 3)

    def test_legacy_single_package_rebuild(self):
        output = self.root/"single.spk"
        record = self.root/"amd64.json"
        digest = builder.build(tool["argparse"].Namespace(
            review=record, review_sha256=spk.pinned(record.read_bytes()), dsm_arch="x86_64",
            output=output, icons=self.root, binary=None))
        self.assertEqual(digest, self.expected["amd64"])
        self.assertEqual(self.compiler.call_args_list[0].args[0], ["npm", "ci", "--ignore-scripts"])
        self.assertEqual(self.compiler.call_count, 3)

    def test_second_review_pin_before_compiling(self):
        self.args[-1] = "0"*64
        self.refuse(self.args)
        self.compiler.assert_not_called()

    def test_compiler_record_other_commit(self):
        self.revision = "e"*40
        self.refuse(self.args)
        self.assertEqual(self.metadata.call_count, 1)

    def test_second_program_changed(self):
        self.changed = True
        self.refuse(self.args)
        self.assertEqual(self.metadata.call_count, 1)

    def test_second_compiler_failed(self):
        run = self.compiler.side_effect

        def interrupted(cmd, **kw):
            if cmd[0] == "sh" and kw["env"]["GOARCH"] == "arm64":
                raise builder.subprocess.CalledProcessError(1, cmd)
            return run(cmd, **kw)

        self.compiler.side_effect = interrupted
        before = set(self.root.iterdir())
        self.refuse(self.args)
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertEqual(self.metadata.call_count, 1)

    def test_new_hook_not_reviewed(self):
        self.code = b"raise SystemExit(6)\n"
        self.refuse(self.args)
        self.assertEqual(self.metadata.call_count, 1)

    def test_single_source_required(self):
        for extra in (["--native-version", "1"], ["--from-source", self.args[1]], ["--reviewed-stages", str(self.root)]):
            self.refuse(self.args+extra, 2)
        self.refuse(self.args[:2]+self.args[4:], 2)
        self.compiler.assert_not_called()


if __name__ == "__main__":
    unittest.main()
