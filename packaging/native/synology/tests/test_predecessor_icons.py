"""Use real generated archives and read back both upgraded stages, no device or Go."""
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

tool = runpy.run_path(str(Path(__file__).resolve().parents[1]/"prepare-pair.py"))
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


class ReuseIcons(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.old = self.root/"old"
        self.old.mkdir()
        self.output = self.root/"next"
        self.source = dict(sourceCommit="a"*40, sourceTree="b"*40)
        self.new = {}
        self.code = b"raise SystemExit(5)\n"
        real = spk.regular_at

        def small_scripts(path, *args, **kwargs):
            # Minimize the fixture, do not execute any callback.
            if Path(path).parent == Path(builder.stage.__file__).parent and Path(path).suffix == ".py":
                return self.code
            return real(path, *args, **kwargs)

        stack.enter_context(patch.object(spk, "regular_at", side_effect=small_scripts))
        stack.enter_context(patch.object(builder.native, "source_identity", return_value=self.source))
        stack.enter_context(patch.object(builder.native, "verified_program",
                                         side_effect=lambda root, version, arch, role, src: self.new[arch]))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def fixture(self, *, moved=False, changed=False):
        args = ["--output", str(self.output), "--native-version", "1.0.1", "--reuse-predecessor-icons"]
        receipt = dict(source="c"*40, tree="d"*40, binaries={}, artifacts=[])
        for arch, target in (("amd64", "x86_64"), ("arm64", "armv8")):
            data = product(spk.MACHINES[arch], 2)
            exe = self.root/arch
            exe.write_bytes(data)
            exe.chmod(0o755)
            self.new[arch] = dict(path=str(exe), sha256=spk.pinned(data))
            args.extend(["--"+arch, target, "7.0-40314", spk.pinned(data)])
            with tempfile.TemporaryDirectory(dir=self.root) as tmp:
                work = Path(tmp)
                for name, size in spk.ICONS.items():
                    (work/name).write_bytes(icon(size, 9 if changed and arch == "arm64" else 8))
                old = product(spk.MACHINES[arch], 1)
                binary = work/"happy"
                binary.write_bytes(old)
                binary.chmod(0o755)
                receipt["binaries"][arch] = spk.pinned(old)
                out = work/"proposal"
                review = builder.stage.prepare(tool["argparse"].Namespace(
                    binary=binary, binary_sha256=spk.pinned(old), icons=work, version="1.0-4",
                    minimum_dsm="7.0-40314", dsm_arch=target, revision=receipt["source"],
                    tree=receipt["tree"], output=out))
                package = self.old/f"Happy-1.0-4-{target}.spk"
                digest = spk.assemble(package, spk.read_stage(out/"stage", review))
                path = Path("/original")/package.name if moved else package
                receipt["artifacts"].append(dict(platform="dsm", architecture=arch, path=str(path), sha256=digest))
        record = self.old/"dsm-pair.json"
        raw = builder.stage.encode(receipt)
        record.write_bytes(raw)
        record.chmod(0o600)
        self.code = b"raise SystemExit(6)\n"
        return args+["--relocated-predecessor" if moved else "--next-after", str(record), spk.pinned(raw)]

    def verify(self, moved):
        args = self.fixture(moved=moved)
        originals = {p: p.read_bytes() for p in self.old.iterdir()}
        tool["main"](args)
        self.assertEqual(originals, {p: p.read_bytes() for p in self.old.iterdir()})
        self.assertEqual(set(p.name for p in self.output.iterdir()), {"amd64", "arm64"})
        for arch in self.new:
            folder = self.output/arch
            review = json.loads((folder/"review.json").read_bytes())
            self.assertEqual(review["version"], "1.0-5")
            self.assertEqual(review["revision"], self.source["sourceCommit"])
            self.assertEqual(review["binarySHA256"], self.new[arch]["sha256"])
            content = spk.read_stage(folder/"stage", review)
            for name, size in spk.ICONS.items():
                self.assertEqual(content[name][1], icon(size, 8))
            self.assertEqual(spk.predecessor_lifecycle(content, review), (True, spk.pinned(self.code)))
            spk.validate_reviewed_payload(content, review, fresh=True)

    def test_original(self):
        self.verify(False)

    def test_moved(self):
        self.verify(True)

    def refuse(self, args, expected=1):
        with self.assertRaises(SystemExit) as result:
            tool["main"](args)
        self.assertEqual(result.exception.code, expected)
        self.assertFalse(self.output.exists())

    def test_default_icons_remain_explicit(self):
        args = self.fixture(changed=True)
        args.remove("--reuse-predecessor-icons")
        for name, size in spk.ICONS.items():
            (self.root/name).write_bytes(icon(size, 7))
        tool["main"](args+["--icons", str(self.root)])
        for arch in self.new:
            for name, size in spk.ICONS.items():
                self.assertEqual((self.output/arch/"stage"/name).read_bytes(), icon(size, 7))

    def test_disagreement(self):
        self.refuse(self.fixture(changed=True))

    def test_wrong_approval(self):
        args = self.fixture()
        args[-1] = "0"*64
        self.refuse(args)

    def test_mixed_inputs(self):
        args = self.fixture()
        self.refuse(args+["--icons", str(self.root)], 2)
        self.refuse(args[:-3]+["--version", "1.0-5"], 2)
        self.refuse(args+["--reuse-predecessor-icons"], 2)


if __name__ == "__main__":
    unittest.main()
