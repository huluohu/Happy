"""Exercise retained-pair CLI, member checks, pinning, replay and atomic pair handoff."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

pair = runpy.run_path(str(Path(__file__).resolve().parents[1]/"build-pair.py"))
builder = pair["builder"]
spk = builder.spk


class RetainedPair(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.out = root/"new"
        self.args = ["--output", str(self.out)]
        self.reviews, self.raw = {}, {}
        pins = []
        for arch, target in (("amd64", "x86_64"), ("arm64", "armv8")):
            data = arch.encode()
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode="w:gz") as archive:
                member = tarfile.TarInfo("bin/happy")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
            content = {name: (spk.file_profile(name)[0], name.encode()) for name in spk.FILES}
            content["package.tgz"] = (0o644, payload.getvalue())
            pkg, record = root/(arch+".spk"), root/(arch+".json")
            # The fixture holds large inputs in memory. Only the replay
            # directory and compact publication stand-ins are written.
            pkg.touch(mode=0o600)
            record.touch()
            envelope = io.BytesIO()
            spk.write_envelope(envelope, content)
            self.raw[pkg] = envelope.getvalue()
            review = dict(format=spk.FORMAT, package="Happy", version="1.0-1",
                          minimumDSM="7.0-40314", dsmArch=target, elfArch=arch,
                          revision="a"*40, tree="b"*40, binarySHA256=spk.pinned(data),
                          files={key: spk.pinned(blob) for key, (_, blob) in content.items()})
            self.reviews[target] = review
            self.raw[record] = json.dumps(review).encode()
            self.args += ["--"+arch, str(record), spk.pinned(self.raw[record])]
            pins.extend([str(pkg), spk.pinned(self.raw[pkg])])
        self.args += ["--retained-pair", *pins]

        def reproduce(request):
            self.assertEqual(spk.pinned(request.binary.read_bytes()), request.binary_sha256)
            for name in spk.ICONS:
                self.assertEqual((request.icons/name).read_bytes(), name.encode())
            return self.reviews[request.dsm_arch]

        def assemble(path, content, *, expected):
            self.assertEqual(spk.envelope_digest(content), expected)
            path.write_bytes(expected.encode())
            path.chmod(0o600)
            return expected

        stack.enter_context(patch.object(spk, "regular_at", side_effect=lambda p, *a: self.raw[Path(p)]))
        self.validate = stack.enter_context(patch.object(spk, "validate_stage"))
        self.payload = stack.enter_context(patch.object(spk, "validate_payload"))
        self.replay = stack.enter_context(patch.object(builder.stage, "prepare", side_effect=reproduce))
        self.assemble = stack.enter_context(patch.object(spk, "assemble", side_effect=assemble))
        stack.enter_context(patch.object(builder.native, "source_identity",
                                         return_value=dict(sourceCommit="a"*40, sourceTree="b"*40)))
        stack.enter_context(patch.dict(pair["check"], artifact=lambda *a: None, sha=lambda p: p.read_text()))
        stack.enter_context(redirect_stderr(io.StringIO()))
        stack.enter_context(redirect_stdout(io.StringIO()))

    def refused(self, code=1):
        with self.assertRaises(SystemExit) as result:
            pair["main"](self.args)
        self.assertEqual(result.exception.code, code)
        self.assertFalse(self.out.exists())

    def test_pair(self):
        pair["main"](self.args)
        for check in (self.validate, self.payload, self.replay, self.assemble):
            self.assertEqual(check.call_count, 2)
        rows = json.loads((self.out/"dsm-pair.json").read_bytes())["artifacts"]
        self.assertEqual([r["sha256"] for r in rows], [self.args[-3], self.args[-1]])
        for row in rows:
            self.assertEqual(Path(row["path"]).parent, self.out)
            self.assertEqual(Path(row["path"]).read_text(), row["sha256"])
        self.refused_existing()

    def refused_existing(self):
        before = (self.out/"dsm-pair.json").read_bytes()
        with self.assertRaises(SystemExit):
            pair["main"](self.args)
        self.assertEqual(before, (self.out/"dsm-pair.json").read_bytes())

    def test_bad_second_pin(self):
        self.args[-1] = "0"*64
        self.refused()
        self.assertEqual(self.assemble.call_count, 1)

    def test_crossed_packages(self):
        self.args[-4:] = self.args[-2:]+self.args[-4:-2]
        self.refused()
        self.assemble.assert_not_called()

    def test_changed_source_profile(self):
        self.reviews["armv8"]["version"] = "1.0-2"
        self.refused()
        self.assertEqual(self.assemble.call_count, 1)

    def test_nonprivate_input(self):
        Path(self.args[-4]).chmod(0o644)
        self.refused()
        self.assemble.assert_not_called()

    def test_changed_review_pin(self):
        self.args[4] = "f"*64
        self.refused()
        self.replay.assert_not_called()

    def test_mixed_or_duplicate_sources(self):
        for extra in (["--native-version", "1"], ["--icons", "/tmp"], self.args[-5:]):
            with self.subTest(extra=extra):
                self.args.extend(extra)
                self.refused(2)
                del self.args[-len(extra):]
        self.assemble.assert_not_called()


if __name__ == "__main__":
    unittest.main()
