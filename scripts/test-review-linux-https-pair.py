"""Synthetic unsigned archives and a disposable in-memory reviewer. No build or live service."""
import contextlib
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

review = runpy.run_path(str(Path(__file__).with_name("review-linux-https-pair.py")))
pair, build = review["pair"], review["build"]
SOURCE = dict(sourceCommit="a"*40, sourceTree="b"*40, sourceDateEpoch=10)
TAG = "v1.2.3"
IDENTITY = dict(version=TAG, sourceCommit=SOURCE["sourceCommit"], sourceTree=SOURCE["sourceTree"])


def digest(data):
    return sha256(data).hexdigest()


def elf(arch, label):
    return b"\x7fELF\x02\x01" + bytes(12) + bytes([62 if arch == "amd64" else 183, 0]) + label


class Review(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.desktop, self.folder = root / "desktop", root / "pair"
        self.desktop.mkdir()
        self.folder.mkdir()
        self.receipt = self.folder / pair["RECEIPT"]
        self.statement = root / "review.json"
        self.context = [TAG+"@"+SOURCE["sourceCommit"], "101", "202", "303", str(self.desktop), str(self.folder)]
        self.assets = root / build.ADAPTER / "internal/native/assets"
        self.assets.mkdir(parents=True)
        (self.assets / "happy-https.service.in").write_bytes(b"HTTPS")
        (self.assets / "happy.service.in").write_bytes(b"HTTP")
        (root / ".go-version").write_text("1.27.4")
        mocks = patch.multiple(build, ROOT=root, source_identity=lambda: SOURCE)
        mocks.start()
        self.addCleanup(mocks.stop)
        self.prepare()

    def archive(self, path, arch, https, defect):
        unit = b"HTTPS" if https else b"HTTP"
        data = {"happy": elf(arch, b"product"), "happy-native": elf(arch, b"helper"),
                "happy.service.in": unit, "README.md": b"same"}
        if defect == "helper":
            data["happy-native"] += b"other"
        if defect == "unit":
            data["happy.service.in"] = b"HTTP"
        if defect == "payload":
            data["README.md"] += b"other"
        if defect == "elf":
            data["happy-native"] = elf("amd64", b"helper")
        rows = [dict(path=k, size=len(v), mode=0o755 if k in ("happy", "happy-native") else 0o644,
                     sha256=digest(v)) for k, v in data.items()]
        doc = dict(format="happy-native-linux-v1", adapterABI=1, releaseSequence=1,
                   releaseId="candidate-"+SOURCE["sourceCommit"], cliProfile="happy-060bf561-v1",
                   sourceCommit=SOURCE["sourceCommit"], sourceTree=SOURCE["sourceTree"],
                   os="linux", arch=arch, cgoEnabled=False, isa="v1" if arch == "amd64" else "v8.0",
                   goVersion="go1.27.4", stateReadSchemas=[*range(1, 13), *range(16, 20)],
                   stateWriteCeiling=19, files=rows, upgradeFrom=[])
        if https and defect != "abi1":
            doc.update(format="happy-native-linux-https-v2", adapterABI=2,
                       cliProfile="happy-native-restart-https-v2",
                       releaseId="candidate-https-v2-"+SOURCE["sourceCommit"],
                       stateReadSchemas=[*range(1, 13), *range(16, 29), *range(31, 37)], stateWriteCeiling=36)
        if defect == "upgrade":
            doc["upgradeFrom"] = ["previous"]
        if defect == "tree":
            doc["sourceTree"] = "c"*40
        data["manifest.json"] = json.dumps(doc).encode()
        with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for name, body in data.items():
                item = tarfile.TarInfo(name)
                item.mode = 0o755 if name in ("happy", "happy-native") else 0o644
                item.size = len(body)
                tar.addfile(item, io.BytesIO(body))
        return dict(name=path.name, archiveSHA256=digest(path.read_bytes()),
                    manifestSHA256=digest(data["manifest.json"]), happySHA256=digest(data["happy"]),
                    helperSHA256=digest(data["happy-native"]))

    def prepare(self, defect=None):
        products, archives = {}, {}
        for name in pair["downloads"]["linux_names"](TAG) | {"SHA256SUMS"}:
            (self.desktop / name).write_bytes(name.encode())
        for arch, name in pair["names"](TAG).items():
            ref = self.archive(self.desktop / f"happy-native-{TAG}-linux-{arch}.tar.gz", arch, False, None)
            products[arch] = ref["happySHA256"]
            archives[arch] = self.archive(self.folder / name, arch, True, defect if arch == "arm64" else None)
        base = dict(**IDENTITY, products=products, webDistSHA256="a"*64,
                    files={p.name: digest(p.read_bytes()) for p in self.desktop.iterdir() if p.name != "desktop.json"})
        raw = build.json_bytes(base)
        (self.desktop / "desktop.json").write_bytes(raw)
        doc = pair["receipt"](IDENTITY, digest(raw), base["webDistSHA256"], archives)
        self.receipt.write_bytes(build.json_bytes(doc))

    def observe(self):
        stream = io.BytesIO()
        with contextlib.redirect_stdout(io.TextIOWrapper(stream)) as handle:
            review["main"](["observe", *self.context])
            return handle.buffer.getvalue()

    def test_independent_review_and_context(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            self.skipTest("cryptography needed for disposable reviewer")
        raw = self.observe()
        self.assertEqual(raw, (json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":"))+"\n").encode())
        self.statement.write_bytes(raw)
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        domain = b"Happy/Linux/https-restart-pair-review/v1\x00"
        signature = key.sign(domain + sha256(raw).digest()).hex()
        args = ["check", *self.context, str(self.statement), public.hex(), digest(public), signature]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            review["main"](args)
        result = json.loads(output.getvalue())
        self.assertFalse(result["releaseAuthorized"] or result["signedPackage"] or result["runtimeVerified"])
        for index, value in ((2, "102"), (3, "302"), (4, "304"), (4, "202"), (2, "01"), (-2, "b"*64),
                             (-1, key.sign(b"Happy/fnOS/unsigned-receipt/v1\x00"+sha256(raw).digest()).hex()),
                             (-1, "a"*128)):
            changed = args.copy()
            changed[index] = value
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                review["main"](changed)
        self.statement.write_bytes(raw+b"\n")
        with self.assertRaises(ValueError):
            review["main"](args)

    def test_missing_crypto_is_not_approval(self):
        key = bytes.fromhex("ab"*32)
        with patch.dict(sys.modules, {"cryptography.hazmat.primitives.asymmetric.ed25519": None}), \
                self.assertRaises(ValueError):
            review["verify_review"](b"test", key.hex(), digest(key), "a"*128)

    def test_retained_context(self):
        doc = json.loads(self.observe())
        self.assertEqual((doc["runId"], doc["desktopArtifactId"], doc["pairArtifactId"]), ("101", "202", "303"))
        self.assertTrue(doc["pair"]["freshOnly"])
        self.assertFalse(doc["pair"]["release"])
        self.assertEqual(doc["pairReceiptSHA256"], digest(self.receipt.read_bytes()))

    def test_rehashed_archive_substitution(self):
        for defect in ("unit", "helper", "elf", "payload", "upgrade", "tree", "abi1"):
            self.prepare(defect)
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                self.observe()

    def test_different_receipt(self):
        doc = json.loads(self.receipt.read_bytes())
        for field, value in (("freshOnly", False), ("upgradeAuthorized", True), ("sourceCommit", "b"*40),
                             ("webDistSHA256", "c"*64), ("desktopSHA256", "d"*64), ("releaseSequence", True)):
            self.receipt.write_bytes(build.json_bytes(dict(doc, **{field: value})))
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.observe()

    def test_closed_roster(self):
        extra = self.desktop / "extra"
        extra.write_bytes(b"not part of desktop")
        with self.assertRaises(ValueError):
            self.observe()
        extra.unlink()
        (self.folder / pair["names"](TAG)["arm64"]).unlink()
        with self.assertRaises(ValueError):
            self.observe()


if __name__ == "__main__":
    unittest.main()
