import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

FIXTURES = runpy.run_path(str(Path(__file__).with_name("test-cold-storage-pair.py")))
TOOL = Path(FIXTURES["pair_tool"].__file__)


class ColdPairReadback(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-B", str(TOOL), *args],
                              capture_output=True, timeout=10, check=False)

    def test_v9_format_cannot_fall_back_to_standard_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pair, out = root / "pair", root / "stages"
            for path in (pair, out):
                path.mkdir(mode=0o700)
            archive = FIXTURES["archive"]
            def encode(value):
                return json.dumps(value, separators=(",", ":")).encode()
            binding = dict(store="fs-"+"1"*32, owner="2"*64, epoch="3"*64)
            app = archive(pair/"app.tgz", [(".", None), ("./state.json", b"{}"),
                ("./file-folders-enrolled-v1.json", encode(dict(binding, mediaRoot="/var/lib/happy-storage")))])
            index = dict(schema=1, storeId=binding["store"], generation=1, catalogVersion=0,
                         records=[], stages=[], intents=[], receipts=[])
            namespace = dict(binding=binding, version=1, nodes={"root":dict(Parent="", Name="root", Rev=1)})
            def inputs(version):
                catalog = encode(dict(format="happy-owned-folders-"+version, index=index, namespace=namespace))
                media = archive(pair/"media.tgz", [(".", None), ("./private-files-v1", None),
                    ("./private-files-v1/index.json", catalog)])
                raw = encode(dict(version=1, generation="e"*32, app=app, media=media))
                (pair/"manifest.json").write_bytes(raw)
                (pair/"manifest.json").chmod(0o600)
                return ["--pair", str(pair), "--manifest-sha256", hashlib.sha256(raw).hexdigest()], catalog

            normal, _ = inputs("v1")
            stage = self.run_cli("stage", *normal, "--private-parent", str(out))
            self.assertEqual(stage.returncode, 0, stage.stderr)
            saved = Path(json.loads(stage.stdout)["path"])
            roles = ["--app-dir", str(saved/"app"), "--media-dir", str(saved/"media")]
            self.assertEqual(self.run_cli("verify-staged", *normal, *roles).returncode, 0)
            invalid, catalog = inputs("v9")
            # Even a byte-for-byte matching prior stage is not evidence
            # that this catalog belongs to an ordinary enrollment.
            (saved/"media/private-files-v1/index.json").write_bytes(catalog)
            for args in (["stage", *invalid, "--private-parent", str(out)],
                         ["verify-staged", *invalid, *roles]):
                with self.subTest(action=args[0]):
                    result = self.run_cli(*args)
                    self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertEqual(list(out.iterdir()), [saved])

    def test_actual_native_v9_catalog_and_both_roots(self):
        native = os.environ.get("HAPPY_COLD_MOUNTED_VERIFIER")
        if not native:
            self.skipTest("requires opt-in pinned native mounted catalog verifier")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots, out = root / "backup", root / "out"
            for path in (snapshots, out):
                path.mkdir(mode=0o700)
            js = lambda obj: json.dumps(obj, separators=(",", ":")).encode()
            digest = lambda data: hashlib.sha256(data).hexdigest()
            binding = dict(store="fs-"+"1"*32, owner="2"*64, epoch="3"*64,
                           largeMediaProfile="mounted-media-v1")
            file_id, child, blob = "f-"+"4"*32, "d-"+"5"*32, "b-"+"6"*32
            payload = b"o" * ((16 << 20) + 1)
            index = dict(schema=1, storeId=binding["store"], generation=4, catalogVersion=0,
                         records=[dict(ownerId=binding["owner"], ownerEpoch=binding["epoch"], blobId=blob,
                                       item=dict(id=file_id, name="sample.wav", bytes=len(payload),
                                                 sha256=digest(payload), revision=1, trashed=False))],
                         stages=[], intents=[], receipts=[])
            namespace = dict(binding=binding, version=3,
                             nodes={child: dict(Parent="root", Name="media", Rev=2),
                                    "root": dict(Parent="", Name="root", Rev=2)},
                             files={file_id: child})
            archive = FIXTURES["archive"]
            registration = js({**binding, "mediaRoot": "/var/lib/happy-storage"})
            app_archive = archive(snapshots / "app.tgz", [(".", None), ("./state.json", b"{}"),
                                  ("./file-folders-enrolled-v1.json", registration)])
            media_archive = archive(snapshots / "media.tgz", [(".", None), ("./private-files-v1", None),
                                    ("./private-files-v1/index.json",
                                     js(dict(format="happy-owned-folders-v9", index=index, namespace=namespace))),
                                    ("./private-files-v1/" + blob, payload)])
            raw = js(dict(version=1, generation="e"*32, app=app_archive, media=media_archive))
            manifest = snapshots / "manifest.json"
            manifest.write_bytes(raw)
            manifest.chmod(0o600)
            shared = ["--pair", str(snapshots), "--manifest-sha256", digest(raw)]
            native_sha = digest(Path(native).read_bytes())
            opt = ["--mounted-catalog-verifier", native, "--mounted-catalog-verifier-sha256"]
            self.assertEqual(self.run_cli("stage", *shared, "--private-parent", str(out)).returncode, 1)
            self.assertEqual(list(out.iterdir()), [])
            stage = self.run_cli("stage", *shared, "--private-parent", str(out), *opt, native_sha)
            self.assertEqual(stage.returncode, 0, stage.stderr)
            restored = Path(json.loads(stage.stdout)["path"])
            check = ["verify-staged", *shared, "--app-dir", str(restored / "app"),
                     "--media-dir", str(restored / "media")]
            self.assertEqual(self.run_cli(*check).returncode, 1)
            self.assertEqual(self.run_cli(*check, *opt, "0"*64).returncode, 1)
            correct = self.run_cli(*check, *opt, native_sha)
            self.assertEqual(correct.returncode, 0, correct.stderr)
            target = restored / "media" / "private-files-v1" / blob
            self.assertEqual(target.stat().st_size, (16 << 20) + 1)
            with target.open("rb") as stream:
                self.assertEqual(hashlib.file_digest(stream, "sha256").hexdigest(), digest(payload))
            with target.open("r+b") as stream:
                stream.write(b"j")
            self.assertEqual(self.run_cli(*check, *opt, native_sha).returncode, 1)
            # This is a legitimate native path, but not the Docker path the
            # shipped pair tools are authorized to import.
            native_app = archive(snapshots / "app.tgz", [
                (".", None), ("./state.json", b"{}"),
                ("./file-folders-enrolled-v1.json", js({**binding, "mediaRoot": "/srv/happy/files"}))])
            native_manifest = js(dict(version=1, generation="e"*32, app=native_app, media=media_archive))
            manifest.write_bytes(native_manifest)
            refused = self.run_cli("stage", "--pair", str(snapshots),
                                   "--manifest-sha256", digest(native_manifest),
                                   "--private-parent", str(out), *opt, native_sha)
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(list(out.iterdir()), [restored])

    def test_native_smb_custody_is_not_portable_app_or_media_state(self):
        names = (
            "smb-owner-roster.key", "smb-owner-roster.manifest.json",
            "smb-owner-revocations.lock", "smb-owner-revocations.json",
            "smb-owner-revocations.pending.json",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots, out = root / "snapshots", root / "out"
            for d in snapshots, out:
                d.mkdir(mode=0o700)
            pair, baseline = FIXTURES["pack"](snapshots, "a", b"owned payload")
            good = self.run_cli("stage", "--pair", str(pair), "--manifest-sha256", baseline,
                                "--private-parent", str(out))
            self.assertEqual(good.returncode, 0, good.stderr)
            stage = Path(json.loads(good.stdout)["path"])
            media = stage / "media/private-files-v1" / ("b-" + "1"*32)
            original = (media.read_bytes(), media.stat().st_ino, media.stat().st_mtime_ns)
            registration = json.dumps({"store":"fs-fixture","epoch":"owned-epoch",
                                       "owner":"fixture","mediaRoot":"/var/lib/happy-storage"}).encode()
            manifest = pair / "manifest.json"
            baseline_pair = json.loads(manifest.read_bytes())
            for name in names:
                with self.subTest(name=name):
                    # Every refusal has a freshly correct outer digest and
                    # internally matching immutable independent media.
                    app = FIXTURES["archive"](pair / "app.tgz", [
                        (".", None), ("./state.json", b"app-owned payload"),
                        ("./file-folders-enrolled-v1.json", registration),
                        ("./" + name, b"synthetic sealed custody"),
                    ])
                    raw = json.dumps({**baseline_pair, "app":app}).encode()
                    manifest.write_bytes(raw)
                    sha = hashlib.sha256(raw).hexdigest()
                    common = ["--pair", str(pair), "--manifest-sha256", sha]
                    refused = self.run_cli("stage", *common, "--private-parent", str(out))
                    self.assertEqual((refused.returncode, refused.stdout), (1,b""))
                    readback = self.run_cli("verify-staged", *common,
                                            "--app-dir", str(stage/"app"), "--media-dir", str(stage/"media"))
                    self.assertEqual((readback.returncode, readback.stdout), (1,b""))
                    self.assertEqual(list(out.iterdir()), [stage])
                    self.assertEqual((media.read_bytes(), media.stat().st_ino, media.stat().st_mtime_ns), original)

    def test_app_content_changed_during_media_readback(self):
        tool = FIXTURES["pair_tool"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backups, destination = root / "backups", root / "destination"
            for path in (backups, destination):
                path.mkdir(mode=0o700)
            pair, digest = FIXTURES["pack"](backups, "a", b"owned payload")
            staged = tool.stage(str(pair), digest, str(destination))
            app, media = staged / "app", staged / "media"
            args = (str(pair), digest, str(app), str(media))
            tool.verify_staged(*args)
            state = app / "state.json"
            original = state.read_bytes()
            root_stamp = tool.verify.fingerprint(app.stat())
            blob = media / "private-files-v1" / ("b-" + "1"*32)
            blob_id = tool.verify.fingerprint(blob.stat())[:2]
            state_id = tool.verify.fingerprint(state.stat())[:2]
            original_read = os.read
            changed = False

            def during_media(fd, count):
                nonlocal changed
                if not changed and tool.verify.fingerprint(os.fstat(fd))[:2] == blob_id:
                    changed = True
                    with state.open("r+b") as stream:
                        stream.write(b"X")
                    # Ensure distinct metadata even on coarse timestamp filesystems.
                    os.utime(state, ns=(state.stat().st_atime_ns, 1000000000))
                return original_read(fd, count)

            with patch.object(os, "read", during_media):
                with self.assertRaisesRegex(ValueError, "storage_pair_refused"):
                    tool.verify_staged(*args)
            self.assertTrue(changed)
            self.assertEqual(state_id, tool.verify.fingerprint(state.stat())[:2])
            self.assertEqual(root_stamp, tool.verify.fingerprint(app.stat()))
            self.assertEqual(state.read_bytes(), b"X" + original[1:])
            state.write_bytes(original)
            tool.verify_staged(*args)

    def test_exact_pair_and_two_distinct_roles_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backups, destination = root / "backups", root / "destination"
            for path in (backups, destination):
                path.mkdir(mode=0o700)
            pair, digest = FIXTURES["pack"](backups, "a", b"owned payload")
            baseline = {p.name: (p.stat().st_ino, p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
                        for p in pair.iterdir()}
            stage = self.run_cli("stage", "--pair", str(pair), "--manifest-sha256", digest,
                                 "--private-parent", str(destination))
            self.assertEqual(stage.returncode, 0, stage.stderr)
            staged = Path(json.loads(stage.stdout)["path"])
            app, media = staged / "app", staged / "media"

            def check(a=app, m=media, digest=digest):
                return self.run_cli("verify-staged", "--pair", str(pair), "--manifest-sha256", digest,
                                    "--app-dir", str(a), "--media-dir", str(m))

            good = check()
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(json.loads(good.stdout)["status"], "restore_pair_readback_verified")
            alias = staged / "alias"
            alias.symlink_to(media, target_is_directory=True)
            for a, m, sha in ((app, app, digest), (media, app, digest), (app, alias, digest),
                              (app, media, "0"*64), (app, app / "state.json", digest),
                              (pair, media, digest)):
                with self.subTest(a=a, m=m, manifest=sha):
                    result = check(a, m, sha)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(result.stdout, b"")
            for target in (app / "state.json", media / ("private-files-v1/b-" + "1"*32)):
                original = target.read_bytes()
                target.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                self.assertEqual(check().returncode, 1)
                target.write_bytes(original)
            link = media / "private-files-v1/extra"
            os.link(media / ("private-files-v1/b-" + "1"*32), link)
            self.assertEqual(check().returncode, 1)
            link.unlink()
            self.assertEqual(check().returncode, 0)
            self.assertEqual(baseline, {p.name: (p.stat().st_ino, p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
                                        for p in pair.iterdir()})
            self.assertEqual(list(destination.iterdir()), [staged])


if __name__ == "__main__":
    unittest.main()
