"""Real private directories only; no installation, service, Go or restore."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

entry = runpy.run_path(str(Path(__file__).with_name("export-native-backup-metadata.py")))
cli = entry["cli"]
def digest(data):
    return hashlib.sha256(data).hexdigest()


class Export(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.id = "a"*32
        self.source = self.base / "offline" / self.id
        self.meta = self.source / "metadata"
        self.out = self.base / "builder"
        self.dest = self.out / self.id
        for d in (self.source.parent, self.source, self.meta, self.out):
            d.mkdir(mode=0o700)
        for name in ("data", "release", "inventory.json"):
            (self.source / name).symlink_to(self.base / "offlimits")
        self.owner = dict(format="happy-ownership-v1", installID="b"*32,
                          owner=dict(name="local-sample", UID=800, GID=801))
        self.binary = digest(b"product")
        self.helper = digest(b"controller")
        self.manifest = dict(releaseId="old", format="happy-native-linux-v1", adapterABI=1,
                             os="linux", arch="arm64", cliProfile="happy-060bf561-v1",
                             files=[dict(path="happy", sha256=self.binary),
                                    dict(path="happy-native", sha256=self.helper)])
        self.seal()

    def seal(self, scope="application-only-v1", backup_id=None):
        def encode(value):
            return json.dumps(value).encode()
        unit = b"owned fixture"
        manifest = encode(self.manifest)
        release = dict(releaseID="old", manifestSHA256=digest(manifest),
                       binarySHA256=self.binary, helperSHA256=self.helper,
                       directory="/opt/happy/releases/old-" + self.binary[:16])
        install = dict(format="happy-installation-v1", installID="b"*32, owner=self.owner["owner"],
                       release=release, unitSHA256=digest(unit), retainedData=False)
        self.members = {"receipt.json": encode(install), "happy.service": unit,
                        "manifest.json": manifest, "ownership.json": encode(self.owner)}
        self.pin = digest(manifest)
        for name, data in self.members.items():
            member = self.meta / name
            member.write_bytes(data)
            member.chmod(0o600)
        raw = encode(dict(scope=scope, content=dict(ID=backup_id or self.id, inventorySHA256="c"*64,
                     bytes=8000, entryCount=40, metadataSHA256=digest(b"".join(self.members.values())))))
        self.receipt = digest(raw)
        member = self.source / "verified.json"
        member.write_bytes(raw)
        member.chmod(0o600)
        self.args = ["--offline-copy", str(self.source), "--backup-id", self.id,
                     "--receipt-sha256", self.receipt, "--manifest-sha256", self.pin,
                     "--destination", str(self.out)]

    def reject(self):
        with self.assertRaises((ValueError, OSError)):
            cli(self.args)
        self.assertFalse(list(self.out.iterdir()))

    def test_consumer_accepts_exact_five_only(self):
        opened = []
        real = os.open
        def watch(name, *args, **kwargs):
            opened.append(Path(name).name)
            return real(name, *args, **kwargs)
        with patch.object(os, "open", watch):
            result = cli(self.args)
        self.assertFalse({"data", "release", "inventory.json"} & set(opened))
        self.assertEqual(result, dict(status="metadata-exported", backupID=self.id,
                         receiptSHA256=self.receipt, manifestSHA256=self.pin))
        self.assertEqual(entry["forward"]["reviewed_predecessor"](self.dest, self.receipt, self.pin),
                         self.manifest)
        self.assertEqual([self.dest], list(self.out.iterdir()))
        self.assertEqual(set(p.name for p in self.dest.iterdir()), set(self.members) | {"verified.json"})
        for name, expected in self.members.items():
            self.assertEqual((self.dest / name).read_bytes(), expected)
            self.assertFalse((self.dest / name).samefile(self.meta / name))

    def test_identity_and_pins(self):
        for i, value in [(3, "f"*32), (5, "f"*64), (7, "f"*64)]:
            self.seal()
            self.args[i] = value
            self.reject()
        self.seal(backup_id="d"*32)
        self.reject()
        self.seal(scope="upgrade")
        self.reject()
        self.manifest["adapterABI"] = 2
        self.seal()
        self.reject()

    def test_wrong_ownership_mixed_content_and_limits(self):
        self.owner["installID"] = "d"*32
        self.seal()
        self.reject()
        self.owner["installID"] = "b"*32
        self.seal()
        (self.meta / "happy.service").write_bytes(b"another")
        self.reject()
        (self.meta / "happy.service").write_bytes(b"x" * 65537)
        self.reject()

    def test_unowned_member_or_directory(self):
        link = self.meta / "happy.service"
        link.chmod(0o640)
        self.reject()
        link.chmod(0o600)
        other = link.rename(self.base / "other")
        link.symlink_to(other)
        self.reject()
        link.unlink()
        os.link(other, link)
        self.reject()
        other.unlink()
        hidden = self.meta.rename(self.base / "moved")
        self.meta.symlink_to(hidden)
        self.reject()

    def test_existing_target_and_concurrent_target(self):
        self.dest.mkdir()
        with self.assertRaises((ValueError, OSError)):
            cli(self.args)
        self.dest.rmdir()
        original = entry["forward"]["reviewed_predecessor"]
        def race(*args):
            result = original(*args)
            self.dest.mkdir()
            (self.dest / "external").write_bytes(b"untouched")
            return result
        with patch.dict(entry["forward"], reviewed_predecessor=race):
            with self.assertRaises((ValueError, OSError)):
                cli(self.args)
        self.assertEqual([self.dest], list(self.out.iterdir()))
        self.assertEqual((self.dest / "external").read_bytes(), b"untouched")

    def inject_rename(self, change, error=OSError):
        original = entry["publish"]
        invoked = []
        def inject(args, rename):
            def observed(*params):
                invoked.append(True)
                return change(rename, *params)
            return original(args, observed)
        with patch.dict(cli.__globals__, publish=inject), self.assertRaises(error):
            cli(self.args)
        self.assertEqual(invoked, [True])

    def intact(self, folder):
        self.assertEqual(set(p.name for p in folder.iterdir()), set(self.members) | {"verified.json"})
        for name, expected in self.members.items():
            self.assertEqual((folder / name).read_bytes(), expected)
        self.assertEqual(digest((folder / "verified.json").read_bytes()), self.receipt)

    def test_rename_reply_lost_preserves_final(self):
        def lost(rename, *params):
            self.assertEqual(rename(*params), 0)
            raise InterruptedError("lost reply")
        self.inject_rename(lost)
        self.intact(self.dest)
        self.assertEqual([self.dest], list(self.out.iterdir()))

    def test_rename_reply_lost_and_replacement(self):
        moved = self.base / "retained"
        def lost(rename, *params):
            self.assertEqual(rename(*params), 0)
            self.dest.rename(moved)
            self.dest.mkdir(mode=0o700)
            (self.dest / "keep").write_bytes(b"unrelated")
            raise KeyboardInterrupt()
        self.inject_rename(lost, KeyboardInterrupt)
        self.assertEqual((self.dest / "keep").read_bytes(), b"unrelated")
        self.intact(moved)

    def test_rename_parent_replaced_before_failure(self):
        moved = self.base / "old-parent"
        def uncertain(*args):
            self.out.rename(moved)
            self.out.mkdir(mode=0o700)
            (self.out / "keep").write_bytes(b"unrelated")
            raise InterruptedError("parent changed")
        self.inject_rename(uncertain)
        self.assertEqual((self.out / "keep").read_bytes(), b"unrelated")
        pending, = moved.iterdir()
        self.intact(pending / self.id)

    def test_rename_staged_inode_changed_before_collision(self):
        moved = self.base / "held"
        def collision(rename, *params):
            pending, = self.out.iterdir()
            child = pending / self.id
            child.rename(moved)
            child.mkdir(mode=0o700)
            (child / "keep").write_bytes(b"unrelated")
            self.dest.mkdir(mode=0o700)
            return rename(*params)
        self.inject_rename(collision)
        self.intact(moved)
        pending, = self.out.glob(".metadata-*")
        self.assertEqual((pending / self.id / "keep").read_bytes(), b"unrelated")

    def test_source_swapped_or_changed_after_review(self):
        original = entry["forward"]["reviewed_predecessor"]
        def replace(*args):
            result = original(*args)
            raw = (self.meta / "ownership.json").read_bytes()
            next_file = self.meta / "swap"
            next_file.write_bytes(raw)
            next_file.chmod(0o600)
            next_file.replace(self.meta / "ownership.json")
            return result
        with patch.dict(entry["forward"], reviewed_predecessor=replace):
            self.reject()

    def test_staged_bytes_replaced_after_review(self):
        original = entry["forward"]["reviewed_predecessor"]
        def replace(folder, *args):
            result = original(folder, *args)
            (folder / "happy.service").write_bytes(b"mixed")
            return result
        with patch.dict(entry["forward"], reviewed_predecessor=replace):
            self.reject()

    def refused_after_sync(self, change):
        sync = os.fsync
        changed = []
        def late(fd):
            sync(fd)
            if not changed and self.dest.exists() and os.path.samestat(os.fstat(fd), self.out.stat()):
                changed.append(True)
                change()
        with patch.object(os, "fsync", late), self.assertRaises((ValueError, OSError)):
            cli(self.args)
        self.assertTrue(changed)

    def test_changed_published_directory_is_not_success_or_cleaned(self):
        original = self.base / "original"
        def change():
            self.dest.rename(original)
            self.dest.mkdir(mode=0o700)
            (self.dest / "other").write_bytes(b"keep")
        self.refused_after_sync(change)
        self.assertEqual((self.dest / "other").read_bytes(), b"keep")
        self.assertEqual((original / "happy.service").read_bytes(), self.members["happy.service"])

    def test_equal_bytes_in_different_published_inode_are_refused(self):
        member = self.dest / "ownership.json"
        old = self.base / "previous"
        def change():
            member.rename(old)
            member.write_bytes(old.read_bytes())
            member.chmod(0o600)
        self.refused_after_sync(change)
        self.assertEqual(member.read_bytes(), self.members["ownership.json"])
        self.assertFalse(member.samefile(old))

    def test_changed_final_bytes_refused_but_preserved(self):
        member = self.dest / "happy.service"
        self.refused_after_sync(lambda: member.write_bytes(b"other service"))
        self.assertEqual(member.read_bytes(), b"other service")

    def test_renamed_destination_parent_refuses_after_publication(self):
        other = self.base / "elsewhere"
        self.refused_after_sync(lambda: self.out.rename(other))
        self.assertEqual((other/self.id/"happy.service").read_bytes(), self.members["happy.service"])

    def test_duplicate_option(self):
        with self.assertRaises(SystemExit):
            cli(self.args + self.args[:2])
        self.assertFalse(list(self.out.iterdir()))


if __name__ == "__main__":
    unittest.main()
