"""Owned, offline receiver fixtures. No helper or service is ever executed."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

receive = runpy.run_path(str(Path(__file__).with_name("receive-native-helper.py")))
cli = receive["main"]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bundle(arch="amd64", fault=None, *, restart=False, profile_overrides=None):
    cpu = 62 if arch == "amd64" else 183
    def elf(machine):
        return b"\x7fELF\x02\x01\x01" + bytes(11) + machine.to_bytes(2, "little") + bytes(44)
    helper = elf(cpu if fault != "cpu" else 245) + b"helper"
    files = {"happy": elf(cpu) + b"product", "happy-native": helper,
             "happy.service.in": b"unit", "docs/keep.md": b"not extracted"}
    if fault == "lookalike":
        files["happy-native.bak"] = files.pop("happy-native")
    members = []
    for name, data in sorted(files.items()):
        members.append(dict(path=name, size=len(data), sha256=sha(data),
                            mode=0o755 if name in ("happy", "happy-native") else 0o644))
    doc = dict(format="happy-native-linux-v1", adapterABI=2 if fault == "abi" else 1,
               arch=arch, os="linux", sourceCommit="a"*40, sourceTree="b"*40, files=members)
    if restart:
        doc.update(format="happy-native-linux-v2", adapterABI=2, releaseSequence=1,
                   releaseId="candidate-v2-"+doc["sourceCommit"], cliProfile="happy-native-restart-v2",
                   cgoEnabled=False, isa="v1" if arch == "amd64" else "v8.0",
                   goVersion="go"+Path(__file__).resolve().parents[1].joinpath(".go-version").read_text().strip(),
                   stateReadSchemas=[*range(1, 13), *range(16, 29), *range(31, 37)],
                   stateWriteCeiling=36, upgradeFrom=[])
        doc.update(profile_overrides or {})
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as out:
        for row in members + [dict(path="manifest.json", mode=0o644)]:
            name = row["path"]
            data = files[name] if name in files else json.dumps(doc).encode()
            info = tarfile.TarInfo(name)
            info.mode, info.size = row["mode"], len(data)
            if name == "happy-native" and fault == "link":
                info.type, info.size, info.linkname = tarfile.SYMTYPE, 0, "happy"
            out.addfile(info, io.BytesIO(data))
            if name == "happy-native" and fault == "duplicate":
                out.addfile(info, io.BytesIO(data))
    data = gzip.compress(buf.getvalue(), mtime=0)
    return data + data if fault == "trailing" else data, helper


@unittest.skipUnless(os.sys.platform == "linux", "Linux private helper staging")
class Receive(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root / "release.tar.gz"
        self.dest = self.root / "out"
        self.dest.mkdir(mode=0o700)

    def args(self, arch="amd64", fault=None):
        data, self.helper = bundle(arch, fault)
        self.path.write_bytes(data)
        return ["--arch", arch, "--bundle", str(self.path), "--bundle-sha256", sha(data),
                "--helper-sha256", sha(self.helper), "--directory", str(self.dest)]

    def run_cli(self, argv, code):
        with patch("sys.stdout", new_callable=io.StringIO) as out, \
                patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertEqual(cli(argv), code, err.getvalue())
            if code:
                self.assertEqual(out.getvalue(), "")
            else:
                self.assertEqual(json.loads(out.getvalue())["helperSHA256"], sha(self.helper))

    def test_both_architectures_only_helper_no_overwrite(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                args = self.args(arch)
                self.run_cli(args, 0)
                target = self.dest / "happy-native"
                self.assertEqual(list(self.dest.iterdir()), [target])
                self.assertEqual(target.read_bytes(), self.helper)
                self.assertEqual(target.stat().st_mode & 0o7777, 0o500)
                original = target.stat()
                self.run_cli(args, 1)
                self.assertTrue(os.path.samestat(original, target.stat()))
                self.assertEqual(target.read_bytes(), self.helper)
                target.unlink()

    def test_bad_input_has_no_output(self):
        for fault in ("abi", "cpu", "link", "lookalike", "duplicate", "trailing"):
            with self.subTest(fault=fault):
                self.run_cli(self.args(fault=fault), 1)
                self.assertFalse(list(self.dest.iterdir()))
        args = self.args()
        for i, value in ((1, "arm64"), (5, "f"*64), (7, "e"*64), (7, args[5])):
            self.run_cli(args[:i] + [value] + args[i+1:], 1)
            self.assertFalse(list(self.dest.iterdir()))
        for bad in (args[:6] + args[8:], args[:4] + args[6:], args + args[6:8]):
            with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit) as exit:
                cli(bad)
            self.assertEqual(exit.exception.code, 2)
            self.assertFalse(list(self.dest.iterdir()))

    def test_alias_and_replacement(self):
        args = self.args()
        alias = self.root / "alias"
        alias.symlink_to(self.dest)
        self.run_cli(args[:-1] + [str(alias)], 1)
        saved = self.root / "saved"
        original = cli.__globals__["read_helper"]

        def replace(*a):
            data = original(*a)
            self.dest.rename(saved)
            self.dest.mkdir(mode=0o700)
            return data

        with patch.dict(cli.__globals__, read_helper=replace):
            self.run_cli(args, 1)
        self.assertEqual(list(saved.iterdir()), [])
        self.assertEqual(list(self.dest.iterdir()), [])
        actual = self.root / "snapshot"
        self.path.rename(actual)
        self.path.symlink_to(actual)
        self.run_cli(args, 1)
        self.assertFalse(list(self.dest.iterdir()))

    def test_competing_name_and_unsupported_publish_leave_existing_files(self):
        args = self.args()
        target = self.dest / "happy-native"
        with patch("os.link", side_effect=OSError("unsupported")):
            self.run_cli(args, 1)
        self.assertFalse(list(self.dest.iterdir()))
        link = os.link

        def competing(*a, **kwargs):
            target.write_bytes(b"other")
            return link(*a, **kwargs)

        with patch("os.link", competing):
            self.run_cli(args, 1)
        self.assertEqual(list(self.dest.iterdir()), [target])
        self.assertEqual(target.read_bytes(), b"other")

    def test_new_mount_or_same_bytes_different_archive(self):
        args = self.args()
        original = cli.__globals__["read_helper"]
        mount = cli.__globals__["mount_id"]
        changed = False

        def swap(*a):
            nonlocal changed
            data = original(*a)
            changed = True
            return data

        def rebind(fd):
            return b"alternate" if changed and os.path.samestat(os.fstat(fd), self.dest.stat()) else mount(fd)

        with patch.dict(cli.__globals__, read_helper=swap, mount_id=rebind):
            self.run_cli(args, 1)
        self.assertFalse(list(self.dest.iterdir()))

        def replace(*a):
            data = original(*a)
            prior = self.root / "old"
            self.path.rename(prior)
            self.path.write_bytes(prior.read_bytes())
            return data

        with patch.dict(cli.__globals__, read_helper=replace):
            self.run_cli(args, 1)
        self.assertFalse(list(self.dest.iterdir()))


    def release_assets(self, arch="amd64", fault=None, *, restart=False, release_restart=False,
                       profile_overrides=None):
        data, self.helper = bundle(arch, restart=restart, profile_overrides=profile_overrides)
        tag = "v0.1.2" if release_restart else "v1.2.3"
        rows, products = [], {}
        for candidate in ("amd64", "arm64"):
            archive, helper = (data, self.helper) if candidate == arch else bundle(candidate, restart=restart)
            name = f"happy-native-{tag}-linux-{candidate}.tar.gz"
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
                products[candidate] = sha(tar.extractfile("happy").read())
            rows.append(dict(arch=candidate, bundle=name,
                             bundleSHA256=sha(archive), helperSHA256=sha(helper)))
            if candidate == arch:
                self.path = self.root / name
                self.path.write_bytes(archive)
        files = {x["bundle"]:x["bundleSHA256"] for x in rows}
        commit, tree = "a"*40, "b"*40
        if fault == "source":
            commit = "c"*40  # Both sealed records agree, the held archive does not.
        review = dict(format="happy-native-review-v1", approved=fault == "approval",
                      sourceCommit=commit, sourceTree=tree, artifacts=rows)
        if fault == "product":
            products[arch] = "d"*64
        doc = dict(version=tag, mode="release" if fault != "preview" else "dry-run",
                   sourceCommit=commit, sourceTree=tree, files=files, products=products,
                   linuxInstallerHelpers=review)
        if release_restart:
            doc.update(linuxSystemd="fresh-install-and-same-release-restart",
                       releaseScope="linux-openwrt-docker" if fault != "wrong-scope" else "full")
        metadata = self.root / "release.json"
        metadata.write_text(json.dumps(doc))
        pins = dict(files, **{"release.json":sha(metadata.read_bytes())})
        sums = self.root / "SHA256SUMS.release"
        sums.write_text("".join(f"{pins[name]}  {name}\n" for name in sorted(pins)))
        if fault == "duplicate":
            with sums.open("a") as fd:
                fd.write(f"{pins[self.path.name]}  {self.path.name}\n")
        sum_pin = sha(sums.read_bytes())
        if fault == "archive":
            self.path.write_bytes(data+b"different")
        if fault == "manifest":
            metadata.write_text(metadata.read_text()+" ")
        if fault == "checksum":
            sums.write_text(sums.read_text()+"\n")
        if fault == "alias":
            original = self.root / "saved-metadata"
            metadata.rename(original)
            metadata.symlink_to(original)
        args = ["from-release", "--version", tag if fault != "version" else "v1.2.4",
                "--arch", arch if fault != "architecture" else ("amd64" if arch == "arm64" else "arm64"),
                "--release-directory", str(self.root), "--directory", str(self.dest),
                "--release-checksums-sha256", sum_pin,
                "--helper-sha256", sha(self.helper) if fault != "helper" else "e"*64]
        return args[:-2] if fault == "unapproved" else args

    def release_command(self, args):
        script = Path(__file__).with_name("receive-native-helper.py")
        return subprocess.run([sys.executable, "-IBS", str(script), *args], capture_output=True, text=True)

    def test_formal_release_cli_stages_only_selected_approved_helper_without_overwrite(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                args = self.release_assets(arch)
                first = self.release_command(args)
                self.assertEqual(first.returncode, 0, first.stderr)
                row = json.loads(first.stdout)
                self.assertEqual(row["status"], "helper_staged_not_executed")
                self.assertEqual(row["bundleSHA256"], sha(self.path.read_bytes()))
                self.assertEqual(row["helperSHA256"], sha(self.helper))
                target = self.dest / "happy-native"
                original = target.stat()
                self.assertEqual(target.read_bytes(), self.helper)
                self.assertEqual(original.st_mode & 0o777, 0o500)
                self.assertEqual(list(self.dest.iterdir()), [target])
                self.assertEqual(self.release_command(args).returncode, 1)
                self.assertTrue(os.path.samestat(original, target.stat()))
                target.unlink()
                self.path.unlink()

    def test_three_platform_release_receiver_stages_fresh_only_restart_and_reads_back(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                args = self.release_assets(arch, restart=True, release_restart=True)
                args += ["--attempt-id", "c"*64]
                first = self.release_command(args)
                self.assertEqual(first.returncode, 0, first.stderr)
                self.assertEqual(json.loads(first.stdout)["status"], "helper_staged_not_executed")
                binary = self.dest / "happy-native"
                self.assertEqual(binary.read_bytes(), self.helper)
                self.assertEqual(binary.stat().st_mode & 0o7777, 0o500)
                self.assertEqual(list(self.dest.iterdir()), [binary])
                self.assertEqual(self.release_command(args).returncode, 1)
                again = self.release_command(["check-staged-release", *args[1:]])
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertEqual(json.loads(again.stdout)["status"], "staged_helper_verified_not_executed")
                binary.unlink()

    def test_restart_release_cannot_substitute_other_profiles(self):
        for restart, release_restart, fault, profile in (
            (True, False, None, None),  # ABI2 package in an ordinary ABI1 release.
            (False, True, None, None),  # ABI1 package under the ABI2 release declaration.
            (True, True, "wrong-scope", None),
            (True, True, None, {"cliProfile": "happy-native-restart-https-v2"}),
            (True, True, None, {"upgradeFrom": ["other-release"]}),
            (True, True, None, {"releaseSequence": True}),
        ):
            with self.subTest(restart=restart, release_restart=release_restart, fault=fault, profile=profile):
                args = self.release_assets(restart=restart, release_restart=release_restart,
                                           fault=fault, profile_overrides=profile)
                self.assertEqual(self.release_command(args).returncode, 1)
                self.assertFalse(list(self.dest.iterdir()))
        data, helper = bundle(restart=True)
        self.path.write_bytes(data)
        self.helper = helper
        self.run_cli(["--arch", "amd64", "--bundle", str(self.path), "--directory", str(self.dest),
                      "--bundle-sha256", sha(data), "--helper-sha256", sha(helper)], 1)
        self.assertFalse(list(self.dest.iterdir()))

    def test_formal_release_receipt_readback_binds_original_attempt_inode(self):
        import stat

        attempt = "1"*64
        args = self.release_assets() + ["--attempt-id", attempt]
        verify = ["check-staged-release", *args[1:]]
        target = self.dest / "happy-native"
        before_sync = os.fsync

        def lost_receipt(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("fixture: directory sync response unavailable")
            before_sync(fd)

        with patch.object(os, "setxattr", side_effect=OSError("no trusted attempt xattr")):
            self.run_cli(args, 1)
        self.assertFalse(target.exists())
        with patch.object(os, "fsync", side_effect=lost_receipt):
            self.run_cli(args, 1)
        self.assertEqual(target.read_bytes(), self.helper)
        original = target.stat()

        readback = self.release_command(verify)
        self.assertEqual(readback.returncode, 0, readback.stderr)
        receipt = json.loads(readback.stdout)
        self.assertEqual(receipt, dict(architecture="amd64", bundleSHA256=sha(self.path.read_bytes()),
                                       helperSHA256=sha(self.helper), status="staged_helper_verified_not_executed"))
        self.assertTrue(os.path.samestat(original, target.stat()))
        second = self.release_command(args)
        self.assertEqual(second.returncode, 1, second.stderr)
        self.assertTrue(os.path.samestat(original, target.stat()))
        self.run_cli(verify[:-1] + ["2"*64], 1)
        arm64 = self.release_assets("arm64") + ["--attempt-id", attempt]
        self.run_cli(["check-staged-release", *arm64[1:]], 1)
        self.assertEqual(self.release_assets() + ["--attempt-id", attempt], args)
        prior = self.root/"previous-helper"
        target.rename(prior)
        target.write_bytes(self.helper)
        # Even copying the existing marker onto byte-identical old content
        # cannot identify another inode as the original staged object.
        xattr = receive["RELEASE_ATTEMPT_XATTR"]
        os.setxattr(target, xattr, os.getxattr(prior, xattr))
        target.chmod(0o500)
        with patch.object(hashlib, "file_digest", side_effect=AssertionError("must not read stale helper")):
            self.run_cli(verify, 1)
        target.unlink()
        prior.rename(target)
        self.assertTrue(os.path.samestat(original, target.stat()))
        self.run_cli(verify, 0)
        unrelated = self.dest/"unrelated"
        unrelated.write_bytes(b"other document")
        self.run_cli(verify, 1)
        unrelated.unlink()
        self.path.write_bytes(self.path.read_bytes()+b"changed")
        self.run_cli(verify, 1)
        self.assertEqual(target.read_bytes(), self.helper)
        self.assertTrue(os.path.samestat(original, target.stat()))

    def test_formal_release_cli_refuses_unapproved_or_changed_inputs(self):
        for fault in ("approval", "unapproved", "preview", "version", "architecture", "source", "product",
                      "checksum", "manifest", "archive", "duplicate", "helper", "alias"):
            with self.subTest(fault=fault):
                args = self.release_assets(fault=fault)
                result = self.release_command(args)
                self.assertEqual(result.returncode, 2 if fault == "unapproved" else 1, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertFalse(list(self.dest.iterdir()))
                if fault == "alias":
                    (self.root/"release.json").unlink()


if __name__ == "__main__":
    unittest.main()
