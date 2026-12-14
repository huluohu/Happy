"""Read tiny native and Docker-save archives. No Docker daemon or executable payload."""
from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def tar(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for name, data, mode in files:
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), mode
            archive.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


class NativePair(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.pin = runpy.run_path(str(Path(__file__).with_name("pin-docker-native.py")))
        self.source, self.tree = "a"*40, "b"*40
        self.programs = {}
        self.arches = ("amd64", "arm64")
        rows = []
        for arch, machine in zip(self.arches, (62, 183)):
            program = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little") + arch.encode()
            self.programs[arch] = program
            layer = tar([("usr/local/bin/happy", program, 0o755)])
            config = dict(architecture=arch, os="linux", config={
                "Labels": {"org.opencontainers.image.revision": self.source,
                           "org.opencontainers.image.source": "https://github.com/example/happy"},
                "Entrypoint": ["/usr/local/bin/happy"], "User": "10001:10001", "StopSignal": "SIGTERM",
                "WorkingDir": "/var/lib/happy", "Healthcheck": {"Test": ["CMD", "/usr/local/bin/happy", "-healthcheck"]},
                "Cmd": ["-data", "/var/lib/happy", "-listen", "127.0.0.1:16666", "-container-bind",
                        "0.0.0.0:16666", "-password-policy", "/var/lib/happy/password-policy.json"],
            }, rootfs=dict(type="layers", diff_ids=["sha256:" + sha(layer)]))
            manifest = [dict(Config="config.json", Layers=["top.tar.gz"])]
            image = tar([("manifest.json", json.dumps(manifest).encode(), 0o644),
                         ("config.json", json.dumps(config).encode(), 0o644),
                         ("top.tar.gz", gzip.compress(layer), 0o644)])
            path = self.root / f"happy-linux-{arch}.tar"
            path.write_bytes(image)
            rows.append(dict(platform="docker", architecture=arch, sha256=sha(image), path=str(path)))
        receipt = self.root / "docker-pair.json"
        doc = dict(source=self.source, tree=self.tree, artifacts=rows,
                   binaries={arch: sha(data) for arch, data in self.programs.items()})
        receipt.write_text(json.dumps(doc))
        self.base = ["pin-docker-native.py", "--pair", str(receipt), "--pair-sha256", sha(receipt.read_bytes()),
                     "--revision", self.source, "--repository", "example/happy", "--inspect-before-load"]

    def native(self, arch, fault=None):
        program = self.programs[arch]
        helper = program + b"-helper"
        if fault == "different":
            program += b"other"
        if fault == "cross":
            helper = self.programs["amd64"] + b"-helper"
        members = [("happy", program, 0o644 if fault == "program-mode" else 0o755)]
        if fault != "missing-helper":
            members.append(("happy-native", helper, 0o600 if fault == "helper-mode" else 0o755))
        records = [dict(path=name, mode=mode, size=len(data), sha256=sha(data)) for name, data, mode in members]
        doc = dict(format="happy-native-linux-v1", adapterABI=1, releaseSequence=1, releaseId="candidate-"+self.source,
                   arch=arch, sourceCommit=self.source, sourceTree=self.tree, os="linux", cgoEnabled=False,
                   isa="v1" if arch == "amd64" else "v8.0", files=records)
        if fault in ("sourceCommit", "sourceTree", "releaseId", "isa", "os"):
            doc[fault] = "c"*40
        if fault == "no-helper-pin":
            del records[1]["sha256"]
        data = gzip.compress(tar([*members, ("manifest.json", json.dumps(doc).encode(), 0o644)]))
        path = self.root / f"happy-native-v1-linux-{arch}.tar.gz"
        path.write_bytes(data)
        return ["--linux-" + arch, str(path), sha(data)]

    def invoke(self, args, accepted=False, arch="amd64"):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", self.base + ["--arch", arch] + args), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            if not accepted:
                with self.assertRaises(SystemExit) as error:
                    self.pin["main"]()
                self.assertNotEqual(error.exception.code, 0)
                self.assertFalse(stdout.getvalue())
                return
            self.pin["main"]()
            self.assertFalse(stderr.getvalue())
            return json.loads(stdout.getvalue())

    def test_received_oci_layout_binds_both_transferred_platforms(self):
        builder = runpy.run_path(str(Path(__file__).with_name("build-docker-native.py")))
        receipt = Path(self.base[2])
        pair = json.loads(receipt.read_bytes())
        products = {arch: dict(sha256=value) for arch, value in pair["binaries"].items()}
        index, _, bindings, raw = builder["write_layout"](
            self.root, pair["artifacts"], dict(sourceCommit=self.source, sourceTree=self.tree),
            products, "https://github.com/example/happy")
        # Transport the pair without editing its recorded producer paths.
        moved = self.root / "received"
        members = list(self.root.iterdir())
        moved.mkdir()
        for item in members:
            item.rename(moved / item.name)
        self.base[2] = str(moved / receipt.name)
        args = ["--oci-receipt-sha256", sha(raw)]
        layout = moved / "oci"
        def snapshot():
            return {p: (p.lstat().st_ino, p.lstat().st_mtime_ns, sha(p.read_bytes()) if p.is_file() else None)
                    for p in moved.rglob("*")}
        before = snapshot()
        for arch in self.arches:
            status = self.invoke(args, True, arch)
            self.assertEqual(status["ociIndexDigest"], "sha256:" + sha(index))
            self.assertEqual(status["status"], "archive-verified-not-loaded")
        self.assertEqual(snapshot(), before)
        self.invoke(args + args)
        self.invoke([args[0], "0"*64])
        arm = layout / "blobs/sha256" / bindings["arm64"][1][-1]["digest"].split(":")[1]
        # Same bytes, different inode between the namespace check and
        # the actual open. Refuse before consuming the replacement.
        import os
        replaced = False
        other = moved / "replacement"
        other.write_bytes(arm.read_bytes())
        altered = other.stat().st_ino
        original_open, original_read = os.open, os.read

        def exchange(name, flags, *args, **kwargs):
            nonlocal replaced
            if name == arm.name and not replaced:
                self.assertIsNotNone(kwargs.get("dir_fd"))
                self.assertTrue(flags & os.O_NOFOLLOW and flags & os.O_NONBLOCK)
                other.replace(arm)
                replaced = True
            return original_open(name, flags, *args, **kwargs)

        def guarded_read(fd, count):
            self.assertNotEqual(os.fstat(fd).st_ino, altered)
            return original_read(fd, count)

        with patch.object(os, "open", exchange), patch.object(os, "read", guarded_read):
            self.invoke(args)
        self.assertTrue(replaced)
        self.invoke(args, True)
        for path in (arm, layout / "index.json", layout / "oci-layout", moved / "oci-receipt.json"):
            saved = path.read_bytes()
            path.write_bytes(bytes([saved[0] ^ 1]) + saved[1:])
            self.invoke(args, arch="amd64")
            self.assertNotIn("ociIndexDigest", self.invoke([], True))
            path.write_bytes(saved)
        wrong = json.dumps(dict(json.loads(raw), tree="c"*40)).encode()
        (moved / "oci-receipt.json").write_bytes(wrong)
        self.invoke([args[0], sha(wrong)])
        (moved / "oci-receipt.json").write_bytes(raw)
        outside = moved / "other"
        arm.rename(outside)
        self.invoke(args)
        arm.symlink_to(outside)
        self.invoke(args)
        arm.unlink()
        outside.rename(arm)
        (layout / "extra").touch()
        self.invoke(args)
        (layout / "extra").unlink()
        self.invoke(args, True)

    def test_exact_native_counterparts(self):
        amd, arm = (self.native(a) for a in self.arches)
        self.assertNotIn("nativePrograms", self.invoke([], True))
        for arch in self.arches:
            proof = self.invoke(amd + arm, True, arch)
            for a, args in zip(self.arches, (amd, arm)):
                self.assertEqual(proof["nativePrograms"][a], dict(archiveSHA256=args[2],
                    happySHA256=sha(self.programs[a]), helperSHA256=sha(self.programs[a] + b"-helper")))
        for args in (amd, arm, amd + amd + arm, amd + [arm[0], *amd[1:]], amd + arm[:2] + ["0"*64]):
            self.invoke(args)
        for fault in ("sourceCommit", "sourceTree", "releaseId", "isa", "os", "different", "cross",
                      "program-mode", "helper-mode", "missing-helper", "no-helper-pin"):
            with self.subTest(fault=fault):
                self.invoke(amd + self.native("arm64", fault))

    def test_missing_redirected_or_mixed_native_archive(self):
        amd, arm = (self.native(a) for a in self.arches)
        path = Path(arm[1])
        renamed = path.with_name(path.name.replace("-v1-", "-v2-"))
        path.rename(renamed)
        self.invoke(amd + arm)
        self.invoke(amd + [arm[0], str(renamed), arm[2]])
        path.symlink_to(renamed)
        self.invoke(amd + arm)
        path.unlink()
        path.hardlink_to(renamed)
        self.invoke(amd + arm)

    def test_second_manifest_never_uses_an_unapproved_replacement(self):
        # Switch just after the original digest-verified read. Return the
        # original name as soon as open succeeds, before parsing the new FD.
        for when in ("before-open", "during-read"):
            with self.subTest(when=when):
                self.exchange(when)

    def exchange(self, when):
        import os
        amd, arm = (self.native(a) for a in self.arches)
        path = Path(amd[1])
        saved = self.root / "approved"
        check = self.pin["check"]
        artifact, metadata, real_open = check["artifact"], check["metadata"], os.open
        verified, reads, events = [], [], []

        def verify(row, *args, **kwargs):
            result = artifact(row, *args, **kwargs)
            if row["platform"] == "linux":
                verified.append(row["architecture"])
                if when == "before-open" and row["architecture"] == "amd64":
                    path.rename(saved)
                    self.native("amd64", "releaseId")
            return result

        def opening(name, flags, *args, **kwargs):
            fd = real_open(name, flags, *args, **kwargs)
            if when == "before-open" and name == path and saved.exists():
                self.assertTrue(flags & os.O_NOFOLLOW and flags & os.O_NONBLOCK)
                self.assertNotEqual(os.fstat(fd).st_ino, saved.stat().st_ino)
                saved.replace(path)
                events.append("restored-before-parse")
            return fd

        def reading(bundle, name):
            if not verified:
                return metadata(bundle, name)
            reads.append(name)
            if when == "during-read":
                path.rename(saved)
                self.native("amd64", "releaseId")
                try:
                    result = metadata(bundle, name)
                    self.assertEqual(result["releaseId"], "candidate-" + self.source)
                    events.append("read-original-fd")
                    return result
                finally:
                    saved.replace(path)
            return metadata(bundle, name)

        with patch.dict(check, artifact=verify, metadata=reading), patch.object(os, "open", opening):
            self.invoke(amd + arm)
        self.assertEqual(verified, ["amd64"])
        self.assertEqual(reads, [] if when == "before-open" else ["manifest.json"])
        self.assertEqual(events, ["restored-before-parse" if when == "before-open" else "read-original-fd"])

    def test_same_bytes_replacement_while_reading_other_arch(self):
        amd, arm = (self.native(a) for a in self.arches)
        path = Path(amd[1])
        original = path.stat()
        check = self.pin["check"]
        artifact = check["artifact"]

        def swap(row, *args, **kwargs):
            result = artifact(row, *args, **kwargs)
            if row["platform"] == "linux" and row["architecture"] == "arm64":
                other = self.root / "other"
                other.write_bytes(path.read_bytes())
                other.replace(path)
            return result

        with patch.dict(check, artifact=swap):
            self.invoke(amd + arm)
        self.assertNotEqual(original.st_ino, path.stat().st_ino)


if __name__ == "__main__":
    unittest.main()
