"""Synthetic DSM layout. No real mounts, NAS, credentials or service execution."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest

import test_lifecycle

HERE = Path(__file__).resolve().parents[1]
COMMAND = HERE/"backup-pair.py"
REG = "file-folders-enrolled-v1.json"
BLOB = "b-"+"a"*32
DATA = b"private bytes"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Pair(unittest.TestCase):
    def setUp(self):
        f = self.f = test_lifecycle.Lifecycle()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.install()
        f.enroll()
        (f.app/"state.json.lock").touch(mode=0o600)
        self.media = f.base/"media"
        self.media.mkdir(mode=0o700)
        self.store = self.media/"private-files-v1"
        self.store.mkdir(mode=0o700)
        self.dest = f.base/"vault"
        self.dest.mkdir(mode=0o700)
        self.pair = self.dest/"first"
        self.registration = dict(store="fs-"+"1"*32, owner="2"*64, epoch="3"*64,
                                 largeMediaProfile="mounted-media-v1", mediaRoot=str(self.media))
        for path, raw in ((f.app/REG, json.dumps(self.registration, separators=(",", ":")).encode()),
                          (self.store/"index.json", b"private index"), (self.store/BLOB, DATA)):
            path.write_bytes(raw)
            path.chmod(0o600)
        self.command = f.base/COMMAND.name
        source = COMMAND.read_text().replace('pwd.getpwnam("Happy")', 'pwd.getpwuid(os.getuid())')
        source = source.replace('r"/volume[1-9][0-9]*/@appstore/Happy"', repr(str(f.worker.parents[1])))
        source = source.replace('r"/volume[1-9][0-9]*/@appdata/Happy"', repr(str(f.var)))
        # This fixture has distinct directories, not distinct mounts.
        self.source = source
        self.fixture = source.replace('hooks["check_media_mount"](app, media)',
                                      'need(media == Path('+repr(str(self.media))+'))')
        self.fixture = self.fixture.replace(' and st.st_dev not in (app.stat().st_dev, media.stat().st_dev)', '')
        self.command.write_text(self.fixture)
        (f.base/"lifecycle.py").write_bytes((HERE/"lifecycle.py").read_bytes())
        self.checker()

    def checker(self, reply=None):
        f = self.f
        record = {"version":1, "blobs":[dict(id=BLOB, bytes=len(DATA), sha256=sha(DATA))]}
        if reply is None:
            reply = '{"status":"verified","receipt":"'+"8"*64+'"}'
        f.worker.write_text(f"""#!/usr/bin/python3 -IBS
import os, sys, fcntl, json
from pathlib import Path
if sys.argv[1:] == ['folders-cold-catalog-check']:
    raw = sys.stdin.buffer.read()
    n = int.from_bytes(raw[:4], "big")
    assert raw[4+n:] == b"private index"
    assert json.loads(raw[4:4+n]) == {repr({k:v for k,v in self.registration.items() if k != 'mediaRoot'})}
    print({json.dumps(json.dumps(record, separators=(',', ':')))})
else:
    assert sys.argv[1:] == ['folders-upgrade-media-check', '--data', {str(f.app)!r},
                            '--registration-sha256', {sha((f.app/REG).read_bytes())!r}]
    for path in ({str(f.var)!r}, {str(f.app)!r}, {str(f.app/'state.json.lock')!r}):
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("missing lock")
        finally:
            os.close(fd)
    print({reply!r})
""")
        pin = sha(f.worker.read_bytes())
        (f.app/"enable").write_text(pin+"\n")
        st = self.dest.stat()
        self.args = ["--output", str(self.pair), "--parent-id", f"{st.st_dev}:{st.st_ino}",
                     "--binary-sha256", pin, "--registration-sha256", sha((f.app/REG).read_bytes())]

    def run_tool(self, previous=None, ok=False, extra=(), env=None, preflight=False):
        args = ["compare", "--receipt-sha256", previous] if previous else ["create", "--confirm", "private-plaintext"]
        if preflight:
            args[0] = "restore-preflight"
        got = subprocess.run([sys.executable, "-IBS", str(self.command), *args, *self.args, *extra],
                             env=self.f.env if env is None else env, capture_output=True, timeout=10)
        for token in (DATA, b"private index", self.args[-1].encode(), self.args[-3].encode(),
                      self.registration["owner"].encode(), str(self.f.base).encode()):
            self.assertNotIn(token, got.stdout+got.stderr)
        self.assertEqual(got.returncode == 0, ok, (got.stdout,got.stderr))
        if ok:
            self.assertRegex(got.stdout, (rb"^preflight-matched [0-9a-f]{64}\n$" if preflight else
                                          rb"^(created|matched) [0-9a-f]{64}\n$"))
            return got.stdout.split()[1].decode()
        return got.stderr

    def test_create_compare_and_never_replace(self):
        pin = self.run_tool(ok=True)
        receipt = self.pair/"receipt.json"
        self.assertEqual(sha(receipt.read_bytes()), pin)
        self.assertEqual(self.run_tool(pin, ok=True), pin)
        self.run_tool()
        self.run_tool("0"*64)
        for child in self.pair.iterdir():
            self.assertEqual(child.stat().st_mode & 0o777, 0o600)
        for name, inner, expected in (("media.tar", "private-files-v1/"+BLOB, DATA),
                                      ("app.tar", "happy/state.json", b"{}")):
            archive = self.pair/name
            with tarfile.open(archive) as stream:
                self.assertEqual(stream.extractfile(inner).read(), expected)
                self.assertNotIn("happy/enable", stream.getnames())
                self.assertNotIn("happy/state.json.lock", stream.getnames())
            original = archive.read_bytes()
            archive.write_bytes(original[:-1]+b"x")
            self.run_tool(pin)
            archive.write_bytes(original)
        self.assertEqual(self.run_tool(pin, ok=True), pin)
        (self.f.app/"state.json").write_bytes(b"changed")
        self.run_tool(pin)
        self.assertEqual(sha(receipt.read_bytes()), pin)

    def test_busy_changed_and_ambiguous_inputs_never_publish(self):
        self.command.write_text(self.source)
        self.run_tool()  # not real mounts
        self.command.write_text(self.fixture)
        for path in (self.f.var, self.f.app, self.f.app/"state.json.lock", self.store):
            fd = os.open(path, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.run_tool()
            finally:
                os.close(fd)
        for path in (self.f.app/"active", self.f.app/"state.json.identity-pending", self.store/"extra"):
            path.touch()
            self.run_tool()
            path.unlink()
        self.run_tool(extra=("--binary-sha256", self.args[-3]))
        (self.store/BLOB).write_bytes(b"x"*len(DATA))
        self.run_tool()
        (self.store/BLOB).write_bytes(DATA)
        self.checker('{"status":"media_unverified"}')
        self.run_tool()
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_late_change_and_competing_target(self):
        for action in ('(app/"state.json").write_bytes(b"changed")',
                       '(pair/"media.tar").write_bytes(b"truncated")'):
            self.command.write_text(self.fixture.replace("        stable()\n", "        "+action+"\n        stable()\n")
                                    if "media.tar" in action else
                                    self.fixture.replace("        need(observe() == witness", "        "+action+"\n        need(observe() == witness"))
            self.run_tool()
            self.assertEqual(list(self.dest.iterdir()), [])
        self.command.write_text(self.fixture.replace("            publish(dest, pair, output.name)",
                                                     "            output.mkdir()\n            publish(dest, pair, output.name)"))
        self.run_tool()
        self.assertEqual(list(self.pair.iterdir()), [])

    def installed_fixture(self):
        f = self.f
        target = f.worker.parents[1]
        registry = f.base/"packages"/"Happy"
        registry.mkdir(parents=True)
        (registry/"target").symlink_to(target)
        (registry/"var").symlink_to(f.var)
        private = target/"share/happy/maintenance"
        private.mkdir(parents=True)
        self.command = private/COMMAND.name
        lifecycle = private/"lifecycle.py"
        lifecycle.write_bytes((HERE/"lifecycle.py").read_bytes())
        lifecycle.chmod(0o644)
        source = self.fixture.replace('Path("/var/packages/Happy")', 'Path('+repr(str(registry))+')')

        def install(text):
            self.command.write_text(text)
            self.command.chmod(0o644)
            return ["--tool-sha256", sha(self.command.read_bytes()),
                    "--lifecycle-sha256", sha(lifecycle.read_bytes())]

        return install, source, registry

    def test_installed_pair_uses_approved_tools_and_both_dsm_links_without_callback(self):
        f = self.f
        target = f.worker.parents[1]
        install, source, registry = self.installed_fixture()
        approval = install(source)
        self.run_tool(env={})
        self.run_tool(env=f.env)
        for key in ("SYNOPKG_PKGNAME", "SYNOPKG_PKGVAR", "SYNOPKG_PKGDEST", "SYNOPKG_PKG_STATUS"):
            self.run_tool(extra=approval, env={key:""})
        for idx in (1, 3):
            rejected = approval.copy()
            rejected[idx] = "0"*64
            self.run_tool(extra=rejected, env={})
        (registry/"target").unlink()
        (registry/"target").symlink_to(f.base)
        self.run_tool(extra=approval, env={})
        (registry/"target").unlink()
        (registry/"target").symlink_to(target)
        # Change registration after completed archive readback, before publish.
        alternate = f.base/"other-volume"
        alternate.mkdir()
        change = f"""        link = Path({str(registry/"var")!r})
        link.unlink()
        link.symlink_to({str(alternate)!r})
"""
        injected = install(source.replace("        stable()\n        check_layout()",
                                          "        stable()\n"+change+"        check_layout()"))
        self.run_tool(extra=injected, env={})
        self.assertEqual((registry/"var").resolve(), alternate)
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertEqual(list(alternate.iterdir()), [])
        (registry/"var").unlink()
        (registry/"var").symlink_to(f.var)
        self.assertEqual(install(source), approval)
        pin = self.run_tool(extra=approval, env={}, ok=True)
        self.assertEqual(self.run_tool(pin, extra=approval, env={}, ok=True), pin)

    def test_rehearsal_binds_both_recipients_and_never_writes(self):
        f = self.f
        install, source, _ = self.installed_fixture()
        approval = install(source)
        pin = self.run_tool(extra=approval, env={}, ok=True)

        def identity(path):
            st = path.stat()
            return f"{st.st_dev}:{st.st_ino}"

        roots = ["--app-id", identity(f.app), "--store-id", identity(self.store)]
        def check(ids=roots, ok=False, receipt=pin):
            return self.run_tool(receipt, extra=approval+ids, env={}, ok=ok, preflight=True)

        check()  # a valid grant still exists
        (f.app/"enable").unlink()
        def snapshot():
            return [(p, p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size)
                    for p in sorted(f.base.rglob("*"))]
        before = snapshot()
        self.assertEqual(check(ok=True), pin)
        check(receipt="0"*64)
        self.run_tool(pin, extra=approval+roots, env={})  # compare rejects target IDs
        for ids in ([], roots[:2], roots[2:], roots+roots[:2],
                    [roots[0], roots[3], roots[2], roots[1]]):
            check(ids)
        self.assertEqual(snapshot(), before)
        for path in (f.app, self.store):
            old = path.with_name("saved")
            path.rename(old)
            path.mkdir(mode=0o700)
            for p in old.iterdir():
                (path/p.name).write_bytes(p.read_bytes())
                (path/p.name).chmod(0o600)
            check()  # byte-identical replacement, different receiving directory
            for p in path.iterdir():
                p.unlink()
            path.rmdir()
            old.rename(path)
        self.assertEqual(check(ok=True), pin)

    def test_rehearsal_distinguishes_pinned_cold_bytes_from_changed_targets(self):
        f = self.f
        install, source, _ = self.installed_fixture()
        approval = install(source)
        pin = self.run_tool(extra=approval, env={}, ok=True)
        (f.app/"enable").unlink()
        for opt, directory in (("--app-id", f.app), ("--store-id", self.store)):
            st = directory.stat()
            approval += [opt, f"{st.st_dev}:{st.st_ino}"]
        def check():
            return self.run_tool(pin, extra=approval, env={}, preflight=True)
        (f.app/"state.json").write_bytes(b'{"revision":2}')
        self.assertIn(b"recipient differs", check())
        for name in ("app.tar", "media.tar", "receipt.json"):
            path = self.pair/name
            raw = path.read_bytes()
            path.write_bytes(raw[:-1]+b"!")
            self.assertNotIn(b"recipient differs", check())
            path.write_bytes(raw)
        self.assertEqual((f.app/"state.json").read_bytes(), b'{"revision":2}')
        (f.app/"state.json").write_bytes(b"{}")
        (self.store/BLOB).chmod(0o640)
        check()
        (self.store/BLOB).chmod(0o600)
        self.assertEqual(self.run_tool(pin, extra=approval, env={}, preflight=True, ok=True), pin)
