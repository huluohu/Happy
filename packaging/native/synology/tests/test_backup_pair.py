"""Synthetic DSM layout. No real mounts, NAS, credentials or service execution."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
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
        # Scope every injection to the production backup() body. The cold
        # verifier and inactive copy helper have independent final checks.
        prefix, signature, tail = self.fixture.partition("\ndef backup(")
        body, following, suffix = tail.partition("\ndef main():")
        self.assertTrue(signature and following)

        def inject(before, action):
            self.assertEqual(body.count(before), 1)
            patched = body.replace(before, action+before, 1)
            source = prefix+signature+patched+following+suffix
            compile(source, str(self.command), "exec")
            self.command.write_text(source)

        for before, action in (
            ('\n        need(observe() == witness and snapshot() == initial)\n',
             '\n        (app/"state.json").write_bytes(b"changed")'),
            ('\n        stable()\n        check_layout()\n',
             '\n        (pair/"media.tar").write_bytes(b"truncated")'),
        ):
            inject(before, action)
            self.run_tool()
            self.assertEqual(list(self.dest.iterdir()), [])
        inject('\n            publish(dest, pair, output.name)\n', '\n            output.mkdir()')
        self.run_tool()
        self.assertEqual(list(self.pair.iterdir()), [])

    def interrupt_fresh(self, action, *, before=False, v2=False):
        call = "            publish(dest, pair, output.name)\n"
        self.assertEqual(self.fixture.count(call), 1)
        code = "".join("            "+line+"\n" for line in action.splitlines())
        source = self.fixture.replace(call, code+call if before else call+code)
        compile(source, str(self.command), "exec")
        if v2:
            install, source, _ = self.installed_fixture(source)
            args = install(source)
            got = subprocess.run([sys.executable, "-IBS", str(self.command), "create-v2",
                                  "--confirm", "private-plaintext", *self.args, *args],
                                 env={}, capture_output=True, timeout=10)
            self.assertEqual((got.returncode, got.stdout), (1, b""))
            error = got.stderr
        else:
            self.command.write_text(source)
            error = self.run_tool()
        self.assertIn(b"DSM pair not confirmed", error)

    def test_fresh_pair_replaced_after_rename_is_not_success(self):
        self.interrupt_fresh('output.rename(parent/"retained")\noutput.mkdir(mode=0o700)\n'
                             '(output/"foreign").write_bytes(b"keep")')
        self.assertEqual((self.pair/"foreign").read_bytes(), b"keep")
        self.assertEqual({p.name for p in (self.dest/"retained").iterdir()},
                         {"app.tar", "media.tar", "receipt.json"})

    def test_fresh_pair_v2_equal_bytes_other_inode_refused(self):
        self.interrupt_fresh('leaf = output/"media.tar"\noriginal = leaf.rename(parent/"retained")\n'
                             'leaf.write_bytes(original.read_bytes())', v2=True)
        self.assertEqual((self.pair/"media.tar").read_bytes(), (self.dest/"retained").read_bytes())
        self.assertFalse((self.pair/"media.tar").samefile(self.dest/"retained"))

    def test_fresh_pair_truncated_after_rename_is_not_success(self):
        self.interrupt_fresh('(output/"app.tar").write_bytes(b"truncated")')
        self.assertEqual((self.pair/"app.tar").read_bytes(), b"truncated")

    def test_fresh_pair_unrelated_member_survives_failure(self):
        self.interrupt_fresh('(pair/"foreign").write_bytes(b"keep")\nraise InterruptedError()', before=True)
        self.assertFalse(self.pair.exists())
        retained, = self.dest.rglob("foreign")
        self.assertEqual(retained.read_bytes(), b"keep")

    def test_fresh_pair_replaced_stage_preserves_both_directories(self):
        self.interrupt_fresh('pair.rename(parent/"retained")\npair.mkdir(mode=0o700)\n'
                             '(pair/"foreign").write_bytes(b"keep")\nraise InterruptedError()', before=True)
        self.assertFalse(self.pair.exists())
        retained, = self.dest.rglob("foreign")
        self.assertEqual(retained.read_bytes(), b"keep")
        self.assertEqual({p.name for p in (self.dest/"retained").iterdir()},
                         {"app.tar", "media.tar", "receipt.json"})

    def test_fresh_pair_lost_publication_reply_keeps_three_members(self):
        self.interrupt_fresh('raise InterruptedError()')
        raw = (self.pair/"receipt.json").read_bytes()
        self.command.write_text(self.fixture)
        self.assertEqual(self.run_tool(sha(raw), ok=True), sha(raw))

    def test_create_v2_review_recovers_a_lost_publication_reply(self):
        # Simulate a failed parent-directory sync after the real no-replace rename.
        source = self.fixture.replace("    os.fsync(parent)\n\n\ndef installed(",
                                      "    raise OSError('lost directory sync')\n\n\ndef installed(")
        self.assertNotEqual(source, self.fixture)
        install, installed, _ = self.installed_fixture(source)
        args = install(installed)

        def tool(*flags):
            result = subprocess.run([sys.executable, "-IBS", str(self.command), *flags, *self.args, *args],
                                    env={}, capture_output=True, timeout=10)
            for token in (DATA, b"private index", self.args[-1].encode(), self.args[-3].encode(),
                          self.registration["owner"].encode(), str(self.f.base).encode()):
                self.assertNotIn(token, result.stdout+result.stderr)
            return result

        create = ("create-v2", "--confirm", "private-plaintext", "--emit-create-review")
        lost = tool(*create)
        self.assertEqual((lost.returncode, lost.stdout), (1, b""))
        lines = lost.stderr.splitlines()
        self.assertEqual(len(lines), 2, lost.stderr)
        self.assertRegex(lines[0], rb"^create-v2-candidate [a-f0-9]{64}$")
        self.assertTrue(lines[1].startswith(b"DSM pair not confirmed"))
        pin = lines[0].split()[1].decode()
        before = {p.name: p.read_bytes() for p in self.pair.iterdir()}
        self.assertEqual(set(before), {"app.tar", "media.tar", "receipt.json"})
        self.assertEqual(sha(before["receipt.json"]), pin)
        compare = ("compare-v2", "--receipt-sha256", pin)
        verified = tool(*compare)
        self.assertEqual((verified.returncode, verified.stdout, verified.stderr),
                         (0, f"matched-v2 {pin}\n".encode(), b""))

        retry = tool(*create)
        self.assertEqual((retry.returncode, retry.stdout), (1, b""))
        self.assertNotIn(b"create-v2-candidate", retry.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in self.pair.iterdir()}, before)

        media = self.pair/"media.tar"
        media.write_bytes(before["media.tar"][:-1])
        self.assertEqual(tool(*compare).returncode, 1)
        media.write_bytes(before["media.tar"])
        (self.f.app/"state.json").write_bytes(b"changed stopped source")
        self.assertEqual(tool(*compare).returncode, 1)

    def test_create_v2_review_is_opt_in_and_not_an_early_receipt(self):
        install, installed, _ = self.installed_fixture()
        args = install(installed)

        def tool(*flags):
            return subprocess.run([sys.executable, "-IBS", str(self.command), *flags, *self.args, *args],
                                  env={}, capture_output=True, timeout=10)

        create = ("create-v2", "--confirm", "private-plaintext")
        option = "--emit-create-review"
        for flags in (("create", "--confirm", "private-plaintext", option), (*create, option, option)):
            rejected = tool(*flags)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertNotIn(b"create-v2-candidate", rejected.stderr)
            self.assertEqual(list(self.dest.iterdir()), [])
        blob = self.store/BLOB
        blob.write_bytes(b"incorrect bytes of equal length"[:len(DATA)])
        early = tool(*create, option)
        self.assertEqual((early.returncode, early.stdout), (1, b""))
        self.assertNotIn(b"create-v2-candidate", early.stderr)
        self.assertEqual(list(self.dest.iterdir()), [])
        blob.write_bytes(DATA)
        default = tool(*create)
        self.assertEqual((default.returncode, default.stderr), (0, b""))
        self.assertRegex(default.stdout, rb"^created-v2 [a-f0-9]{64}\n$")

    def installed_fixture(self, source_override=None):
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
        source = (source_override or self.fixture).replace('Path("/var/packages/Happy")', 'Path('+repr(str(registry))+')')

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

    def prepare_fixture(self, transform=lambda s: s):
        # Only the new device inequality is substituted for self-owned dirs.
        source = self.fixture.replace("need(len(devices) == 5)", "need(True)")
        install, source, _ = self.installed_fixture(transform(source))
        self.approval = install(source)
        self.receipt = self.run_tool(extra=self.approval, env={}, ok=True)
        self.app_out = self.f.base/"app-out"
        self.media_out = self.f.base/"media-out"
        self.app_out.mkdir(mode=0o700)
        self.media_out.mkdir(mode=0o700)
        (self.f.app/"enable").unlink()
        self.options = []
        for key, root in (("app", self.f.app), ("store", self.store),
                          ("candidate-app", self.app_out), ("candidate-store", self.media_out)):
            if key.startswith("candidate-"):
                self.options += ["--"+key, str(root)]
            st = root.stat()
            self.options += ["--"+key+"-id", f"{st.st_dev}:{st.st_ino}"]
        self.install_again = install

    def prepare(self, ok=False, confirm="prepare-private-plaintext"):
        command = [sys.executable, "-IBS", str(self.command), "prepare-restore",
                   "--confirm", confirm, "--receipt-sha256", self.receipt,
                   *self.args, *self.approval, *self.options]
        got = subprocess.run(command, env={}, capture_output=True, timeout=10)
        self.assertEqual(got.returncode == 0, ok, (got.stdout, got.stderr))
        for value in (str(self.f.base).encode(), DATA, self.registration["owner"].encode(), b"private index"):
            self.assertNotIn(value, got.stdout+got.stderr)
        if ok:
            self.assertRegex(got.stdout, rb"^prepared-inactive-same-source [0-9a-f]{64}\n$")
        else:
            self.assertIn(b"inactive", got.stderr)

    def test_offline_candidates_no_activation_or_overwrite(self):
        self.prepare_fixture()
        def untouched():
            return [(p, p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size)
                    for root in (self.f.app, self.store, self.pair) for p in sorted(root.rglob("*"))]
        before = untouched()
        self.prepare(ok=True)
        for parent, role, origin in ((self.app_out, "app", self.f.app), (self.media_out, "store", self.store)):
            out = parent/("happy-"+role+".inactive")
            self.assertEqual(list(parent.iterdir()), [out])
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            names = set(os.listdir(origin))-{"state.json.lock"}
            marker = "state.json.identity-required"
            self.assertEqual(set(os.listdir(out)), {n if n == marker else n+".inactive" for n in names})
            for name in names:
                original = origin/name
                if name != marker:
                    self.assertFalse(os.path.lexists(out/name))
                child = out/(name if name == marker else name+".inactive")
                self.assertFalse(original.samefile(child))
                self.assertEqual(child.read_bytes(), original.read_bytes())
                self.assertEqual(child.stat().st_mode & 0o777, 0o600)
        candidate = self.app_out/"happy-app.inactive"
        retained = json.loads((candidate/(REG+".inactive")).read_bytes())
        self.assertEqual(retained["mediaRoot"], str(self.media))
        self.assertFalse((candidate/"enable").exists())
        self.assertFalse((candidate/"state.json.lock").exists())
        self.prepare()
        self.assertEqual(before, untouched())
        self.assertFalse((self.f.app/"enable").exists())

    def test_same_source_rejects_package_owned_candidate_paths_before_either_write(self):
        self.prepare_fixture()
        before = {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size)
                  for root in (self.f.app, self.store, self.pair) for p in root.iterdir()}
        for role, reserved in (("app", "@appdata"), ("store", "@appstore")):
            with self.subTest(role=role):
                # Model another volume with a private, empty package directory
                # and a matching explicit parent pin. Neither side may be staged.
                root = self.f.base/"volume9"/reserved/"Other"/"empty"
                root.mkdir(parents=True, mode=0o700)
                st = root.stat()
                option = self.options.index("--candidate-"+role)
                approved = self.options[:]
                self.options[option+1] = str(root)
                self.options[option+3] = f"{st.st_dev}:{st.st_ino}"
                self.prepare()
                self.options = approved
                for path in (root, self.app_out, self.media_out):
                    self.assertEqual(list(path.iterdir()), [])
        self.assertEqual(before, {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size)
                                  for root in (self.f.app, self.store, self.pair) for p in root.iterdir()})
        self.prepare(ok=True)

    def test_preparation_rejects_conflicts_before_either_write(self):
        self.prepare_fixture()
        self.prepare(confirm="private-plaintext")
        first = self.options[-1]
        self.options[-1] = "1:1"
        self.prepare()
        self.options[-1] = first
        unexpected = self.media_out/"existing"
        unexpected.write_bytes(b"must survive")
        self.prepare()
        self.assertEqual(unexpected.read_bytes(), b"must survive")
        unexpected.unlink()
        self.media_out.chmod(0o750)
        self.prepare()
        self.media_out.chmod(0o700)
        cold = self.pair/"app.tar"
        original = cold.read_bytes()
        cold.write_bytes(original[:-1]+b"!")
        self.prepare()
        cold.write_bytes(original)
        self.assertEqual(list(self.app_out.iterdir()), [])
        self.assertEqual(list(self.media_out.iterdir()), [])
        self.prepare(ok=True)

    def test_preparation_interrupted_second_publish_keeps_inactive_only(self):
        def inject(source):
            return source.replace("        publish(parent_fd, pending, final)",
                '        if role == "store":\n            (parent/final).mkdir()\n'
                '        publish(parent_fd, pending, final)')
        self.prepare_fixture(inject)
        self.prepare()
        self.assertTrue((self.app_out/"happy-app.inactive"/(REG+".inactive")).is_file())
        self.assertEqual(list((self.media_out/"happy-store.inactive").iterdir()), [])
        self.assertEqual((self.media_out/".happy-store.incomplete"/(BLOB+".inactive")).read_bytes(), DATA)
        self.assertEqual((self.store/BLOB).read_bytes(), DATA)
        self.assertFalse((self.f.app/"enable").exists())

    def test_preparation_requires_independent_devices(self):
        self.prepare_fixture(lambda s: s.replace("need(True)", "need(len(devices) == 5)"))
        self.prepare()
        self.assertEqual(list(self.app_out.iterdir()), [])
        self.assertEqual(list(self.media_out.iterdir()), [])

    def compare_v2(self, *, ok=False, args=None, env=None, mode="compare-v2"):
        got = subprocess.run([sys.executable, "-IBS", str(self.command), mode,
                              *(self.compare_args if args is None else args)],
                             env={} if env is None else env, capture_output=True, timeout=10)
        self.assertEqual(got.returncode == 0, ok, (got.stdout, got.stderr))
        self.assertEqual(got.stdout, ("matched-v2 "+self.pin+"\n").encode() if ok else b"")
        for token in (DATA, b"private index", str(self.f.base).encode(),
                      self.args[-1].encode(), self.registration["owner"].encode()):
            self.assertNotIn(token, got.stdout+got.stderr)

    def retired_stop(self, token="a"*32):
        # A synthetic monitor proof on real inodes. Let the actual stop
        # callback consume the interrupted response and retire it.
        app = self.f.app
        marker = app/("stopped-"+token)
        marker.mkdir(mode=0o700)
        command = "stop-"+token
        (marker/command).touch(mode=0o600)
        proof = marker/"reaped-v1"
        proof.touch(mode=0o600)
        hook = runpy.run_path(str(HERE/"lifecycle.py"))
        proof.write_bytes(hook["stop_record"](app, marker, command)[0])
        old = marker.stat()
        self.run_tool()
        self.assertFalse(self.pair.exists())
        self.assertEqual(self.f.invoke("stop"), 0)
        target = app/(".retained-"+marker.name)
        self.assertTrue(os.path.samestat(old, target.stat()))
        return target

    def test_backup_after_retried_stop_keeps_retired_proof_private(self):
        retired = (self.retired_stop(), self.retired_stop("f"*32))
        def evidence():
            return {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes())
                    for r in retired for p in r.iterdir()}
        before = evidence()
        (self.f.app/"enable").unlink()
        self.cold_fixture(keep_installed=True)
        self.compare_v2(ok=True)
        self.assertEqual(before, evidence())
        self.assertFalse((self.f.app/"enable").exists())
        for name in ("app.tar", "media.tar", "receipt.json"):
            raw = (self.pair/name).read_bytes()
            for token in (b"retained-stopped", b"reaped-v1", b"stop-"+b"a"*32):
                self.assertNotIn(token, raw)

    def test_retired_stop_requires_exact_identity_and_private_roster(self):
        retired = self.retired_stop()
        proof = retired/"reaped-v1"
        raw = proof.read_bytes()
        for extra in (retired/"extra", self.f.app/".retained-stopped-invalid", self.f.app/"active"):
            extra.mkdir(mode=0o700)
            self.run_tool()
            self.assertFalse(self.pair.exists())
            extra.rmdir()
        proof.write_bytes(b"not a proof")
        self.run_tool()
        proof.write_bytes(raw)
        proof.chmod(0o644)
        self.run_tool()
        proof.chmod(0o600)
        old = self.f.base/"old-proof"
        proof.rename(old)
        proof.symlink_to(old)
        self.run_tool()
        self.assertTrue(proof.is_symlink())
        proof.unlink()
        proof.write_bytes(raw)
        proof.chmod(0o600)
        self.run_tool()
        self.assertFalse(self.pair.exists())
        self.assertEqual(old.read_bytes(), raw)
        self.assertEqual(proof.read_bytes(), raw)

    def test_retired_stop_rechecked_before_publish(self):
        proof = self.retired_stop()/"reaped-v1"
        step = '\n        need(observe() == witness and snapshot() == initial)\n'
        self.assertEqual(self.fixture.count(step), 1)
        code = ('\n        proof = Path('+repr(str(proof))+')\n'
                '        proof.write_bytes(proof.read_bytes())\n')
        self.command.write_text(self.fixture.replace(step, code+step))
        self.run_tool()
        self.assertFalse(self.pair.exists())
        self.command.write_text(self.fixture)
        self.run_tool(ok=True)

    def test_v2_rehearsal_binds_live_ids_and_only_checks_empty_targets(self):
        self.cold_fixture(keep_installed=True)
        left, right = (self.f.base/n for n in ("empty-app", "empty-store"))
        for path in (left, right):
            path.mkdir(mode=0o700)

        def identity(path):
            st = path.stat()
            return f"{st.st_dev}:{st.st_ino}"

        opts = ["--app-id", identity(self.f.app), "--store-id", identity(self.store),
                "--candidate-app", str(left), "--candidate-app-id", identity(left)+":41",
                "--candidate-store", str(right), "--candidate-store-id", identity(right)+":52"]

        def check(extra=opts, ok=False):
            p = subprocess.run([sys.executable, "-IBS", str(self.command), "restore-preflight-v2",
                                *self.compare_args, *extra], env={}, capture_output=True, timeout=10)
            self.assertEqual(p.returncode, 0 if ok else 1, p.stderr)
            self.assertNotIn(str(self.f.base).encode(), p.stderr)
            expected = "matched-v2 no-restore-needed no-restore-authority "+self.pin+"\n"
            self.assertEqual(p.stdout, expected.encode() if ok else b"")

        # Real same-device destinations are not independent mounts.
        grant = self.f.app/"enable"
        saved = grant.rename(self.f.base/"saved-grant")
        check()
        saved.rename(grant)
        # Substitute only the mount/device geometry. All contents, locks,
        # identities, installed-tool pins and CLI parsing stay on the real paths.
        script = self.command.with_name("lifecycle.py")
        source = script.read_text().replace('check_media_mount(app, path)',
            'folder(path, {os.getuid()}, 0o700)').replace('require(len(devices) == 5)',
            'require(len(devices) == 1)').replace("mount = filesystem(fd)",
            'filesystem = lambda n: b"41" if os.fstat(n).st_ino == '+str(left.stat().st_ino)+' else b"52"\n'
            '            mount = filesystem(fd)')
        script.write_text(source)
        self.compare_args[self.compare_args.index("--lifecycle-sha256")+1] = sha(script.read_bytes())
        check()  # grant is still present
        grant.rename(saved)
        check(ok=True)
        for i in (1, 3, 7, 11):
            other = opts.copy()
            other[i] += "0"
            check(other)
        check(opts+["--confirm", "prepare-private-plaintext"])
        check(opts[:9]+[str(left)]+opts[10:])
        for path in (left, right):
            occupied = path/"present"
            occupied.mkdir()
            check()
            occupied.rmdir()
            outside = path.rename(path.with_suffix(".retained"))
            path.mkdir(mode=0o700)
            check()
            path.rmdir()
            outside.rename(path)
        for path in (self.f.app/"state.json", self.store/BLOB, self.pair/"media.tar"):
            prior = path.read_bytes()
            path.write_bytes(prior+b"x")
            check()
            path.write_bytes(prior)
        check(ok=True)
        self.assertFalse(list(left.iterdir()) or list(right.iterdir()) or grant.exists())

    def test_retained_v2_requires_original_roots_and_withdrawn_grant(self):
        self.cold_fixture(keep_installed=True)
        app = self.f.app
        def identity(path):
            st = path.stat()
            return f"{st.st_dev}:{st.st_ino}"

        args = [*self.compare_args, "--app-id", identity(app), "--store-id", identity(self.store),
                "--confirm", "check-original-roots-only"]

        def check(options=args, *, ok=False, env=None):
            result = subprocess.run([sys.executable, "-IBS", str(self.command), "check-retained-v2",
                                     *options], env=env or {}, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
            expected = f"retained-match-v2 no-launch-or-restore-authority {self.pin}\n"
            self.assertEqual(result.stdout, expected.encode() if ok else b"")
            for value in (DATA, str(self.f.base).encode(), self.registration["owner"].encode()):
                self.assertNotIn(value, result.stderr + result.stdout)

        self.compare_v2(ok=True)  # Matching bytes alone permit an existing grant.
        grant = app/"enable"
        original = grant.read_bytes()
        check()
        self.assertEqual(grant.read_bytes(), original)
        grant.rename(self.f.base/"withdrawn")
        before = {p: (p.stat().st_ino, p.stat().st_ctime_ns) for root in (app, self.store, self.dest)
                  for p in (root, *root.rglob("*"))}
        check(ok=True)
        check(args[:-2])
        check(args[:-1]+["prepare-private-plaintext"])
        check(args+["--candidate-app", str(app)])
        check(args+["--app-id", identity(app)])
        check(env={"SYNOPKG_PKGNAME":"Happy"})
        for flag in ("--app-id", "--store-id", "--registration-sha256", "--receipt-sha256"):
            changed = args.copy()
            changed[changed.index(flag)+1] = "0"*64
            check(changed)
        with (app/"state.json.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            check()
        self.assertEqual(before, {p: (p.stat().st_ino, p.stat().st_ctime_ns)
                                  for root in (app, self.store, self.dest) for p in (root, *root.rglob("*"))})
        # Byte-identical store at the same path cannot inherit the old approval.
        old = self.store.rename(self.media/"previous")
        shutil.copytree(old, self.store)
        check()
        self.assertFalse(grant.exists())

    def test_retained_v2_rejects_grant_returning_during_check(self):
        def inject(source):
            step = '\n        need(observe() == witness and snapshot() == initial)\n'
            self.assertEqual(source.count(step), 1)
            return source.replace(step, '\n        if not create:\n'
                                        '            (app.parent/"held-enable").rename(app/"enable")'+step)
        self.cold_fixture(transform=inject, keep_installed=True)
        app = self.f.app
        (app/"enable").rename(app.parent/"held-enable")
        opts = [*self.compare_args, "--confirm", "check-original-roots-only"]
        for flag, path in (("--app-id", app), ("--store-id", self.store)):
            opts.extend([flag, f"{path.stat().st_dev}:{path.stat().st_ino}"])
        self.compare_v2(args=opts, mode="check-retained-v2")
        self.assertTrue((app/"enable").exists())

    def test_compare_v2_held_live_pair_read_only(self):
        self.cold_fixture(keep_installed=True)
        def snapshot():
            return {p: (p.stat().st_ino, p.stat().st_size, p.stat().st_ctime_ns)
                    for root in (self.f.app, self.store, self.dest) for p in root.rglob("*")}
        before = snapshot()
        self.compare_v2(ok=True)
        self.compare_v2(mode="compare")
        self.compare_v2(env={"SYNOPKG_PKGNAME":"Happy"})
        self.compare_v2(args=self.compare_args+["--confirm", "private-plaintext"])
        for flag in ("--receipt-sha256", "--binary-sha256", "--registration-sha256",
                     "--parent-id", "--tool-sha256", "--lifecycle-sha256"):
            bad = self.compare_args.copy()
            bad[bad.index(flag)+1] = "0"*64
            self.compare_v2(args=bad)
        with (self.f.app/"state.json.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.compare_v2()
        self.assertEqual(before, snapshot())
        self.compare_v2(ok=True)

    def test_compare_v2_rejects_changed_live_or_cold_members(self):
        self.cold_fixture(keep_installed=True)
        for member in (self.f.app/"state.json", self.store/BLOB,
                       self.pair/"app.tar", self.pair/"media.tar", self.pair/"receipt.json"):
            with self.subTest(name=member.name):
                content = member.read_bytes()
                modified = content[:-1] + bytes([content[-1] ^ 1])
                member.write_bytes(modified)
                self.compare_v2()
                self.assertEqual(member.read_bytes(), modified)
                member.write_bytes(content)
        self.compare_v2(ok=True)

    def test_compare_v2_refuses_late_live_change(self):
        def inject(source):
            step = '\n        need(observe() == witness and snapshot() == initial)\n'
            self.assertEqual(source.count(step), 1)
            return source.replace(step, '\n        if v2 and not create:\n'
                                        '            (app/"state.json").write_bytes(b"later")'+step)
        self.cold_fixture(transform=inject, keep_installed=True)
        self.compare_v2()
        self.assertEqual((self.f.app/"state.json").read_bytes(), b"later")

    def test_compare_v2_refuses_pinned_v1_backup(self):
        install, source, _ = self.installed_fixture()
        approval = install(source)
        pin = self.run_tool(ok=True, env={}, extra=approval)
        self.compare_v2(args=[*self.args, *approval, "--receipt-sha256", pin])

    def upgrade_fixture(self):
        self.cold_fixture(keep_installed=True)
        (self.f.app/"enable").unlink()
        self.old = self.args[-3]
        self.fresh = self.f.worker.read_bytes()+b"\n# next package\n"
        self.next_pin = sha(self.fresh)

    def switch_package(self):
        installed = self.f.worker.parents[1]
        replacement = self.f.base/"replacement"
        shutil.copytree(installed, replacement)
        (replacement/"bin"/"happy").write_bytes(self.fresh)
        installed.rename(self.f.base/"previous")
        replacement.rename(installed)

    def continuity(self, seal=None, *, ok=False, extra=(), env=None):
        mode = "seal-upgrade-v2" if seal is None else "compare-upgrade-v2"
        args = self.compare_args.copy()
        if seal is not None:
            args[args.index("--binary-sha256")+1] = self.next_pin
            args += ["--upgrade-sha256", seal]
        args += ["--prior-binary-sha256", self.old, "--next-binary-sha256", self.next_pin]
        got = subprocess.run([sys.executable, "-IBS", str(self.command), mode, *args, *extra],
                             env={} if env is None else env, capture_output=True, timeout=10)
        if ok:
            self.assertEqual(got.returncode, 0, got.stderr)
            self.assertEqual(got.stderr, b"")
            if seal is None:
                self.assertRegex(got.stdout, rb"^sealed-upgrade-v2 [0-9a-f]{64}\n$")
                return got.stdout.split()[1].decode()
            self.assertEqual(got.stdout, ("unchanged-upgrade-v2 "+seal+"\n").encode())
        else:
            self.assertEqual(got.returncode, 1, got.stderr)
            self.assertEqual(got.stdout, b"")
            self.assertNotIn(b"Traceback", got.stderr)
            self.assertNotIn(str(self.f.base).encode(), got.stderr)
            for value in (self.old, self.next_pin, self.registration["owner"]):
                self.assertNotIn(value.encode(), got.stderr)

    def test_upgrade_preserves_stopped_pair_across_package_directory_switch(self):
        self.upgrade_fixture()
        def snapshot():
            return {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size)
                    for root in (self.f.app, self.store, self.dest) for p in (root, *root.rglob("*"))}
        before = snapshot()
        seal = self.continuity(ok=True)
        self.assertNotEqual(seal, self.pin)
        self.continuity(seal)
        self.switch_package()
        self.continuity()  # too late to seal a prior package
        self.compare_v2()
        self.continuity(seal, ok=True)
        self.assertEqual(before, snapshot())
        self.assertFalse((self.f.app/"enable").exists())

    def test_upgrade_binds_archive_and_both_live_directories(self):
        self.upgrade_fixture()
        seal = self.continuity(ok=True)
        self.switch_package()
        for root in (self.f.app, self.store):
            held = root.with_name("held")
            root.rename(held)
            shutil.copytree(held, root)
            self.continuity(seal)
            root.rename(root.with_name("other"))
            held.rename(root)
        self.continuity(seal, ok=True)
        archive = self.pair/"media.tar"
        archive.rename(self.dest/"original")
        shutil.copy2(self.dest/"original", archive)
        self.continuity(seal)
        self.assertEqual(archive.read_bytes(), (self.dest/"original").read_bytes())

    def test_upgrade_requires_original_context_and_unmodified_data(self):
        self.upgrade_fixture()
        self.continuity(extra=("--next-binary-sha256", self.next_pin))
        self.continuity(env=self.f.env)
        with (self.f.app/"state.json.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.continuity()
        new = self.next_pin
        self.next_pin = self.old
        self.continuity()
        self.next_pin = new
        seal = self.continuity(ok=True)
        self.switch_package()
        self.continuity("0"*64)
        self.continuity(seal, extra=("--upgrade-sha256", seal))
        self.continuity(seal, ok=True)
        for path in (self.f.app/"state.json", self.store/BLOB):
            raw = path.read_bytes()
            path.write_bytes(b"!" + raw[1:])
            self.continuity(seal)
            path.write_bytes(raw)
        grant = self.f.app/"enable"
        grant.write_text(new+"\n")
        grant.chmod(0o600)
        self.continuity(seal)
        self.assertEqual(grant.read_text(), new+"\n")

    def cold_fixture(self, transform=lambda s: s, *, keep_installed=False, legacy=False):
        install, source, _ = self.installed_fixture(transform(self.fixture))
        approval = install(source)
        result = subprocess.run([sys.executable, "-IBS", str(self.command), "create" if legacy else "create-v2",
                                 "--confirm", "private-plaintext", *self.args, *approval],
                                env={}, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, rb"^created [a-f0-9]{64}\n$" if legacy else rb"^created-v2 [a-f0-9]{64}\n$")
        self.pin = result.stdout.split()[1].decode()
        if keep_installed:
            self.compare_args = [*self.args, *approval, "--receipt-sha256", self.pin]
            return
        self.offline = self.f.base/"offline-copy.py"
        self.offline.write_bytes(self.command.read_bytes())
        self.offline.chmod(0o644)
        self.cold_args = [*self.args, *approval[:2], "--receipt-sha256", self.pin]
        self.f.worker.parents[1].rename(self.f.base/"absent-target")
        self.f.var.rename(self.f.base/"absent-var")
        self.media.rename(self.f.base/"absent-media")

    def cold(self, ok=False, args=None, env=None, *, legacy=False):
        version = "v1" if legacy else "v2"
        got = subprocess.run([sys.executable, "-IBS", str(self.offline), "verify-cold-"+version,
                              *(self.cold_args if args is None else args)],
                             env={} if env is None else env, capture_output=True, timeout=10)
        self.assertEqual(got.returncode == 0, ok, (got.stdout, got.stderr))
        if ok:
            self.assertEqual(got.stdout, f"cold-verified-{version} {self.pin}\n".encode())
        else:
            self.assertEqual(got.stdout, b"")
        for item in (DATA, BLOB.encode(), self.args[-1].encode(), self.args[-3].encode(),
                     self.registration["owner"].encode(), str(self.f.base).encode()):
            self.assertNotIn(item, got.stdout+got.stderr)

    def test_verify_v1_is_read_only_without_the_live_installation_or_candidate_disks(self):
        self.cold_fixture(legacy=True)
        def snapshot():
            return {p: (p.stat().st_ino, p.stat().st_mode, p.stat().st_ctime_ns,
                        sha(p.read_bytes()) if p.is_file() else None) for p in self.dest.rglob("*")}
        before = snapshot()
        self.cold(ok=True, legacy=True)
        self.cold()  # V2 cannot accept an original V1 receipt.
        self.cold(legacy=True, env={"SYNOPKG_PKGNAME": "Happy"})
        for flag in ("--tool-sha256", "--parent-id", "--binary-sha256",
                     "--registration-sha256", "--receipt-sha256"):
            with self.subTest(pin=flag):
                args = self.cold_args.copy()
                args[args.index(flag)+1] = "0"*64
                self.cold(legacy=True, args=args)
        for flags in (["--confirm", "prepare-inactive-cold-v1"], ["--candidate-app", str(self.f.base/"new")],
                      ["--journal-dir", str(self.f.base/"new")], ["--lifecycle-sha256", "1"*64]):
            self.cold(legacy=True, args=[*self.cold_args, *flags])
        self.assertEqual(before, snapshot())
        for path in (self.f.base/"new", self.f.worker.parents[1], self.f.var, self.media):
            self.assertFalse(os.path.lexists(path))
        for name in ("app.tar", "media.tar", "receipt.json"):
            with self.subTest(file=name):
                p = self.pair/name
                raw = p.read_bytes()
                p.write_bytes(raw[:-1]+b"x")
                self.cold(legacy=True)
                p.write_bytes(raw)
        self.cold(ok=True, legacy=True)

    def test_verify_v1_never_accepts_a_v2_pair(self):
        self.cold_fixture()
        self.cold(ok=True)
        self.cold(legacy=True)

    def test_cold_pair_with_no_installed_service_or_live_disks(self):
        self.cold_fixture()
        def snapshot():
            return {p: (p.stat().st_ino, p.stat().st_size, p.stat().st_ctime_ns)
                    for p in self.dest.rglob("*")}
        before = snapshot()
        rec = json.loads((self.pair/"receipt.json").read_bytes())
        self.assertEqual(rec["members"]["media"][BLOB],
                         {"size":len(DATA), "sha256":sha(DATA), "mode":0o600})
        self.cold(ok=True)
        for flag in ("--binary-sha256", "--registration-sha256", "--receipt-sha256",
                     "--tool-sha256", "--parent-id"):
            bad = self.cold_args.copy()
            bad[bad.index(flag)+1] = "0"*64
            self.cold(args=bad)
        self.cold(args=self.cold_args+["--confirm","private-plaintext"])
        self.cold(env={"SYNOPKG_PKGNAME":"Happy"})
        self.assertEqual(before, snapshot())
        for name in ("app.tar", "media.tar", "receipt.json"):
            entry = self.pair/name
            raw = entry.read_bytes()
            entry.write_bytes(raw[:-1]+b"!")
            self.cold()
            entry.write_bytes(raw)
            entry.chmod(0o640)
            self.cold()
            entry.chmod(0o600)
        self.cold(ok=True)

    def test_cold_refuses_noncanonical_and_inconsistent_objects_even_if_repinned(self):
        self.cold_fixture()
        path = self.pair/"receipt.json"
        original = path.read_bytes()

        def reject(item):
            raw = json.dumps(item, sort_keys=True, separators=(",", ":")).encode()+b"\n"
            path.write_bytes(raw)
            self.cold(args=self.cold_args[:-1]+[sha(raw)])

        for field, value in (("size", True), ("size", 3), ("sha256", "f"*64), ("mode", 0o640)):
            record = json.loads(original)
            record["members"]["media"][BLOB][field] = value
            reject(record)
        record = json.loads(original)
        record["members"]["app"]["../state.json"] = record["members"]["app"].pop("state.json")
        reject(record)
        record = json.loads(original)
        record["format"] = "happy-dsm-stopped-pair-v1"
        reject(record)
        media = self.pair/"media.tar"
        raw = media.read_bytes()
        for changed in (raw.replace(DATA, b"x"*len(DATA)), raw+b"\x00", raw.replace(BLOB.encode(), b"z"*len(BLOB))):
            media.write_bytes(changed)
            record = json.loads(original)
            record["archives"]["media"] = sha(changed)
            reject(record)
        path.write_bytes(original)
        media.write_bytes(raw)
        self.cold(ok=True)

    def cold_destinations(self, transform=lambda s: s, simulated=True, *, legacy=False):
        def fixture(text):
            if simulated:
                text = text.replace("need(len(devices) == 3)", "need(True)")
            return transform(text)
        self.cold_fixture(fixture, legacy=legacy)
        self.targets = [self.f.base/"offline-app", self.f.base/"offline-store"]
        self.target_args = []
        for role, root in zip(("app", "store"), self.targets):
            root.mkdir(mode=0o700)
            st = root.stat()
            self.target_args += ["--candidate-"+role, str(root), "--candidate-"+role+"-id",
                                 f"{st.st_dev}:{st.st_ino}"]

    def cold_v1(self, ok=False, *, args=None, env=None, confirm="prepare-inactive-cold-v1"):
        result = subprocess.run([sys.executable, "-IBS", str(self.offline), "prepare-cold-v1",
                                 *(self.cold_args if args is None else args), *self.target_args,
                                 "--confirm", confirm], env={} if env is None else env,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        self.assertEqual(result.stdout, b"prepared-inactive-cold-v1\n" if ok else b"")
        for item in (DATA, BLOB.encode(), self.registration["owner"].encode(), str(self.f.base).encode()):
            self.assertNotIn(item, result.stdout+result.stderr)

    def test_cold_v1_retrieves_original_pinned_pair_without_live_sources(self):
        self.cold_destinations(legacy=True)
        def original():
            return {p:(p.stat().st_ino, p.stat().st_ctime_ns, sha(p.read_bytes()))
                    for p in self.pair.iterdir()}
        before = original()
        self.cold()  # The original V1 receipt is never a V2 receipt.
        self.cold_v1(ok=True)
        app = self.targets[0]/"happy-app.inactive"
        store = self.targets[1]/"happy-store.inactive"
        self.assertEqual((store/(BLOB+".inactive")).read_bytes(), DATA)
        self.assertEqual((store/"index.json.inactive").read_bytes(), b"private index")
        self.assertEqual((app/"state.json.inactive").read_bytes(), b"{}")
        self.assertEqual((app/"state.json.identity-required").read_bytes(), b"happy-identity-required-v1\n")
        self.assertEqual(json.loads((app/(REG+".inactive")).read_bytes()), self.registration)
        for root in (app, store):
            for p in root.iterdir():
                self.assertTrue(p.name.endswith(".inactive") or p.name == "state.json.identity-required")
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.cold_v1()
        self.assertEqual(before, original())
        for path in (self.f.worker.parents[1], self.f.var, self.media):
            self.assertFalse(os.path.lexists(path))

    def test_cold_v1_refuses_bad_approvals_and_occupied_output_before_either_write(self):
        self.cold_destinations(legacy=True)
        for flag in ("--binary-sha256", "--registration-sha256", "--receipt-sha256",
                     "--tool-sha256", "--parent-id"):
            bad = self.cold_args.copy()
            bad[bad.index(flag)+1] = "0"*64
            self.cold_v1(args=bad)
        self.cold_v1(confirm="prepare-inactive-cold-v2")
        self.cold_v1(env={"SYNOPKG_PKGNAME":"Happy"})
        self.cold_v1(args=self.cold_args+["--journal-dir",str(self.dest)])
        occupied = self.targets[1]/"mine"
        occupied.write_bytes(b"untouched")
        self.cold_v1()
        self.assertEqual(occupied.read_bytes(), b"untouched")
        self.assertFalse(list(self.targets[0].iterdir()))
        self.assertEqual(list(self.targets[1].iterdir()), [occupied])

    def test_cold_v1_constrains_even_repinned_noncanonical_archives(self):
        self.cold_destinations(legacy=True)
        receipt = self.pair/"receipt.json"
        old = receipt.read_bytes()
        for role in ("app", "media"):
            path = self.pair/(role+".tar")
            raw = path.read_bytes()
            path.write_bytes(raw[:-1]+b"x")
            self.cold_v1()
            for data in (raw+b"\0", raw[:-512], raw[:156]+b"2"+raw[157:], b"../"+raw[3:],
                         raw[:124]+b"77777777777"+raw[135:], raw[:1024]+raw):
                path.write_bytes(data)
                doc = json.loads(old)
                doc["archives"][role] = sha(data)
                altered = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()+b"\n"
                receipt.write_bytes(altered)
                self.cold_v1(args=self.cold_args[:-1]+[sha(altered)])
            receipt.write_bytes(old)
            path.write_bytes(raw)
        self.assertFalse(any(list(p.iterdir()) for p in self.targets))

    def test_cold_v1_rejects_v2(self):
        self.cold_destinations()
        self.cold_v1()
        self.assertFalse(any(list(p.iterdir()) for p in self.targets))

    def test_cold_v1_requires_separate_devices(self):
        self.cold_destinations(legacy=True, simulated=False)
        self.cold_v1()
        self.assertFalse(any(list(p.iterdir()) for p in self.targets))

    def test_cold_v1_replacement_before_copy_leaves_both_destinations_empty(self):
        def inject(text):
            point = '        if candidates is None:\n            return sha(raw)'
            self.assertEqual(text.count(point), 1)
            return text.replace(point,
                '        other = output.parent/"replacement"\n'
                '        other.write_bytes((output/"media.tar").read_bytes())\n'
                '        other.replace(output/"media.tar")\n'+point)
        self.cold_destinations(inject, legacy=True)
        self.cold_v1()
        self.assertFalse(any(list(p.iterdir()) for p in self.targets))

    def test_cold_v1_late_failure_keeps_both_inactive_and_never_overwrites(self):
        def inject(text):
            point = '        publish(parent_fd, pending, final)'
            self.assertEqual(text.count(point), 1)
            return text.replace(point,
                '        if role == "store":\n            (parent/final).mkdir()\n'+point)
        self.cold_destinations(inject, legacy=True)
        self.cold_v1()
        self.assertTrue((self.targets[0]/"happy-app.inactive"/(REG+".inactive")).is_file())
        self.assertFalse((self.targets[0]/"happy-app.inactive"/REG).exists())
        self.assertFalse(list((self.targets[1]/"happy-store.inactive").iterdir()))
        self.assertEqual((self.targets[1]/".happy-store.incomplete"/(BLOB+".inactive")).read_bytes(), DATA)

    def cold_prepare(self, ok=False, confirm="prepare-inactive-cold-v2", targets=None):
        got = subprocess.run([sys.executable, "-IBS", str(self.offline), "prepare-cold-v2",
                              *self.cold_args, *(self.target_args if targets is None else targets),
                              "--confirm", confirm], env={}, capture_output=True, timeout=10)
        self.assertEqual(got.returncode == 0, ok, (got.stdout, got.stderr))
        if ok:
            self.assertRegex(got.stdout, rb"^prepared-inactive-cold-v2 [a-f0-9]{64}\n$")
        else:
            self.assertEqual(got.stdout, b"")
            self.assertIn(b"inactive", got.stderr)
        for item in (DATA, BLOB.encode(), self.registration["owner"].encode(), str(self.f.base).encode()):
            self.assertNotIn(item, got.stdout+got.stderr)

    def test_offline_preparation_after_both_sources_and_installation_are_gone(self):
        self.cold_destinations()
        def original():
            return {p:(p.stat().st_ino,p.stat().st_ctime_ns,p.stat().st_size)
                    for p in self.dest.rglob("*")}
        before = original()
        self.cold_prepare(ok=True)
        app = self.targets[0]/"happy-app.inactive"
        store = self.targets[1]/"happy-store.inactive"
        self.assertEqual((store/(BLOB+".inactive")).read_bytes(), DATA)
        self.assertEqual((app/"state.json.inactive").read_bytes(), b"{}")
        self.assertEqual((app/"state.json.identity-required").read_bytes(), b"happy-identity-required-v1\n")
        self.assertEqual(json.loads((app/(REG+".inactive")).read_bytes()), self.registration)
        for root, names in ((app, ("enable", "state.json.lock", "state.json", REG)), (store, ("index.json", BLOB))):
            for name in names:
                self.assertFalse(os.path.lexists(root/name))
            for path in root.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.cold_prepare()
        self.cold(ok=True)
        self.assertEqual(before, original())
        for path in (self.f.worker.parents[1], self.f.var, self.media):
            self.assertFalse(os.path.lexists(path))

    def check_inactive_bytes(self, ok=False, *, targets=None, pins=None, layout=None):
        def snapshot():
            return {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size)
                    for root in (self.dest, *self.targets) for p in (root, *root.rglob("*"))}
        before = snapshot()
        result = subprocess.run([sys.executable, "-IBS", str(self.offline), "verify-cold-v2",
                                 *(self.cold_args if pins is None else pins),
                                 *(self.target_args if targets is None else targets)],
                                env={}, capture_output=True, timeout=10)
        self.assertEqual(snapshot(), before)
        self.assertEqual(result.returncode, 0 if ok else 1, (result.stdout, result.stderr))
        expected = ("incomplete-v2-bytes-only "+layout+"\n").encode() if layout else b"inactive-v2-bytes-only\n"
        self.assertEqual(result.stdout, expected if ok else b"")
        for secret in (DATA, BLOB.encode(), self.registration["owner"].encode(), str(self.f.base).encode()):
            self.assertNotIn(secret, result.stdout+result.stderr)

    def interrupted_without_journal(self, role, after_read=""):
        point = "        publish(parent_fd, pending, final)\n"
        def fault(text):
            self.assertEqual(text.count(point), 1)
            self.assertEqual(text.count("    verify(True)\n"), 1)
            return text.replace(point, f"        if role == {role!r}: os._exit(81)\n"+point).replace(
                "    verify(True)\n", "    verify(True)\n"+after_read)
        self.cold_destinations(transform=fault)
        p = subprocess.run([sys.executable, "-IBS", str(self.offline), "prepare-cold-v2",
                            *self.cold_args, *self.target_args, "--confirm", "prepare-inactive-cold-v2"],
                           env={}, capture_output=True, timeout=10)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (81, b"", b""))
        self.children = [next(parent.iterdir()) for parent in self.targets]
        return ["--inspect-incomplete", "both-staged" if role == "app" else "app-renamed",
                *(f"{p.stat().st_dev}:{p.stat().st_ino}" for p in self.children)]

    def test_incomplete_bytes_both_layouts_never_resume(self):
        for role in ("app", "store"):
            with self.subTest(role=role):
                case = Pair()
                case.setUp()
                self.addCleanup(case.doCleanups)
                flags = case.interrupted_without_journal(role)
                case.check_inactive_bytes()
                case.check_inactive_bytes(layout=flags[1], targets=case.target_args+flags, ok=True)
                case.check_inactive_bytes(layout=flags[1], targets=case.target_args+flags, ok=True)
                case.check_inactive_bytes(targets=case.target_args+flags+flags)
                other = "app-renamed" if role == "app" else "both-staged"
                case.check_inactive_bytes(targets=case.target_args+[flags[0], other, *flags[2:]])
                case.check_inactive_bytes(targets=case.target_args+flags[:2]+flags[2:][::-1])
                case.check_inactive_bytes(targets=case.target_args+flags, pins=case.cold_args[:-1]+["0"*64])
                case.check_inactive_bytes(targets=case.target_args+flags+["--confirm", "prepare-inactive-cold-v2"])
                case.cold_prepare(targets=case.target_args+flags)
                case.check_inactive_bytes(layout=flags[1], targets=case.target_args+flags, ok=True)
                self.assertFalse(case.media.exists() or case.f.var.exists())

    def test_incomplete_bytes_missing_member_or_replaced_child(self):
        flags = self.interrupted_without_journal("store")
        inputs = self.target_args+flags
        self.check_inactive_bytes(ok=True, layout=flags[1], targets=inputs)
        store = self.children[1]
        blob = store/(BLOB+".inactive")
        saved = blob.rename(self.f.base/"saved-blob")
        self.check_inactive_bytes(targets=inputs)
        saved.rename(blob)
        extra = store.parent/"happy-store.inactive"
        extra.mkdir(mode=0o700)
        self.check_inactive_bytes(targets=inputs)
        extra.rmdir()
        moved = store.rename(self.f.base/"saved-store")
        shutil.copytree(moved, store)
        self.check_inactive_bytes(targets=inputs)
        self.assertEqual(blob.read_bytes(), DATA)

    def test_incomplete_bytes_refuse_late_name_change(self):
        flags = self.interrupted_without_journal("store",
            "    if byte_ids:\n"
            "        (parents['store'][0]/staged['store'][0]).rename(parents['store'][0]/'other')\n")
        p = subprocess.run([sys.executable, "-IBS", str(self.offline), "verify-cold-v2",
                            *self.cold_args, *self.target_args, *flags], env={}, capture_output=True, timeout=10)
        self.assertEqual((p.returncode, p.stdout), (1, b""))
        self.assertFalse(self.children[1].exists())
        self.assertEqual((self.targets[1]/"other"/(BLOB+".inactive")).read_bytes(), DATA)

    def test_incomplete_bytes_refuse_late_same_content_exchange(self):
        replacement = self.f.base/"replacement"
        replacement.write_bytes(DATA)
        replacement.chmod(0o600)
        flags = self.interrupted_without_journal("app",
            "    if byte_ids:\n"
            f"        os.replace({str(replacement)!r}, {BLOB+'.inactive'!r}, dst_dir_fd=staged['store'][1])\n")
        p = subprocess.run([sys.executable, "-IBS", str(self.offline), "verify-cold-v2",
                            *self.cold_args, *self.target_args, *flags], env={}, capture_output=True, timeout=10)
        self.assertFalse(replacement.exists())
        self.assertEqual((p.returncode, p.stdout), (1, b""))
        self.assertEqual((self.children[1]/(BLOB+".inactive")).read_bytes(), DATA)

    def test_cold_bytes_only_without_journal_or_executable(self):
        def fixture(s):
            return s.replace("def main():", """def main():
    if sys.argv[1] == "verify-cold-v2":
        def unexpected(*args, **kwargs): raise AssertionError("write or product call")
        globals().update(materialize=unexpected, publish=unexpected, catalog=unexpected,
                         verify_inactive_catalog=unexpected)
        os.mkdir = os.fsync = unexpected""")
        self.cold_destinations(transform=fixture)
        self.check_inactive_bytes()
        self.cold_prepare(ok=True)
        self.cold(ok=True)
        self.check_inactive_bytes(ok=True)
        self.check_inactive_bytes(ok=True)
        self.cold_prepare()
        for path in (self.f.worker.parents[1], self.f.var, self.media):
            self.assertFalse(os.path.lexists(path))

    def test_cold_bytes_only_binds_source_and_both_independent_targets(self):
        self.cold_destinations()
        self.cold_prepare(ok=True)
        self.check_inactive_bytes(ok=True)
        for i in range(0, 8, 2):
            self.check_inactive_bytes(targets=self.target_args[:i]+self.target_args[i+2:])
        for i in (3, 7):
            args = self.target_args.copy()
            args[i] = "0:0"
            self.check_inactive_bytes(targets=args)
        args = self.target_args.copy()
        args[1], args[5], args[3], args[7] = args[5], args[1], args[7], args[3]
        self.check_inactive_bytes(targets=args)
        self.check_inactive_bytes(targets=self.target_args+["--confirm", "prepare-inactive-cold-v2"])
        self.check_inactive_bytes(pins=self.cold_args[:-1]+["a"*64])
        (self.pair/"app.tar").unlink()
        self.check_inactive_bytes()

    def test_cold_bytes_only_rechecks_both_contents_and_final_names(self):
        self.cold_destinations()
        self.cold_prepare(ok=True)
        self.check_inactive_bytes(ok=True)
        for root, leaf in ((self.targets[0]/"happy-app.inactive", "state.json.inactive"),
                           (self.targets[1]/"happy-store.inactive", BLOB+".inactive")):
            member = root/leaf
            data = member.read_bytes()
            member.write_bytes(b"X"*len(data))
            self.check_inactive_bytes()
            member.write_bytes(data)
            partial = root.with_name(".partial")
            root.rename(partial)
            self.check_inactive_bytes()
            partial.rename(root)
            self.check_inactive_bytes(ok=True)

    def test_cold_prepare_rejects_bad_inputs_before_any_output(self):
        self.cold_destinations()
        self.cold_prepare(confirm="private-plaintext")
        self.cold_prepare(targets=self.target_args[:-2])
        self.cold_prepare(targets=self.target_args[:-1]+["1:2"])
        self.cold_prepare(targets=self.target_args+self.target_args[:2])
        old_mount = self.media
        old_mount.mkdir(mode=0o700)
        st = old_mount.stat()
        self.cold_prepare(targets=self.target_args[:5]+[str(old_mount), self.target_args[6], f"{st.st_dev}:{st.st_ino}"])
        self.assertEqual(list(old_mount.iterdir()), [])
        old_mount.rmdir()
        conflict = self.targets[1]/"foreign"
        conflict.write_bytes(b"original")
        self.cold_prepare()
        self.assertEqual(conflict.read_bytes(), b"original")
        conflict.unlink()
        self.targets[1].chmod(0o750)
        self.cold_prepare()
        self.targets[1].chmod(0o700)
        path = self.pair/"media.tar"
        raw = path.read_bytes()
        path.write_bytes(raw[:-1]+b"!")
        self.cold_prepare()
        path.write_bytes(raw)
        for target in self.targets:
            self.assertEqual(list(target.iterdir()), [])
        self.cold_prepare(ok=True)

    def test_cold_prepare_rejects_shared_device(self):
        self.cold_destinations(simulated=False)
        self.cold_prepare()
        for target in self.targets:
            self.assertEqual(list(target.iterdir()), [])

    def test_cold_prepare_keeps_interrupted_work_inert(self):
        def inject(source):
            return source.replace("        publish(parent_fd, pending, final)",
                '        if role == "store":\n            (parent/final).mkdir()\n'
                '        publish(parent_fd, pending, final)')
        self.cold_destinations(inject)
        self.cold_prepare()
        self.assertFalse((self.targets[0]/"happy-app.inactive"/REG).exists())
        self.assertTrue((self.targets[0]/"happy-app.inactive"/(REG+".inactive")).is_file())
        self.assertEqual(list((self.targets[1]/"happy-store.inactive").iterdir()), [])
        self.assertEqual((self.targets[1]/".happy-store.incomplete"/(BLOB+".inactive")).read_bytes(), DATA)

    def journal_fixture(self, inject=lambda s: s):
        self.break_at = self.f.base/"interrupt"
        def fault(source):
            source = source.replace("def main():", "def main():\n"
                "    import sys\n"
                "    if 'inspect-inactive-v2' in sys.argv:\n"
                "        def refuse_sync(*args): raise AssertionError('inspection attempted sync')\n"
                "        os.fsync = refuse_sync\n", 1)
            marker = "        publish(log_fd, pending, name)\n"
            self.assertEqual(source.count(marker), 1)
            source = source.replace(marker,
                f"        breaker = Path({str(self.break_at)!r})\n"
                f"        if breaker.exists() and breaker.read_text() == 'checkpoint': os._exit(78)\n" + marker)
            return source.replace("        publish(parent_fd, pending, final)",
                f"        publish(parent_fd, pending, final)\n"
                f"        flag = Path({str(self.break_at)!r})\n"
                f"        if flag.exists() and flag.read_text() == role:\n"
                f"            os._exit(79)")
        # Fault injection and temporary paths must fit the same 64 KiB tool
        # limit as the unmodified published script. Omit comment lines only.
        self.assertLessEqual(COMMAND.stat().st_size, 65536)
        def instrument(source):
            return "".join(line for line in inject(fault(source)).splitlines(keepends=True)
                           if not line.lstrip().startswith("# "))
        self.cold_destinations(instrument)
        self.journal = self.f.base/"journal"
        self.journal.mkdir(mode=0o700)
        st = self.journal.stat()
        self.journal_args = ["--journal-dir", str(self.journal), "--journal-id", f"{st.st_dev}:{st.st_ino}"]

    def journal_call(self, ticket=None, code=0, options=None):
        mode = "stage-cold-v2" if ticket is None else "finish-inactive-v2"
        confirmation = "stage-private-plaintext" if ticket is None else "finish-inactive-only"
        pins = [] if ticket is None else ["--journal-sha256", ticket]
        p = subprocess.run([sys.executable, "-IBS", str(self.offline), mode,
                            *self.cold_args, *self.target_args, *(self.journal_args if options is None else options),
                            "--confirm", confirmation, *pins], env={}, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, code, (p.stdout,p.stderr))
        for item in (DATA, BLOB.encode(), self.registration["owner"].encode(), str(self.f.base).encode()):
            self.assertNotIn(item, p.stdout+p.stderr)
        if not code:
            label = b"staged-inactive-v2" if ticket is None else b"prepared-inactive-cold-v2"
            self.assertRegex(p.stdout, b"^"+label+rb" [a-f0-9]{64}\n$")
            return p.stdout.split()[1].decode()
        self.assertEqual(p.stdout, b"")

    def interrupted_final(self, after_sync=False):
        def fault(source):
            start, point, rest = source.partition("def publish(parent, pending, name):")
            self.assertTrue(point)
            sync = "    os.fsync(parent)\n"
            stop = "    if name == 'inactive-v2.json': os._exit(74)\n"
            return start+point+rest.replace(sync, sync+stop if after_sync else stop+sync, 1)
        self.journal_fixture(fault)
        cmd = [sys.executable, "-IBS", str(self.offline), "stage-cold-v2",
               *self.cold_args, *self.target_args, *self.journal_args, "--confirm",
               "stage-private-plaintext", "--emit-final-review"]
        p = subprocess.run(cmd, env={}, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, 74, p.stderr)
        self.assertEqual(p.stdout, b"")
        self.assertRegex(p.stderr, rb"^pending-review-v1 [0-9]+:[0-9]+ [a-f0-9]{64}\nfinal-review-v1 [a-f0-9]{64}\n$")
        _, identity, old, _, token = p.stderr.decode().split()
        final = self.journal/"inactive-v2.json"
        self.assertEqual(list(self.journal.iterdir()), [final])
        self.assertNotIn(token, (old, sha(final.read_bytes())))
        args = ["--confirm", "publish-checkpoint-only", "--final-review-sha256", token]
        self.checkpoint_call([*args[:2], "--pending-id", identity, "--pending-review-sha256", old])
        self.checkpoint_call([*args[:-1], old])
        self.checkpoint_call([*args[:-1], sha(final.read_bytes())])
        self.checkpoint_call([*args, *args[2:]])
        self.checkpoint_call([*args, "--pending-id", identity, "--pending-review-sha256", old])
        return final, args

    def test_lost_final_checkpoint_sync_recovers_only_original_staged_pair(self):
        final, args = self.interrupted_final()
        before = final.lstat()
        ticket = self.checkpoint_call(args, ok=True)
        self.assertEqual(ticket, sha(final.read_bytes()))
        self.assertTrue(os.path.samestat(before, final.lstat()))
        self.assertEqual(before.st_ctime_ns, final.lstat().st_ctime_ns)
        self.inspect_journal(ticket, "both-staged")
        self.journal_call(ticket)
        self.checkpoint_call(args)
        self.return_inactive(ticket)
        self.inspect_journal(ticket, "both-staged")
        self.checkpoint_call(args)

    def test_lost_final_checkpoint_reply_rejects_replacement(self):
        final, args = self.interrupted_final(after_sync=True)
        raw = final.read_bytes()
        self.assertEqual(self.checkpoint_call(args, ok=True), sha(raw))
        original = final.rename(self.f.base/"saved-checkpoint")
        final.write_bytes(raw)
        final.chmod(0o600)
        self.checkpoint_call(args)
        self.assertEqual(original.read_bytes(), raw)
        self.assertEqual(final.read_bytes(), raw)

    def test_lost_final_checkpoint_rechecks_source(self):
        final, args = self.interrupted_final()
        with (self.pair/"app.tar").open("ab") as stream:
            stream.write(b"x")
        self.checkpoint_call(args)
        self.assertTrue(final.is_file())

    def test_lost_final_checkpoint_rechecks_candidate(self):
        final, args = self.interrupted_final()
        blob = self.targets[1]/".happy-store.incomplete"/(BLOB+".inactive")
        saved = blob.rename(self.f.base/"saved-blob")
        blob.write_bytes(saved.read_bytes())
        blob.chmod(0o600)
        self.checkpoint_call(args)
        self.assertTrue(final.is_file())

    def pending_journal(self, inject=lambda s: s):
        self.journal_fixture(inject)
        self.break_at.write_text("checkpoint")
        cmd = [sys.executable, "-IBS", str(self.offline), "stage-cold-v2",
               *self.cold_args, *self.target_args, *self.journal_args, "--confirm",
               "stage-private-plaintext", "--emit-pending-review"]
        p = subprocess.run(cmd, env={}, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, 78, p.stderr)
        self.assertEqual(p.stdout, b"")
        self.assertRegex(p.stderr, rb"^pending-review-v1 [0-9]+:[0-9]+ [a-f0-9]{64}\n$")
        _, identity, review = p.stderr.decode().split()
        pending = self.journal/".inactive-v2.pending"
        st = pending.lstat()
        self.assertEqual(identity, f"{st.st_dev}:{st.st_ino}")
        self.assertNotEqual(review, sha(pending.read_bytes()))
        self.assertEqual(list(self.journal.iterdir()), [pending])
        return pending, ["--confirm", "publish-checkpoint-only", "--pending-id", identity,
                         "--pending-review-sha256", review]

    def checkpoint_call(self, options, ok=False):
        def snapshot():
            return {p: (p.lstat().st_ino, p.lstat().st_ctime_ns, p.lstat().st_size)
                    for root in (*self.targets, self.pair) for p in (root, *root.rglob("*"))}
        before = snapshot()
        p = subprocess.run([sys.executable, "-IBS", str(self.offline), "finish-staged-checkpoint-v2",
                            *self.cold_args, *self.target_args, *self.journal_args, *options],
                           env={}, capture_output=True, timeout=10)
        self.assertEqual(snapshot(), before)
        self.assertEqual(p.returncode, 0 if ok else 1, p.stderr)
        for item in (DATA, BLOB.encode(), self.registration["owner"].encode(), str(self.f.base).encode()):
            self.assertNotIn(item, p.stdout+p.stderr)
        if ok:
            self.assertRegex(p.stdout, rb"^staged-inactive-v2 [a-f0-9]{64}\n$")
            return p.stdout.split()[1].decode()
        self.assertEqual(p.stdout, b"")
        self.assertNotIn(b"final-review-v1", p.stderr)

    def test_pending_publish_lost_reply_with_reviewed_final_retry(self):
        def interrupt(source):
            identity = "    actor = pwd.getpwuid(os.getuid())"
            wrong = f"\n    if Path({str(self.break_at)!r}).read_text() == 'wrong-user': os.getuid = lambda: 0"
            self.assertIn(identity, source)
            source = source.replace(identity, identity + wrong, 1)
            sync = "    os.fsync(parent)\n"
            self.assertEqual(source.count(sync), 1)
            return source.replace(sync, "    if name == 'inactive-v2.json': os._exit(74)\n"+sync)

        pending, args = self.pending_journal(interrupt)
        before = pending.lstat()
        reviewed = [*args, "--emit-final-review"]
        self.break_at.write_text("wrong-user")
        self.checkpoint_call(reviewed)
        self.break_at.write_text("publish")
        self.checkpoint_call([*reviewed, "--emit-final-review"])
        self.checkpoint_call([*reviewed, "--emit-pending-review"])
        self.checkpoint_call([*args[:-1], "0"*64, "--emit-final-review"])
        self.checkpoint_call([*args[:2], "--emit-final-review"])
        self.assertTrue(os.path.samestat(pending.lstat(), before))
        p = subprocess.run([sys.executable, "-IBS", str(self.offline), "finish-staged-checkpoint-v2",
                            *self.cold_args, *self.target_args, *self.journal_args, *reviewed],
                           env={}, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, 74, p.stderr)
        self.assertEqual(p.stdout, b"")
        self.assertRegex(p.stderr, rb"^final-review-v1 [a-f0-9]{64}\n$")
        token = p.stderr.decode().split()[1]
        final = self.journal/"inactive-v2.json"
        self.assertTrue(os.path.samestat(final.lstat(), before))
        self.assertNotIn(token, (args[-1], sha(final.read_bytes())))
        options = [*args[:2], "--final-review-sha256", token]
        self.checkpoint_call(args)
        self.checkpoint_call([*options, "--emit-final-review"])
        self.checkpoint_call([*options[:-1], args[-1]])
        self.journal_call(token, code=1)
        stamp = final.lstat().st_ctime_ns
        ticket = self.checkpoint_call(options, ok=True)
        self.assertEqual(ticket, sha(final.read_bytes()))
        self.assertEqual(final.lstat().st_ctime_ns, stamp)
        self.inspect_journal(ticket, "both-staged")

    def test_pending_checkpoint_only_then_independent_finish(self):
        pending, args = self.pending_journal()
        before = pending.lstat()
        raw = pending.read_bytes()
        self.journal_call(args[-1], code=1)
        self.checkpoint_call(args[:-2])
        self.checkpoint_call([*args[:-1], sha(raw)])
        self.checkpoint_call([*args, "--emit-pending-review"])
        self.checkpoint_call([*args[:3], "1:1", *args[4:]])
        self.checkpoint_call(["--confirm", "finish-inactive-only", *args[2:]])
        self.checkpoint_call([*args, "--pending-id", args[3]])
        self.assertEqual(pending.read_bytes(), raw)
        ticket = self.checkpoint_call(args, ok=True)
        final = self.journal/"inactive-v2.json"
        self.assertEqual(list(self.journal.iterdir()), [final])
        self.assertTrue(os.path.samestat(before, final.lstat()))
        self.assertEqual(ticket, sha(raw))
        self.checkpoint_call(args)
        self.inspect_journal(ticket, "both-staged")
        self.journal_call(ticket)
        self.inspect_journal(ticket, "both-renamed")

    def test_pending_checkpoint_rejects_existing_name_truncation_and_replacement(self):
        pending, args = self.pending_journal()
        raw = pending.read_bytes()
        st = pending.lstat()
        final = self.journal/"inactive-v2.json"
        final.write_bytes(b"other")
        self.checkpoint_call(args)
        self.assertEqual(final.read_bytes(), b"other")
        final.unlink()
        self.assertEqual(pending.read_bytes(), raw)
        saved = pending.rename(self.f.base/"original-journal")
        pending.write_bytes(raw)
        pending.chmod(0o600)
        self.checkpoint_call(args)
        self.assertFalse(os.path.samestat(st, pending.lstat()))
        self.assertEqual(pending.read_bytes(), raw)
        self.assertEqual(saved.read_bytes(), raw)
        pending.unlink()
        saved.rename(pending)
        pending.write_bytes(raw[:-1])
        self.checkpoint_call(args)
        self.assertEqual(pending.read_bytes(), raw[:-1])
        self.assertFalse(final.exists())

    def test_pending_checkpoint_rejects_moved_roots_and_changed_members(self):
        pending, args = self.pending_journal()
        raw = pending.read_bytes()
        for root in (*self.targets, self.journal, self.dest):
            with self.subTest(root=root.name):
                saved = root.rename(self.f.base/"preserved")
                shutil.copytree(saved, root)
                self.checkpoint_call(args)
                root.rename(self.f.base/("copied-"+root.name))
                saved.rename(root)
        store = self.targets[1]/".happy-store.incomplete"
        blob = store/(BLOB+".inactive")
        blob.rename(self.f.base/"retained-original")
        blob.write_bytes(DATA)
        blob.chmod(0o600)
        self.checkpoint_call(args)
        self.assertEqual(pending.read_bytes(), raw)
        self.assertFalse((self.journal/"inactive-v2.json").exists())

    def test_pending_checkpoint_without_original_review_is_not_approval(self):
        self.journal_fixture()
        self.break_at.write_text("checkpoint")
        self.journal_call(code=78)
        pending = self.journal/".inactive-v2.pending"
        before = pending.read_bytes()
        self.journal_call(sha(before), code=1)
        self.checkpoint_call(["--confirm", "publish-checkpoint-only"])
        self.assertEqual(pending.read_bytes(), before)
        self.assertFalse((self.journal/"inactive-v2.json").exists())

    def inspect_journal(self, ticket, layout=None, extra=()):
        roots = (*self.targets, self.journal, self.pair)
        def snapshot():
            return {p: (p.stat().st_ino, p.stat().st_size, p.stat().st_ctime_ns)
                    for root in roots for p in (root, *root.rglob("*"))}
        before = snapshot()
        pins = [] if ticket is None else ["--journal-sha256", ticket]
        p = subprocess.run([sys.executable, "-IBS", str(self.offline), "inspect-inactive-v2",
                            *self.cold_args, *self.target_args, *self.journal_args, *pins, *extra],
                           env={}, capture_output=True, timeout=10)
        self.assertEqual(snapshot(), before)
        self.assertEqual(p.returncode, 0 if layout else 1, p.stderr)
        self.assertEqual(p.stdout, ("inactive-v2 "+layout+"\n").encode() if layout else b"")
        for token in (DATA, self.pin.encode(), BLOB.encode(), self.registration["owner"].encode(),
                      str(self.f.base).encode()):
            self.assertNotIn(token, p.stdout+p.stderr)

    def test_inspect_journal_staged_interrupted_and_both_names(self):
        self.journal_fixture()
        ticket = self.journal_call()
        self.inspect_journal(ticket, "both-staged")
        self.break_at.write_text("app")
        self.journal_call(ticket, code=79)
        self.inspect_journal(ticket, "app-renamed")
        self.break_at.write_text("store")
        self.journal_call(ticket, code=79)
        self.inspect_journal(ticket, "both-renamed")
        self.break_at.unlink()
        proof = self.journal_call(ticket)
        self.assertEqual(self.journal_call(ticket), proof)
        self.inspect_journal(ticket, "both-renamed")

    def test_inspect_journal_requires_immutable_pair_no_extra_or_replacement(self):
        self.journal_fixture()
        self.inspect_journal("0"*64)
        self.assertFalse(any(list(p.iterdir()) for p in (*self.targets, self.journal)))
        ticket = self.journal_call()
        self.inspect_journal(None)
        self.inspect_journal("0"*64)
        self.inspect_journal(ticket, extra=["--confirm","finish-inactive-only"])
        app, store = self.targets
        pending = store/".happy-store.incomplete"
        fd = os.open(app, os.O_RDONLY|os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.inspect_journal(ticket)
        finally:
            os.close(fd)
        stray = pending/"unexpected"
        stray.write_bytes(b"foreign")
        self.inspect_journal(ticket)
        self.assertEqual(stray.read_bytes(), b"foreign")
        stray.unlink()
        final = pending.rename(store/"happy-store.inactive")
        self.inspect_journal(ticket)  # Store cannot have moved before app.
        final.rename(pending)
        self.inspect_journal(ticket, "both-staged")
        blob = pending/(BLOB+".inactive")
        saved = blob.rename(self.f.base/"saved-blob")
        blob.write_bytes(saved.read_bytes())
        blob.chmod(0o600)
        self.inspect_journal(ticket)
        self.assertEqual(blob.read_bytes(), DATA)
        self.assertFalse((app/"happy-app.inactive").exists())

    def return_inactive(self, ticket, code=0, *, confirm="return-inactive-to-staged-only", targets=None):
        pins = [] if ticket is None else ["--journal-sha256", ticket]
        consent = [] if confirm is None else ["--confirm", confirm]
        result = subprocess.run([sys.executable, "-IBS", str(self.offline), "return-inactive-v2",
                                 *self.cold_args, *(self.target_args if targets is None else targets),
                                 *self.journal_args, *pins, *consent], env={}, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, b"" if code else b"returned-to-staged-only\n")
        for value in (DATA, self.pin.encode(), BLOB.encode(), self.registration["owner"].encode(),
                      str(self.f.base).encode()):
            self.assertNotIn(value, result.stderr)

    def test_return_inactive_reverses_both_without_losing_originals(self):
        self.journal_fixture()
        ticket = self.journal_call()
        app, store = self.targets
        left, right = app/".happy-app.incomplete", store/".happy-store.incomplete"
        def original():
            return {p:(p.stat().st_ino, sha(p.read_bytes())) for base in (left,right,self.journal,self.pair)
                    for p in base.iterdir()}
        before = original()
        proof = self.journal_call(ticket)
        self.return_inactive(proof, 1)  # Final observation is not the checkpoint.
        self.inspect_journal(ticket, "both-renamed")
        self.return_inactive(ticket)
        self.inspect_journal(ticket, "both-staged")
        self.check_inactive_bytes()
        self.return_inactive(ticket)
        self.assertEqual(original(), before)
        self.assertFalse((left/REG).exists())
        self.assertFalse((right/"index.json").exists())
        self.assertFalse((left/"enable").exists())
        self.assertEqual(self.journal_call(ticket), proof)
        self.inspect_journal(ticket, "both-renamed")

    def test_return_inactive_interrupt_each_rename_before_sync_and_retry(self):
        def fault(source):
            start, marker, rest = source.partition("def publish(parent, pending, name):")
            self.assertTrue(marker)
            return start+marker+rest.replace("    os.fsync(parent)",
                f"    flag = Path({str(self.break_at)!r})\n"
                "    if flag.exists() and flag.read_text() == name: os._exit(80)\n"
                "    os.fsync(parent)", 1)
        self.journal_fixture(fault)
        ticket = self.journal_call()
        self.journal_call(ticket)
        for role, state in (("store","app-renamed"), ("app","both-staged")):
            self.break_at.write_text(f".happy-{role}.incomplete")
            self.return_inactive(ticket, 80)
            self.inspect_journal(ticket, state)
            self.check_inactive_bytes()
        self.break_at.unlink()
        self.return_inactive(ticket)
        self.inspect_journal(ticket, "both-staged")
        self.break_at.write_text("app")
        self.journal_call(ticket, code=79)
        self.break_at.unlink()
        self.return_inactive(ticket)
        self.inspect_journal(ticket, "both-staged")

    def test_return_inactive_requires_checkpoint_consent_and_original_identities(self):
        self.journal_fixture()
        ticket = self.journal_call()
        self.journal_call(ticket)
        app, store = self.targets
        for token in (None, "0"*64):
            self.return_inactive(token, 1)
        for consent in (None, "finish-inactive-only", "publish-checkpoint-only"):
            self.return_inactive(ticket, 1, confirm=consent)
        self.return_inactive(ticket, 1, targets=[*self.target_args[:-1], "0:1"])
        fd = os.open(app, os.O_RDONLY|os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.return_inactive(ticket, 1)
        finally:
            os.close(fd)
        self.inspect_journal(ticket, "both-renamed")
        blob = store/"happy-store.inactive"/(BLOB+".inactive")
        saved = blob.rename(self.f.base/"saved-media")
        blob.write_bytes(saved.read_bytes())
        blob.chmod(0o600)
        self.return_inactive(ticket, 1)
        self.assertTrue((app/"happy-app.inactive").is_dir())
        self.assertEqual(blob.read_bytes(), DATA)

    def test_return_inactive_does_not_overwrite_competing_staged_name(self):
        def fault(source):
            point = "        publish(parent_fd, pending, final)"
            self.assertEqual(source.count(point), 1)
            return source.replace(point, '        if final == ".happy-store.incomplete":\n'
                '            os.mkdir(final, 0o700, dir_fd=parent_fd)\n'+point)
        self.journal_fixture(fault)
        ticket = self.journal_call()
        self.journal_call(ticket)
        self.return_inactive(ticket, 1)
        app, store = self.targets
        self.assertTrue((app/"happy-app.inactive").is_dir())
        self.assertTrue((store/"happy-store.inactive").is_dir())
        self.assertEqual(list((store/".happy-store.incomplete").iterdir()), [])
        self.return_inactive(ticket, 1)

    def test_journal_resume_after_each_publish_and_repeat_without_overwriting(self):
        for role in ("app", "store"):
            with self.subTest(interrupted_after=role):
                # Separate test sandboxes; only the owned CLI child exits.
                c = Pair()
                c.setUp()
                self.addCleanup(c.doCleanups)
                c.journal_fixture()
                ticket = c.journal_call()
                raw = (c.journal/"inactive-v2.json").read_bytes()
                self.assertEqual(sha(raw), ticket)
                for token in (str(c.f.base).encode(), DATA, BLOB.encode(), c.registration["owner"].encode()):
                    self.assertNotIn(token, raw)
                app, store = c.targets
                app_id = (app/".happy-app.incomplete").stat().st_ino
                obj_id = (store/".happy-store.incomplete"/(BLOB+".inactive")).stat().st_ino
                c.break_at.write_text(role)
                c.journal_call(ticket, code=79)
                self.assertTrue((app/"happy-app.inactive").is_dir())
                self.assertEqual((store/"happy-store.inactive").exists(), role=="store")
                c.break_at.unlink()
                receipt = c.journal_call(ticket)
                self.assertEqual(c.journal_call(ticket), receipt)
                self.assertEqual((app/"happy-app.inactive").stat().st_ino, app_id)
                obj = store/"happy-store.inactive"/(BLOB+".inactive")
                self.assertEqual(obj.stat().st_ino, obj_id)
                self.assertEqual(obj.read_bytes(), DATA)
                self.assertFalse((app/"happy-app.inactive"/REG).exists())
                self.assertEqual((c.journal/"inactive-v2.json").read_bytes(), raw)
                c.cold(ok=True)

    def test_journal_refuses_unapproved_ambiguous_or_replaced_inputs(self):
        self.journal_fixture()
        args = self.journal_args
        self.journal_call(code=1, options=args[:-1]+["1:1"])
        self.assertFalse(any(list(p.iterdir()) for p in self.targets))
        ticket = self.journal_call()
        self.journal_call("0"*64, code=1)
        journal = self.journal/"inactive-v2.json"
        raw = journal.read_bytes()
        journal.write_bytes(raw[:-1]+b"!")
        self.journal_call(ticket, code=1)
        journal.write_bytes(raw)
        app, store = self.targets
        pending = store/".happy-store.incomplete"
        original = self.f.base/"unaltered"
        pending.rename(original)
        pending.mkdir(mode=0o700)
        for p in original.iterdir():
            cp = pending/p.name
            cp.write_bytes(p.read_bytes())
            cp.chmod(0o600)
        self.journal_call(ticket, code=1)
        self.assertFalse((app/"happy-app.inactive").exists())
        self.assertEqual((pending/(BLOB+".inactive")).read_bytes(), DATA)
        pending.rename(self.f.base/"foreign-copy")
        original.rename(pending)
        (store/"happy-store.inactive").mkdir(mode=0o700)
        self.journal_call(ticket, code=1)
        self.assertEqual(list((store/"happy-store.inactive").iterdir()), [])
        self.assertTrue((app/".happy-app.incomplete").is_dir())
        (store/"happy-store.inactive").rmdir()
        blob = pending/(BLOB+".inactive")
        blob.rename(self.f.base/"preserved")
        blob.write_bytes(DATA)
        blob.chmod(0o600)
        self.journal_call(ticket, code=1)
        self.assertFalse((app/"happy-app.inactive").exists())

    def inactive_catalog_fixture(self, legacy=False, *, simulated=True, journal=False):
        # Only this owned fixture substitutes read-only mount, fs-verity
        # and ELF observations. The approved bytes and IDs are real.
        binary = self.f.worker.read_bytes()
        def fixture(text):
            return text.replace("need_catalog_medium(exe.fileno())\n",
                                '(b"fixture", b"measure")\n') if simulated else text
        if journal:
            self.journal_fixture(fixture)
        else:
            self.cold_destinations(fixture, legacy=legacy)
            if legacy:
                self.cold_v1(ok=True)
            else:
                self.cold_prepare(ok=True)
        self.product = self.f.base/"retained"/"happy"
        self.product.parent.mkdir(mode=0o700)
        self.product.write_bytes(binary)
        self.product.chmod(0o755)
        st = self.product.stat()
        self.identify = ["--catalog-product", str(self.product), "--catalog-product-id", f"{st.st_dev}:{st.st_ino}"]

    def inactive_catalog(self, *, legacy=False, ok=False, product=None, extra=()):
        mode = "verify-inactive-v1" if legacy else "verify-inactive-v2"
        got = subprocess.run([sys.executable, "-IBS", str(self.offline), mode, *self.cold_args,
                              *self.target_args, *(self.identify if product is None else product), *extra],
                             env={}, capture_output=True, timeout=10)
        self.assertEqual(got.returncode, 0 if ok else 1, got.stderr)
        status = b"inactive-both-catalogs-matched\n" if extra and "--next-catalog-product" in extra else b"inactive-content-matched\n"
        self.assertEqual(got.stdout, status if ok else b"")
        for item in (DATA, BLOB.encode(), self.registration["owner"].encode(), str(self.f.base).encode()):
            self.assertNotIn(item, got.stdout+got.stderr)

    def test_inactive_catalog_v1_readback_requires_complete_original_pair(self):
        self.inactive_catalog_fixture(legacy=True)
        def snapshot():
            return {p:(p.stat().st_ino,p.stat().st_ctime_ns,p.stat().st_size)
                    for root in (*self.targets,self.dest,self.product.parent) for p in root.rglob("*")}
        original = snapshot()
        self.inactive_catalog(legacy=True, ok=True)
        self.inactive_catalog()
        self.inactive_catalog(legacy=True, extra=["--confirm","prepare-inactive-cold-v1"])
        self.assertEqual(snapshot(), original)
        app = self.targets[0]/"happy-app.inactive"
        stage = app.rename(self.targets[0]/".happy-app.incomplete")
        self.inactive_catalog(legacy=True)
        self.assertFalse(app.exists())
        stage.rename(app)
        (app/"state.json.inactive").write_bytes(b"[]")
        self.inactive_catalog(legacy=True)

    def next_reader(self):
        path = self.f.base/"next"/"happy"
        path.parent.mkdir(mode=0o700)
        # This is a wire witness, not a Happy executable or fs-verity proof.
        # Reject any extra argument, path, original archive or account state.
        binding = {k: self.registration[k] for k in ("store", "owner", "epoch", "largeMediaProfile")}
        header = json.dumps(binding, separators=(",", ":")).encode()
        wire = len(header).to_bytes(4, "big")+header+b"private index"
        reply = dict(version=1, blobs=[dict(id=BLOB, bytes=len(DATA), sha256=sha(DATA))])
        path.write_text("#!/usr/bin/python3 -IBS\nimport sys\n"
                        "assert sys.argv[1:] == ['folders-cold-catalog-check']\n"
                        f"assert sys.stdin.buffer.read() == {wire!r}\n"
                        f"print({json.dumps(reply, separators=(',', ':'))!r})\n")
        path.chmod(0o755)
        st = path.stat()
        return ["--next-catalog-product", str(path), f"{st.st_dev}:{st.st_ino}", sha(path.read_bytes())]

    def test_checkpoint_catalog_inspection_in_both_directions(self):
        self.inactive_catalog_fixture(journal=True)
        ticket = self.journal_call()
        readers = self.identify+self.next_reader()
        def inspect(layout):
            self.inspect_journal(ticket, layout+" both-catalogs-matched", extra=readers)
        inspect("both-staged")
        self.break_at.write_text("app")
        self.journal_call(ticket, code=79)
        inspect("app-renamed")
        self.break_at.unlink()
        self.journal_call(ticket)
        inspect("both-renamed")
        self.return_inactive(ticket)
        inspect("both-staged")
        self.inspect_journal(ticket, "both-staged")

    def test_checkpoint_catalog_inspection_requires_original_inputs_and_no_consent(self):
        self.inactive_catalog_fixture(journal=True)
        ticket = self.journal_call()
        next_args = self.next_reader()
        readers = self.identify+next_args
        self.inspect_journal("0"*64, extra=readers)
        for invalid in (self.identify, next_args, readers+next_args, readers[:-1]+["0"*64],
                        self.identify[:-1]+["1:1"]+next_args, readers+["--confirm","finish-inactive-only"]):
            self.inspect_journal(ticket, extra=invalid)
        self.return_inactive(ticket, 1, targets=self.target_args+readers)
        self.inspect_journal(ticket, "both-staged", extra=())
        self.journal_call(ticket)
        blob = self.targets[1]/"happy-store.inactive"/(BLOB+".inactive")
        saved = blob.rename(self.f.base/"original-blob")
        blob.write_bytes(saved.read_bytes())
        blob.chmod(0o600)
        self.inactive_catalog(ok=True, extra=next_args)  # bytes alone match
        self.inspect_journal(ticket, extra=readers)

    def test_checkpoint_catalog_inspection_rejects_disagreement_or_reader_exchange(self):
        self.inactive_catalog_fixture(journal=True)
        ticket = self.journal_call()
        next_args = self.next_reader()
        path = Path(next_args[1])
        src = path.read_bytes()
        path.write_bytes(src.replace(sha(DATA).encode(), b"0"*64))
        self.inspect_journal(ticket, extra=self.identify+next_args[:-1]+[sha(path.read_bytes())])
        # Owned wire witness only. A same-byte reader exchange during the
        # second check cannot be reported as a jointly held observation.
        swap = self.f.base/"replacement"
        swap.write_bytes(self.product.read_bytes())
        swap.chmod(0o755)
        path.write_bytes(src+f"import os; os.replace({str(swap)!r}, {str(self.product)!r})\n".encode())
        self.inspect_journal(ticket, extra=self.identify+next_args[:-1]+[sha(path.read_bytes())])
        self.assertFalse(swap.exists())
        self.inspect_journal(ticket, "both-staged")

    def test_two_catalog_products_share_only_the_bound_index(self):
        self.inactive_catalog_fixture()
        next_args = self.next_reader()
        self.inactive_catalog(ok=True, extra=next_args)
        self.inactive_catalog(ok=True)
        self.inactive_catalog(extra=next_args*2)
        self.inactive_catalog(extra=next_args[:-1]+["0"*64])
        self.inactive_catalog(extra=next_args[:2]+["1:1", next_args[3]])
        self.inactive_catalog(extra=[next_args[0], str(self.product), self.identify[-1], sha(self.product.read_bytes())])
        self.inactive_catalog(product=[], extra=next_args)
        # A different, independently pinned next reader that disagrees about
        # one blob must not inherit success from the original catalog check.
        path = Path(next_args[1])
        path.write_bytes(path.read_bytes().replace(sha(DATA).encode(), b"0"*64))
        self.inactive_catalog(extra=next_args[:-1]+[sha(path.read_bytes())])
        self.inactive_catalog(ok=True)

    def test_next_reader_cannot_replace_original_or_app_checks(self):
        self.inactive_catalog_fixture()
        next_args = self.next_reader()
        original = self.product.read_bytes()
        self.product.write_bytes(original+b"\n")
        self.inactive_catalog(extra=next_args)
        self.product.write_bytes(original)
        self.inactive_catalog(ok=True, extra=next_args)
        (self.targets[0]/"happy-app.inactive"/"state.json.inactive").write_bytes(b"changed")
        self.inactive_catalog(extra=next_args)

    def test_next_catalog_requires_v2(self):
        self.inactive_catalog_fixture(legacy=True)
        self.inactive_catalog(legacy=True, extra=self.next_reader())
        self.inactive_catalog(legacy=True, ok=True)

    def test_inactive_catalog_v2_semantics_not_just_matching_archives(self):
        self.inactive_catalog_fixture()
        self.inactive_catalog(ok=True)
        path = self.pair/"media.tar"
        receipt = self.pair/"receipt.json"
        blob = self.targets[1]/"happy-store.inactive"/(BLOB+".inactive")
        changed = b"x"*len(DATA)
        blob.write_bytes(changed)
        self.inactive_catalog()
        # Even if all file and archive hashes match a newly approved fixture,
        # the product's checked index still names the original blob digest.
        path.write_bytes(path.read_bytes().replace(DATA, changed))
        doc = json.loads(receipt.read_bytes())
        doc["members"]["media"][BLOB]["sha256"] = sha(changed)
        doc["archives"]["media"] = sha(path.read_bytes())
        receipt.write_bytes(json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()+b"\n")
        self.cold_args[-1] = sha(receipt.read_bytes())
        self.pin = self.cold_args[-1]
        self.cold(ok=True)
        self.inactive_catalog()
        self.assertEqual(blob.read_bytes(), changed)

    def test_inactive_catalog_requires_original_product_and_both_target_ids(self):
        self.inactive_catalog_fixture()
        self.inactive_catalog(product=[])
        self.inactive_catalog(product=self.identify*2)
        self.inactive_catalog(product=self.identify[:-1]+["1:1"])
        for field in ("--candidate-app-id", "--candidate-store-id"):
            i = self.target_args.index(field)+1
            saved, self.target_args[i] = self.target_args[i], "1:1"
            self.inactive_catalog()
            self.target_args[i] = saved
        self.inactive_catalog(ok=True)
        copy = self.f.base/"copy"
        copy.write_bytes(self.product.read_bytes())
        copy.chmod(0o755)
        copy.replace(self.product)
        self.inactive_catalog()
        st = self.product.stat()
        self.identify[-1] = f"{st.st_dev}:{st.st_ino}"
        self.product.write_bytes(b"not an executable")
        self.inactive_catalog()

    def test_inactive_catalog_requires_readonly_approved_release_medium(self):
        self.inactive_catalog_fixture(simulated=False)
        self.inactive_catalog()


    def test_inactive_catalog_readonly_alias_alone_is_insufficient(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import io
        check = runpy.run_path(str(COMMAND))["need_catalog_medium"]
        fd = 301
        def read(path, mode):
            self.assertEqual(mode, "rb")
            return io.BytesIO({"/proc/self/fdinfo/301":b"pos:\t0\nmnt_id:\t12\n",
                               "/proc/self/mountinfo":b"12 11 8:0 / /fixture ro - ext4 /dev/example rw\n"}[path])
        with patch("builtins.open", read), patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)), \
                patch.object(os, "pread", return_value=b"\x7fELF\x02\x01"), \
                patch.object(fcntl, "ioctl", side_effect=OSError("not a verity file")) as measure:
            with self.assertRaises(OSError):
                check(fd)
            measure.assert_called_once()

    def test_inactive_catalog_verity_uapi_and_native_filesystem_only(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import io
        check = runpy.run_path(str(COMMAND))["need_catalog_medium"]
        kind, algorithm, length = b"btrfs", 1, 32
        def read(path, mode):
            self.assertEqual(mode, "rb")
            return io.BytesIO({"/proc/self/fdinfo/302":b"mnt_id:\t12\n",
                               "/proc/self/mountinfo":b"112 1 0:0 / /old ro - ext4 /other ro\n"
                                  b"12 11 8:0 / /fixture ro - "+kind+b" /example ro\n"}[path])
        def measure(fd, op, buf, mutable):
            self.assertEqual((fd, op, mutable), (302, 0xC0046686, True))
            self.assertEqual(buf, b"\x00\x00\x40\x00"+bytes(64))
            buf[:4] = bytes((algorithm, 0, length, 0))
            buf[4:4+length] = b"a"*length
            return 0
        with patch("builtins.open", read), patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)), \
                patch.object(os, "pread", return_value=b"\x7fELF\x02\x01"), patch.object(fcntl, "ioctl", measure):
            self.assertEqual(check(302), (b"12", bytes((1,0,32,0))+b"a"*32))
            algorithm, length = 2, 64
            self.assertEqual(check(302), (b"12", bytes((2,0,64,0))+b"a"*64))
            for kind, algorithm, length in ((b"fuse", 1, 32), (b"overlay", 1, 32),
                                            (b"ext4", 1, 64), (b"f2fs", 0, 0)):
                with self.assertRaises(ValueError):
                    check(302)

    def test_inactive_catalog_changed_measurement_cannot_run_product(self):
        self.inactive_catalog_fixture()
        text = self.offline.read_text()
        marker = '            return (b"fixture", b"measure")\n'
        self.assertEqual(text.count(marker), 1)
        sentinel = self.f.base/"called"
        text = text.replace(marker, '            return object()\n')
        text = text.replace("        need(catalog(exe, binding, index) == members)",
                            "        Path("+repr(str(sentinel))+").touch()\n"
                            "        need(catalog(exe, binding, index) == members)")
        self.offline.write_text(text)
        self.cold_args[self.cold_args.index("--tool-sha256")+1] = sha(self.offline.read_bytes())
        self.inactive_catalog()
        self.assertFalse(sentinel.exists())
