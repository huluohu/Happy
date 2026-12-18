"""Owned ordinary Linux process and synthetic SPK fixtures, never DSM."""
import fcntl
import json
import os
import select
import time
import unittest
import subprocess
import sys
import tarfile
from pathlib import Path
import test_build_spk as spk

ROOT = Path(__file__).resolve().parents[1]


class Lifecycle(unittest.TestCase):
    def setUp(self):
        fixture = spk.BuildSPK()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.base = fixture.base
        self.output = self.base / "prepared"
        self.exe = self.base / "happy"
        self.exe.write_bytes(fixture.program)
        self.exe.chmod(0o755)
        self.args = [sys.executable, "-IB", str(ROOT/"prepare-stage.py"),
                     "--binary", str(self.exe), "--binary-sha256", spk.sha(fixture.program),
                     "--icons", str(fixture.stage), "--version", "0.1.2-7",
                     "--minimum-dsm", "7.2-72806", "--dsm-arch", "geminilake",
                     "--revision", spk.REV, "--tree", spk.TREE, "--output", str(self.output)]

    def prepare(self):
        proc = subprocess.run(self.args, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return self.output/"stage"

    def test_review_round_trip(self):
        self.fixture.stage = self.prepare()
        self.fixture.review = self.output/"review.json"
        pin = spk.sha(self.fixture.review.read_bytes())
        result = self.fixture.run_build(pin)
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.fixture.out, "r:") as spk_archive:
            for hook in ("preupgrade", "preuninst"):
                member = spk_archive.getmember("scripts/"+hook)
                self.assertEqual(member.mode, 0o755)
                self.assertEqual(spk_archive.extractfile(member).read(),
                                 (self.fixture.stage/"scripts"/hook).read_bytes())
        self.assertNotEqual(subprocess.run(self.args, capture_output=True).returncode, 0)

    def test_minimum_supports_persistent_package_data(self):
        index = self.args.index("--minimum-dsm") + 1
        for value in ("7.0-40000", "7.0-40313"):
            self.args[index] = value
            proc = subprocess.run(self.args, capture_output=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"7.0-40314", proc.stderr)
            self.assertFalse(self.output.exists())
        self.args[index] = "7.0-40314"
        stage = self.prepare()
        self.assertIn('os_min_ver="7.0-40314"', (stage/"INFO").read_text().splitlines())
        self.assertEqual(json.loads((self.output/"review.json").read_bytes())["minimumDSM"], "7.0-40314")

    def test_wrong_target_or_hash(self):
        for old, new in (("geminilake", "rtd1619b"), (spk.sha(self.fixture.program), "0"*64)):
            proc = subprocess.run([new if v == old else v for v in self.args], capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(self.output.exists())

    def install(self, *, packaged=False):
        stage = self.prepare()
        self.scripts = stage/"scripts"
        if packaged:
            self.fixture.stage = stage
            self.fixture.review = self.output/"review.json"
            result = self.fixture.run_build(spk.sha(self.fixture.review.read_bytes()))
            self.assertEqual(result.returncode, 0, result.stderr)
            with tarfile.open(self.fixture.out, "r:") as archive:
                for script in self.scripts.iterdir():
                    member = archive.getmember("scripts/"+script.name)
                    raw = archive.extractfile(member).read()
                    self.assertEqual(member.mode, 0o755)
                    self.assertEqual(raw, script.read_bytes())
                    script.write_bytes(raw)
        target = self.base/"target"
        self.var = self.base/"var"
        (target/"bin").mkdir(parents=True)
        self.var.mkdir()
        self.app = self.var/"happy"
        self.worker = target/"bin"/"happy"
        self.worker.write_bytes(b'''#!/bin/sh
if [ "$1" = "management-tls-check" ]; then
    [ "$#" = 3 ] && [ "${2%%=*}" = "--data" ] && [ "$3" = "--listen=127.0.0.1:16666" ] || exit 51
    app=${2#--data=}
    if [ -f "$app/slow-check" ]; then exec /bin/sleep 8; fi
    [ "$(cat "$app/management-tls.json")" = '{}' ] && [ "$(cat "$app/management-ca.pem")" = fixture ]
    exit $?
fi
if [ "$1" = "password-policy-check" ]; then
    [ "$#" = 3 ] && [ "$2" = "--file" ] && [ "${3##*/}" = password-policy.json ] || exit 52
    [ "$(cat "$3")" = '{}' ] || exit 54
    if [ -f "$3.swap" ]; then mv "$3.swap" "$3" || exit 55; fi
    exit 0
fi
if [ "$1" = "-healthcheck" ]; then
    [ "$#" = 7 ] && [ "$2" = "-listen" ] && [ "$3" = "127.0.0.1:16666" ] || exit 41
    [ "$4" = "-management-origin" ] && [ "$5" = "https://127.0.0.1:16666" ] || exit 42
    [ "$6" = "-management-ca" ] && [ "${7##*/}" = "management-ca.pem" ] || exit 43
    app=${7%/*}
    [ -f "$app/worker-started" ] || exit 44
    if [ -f "$app/slow-probe" ] || { [ -f "$app/slow-first" ] && [ ! -f "$app/probe-log" ]; }; then
        echo $ >>"$app/slow-pids"
        echo timeout >>"$app/probe-log"
        if [ -f "$app/next-ca" ]; then mv "$app/next-ca" "$7" || exit 46; fi
        exec /bin/sleep 30
    fi
    if [ -f "$app/swap-active" ]; then
        /usr/bin/python3 -IBS -c '
import ctypes, os, sys
a,b = map(os.fsencode, sys.argv[1:])
assert ctypes.CDLL(None).renameat2(-100,a,-100,b,2) == 0
' "$app/active" "$app/original-active" || exit 47
    fi
    echo checked >>"$app/probe-log"
    [ "$(cat "$7")" = fixture ] && [ ! -e "$app/unhealthy" ] || exit 45
    exit 0
fi
if [ "$1" = "folders-upgrade-media-check" ]; then
    [ "$#" = 5 ] && [ "$2" = "--data" ] && [ "$4" = "--registration-sha256" ] || exit 54
    exec /usr/bin/python3 -IBS -c '
from pathlib import Path
import fcntl, hashlib, sys
app = Path(sys.argv[1])
assert hashlib.sha256((app/"file-folders-enrolled-v1.json").read_bytes()).hexdigest() == sys.argv[2]
for path in (app.parent, app, app/"state.json.lock"):
    import os
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        sys.exit(56)
    finally:
        os.close(fd)
reply = app.parent.parent/"upgrade-check"
if reply.exists():
    sys.stdout.buffer.write(reply.read_bytes())' "$3" "$5"
fi
if [ "$1" = "folders-cold-catalog-check" ]; then
    exec /usr/bin/python3 -IBS -c '
import json,sys
data=sys.stdin.buffer.read()
n=int.from_bytes(data[:4], "big")
binding=json.loads(data[4:4+n])
sys.exit(0 if data[4+n:]==binding["store"].encode() else 49)'
fi
[ "$1" = "-data" ] || exit 46
# This condition affects the real launch, not its preflight probes.
if [ -f "$2/exit-before-ready" ]; then
    case "$(cat "$2/exit-before-ready")" in
      receipt) : >"$2/active/status-0123456789abcdef0123456789abcdef";;
      replaced) mv "$2/active" "$2/original-active" && mkdir -m 700 "$2/active";;
    esac
    exit 73
fi
[ "$(cat "$2/management-tls.json")" = '{}' ] && [ "$(cat "$2/management-ca.pem")" = fixture ] &&
    [ "$(cat "$2/password-policy.json")" = '{}' ] || exit 53
printf '%s\\n' "$@" >"$2/worker-arguments"
echo worker >>"$2/worker-started"
if [ -f "$2/hold-lease" ]; then
    # Only this fixture retains the inherited directory lease beyond worker exit.
    (i=0; while [ -f "$2/hold-lease" ] && [ "$i" -lt 200 ]; do
        /bin/sleep 0.05
        i=$((i+1))
    done) &
fi
if [ -f "$2/slow-stop" ]; then
    exec /usr/bin/python3 -IBS -c '
import os, pathlib, signal, sys, time
p = pathlib.Path(sys.argv[1])
count = 0
def terminate(*_):
    global count
    count += 1
    (p/"observed-stop-count").write_text(str(count))
    if count != 1:
        sys.exit(71)
signal.signal(signal.SIGTERM, terminate)
(p/"slow-stop-ready").write_text(str(os.getppid()))
while not (p/"allow-clean-exit").exists():
    time.sleep(0.01)
sys.exit(0 if count == 1 else 72)
' "$2"
fi
exec /bin/sleep 40
''')
        self.worker.chmod(0o755)
        self.digest = spk.sha(self.worker.read_bytes())
        self.env = dict(SYNOPKG_PKGNAME="Happy", SYNOPKG_PKGVAR=str(self.var),
                        SYNOPKG_PKGDEST=str(target), SYNOPKG_PKGVER="0.1.2-7",
                        SYNOPKG_OLD_PKGVER="0.1.1-6")
        self.assertEqual(self.invoke("status"), 4)  # Not a DSM package user.
        for script in self.scripts.iterdir():
            raw = script.read_text()
            # Only the disposable test copy uses this UID and temp directory layout.
            raw = raw.replace('pwd.getpwnam("Happy")', 'pwd.getpwuid(os.getuid())')
            raw = raw.replace('r"/volume[1-9][0-9]*/@appstore/Happy"', repr(str(target)))
            raw = raw.replace('r"/volume[1-9][0-9]*/@appdata/Happy"', repr(str(self.var)))
            # This lifecycle suite deliberately uses a sleeping shell and a
            # synthetic TLS probe. Dedicated listener tests exercise real
            # sockets and the unmodified packaged attribution primitive.
            raw = raw.replace("def supervise(app, exe, notify, lock, media, lease, recheck):",
                              "worker_owns_management_listener = lambda worker, exe: worker.poll() is None\n\n"
                              "def supervise(app, exe, notify, lock, media, lease, recheck):")
            script.write_text(raw.replace(spk.sha(self.fixture.program), self.digest))
        self.assertEqual(self.invoke("preinst"), 0)
        self.assertEqual(self.invoke("postinst"), 0)
        self.assertEqual(self.invoke("status"), 3)
        self.assertNotEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("status"), 3)

    def invoke(self, action, phase=None):
        cmd = [self.scripts/action] if action in spk.HOOKS else [self.scripts/"start-stop-status", action]
        if phase is None:
            phase = {"preinst": "INSTALL", "postinst": "INSTALL", "preuninst": "UNINSTALL",
                     "postuninst": "UNINSTALL", "preupgrade": "UPGRADE", "postupgrade": "UPGRADE",
                     "start": "START", "stop": "STOP"}.get(action, "")
        return subprocess.run(cmd, env=dict(self.env, SYNOPKG_PKG_STATUS=phase),
                              capture_output=True, timeout=10).returncode

    def enroll(self):
        for name, value in (("state.json.identity-required", "happy-identity-required-v1\n"),
                            ("state.json", "{}"), ("password-policy.json", "{}"),
                            ("management-ca.pem", "fixture"), ("management-tls.json", "{}"), ("enable", self.digest+"\n")):
            path = self.app/name
            path.write_text(value)
            path.chmod(0o600)

    def test_fresh_hooks_never_adopt_retained_stopped_owner(self):
        self.install()
        self.enroll()
        (self.app/"enable").unlink()
        registration = self.app/"file-folders-enrolled-v1.json"
        registration.write_bytes(b"original independent library registration")
        registration.chmod(0o600)
        sentinel = self.base/"original-files"/"owner-file"
        sentinel.parent.mkdir()
        sentinel.write_bytes(b"original user file")
        def snapshot():
            files = {}
            for path in self.app.iterdir():
                info = path.stat()
                files[path] = (info.st_dev, info.st_ino, info.st_mode, info.st_ctime_ns, path.read_bytes())
            return files

        saved = snapshot()
        for hook in ("preinst", "postinst"):
            with self.subTest(hook=hook):
                self.assertEqual(self.invoke(hook, "INSTALL"), 4)
                self.assertEqual(snapshot(), saved)
                self.assertEqual(sentinel.read_bytes(), b"original user file")

    def test_fresh_postinst_does_not_claim_existing_empty_app(self):
        self.install()
        app = self.app.stat()
        self.assertEqual(os.listdir(self.app), [])
        for hook in ("preinst", "postinst"):
            with self.subTest(hook=hook):
                self.assertEqual(self.invoke(hook, "INSTALL"), 4)
                self.assertTrue(os.path.samestat(app, self.app.stat()))
                self.assertEqual(os.listdir(self.app), [])

    def test_owned_worker_stop_and_upgrade(self):
        self.install()
        self.enroll()
        sentinel = self.base/"user-file"
        sentinel.write_bytes(b"original")
        self.addCleanup(self.invoke, "stop")
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual(self.invoke("start"), 0)
        self.assertNotEqual(self.invoke("preupgrade"), 0)
        self.assertNotEqual(self.invoke("preuninst"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual(self.invoke("status"), 3)
        for hook in ("preupgrade", "preuninst", "postuninst", "preinst", "postinst", "postupgrade"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0, hook)
            if hook in ("preupgrade", "preuninst"):
                self.assertEqual((self.app/"enable").read_text(), self.digest+"\n")
        self.assertFalse((self.app/"enable").exists())
        self.assertNotEqual(self.invoke("start"), 0)
        self.assertEqual((self.app/"state.json").read_text(), "{}")
        self.assertEqual(sentinel.read_bytes(), b"original")

    def start_slow_owned_child(self):
        self.install()
        self.enroll()
        (self.app/"slow-stop").touch()
        hook = self.scripts/"start-stop-status"
        # Accelerate only this disposable hook, not the installed launcher.
        code = hook.read_text()
        code = code.replace("(14 if stop else 2)", "(0.4 if stop else 2)")
        code = code.replace("worker.wait(timeout=12)", "worker.wait(timeout=0.12)")
        code = code.replace("worker.wait(timeout=1)", "worker.wait(timeout=0.08)")
        hook.write_text(code)
        release = self.app/"allow-clean-exit"
        self.addCleanup(self.invoke, "stop")
        self.addCleanup(release.touch, exist_ok=True)
        self.assertEqual(self.invoke("start"), 0)
        self.assertTrue((self.app/"slow-stop-ready").exists())
        self.assertEqual(self.invoke("stop"), 4)
        active = self.app/"active"
        (request,) = active.iterdir()
        self.assertRegex(request.name, r"^stop-[0-9a-f]{32}$")
        receipt = self.app/("stopped-"+request.name[5:])
        self.assertFalse(receipt.exists())
        self.assertEqual((self.app/"observed-stop-count").read_text(), "1")
        return active, request, receipt, release

    def test_slow_owned_child_preserves_original_stop_after_callback_timeout(self):
        active, request, receipt, release = self.start_slow_owned_child()
        stamp = request.stat()
        self.assertEqual(self.invoke("stop"), 4)
        self.assertTrue(os.path.samestat(stamp, request.stat()))
        self.assertFalse(receipt.exists())
        release.touch()
        deadline = time.monotonic() + 3
        while not receipt.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(receipt.exists())
        self.assertTrue(os.path.samestat(stamp, (receipt/request.name).stat()))
        self.assertEqual((self.app/"observed-stop-count").read_text(), "1")
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual(self.invoke("status"), 3)

    @unittest.skipUnless(callable(getattr(os, "pidfd_open", None)), "test requires independent pidfd observation")
    def test_stop_retains_live_child_when_original_request_is_lost_then_restored(self):
        active, request, receipt, release = self.start_slow_owned_child()
        monitor = int((self.app/"slow-stop-ready").read_text())
        with os.fdopen(os.pidfd_open(monitor), "rb") as fd:
            # Move only the originally admitted marker, wait across several
            # monitor custody ticks, then return it before our child exits.
            moved = self.base/"detached-stop-request"
            request.rename(moved)
            time.sleep(0.3)
            self.assertFalse(select.select([fd], [], [], 0)[0])
            self.assertFalse(receipt.exists())
            moved.rename(request)
            self.assertEqual((self.app/"observed-stop-count").read_text(), "1")
            release.touch()
            self.assertTrue(select.select([fd], [], [], 3)[0])
        self.assertFalse(receipt.exists())
        self.assertEqual((self.app/"observed-stop-count").read_text(), "1")
        self.assertTrue(request.exists())
        self.assertEqual(self.invoke("stop"), 4)
        self.assertEqual(self.invoke("start"), 4)

    def test_removal_never_consumes_an_unrecognized_launch_grant(self):
        self.install()
        self.enroll()
        grant = self.app/"enable"
        for content in (b"private note", self.digest.encode(), b"0"*64+b"\n"):
            for phase in ("UNINSTALL", "UPGRADE"):
                for hook in ("preuninst", "postuninst"):
                    with self.subTest(content=content, phase=phase, hook=hook):
                        grant.write_bytes(content)
                        grant.chmod(0o600)
                        before = grant.stat()
                        result = self.invoke(hook, phase)
                        self.assertTrue(grant.exists())
                        self.assertTrue(os.path.samestat(before, grant.stat()))
                        self.assertEqual(grant.read_bytes(), content)
                        self.assertEqual(result, 4)
        self.assertEqual((self.app/"state.json").read_bytes(), b"{}")

    def test_postuninst_refuses_grant_replaced_during_read(self):
        self.install()
        self.enroll()
        grant = self.app/"enable"
        replacement = self.app/"replacement"
        replacement.write_bytes(b"keep this file")
        replacement.chmod(0o600)
        expected = replacement.stat()
        # Inject a rename into the disposable callback just after it has
        # read the original approved bytes, before checking the live name.
        script = self.scripts/"postuninst"
        line = "            data = grant.read(66)"
        raw = script.read_text()
        self.assertEqual(raw.count(line), 1)
        script.write_text(raw.replace(line, line+'\n            (app/"replacement").replace(app/"enable")'))
        self.assertEqual(self.invoke("postuninst"), 4)
        self.assertTrue(os.path.samestat(expected, grant.stat()))
        self.assertEqual(grant.read_bytes(), b"keep this file")

    def test_only_outgoing_package_withdraws_its_grant_during_upgrade(self):
        self.install()
        self.enroll()
        grant = self.app/"enable"
        new_bytes = self.worker.read_bytes()+b"# next version\n"
        new_pin = spk.sha(new_bytes)
        for hook in ("preupgrade", "preinst", "postinst", "postupgrade", "start-stop-status"):
            script = self.scripts/hook
            script.write_text(script.read_text().replace(self.digest, new_pin))
        grant.write_bytes(b"invalid")
        self.assertEqual(self.invoke("preupgrade"), 4)
        self.assertEqual(grant.read_bytes(), b"invalid")
        grant.write_text(self.digest+"\n")
        self.assertEqual(self.invoke("preupgrade"), 0)
        self.assertEqual(self.invoke("preuninst", "UPGRADE"), 0)
        self.assertEqual(grant.read_text(), self.digest+"\n")
        grant.write_text(new_pin+"\n")
        self.assertEqual(self.invoke("postuninst", "UPGRADE"), 4)
        self.assertEqual(grant.read_text(), new_pin+"\n")
        grant.write_text(self.digest+"\n")
        self.assertEqual(self.invoke("postuninst", "UPGRADE"), 0)
        self.assertFalse(grant.exists())
        self.assertEqual(self.invoke("postuninst", "UPGRADE"), 0)
        self.assertEqual(self.invoke("preinst", "UPGRADE"), 0)
        self.worker.write_bytes(new_bytes)
        for hook in ("postinst", "postupgrade"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0)
        self.assertFalse(grant.exists())
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual((self.app/"state.json").read_bytes(), b"{}")

    def test_aborted_upgrade_keeps_approved_owner_launch(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        grant = self.app/"enable"
        before = grant.stat()
        for hook in ("preupgrade", "preuninst"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0)
            self.assertTrue(grant.exists())
            self.assertTrue(os.path.samestat(before, grant.stat()))
        for hook, phase in (("postuninst", "INSTALL"), ("preupgrade", "UNINSTALL"),
                            ("preinst", "UNINSTALL"), ("postinst", ""),
                            ("postupgrade", "INSTALL"), ("start", "UPGRADE")):
            self.assertEqual(self.invoke(hook, phase), 4, (hook, phase))
        self.assertEqual(self.invoke("start"), 0)
        marker = self.app/"active"
        stamp = marker.stat().st_mtime_ns
        for hook in ("preupgrade", "preuninst", "preinst"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 4)
            self.assertEqual(marker.stat().st_mtime_ns, stamp)
        self.assertEqual(self.invoke("stop", "UNINSTALL"), 0)
        self.assertEqual(self.invoke("preuninst"), 0)
        self.assertEqual(grant.read_text(), self.digest+"\n")
        self.assertEqual(self.invoke("postuninst"), 0)
        self.assertFalse(grant.exists())

    def test_upgrade_requires_the_reviewed_new_version_and_advancing_build(self):
        self.install()
        self.enroll()
        self.registration()
        before = {p.name:p.read_bytes() for p in self.app.iterdir()}
        for old, new in (("0.1.2-7", "0.1.2-7"), ("0.1.1-07", "0.1.2-7"),
                         ("0.1.1-8", "0.1.2-7"), ("0.1.10-6", "0.1.2-7"),
                         ("0.1.1-6", "0.1.2-8"), ("0.1.1-6", ""),
                         ("", "0.1.2-7"), ("0.1.1-+6", "0.1.2-7")):
            self.env.update(SYNOPKG_PKGVER=new, SYNOPKG_OLD_PKGVER=old)
            self.assertEqual(self.invoke("preupgrade"), 4, (old,new))
        for old in ("0.1.2-0006", "0.1-6", "0-5"):
            self.env.update(SYNOPKG_PKGVER="0.1.2-7", SYNOPKG_OLD_PKGVER=old)
            self.assertEqual(self.invoke("preupgrade"), 0, old)
        self.assertEqual({p.name:p.read_bytes() for p in self.app.iterdir()}, before)

    def test_uninstall_refuses_busy_local_maintenance_and_preserves_files(self):
        self.install()
        self.enroll()
        disk = self.base/"user disk"
        disk.mkdir()
        sentinel = disk/"keep"
        sentinel.write_bytes(b"unchanged")
        self.registration(disk)
        lock = self.app/"state.json.lock"
        self.assertEqual(self.invoke("preuninst"), 0)
        self.assertFalse(lock.exists())
        lock.touch(mode=0o600)

        def snapshot():
            return {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes())
                    for p in [*self.app.iterdir(), sentinel]}

        before = snapshot()
        with lock.open("r+b") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            for hook in ("preuninst", "postuninst"):
                with self.subTest(hook=hook):
                    self.assertEqual(self.invoke(hook), 4)
                    self.assertEqual(snapshot(), before)
        # No mounted media is required for ordinary uninstallation.
        self.assertEqual(self.invoke("preuninst"), 0)
        self.assertEqual(snapshot(), before)
        self.assertEqual(self.invoke("postuninst"), 0)
        del before[self.app/"enable"]
        self.assertEqual(snapshot(), before)

    def test_upgrade_waits_for_local_maintenance_without_touching_owner_state(self):
        self.install()
        path = self.app/"state.json.lock"
        self.assertEqual(self.invoke("preupgrade"), 0)
        self.assertFalse(path.exists())
        self.enroll()
        path.touch(mode=0o600)
        before = {p.name:p.read_bytes() for p in self.app.iterdir()}
        stamp = path.stat()
        with path.open("r+b") as guard:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.invoke("status"), 3)
            for hook in ("preupgrade", "preuninst", "postuninst"):
                result = subprocess.run([self.scripts/hook], env=dict(self.env, SYNOPKG_PKG_STATUS="UPGRADE"),
                                        capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 4)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"Happy upgrade refused: application state is busy; "
                                                b"finish local maintenance and retry.\n")
        for hook in ("preupgrade", "preuninst"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0)
        self.assertTrue(os.path.samestat(path.stat(), stamp))
        self.assertEqual({p.name:p.read_bytes() for p in self.app.iterdir()}, before)

    def test_upgrade_holds_local_maintenance_lock_through_grant_withdrawal(self):
        self.check_withdrawal_lease("UPGRADE")

    def test_uninstall_holds_local_maintenance_lock_through_grant_withdrawal(self):
        self.check_withdrawal_lease("UNINSTALL")

    def check_withdrawal_lease(self, phase):
        self.install()
        self.enroll()
        path = self.app/"state.json.lock"
        path.touch(mode=0o600)
        script = self.scripts/"postuninst"
        original = '                os.unlink("enable", dir_fd=directory)'
        self.assertIn(original, script.read_text())
        probe = """                with (app/"state.json.lock").open("r+b") as observer:
                    try:
                        fcntl.flock(observer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        pass
                    else:
                        raise AssertionError("lock released before grant withdrawal")
"""
        script.write_text(script.read_text().replace(original, probe+original))
        self.assertEqual(self.invoke("postuninst", phase), 0)
        self.assertFalse((self.app/"enable").exists())
        with path.open("r+b") as observer:
            fcntl.flock(observer, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_uninstall_rejects_ambiguous_existing_lock(self):
        self.install()
        self.enroll()
        grant = self.app/"enable"
        lock = self.app/"state.json.lock"
        lock.symlink_to(grant)
        for hook in ("preuninst", "postuninst"):
            self.assertEqual(self.invoke(hook), 4)
            self.assertEqual(grant.read_text(), self.digest+"\n")
            self.assertTrue(lock.is_symlink())

    def test_upgrade_rejects_unverified_maintenance_lock(self):
        self.install()
        self.enroll()
        path = self.app/"state.json.lock"
        grant = (self.app/"enable").read_bytes()
        path.touch(mode=0o644)
        path.chmod(0o644)
        self.assertEqual(self.invoke("preupgrade"), 4)
        path.chmod(0o600)
        path.write_bytes(b"foreign")
        self.assertEqual(self.invoke("preupgrade"), 4)
        self.assertEqual(path.read_bytes(), b"foreign")
        path.unlink()
        path.symlink_to(self.app/"enable")
        self.assertEqual(self.invoke("preupgrade"), 4)
        self.assertTrue(path.is_symlink())
        path.unlink()
        os.mkfifo(path, 0o600)
        self.assertEqual(self.invoke("preupgrade"), 4)
        self.assertTrue(path.is_fifo())
        self.assertEqual((self.app/"enable").read_bytes(), grant)

    def test_upgrade_never_replaces_missing_owner_root(self):
        self.install()
        self.enroll()
        saved = self.var/"detached"
        self.app.rename(saved)
        for hook in ("preinst", "postinst", "postupgrade"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 4)
            self.assertFalse(self.app.exists())
        self.assertEqual((saved/"enable").read_text(), self.digest+"\n")

    def test_drift_unknown_and_foreign_link(self):
        self.install()
        self.enroll()
        self.worker.write_bytes(b"#!/bin/sh\nexit 1\n")
        self.assertNotEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("status"), 3)
        (self.app/"active").write_bytes(b"stale")
        for operation in ("status", "stop", "start", "preuninst", "preupgrade"):
            self.assertEqual(self.invoke(operation), 4)
        self.app.rename(self.var/"other")
        self.app.symlink_to(self.var/"other")
        self.assertEqual(self.invoke("status"), 4)

    def test_stop_after_interrupted_status_requires_exclusive_callback_lock(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        self.assertEqual(self.invoke("start"), 0)
        script = self.scripts/"start-stop-status"
        original = script.read_text()
        # Pause only the disposable status caller after the monitor answered.
        gate = self.base/"test-gate"
        hold = self.enterContext(gate.open("wb"))
        fcntl.flock(hold, fcntl.LOCK_EX)
        script.write_text(original.replace("                result.unlink()",
            "                print('received', flush=True)\n"
            "                fcntl.flock(os.open(os.environ['TEST_GATE'], os.O_RDONLY), fcntl.LOCK_EX)\n"
            "                os._exit(45)"))
        with subprocess.Popen([script, "status"], env=dict(self.env, TEST_GATE=str(gate)),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as caller:
            try:
                self.assertTrue(select.select([caller.stdout], [], [], 4)[0])
                self.assertEqual(caller.stdout.readline(), b"received\n")
                script.write_text(original)
                receipt, = (self.app/"active").iterdir()
                self.assertRegex(receipt.name, r"^running-[0-9a-f]{32}$")
                observed = receipt.lstat()
                self.assertEqual(self.invoke("stop"), 4)
                self.assertTrue(os.path.samestat(observed, receipt.lstat()))
            finally:
                fcntl.flock(hold, fcntl.LOCK_UN)
                caller.communicate(timeout=4)
        self.assertEqual(caller.returncode, 45)
        try:
            for op in ("status", "start", "preupgrade", "preuninst"):
                self.assertEqual(self.invoke(op), 4)
                self.assertTrue(os.path.samestat(observed, receipt.lstat()))
            self.assertEqual(self.invoke("stop"), 0)
            self.assertEqual(self.invoke("status"), 3)
            self.assertEqual(self.invoke("preupgrade"), 0)
            self.assertEqual((self.app/"worker-started").read_text(), "worker\n")
        finally:
            if receipt.exists() and os.path.samestat(observed, receipt.lstat()):
                receipt.unlink()  # Test cleanup if the regression still blocks stop.

    def test_stop_never_reclaims_unknown_or_nonprivate_markers(self):
        self.install()
        self.enroll()
        marker = self.app/"active"
        marker.mkdir(mode=0o700)
        fd = os.open(self.app, os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        sentinel = self.base/"user-file"
        sentinel.write_bytes(b"original")
        for name in ("status-"+"a"*32, "stop-"+"a"*32, "running-short"):
            path = marker/name
            path.touch(mode=0o600)
            self.assertEqual(self.invoke("stop"), 4)
            path.unlink()
        path = marker/("running-"+"a"*32)
        path.symlink_to(sentinel)
        self.assertEqual(self.invoke("stop"), 4)
        self.assertTrue(path.is_symlink())
        self.assertEqual(sentinel.read_bytes(), b"original")
        path.unlink()
        path.touch(mode=0o600)
        path.write_bytes(b"not a receipt")
        self.assertEqual(self.invoke("stop"), 4)
        self.assertEqual(path.read_bytes(), b"not a receipt")
        path.write_bytes(b"")
        path.chmod(0o644)
        self.assertEqual(self.invoke("stop"), 4)
        path.chmod(0o600)
        other = marker/("running-"+"b"*32)
        other.touch(mode=0o600)
        self.assertEqual(self.invoke("stop"), 4)
        self.assertTrue(path.exists())
        other.unlink()
        os.link(path, self.base/"duplicate")
        self.assertEqual(self.invoke("stop"), 4)
        self.assertEqual(path.stat().st_nlink, 2)
        self.assertEqual(list(marker.iterdir()), [path])
        (self.base/"duplicate").unlink()
        replacement = self.app/"replacement"
        replacement.touch(mode=0o600)
        before = replacement.lstat()
        script = self.scripts/"start-stop-status"
        script.write_text(script.read_text().replace(
            "            current = os.stat(name, dir_fd=directory, follow_symlinks=False)",
            '            (marker.parent/"replacement").replace(marker/name)\n'
            "            current = os.stat(name, dir_fd=directory, follow_symlinks=False)"))
        self.assertEqual(self.invoke("stop"), 4)
        self.assertTrue(os.path.samestat(before, path.lstat()))

    def test_stop_interrupted_after_retirement_keeps_complete_proof(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        self.assertEqual(self.invoke("start"), 0)
        script = self.scripts/"start-stop-status"
        raw = script.read_text()
        # Interrupt the caller immediately after the first disposition of
        # the monitor proof (old unlink, or the one no-replace rename).
        old = '                (result/"reaped-v1").unlink()\n'
        sync = '    os.fsync(probe)\n'
        if old in raw:
            fault = raw.replace(old, old+'                os._exit(46)\n', 1)
        else:
            self.assertEqual(raw.count(sync), 1)
            fault = raw.replace(sync, '    os._exit(46)\n'+sync, 1)
        script.write_text(fault)
        try:
            self.assertEqual(self.invoke("stop"), 46)
        finally:
            script.write_text(raw)
        self.assertFalse((self.app/"active").exists())
        self.assertEqual(list(self.app.glob("stopped-*")), [])
        retired, = self.app.glob(".retained-stopped-*")
        command = "stop-"+retired.name[-32:]
        ids = " ".join(f"{p.stat().st_dev}:{p.stat().st_ino}"
                       for p in (self.app, retired, retired/command, retired/"reaped-v1"))
        expected = f"reaped-v1 {command} {ids}\n"
        self.assertEqual((retired/"reaped-v1").read_text(), expected)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual(self.invoke("preupgrade"), 0)
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual(len(list(self.app.glob(".retained-stopped-*"))), 2)
        self.assertEqual((retired/"reaped-v1").read_text(), expected)
        self.assertEqual((self.app/"enable").read_text(), self.digest+"\n")

    def test_stop_waits_for_proof_of_lease_release(self):
        self.install()
        self.enroll()
        hold = self.app/"hold-lease"
        hold.touch()
        self.addCleanup(self.invoke, "stop")
        self.addCleanup(hold.unlink, missing_ok=True)
        self.assertEqual(self.invoke("start"), 0)
        stopped = self.invoke("stop")
        self.assertFalse((self.app/"active").exists())
        self.assertEqual(self.invoke("status"), 4)
        self.assertEqual(self.invoke("preuninst"), 4)
        self.assertEqual(stopped, 4)
        self.assertEqual((self.app/"enable").read_text(), self.digest+"\n")
        result, = self.app.glob("stopped-*")
        original = result.stat()
        proof = (result/"reaped-v1").read_bytes()
        self.assertEqual(self.invoke("stop"), 4)
        self.assertTrue(os.path.samestat(original, result.stat()))
        self.assertEqual(list(self.app.glob(".retained-stopped-*")), [])
        hold.unlink()
        deadline = time.monotonic()+3
        while self.invoke("stop") == 4 and time.monotonic() < deadline:
            time.sleep(0.05)
        retired = self.app/(".retained-"+result.name)
        self.assertTrue(os.path.samestat(original, retired.stat()))
        self.assertEqual((retired/"reaped-v1").read_bytes(), proof)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual(self.invoke("preuninst"), 0)
        self.assertEqual((self.app/"state.json").read_text(), "{}")

    def test_missing_marker_with_live_lease(self):
        self.install()
        self.enroll()
        fd = os.open(self.app, os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        for operation in ("start", "stop", "status", "preupgrade", "preuninst"):
            self.assertEqual(self.invoke(operation), 4)
        self.assertTrue((self.app/"enable").exists())

    def test_stalled_certificate_check_never_owns_the_worker_marker(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        flag = self.app/"slow-check"
        flag.touch()
        self.assertEqual(self.invoke("start"), 4)
        self.assertEqual(self.invoke("status"), 3)
        self.assertFalse((self.app/"active").exists())
        self.assertFalse((self.app/"worker-started").exists())
        flag.unlink()
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("stop"), 0)

    def test_invalid_start_inputs_can_be_corrected_without_removing_active_marker(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        for name in ("management-tls.json", "management-ca.pem", "password-policy.json"):
            with self.subTest(name=name):
                path = self.app/name
                original = path.read_bytes()
                path.write_bytes(b"invalid")
                self.assertEqual(self.invoke("start"), 4)
                self.assertFalse((self.app/"active").exists())
                self.assertEqual(self.invoke("status"), 3)
                self.assertFalse((self.app/"worker-started").exists())
                self.assertEqual(path.read_bytes(), b"invalid")
                path.write_bytes(original)
        # An identical replacement during the last probe invalidates its review.
        policy = self.app/"password-policy.json"
        swapped = self.app/"password-policy.json.swap"
        swapped.write_bytes(policy.read_bytes())
        swapped.chmod(0o600)
        before = swapped.lstat()
        self.assertEqual(self.invoke("start"), 4)
        self.assertTrue(os.path.samestat(before, policy.lstat()))
        self.assertFalse((self.app/"active").exists())
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def check_preworker_failure(self, call, number):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        script = self.scripts/"start-stop-status"
        source = script.read_text()
        before = {p: p.read_bytes() for p in self.app.iterdir()}
        self.assertEqual(source.count(call), 1)
        denied = ('def deny_resource():\n    raise OSError('+str(number)+', "fixture")\n\n'
                  'def launch(')
        script.write_text(source.replace("def launch(", denied).replace(call, "deny_resource()"))
        self.assertEqual(self.invoke("start"), 4)
        script.write_text(source)
        self.assertFalse(os.path.lexists(self.app/"active"))
        self.assertEqual({p: p.read_bytes() for p in self.app.iterdir()}, before)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual((self.app/"worker-started").read_bytes(), b"worker\n")

    def test_preworker_pipe_failure_is_retryable(self):
        self.check_preworker_failure("os.pipe()", 24)

    def test_preworker_fork_failure_is_retryable(self):
        self.check_preworker_failure("os.fork()", 11)

    def test_preworker_descriptor_discovery_failure_is_retryable(self):
        self.check_preworker_failure('os.listdir("/proc/self/fd")', 24)

    def test_preworker_callback_remains_exclusive_until_marker(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        script = self.scripts/"start-stop-status"
        source = script.read_text()
        marker = '    os.mkdir("active", mode=0o700, dir_fd=lease)\n'
        self.assertEqual(source.count(marker), 1)
        gate = self.base/"gate"
        waiting = self.base/"waiting"
        hold = self.enterContext(gate.open("wb"))
        fcntl.flock(hold, fcntl.LOCK_EX)
        script.write_text(source.replace(marker,
            '    Path('+repr(str(waiting))+').touch()\n'
            '    fcntl.flock(os.open('+repr(str(gate))+', os.O_RDONLY), fcntl.LOCK_EX)\n'+marker))
        with subprocess.Popen([script, "start"], env=self.env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as caller:
            try:
                deadline = time.monotonic()+3
                while not waiting.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(waiting.exists())
                script.write_text(source)
                self.assertEqual(self.invoke("start"), 4)
                self.assertFalse(os.path.lexists(self.app/"active"))
                self.assertFalse((self.app/"worker-started").exists())
                for root in (self.var, self.app):
                    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    finally:
                        os.close(fd)
            finally:
                fcntl.flock(hold, fcntl.LOCK_UN)
                caller.communicate(timeout=8)
        self.assertEqual(caller.returncode, 0)
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual((self.app/"worker-started").read_bytes(), b"worker\n")

    def test_early_worker_exit_never_accepted_but_corrected_start_can_retry(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        fault = self.app/"exit-before-ready"
        fault.touch()
        before = {p: p.read_bytes() for p in self.app.iterdir()}
        self.assertEqual(self.invoke("start"), 4)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual(set(os.listdir(self.app)), {p.name for p in before})
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        self.assertEqual(self.invoke("preupgrade"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        fault.unlink()
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual(self.invoke("stop"), 0)

    def check_early_exit_retains_unconfirmed_markers(self, fault):
        self.install()
        self.enroll()
        (self.app/"exit-before-ready").write_text(fault)
        self.assertEqual(self.invoke("start"), 4)
        active = self.app/"active"
        original = active.lstat()
        if fault == "replaced":
            self.assertTrue((self.app/"original-active").is_dir())
            self.assertFalse(os.path.samestat(original, (self.app/"original-active").lstat()))
        else:
            (receipt,) = active.iterdir()
            self.assertEqual(receipt.name, "status-0123456789abcdef0123456789abcdef")
            self.assertEqual(receipt.read_bytes(), b"")
        for action in ("status", "stop", "preupgrade"):
            self.assertEqual(self.invoke(action), 4)
        self.assertTrue(os.path.samestat(original, active.lstat()))

    def test_early_exit_preserves_replaced_active_marker(self):
        self.check_early_exit_retains_unconfirmed_markers("replaced")

    def test_early_exit_preserves_marker_with_unconfirmed_receipt(self):
        self.check_early_exit_retains_unconfirmed_markers("receipt")

    def test_launch_without_process_proof_retains_its_unconfirmed_marker(self):
        self.install()
        self.enroll()
        script = self.scripts/"start-stop-status"
        source = script.read_text()
        heading = "def supervise("
        launch = "worker = subprocess.Popen("
        self.assertEqual(source.count(heading), 1)
        self.assertEqual(source.count(launch), 1)
        script.write_text(source.replace(heading,
                         'def unconfirmed_spawn(*args, **kwargs):\n'
                         '    raise OSError("not a worker proof")\n\n'+heading)
                         .replace(launch, "worker = unconfirmed_spawn("))
        self.assertEqual(self.invoke("start"), 4)
        active = self.app/"active"
        original = active.lstat()
        self.assertEqual(list(active.iterdir()), [])
        for action in ("status", "stop", "preupgrade"):
            self.assertEqual(self.invoke(action), 4)
        self.assertTrue(os.path.samestat(original, active.lstat()))

    def probe_delay(self, flag):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        if flag:
            (self.app/flag).touch()

    def assert_probes_reaped(self, expected):
        pids = (self.app/"slow-pids").read_text().splitlines()
        self.assertEqual(len(pids), expected)
        for pid in pids:
            self.assertFalse(Path("/proc", pid).exists())

    def test_first_probe_timeout_uses_remaining_start_budget(self):
        self.probe_delay("slow-first")
        self.assertEqual(self.invoke("start"), 0)
        self.assert_probes_reaped(1)
        self.assertEqual((self.app/"probe-log").read_text(), "timeout\nchecked\n")
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_repeated_probe_timeout_exhausts_one_start_window(self):
        self.probe_delay("slow-probe")
        self.assertEqual(self.invoke("start"), 4)
        self.assert_probes_reaped(2)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_probe_timeout_does_not_switch_ca_on_second_attempt(self):
        self.probe_delay("slow-first")
        other = self.app/"next-ca"
        other.write_bytes((self.app/"management-ca.pem").read_bytes())
        other.chmod(0o600)
        self.assertEqual(self.invoke("start"), 4)
        self.assert_probes_reaped(1)
        self.assertEqual((self.app/"probe-log").read_text(), "timeout\n")
        self.assertEqual(self.invoke("status"), 3)

    def test_successful_probe_never_acknowledges_a_swapped_marker(self):
        self.probe_delay("swap-active")
        active = self.app/"active"
        old = self.app/"original-active"
        old.mkdir(mode=0o700)
        spare = old.stat()
        try:
            self.assertEqual(self.invoke("start"), 4)
            self.assertTrue(old.is_dir())
            self.assertEqual(list(active.iterdir()), [])
        finally:
            (self.app/"swap-active").unlink()
            if active.is_dir() and os.path.samestat(active.stat(), spare):
                import ctypes
                self.assertEqual(ctypes.CDLL(None).renameat2(-100, os.fsencode(active),
                                                             -100, os.fsencode(old), 2), 0)
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def check_late_confirmation(self, at_reply):
        self.probe_delay(None)
        script = self.scripts/"start-stop-status"
        original = script.read_text()
        # Advance only the caller's clock, after fork, either before it
        # posts the confirmation or after it sees the real worker reply.
        point = ('                result.unlink()\n' if at_reply else
                 '    result = app/("stopped-"+token) if stop else marker/("running-"+token)\n')
        sent = '    (marker/command).touch(mode=0o600, exist_ok=False)\n'
        self.assertEqual(original.count(point), 1)
        self.assertEqual(original.count(sent), 1)
        shifted = ('                clock = time.monotonic\n'
                   '                time.monotonic = lambda: clock()+6\n')
        trace = self.base/"posted"
        source = original.replace(point, point+('' if at_reply else '    if not stop:\n')+shifted)
        source = source.replace(sent, sent+'    if not stop: Path('+repr(str(trace))+').touch()\n')
        script.write_text(source)
        try:
            self.assertEqual(self.invoke("start"), 4)
        finally:
            script.write_text(original)
        self.assertEqual(trace.exists(), at_reply)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_expired_confirmation_posts_no_request(self):
        self.check_late_confirmation(False)

    def test_received_confirmation_after_deadline_does_not_report_success(self):
        self.check_late_confirmation(True)

    def test_status_probe_timeout_never_repeats_or_stops(self):
        self.probe_delay(None)
        self.assertEqual(self.invoke("start"), 0)
        flag = self.app/"slow-probe"
        flag.touch()
        self.assertEqual(self.invoke("status"), 4)
        self.assert_probes_reaped(1)
        self.assertEqual((self.app/"probe-log").read_text(), "checked\ntimeout\n")
        flag.unlink()
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_https_failure_does_not_hide_stop_or_restart_worker(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        self.assertEqual(self.invoke("start"), 0)
        self.assertTrue((self.app/"probe-log").is_file())
        (self.app/"unhealthy").touch()
        for action in ("status", "start"):
            self.assertEqual(self.invoke(action), 4)
        (self.app/"unhealthy").unlink()
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")
        ca = self.app/"management-ca.pem"
        ca.write_text("untrusted")
        self.assertEqual(self.invoke("status"), 4)
        ca.unlink()
        self.assertEqual(self.invoke("status"), 4)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual(self.invoke("start"), 4)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_start_refuses_live_unready_worker(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        (self.app/"unhealthy").touch()
        self.assertEqual(self.invoke("start"), 4)
        self.assertTrue((self.app/"probe-log").is_file())
        self.assertEqual(self.invoke("status"), 3)

    def registration(self, root=None):
        obj = dict(store="fs-"+"a"*32, owner="b"*64, epoch="c"*64)
        if root is not None:
            obj.update(largeMediaProfile="mounted-media-v1", mediaRoot=str(root))
        path = self.app/"file-folders-enrolled-v1.json"
        path.write_text(json.dumps(obj, separators=(",", ":")))
        path.chmod(0o600)
        return path

    def test_preserve_legacy_and_reject_missing_or_local_disk(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        self.registration()
        self.assertEqual(self.invoke("start"), 0)
        self.assertNotIn("media-root", (self.app/"worker-arguments").read_text())
        self.assertEqual(self.invoke("stop"), 0)
        root = self.base/"user disk"
        manifest = self.registration(root)
        self.assertEqual(self.invoke("start"), 4)
        self.assertFalse(root.exists())
        root.mkdir(mode=0o700)
        self.assertEqual(self.invoke("start"), 4)
        self.assertFalse(list(root.iterdir()))
        manifest.write_text('{"mediaRoot":"ambiguous","mediaRoot":""}')
        self.assertEqual(self.invoke("start"), 4)

    def test_outgoing_upgrade_only_requires_verified_mounted_media(self):
        self.install()
        self.enroll()
        grant = self.app/"enable"
        root = self.base/"user disk"
        manifest = self.registration(root)
        lock = self.app/"state.json.lock"
        before = {p: p.read_bytes() for p in self.app.iterdir()}

        def outgoing(expected):
            self.assertEqual(self.invoke("preuninst", "UPGRADE"), expected)
            self.assertEqual({p: p.read_bytes() for p in self.app.iterdir()}, before)
            self.assertFalse((self.app/"worker-started").exists())

        self.assertEqual(self.invoke("preupgrade"), 0)  # Incoming cannot run the outgoing binary.
        self.assertEqual(self.invoke("preuninst", "UNINSTALL"), 0)
        lock.touch(mode=0o600)
        before[lock] = b""
        outgoing(4)
        self.assertFalse(root.exists())
        root.mkdir(mode=0o700)
        store = root/"private-files-v1"
        store.mkdir(mode=0o700)
        index = store/"index.json"
        data = b"fs-"+b"a"*32
        index.write_bytes(data)
        index.chmod(0o600)
        outgoing(4)  # Even this complete local directory is not a separate mounted volume.
        script = self.scripts/"preuninst"
        old = script.read_text()
        point = "    check_media_mount(app, root)\n"
        self.assertEqual(old.count(point), 1)
        script.write_text(old.replace(point, "    assert root.name == 'user disk'\n"))
        outgoing(4)  # exit 0, but no verified receipt
        reply = self.base/"upgrade-check"
        reply.write_bytes(b'{"status":"media_unverified"}\n')
        outgoing(4)
        reply.write_bytes(b'{"status":"verified","receipt":"short"}\n')
        outgoing(4)
        reply.write_bytes(b'{"status":"verified","receipt":"' + b"1"*64 + b'"}\n')
        outgoing(0)
        held_store = os.open(store, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(held_store, fcntl.LOCK_EX | fcntl.LOCK_NB)
            outgoing(4)
            self.assertEqual(self.invoke("preuninst", "UNINSTALL"), 0)
        finally:
            os.close(held_store)
        outgoing(0)
        with lock.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            outgoing(4)
        lock.unlink()
        del before[lock]
        outgoing(4)  # No implicit state lock creation.
        reply.write_bytes(b'{"status":"media_unverified"}\n')
        self.assertEqual(self.invoke("preuninst", "UNINSTALL"), 0)
        self.assertEqual(index.read_bytes(), data)
        self.assertEqual(grant.read_text(), self.digest+"\n")
        self.assertEqual(manifest.read_bytes(), before[manifest])
        self.registration()  # Legacy single-volume install.
        self.assertEqual(self.invoke("preuninst", "UPGRADE"), 0)

    def test_outgoing_upgrade_rechecks_external_store_after_verified_reply(self):
        self.install()
        self.enroll()
        root = self.base/"user disk"
        store = root/"private-files-v1"
        root.mkdir(mode=0o700)
        store.mkdir(mode=0o700)
        index = store/"index.json"
        index.write_bytes(b"fs-"+b"a"*32)
        index.chmod(0o600)
        manifest = self.registration(root)
        (self.app/"state.json.lock").touch(mode=0o600)
        (self.base/"upgrade-check").write_bytes(
            b'{"status":"verified","receipt":"' + b"1"*64 + b'"}\n')
        script = self.scripts/"preuninst"
        original = script.read_text().replace("    check_media_mount(app, root)\n",
                                              "    assert root.name == 'user disk'\n")
        point = '        final = path.lstat()\n'
        self.assertEqual(original.count(point), 1)
        for profile in ("mounted", "legacy"):
            if profile == "legacy":
                binding = json.loads(manifest.read_bytes())
                binding.pop("largeMediaProfile")
                manifest.write_bytes(json.dumps(binding, separators=(",", ":")).encode())
            with self.subTest(profile=profile):
                script.write_text(original)
                self.assertEqual(self.invoke("preuninst", "UPGRADE"), 0)
                before = {p: p.read_bytes() for p in self.app.iterdir()}
                prior = index.stat()
                # A reply from the old catalog must not cover an identical
                # replacement that appears after the product returns.
                replacement = self.base/"replacement"
                replacement.write_bytes(index.read_bytes())
                replacement.chmod(0o600)
                change = f'        Path({str(replacement)!r}).replace({str(index)!r})\n'
                script.write_text(original.replace(point, change+point))
                self.assertEqual(self.invoke("preuninst", "UPGRADE"), 4)
                self.assertFalse(os.path.samestat(prior, index.stat()))
                self.assertEqual({p: p.read_bytes() for p in self.app.iterdir()}, before)
                self.assertFalse((self.app/"worker-started").exists())

    def test_upgrade_only_accepts_a_launchable_single_volume_registration(self):
        self.install()
        self.enroll()
        self.assertEqual(self.invoke("preuninst", "UPGRADE"), 0)  # Never enrolled.
        manifest = self.registration()
        raw = manifest.read_bytes()
        for invalid in (b"{}", raw+b"\n", raw[:-1]+b',"mediaRot":"/missing"}',
                        raw.replace(b'"owner":', b'"owner":"duplicate","owner":'),
                        raw.replace(b'"store":"fs-', b'"store":"xx-'),
                        raw.replace(b'"epoch":', b'"unknown":')):
            with self.subTest(invalid=invalid):
                manifest.write_bytes(invalid)
                before = {p: p.read_bytes() for p in self.app.iterdir()}
                self.assertEqual(self.invoke("preuninst", "UPGRADE"), 4)
                self.assertEqual(self.invoke("preuninst", "UNINSTALL"), 0)
                self.assertEqual({p: p.read_bytes() for p in self.app.iterdir()}, before)
        manifest.write_bytes(raw)
        self.assertEqual(self.invoke("preuninst", "UPGRADE"), 0)
        self.assertFalse((self.app/"state.json.lock").exists())
        self.assertFalse((self.app/"worker-started").exists())

    def test_upgrade_protects_legacy_external_root_without_large_profile(self):
        self.install()
        self.enroll()
        root = self.base/"legacy disk"
        manifest = self.registration()
        binding = json.loads(manifest.read_bytes())
        binding["mediaRoot"] = str(root)
        raw = json.dumps(binding, separators=(",", ":")).encode()
        manifest.write_bytes(raw)
        grant = self.app/"enable"
        lock = self.app/"state.json.lock"
        reply = self.base/"upgrade-check"

        def outgoing(expected):
            before = {p: p.read_bytes() for p in self.app.iterdir()}
            self.assertEqual(self.invoke("preuninst", "UPGRADE"), expected)
            self.assertEqual({p: p.read_bytes() for p in self.app.iterdir()}, before)
            self.assertEqual(grant.read_text(), self.digest+"\n")
            self.assertFalse((self.app/"worker-started").exists())

        lock.touch(mode=0o600)
        outgoing(4)
        self.assertFalse(root.exists())
        self.assertEqual(self.invoke("preuninst", "UNINSTALL"), 0)
        root.mkdir(mode=0o700)
        store = root/"private-files-v1"
        store.mkdir(mode=0o700)
        index = store/"index.json"
        index.write_bytes(b"legacy")
        index.chmod(0o600)
        reply.write_bytes(b'{"status":"verified","receipt":"' + b"1"*64 + b'"}\n')
        outgoing(4)  # An ordinary local directory is not the enrolled mount.
        script = self.scripts/"preuninst"
        point = "    check_media_mount(app, root)\n"
        source = script.read_text()
        self.assertEqual(source.count(point), 1)
        script.write_text(source.replace(point, "    assert root.name == 'legacy disk'\n"))
        outgoing(0)
        with lock.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            outgoing(4)
        for bad in (raw+b"\n", raw.replace(b'"mediaRoot":', b'"mediaRoot":"/","mediaRoot":'),
                    raw.replace(b'"owner":', b'"unrecognized":')):
            manifest.write_bytes(bad)
            outgoing(4)
        manifest.write_bytes(raw)
        reply.write_bytes(b'{"status":"media_unverified"}\n')
        outgoing(4)
        lock.unlink()
        outgoing(4)
        self.assertFalse(lock.exists())
        self.registration()
        outgoing(0)  # An existing single-volume registration needs neither check.
        self.assertEqual(index.read_bytes(), b"legacy")

    def check_launch_change(self, change, *, after_fork=False, mounted=False):
        script = self.scripts/"start-stop-status"
        source = script.read_text()
        if mounted:
            source = source.replace("    check_media_mount(app, root)\n",
                                    "    assert root.name == 'user disk'\n")
        fork = "                if os.fork() == 0:\n"
        gate = "                    require(private_inputs(app, pin) == inputs)\n"
        self.assertEqual((source.count(fork), source.count(gate)), (1, 1))
        touched = self.base/"attempted"
        script.write_text(source.replace(gate, gate+("" if after_fork else "                    "+change+"\n"))
                          .replace(fork, "                Path("+repr(str(touched))+").touch()\n"+
                                   fork+("                    "+change+"\n" if after_fork else "")))
        try:
            self.assertEqual(self.invoke("start"), 4)
        finally:
            script.write_text(source)
        self.assertEqual(touched.exists(), after_fork)
        self.assertFalse(os.path.lexists(self.app/"active"))
        self.assertFalse((self.app/"worker-started").exists())
        self.assertEqual(self.invoke("status"), 3)

    def test_interrupted_first_setup_blocks_packaged_upgrade_pre_hooks(self):
        self.install(packaged=True)
        hooks = ("preupgrade", "preuninst")
        for hook in hooks:
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0)
        cases = ("state.json.identity-pending", ".policy-"+"a"*32,
                 ".initial-management-ca.pending", ".initial-management-tls.pending")
        payload = b"retain interrupted first setup"
        for name in cases:
            marker = self.app/name
            for dangling in (False, True):
                if dangling:
                    marker.symlink_to("missing-recovery")
                else:
                    marker.write_bytes(payload)
                    marker.chmod(0o600)
                before = marker.lstat()
                for hook in hooks:
                    with self.subTest(name=name, dangling=dangling, hook=hook):
                        result = subprocess.run([self.scripts/hook],
                                                env=dict(self.env, SYNOPKG_PKG_STATUS="UPGRADE"),
                                                capture_output=True, timeout=10)
                        self.assertEqual(result.returncode, 4)
                        self.assertEqual(result.stdout, b"")
                        self.assertEqual(result.stderr,
                                         b"Happy upgrade refused: review the pending first setup with the "
                                         b"installed package before upgrading. Keep Happy stopped.\n")
                self.assertTrue(os.path.samestat(before, marker.lstat()))
                if dangling:
                    self.assertEqual(os.readlink(marker), "missing-recovery")
                else:
                    self.assertEqual(marker.read_bytes(), payload)
                self.assertEqual(self.invoke("stop"), 0)
                self.assertEqual(self.invoke("preuninst", "UNINSTALL"), 0)
                self.assertFalse((self.app/"enable").exists())
                self.assertFalse((self.app/"worker-started").exists())
                marker.unlink()
        # A finished first policy is not a pending enrollment. An operator
        # can upgrade before enrolling, and must still be able to enroll later.
        policy = self.app/"password-policy.json"
        policy.write_text("{}")
        policy.chmod(0o600)
        for hook in hooks:
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0)
        self.enroll()
        grant = self.app/"enable"
        original = grant.lstat()
        for hook in hooks:
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0)
        self.assertTrue(os.path.samestat(original, grant.lstat()))
        self.assertEqual(grant.read_text(), self.digest+"\n")

    def test_upgrade_rechecks_first_setup_after_initial_admission(self):
        self.install(packaged=True)
        self.enroll()
        marker = self.app/"state.json.identity-pending"
        point = "        removal_grant(app, lock, hook, pin, check)\n"
        for name in ("preupgrade", "preuninst"):
            hook = self.scripts/name
            original = hook.read_text()
            self.assertEqual(original.count(point), 1)
            hook.write_text(original.replace(point, point+
                            '        (app/"state.json.identity-pending").symlink_to("missing-recovery")\n'))
            with self.subTest(hook=name):
                self.assertEqual(self.invoke(name, "UPGRADE"), 4)
                self.assertEqual(os.readlink(marker), "missing-recovery")
                self.assertEqual((self.app/"enable").read_text(), self.digest+"\n")
                self.assertFalse((self.app/"worker-started").exists())
            marker.unlink()

    def test_upgrade_cannot_confirm_unreadable_stopped_state(self):
        self.install(packaged=True)
        self.enroll()
        self.app.chmod(0o300)
        self.addCleanup(self.app.chmod, 0o700)
        for hook in ("preupgrade", "preuninst"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 4)
        self.app.chmod(0o700)
        self.assertEqual((self.app/"enable").read_text(), self.digest+"\n")
        self.assertFalse((self.app/"worker-started").exists())

    def test_pending_folder_enrollment_blocks_both_packaged_upgrade_pre_hooks(self):
        self.install()
        self.enroll()
        grant = self.app/"enable"
        marker = self.app/".folders-enrollment-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        for hook in ("preupgrade", "preuninst"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0)
        # First enrollment may fail before any committed registration exists.
        # Preserve the pending record even if a final registration also exists.
        for committed in (False, True):
            marker.mkdir(mode=0o700)
            witness = marker/"private-recovery"
            witness.write_bytes(b"retain the stopped owner's incomplete work")
            if committed:
                self.registration()
            for hook in ("preupgrade", "preuninst"):
                with self.subTest(hook=hook, committed=committed):
                    self.assertEqual(self.invoke(hook, "UPGRADE"), 4)
                    self.assertEqual(witness.read_bytes(), b"retain the stopped owner's incomplete work")
                    self.assertEqual(grant.read_text(), self.digest+"\n")
            self.assertEqual(self.invoke("stop"), 0)
            self.assertEqual(self.invoke("preuninst", "UNINSTALL"), 0)
            self.assertFalse((self.app/"worker-started").exists())
            witness.unlink()
            marker.rmdir()
        for hook in ("preupgrade", "preuninst"):
            self.assertEqual(self.invoke(hook, "UPGRADE"), 0)

    def test_outgoing_upgrade_rechecks_enrollment_before_replacement(self):
        self.install()
        self.enroll()
        hook = self.scripts/"preuninst"
        original = hook.read_text()
        point = "                check_outgoing_media(app, target, pin, state)\n"
        self.assertEqual(original.count(point), 1)
        hook.write_text(original.replace(point, point+
                        '                (app/".folders-enrollment-late").mkdir(mode=0o700)\n'))
        self.assertEqual(self.invoke("preuninst", "UPGRADE"), 4)
        self.assertTrue((self.app/".folders-enrollment-late").is_dir())
        self.assertEqual((self.app/"enable").read_text(), self.digest+"\n")
        self.assertFalse((self.app/"worker-started").exists())

    def test_enrollment_stage_refuses_start_and_monitor_recheck(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        marker = self.app/".folders-enrollment-incomplete"
        marker.mkdir()
        self.assertEqual(self.invoke("start"), 4)
        self.assertFalse((self.app/"worker-started").exists())
        marker.rmdir()
        self.check_launch_change('(app/".folders-enrollment-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").touch()', after_fork=True)

    def test_enrollment_stage_blocks_repeated_start_but_allows_stop(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        self.assertEqual(self.invoke("start"), 0)
        marker = self.app/".folders-enrollment-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        marker.touch()
        self.assertEqual(self.invoke("start"), 4)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")
        self.assertEqual(self.invoke("stop"), 0)
        self.assertTrue(marker.exists())
        self.assertEqual(self.invoke("status"), 3)

    def test_start_binds_grant_through_lease_acquisition(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        retired = self.base/"withheld"
        grant = self.app/"enable"
        original = grant.stat()
        self.check_launch_change(f"(app/'enable').rename({str(retired)!r})")
        self.assertFalse(grant.exists())
        self.assertTrue(os.path.samestat(original, retired.stat()))
        self.assertEqual(self.invoke("start"), 4)
        retired.rename(grant)
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_start_binds_private_policy_in_forked_monitor(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        path = self.app/"password-policy.json"
        spare = self.base/"policy"
        spare.write_bytes(path.read_bytes())
        spare.chmod(0o600)
        replacement = spare.stat()
        self.check_launch_change(f"Path({str(spare)!r}).replace(app/'password-policy.json')", after_fork=True)
        self.assertTrue(os.path.samestat(replacement, path.stat()))
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_start_binds_initial_registration_presence_and_inode(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        manifest = self.registration()
        name = "Path("+repr(str(manifest))+")"
        spare = self.base/"approved-copy"
        spare.write_bytes(manifest.read_bytes())
        spare.chmod(0o600)
        swap = "Path("+repr(str(spare))+")"
        replacement = spare.stat()
        self.check_launch_change(swap+".replace("+name+")")
        self.assertTrue(os.path.samestat(replacement, manifest.stat()))
        self.check_launch_change(name+".rename("+swap+")")
        self.assertFalse(manifest.exists())
        self.check_launch_change(swap+".rename("+name+")")
        self.assertTrue(os.path.samestat(replacement, manifest.stat()))
        self.check_launch_change(name+".rename("+swap+")", after_fork=True)
        self.assertTrue(os.path.samestat(replacement, spare.stat()))
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_start_binds_checked_external_store_before_launch(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        root = self.base/"user disk"
        root.mkdir(mode=0o700)
        manifest = self.registration(root)
        original = manifest.read_bytes()
        store = root/"private-files-v1"
        spare = self.base/"spare"
        saved = self.base/"saved"
        data = b"fs-"+b"a"*32
        for path in (store, spare):
            path.mkdir(mode=0o700)
            (path/"index.json").write_bytes(data)
            (path/"index.json").chmod(0o600)
        self.check_launch_change(f"os.rename({str(store)!r}, {str(saved)!r}); "
                                 f"os.rename({str(spare)!r}, {str(store)!r})", mounted=True)
        self.assertEqual(manifest.read_bytes(), original)
        for path in (saved, store):
            self.assertEqual((path/"index.json").read_bytes(), data)
        store.rename(spare)
        saved.rename(store)
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")

    def test_boot_requires_installed_version_before_launch(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        version = self.env.pop("SYNOPKG_PKGVER")
        for other in (None, "", "0.1.2-8", "0.1.1-6"):
            if other is not None:
                self.env["SYNOPKG_PKGVER"] = other
            for phase in ("", "START"):
                self.assertEqual(self.invoke("start", phase), 4)
                self.assertFalse((self.app/"worker-started").exists())
                self.assertFalse((self.app/"active").exists())
        self.env["SYNOPKG_PKGVER"] = version
        self.assertEqual(self.invoke("start", "START"), 0)
        self.assertEqual(self.invoke("stop", ""), 0)

    def test_boot_status_requires_current_version_but_preserves_outgoing_worker(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        root = self.base/"user disk"
        root.mkdir(mode=0o700)
        manifest = self.registration(root)
        before = manifest.read_bytes()
        store = root/"private-files-v1"
        store.mkdir(mode=0o700)
        index = store/"index.json"
        index.write_bytes(b"fs-"+b"a"*32)
        index.chmod(0o600)
        script = self.scripts/"start-stop-status"
        # As in the adjacent test, substitute only the fixture mount observation.
        script.write_text(script.read_text().replace("    check_media_mount(app, root)\n",
                                                    "    assert root.name == 'user disk'\n"))
        self.assertEqual(self.invoke("start", ""), 0)
        self.assertEqual(self.invoke("status", ""), 0)
        self.assertEqual((self.app/"worker-arguments").read_text().splitlines()[-1],
                         "--require-enrolled-media-root="+str(root))
        version = self.env.pop("SYNOPKG_PKGVER")
        probes = (self.app/"probe-log").read_bytes()
        for other in (None, "", "0.1.2-8"):
            if other is not None:
                self.env["SYNOPKG_PKGVER"] = other
            for phase in ("", "START"):
                self.assertEqual(self.invoke("status", phase), 4)
                self.assertEqual(self.invoke("start", phase), 4)
        self.assertEqual((self.app/"probe-log").read_bytes(), probes)
        self.env["SYNOPKG_PKGVER"] = version
        self.assertEqual(self.invoke("status"), 0)
        self.assertEqual((self.app/"worker-started").read_text(), "worker\n")
        # During upgrade DSM supplies the incoming version to the outgoing hook.
        self.env["SYNOPKG_PKGVER"] = "0.1.2-8"
        self.assertEqual(self.invoke("status", "UPGRADE"), 0)
        self.assertEqual(self.invoke("start", "UPGRADE"), 4)
        self.assertEqual(self.invoke("stop", "UPGRADE"), 0)
        self.assertFalse((self.app/"active").exists())
        self.assertEqual(manifest.read_bytes(), before)
        self.assertEqual(index.read_bytes(), b"fs-"+b"a"*32)

    def test_mounted_catalog_and_exact_launch_argument(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        root = self.base/"user disk"
        root.mkdir(mode=0o700)
        manifest = self.registration(root)
        before = manifest.read_bytes()
        store = root/"private-files-v1"
        store.mkdir(mode=0o700)
        index = store/"index.json"
        index.write_bytes(b"fs-"+b"a"*32)
        index.chmod(0o600)
        self.assertEqual(self.invoke("start"), 4)  # Even a complete local copy is not a mount.
        index.write_bytes(b"wrong-store")
        index.chmod(0o600)
        script = self.scripts/"start-stop-status"
        # Only the disposable copy substitutes the fixture's mount observation.
        script.write_text(script.read_text().replace("    check_media_mount(app, root)\n",
                                                    "    assert root.name == 'user disk'\n"))
        self.assertEqual(self.invoke("start"), 4)
        self.assertFalse((self.app/"worker-started").exists())
        index.write_bytes(b"fs-"+b"a"*32)
        self.assertEqual(self.invoke("start"), 0)
        args = (self.app/"worker-arguments").read_text().splitlines()
        self.assertEqual(args[-1], "--require-enrolled-media-root="+str(root))
        # An outstanding status reply is private to the monitor, never the media.
        name = "running-"+"b"*32
        (self.app/"active"/name).touch(mode=0o600)
        (root/name).write_bytes(b"user data")
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual((root/name).read_bytes(), b"user data")
        self.assertEqual(manifest.read_bytes(), before)
        self.assertEqual(index.read_bytes(), b"fs-"+b"a"*32)

    def interrupted_stop(self):
        self.install()
        self.enroll()
        self.addCleanup(self.invoke, "stop")
        self.assertEqual(self.invoke("start"), 0)
        script = self.scripts/"start-stop-status"
        original = script.read_text()
        # Interrupt only the disposable caller before consuming the monitor's reply.
        script.write_text(original.replace("            if stop:\n",
                                           "            if stop:\n                os._exit(45)\n"))
        try:
            self.assertEqual(self.invoke("stop"), 45)
        finally:
            script.write_text(original)
        result, = self.app.glob("stopped-*")
        self.assertFalse((self.app/"active").exists())
        return result

    def test_stop_retry_archives_only_a_reaped_reply_and_preserves_settings(self):
        result = self.interrupted_stop()
        before = result.stat()
        evidence = {p.name:p.read_bytes() for p in result.iterdir()}
        saved = {p.name:p.read_bytes() for p in self.app.iterdir() if p != result}
        target = self.app/(".retained-"+result.name)
        for op in ("status", "start", "preupgrade", "preuninst"):
            self.assertEqual(self.invoke(op), 4)
        for phase in ("UPGRADE", "UNINSTALL", "START"):
            self.assertEqual(self.invoke("stop", phase), 4)
        for directory in (self.var, self.app):
            fd = os.open(directory, os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self.assertEqual(self.invoke("stop"), 4)
            finally:
                os.close(fd)
        target.mkdir(mode=0o700)
        competing = target.stat()
        self.assertEqual(self.invoke("stop"), 4)
        self.assertTrue(os.path.samestat(competing, target.stat()))
        target.rmdir()
        self.assertEqual(self.invoke("stop"), 0)
        self.assertTrue(os.path.samestat(before, target.stat()))
        self.assertEqual({p.name:p.read_bytes() for p in target.iterdir()}, evidence)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual(self.invoke("preupgrade"), 0)
        self.assertEqual({p.name:p.read_bytes() for p in self.app.iterdir() if p != target}, saved)
        self.assertEqual(self.invoke("start"), 0)
        self.assertEqual(self.invoke("stop"), 0)
        self.assertEqual(self.invoke("status"), 3)
        self.assertEqual({p.name:p.read_bytes() for p in target.iterdir()}, evidence)

    def test_stop_retry_preserves_unproven_or_ambiguous_replies(self):
        result = self.interrupted_stop()
        proof = result/"reaped-v1"
        saved = proof.read_bytes()
        def refused():
            before = result.stat()
            self.assertEqual(self.invoke("stop"), 4)
            self.assertTrue(os.path.samestat(before, result.stat()))
            self.assertFalse((self.app/(".retained-"+result.name)).exists())
        for folder in (self.app/"active", self.app/("stopped-"+"f"*32), result/"extra"):
            folder.mkdir(mode=0o700)
            refused()
            folder.rmdir()
        proof.write_bytes(b"")
        refused()
        proof.write_bytes(b"unexpected")
        refused()
        proof.write_bytes(saved)
        proof.chmod(0o644)
        refused()
        proof.chmod(0o600)
        original = self.base/"proof"
        proof.rename(original)
        refused()  # old-format empty request has no monitor proof
        proof.symlink_to(original)
        refused()
        self.assertTrue(proof.is_symlink())
        proof.unlink()
        proof.write_bytes(saved)
        proof.chmod(0o600)
        refused()  # copied proof does not identify this inode
        self.assertEqual(original.read_bytes(), saved)
