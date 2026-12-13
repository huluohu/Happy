"""Read-only shell contract over real local inodes, not a router boot test."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "check-boot-registration.sh"


class BootRegistration(unittest.TestCase):
    def test_exact_aliases_and_package_target_are_required(self):
        for case in ("exact", "missing-stop", "wrong-stop", "absolute-stop",
                     "newline-stop", "missing-start", "changed-target",
                     "linked-target", "unsafe-parent", "unsafe-target", "extra-start",
                     "extra-stop", "extra-dangling", "foreign-services", "foreign-suffix",
                     "short-start", "long-stop", "renamed", "renamed-absolute"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                local = Path(temp) / "etc"
                startup, targets = local / "rc.d", local / "init.d"
                for directory in (local, startup, targets):
                    directory.mkdir(mode=0o755)
                    directory.chmod(0o755)
                start, stop = startup / "S95happy", startup / "K10happy"
                target = targets / "happy"
                original = b"#!/bin/sh\nexit 0\n"
                target.write_bytes(original)
                target.chmod(0o755)
                (targets / "other").write_bytes(original)
                start.symlink_to("../init.d/happy")
                if case != "missing-stop":
                    stop.symlink_to({"wrong-stop": "../init.d/other", "absolute-stop": str(target),
                                     "newline-stop": "../init.d/happy\n"}.get(case, "../init.d/happy"))
                if case == "missing-start":
                    start.unlink()
                if case == "changed-target":
                    target.write_bytes(original + b"# replacement\n")
                if case == "linked-target":
                    target.unlink()
                    target.symlink_to("other")
                if case == "unsafe-parent":
                    startup.chmod(0o775)
                if case == "unsafe-target":
                    target.chmod(0o775)
                extra = None
                if case in ("extra-start", "extra-stop", "extra-dangling", "foreign-services",
                            "foreign-suffix", "short-start", "long-stop", "renamed", "renamed-absolute"):
                    name, link = {
                        "extra-start": ("S94happy", "../init.d/happy"),
                        "extra-stop": ("K11happy", "../init.d/happy"),
                        "extra-dangling": ("S96happy", "../init.d/not-present"),
                        "foreign-services": ("S94other", "../init.d/other"),
                        "foreign-suffix": ("S94unhappy", "../init.d/other"),
                        "short-start": ("S9happy", "../init.d/missing"),
                        "long-stop": ("K100happy", "../init.d/other"),
                        "renamed": ("S99legacy", "../init.d/happy"),
                        "renamed-absolute": ("K1legacy", str(target)),
                    }[case]
                    extra = startup / name
                    extra.symlink_to(link)
                if case in ("wrong-stop", "absolute-stop", "newline-stop"):
                    # Both actual link nodes pass stock rc.common's enabled
                    # predicate even if the target is unrelated or missing.
                    old = subprocess.run(
                        ["/bin/sh", "-c", '[ -L "$1" ] && [ -L "$2" ]',
                         "stock-enabled-guard", str(start), str(stop)], timeout=3)
                    self.assertEqual(old.returncode, 0)
                digest = hashlib.sha256(original).hexdigest()
                # The tracked script is unchanged except for mapping the stock
                # paths and root UID/GID to this ordinary-process fixture.
                source = SCRIPT.read_text()
                source = source.replace("=/etc/", "=" + str(local) + "/").replace(
                    "protected_dir /etc", "protected_dir " + str(local)).replace(
                    "0:0:", f"{os.geteuid()}:{os.getegid()}:")
                observed = (local, startup, targets, start, stop, target) + ((extra,) if extra else ())
                before = self.shape(observed)
                result = subprocess.run(["/bin/sh", "-s", "--", digest], input=source, text=True,
                                        capture_output=True, timeout=3)
                self.assertEqual(self.shape(observed), before)
                if case in ("exact", "foreign-services", "foreign-suffix"):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                    self.assertIn("(registration only)", result.stdout)
                else:
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("registration check refused", result.stderr)

    def test_maintenance_requires_boot_and_runtime_unregistration(self):
        for case in ("clear", "other", "start", "stop", "dangling", "legacy", "wrong-init", "running",
                     "registered-stopped", "unavailable", "timeout", "missing", "partial", "restarted", "relinked"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                local = root / "etc"
                startup, targets = local / "rc.d", local / "init.d"
                for directory in (local, startup, targets):
                    directory.mkdir()
                    directory.chmod(0o755)
                target = targets / "happy"
                target.write_bytes(b"#!/bin/sh\nexit 98\n")
                target.chmod(0o755)
                approved = hashlib.sha256(target.read_bytes()).hexdigest()
                if case == "wrong-init":
                    approved = "0"*64
                if case in ("start", "stop", "dangling", "other", "legacy"):
                    name = {"start": "S95happy", "stop": "K10happy",
                            "dangling": "S97happy", "other": "S95other", "legacy": "S123backup"}[case]
                    alias = {"other": "other", "dangling": "missing"}.get(case, "happy")
                    (startup / name).symlink_to("../init.d/" + alias)
                # Only the manager is stubbed; timeouts, hash and local files are real.
                ubus = root / "ubus"
                ubus.write_text(r"""#!/bin/sh
[ "$#" = 4 ] && [ "$1 $2 $3" = "call service list" ] && [ "$4" = '{"name":"happy"}' ] || exit 88
echo query >> "$TRACE"
count=$(wc -l < "$TRACE")
case "$TEST:$count" in
    unavailable:*) echo '{}'; exit 1 ;;
    timeout:*) echo '{}'; exec sleep 12 ;;
    missing:*) exit 0 ;;
    partial:*) echo '{'; exit 0 ;;
    running:*|restarted:2) echo '{"happy":{"instances":{"instance1":{"running":true}}}}'; exit 0 ;;
    registered-stopped:*) echo '{"happy":{"instances":{"instance1":{"running":false}}}}'; exit 0 ;;
    relinked:2) ln -s ../init.d/happy "$ALIAS" ;;
esac
printf '{\n}\n'
""")
                ubus.chmod(0o755)
                source = SCRIPT.read_text().replace("=/etc/", "=" + str(local) + "/").replace(
                    "protected_dir /etc", "protected_dir " + str(local)).replace(
                    "0:0:", f"{os.geteuid()}:{os.getegid()}:").replace(
                    "PATH=/usr/sbin", f"PATH={root}:/usr/sbin")
                trace = root / "calls"
                result = subprocess.run(["/bin/sh", "-s", "--", "--maintenance", approved],
                                        input=source, capture_output=True, timeout=6, text=True,
                                        env={**os.environ, "TEST": case, "TRACE": str(trace),
                                             "ALIAS": str(startup / "S95happy")})
                if case in ("clear", "other"):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(trace.read_text().splitlines(), ["query", "query"])
                    self.assertIn("registration only", result.stdout)
                else:
                    self.assertEqual((result.returncode, result.stdout), (1, ""))
                    if case in ("wrong-init", "start", "stop", "dangling", "legacy"):
                        self.assertFalse(trace.exists())

    @staticmethod
    def shape(paths):
        snapshots = {}
        for path in paths:
            try:
                st = path.lstat()
            except FileNotFoundError:
                continue
            content = os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
            snapshots[path] = (st.st_mode, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, content)
        return snapshots


if __name__ == "__main__":
    unittest.main()
