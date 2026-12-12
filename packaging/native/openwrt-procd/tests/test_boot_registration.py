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
                     "extra-stop", "extra-dangling", "foreign-services"):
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
                if case in ("extra-start", "extra-stop", "extra-dangling", "foreign-services"):
                    name, link = {
                        "extra-start": ("S94happy", "../init.d/happy"),
                        "extra-stop": ("K11happy", "../init.d/happy"),
                        "extra-dangling": ("S96happy", "../init.d/not-present"),
                        "foreign-services": ("S94other", "../init.d/other"),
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
                if case in ("exact", "foreign-services"):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                    self.assertIn("(registration only)", result.stdout)
                else:
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("registration check refused", result.stderr)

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
