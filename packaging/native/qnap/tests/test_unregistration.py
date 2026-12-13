"""Only generated link/callback fragments, with trace instead of removal."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("unregister", HERE/"prepare-fresh-qinstall.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class Unregister(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.package, self.init, self.start, self.end = [root/name for name in ("Happy", "init", "start", "stop")]
        for d in (self.package, self.init, self.start, self.end):
            d.mkdir()
        self.hook = self.package/"Happy.sh"
        self.hook.write_text("#!/bin/sh\necho \"$1\"\n")
        self.hook.chmod(0o755)
        self.service = self.init/"Happy.sh"
        self.boot = self.start/"QS101Happy"
        self.shutdown = self.end/"QK899Happy"
        self.env = dict(PATH="/bin:/usr/bin", SYS_QPKG_DIR=str(self.package),
                        SYS_INIT_DIR=str(self.init), SYS_STARTUP_DIR=str(self.start),
                        SYS_SHUTDOWN_DIR=str(self.end), QPKG_NAME="Happy",
                        QPKG_SERVICE_PROGRAM="Happy.sh", QPKG_RC_NUM="101",
                        CMD_SLEEP=":", CMD_SYNC=":", CMD_RM="trace_only")

    def test_fresh_target_refuses_orphaned_priorities_without_touching_other_products(self):
        foreign = self.start/"QS102OtherHappy"
        foreign.symlink_to(self.init/"OtherHappy.sh")
        script = guard.SERVICE_CHECKS+b"\nhappy_qdk_require_unused_links\n"
        def check():
            return subprocess.run(["/bin/sh"], input=script, env=self.env, capture_output=True, timeout=3)
        self.assertEqual(check().returncode, 0)
        for d, name in ((self.start, "QS100Happy"), (self.end, "QK900Happy")):
            with self.subTest(name=name):
                old = d/name
                old.symlink_to(self.service)
                self.assertEqual(check().returncode, 1)
                self.assertTrue(old.is_symlink())
                self.assertTrue(foreign.is_symlink())
                old.rename(d/"saved")
                self.assertEqual(check().returncode, 0)

    def test_only_installed_exact_links_reach_tracer(self):
        self.service.symlink_to(self.hook)
        self.boot.symlink_to(self.service)
        self.shutdown.symlink_to(self.service)
        other = self.start/"QS101OtherHappy"
        other.symlink_to(self.init/"OtherHappy.sh")
        # Retain only an inert marker for the package-tree cleanup boundary.
        template = (guard.CHECKED_CALLBACKS + guard.CHECKED_PRE_REMOVE +
                    guard.CLEANUP_HEADER + b"echo tree\n" + guard.REMOVE_LINKS)
        checked = guard.guard_unregistration(template)
        self.assertNotIn(b"$CMD_FIND", checked)
        self.assertNotIn(b"$CMD_XARGS", checked)
        with self.assertRaises(ValueError):
            guard.guard_unregistration(template+guard.REMOVE_LINKS)

        def check(expected, before=":"):
            render = subprocess.run(["/bin/sh"], input=b"cat <<-EOF\n"+checked+b"\nEOF\n",
                                    env=dict(self.env, PKG_PRE_REMOVE=before), capture_output=True, check=True, timeout=3)
            trace = b'trace_only() { echo "trace $*"; }\n'
            result = subprocess.run(["/bin/sh"], input=trace+render.stdout, env=self.env,
                                    capture_output=True, timeout=3, text=False)
            self.assertEqual(result.returncode, 0 if "tree" in expected else 1, result.stderr)
            self.assertEqual(result.stdout.decode().splitlines(), expected)
            self.assertTrue(other.is_symlink())
        check(["stop", "remove", "tree", "trace -f "+str(self.boot), "trace -f "+str(self.shutdown),
               "trace -f "+str(self.service)])
        for link in (self.boot, self.shutdown, self.service):
            with self.subTest(link=link):
                target = link.readlink()
                link.rename(link.with_suffix(".saved"))
                check([])
                link.symlink_to(other)
                check([])
                link.unlink()
                link.symlink_to(str(target)+"\n")
                check([])
                link.unlink()
                link.with_suffix(".saved").rename(link)
        check(["stop", "remove"], 'mv "$SYS_STARTUP_DIR/QS101Happy" "$SYS_STARTUP_DIR/moved"')
