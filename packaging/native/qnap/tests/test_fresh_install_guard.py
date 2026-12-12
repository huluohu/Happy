"""Execute only the package-owned guard with disposable directories, not QDK."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

QNAP = Path(__file__).resolve().parents[1]


class FreshGuard(unittest.TestCase):
    def test_fresh_target_rejects_ambiguous_registry_bom_without_changes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            registry = root / "qpkg.conf"
            target = root / "Happy"
            for raw in (b"\xef\xbb\xbf[Happy]\r\nEnable = FALSE\r\n[Other]\r\n",
                        b"\xef\xbb\xbf[Other]\n[Unrelated]\n",
                        b"[Other]\r\n[Unrelated]\r\n"):
                with self.subTest(raw=raw):
                    registry.write_bytes(raw)
                    result = subprocess.run(
                        ["/bin/sh", "-c", '. "$1"; happy_qdk_require_fresh_target',
                         "test", str(QNAP / "fresh-install-guard.sh")],
                        env={"QPKG_NAME": "Happy", "SYS_QPKG_INSTALL_PATH": str(root),
                             "SYS_QPKG_DIR": str(target), "SYS_QPKG_CONFIG_FILE": str(registry)},
                        capture_output=True, timeout=3)
                    self.assertEqual(result.stdout, b"")
                    self.assertEqual(registry.read_bytes(), raw)
                    self.assertFalse(os.path.lexists(target))
                    if raw.startswith(b"\xef\xbb\xbf"):
                        self.assertEqual(result.returncode, 1)
                        self.assertIn(b"UTF-8 BOM", result.stderr)
                        self.assertNotIn(b"Enable", result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stderr, b"")

    def test_only_unregistered_absent_target_is_admissible(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target_root = root/"packages"
            target_root.mkdir()
            proposed = target_root/"Happy"
            app, user = root/"application", root/"user-files"
            app.mkdir()
            user.mkdir()
            for directory, label in ((app,"state"), (user,"file")):
                (directory/label).write_bytes(label.encode())
            registry = root/"qpkg.conf"
            registry.write_text("[Unrelated]\nEnable = TRUE\n")
            cmd = ('. "$1"\nshift\nhappy_qdk_check_fresh_target "$@"')
            def run(name="Happy", parent=target_root, target=proposed, conf=registry):
                return subprocess.run(["/bin/sh","-c",cmd,"test",str(QNAP/"fresh-install-guard.sh"),
                                       name,str(parent),str(target),str(conf)],capture_output=True,timeout=3)
            positive=run()
            self.assertEqual(positive.returncode,0,positive.stderr)
            self.assertEqual(positive.stdout,b"")
            for row in ("[Happy]\n", " [ hAPpY ] # retained\n", "[Happy]\nOther=unrelated\n"):
                registry.write_text(row)
                self.assertNotEqual(run().returncode,0)
            registry.write_text("[Unrelated]\n")
            proposed.mkdir()
            marker=proposed/".list"
            marker.write_bytes(b"exact original")
            self.assertNotEqual(run().returncode,0)
            self.assertEqual(marker.read_bytes(),b"exact original")
            marker.unlink()
            proposed.rmdir()
            proposed.symlink_to(root/"missing")
            self.assertNotEqual(run().returncode,0)
            proposed.unlink()
            alias=root/"alias"
            alias.symlink_to(target_root)
            self.assertNotEqual(run(parent=alias,target=alias/"Happy").returncode,0)
            self.assertNotEqual(run(target=app).returncode,0)
            self.assertNotEqual(run(name="AnotherPackage").returncode,0)
            registry.unlink()
            self.assertNotEqual(run().returncode,0)
            os.mkfifo(registry)
            self.assertNotEqual(run().returncode,0)
            registry.unlink()
            registry.symlink_to(root/"unknown")
            self.assertNotEqual(run().returncode,0)
            self.assertFalse(proposed.exists())
            self.assertEqual((app/"state").read_bytes(),b"state")
            self.assertEqual((user/"file").read_bytes(),b"file")

    def test_generator_inserts_guard_ahead_of_vendor_mutation_without_invoking_vendor(self):
        file = QNAP/"prepare-fresh-qinstall.py"
        self.assertTrue(file.is_file(),"missing guarded QDK installer source preparation")
        spec = importlib.util.spec_from_file_location("guard_gen",file)
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        mock = (b"#!/bin/sh\ninit(){\n\t# vendor setup\n\tassign_arch\n\n\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"
                b"\t\ttouch BAD\n\tfi\n}\npre_install(){\n\ttouch BAD\n}\n")
        source=(QNAP/"fresh-install-guard.sh").read_bytes()
        mock += b"cat <<-EOF\n" + gen.REMOVE_CALLBACKS + b"$PKG_PRE_REMOVE\nEOF\n"
        actual=gen.insert_guard(mock,source)
        self.assertIn(source,actual)
        self.assertLess(actual.index(b"happy_qdk_require_fresh_target",actual.index(b"\ninit(){")),
                        actual.index(b"# vendor setup"))
        self.assertIn(b"\n\tassign_arch\n\n\thappy_qdk_require_fresh_target\n",actual)
        self.assertIn(b"\npre_install(){\n\thappy_qdk_require_fresh_target\n",actual)
        self.assertEqual(subprocess.run(["/bin/sh","-n"],input=actual).returncode,0)
        with self.assertRaisesRegex(ValueError,"unexpected vendor"):
            gen.insert_guard(mock+mock,source)
        with self.assertRaisesRegex(ValueError,"vendor"):
            gen.patch_approved(mock,source)


class RemovalGuard(unittest.TestCase):
    # Only render the uninstaller's callback slice. There are no vendor
    # executables, real removal routines, package registry or host services.
    TEMPLATE = rb"""#!/bin/sh
init(){
	assign_arch

	if [ -f $SYS_QPKG_DIR/.list ]; then
		:
	fi
}
pre_install(){
	:
}
cat <<-EOF
#!/bin/sh
if [ -x $SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM ]; then
	$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM stop
	$SYS_INIT_DIR/$QPKG_SERVICE_PROGRAM remove
	$CMD_SLEEP 5
	$CMD_SYNC
fi
$PKG_PRE_REMOVE
echo "\${cleanup_marker:-cleanup}"
EOF
"""

    def test_generated_callbacks_gate_cleanup(self):
        spec = importlib.util.spec_from_file_location("guard_gen", QNAP/"prepare-fresh-qinstall.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        cooked = gen.insert_guard(self.TEMPLATE, (QNAP/"fresh-install-guard.sh").read_bytes())
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            installed, init = root/"Happy", root/"init"
            installed.mkdir()
            init.mkdir()
            hook, alias = installed/"Happy.sh", init/"Happy.sh"
            volume = root/"volume"
            volume.symlink_to(root, target_is_directory=True)
            env = dict(PATH="/usr/bin:/bin", SYS_INIT_DIR=str(init), SYS_QPKG_DIR=str(installed),
                       QPKG_SERVICE_PROGRAM="Happy.sh", CMD_SLEEP=":", CMD_SYNC=":")
            hook.write_text('#!/bin/sh\n[ "$0" = "$EXPECTED_HOOK" ] || exit 87\necho "$1"\ncase "$1" in stop) exit "$STOP";; remove) exit "$REMOVE";; *) exit 98;; esac\n')
            hook.chmod(0o755)
            alias.symlink_to(hook)

            def check(code, output, stop=0, remove=0, routine=""):
                script = subprocess.run(["/bin/sh"], input=cooked, env=dict(env, PKG_PRE_REMOVE=routine),
                                        capture_output=True, check=True, timeout=3).stdout
                result = subprocess.run(["/bin/sh"], input=script, env=dict(env, STOP=str(stop), REMOVE=str(remove), EXPECTED_HOOK=str(hook)),
                                        capture_output=True, timeout=3)
                self.assertEqual(result.returncode, code, result.stdout)
                self.assertEqual(result.stdout.splitlines(), output)

            with self.subTest("settled"):
                check(0, [b"stop", b"remove", b"cleanup"])
            for routine, code, lines in (
                    ("false", 1, []),
                    ("{\n echo pre; (exit 23)\n}", 23, [b"pre"]),
                    ("# no package-specific cleanup", 0, [b"cleanup"]),
                    ("{\n echo pre; cleanup_marker=continued\n}", 0, [b"pre", b"continued"])):
                with self.subTest(routine=routine):
                    check(code, [b"stop", b"remove", *lines], routine=routine)
            with self.subTest("equivalent alias resolves to the installed script"):
                alias.unlink()
                alias.symlink_to(volume/"Happy"/"Happy.sh")
                check(0, [b"stop", b"remove", b"cleanup"])
                alias.unlink()
                alias.symlink_to(hook)
            with self.subTest("stop refused"):
                check(7, [b"stop"], stop=7)
            with self.subTest("remove refused"):
                check(9, [b"stop", b"remove"], remove=9)
            hook.chmod(0o644)
            with self.subTest("not executable"):
                check(1, [])
            hook.chmod(0o755)
            alias.unlink()
            with self.subTest("missing"):
                check(1, [])
            alias.symlink_to(root/"missing")
            with self.subTest("dangling"):
                check(1, [])
            alias.unlink()
            unrelated = root/"unrelated"
            unrelated.write_text("#!/bin/sh\necho unexpected\n")
            unrelated.chmod(0o755)
            alias.symlink_to(unrelated)
            with self.subTest("wrong package"):
                check(1, [])
            alias.unlink()
            alias.symlink_to(hook)
            hook.unlink()
            hook.symlink_to(unrelated)
            with self.subTest("package script replaced by a link"):
                check(1, [])
