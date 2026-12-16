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

    def test_other_package_registration_cannot_reserve_the_fresh_target(self):
        # No installed tree or service link remains. A different section may
        # still name exactly the install path or callback QDK would publish.
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            base = root/"vol.1=old"
            base.mkdir()
            target = base/"Happy"
            registry = root/"qpkg.conf"
            env = dict(QPKG_NAME="Happy", SYS_QPKG_INSTALL_PATH=str(base),
                       SYS_QPKG_DIR=str(target), SYS_QPKG_CONFIG_FILE=str(registry))
            def check(fields, allowed):
                raw = ("[OldPackage]\r\nEnable = FALSE\r\n"+fields+"\r\n[Other]\r\n").encode()
                registry.write_bytes(raw)
                before = registry.stat()
                result = subprocess.run(
                    ["/bin/sh", "-c", '. "$1"; happy_qdk_require_fresh_target; printf admitted',
                     "test", str(QNAP/"fresh-install-guard.sh")],
                    env=env, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 0 if allowed else 1, result.stderr)
                self.assertEqual(result.stdout, b"admitted" if allowed else b"")
                self.assertNotIn(str(target).encode(), result.stderr)
                self.assertEqual(registry.read_bytes(), raw)
                self.assertEqual(registry.stat().st_ctime_ns, before.st_ctime_ns)
                self.assertEqual(list(base.iterdir()), [])
            for fields in (f"Install_Path = {target}", f"\tinstall_path={target}/  ",
                           f"Shell = {target}/Happy.sh", f" Alt_Shell\t= {target}/Happy.sh\t",
                           f"Shell={target}/Happy.sh\r\nShell=/unrelated/Other.sh",
                           f"Install_Path={base}/./Happy",
                           f"Install_Path={base}//././Happy///",
                           f"Shell={base}/./Happy/./Happy.sh",
                           f"Alt_Shell={base}//./Happy//Happy.sh"):
                with self.subTest(fields=fields):
                    check(fields, False)
            check(f"Install_Path = {target}Tools\r\nShell = {target}/Happy.sh.old\r\n"
                  f"Alt_Shell = {root}/./volX1=old//Happy/Happy.sh\r\n"
                  f"Description = {target}\r\n# Shell = {target}/Happy.sh", True)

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

    def test_fresh_directory_claim_is_exclusive_before_package_hooks(self):
        spec = importlib.util.spec_from_file_location("guard_gen", QNAP/"prepare-fresh-qinstall.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        source = (QNAP/"fresh-install-guard.sh").read_bytes()
        anchor = b"\n\t$CMD_MKDIR -p $SYS_QPKG_DIR\n"
        template = RemovalGuard.TEMPLATE.replace(anchor, b"\n\tstore_fixture\n" + anchor + b"\techo pre-hook\n")
        program = gen.insert_guard(template, source).split(b"\ncat <<-EOF", 1)[0]
        # Simulate the intervening QDK build-field write, not a second
        # pre-install admission. Never run vendor callbacks or extraction.
        program += rb"""
CMD_MKDIR=/bin/mkdir
store_fixture(){
    printf '[Happy]\nBuild = fixture\n' >> "$SYS_QPKG_CONFIG_FILE" || exit 2
    case "$mode" in
        occupied) mkdir "$SYS_QPKG_DIR" && echo retained > "$SYS_QPKG_DIR/keep" || exit 2 ;;
        linked) ln -s "$other" "$SYS_QPKG_DIR" || exit 2 ;;
        parent) mv "$SYS_QPKG_INSTALL_PATH" "$old" && ln -s "$other" "$SYS_QPKG_INSTALL_PATH" || exit 2 ;;
    esac
}
pre_install
echo extract
"""
        for mode in ("clean", "occupied", "linked", "parent", "full"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                base, other, registry = root/"base", root/"elsewhere", root/"registry"
                base.mkdir()
                other.mkdir()
                registry.write_bytes(b"[Other]\n")
                script = program
                if mode == "full":
                    script = (b'full(){ echo ENOSPC >&2; return 1; }\n'
                              + program.replace(b"/bin/mkdir", b"full"))
                env = dict(PATH="/bin:/usr/bin", mode=mode, other=str(other), old=str(root/"old"),
                           SYS_QPKG_INSTALL_PATH=str(base), SYS_QPKG_DIR=str(base/"Happy"),
                           SYS_QPKG_CONFIG_FILE=str(registry), QPKG_NAME="Happy")
                result = subprocess.run(["/bin/sh"], input=script, env=env, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 0 if mode == "clean" else 1, result.stderr)
                self.assertEqual(result.stdout, b"pre-hook\nextract\n" if mode == "clean" else b"")
                self.assertEqual(registry.read_bytes(), b"[Other]\n[Happy]\nBuild = fixture\n")
                self.assertEqual(list(other.iterdir()), [])
                if mode == "clean":
                    self.assertEqual(list((base/"Happy").iterdir()), [])
                elif mode == "occupied":
                    self.assertEqual((base/"Happy"/"keep").read_bytes(), b"retained\n")
                elif mode == "linked":
                    self.assertEqual(os.readlink(base/"Happy"), str(other))
                elif mode == "parent":
                    self.assertEqual(os.readlink(base), str(other))
                    self.assertEqual(list((root/"old").iterdir()), [])
                else:
                    self.assertIn(b"ENOSPC", result.stderr)
                    self.assertFalse((base/"Happy").exists())
        for wrong in (template.replace(anchor, b"\n"), template + anchor):
            with self.assertRaisesRegex(ValueError, "unexpected vendor"):
                gen.insert_guard(wrong, source)

    def test_generator_inserts_guard_ahead_of_vendor_mutation_without_invoking_vendor(self):
        file = QNAP/"prepare-fresh-qinstall.py"
        self.assertTrue(file.is_file(),"missing guarded QDK installer source preparation")
        spec = importlib.util.spec_from_file_location("guard_gen",file)
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        mock = (b"#!/bin/sh\ninit(){\n\t# vendor setup\n\tassign_arch\n\n\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"
                b"\t\ttouch BAD\n\tfi\n}\npre_install(){\n\t$CMD_MKDIR -p $SYS_QPKG_DIR\n\ttouch BAD\n}\n")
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
	$CMD_MKDIR -p $SYS_QPKG_DIR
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

    def test_checked_package_cleanup_never_uses_shared_scratch_or_copies_files(self):
        spec = importlib.util.spec_from_file_location("guard_gen", QNAP/"prepare-fresh-qinstall.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        installed = "/owned-test/verified package/Happy"
        stub = r"""
happy_qdk_removal_ready() { [ "$APPROVED" = yes ]; }
which() { [ "$1" = rsync ]; }
mkdir_stub() { printf '%s\n' 'unexpected scratch'; return 51; }
rsync() { printf '%s\n' 'unexpected rsync'; return 52; }
remove_stub() {
    printf '%s|%s\n' "$1" "$2"
    [ "$#" = 2 ] && [ "$1" = -fr ] && [ "$2" = "$SYS_QPKG_DIR" ] && [ "$RM_OK" = yes ]
}
CMD_MKDIR=mkdir_stub
CMD_RM=remove_stub
"""
        for approved, ok, code, expected in (
                ("yes", "yes", 0, "-fr|"+installed+"\n"),
                ("no", "yes", 1, ""),
                ("yes", "no", 1, "-fr|"+installed+"\n")):
            with self.subTest(approved=approved, ok=ok):
                result = subprocess.run(
                    ["/bin/sh", "-ec", stub + gen.CHECKED_TREE_CLEANUP.decode("ascii")],
                    env=dict(APPROVED=approved, RM_OK=ok, SYS_QPKG_DIR=installed),
                    capture_output=True, timeout=3)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(result.stdout, expected.encode("ascii"))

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


class RegistrationGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("guard_gen", QNAP/"prepare-fresh-qinstall.py")
        cls.gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.gen)
        # Only the reviewed registration fragments, never an actual installer.
        cls.template = (b"\npre_install(){\n\tstop_service\n}\nlink_start_stop_script(){\n"
                        + cls.gen.SERVICE_LINKS + b"}\nmain(){\n\tset_progress_begin\n}\n")
        cls.cooked = cls.gen.guard_registration(cls.template)

    def test_only_exact_fresh_registration_is_transformed(self):
        self.assertNotIn(b"\n\tstop_service\n", self.cooked)
        self.assertNotIn(b"$CMD_LN -sf", self.cooked)
        self.assertIn(b"\n\t\thappy_qdk_register_links || exit 1\n", self.cooked)
        with self.assertRaises(ValueError):
            self.gen.guard_registration(self.template.replace(b"stop_service", b"unknown"))
        with self.assertRaises(ValueError):
            self.gen.guard_registration(self.template + self.gen.SERVICE_LINKS)

    def test_capability_refusal_is_before_progress_or_mutation(self):
        for usage, accepted in (("Usage: ln [-sfnbTv] TARGET LINK", True),
                                ("Usage: ln [-sfnbv] TARGET LINK", False),
                                ("-T not supported", False), ("", False)):
            with self.subTest(usage=usage):
                script = self.cooked.replace(b"/bin/ln --help", ("echo '"+usage+"'").encode())
                script += (b"\nhappy_qdk_require_unused_links(){ echo checked; }\n"
                           b"set_progress_begin(){ echo begin; }\nmain\n")
                got = subprocess.run(["/bin/sh"], input=script, capture_output=True, timeout=3)
                self.assertEqual(got.returncode == 0, accepted)
                self.assertEqual(got.stdout, b"checked\nbegin\n" if accepted else b"")
                if not accepted:
                    self.assertIn(b"support -T", got.stderr)

    def test_both_targets_never_stop_or_replace_existing_links(self):
        for arch in ("x86_64", "arm_64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                package, init, start, stop = (root/name for name in ("Happy", "init", "start", "stop"))
                for directory in (package, init, start, stop):
                    directory.mkdir()
                hook = package/"Happy.sh"
                hook.write_bytes(b"not executed\n")
                service, boot, end = init/"Happy.sh", start/"QS101Happy", stop/"QK899Happy"
                env = dict(SYS_CPU_ARCH=arch, QPKG_NAME="Happy", QPKG_RC_NUM="101",
                           QPKG_SERVICE_PROGRAM="Happy.sh", SYS_QPKG_DIR=str(package),
                           SYS_INIT_DIR=str(init), SYS_STARTUP_DIR=str(start), SYS_SHUTDOWN_DIR=str(stop))
                script = self.cooked + (b"\nstop_service(){ echo wrong; }\nset_progress_begin(){ echo began; }\n"
                                        b"main\npre_install\nlink_start_stop_script\necho registered\n")

                def run(code, output, source=script):
                    got = subprocess.run(["/bin/sh"], input=source, env=env, capture_output=True, timeout=3)
                    self.assertEqual(got.returncode, code, got.stderr)
                    self.assertEqual(got.stdout, output)

                service.write_bytes(b"unrelated")
                run(1, b"")
                self.assertEqual(service.read_bytes(), b"unrelated")
                service.unlink()
                boot.symlink_to(root/"absent")
                run(1, b"")
                self.assertTrue(boot.is_symlink())
                boot.unlink()
                end.mkdir()
                run(1, b"")
                self.assertEqual(list(end.iterdir()), [])
                end.rmdir()
                run(0, b"began\nregistered\n")
                self.assertEqual(os.readlink(service), str(hook))
                for link in (boot, end):
                    self.assertEqual(os.readlink(link), str(service))
                run(1, b"")
                for link in (boot, end, service):
                    link.unlink()
                # A directory claimed after the last existence check must not
                # receive an unwanted nested Happy.sh, even on failed install.
                late = script.replace(b'/bin/ln -sT "$service" "$SYS_STARTUP_DIR/QS101Happy"',
                                      b'/bin/mkdir "$SYS_STARTUP_DIR/QS101Happy" || exit 2\n    '
                                      b'/bin/ln -sT "$service" "$SYS_STARTUP_DIR/QS101Happy"')
                run(1, b"began\n", late)
                self.assertEqual(list(boot.iterdir()), [])
                self.assertEqual(os.readlink(service), str(hook))
                self.assertFalse(os.path.lexists(end))
                self.assertEqual(hook.read_bytes(), b"not executed\n")
