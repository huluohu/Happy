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

    def test_service_bytes_are_pinned_for_both_callbacks(self):
        # Render only the callback section. Nothing deletes package assets.
        self.service.symlink_to(self.hook)
        original = b'#!/bin/sh\necho "$1"\nif [ "$1" = "$CHANGE" ]; then echo "# changed" >> "$0"; fi\n'
        self.hook.write_bytes(original)
        pin = guard.QDK.digest(original)
        writer = guard.REMOVAL_WRITER
        template = writer[writer.index(b'    identity='):writer.index(b'    "$CMD_CAT"')]
        source = template + b"cat <<-EOF\n" + guard.CHECKED_CALLBACKS + b"EOF\n"
        with self.assertRaises(ValueError):
            guard.guard_removal_service(source + source)
        render = guard.guard_removal_service(source)

        def emit(vendor="", actor="", valid=True):
            env = dict(self.env, SYS_CPU_ARCH="x86_64", happy_actor_v1=actor, happy_vendor_v1=vendor)
            r = subprocess.run(["/bin/sh"], input=render, env=env, capture_output=True, timeout=3)
            self.assertEqual(r.returncode == 0, valid, r.stderr)
            if valid:
                self.assertIn(pin.encode(), r.stdout)
            else:
                self.assertFalse(r.stdout)
            return r.stdout

        def trace(script, ok, expected, change=""):
            r = subprocess.run(["/bin/sh"], input=script, env=dict(self.env, CHANGE=change),
                               capture_output=True, timeout=3)
            self.assertEqual((r.returncode == 0, r.stdout.splitlines()), (ok, expected), r.stderr)

        vendor = guard.QDK.vendor_config("x86_64", "a"*64, "b"*64, pin).decode().split('"')[1]
        actor = guard.QDK.actor_config("x86_64", "a"*64, "b"*64, pin, "c"*64, "d"*64).decode().split('"')[1]
        for invalid in ("", vendor+":", vendor.replace(pin, "A"*64), vendor[:-1],
                        vendor.replace(pin, "e"*64), vendor.replace("x86_64", "arm_64")):
            emit(invalid, valid=False)
        emit(vendor, actor, valid=False)
        for script in (emit(vendor), emit(actor=actor)):
            trace(script, True, [b"stop", b"remove"])
            for action, seen in (("stop", [b"stop"]), ("remove", [b"stop", b"remove"])):
                trace(script, False, seen, action)
                self.hook.write_bytes(original)
            self.hook.write_bytes(original+b"# drift\n")
            trace(script, False, [])
            self.hook.write_bytes(original)
            alias = self.package/"alias"
            alias.hardlink_to(self.hook)
            trace(script, False, [])
            alias.unlink()
            self.hook.chmod(0o775)
            trace(script, False, [])
            self.hook.chmod(0o755)
        saved = self.package/"saved"
        self.hook.rename(saved)
        self.hook.write_bytes(original)
        self.hook.chmod(0o755)
        trace(script, False, [])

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

    def test_package_mounts_or_directory_changes_block_recursive_removal(self):
        self.service.symlink_to(self.hook)
        self.boot.symlink_to(self.service)
        self.shutdown.symlink_to(self.service)
        self.hook.write_text("""#!/bin/sh
echo "$1"
if [ "$MODE" = stop ]; then printf "%s" "$NESTED" >> "$MOUNTS"; fi
if [ "$MODE" = "lost-$1" ]; then echo foreign > "$REGISTRY"; fi
""")
        root = self.package.parent
        registry = root/"fixture.conf"
        self.env.update(CMD_GETCFG="read_fixture", SYS_QPKG_CONFIG_FILE=str(registry),
                        SYS_RSS_IMG_DIR=str(root/"icons"), QPKG_VER="1.2.3", QTS_MINI_VERSION="5.1.0")
        mounts = root/"fixture.mountinfo"
        def row(path, number=8):
            return f"{number} 1 8:2 / {path} rw shared:4 - ext4 /dev/example rw\n"
        normal = row("/", 1) + row(root, 2) + row(str(self.package)+"Extra", 3)
        normal += row(str(root)+r"/Family\040Files/Happy", 4) + row(root/"state", 5)
        nested = row(str(self.package)+r"/My\040Files/Example\134Child")
        template = (guard.CHECKED_CALLBACKS + guard.CHECKED_PRE_REMOVE +
                    guard.CLEANUP_HEADER + guard.OLD_TREE_CLEANUP + guard.REMOVE_LINKS +
                    b'$CMD_RM -f "$SYS_RSS_IMG_DIR/${QPKG_NAME}.gif"\n'
                    b'$CMD_RM -f "$SYS_RSS_IMG_DIR/${QPKG_NAME}_80.gif"\n'
                    b'$CMD_RM -f "$SYS_RSS_IMG_DIR/${QPKG_NAME}_gray.gif"\n')
        checked = guard.guard_removal_tree(guard.guard_unregistration(template))
        self.assertEqual(checked.count(b'$CMD_RM -fr "$SYS_QPKG_DIR"'), 1)
        self.assertEqual(checked.count(b'rsync -a --delete /tmp/qpkg_blankdir "$SYS_QPKG_DIR"'), 1)
        # All cleanup tools are inert traces; no vendor binary or mount.
        checked = checked.replace(b"/proc/self/mountinfo", str(mounts).encode())
        checked = checked.replace(b"rsync -a --delete", b"trace_copy -a --delete")
        generate = b'identity=$(/bin/stat -c "%d:%i" "$SYS_QPKG_DIR")\ncat <<-EOF\n'+checked+b"\nEOF\n"
        script = subprocess.run(["/bin/sh"], input=generate, env=dict(
            self.env, CMD_MKDIR="trace_mkdir", CMD_SYNC="trace_sync", PKG_PRE_REMOVE="before_cleanup"),
            capture_output=True, check=True, timeout=3).stdout
        # Registration constants must be rendered at install time. An
        # independent uninstall shell inherits none of the installer variables.
        for fixed in (f'registry="{registry}"', 'reader="read_fixture"',
                      'version="1.2.3"', 'minimum="5.1.0"', f'target="{self.package}"'):
            self.assertIn(fixed.encode(), script)
        for name in ("SYS_QPKG_CONFIG_FILE", "CMD_GETCFG", "QPKG_VER", "QTS_MINI_VERSION", "SYS_QPKG_DIR"):
            self.assertNotIn(("$"+name).encode(), script)
        trace = rb"""
read_fixture() {
    [ "$#" = 4 ] && [ "$1" = Happy ] && [ "$3" = -f ] && [ "$4" = "$REGISTRY" ] || return 1
    read -r owner < "$4" || return 1
    [ "$owner" = Happy ] || return 1
    case "$2" in
        Name) value=Happy ;;
        Version) value=1.2.3 ;;
        FW_Ver_Min) value=5.1.0 ;;
        Install_Path) value=$FIXTURE_TARGET ;;
        Shell) value=$FIXTURE_TARGET/Happy.sh ;;
        RC_Number) value=101 ;;
        *) return 1 ;;
    esac
    [ "$MODE" != "wrong-$2" ] || value=wrong
    [ "$MODE" != "missing-$2" ] || return 0
    echo "$value"
    [ "$MODE" != "during-read" ] || { echo changed >> "$4"; }
    [ "$MODE" != "ambiguous-$2" ] || echo
    [ "$MODE" != "error-$2" ]
}
which(){ [ "$MODE" != no_copy ]; }
trace_sync(){ [ "$MODE" != sync ]; }
before_cleanup(){
    if [ "$MODE" = lost-remove ]; then echo unexpected-before-cleanup; fi
    if [ "$MODE" = lost-before ]; then echo foreign > "$REGISTRY"; fi
    if [ "$MODE" = late ]; then printf '%s' "$NESTED" >> "$MOUNTS"; fi; }
trace_mkdir(){
    echo mkdir
    if [ "$MODE" = during ]; then printf '%s' "$NESTED" >> "$MOUNTS"; fi
    [ "$MODE" != mkdir ]
}
trace_copy(){
    echo copy
    if [ "$MODE" = lost-copy ]; then echo foreign > "$REGISTRY"; fi
    if [ "$MODE" = after ]; then printf '%s' "$NESTED" >> "$MOUNTS"; fi
    [ "$MODE" != copy ]
}
trace_only(){
    echo "$1"
    case "$MODE:$2" in
        lost-tree:*/Happy|lost-alias:*/QS101Happy|lost-service:*/Happy.sh|lost-icon:*/Happy.gif)
            echo foreign > "$REGISTRY" ;;
    esac
    [ "$MODE" != tree ]
}
"""
        def check(data, expected, mode="", ok=False):
            registry.write_text("foreign\n" if mode=="unregistered" else "Happy\n")
            if data is not None:
                mounts.write_text(data)
            result = subprocess.run(["/bin/sh"], input=trace+script, capture_output=True, timeout=4,
                                    env=dict(PATH="/bin:/usr/bin", MODE=mode, MOUNTS=str(mounts), NESTED=nested,
                                             REGISTRY=str(registry), FIXTURE_TARGET=str(self.package)))
            self.assertEqual(result.returncode == 0, ok, result.stderr)
            self.assertEqual(result.stdout.decode().splitlines(), expected)
        callbacks = ["stop", "remove"]
        tail = ["-fr"] + ["-f"]*6
        for invalid in (None, "", "broken\n", row(root), normal + row(self.package), normal + nested,
                        normal + row(str(self.package)+r"/bad\999"), normal + "8 1 8:2 / /bad rw\n"):
            with self.subTest(invalid=invalid):
                check(invalid, [])
        check(normal, callbacks + ["mkdir", "copy"] + tail, ok=True)
        check(normal, callbacks + tail, mode="no_copy", ok=True)
        check(normal, ["stop"], mode="stop")
        for field in ("Name", "Version", "FW_Ver_Min", "Install_Path", "Shell", "RC_Number"):
            for fault in ("wrong", "missing", "error", "ambiguous"):
                with self.subTest(field=field, fault=fault):
                    check(normal, [], mode=fault+"-"+field)
        for mode, expected in (("unregistered", []), ("during-read", []), ("lost-stop", ["stop"]),
                               ("lost-remove", callbacks), ("lost-before", callbacks),
                               ("lost-copy", callbacks + ["mkdir", "copy"]),
                               ("lost-tree", callbacks + ["mkdir", "copy", "-fr"]),
                               ("lost-alias", callbacks + ["mkdir", "copy"] + tail[:2]),
                               ("lost-service", callbacks + ["mkdir", "copy"] + tail[:4]),
                               ("lost-icon", callbacks + ["mkdir", "copy"] + tail[:5])):
            with self.subTest(mode=mode):
                check(normal, expected, mode=mode)
        for mode, events in (("sync", []), ("late", []), ("mkdir", ["mkdir"]), ("during", ["mkdir"]),
                             ("copy", ["mkdir", "copy"]), ("after", ["mkdir", "copy"]),
                             ("tree", ["mkdir", "copy", "-fr"])):
            with self.subTest(mode=mode):
                check(normal, callbacks + events, mode=mode)
        self.package.rename(root/"retained")
        self.package.symlink_to(root/"retained", target_is_directory=True)
        check(normal, [])
        self.package.rename(root/"saved-link")
        self.package.mkdir()
        self.hook.write_bytes((root/"retained/Happy.sh").read_bytes())
        self.hook.chmod(0o755)
        check(normal, [])
