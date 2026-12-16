"""Happy-owned callback fixtures, no vendor installer or registry execution."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("guard_callbacks", HERE/"prepare-fresh-qinstall.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def run(source):
    return subprocess.run(["/bin/sh"], input=source, capture_output=True,
                          env={"PATH": "/bin:/usr/bin", "LC_ALL": "C"}, timeout=3)


class Callbacks(unittest.TestCase):
    def test_no_registry_range_edits_but_new_build_fields_survive(self):
        functions = b"".join(b"\n" + name + b"(){\n\tlegacy\n}\n" for name in
                             (b"add_config_prefix", b"store_config", b"extract_config", b"restore_config"))
        template = functions + (
            b"\n\t# Tag buildVer for later removal.\n\t$CMD_SED -i old-buildVer:range\n"
            b'\tset_qpkg_field "buildVer:time" "$built_time"\n'
            b'\tset_qpkg_field "buildVer:svn" "$built_svn"\n'
            b"\t# Remove obsolete buildVer.\n\t$CMD_SED -i old-buildVer:range\n"
            b'\tset_qpkg_field "Build" "$built_time"\n'
            b"\textract_config\n\trestore_config\n")
        checked = guard.guard_fresh_config(template)
        self.assertNotIn(b"legacy", checked)
        self.assertNotIn(b"$CMD_SED", checked)
        self.assertIn(b"\trestore_config || exit 1\n", checked)
        self.assertEqual([line for line in checked.splitlines() if b"set_qpkg_field" in line],
                         [line for line in template.splitlines() if b"set_qpkg_field" in line])
        for bad in (template * 2, template.replace(b"Remove obsolete buildVer.", b"other")):
            with self.assertRaises(ValueError):
                guard.guard_fresh_config(bad)

    def test_fresh_config_cannot_adopt_an_unrelated_archive(self):
        with tempfile.TemporaryDirectory() as d:
            # The shell creates only inert fixture names using its own PID.
            stub = rb'''
QPKG_NAME=Happy
SYS_QPKG_INSTALL_PATH=$1
SYS_QPKG_DIR=$1/Happy
SYS_QPKG_DATA_CONFIG_FILE=./conf.tar.gz
cd "$1" || exit 2
archive="Happy_$$.tar"
case "$2" in
    file) printf kept > "$archive" ;;
    link) ln -s absent "$archive" ;;
    dir) mkdir "$archive" ;;
    config) QPKG_CONFIG=unexpected ;;
    extra) printf kept > conf.tar.gz ;;
esac
happy_qdk_fresh_config || exit 1
echo continued
'''
            for case in ("fresh", "file", "link", "dir", "config", "extra"):
                with self.subTest(case=case), tempfile.TemporaryDirectory(dir=d) as base:
                    status = subprocess.run(["/bin/sh", "-s", "--", base, case],
                        input=guard.FRESH_CONFIG + stub, capture_output=True,
                        env={"PATH": "/bin:/usr/bin"}, timeout=3)
                    self.assertEqual(status.returncode, 0 if case == "fresh" else 1, status.stderr)
                    self.assertEqual(status.stdout, b"continued\n" if case == "fresh" else b"")
                    files = list(Path(base).iterdir())
                    if case in ("file", "extra"):
                        self.assertEqual(files[0].read_bytes(), b"kept")
                    elif case == "link":
                        self.assertTrue(files[0].is_symlink())
                    elif case == "dir":
                        self.assertTrue(files[0].is_dir())
                    else:
                        self.assertFalse(files)

    def test_fresh_only_never_uses_upgrade_lists(self):
        source = (b"\ninit(){\n" + guard.UPGRADE_LIST + b"}\n"
                  b"install(){\n\techo extract\n}\n"
                  b"post_install(){\n\tremove_obsolete_files\n\techo register\n}\n")
        for bad in (source * 2, source.replace(b"remove_obsolete_files", b"other")):
            with self.assertRaises(ValueError):
                guard.guard_fresh_lists(bad)
        checked = guard.guard_fresh_lists(source)
        self.assertNotIn(b"remove_obsolete_files", checked)
        self.assertNotIn(b"$CMD_RM", checked)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            package = root/"Happy"
            package.mkdir()
            old = package/".oldlist"
            current = package/".list"
            for name in ("state", "library", "other-package"):
                (root/name).mkdir()
                (root/name/"keep").write_bytes(name.encode())

            def check(command, expected, ok=False):
                result = subprocess.run(["/bin/sh"], input=checked + command,
                    env={"PATH": "/bin:/usr/bin", "SYS_QPKG_DIR": str(package)},
                    capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
                self.assertEqual(result.stdout, expected)
                for name in ("state", "library", "other-package"):
                    self.assertEqual((root/name/"keep").read_bytes(), name.encode())

            check(b"init; install\n", b"extract\n", True)
            current.write_bytes(b"bin/happy\n")
            check(b"post_install\n", b"register\n", True)
            check(b"init; echo continued\n", b"")
            check(b"install\n", b"")
            for kind in ("file", "dangling", "alias", "directory"):
                with self.subTest(kind=kind):
                    if kind == "file":
                        old.write_bytes(b"bin/previous\n")
                    elif kind == "directory":
                        old.mkdir()
                    else:
                        old.symlink_to(root/("state/keep" if kind == "alias" else "missing"))
                    stamp = old.lstat()
                    check(b"post_install\n", b"")
                    current.unlink()
                    check(b"init; echo continued\n", b"")
                    check(b"install\n", b"")
                    self.assertEqual(old.lstat().st_ctime_ns, stamp.st_ctime_ns)
                    current.write_bytes(b"bin/happy\n")
                    old.rmdir() if kind == "directory" else old.unlink()

    def test_missing_or_failed_review_does_not_settle_via_cd(self):
        for hook in (b"", b"pkg_pre_install(){ return 37; }\n",
                     b"pkg_pre_install(){ return 0; }\n"):
            for name in (b"pkg_pre_install", b"pkg_post_install"):
                result = run(guard.CHECK_ROUTINE + b"\nSYS_EXTRACT_DIR=/\n"
                             + hook.replace(b"pkg_pre_install", name)
                             + b"call_defined_routine " + name + b"\necho installed\n")
                self.assertEqual(result.stdout, b"installed\n" if b"return 0" in hook else b"")
                self.assertEqual(result.returncode, 0 if b"return 0" in hook else 37 if hook else 1)

    def test_failed_start_is_not_success_after_sleep_or_disable(self):
        for rc in (0, 19):
            # Only the service implementation and registry are stubs.
            code = (b"happy_qdk_registry(){ :; }\n"
                    b"enable_qpkg(){ echo enable; }\n"
                    b"disable_qpkg(){ echo disable; }\n"
                    b"happy_qdk_profile_matches(){ :; }\n"
                    b"happy_qdk_start_hook(){ echo start; return %d; }\n" % rc
                    + b"CMD_SLEEP=:\nCMD_SYNC=:\nSYS_QPKG_SERVICE_ENABLED=TRUE\n"
                    + guard.CHECK_START + guard.CHECK_STATUS
                    + b"set_qpkg_status || exit 1\necho installed\n")
            result = run(code)
            self.assertEqual(result.stdout, b"enable\nstart\ndisable\n" if rc
                             else b"enable\nstart\ninstalled\n")
            self.assertEqual(result.returncode, int(bool(rc)))

    def test_ordinary_start_rechecks_immutable_bytes_not_external_state(self):
        fixture = rb"""
QPKG_SERVICE_PROGRAM=Happy.sh
SYS_INIT_DIR="$base/init"
SYS_QPKG_DIR="$base/package"
SYS_QPKG_SERVICE_ENABLED=TRUE
CMD_SLEEP=:
CMD_SYNC=settle_fixture
happy_qdk_registry(){ :; }
happy_qdk_profile_matches() {
    [ "$(cat "$SYS_QPKG_DIR/bin/happy")" = original ] || return 1
    [ "$(cat "$SYS_QPKG_DIR/share/source.json")" = source ]
}
enable_qpkg() {
    echo enable
    if [ "$FAULT" = enable ]; then printf 'changed\n' > "$SYS_QPKG_DIR/bin/happy"; fi
}
disable_qpkg(){ echo disable; }
settle_fixture(){
    if [ "$FAULT" = settle ]; then printf 'changed\n' > "$SYS_QPKG_DIR/share/source.json"; fi
}
"""
        vendor = b"""#!/bin/sh
[ "$1" = start ] || exit 2
echo start
printf '%s\n' saved > "$base/state/preferences"
if [ "$FAULT" = start ]; then printf '%s\n' changed > "$base/package/bin/happy"; fi
"""
        cases = {
            "": (0, b"enable\nstart\ninstalled\n", b"saved\n"),
            "enable": (1, b"enable\ndisable\n", b"before\n"),
            "start": (1, b"enable\nstart\ndisable\n", b"saved\n"),
            "settle": (1, b"enable\nstart\ndisable\n", b"saved\n"),
        }
        script = fixture + guard.START_HOOK + guard.CHECK_START + guard.CHECK_STATUS
        script += b"set_qpkg_status || exit 1\necho installed\n"
        for fault, (status, trace, state) in cases.items():
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for directory in ("package/bin", "package/share", "init", "state"):
                    (root/directory).mkdir(parents=True, exist_ok=True)
                (root/"package/bin/happy").write_bytes(b"original")
                (root/"package/share/source.json").write_bytes(b"source")
                (root/"state/preferences").write_bytes(b"before\n")
                hook = root/"package/Happy.sh"
                hook.write_bytes(vendor)
                hook.chmod(0o755)
                (root/"init/Happy.sh").symlink_to(hook)
                result = subprocess.run(["/bin/sh"], input=script, capture_output=True, timeout=5,
                    env=dict(PATH="/bin:/usr/bin", LC_ALL="C", base=tmp, FAULT=fault))
                self.assertEqual((result.returncode, result.stdout), (status, trace), result.stderr)
                self.assertEqual((root/"state/preferences").read_bytes(), state)
                if fault in ("start", "settle"):
                    self.assertIn(b"service may already be running", result.stderr)

    def test_refuse_unknown_enable_and_missing_start_hook(self):
        stubs = (b"happy_qdk_registry(){ :; }\n"
                 b"enable_qpkg(){ :; }\ndisable_qpkg(){ :; }\n"
                 b"SYS_INIT_DIR=/nonexistent\nSYS_QPKG_DIR=/nonexistent\n"
                 b"QPKG_SERVICE_PROGRAM=Happy.sh\n")
        for enabled in (b"TRUE", b"unknown", b""):
            result = run(stubs + guard.START_HOOK + guard.CHECK_START + guard.CHECK_STATUS
                         + b"SYS_QPKG_SERVICE_ENABLED=" + enabled
                         + b"\nset_qpkg_status || exit 1\necho installed\n")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")

    def test_success_message_only_after_status_in_generated_main(self):
        routine = b"\ncall_defined_routine(){\n\t:\n}\n"
        source = (routine + b"\nstart_service(){\n\t:\n}\n\nset_qpkg_status(){\n\t:\n}\n"
                  + b"\n\tregister_qpkg\n" + guard.INSTALL_LOG + b"\techo installed\n" + guard.STATUS_CALL)
        checked = guard.guard_callback_results(source)
        self.assertLess(checked.index(b"\n\tset_qpkg_status || exit 1\n"),
                        checked.index(b"\techo installed\n"))
        for changed in (source + routine, source.replace(guard.STATUS_CALL, b"")):
            with self.assertRaises(ValueError):
                guard.guard_callback_results(changed)

    def test_retained_target_stops_before_configuration_or_service(self):
        # Simulate an existing service link even when the target is absent.
        source = (b"\npre_install(){\n\tstore_config\n\tstop_service\n}\n"
                  + guard.SERVICE_LINKS + b"\nmain(){\n\tset_progress_begin\n}\n")
        checked = guard.guard_registration(source)
        self.assertNotIn(b"\n\tstop_service\n", checked)
        body = checked[checked.index(b"\npre_install(){"):].split(b"\n}", 1)[0] + b"\n}\n"
        result = run(body + b"happy_qdk_require_unused_links(){ return 1; }\n"
                     b"store_config(){ echo mutated; }\nstop_service(){ echo stopped; }\n"
                     b"pre_install\necho installed\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_missing_fresh_custody_before_config_even_if_links_are_unused(self):
        template = (b"\ninit(){\n\tassign_arch\n\n\tif [ -f $SYS_QPKG_DIR/.list ]; then\n"
                    b"\t\t:\n\tfi\n}\npre_install(){\n\tstore_config\n\tstop_service\n"
                    b"\n\t$CMD_MKDIR -p $SYS_QPKG_DIR\n}\n"
                    + guard.SERVICE_LINKS + b"\nmain(){\n\tset_progress_begin\n}\n"
                    + b"cat <<-EOF\n" + guard.REMOVE_CALLBACKS + b"$PKG_PRE_REMOVE\nEOF\n")
        protected = guard.guard_registration(guard.insert_guard(template,
                                                 (HERE/"fresh-install-guard.sh").read_bytes()))
        body = protected[protected.index(b"\npre_install(){"):].split(b"\n}", 1)[0] + b"\n}\n"
        result = run(body + b"happy_qdk_require_unused_links(){ :; }\n"
                     b"happy_qdk_require_fresh_target(){ exit 17; }\n"
                     b"store_config(){ echo mutated; }\nstop_service(){ echo stopped; }\n"
                     b"pre_install\necho installed\n")
        self.assertEqual(result.returncode, 17)
        self.assertEqual(result.stdout, b"")

    def test_current_firmware_must_be_observed_before_comparison(self):
        template = rb"""
check_qts_version(){
	local now_version=`/sbin/getcfg System Version -f "$SYS_DEFAULT_ULINUX_CONF"`
	if [ -n "$QTS_MINI_VERSION" ] && is_less "$now_version" "$QTS_MINI_VERSION"; then
        echo older
        exit 1
    fi
    echo "compared:$now_version"
}
check_qts_version
echo store_config
"""
        source = guard.guard_firmware_read(template).replace(b"/sbin/getcfg", b"get_version")
        stub = rb"""
SYS_DEFAULT_ULINUX_CONF=/fixture/firmware
QTS_MINI_VERSION=5.2.0
is_less(){ [ "$1:$2" = "5.1.9:5.2.0" ]; }
get_version(){
    [ "$#:$1:$2:$3:$4" = "4:System:Version:-f:/fixture/firmware" ] || return 1
    echo read >&2
    printf '%s\n' "$current"
    return "$rc"
}
"""
        for value, rc in (("5.2.0", 0), ("5.2.10", 0), ("5.2.10.3577", 0), ("5.1.9", 0),
                          ("5.2.0", 7), ("", 0),
                          ("5.2", 0), ("5..2", 0), ("5.2.", 0), (".5.2", 0),
                          ("5.2.0\n5.1.0", 0), ("unknown", 0)):
            with self.subTest(value=value, rc=rc):
                result = run(f"current='{value}'\nrc={rc}\n".encode() + stub + source)
                valid = value in ("5.2.0", "5.2.10", "5.2.10.3577") and rc == 0
                self.assertEqual(result.stderr.splitlines().count(b"read"), 1)
                self.assertEqual(result.returncode, 0 if valid else 1)
                expected = b"older\n" if value == "5.1.9" else b""
                self.assertEqual(result.stdout, f"compared:{value}\nstore_config\n".encode() if valid else expected)

    def registration_fixture(self):
        template = (b"\ncall_defined_routine(){\n\t:\n}\n"
                    b"\nstart_service(){\n\t:\n}\n\nset_qpkg_status(){\n\t:\n}\n"
                    b"\npost_install(){\n\tregister_qpkg\n\tcall_defined_routine pkg_post_install\n}\n"
                    b"\npost_install\n" + guard.INSTALL_LOG + b"\techo installed\n" + guard.STATUS_CALL)
        fixture = rb"""
QPKG_NAME=Happy
QPKG_VER=1.2.3
QTS_MINI_VERSION=5.2.0
QPKG_RC_NUM=101
QPKG_SERVICE_PROGRAM=Happy.sh
SYS_EXTRACT_DIR=/
SYS_QPKG_INSTALL_PATH=/fixture
SYS_QPKG_DIR=/fixture/Happy
SYS_QPKG_CONFIG_FILE=/fixture/qpkg.conf
CMD_GETCFG=read_field
CMD_SLEEP=:
CMD_SYNC=:
happy_qdk_profile_matches(){ :; }
register_qpkg(){ echo registered; phase=registered; }
pkg_post_install(){ echo post; phase=post; }
enable_qpkg(){ echo enable; phase=enable; }
disable_qpkg(){ echo disable; phase=disable; }
read_field(){
    [ "$#" = 4 ] && [ "$1" = Happy ] && [ "$3" = -f ] && [ "$4" = /fixture/qpkg.conf ] || return 1
    case "$2" in
        Version) value=1.2.3 ;;
        FW_Ver_Min) value=5.2.0 ;;
        Name) value=Happy ;;
        Install_Path) value=/fixture/Happy ;;
        Shell) value=/fixture/Happy/Happy.sh ;;
        RC_Number) value=101 ;;
        Enable) value=$SYS_QPKG_SERVICE_ENABLED ;;
        *) return 1 ;;
    esac
    case "$phase:$2" in
        "$fail_phase:$fail_field")
            case "$fault" in
                missing) return 0 ;;
                no_lf) printf '%s' "$value"; return 0 ;;
                blank_line) printf '%s\n\n' "$value"; return 0 ;;
                multiline) printf '%s\nother\n' "$value"; return 0 ;;
                error) echo "$value"; return 1 ;;
                wrong) echo other; return 0 ;;
            esac ;;
    esac
    echo "$value"
}
"""
        return template, fixture

    def test_fresh_service_links_remain_exact_after_registration(self):
        template, fixture = self.registration_fixture()
        template = b"\n. qpkg.cfg\n" + template.replace(
            b"\n\tregister_qpkg\n", b"\n\tget_qpkg_status\n\tlink_start_stop_script\n\tregister_qpkg\n")
        body = guard.guard_local_actor(guard.guard_callback_results(template))
        # The actual vendor callbacks, product and QTS registry never run.
        # Use each profile's generated branches with real, disposable links.
        body = body.replace(b". qpkg.cfg\n", b"happy_actor_v1=$PROFILE\n")
        body = body.replace(b"\npost_install\n", rb"""
happy_qdk_profile_matches(){ return 0; }
link_start_stop_script(){ return 0; }
get_qpkg_status(){ SYS_QPKG_SERVICE_ENABLED=TRUE; }
happy_qdk_start_hook(){ echo start; }
pkg_post_install(){
    echo post
    if [ -n "$CHANGE" ]; then
        mv "$base/$CHANGE" "$base/held" && mv "$base/replacement" "$base/$CHANGE" || exit 95
    fi
}
post_install
""")
        fixture = fixture.replace(b"/fixture", b'"$base"').replace(b"SYS_EXTRACT_DIR=/", b'SYS_EXTRACT_DIR="$base"')
        for actor in ("", "local"):
            for change in ("", "Happy.sh", "QS101Happy", "QK899Happy"):
                with self.subTest(actor=actor, change=change), tempfile.TemporaryDirectory() as work:
                    root = Path(work)
                    (root/"Happy").mkdir()
                    target = root/"Happy/Happy.sh"
                    target.write_bytes(b"inert")
                    (root/"Happy.sh").symlink_to(target)
                    for name in ("QS101Happy", "QK899Happy"):
                        (root/name).symlink_to(root/"Happy.sh")
                    # Different literal target, even though it resolves to the same program.
                    (root/"replacement").symlink_to("Happy/Happy.sh" if change == "Happy.sh" else target)
                    result = subprocess.run(["/bin/sh"], input=fixture+body, capture_output=True, timeout=5,
                        env=dict(PATH="/bin:/usr/bin", LC_ALL="C", base=work, SYS_INIT_DIR=work,
                                 SYS_STARTUP_DIR=work, SYS_SHUTDOWN_DIR=work, PROFILE=actor, CHANGE=change))
                    prefix = (b"disable\n" if actor else b"") + b"registered\npost\n"
                    expected = prefix if change else prefix + (b"" if actor else b"enable\nstart\n") + b"installed\n"
                    self.assertEqual((result.returncode, result.stdout), (int(bool(change)), expected), result.stderr)
                    if change:
                        self.assertTrue((root/"held").is_symlink())
                        self.assertTrue((root/change).is_symlink())
                        self.assertEqual(target.read_bytes(), b"inert")

    def test_readback_surrounds_post_install_enable_and_start(self):
        template, fixture = self.registration_fixture()
        # Link identities are exercised separately on disposable directories.
        fragment = guard.guard_callback_results(template).replace(
            b"\npost_install\n", b"\nhappy_qdk_links_match(){ :; }\nhappy_qdk_start_hook(){ echo start; phase=start; }\npost_install\n")
        def check(enabled, phase, field, fault, expected, rc):
            args = f"SYS_QPKG_SERVICE_ENABLED={enabled}\nfail_phase={phase}\nfail_field={field}\nfault={fault}\n"
            got = run(args.encode() + fixture + fragment)
            self.assertEqual((got.stdout.split(), got.returncode), (expected.encode().split(), rc), got.stderr)
        for enabled, action, ok in (("TRUE", "enable", "enable start"), ("FALSE", "disable", "disable")):
            check(enabled, "-", "-", "-", "registered post " + ok + " installed", 0)
            for phase, expected in (("registered", "registered"), ("post", "registered post"),
                                    (action, "registered post " + action)):
                fields = ["Name", "Version", "FW_Ver_Min", "Install_Path", "Shell", "RC_Number"]
                if phase == action:
                    fields.append("Enable")
                for field in fields:
                    with self.subTest(phase=phase, field=field, enabled=enabled):
                        check(enabled, phase, field, "wrong", expected, 1)
            for phase, field in (("registered", "Shell"), (action, "Enable")):
                check(enabled, phase, field, "no_lf", "registered post " + ok + " installed", 0)
            for fault in ("missing", "error", "blank_line", "multiline"):
                check(enabled, "registered", "FW_Ver_Min", fault, "registered", 1)
                check(enabled, action, "Enable", fault, "registered post " + action, 1)
                check(enabled, "post", "Shell", fault, "registered post", 1)
        check("TRUE", "start", "Shell", "wrong", "registered post enable start", 1)

    def test_initial_enable_result_before_any_service_action(self):
        source = rb"""
get_qpkg_status(){
	SYS_QPKG_SERVICE_ENABLED="$($CMD_GETCFG $QPKG_NAME $SYS_QPKG_CONF_FIELD_ENABLE -d "TRUE" -f $SYS_QPKG_CONFIG_FILE)"
}
"""
        template, _ = self.registration_fixture()
        template = b"\n. qpkg.cfg\n" + template.replace(
            b"\n\tregister_qpkg\n", b"\n\tget_qpkg_status\n\tlink_start_stop_script\n\tregister_qpkg\n")
        body = guard.guard_local_actor(guard.guard_callback_results(template))
        dispatch = body.split(b"\npost_install(){\n", 1)[1].split(guard.LOCAL_LINKS, 1)[0]
        stub = rb"""
SYS_QPKG_SERVICE_ENABLED=TRUE
QPKG_NAME=Happy
SYS_QPKG_CONF_FIELD_ENABLE=Enable
SYS_QPKG_CONFIG_FILE=/fixture/qpkg.conf
CMD_GETCFG=read_initial
read_initial(){
    case "$#:$1:$2:$3:$4:$5:$6" in
        6:Happy:Enable:-d:TRUE:-f:/fixture/qpkg.conf|6:Happy:Enable:-d:FALSE:-f:/fixture/qpkg.conf) ;;
        *) return 2 ;;
    esac
    echo read >&2
    if [ "$reply" = default ]; then printf '%s\n' "$4"; else printf '%s' "$reply"; fi
    return "$rc"
}
"""
        with self.assertRaises(ValueError):
            guard.guard_status_read(source + source)
        script = (stub + guard.FRESH_STATUS_SELECTION + guard.guard_status_read(source) + dispatch
                  + b'\necho "next:$SYS_QPKG_SERVICE_ENABLED"\n')
        for actor in ("", "local"):
            for value, rc in (("default", 0), ("TRUE", 0), ("FALSE", 0), ("TRUE\n", 0), ("FALSE\n", 0),
                              ("TRUE\n", 7), ("FALSE", 1), ("", 0), ("unknown", 0), ("TRUE\nFALSE", 0),
                              ("TRUE\n\n", 0), ("FALSE\n\n", 0), ("true", 0), ("TRUE.", 0)):
                with self.subTest(actor=actor, value=value, rc=rc):
                    result = run(f"happy_actor_v1={actor}\nreply='{value}'\nrc={rc}\n".encode() + script)
                    self.assertEqual(result.stderr, b"" if actor else b"read\n")
                    valid = actor or (not rc and value in ("default", "TRUE", "TRUE\n", "FALSE", "FALSE\n"))
                    choice = "FALSE" if actor or value == "default" or value.startswith("FALSE") else "TRUE"
                    self.assertEqual((result.returncode, result.stdout),
                                     (0, f"next:{choice}\n".encode()) if valid else (1, b""))


class RemovalWriter(unittest.TestCase):
    # Render only a harmless inert body. Never execute an uninstall script.
    template = rb"""
create_uninstall_script(){
	local uninstall_script="$SYS_QPKG_DIR/.uninstall.sh"
	source package_routines
	exec 5>&1
	exec > "$uninstall_script"
	$CMD_CAT <<-EOF
#!/bin/sh
$PKG_POST_REMOVE
EOF
	exec 1>&5 5>&-
	$CMD_CHMOD 755 "$uninstall_script"
}
"""
    call = b"\n\tcreate_uninstall_script\n\n\t$CMD_SYNC\n"

    def test_uninstaller_must_be_complete_before_activation(self):
        shell = guard.guard_removal_writer(self.template + self.call)
        with self.assertRaises(ValueError):
            guard.guard_removal_writer(self.template + self.call * 2)
        for case in ("ok", "existing", "alias", "writer", "truncated", "syntax", "routines", "chmod", "race", "sync", "changed"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                target = root/"Happy"
                target.mkdir()
                out = target/".uninstall.sh"
                saved = root/"untouched"
                saved.write_bytes(b"preserve")
                if case == "existing":
                    out.write_bytes(b"existing")
                elif case == "alias":
                    out.symlink_to(saved)
                (root/"package_routines").write_text({
                    "syntax": "PKG_POST_REMOVE='if'\n", "routines": "return 17\n",
                }.get(case, "PKG_POST_REMOVE='echo inert'\n"))
                fixture = b"""
source(){ . "./$1"; }
emit(){
    case "$CASE" in
        writer) echo '#!/bin/sh'; return 19 ;;
        truncated) echo '#!/bin/sh'; return 0 ;;
        race) echo retained > "$SYS_QPKG_DIR/.uninstall.sh" ;;
    esac
    /bin/cat
}
finish(){
    [ "$CASE" != changed ] || echo changed > "$SYS_QPKG_DIR/.uninstall.sh"
    [ "$CASE" != sync ]
}
CMD_SYNC=finish
CMD_CAT=emit
CMD_CHMOD=/bin/chmod
[ "$CASE" != chmod ] || CMD_CHMOD=false
"""
                result = subprocess.run(["/bin/sh"], input=fixture+shell+b"echo activated\n", cwd=root,
                                        env=dict(PATH="/bin:/usr/bin", SYS_QPKG_DIR=str(target),
                                                 SYS_QPKG_INSTALL_PATH=str(root), CASE=case),
                                        capture_output=True, timeout=3)
                self.assertEqual(saved.read_bytes(), b"preserve")
                if case == "ok":
                    self.assertEqual((result.returncode, result.stdout), (0, b"activated\n"), result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b"")
                if case in ("ok", "sync"):
                    self.assertTrue(out.read_bytes().startswith(b"#!/bin/sh\necho inert\n"))
                    self.assertEqual((out.stat().st_mode & 0o777, out.stat().st_nlink), (0o755, 1))
                elif case == "changed":
                    self.assertEqual(out.read_bytes(), b"changed\n")
                elif case == "alias":
                    self.assertTrue(out.is_symlink())
                elif case in ("existing", "race"):
                    self.assertEqual(out.read_bytes(), b"existing" if case == "existing" else b"retained\n")
                else:
                    self.assertFalse(out.exists())


class ExtractedControls(unittest.TestCase):
    def test_only_local_controls_are_loaded_in_a_plain_posix_shell(self):
        template = (guard.LOCAL_CONTROL +
                    b"\ninit(){\n\tsource package_routines\n\techo loaded\n}\ninit\n")
        for token in (b"\n. qpkg.cfg\n", b"\n\tsource package_routines\n"):
            for invalid in (template + token, template.replace(token, b"\n")):
                with self.assertRaises(ValueError):
                    guard.guard_control_paths(invalid)
        script = guard.guard_control_paths(template)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            other = root / "other"
            other.mkdir()
            controls = ("qpkg.cfg", "package_routines")
            for name in controls:
                (other / name).write_text("echo unrelated\n")
            for path in ("/bin:/usr/bin", f"{other}:/bin:/usr/bin"):
                for bad in (None, *controls):
                    for fault in ("missing", "refused", "symlink") if bad else ("none",):
                        with self.subTest(path=path, bad=bad, fault=fault):
                            for name in controls:
                                file = root / name
                                file.unlink(missing_ok=True)
                                if name != bad:
                                    file.write_text(f"echo {name}\n")
                                elif fault == "refused":
                                    file.write_text("return 19\n")
                                elif fault == "symlink":
                                    file.symlink_to(other / name)
                            result = subprocess.run(["/bin/sh"], cwd=root, input=script,
                                                    env={"PATH": path}, capture_output=True, timeout=3)
                            self.assertEqual(result.returncode == 0, bad is None, result.stderr)
                            self.assertEqual(result.stdout.splitlines(), {
                                None: [b"qpkg.cfg", b"package_routines", b"loaded"],
                                "qpkg.cfg": [], "package_routines": [b"qpkg.cfg"]
                            }[bad])
