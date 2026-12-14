"""Offline QDK profiles: generated controls and inert payload only."""
import importlib.util
import io
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tarfile
import unittest

import test_prepare_qdk_project as fixtures

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("builder", HERE / "build-qpkg.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
guard, project = builder.guard, builder.qdk


class Activation(unittest.TestCase):
    def stage(self, selector, actor, routines=None):
        f = fixtures.ProjectFixture()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.elf(62 if selector == "x86_64" else 183)
        if routines is not None:
            f.put("package_routines", routines)
        if actor:
            f.put(project.ACTOR_HELPER, (f.stage / "happy").read_bytes() + b"actor")
            f.put(project.ACTOR_HOOK, (HERE / "Happy.sh").read_bytes())
            pins = {p.name: fixtures.digest(p.read_bytes()) for p in f.stage.iterdir()}
            f.pin(selector, format=project.ACTOR_FORMAT, files=pins)
        else:
            f.pin(selector)
        review = json.loads(f.review.read_bytes())
        files = project.approved_inputs(f.stage, review)
        roster = project.write_project(f.project, f.qpkg_dir, f.stage, files, review)
        return f, roster

    def test_disabled_routines_follow_fresh_directory_through_registration(self):
        for selector in ("x86_64", "arm_64"):
            routines = (HERE / "disabled-install/package_routines").read_bytes()
            with self.assertRaisesRegex(ValueError, "disabled installation"):
                self.stage(selector, False, routines)
            f, roster = self.stage(selector, True, routines)
            self.assertEqual(roster["package_routines"], fixtures.digest(routines))
            self.assertEqual((f.project / "package_routines").read_bytes(), routines)
            cfg = (f.project / "qpkg.cfg").read_bytes()
            registry = f.root / "qpkg.conf"
            for fault in ("", "ordinary", "arch", "existing", "registered", "enabled",
                          "occupied", "replaced", "base", "payload", "registry", "remove"):
                registry.write_text("[Happy]\n" if fault == "registered" else "[Other]\n")
                base = f.root / ("root-" + fault)
                base.mkdir()
                if fault == "existing":
                    (base / "Happy").mkdir()
                script = cfg + guard.CHECK_ROUTINE + (HERE / "fresh-install-guard.sh").read_bytes() + rb"""
SYS_QPKG_DIR="$SYS_QPKG_INSTALL_PATH/Happy"
SYS_EXTRACT_DIR="$SYS_QPKG_INSTALL_PATH"
if [ "$fault" = ordinary ]; then happy_actor_v1=; fi
if [ "$fault" = arch ]; then SYS_CPU_ARCH=other; fi
happy_qdk_profile_matches(){ [ "$fault" != payload ]; }
happy_qdk_registry(){ [ "$#" = 1 ] && [ "$1" = FALSE ] && [ "$fault" != registry ]; }
""" + routines + rb"""
call_defined_routine pkg_init
if [ "$fault" = base ]; then
    mv "$SYS_QPKG_INSTALL_PATH" "$SYS_QPKG_INSTALL_PATH.old" || exit 2
    mkdir "$SYS_QPKG_INSTALL_PATH" || exit 2
fi
SYS_QPKG_SERVICE_ENABLED=FALSE
if [ "$fault" = enabled ]; then SYS_QPKG_SERVICE_ENABLED=TRUE; fi
mkdir "$SYS_QPKG_DIR" || exit 2
if [ "$fault" = occupied ]; then touch "$SYS_QPKG_DIR/.old"; fi
call_defined_routine pkg_pre_install
if [ "$fault" = replaced ]; then
    mv "$SYS_QPKG_DIR" "$SYS_QPKG_DIR.old" && mkdir "$SYS_QPKG_DIR" || exit 2
fi
call_defined_routine pkg_post_install
# Same literal expansion as QDK's generated uninstall script.
cat <<EOF_REMOVE | /bin/sh || exit 1
happy_qdk_removal_ready(){ [ "$fault" != remove ]; }
happy_qdk_links_match(){ return 0; }
$PKG_PRE_REMOVE
EOF_REMOVE
echo checked
"""
                with self.subTest(selector=selector, fault=fault):
                    run = subprocess.run(["/bin/sh"], input=script, timeout=5, capture_output=True,
                        env={"PATH": "/bin:/usr/bin", "SYS_CPU_ARCH": selector, "fault": fault,
                             "SYS_QPKG_CONFIG_FILE": str(registry), "SYS_QPKG_INSTALL_PATH": str(base)})
                    self.assertEqual((run.returncode, run.stdout),
                                     (1, b"") if fault else (0, b"checked\n"), run.stderr)

    def test_only_local_actor_stays_disabled_and_requires_exact_material(self):
        for selector in ("x86_64", "arm_64"):
            for actor in (False, True):
                f, _ = self.stage(selector, actor)
                home = f.root / "Happy"
                shutil.copytree(f.project / "shared", home)
                shutil.copytree(f.project / selector, home, dirs_exist_ok=True)
                for d in (home, home / "bin", home / "share"):
                    d.chmod(0o755)
                cfg = (f.project / "qpkg.cfg").read_bytes()
                self.assertEqual(b"happy_actor_v1=" in cfg, actor)
                def run(fault="", expected=b"", rc=1):
                    # Operator data never enters this script. The only service is a trace.
                    template = (b"\n. qpkg.cfg\n\n\tget_qpkg_status\n\n\tlink_start_stop_script\n"
                                b"\tregister_qpkg\n\thappy_qdk_registry || exit 1\n"
                                b"pkg_post_install\n" + guard.CHECK_STATUS +
                                b"\nset_qpkg_status || exit 1\necho installed\n")
                    code = guard.guard_local_actor(template).replace(b". qpkg.cfg\n", cfg)
                    code = code.replace(b"/bin/stat", b"fixture_stat")
                    result = subprocess.run(["/bin/sh"], input=rb"""
fixture_stat(){
    uid=0
    if [ "$FAULT" = owner ]; then uid=123; fi
    stat "$@" | sed "s/^[0-9]*:/$uid:/"
}
get_qpkg_status(){ echo vendor; SYS_QPKG_SERVICE_ENABLED=TRUE; }
disable_qpkg(){
    echo disable
    [ "$FAULT" != disable ] || return 13
    actual=FALSE
}
happy_qdk_field(){ [ "$1" = Enable ] && [ "$actual" = "$2" ] && [ "$FAULT" != stale ]; }
happy_qdk_registry(){ [ "$#" = 0 ] || happy_qdk_field Enable "$1"; }
link_start_stop_script(){ echo link; }
register_qpkg(){
    echo register
    if [ "$FAULT" = reg-drift ]; then actual=TRUE; fi
}
pkg_post_install(){
    echo post
    case "$FAULT" in
        binary-post) printf x >> "$SYS_QPKG_DIR/bin/happy" ;;
        source-post) printf x >> "$SYS_QPKG_DIR/share/source.json" ;;
        service-post) printf x >> "$SYS_QPKG_DIR/Happy.sh" ;;
        stale-post) actual=TRUE ;;
        flag-post) SYS_QPKG_SERVICE_ENABLED=TRUE ;;
        mode-post) chmod 777 "$SYS_QPKG_DIR/Happy-local-actor.sh" ;;
    esac
}
enable_qpkg(){ echo enable; actual=TRUE; }
start_service(){ echo start; }
""" + code, capture_output=True, timeout=4, env={
                        "PATH": "/bin:/usr/bin", "SYS_QPKG_DIR": str(home), "SYS_QPKG_INSTALL_PATH": str(f.root),
                        "SYS_CPU_ARCH": selector if fault != "machine" else "wrong",
                        "happy_actor_v1": "inherited", "happy_vendor_v1": "inherited", "SYS_QPKG_SERVICE_ENABLED": "TRUE", "FAULT": fault})
                    self.assertEqual((result.returncode, result.stdout), (rc, expected), result.stderr)
                if not actor:
                    run(expected=b"vendor\nlink\nregister\npost\nenable\nstart\ninstalled\n", rc=0)
                    original = cfg
                    cfg = original.split(b"happy_vendor_v1=")[0]
                    run(expected=b"vendor\n")
                    cfg = original
                    for fault in ("machine", "owner"):
                        with self.subTest(selector=selector, fault=fault):
                            run(fault, b"vendor\n")
                    for fault, name in (("binary-post", "bin/happy"), ("source-post", "share/source.json"),
                                        ("service-post", "Happy.sh")):
                        item = home / name
                        old, mode = item.read_bytes(), item.stat().st_mode
                        with self.subTest(selector=selector, missing=name):
                            item.unlink()
                            run(expected=b"vendor\n")
                        item.write_bytes(old)
                        item.chmod(mode)
                        with self.subTest(selector=selector, changed=name):
                            item.chmod(0o777)
                            run(expected=b"vendor\n")
                        item.chmod(mode)
                        with self.subTest(selector=selector, post=fault):
                            run(fault, b"vendor\nlink\nregister\npost\n")
                        item.write_bytes(old)
                    (home / project.ACTOR_HOOK).write_bytes(b"unreviewed")
                    run(expected=b"vendor\n")
                    continue
                run(expected=b"disable\nlink\nregister\npost\ninstalled\n", rc=0)
                run("machine")
                run("owner")
                run("reg-drift", b"disable\nlink\nregister\n")
                for fault in ("disable", "stale"):
                    run(fault, b"disable\n")
                for name in ("bin/happy", "bin/happy-qnap-owned-start", "share/source.json",
                             "Happy-local-actor.sh", "Happy.sh"):
                    with self.subTest(selector=selector, name=name):
                        old = (home / name).read_bytes()
                        saved = home / "retained"
                        (home / name).rename(saved)
                        run()
                        (home / name).symlink_to(saved)
                        run()
                        (home / name).unlink()
                        saved.rename(home / name)
                        (home / name).write_bytes(old + b"changed")
                        run()
                        (home / name).write_bytes(old)
                for fault in ("stale-post", "flag-post", "mode-post"):
                    run(fault, b"disable\nlink\nregister\npost\n")

    def test_archived_ordinary_project_is_rebuilt_without_touching_original(self):
        for selector in ("x86_64", "arm_64"):
            f, _ = self.stage(selector, False)
            cfg = f.project / "qpkg.cfg"
            current = cfg.read_bytes()
            legacy = current.split(b"happy_vendor_v1=")[0]
            review = json.loads(f.review.read_bytes())
            for index, raw in enumerate((legacy, legacy + b"# altered\n")):
                cfg.write_bytes(raw)
                work = f.root / str(index)
                work.mkdir()
                if index:
                    with self.assertRaisesRegex(ValueError, "prepared controls"):
                        builder.stage_project(None, f.project, review, work)
                else:
                    dest, _, roster = builder.stage_project(None, f.project, review, work)
                    self.assertEqual((dest / "qpkg.cfg").read_bytes(), current)
                    self.assertIn(b"happy_vendor_v1=", current)
                    self.assertEqual(roster["qpkg.cfg"], fixtures.digest(current))
                self.assertEqual(cfg.read_bytes(), raw)

    def test_pair_consumer_binds_marker_to_actual_actor_files(self):
        check = runpy.run_path(str(HERE.parents[2] / "scripts/verify-platform-cohort.py"))["qdk_native"]

        def pack(items, mode):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode=mode, format=tarfile.USTAR_FORMAT) as archive:
                for name, data in items.items():
                    entry = tarfile.TarInfo(name)
                    if name == ".":
                        entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                        archive.addfile(entry)
                        continue
                    entry.size, entry.mode = len(data), 0o755 if name == "qinstall.sh" else 0o644
                    archive.addfile(entry, io.BytesIO(data))
            return out.getvalue()

        for selector, arch, cpu in (("x86_64", "amd64", "x86_64"), ("arm_64", "arm64", "aarch64")):
            for actor in (False, True):
                f, roster = self.stage(selector, actor)
                builder.pack_data(f.project, roster, selector, f.root / "payload")
                data = (f.root / "payload").read_bytes()
                package = f.root / "fixture.qpkg"
                cfg = (f.project / "qpkg.cfg").read_bytes()
                for changed in ("", "profile", "digest") if actor else ("", "profile", "digest", "missing", "legacy"):
                    candidate = cfg
                    if changed == "profile":
                        candidate = (cfg.split(b"happy_actor_v1=")[0] if actor
                                     else cfg + b'happy_actor_v1="unreviewed"\n')
                    if changed == "digest":
                        candidate = cfg.replace(roster[selector + "/share/source.json"].encode(), b"e"*64)
                    if changed in ("missing", "legacy"):
                        candidate = cfg.split(b"happy_vendor_v1=")[0]
                    installer = guard.LOCAL_CONTROL if changed != "legacy" else b"inert"
                    raw = pack({".": b"", "built_info": b"time = 20250612\n",
                                "qpkg.cfg": candidate, "package_routines": f.routines,
                                "qinstall.sh": installer}, "w:gz")
                    controls = pack({"control.tar.gz": raw}, "w:")
                    header = (f'#!/bin/sh\nexpr match "$cpu_arch" "{cpu}"\nscript_len=1024\n'
                              f'offset=$(/usr/bin/expr $script_len + {len(controls)})\n'
                              f'offset=$(/usr/bin/expr $offset + {len(data)})\n/bin/sh qinstall.sh \n')
                    footer = b" "*40 + b"1234567890" + b" "*10 + b"Happy".ljust(20) + b"0.1.2".ljust(10) + b"QNAPQPKG  "
                    package.write_bytes(header.encode().ljust(1016) + b"\nexit 1\n" + controls + data + footer)
                    args = (package, arch, fixtures.REV, fixtures.TREE, roster[selector + "/bin/happy"])
                    if changed not in ("", "legacy"):
                        with self.assertRaisesRegex(ValueError, "configuration"):
                            check(*args, paired=True)
                    else:
                        self.assertEqual("actorHelperSHA256" in check(*args, paired=True), actor)
