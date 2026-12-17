"""Only the package checker and an isolated synthetic OpenWrt layout are executed."""
import hashlib
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FILES = ("usr/sbin/happy", "etc/init.d/happy", "usr/libexec/happy/openwrt-split-uci.uc",
         "usr/share/doc/happy/manifest.json")
PROFILES = (("linux-amd64", "x86/64", "x86_64", "x86_64"),
            ("linux-arm64", "armsr/armv8", "aarch64_generic", "aarch64"))


class InstalledIPK(unittest.TestCase):
    def check(self, profile, fault="", layout="", init_size=0, firmware=False, accept=False):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        target, board, arch, machine = profile

        def put(name, data, mode=0o644):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
            return path

        version = "1.2.3-r4"
        argv = [target, version]
        for i, name in enumerate(FILES):
            raw = ("not executable: " + name).encode()
            if i == 0:
                # Keep the digest correct even when a retained ELF and its pin
                # are accidentally taken together from the other architecture.
                amd64 = target == "linux-amd64"
                if fault == "opposite-elf":
                    amd64 = not amd64
                raw = bytearray.fromhex("7f454c460201010000000000000000000200" +
                                        ("3e00" if amd64 else "b700") + "01000000").ljust(64, b"\0")
                if fault == "short-elf":
                    raw = raw[:24]
                if fault == "wrong-class":
                    raw[4] = 1
                if fault == "wrong-endian":
                    raw[5] = 2
                if fault == "wrong-type":
                    raw[16] = 3
            if i == 1:
                raw = (ROOT / "files/happy.init").read_bytes().ljust(init_size)
            if layout and i == 2 and fault != "old-reader":
                raw = (ROOT / "files/openwrt-split-uci.uc").read_bytes()
            put(name, raw, 0o755 if i < 2 else 0o644)
            argv.append(hashlib.sha256(raw).hexdigest())
        if layout:
            app = "817ca8ef-eda8-490f-98ef-24c7906bdcf0"
            files = "c734bdae-6161-4859-bfe6-0e67f9460e26"
            roles = {"overlay": ["overlay"], "mounted": [app], "split": [app, files]}[layout]
            projection = ("" if layout == "split" else "legacy ") + layout
            if layout != "overlay":
                projection += " " + " ".join(roles)
            backup = ("\nconfig happy 'main'\n\toption enabled '1'\n\toption port '17007'\n"
                      "\toption management_transport 'https'\n"
                      f"\toption storage '{'overlay' if layout == 'overlay' else 'mounted'}'\n")
            options = ["--legacy-layout", layout] if layout != "split" else []
            if layout != "overlay":
                backup += f"\toption mount_uuid '{app}'\n"
                options.extend(["--approved-app-uuid", app])
            if layout == "split":
                backup += f"\toption user_files_uuid '{files}'\n"
                options.extend(["--approved-files-uuid", files])
            backup = (backup + "\n").encode()
            result = subprocess.run([sys.executable, "-IB", str(ROOT / "prepare-disabled-restore.py"),
                                     "--backup-sha256", hashlib.sha256(backup).hexdigest(),
                                     "--approved-port", "17007", *options], input=backup, check=True,
                                    capture_output=True, timeout=3)
            config = result.stdout
            put("etc/config/happy", backup if fault == "enabled" else config, 0o600)
            if fault == "changed-view":
                projection = "legacy overlay"
            if fault == "same-disk":
                roles[1] = app.upper()
            argv.extend(["--disabled-https", hashlib.sha256(config).hexdigest(),
                         "65536" if fault == "bad-port" else "17007", *roles])
            # Controlled ucode boundary only: verify both actual descriptors.
            put("reader.sh", (f"""
[ "$1" = - ] && [ "$HAPPY_OPENWRT_REQUIRE_ENABLED" = plan ] || exit 21
[ "$HAPPY_OPENWRT_ENDPOINT" = 17007:https ] || exit 22
[ "$(sha256sum <&3 | cut -d ' ' -f 1)" = {hashlib.sha256(config).hexdigest()} ] || exit 23
[ "$(sha256sum | cut -d ' ' -f 1)" = {argv[4]} ] || exit 24
echo '{projection}'
exit {1 if fault == "pending" else 0}
""").encode())
        put("bin/opkg", b"inert", 0o755)
        put("etc/opkg.conf", b"dest root /\ndest ram /tmp\nlists_dir ext /var/opkg-lists\n"
            b"option overlay_root /overlay\noption check_signature\n")
        release = (f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.8'\nDISTRIB_REVISION='r29233-443ec4032a'\n"
                   f"DISTRIB_TARGET='{board}'\nDISTRIB_ARCH='{arch}'\n"
                   "DISTRIB_DESCRIPTION='OpenWrt 24.10.8 r29233-443ec4032a'\nDISTRIB_TAINTS=''\n")
        put("etc/openwrt_release", release.encode())
        manager = f"Package: opkg\nVersion: fixture\nStatus: install ok installed\nArchitecture: {arch}\n\n"
        status = (f"Package: happy\nVersion: {version}\nStatus: install user installed\n"
                  f"Architecture: {arch}\nConffiles:\n /etc/config/happy private-value\n\n")
        if fault == "missing":
            status = ""
        elif fault == "duplicate":
            status *= 2
        elif fault == "other":
            status = status.replace("happy", "other")
        elif fault == "version":
            status = status.replace(version, "1.2.3-r40")
        elif fault == "mixed":
            status = status.replace(arch, "all")
        elif fault == "duplicate-version":
            status = status.replace("Version:", "Version: 9.9.9-r0\nVersion:")
        elif fault == "ambiguous":
            status += "Package:happy\nStatus: install user installed\n"
        elif fault == "partial":
            status = status.replace("user installed", "user half-installed")
        elif fault == "manager":
            manager = ""
        elif fault == "hold":
            status = status.replace("user", "hold")
        elif fault == "no-opkg":
            (root / "bin/opkg").unlink()
        elif fault == "no-trust":
            put("etc/opkg.conf", b"dest root /\n")
        elif fault == "lock":
            put("var/lock/opkg.lock", b"busy")
        elif fault in FILES:
            put(fault, b"changed", (root / fault).stat().st_mode & 0o777)
        elif fault == "alias":
            path = root / FILES[0]
            path.rename(root / "other")
            path.symlink_to(root / "other")
        elif fault == "kernel":
            machine = "mips"
        elif fault == "release":
            put("etc/openwrt_release", release.replace("24.10.8", "24.10.7").encode())
        elif fault == "arch":
            put("etc/openwrt_release", release.replace(arch, "other").encode())
        elif fault == "board":
            put("etc/openwrt_release", release.replace(board, "other").encode())
        elif fault == "duplicate-release":
            put("etc/openwrt_release", (release + "DISTRIB_ID='OpenWrt'\n").encode())
        elif fault == "wrong-target":
            argv[0] = "linux-amd64" if target == "linux-arm64" else "linux-arm64"
        elif fault == "path":
            argv[2] = "../arbitrary"
        elif fault == "bad-version":
            argv[1] = "1.2.3-r4\n"
        for name in ("etc/config/happy-opkg", "etc/init.d/happy-opkg"):
            if fault == name:
                put(name, b"private-value-pending")
            if fault == name+"-dangling":
                (root/name).symlink_to(root/"missing")
        if firmware:
            for name in FILES:
                if fault != name:
                    (root/name).unlink()
            if fault == "empty-parents":
                (root/"usr/libexec/happy").rmdir()
                (root/"usr/libexec").rmdir()
                (root/"usr/share/doc/happy").rmdir()
                (root/"usr/share/doc").rmdir()
            (root/"usr/lib/opkg/info").mkdir(parents=True)
            if fault == "metadata":
                put("usr/lib/opkg/info/happy.list", b"old")
            if fault == "helper-link":
                (root/"usr/libexec/happy").rmdir()
                (root/"usr/libexec/happy").symlink_to("missing")
            argv = ["--after-sysupgrade-ipk", argv[0]]
            for key, mode in (("happy", 0o600), ("fstab", 0o644)):
                raw = f"private-value-{key}\n".encode()
                if fault != "missing-"+key:
                    put("etc/config/"+key, raw, mode)
                argv.append(hashlib.sha256(raw).hexdigest())
            if fault == "same-pin":
                argv[3] = argv[2]
            if fault == "wrong-pin":
                argv[2] = "0"*64
            if fault == "no-pin":
                argv.pop()
            if fault == "pending":
                put("etc/config/happy-opkg", b"conflict")
            if fault == "pending-new":
                put("etc/config/fstab.opkg-new", b"conflict")
            manager = manager.replace("fixture", "2024.10.16~38eccbb1-r1")
            for name, ver in (("base-files", "1674~443ec4032a"), ("procd", "2026.03.14~c59f2d80-r1")):
                if fault != name:
                    manager += f"Package: {name}\nVersion: {ver}\nStatus: install ok installed\nArchitecture: {arch}\n\n"
            manager += "Package: common\nVersion: 1-r1\nStatus: install ok installed\nArchitecture: all\n\n"
            if fault == "wrong-anchor":
                manager = manager.replace("~443ec4032a", "~443ec4032b")
            if fault == "duplicate-anchor":
                manager *= 2
            if fault == "embedded-nul":
                manager = manager.replace("1-r1", "1-r1\x00", 1)
            if fault == "anchor-arch":
                manager = manager.replace("Architecture: "+arch, "Architecture: all", 1)
            status = {"present": status, "removed": status.replace("install user installed", "deinstall ok config-files"),
                      "case": status.replace("happy", "Happy"), "ambiguous": "Package:happy\n\n",
                      "truncated": "Package: rest\n", "nul": "Package: other\x00hidden\n\n"}.get(fault, "")
        put("usr/lib/opkg/status", (manager + status).encode())
        (root / "var/lock").mkdir(exist_ok=True, parents=True)
        for directory in root.rglob("*"):
            if directory.is_dir():
                directory.chmod(0o755)
        # No runtime override in the shipped script. Simulate only the device
        # root, file ownership, kernel and procd responses.
        trace = put("observations", b"")
        script = (ROOT / "check-installed-ipk.sh").read_text()
        self.assertIn("\nbase=/\n", script)
        script = script.replace("\nbase=/\n", r'''
base=$FIXTURE/
id() { echo 0; }
uname() { echo "$MACHINE"; }
stat() { command stat "$@" | sed 's/^[0-9]*:[0-9]*:/0:0:/'; }
timeout() {
    [ "$*" = '-k 1 3 ubus call service list {"name":"happy"}' ] || return 89
    printf q >> "$FIXTURE/observations"
    if [ "$(cat "$FIXTURE/observations")" = qq ]; then
        case "$FAULT" in
            final-elf) printf changed >"$FIXTURE/usr/sbin/happy";;
            final-manager) printf changed >"$FIXTURE/usr/lib/opkg/status";;
            final-fstab) printf changed >"$FIXTURE/etc/config/fstab";;
            final-opkg) : >"$FIXTURE/etc/config/happy-opkg";;
            final-config) printf changed >"$FIXTURE/etc/config/happy";;
        esac
    fi
    case "$FAULT" in unknown) return 1;; registered) echo '{"happy":{}}';; *) echo '{}';; esac
}
sleep() {
    case "$FAULT" in
        late) printf changed >"$FIXTURE/usr/sbin/happy";;
        late-manager) printf changed >"$FIXTURE/usr/lib/opkg/status";;
        late-config) printf changed >"$FIXTURE/etc/config/happy";;
        late-lock) touch "$FIXTURE/var/lock/opkg.lock";;
    esac
}
''')
        script = script.replace("/usr/bin/ucode -", '/bin/sh "$FIXTURE/reader.sh" -')
        got = subprocess.run(["/bin/sh", "-c", script, "fixture", *argv], capture_output=True,
                             env={"FIXTURE": str(root), "MACHINE": machine, "FAULT": fault}, timeout=8)
        self.assertNotIn(b"private-value", got.stdout + got.stderr)
        success = not fault or fault == "empty-parents" or accept
        if success or fault.startswith("final-"):
            self.assertEqual(trace.read_bytes(), b"qq")
        if not success:
            self.assertEqual(got.returncode, 1, got)
            self.assertEqual(got.stdout, b"")
        else:
            self.assertEqual(got.returncode, 0, got)
            self.assertIn(arch.encode(), got.stdout)
            if firmware:
                self.assertIn(b"No Happy IPK", got.stdout)
                self.assertIn(b"do not initialize", got.stdout)
            else:
                self.assertIn(version.encode(), got.stdout)
            self.assertEqual(b"disabled HTTPS" in got.stdout, bool(layout))

    def test_init_bound(self):
        self.check(PROFILES[0], init_size=20480)
        self.check(PROFILES[0], init_size=22528)
        self.check(PROFILES[0], "oversized-init", init_size=22529)

    def test_retained_binary_must_match_the_installed_architecture(self):
        for profile in PROFILES:
            for fault in ("opposite-elf", "short-elf", "wrong-class", "wrong-endian", "wrong-type"):
                with self.subTest(target=profile[0], fault=fault):
                    self.check(profile, fault)

    def test_both_stock_targets(self):
        for profile in PROFILES:
            with self.subTest(profile=profile):
                self.check(profile)

    def test_last_manager_observation_cannot_validate_an_old_install_or_restore(self):
        for profile in PROFILES:
            for fault, layout in (("final-elf", ""), ("final-manager", ""), ("final-config", "split")):
                with self.subTest(profile=profile, fault=fault):
                    self.check(profile, fault, layout)

    def test_no_ambiguous_record_fallback_or_unapproved_file(self):
        for fault in ("missing", "duplicate", "other", "version", "mixed", "duplicate-version", "partial",
                      "hold", "ambiguous", "manager", "no-opkg", "no-trust", "lock", "alias", "kernel", "release", "arch",
                      "board", "duplicate-release", "wrong-target", "path", "bad-version", "unknown",
                      "registered", "late", "late-manager", "late-lock", *FILES):
            with self.subTest(fault=fault):
                self.check(PROFILES[1], fault)

    def test_disabled_https_from_retained_approvals(self):
        for profile in PROFILES:
            for layout in ("overlay", "mounted", "split"):
                with self.subTest(profile=profile, layout=layout):
                    self.check(profile, layout=layout)
        for fault in ("old-reader", "changed-view", "enabled", "pending", "same-disk",
                      "late-config", "bad-port", "registered"):
            with self.subTest(fault=fault):
                self.check(PROFILES[1], fault, "split")

    def test_stock_ipk_after_firmware_reboot(self):
        for profile in PROFILES:
            for fault in ("", "empty-parents", "removed", "present", "wrong-target", "final-fstab"):
                with self.subTest(profile=profile, fault=fault):
                    self.check(profile, fault, firmware=True)
        for fault in ("case", "ambiguous", "truncated", "nul", "embedded-nul", "anchor-arch", "manager", "base-files", "procd",
                      "duplicate-anchor", "wrong-anchor", "metadata", "helper-link", "pending", "pending-new",
                      "missing-happy", "missing-fstab", "same-pin", "wrong-pin", "no-pin", "late-config",
                      "late-lock", "late-manager", "final-manager", "final-config", "no-opkg", "no-trust",
                      "kernel", "release", "unknown", "registered", *FILES):
            with self.subTest(fault=fault):
                self.check(PROFILES[0], fault, firmware=True)


    def test_disabled_https_refuses_unresolved_stock_opkg_merge(self):
        for profile in PROFILES:
            self.check(profile, layout="split")
            # Raw installed-package byte checks are not config checks.
            self.check(profile, "etc/config/happy-opkg", accept=True)
            for fault in ("etc/config/happy-opkg", "etc/init.d/happy-opkg",
                          "etc/config/happy-opkg-dangling", "etc/init.d/happy-opkg-dangling",
                          "final-opkg"):
                with self.subTest(profile=profile, fault=fault):
                    self.check(profile, fault, "split")
