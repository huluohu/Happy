"""Only the package checker and an isolated synthetic OpenWrt layout are executed."""
import hashlib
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
    def check(self, profile, fault=""):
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
            put(name, raw, 0o755 if i < 2 else 0o644)
            argv.append(hashlib.sha256(raw).hexdigest())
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
        put("usr/lib/opkg/status", (manager + status).encode())
        (root / "var/lock").mkdir(exist_ok=True, parents=True)
        for directory in root.rglob("*"):
            if directory.is_dir():
                directory.chmod(0o755)
        # No runtime override in the shipped script. Simulate only the device
        # root, file ownership, kernel and procd responses.
        script = (ROOT / "check-installed-ipk.sh").read_text()
        self.assertIn("\nbase=/\n", script)
        script = script.replace("\nbase=/\n", r'''
base=$FIXTURE/
id() { echo 0; }
uname() { echo "$MACHINE"; }
stat() { command stat "$@" | sed 's/^[0-9]*:[0-9]*:/0:0:/'; }
timeout() {
    [ "$*" = '-k 1 3 ubus call service list {"name":"happy"}' ] || return 89
    case "$FAULT" in unknown) return 1;; registered) echo '{"happy":{}}';; *) echo '{}';; esac
}
sleep() {
    case "$FAULT" in
        late) printf changed >"$FIXTURE/usr/sbin/happy";;
        late-manager) printf changed >"$FIXTURE/usr/lib/opkg/status";;
        late-lock) touch "$FIXTURE/var/lock/opkg.lock";;
    esac
}
''')
        got = subprocess.run(["/bin/sh", "-c", script, "fixture", *argv], capture_output=True,
                             env={"FIXTURE": str(root), "MACHINE": machine, "FAULT": fault}, timeout=8)
        self.assertNotIn(b"private-value", got.stdout + got.stderr)
        if fault:
            self.assertEqual(got.returncode, 1, got)
            self.assertEqual(got.stdout, b"")
        else:
            self.assertEqual(got.returncode, 0, got)
            self.assertIn(arch.encode(), got.stdout)
            self.assertIn(version.encode(), got.stdout)

    def test_both_stock_targets(self):
        for profile in PROFILES:
            with self.subTest(profile=profile):
                self.check(profile)

    def test_no_ambiguous_record_fallback_or_unapproved_file(self):
        for fault in ("missing", "duplicate", "other", "version", "mixed", "duplicate-version", "partial",
                      "hold", "ambiguous", "manager", "no-opkg", "no-trust", "lock", "alias", "kernel", "release", "arch",
                      "board", "duplicate-release", "wrong-target", "path", "bad-version", "unknown",
                      "registered", "late", "late-manager", "late-lock", *FILES):
            with self.subTest(fault=fault):
                self.check(PROFILES[1], fault)
