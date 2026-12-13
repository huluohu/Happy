"""Host-side installer-input contract. No fnOS manager, media mount or installer."""
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

PREFLIGHT = Path(__file__).resolve().parents[1] / "installer-input-preflight.py"


def elf_fixture(case, arch):
    kind, machine = ((3, 183) if arch == "aarch64" else (2, 62))
    content = b"intentional inert ELF-format fixture"
    entry, offset, phsize, count = 0x400078, 64, 56, 1
    segment_type, flags, file_offset = 1, 5, offset + phsize
    vaddr, filesz, memsz = entry, len(content), len(content)
    align = 4096
    if case == "no-program-headers":
        count = 0
    elif case == "oversized-program-table":
        count = 129
    elif case == "wrong-program-header-size":
        phsize = 55
    elif case == "program-table-out-of-file":
        offset += 1 << 30
    elif case == "load-out-of-file":
        file_offset += 1
    elif case == "load-file-exceeds-memory":
        memsz -= 1
    elif case == "load-virtual-overflow":
        vaddr = (1 << 64) - 1
    elif case == "entry-is-bss":
        entry += filesz
        memsz += 1
    elif case == "entry-is-not-executable":
        flags &= ~1
    elif case in ("load-align-zero", "load-align-one"):
        align = int(case == "load-align-one")
    elif case == "load-nonpower-alignment":
        align = 3
    elif case == "load-declared-alignment-mismatch":
        align = 8192
        entry += 4096
        vaddr += 4096
    elif case == "load-minimum-page-mismatch":
        align = 1
        entry += 1
        vaddr += 1
    elif case == "no-load-segment":
        segment_type = 4
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQ", header, 16, kind, machine, 1, entry, offset)
    struct.pack_into("<HHH", header, 52, 64, phsize, count)
    program = struct.pack("<IIQQQQQQ", segment_type, flags, file_offset, vaddr, 0, filesz, memsz, align)
    return bytes(header) + program + content


def pinned(root):
    st = root.lstat()
    return {"path":str(root), "dev":st.st_dev, "ino":st.st_ino}


def snapshot(top):
    result = {}
    for p in sorted(top.rglob("*")):
        st = p.lstat()
        result[str(p.relative_to(top))] = (st.st_mode, st.st_dev, st.st_ino, st.st_uid,
            st.st_gid, st.st_size, st.st_mtime_ns, st.st_ctime_ns, p.read_bytes() if p.is_file() else None)
    return result


class InstallerInputPreflight(unittest.TestCase):
    def test_actor_rejects_filesystem_identity_and_capability_disagreement(self):
        actor = runpy.run_path(str(PREFLIGHT))["actor"]
        uid, gid = os.geteuid(), os.getegid()
        self.assertEqual(actor(), (uid, gid))
        zero = b"0000000000000000"
        clean = {
            b"Uid": b" ".join([str(uid).encode()] * 4),
            b"Gid": b" ".join([str(gid).encode()] * 4),
            b"Groups": b" ".join(str(group).encode() for group in os.getgroups()),
            **dict.fromkeys((b"CapInh", b"CapPrm", b"CapEff", b"CapAmb"), zero),
        }

        def encode(values):
            return b"".join(key + b":\t" + value + b"\n" for key, value in values.items())

        normal = encode(clean)
        for groups in ([], [gid]):
            with self.subTest(groups=groups):
                data = encode({**clean, b"Groups": b" ".join(str(g).encode() for g in groups)})
                with patch.object(os, "getgroups", return_value=groups), \
                        patch("builtins.open", side_effect=lambda *args: io.BytesIO(data)):
                    self.assertEqual(actor(), (uid, gid))
        alternate = b"" if clean[b"Groups"] else str(gid).encode()
        negatives = {
            "leader_extra_group": ("process", encode({**clean, b"Groups": str(gid + 1).encode()})),
            "thread_group_mismatch": ("thread", encode({**clean, b"Groups": alternate})),
            "duplicate_groups": ("process", normal + b"Groups:\t" + clean[b"Groups"] + b"\n"),
            "missing_groups": ("thread", encode({k: v for k, v in clean.items() if k != b"Groups"})),
            "process_fsuid": ("process", encode({**clean, b"Uid": clean[b"Uid"].rsplit(b" ", 1)[0] +
                                                b" " + str(uid + 1).encode()})),
            "thread_fsgid": ("thread", encode({**clean, b"Gid": clean[b"Gid"].rsplit(b" ", 1)[0] +
                                               b" " + str(gid + 1).encode()})),
            "retained_permitted": ("process", encode({**clean, b"CapPrm": b"0000000000000001"})),
            "active_thread_capability": ("thread", encode({**clean, b"CapEff": b"0000000000000001"})),
            "inheritable_capability": ("thread", encode({**clean, b"CapInh": b"0000000000000001"})),
            "ambient_capability": ("process", encode({**clean, b"CapAmb": b"0000000000000001"})),
            "duplicate": ("process", normal + b"Uid:\t" + clean[b"Uid"] + b"\n"),
            "missing": ("thread", encode({k: v for k, v in clean.items() if k != b"CapAmb"})),
            "over_limit": ("thread", normal + b"Name:\t" + b"x" * (32 << 10)),
        }
        paths = {"/proc/self/status": "process", "/proc/thread-self/status": "thread"}
        for name, (target, bad) in negatives.items():
            with self.subTest(case=name):
                def status(path, mode):
                    self.assertEqual(mode, "rb")
                    return io.BytesIO(bad if paths[path] == target else normal)

                with patch("builtins.open", side_effect=status):
                    with self.assertRaisesRegex(ValueError, "credential"):
                        actor()

    def test_host_contract_refuses_unsafe_roles_before_any_effect(self):
        self.assertTrue(PREFLIGHT.is_file(), "missing tracked fnOS offline installer-input admission")
        self.assertNotEqual(os.geteuid(), 0, "use an ordinary local non-root test actor")
        self.assertNotEqual(os.getegid(), 0, "use an ordinary local non-root test group")
        for case in ("separate-paths", "missing", "replaced", "aliased", "nested", "stale-scope",
                     "wrong-owner", "root-claim", "unauthorized-user-path", "wrong-group",
                     "unsafe-mode", "unsafe-ancestor", "symlink", "duplicate-grant", "wrong-review-pin",
                     "unsafe-review-mode", "review-fifo", "review-symlink"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                fixture = Path(directory).resolve()
                roots = {role:fixture/role for role in ("target","app","etc","files")}
                for role, path in roots.items():
                    path.mkdir(mode=0o700)
                    (path/"sentinel").write_bytes(("unchanged:"+role).encode())
                if case == "nested":
                    roots["files"] = roots["app"]/"nested"
                    roots["files"].mkdir(mode=0o700)
                if case == "aliased":
                    roots["files"] = roots["app"]
                uid, gid = os.geteuid(), os.getegid()
                review = {"format":"happy-fnos-installer-path-input-v1", "appname":"Happy",
                          "uid":uid,"gid":gid,"roots":{r:pinned(p) for r,p in roots.items()}}
                record = fixture/"review.json"
                raw = (json.dumps(review, sort_keys=True, separators=(",",":"))+"\n").encode()
                record.write_bytes(raw)
                record.chmod(0o600)
                env = {"PATH":os.defpath, "LC_ALL":"C", "TRIM_APPNAME":"Happy",
                       "TRIM_UID":str(uid), "TRIM_GID":str(gid),
                       "TRIM_RUN_UID":str(uid), "TRIM_RUN_GID":str(gid),
                       "TRIM_APPDEST":str(roots["target"]), "TRIM_PKGVAR":str(roots["app"]),
                       "TRIM_PKGETC":str(roots["etc"]), "TRIM_DATA_ACCESSIBLE_PATHS":str(roots["files"])}
                if case in ("missing", "replaced", "symlink"):
                    roots["files"].rename(fixture/"previous-files")
                if case == "replaced":
                    roots["files"].mkdir(mode=0o700)
                if case == "symlink":
                    roots["files"].symlink_to(fixture/"previous-files", target_is_directory=True)
                if case == "unsafe-mode":
                    roots["files"].chmod(0o770)
                if case == "unsafe-ancestor":
                    fixture.chmod(0o770)
                if case == "wrong-group":
                    env["TRIM_RUN_GID"] = str(gid+1)
                if case == "duplicate-grant":
                    env["TRIM_DATA_ACCESSIBLE_PATHS"] += ":" + str(roots["files"])
                if case in ("review-fifo", "review-symlink"):
                    original = fixture/"actual-review.json"
                    record.rename(original)
                    if case == "review-fifo":
                        os.mkfifo(record, 0o600)
                    else:
                        record.symlink_to(original)
                if case == "unsafe-review-mode":
                    record.chmod(0o640)
                if case == "stale-scope":
                    env["TRIM_APPDEST"] = str(roots["etc"])
                if case == "wrong-owner":
                    env["TRIM_RUN_UID"] = str(uid+1)
                if case == "root-claim":
                    env["TRIM_UID"] = "0"
                if case == "unauthorized-user-path":
                    env["TRIM_DATA_ACCESSIBLE_PATHS"] = str(roots["etc"])
                digest = "0"*64 if case == "wrong-review-pin" else hashlib.sha256(raw).hexdigest()
                before = snapshot(fixture)
                result = subprocess.run([sys.executable,"-I","-B",str(PREFLIGHT),"--review",str(record),
                                         "--review-sha256",digest],
                                         cwd=fixture,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3)
                self.assertEqual(snapshot(fixture),before,"preflight made filesystem changes")
                if case == "separate-paths":
                    self.assertEqual(result.returncode,0,result.stderr)
                    receipt = json.loads(result.stdout)
                    self.assertEqual(receipt["status"],"path-input-custody-only")
                    self.assertIs(receipt["managerIdentityVerified"],False)
                    self.assertIs(receipt["mountsVerified"],False)
                    self.assertIs(receipt["installationAuthorized"],False)
                else:
                    self.assertNotEqual(result.returncode,0)
                    self.assertEqual(result.stdout,b"")


    def test_payload_custody_from_held_target_directory(self):
        for case in ("exact", "load-align-zero", "load-align-one", "wrong-bytes", "wrong-arch", "missing", "fifo",
                     "symlink", "hardlink", "group-writable", "partial-pin", "wrong-size",
                     "no-program-headers", "oversized-program-table", "wrong-program-header-size",
                     "program-table-out-of-file", "load-out-of-file", "load-file-exceeds-memory",
                     "load-virtual-overflow", "entry-is-bss", "entry-is-not-executable", "no-load-segment",
                     "load-nonpower-alignment", "load-declared-alignment-mismatch", "load-minimum-page-mismatch"):
            for arch in ("x86_64", "aarch64"):
                with self.subTest(case=case, arch=arch), tempfile.TemporaryDirectory() as directory:
                    fixture = Path(directory).resolve()
                    roots = {role:fixture/role for role in ("target","app","etc","files")}
                    for root in roots.values():
                        root.mkdir(mode=0o700)
                    (roots["target"]/"bin").mkdir(mode=0o700)
                    expected = elf_fixture(case, arch)
                    binary = roots["target"]/"bin"/"happy"
                    if case == "fifo":
                        os.mkfifo(binary, mode=0o500)
                    elif case == "symlink":
                        original = fixture/"alternate"
                        original.write_bytes(expected)
                        binary.symlink_to(original)
                    elif case != "missing":
                        binary.write_bytes(expected if case != "wrong-bytes" else expected[:-1]+b"X")
                        binary.chmod(0o770 if case == "group-writable" else 0o755)
                        if case == "hardlink":
                            (fixture/"hardlink").hardlink_to(binary)
                    uid, gid = os.geteuid(), os.getegid()
                    review = {"format":"happy-fnos-installer-path-input-v1", "appname":"Happy",
                              "uid":uid,"gid":gid,"roots":{r:pinned(p) for r,p in roots.items()}}
                    record = fixture/"review.json"
                    raw = json.dumps(review,sort_keys=True,separators=(",",":")).encode()
                    record.write_bytes(raw)
                    record.chmod(0o600)
                    env = {"PATH":os.defpath,"LC_ALL":"C","TRIM_APPNAME":"Happy",
                           "TRIM_UID":str(uid),"TRIM_GID":str(gid),
                           "TRIM_RUN_UID":str(uid),"TRIM_RUN_GID":str(gid),
                           "TRIM_APPDEST":str(roots["target"]),"TRIM_PKGVAR":str(roots["app"]),
                           "TRIM_PKGETC":str(roots["etc"]),"TRIM_DATA_ACCESSIBLE_PATHS":str(roots["files"])}
                    pin = hashlib.sha256(expected).hexdigest()
                    args = ["--payload-sha256",pin]
                    if case != "partial-pin":
                        args += ["--payload-size",str(len(expected)+(case=="wrong-size")),
                                 "--payload-arch", ("aarch64" if arch == "x86_64" else "x86_64") if case=="wrong-arch" else arch]
                    before = snapshot(fixture)
                    result = subprocess.run([sys.executable,"-I","-B",str(PREFLIGHT),"--review",str(record),
                                             "--review-sha256",hashlib.sha256(raw).hexdigest(),*args],
                                             cwd=fixture,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3)
                    self.assertEqual(snapshot(fixture),before)
                    if case in ("exact", "load-align-zero", "load-align-one"):
                        self.assertEqual(result.returncode,0,result.stderr)
                        receipt = json.loads(result.stdout)
                        self.assertEqual(receipt["status"],"path-input-custody-only")
                        self.assertEqual(receipt["payload"], {"member":"bin/happy","sha256":pin,
                                                              "bytes":len(expected),"architecture":arch})
                        self.assertIs(receipt["managerIdentityVerified"],False)
                        self.assertIs(receipt["mountsVerified"],False)
                        self.assertIs(receipt["installationAuthorized"],False)
                    else:
                        self.assertNotEqual(result.returncode,0)
                        self.assertEqual(result.stdout,b"")


class InstallerArgumentContract(unittest.TestCase):
    def test_refuses_duplicate_review_or_payload_before_any_custody_claim(self):
        args = ["--review", "/happy-intentionally-absent-review-proof", "--review-sha256", "a" * 64]
        tails = (("--review", "/happy-intentionally-absent-second-review"),
                 ("--review-sha256=" + "b" * 64,),
                 ("--payload-size", "64", "--payload-size", "65"),
                 ("--payload-sha256", "b" * 64, "--payload-sha256", "c" * 64),
                 ("--payload-arch", "x86_64", "--payload-arch", "aarch64"))
        for tail in tails:
            with self.subTest(tail=tail):
                got = subprocess.run([sys.executable, "-IB", str(PREFLIGHT), *args, *tail],
                                     capture_output=True, text=True, timeout=3)
                self.assertEqual(got.returncode, 2, got.stderr)
                self.assertEqual(got.stdout, "")


class BackingRoleTest(unittest.TestCase):
    def test_distinct_visible_roles_cannot_overlap_in_kernel_backing(self):
        compare = runpy.run_path(str(PREFLIGHT))["backing_coordinates"]
        device = os.makedev(8, 1)
        roles = [(("mnt", "payload"), b"10", device),
                 (("mnt", "data"), b"11", device),
                 (("mnt", "user"), b"12", device)]
        base = (b"10 9 8:1 /packages/Happy /mnt/payload rw - ext4 fixture rw\n"
                b"11 9 8:1 /state /mnt/data rw - ext4 fixture rw\n"
                b"12 9 8:1 /files /mnt/user rw - ext4 fixture rw\n")
        self.assertEqual(compare(base, roles)[-1], (b"12", device, ("files",)))
        for bad in (base.replace(b"/files ", b"/state/child "),
                    base.replace(b"/files ", b"/packages/Happy/retained "),
                    base.replace(b"8:1 /files", b"8:2 /files"),
                    base.replace(b"12 9 ", b"13 9 ")):
            with self.subTest(raw=bad):
                with self.assertRaises(ValueError):
                    compare(bad, roles)


if __name__ == "__main__":
    unittest.main()
