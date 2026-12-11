"""Host-side installer-input contract. No fnOS manager, media mount or installer."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PREFLIGHT = Path(__file__).resolve().parents[1] / "installer-input-preflight.py"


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


if __name__ == "__main__":
    unittest.main()
