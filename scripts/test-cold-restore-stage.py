#!/usr/bin/env python3
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "docker" / "stage-cold-restore.py"

class StageRestore(unittest.TestCase):
    def test_single_volume_never_stages_a_split_folder_library(self):
        base = b'{"store":"fs-' + b'1' * 32 + b'","owner":"' + b'2' * 64 + b'","epoch":"' + b'3' * 64 + b'"}'
        for registration, accepted in (
            (None, True),
            (base, True),
            (base[:-1] + b',"mediaRoot":"/var/lib/happy-storage"}', False),
            (base[:-1] + b',"largeMediaProfile":"mounted-media-v1","mediaRoot":"/var/lib/happy-storage"}', False),
            (base[:-1] + b',"mediaRoot":null}', False),
            (base[:-1] + b',"unknown":"value"}', False),
            (base[:-1] + b',"store":"another"}', False),
            (b'broken', False),
        ):
            with self.subTest(registration=registration), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                output = root / "staged"
                output.mkdir(mode=0o700)
                archive = root / "app.tgz"
                with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as stream:
                    directory = tarfile.TarInfo(".")
                    directory.type = tarfile.DIRTYPE
                    directory.mode = 0o700
                    stream.addfile(directory)
                    rows = [("state.json", b"opaque app state")]
                    if registration is not None:
                        rows.append(("file-folders-enrolled-v1.json", registration))
                    for name, raw in rows:
                        item = tarfile.TarInfo("./" + name)
                        item.mode, item.size = 0o600, len(raw)
                        stream.addfile(item, io.BytesIO(raw))
                archive.chmod(0o600)
                original = archive.read_bytes()
                result = subprocess.run([sys.executable, str(TOOL), str(archive), "--sha256",
                                         hashlib.sha256(original).hexdigest(), "--private-parent",
                                         str(output)], text=True, capture_output=True)
                self.assertEqual(archive.read_bytes(), original)
                if accepted:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    restored = Path(result.stdout.strip().removeprefix("restore_stage_ready "))
                    self.assertEqual((restored / "state.json").read_bytes(), b"opaque app state")
                    if registration is not None:
                        self.assertEqual((restored / "file-folders-enrolled-v1.json").read_bytes(), registration)
                else:
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("restore_stage_pair_required" if b'"/var/lib/happy-storage"' in registration
                                  else "restore_stage_refused", result.stderr)
                    self.assertEqual(list(output.iterdir()), [])

    def test_success_and_failures_do_not_touch_live_data(self):
        with tempfile.TemporaryDirectory(prefix="happy-stage-test-") as temp:
            base = Path(temp)
            root = base / "private"
            root.mkdir(mode=0o700)
            live = root / "live"
            live.mkdir(mode=0o700)
            (live/"state.json").write_bytes(b"unaffected production sentinel")
            data = b"approved cold state\x00\xff"
            def archive(name, malicious=False):
                path=base/name
                with tarfile.open(path,"w:gz",format=tarfile.GNU_FORMAT) as t:
                    for name in (".","./folder"):
                        i=tarfile.TarInfo(name);i.type=tarfile.DIRTYPE;i.mode=0o700;t.addfile(i)
                    for name, b in (("./state.json",data),("./folder/known.bin",bytes(range(256)))):
                        i=tarfile.TarInfo(name);i.mode=0o600;i.size=len(b);t.addfile(i,io.BytesIO(b))
                    if malicious:
                        i=tarfile.TarInfo("./folder/escape");i.type=tarfile.SYMTYPE;i.linkname="../live";t.addfile(i)
                path.chmod(0o600)
                return path,hashlib.sha256(path.read_bytes()).hexdigest()
            p,good=archive("healthy.tar.gz")
            poisoned,poisoned_hash=archive("unsafe.tar.gz",True)
            def run(path, expected, target=root):
                return subprocess.run([sys.executable,str(TOOL),str(path),"--sha256",expected,"--private-parent",str(target)],text=True,capture_output=True)
            for path,digest in ((p,"0"*64),(poisoned,poisoned_hash)):
                self.assertNotEqual(run(path,digest).returncode,0)
                self.assertEqual(list(root.iterdir()),[live])
            r=run(p,good)
            self.assertEqual(r.returncode,0,r.stderr)
            dest=Path(r.stdout.strip().removeprefix("restore_stage_ready "))
            self.assertEqual(dest.parent,root)
            self.assertNotEqual(dest,live)
            self.assertEqual((dest/"state.json").read_bytes(),data)
            self.assertEqual((dest/"folder"/"known.bin").read_bytes(),bytes(range(256)))
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode),0o700)
            self.assertEqual(stat.S_IMODE((dest/"state.json").stat().st_mode),0o600)
            self.assertEqual((live/"state.json").read_bytes(),b"unaffected production sentinel")
            symlink=base/"alias"
            symlink.symlink_to(root)
            self.assertNotEqual(run(p,good,symlink).returncode,0)
            self.assertEqual(set(root.iterdir()),{live,dest})
if __name__=="__main__":
    unittest.main()
