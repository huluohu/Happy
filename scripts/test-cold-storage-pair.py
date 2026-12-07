import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest

MODULE = importlib.util.spec_from_file_location("pair_tool", Path(__file__).resolve().parent.parent / "docker/cold-storage-pair.py")
pair_tool = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(pair_tool)


def archive(path, members):
    with tarfile.open(path, "w:gz", format=tarfile.GNU_FORMAT) as stream:
        for name, contents in members:
            info = tarfile.TarInfo(name)
            info.mode = 0o600
            if contents is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o700
                stream.addfile(info)
            else:
                info.size = len(contents)
                stream.addfile(info, io.BytesIO(contents))
    path.chmod(0o600)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pack(root, suffix, payload, *, other=False):
    directory = root / suffix
    directory.mkdir(mode=0o700)
    bind = dict(store="fs-fixture", epoch="owned-epoch", owner="fixture")
    reg = json.dumps({**bind, "mediaRoot": pair_tool.MEDIA}).encode()
    app = archive(directory / "app.tgz", [
        (".", None), ("./state.json", b"app-" + payload),
        ("./file-folders-enrolled-v1.json", reg)])
    index = json.dumps({"namespace":{"binding":{**bind, **({"store":"different"} if other else {})}}}).encode()
    media = archive(directory / "media.tgz", [
        (".", None), ("./private-files-v1", None),
        ("./private-files-v1/index.json", index),
        ("./private-files-v1/b-" + "1"*32, payload)])
    manifest = (json.dumps(dict(version=1,generation=suffix*32,app=app,media=media))+"\n").encode()
    dest = directory / "manifest.json"
    dest.write_bytes(manifest)
    dest.chmod(0o600)
    return directory, hashlib.sha256(manifest).hexdigest()


class PairedColdRestore(unittest.TestCase):
    def test_match_and_mixed_generation(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            snapshots, out = root/"snapshots", root/"restored"
            snapshots.mkdir(mode=0o700); out.mkdir(mode=0o700)
            a, digest = pack(snapshots, "a", b"payload A")
            b, _ = pack(snapshots, "b", b"payload different B")
            restored = pair_tool.stage(str(a), digest, str(out))
            self.assertEqual((restored/"app/state.json").read_bytes(),b"app-payload A")
            self.assertEqual((restored/("media/private-files-v1/b-"+"1"*32)).read_bytes(),b"payload A")
            shutil.copyfile(b/"media.tgz", a/"media.tgz")
            with self.assertRaises(ValueError):
                pair_tool.stage(str(a),digest,str(out))
            self.assertEqual(list(out.iterdir()),[restored])

    def test_archive_from_different_library_does_not_stage(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root)
            out=root/"restored"; out.mkdir(mode=0o700)
            a, digest=pack(root,"a",b"content",other=True)
            with self.assertRaises(ValueError):
                pair_tool.stage(str(a),digest,str(out))
            self.assertEqual(list(out.iterdir()),[])

    def test_bounded_and_no_unrelated_file(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root); path=root/"denied.tgz"
            a=archive(path,[(".",None),("./private-files-v1",None),
                            ("./private-files-v1/index.json",b"{}"),
                            ("./private-files-v1/extra.txt",b"private unrelated")])
            with self.assertRaises(ValueError):
                pair_tool.validate_archive(path,a,"media")
            old=pair_tool.MEDIA_LIMIT
            try:
                pair_tool.MEDIA_LIMIT=1024
                with self.assertRaises(ValueError):
                    pair_tool.validate_archive(path,a,"media")
            finally:
                pair_tool.MEDIA_LIMIT=old


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
