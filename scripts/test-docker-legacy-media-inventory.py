"""Offline legacy V8 ordinary-owner pair with independent outer checksums."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

FIXTURE=runpy.run_path(str(Path(__file__).with_name("test-cold-storage-pair.py")))
TOOL=FIXTURE["pair_tool"].__file__
archive=FIXTURE["archive"]

class StrictLegacyPair(unittest.TestCase):
    def test_valid_owner_restore_and_same_length_media_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); incoming=root/"backup"; parent=root/"restored"
            incoming.mkdir(mode=0o700);parent.mkdir(mode=0o700)
            binding={"store":"fs-"+"a"*32,"owner":"b"*64,"epoch":"c"*64}
            tag="b-"+"d"*32; child="d-"+"e"*32; item="f-"+"f"*32
            correct=b"actual isolated owner payload"
            damaged=b"!" + correct[1:]
            js=lambda v:json.dumps(v,separators=(",",":")).encode()
            file_hash=hashlib.sha256(correct).hexdigest()
            record=dict(ownerId=binding["owner"],ownerEpoch=binding["epoch"],blobId=tag,
                        item=dict(id=item,name="owner.txt",bytes=len(correct),sha256=file_hash,revision=1,trashed=False))
            index=dict(schema=1,storeId=binding["store"],generation=4,catalogVersion=0,
                       records=[record],stages=[],intents=[],receipts=[])
            ns=dict(binding=binding,version=4,nodes={child:dict(Parent="root",Name="renamed",Rev=3),
                   "root":dict(Parent="",Name="root",Rev=3)},files={item:child},folderRenames=1)
            good=None
            for case in ("damaged","good","extra","missing","pending","wrong-owner","unsupported-profile"):
                path=incoming/case;path.mkdir(mode=0o700)
                app=archive(path/"app.tgz",[(".",None),("./state.json",b"{}"),
                  ("./file-folders-enrolled-v1.json",js({**binding,"mediaRoot":"/var/lib/happy-storage"}))])
                selected=dict(index)
                if case=="pending": selected["stages"]=[{"ownerId":binding["owner"]}]
                if case=="wrong-owner": selected["records"]=[{**record,"ownerId":"0"*64}]
                media=[(".",None),("./private-files-v1",None),("./private-files-v1/index.json",
                       js(dict(format="happy-owned-folders-v7" if case=="unsupported-profile" else "happy-owned-folders-v8",index=selected,namespace=ns)))]
                if case!="missing":media.append(("./private-files-v1/"+tag, damaged if case=="damaged" else correct))
                if case=="extra":media.append(("./private-files-v1/b-"+"9"*32,b"unlisted file"))
                m=archive(path/"media.tgz",media)
                raw=js(dict(version=1,generation="e"*32,app=app,media=m));receipt=path/"manifest.json"
                receipt.write_bytes(raw);receipt.chmod(0o600)
                args=[sys.executable,"-I","-B",TOOL,"stage","--pair",str(path),
                      "--manifest-sha256",hashlib.sha256(raw).hexdigest(),"--private-parent",str(parent)]
                if case=="damaged":
                    legacy=subprocess.run(args,capture_output=True,check=False,timeout=8)
                    self.assertEqual(legacy.returncode,0,legacy.stderr)
                    # The established unqualified mode matches outer bytes only.
                    old=Path(json.loads(legacy.stdout)["path"])
                    self.assertEqual((old/"media/private-files-v1"/tag).read_bytes(),damaged)
                    from shutil import rmtree
                    rmtree(old)
                result=subprocess.run(args+["--verify-legacy-v8-media-content"],capture_output=True,check=False,timeout=8)
                if case=="good":
                    self.assertEqual(result.returncode,0,result.stderr)
                    details=json.loads(result.stdout)
                    self.assertEqual(details["status"],"restore_pair_staged_v8_media_content_verified")
                    good=Path(details["path"])
                    self.assertEqual((good/"app/state.json").read_bytes(),b"{}")
                    self.assertEqual((good/"media/private-files-v1"/tag).read_bytes(),correct)
                else:
                    self.assertEqual((result.returncode,result.stdout),(1,b""),result.stderr)
                    self.assertEqual(list(parent.iterdir()),[good] if good else [])
                self.assertEqual(receipt.read_bytes(),raw)

if __name__=="__main__": unittest.main()
