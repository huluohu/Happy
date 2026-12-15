"""Run with python3 -IB scripts/test-stage-release-nas-inputs.py."""
from io import BytesIO
import errno
import hashlib
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch

S = runpy.run_path(str(Path(__file__).with_name("stage-release-nas-inputs.py")))

TAG = "v1.2.3"
ROOT = Path("/home/runner/work/Happy/Happy")
DESKTOP = Path("/home/runner/work/_temp/happy-desktop")
DETACHED = Path("/home/runner/work/_temp/happy-detached")
SEAL = "e" * 64
ARCHES = ("amd64","arm64")
SOURCE = {"sourceCommit":"1"*40,"sourceTree":"2"*40,"sourceDateEpoch":1234}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class StageInputsTest(unittest.TestCase):
    def proof(self, origin=ROOT, corrupt=None, moved=False):
        locals_={}
        docs={}
        expected={}
        web="a"*64
        for arch in ARCHES:
            basename=f"happy-{TAG}-linux-{arch}/happy"
            expected_path=str(origin/"bin/packages"/basename)
            local=Path("/private-transferred")/basename
            raw = ("elf for "+arch).encode()
            record= dict(path=expected_path,environment={"GOARCH":arch},sha256=sha(raw),
                         webDistSHA256=web, format="happy-native-build-verification-v2",size=len(raw))
            if corrupt and corrupt[0]==arch:
                record.update(corrupt[1])
            record_raw=S["RELEASE"]["PRODUCER"]["encode"](record)
            docs[DETACHED/(arch+"-product.json")]=record_raw
            locals_[arch]=dict(path=str(local),sha256=sha(raw),
                               verificationSHA256=sha(record_raw),arch=arch)
            expected[arch]= dict(archiveSHA256=("d" if arch=="amd64" else "c")*64,
                                recordSHA256=sha(record_raw),elfSHA256=sha(raw),elfBytes=len(raw))
        native=f"happy-native-{TAG}-linux-amd64.tar.gz"
        desktop={"files": {native: "b"*64}}
        desktopfile=S["RELEASE"]["PRODUCER"]["encode"](desktop)
        docs[DESKTOP/"desktop.json"]=desktopfile
        detached=dict(desktopSHA256=sha(desktopfile), webDistSHA256=web,products=expected)
        envelope=S["RELEASE"]["PRODUCER"]["encode"](detached)
        docs[DETACHED/"docker-native-inputs.json"]=envelope
        if moved:
            docs[DESKTOP/"desktop.json"]=b"not the sealed desktop bytes"
        return locals_,docs,sha(envelope)

    def plan(self,*args,**kwargs):
        p,docs,seal=self.proof(*args,**kwargs)
        def read(path,cap):
            raw=docs[path]
            self.assertLessEqual(len(raw),cap)
            return raw,None
        return S["input_plan"](ROOT,TAG,DESKTOP,DETACHED,seal,p,read=read)

    def test_closed_roster_is_native_amd64_archive_and_two_original_pairs(self):
        actual=self.plan()
        wanted={Path(f"happy-native-{TAG}-linux-amd64.tar.gz")}
        for arch in ARCHES:
            wanted|={Path(f"happy-{TAG}-linux-{arch}/happy"),
                     Path(f"native-evidence/happy-{TAG}/{arch}-product.json")}
        self.assertEqual(set(actual),wanted)
        self.assertEqual(actual[Path(f"happy-native-{TAG}-linux-amd64.tar.gz")][1],"b"*64)
        for arch in ARCHES:
            item=actual[Path(f"native-evidence/happy-{TAG}/{arch}-product.json")]
            self.assertEqual(item[0],DETACHED/(arch+"-product.json"))
            expected=sha(self.proof()[1][item[0]])
            self.assertEqual(item[1],expected)

    def test_incompatible_original_absolute_path_not_rewritten(self):
        for base in (Path("/other/Happy"),Path("/home/runner/../work/Happy/Happy")):
            with self.subTest(base=base),self.assertRaisesRegex(ValueError,"absolute path"):
                self.plan(base)

    def test_wrong_format_hash_arch_receipt_and_replaced_desktop_refused(self):
        for corrupt in (("amd64",{"format":"happy-native-build-verification-v1"}),
                        ("arm64",{"sha256":"f"*64}),
                        ("arm64",{"environment":{"GOARCH":"amd64"}}),
                        ("amd64",{"webDistSHA256":"z"*64})):
            with self.subTest(corrupt=corrupt),self.assertRaises(ValueError):
                self.plan(corrupt=corrupt)
        with self.assertRaises(ValueError):
            self.plan(moved=True)
        p,docs,seal=self.proof()
        p["amd64"]["verificationSHA256"]="0"*64
        with self.assertRaises(ValueError):
            S["input_plan"](ROOT,TAG,DESKTOP,DETACHED,seal,p,read=lambda path,cap:(docs[path],None))

    def test_copy_digest_and_bounded_short_or_excess_bytes(self):
        payload=b"original bytes \0 not JSON rewrite"
        for before,nominal_size,digest in ((payload,len(payload)+1,sha(payload)),
                                           (payload,len(payload)-1,sha(payload)),
                                           (b"changed",len(b"changed"),sha(payload))):
            with self.assertRaises(ValueError):
                S["copy_bytes"](BytesIO(before),BytesIO(),nominal_size,digest)
        out=BytesIO()
        S["copy_bytes"](BytesIO(payload),out,len(payload),sha(payload))
        self.assertEqual(out.getvalue(),payload)

    def test_collision_cannot_overwrite_or_fall_back_to_normal_rename(self):
        rename = Mock(return_value=-1)
        libc = Mock(renameat2=rename)
        with patch("ctypes.CDLL", return_value=libc), patch("ctypes.get_errno", return_value=errno.EEXIST):
            with self.assertRaises(OSError) as error:
                S["publish_new"](10,20)
        self.assertEqual(error.exception.errno,errno.EEXIST)
        rename.assert_called_once_with(10,b"packages",20,b"packages",1)

    def test_stage_github_checkout_binding_is_exact(self):
        env={"GITHUB_WORKSPACE":str(ROOT),"GITHUB_SHA":SOURCE["sourceCommit"]}
        S["runner_identity"](ROOT,SOURCE,env)
        for changed in ({"GITHUB_WORKSPACE":"/other/checkout"},{"GITHUB_SHA":"2"*40},{"GITHUB_SHA":None}):
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                S["runner_identity"](ROOT,SOURCE,env|changed)

if __name__=="__main__":
    unittest.main()
