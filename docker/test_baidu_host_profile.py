import hashlib
import json
import os
import pathlib
import tempfile
import unittest

from baidu_host_profile import prepare_frame,read_private_leaf,stage_enrollment


class HostSourceTest(unittest.TestCase):
    def test_exact_profile_and_secret_separate_permissions_and_digests(self):
        with tempfile.TemporaryDirectory() as td:
            a,b=pathlib.Path(td,"profile.json"),pathlib.Path(td,"owned.app-key")
            material=(b'{"version":1}',b"owned-fixture")
            for path, raw in zip((a,b),material):
                path.write_bytes(raw)
                path.chmod(0o600)
            sha=[hashlib.sha256(raw).hexdigest() for raw in material]
            prepared=prepare_frame("A"*43,str(a),str(b),*sha)
            self.assertEqual(json.loads(prepared)["profileSha256"],sha[0])
            self.assertNotIn(material[1],prepared)
            for bad in ("B"*43,"A"*44):
                with self.assertRaises(ValueError):
                    prepare_frame(bad,str(a),str(b),*sha)
            link=pathlib.Path(td,"link")
            link.symlink_to(b)
            with self.assertRaises(OSError):
                read_private_leaf(str(link),4096)
            os.link(b, pathlib.Path(td,"hard"))
            with self.assertRaises(ValueError):
                read_private_leaf(str(b),4096)
            pathlib.Path(td,"hard").unlink()
            b.chmod(0o640)
            with self.assertRaises(ValueError):
                read_private_leaf(str(b),4096)
            b.chmod(0o600)
            b.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                prepare_frame("A"*43,str(a),str(b),*sha)

    def test_canonical_registered_callback_must_match_reviewed_profile(self):
        with tempfile.TemporaryDirectory() as td:
            a,b=pathlib.Path(td,"profile.json"),pathlib.Path(td,"owned.app-key")
            callback="http://127.0.0.1:8902/baidu/oauth"
            profile=json.dumps({"version":1,"clientId":"owned","folder":"/approved","callback":callback}).encode()
            secret=b"owned-key"
            for path,raw in ((a,profile),(b,secret)):
                path.write_bytes(raw)
                path.chmod(0o600)
            sha=[hashlib.sha256(raw).hexdigest() for raw in (profile,secret)]
            self.assertTrue(prepare_frame("A"*43,str(a),str(b),*sha,callback))
            with self.assertRaises(ValueError):
                prepare_frame("A"*43,str(a),str(b),*sha,"http://127.0.0.1:9912/baidu/oauth")

    def test_setup_command_has_no_credentials_or_selection_as_arguments(self):
        pin={"id":"a"*64,"image":"sha256:"+"d"*64,"project":"owned",
             "started":"2026-12-20T01:00:00Z"}
        engine=dict(pin,service="happy",user="10001:10001",running=True,readOnly=True,privileged=False,health="healthy")
        raw=b'{"selection":"synthetic-selection","appKey":"synthetic-key"}'
        def invoke(argv, data):
            self.assertEqual(argv[-1],"baidu-container-setup-in")
            self.assertNotIn("synthetic-",repr(argv))
            self.assertEqual(data,raw)
            return b"staged\n"
        self.assertTrue(stage_enrollment(lambda:engine,invoke,pin,raw))
        def rotated(argv,data):
            engine["started"]="2026-12-20T01:01:00Z"
            return invoke(argv,data)
        self.assertFalse(stage_enrollment(lambda:engine,rotated,pin,raw))
