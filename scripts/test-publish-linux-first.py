"""Check the closed Linux release transfer and its draft-to-public sequence."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy
import unittest
from zipfile import ZipFile

MOD = Path(__file__).with_name("publish-linux-first.py")


class FirstLinuxRelease(unittest.TestCase):
    def setUp(self):
        self.m = runpy.run_path(str(MOD))
        self.namespace = self.m["publish"].__globals__
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.downloads = self.root/"downloads"
        self.output = self.root/"publish"
        self.pins = {}
        for name, kind in self.m["ROSTER"].items():
            p = self.downloads/kind/name
            p.parent.mkdir(exist_ok=True, parents=True)
            p.write_bytes(name.encode())
            self.pins[name] = sha256(p.read_bytes()).hexdigest()
        self.namespace["PINS"] = self.pins
        archives={}
        for kind,(asset_id,_) in self.namespace["ARCHIVES"].items():
            transport=self.downloads/(kind+".zip")
            with ZipFile(transport,"w") as f:
                for name in self.m["MEMBERS"][kind]:
                    f.writestr(name,name.encode())
            archives[kind]=(asset_id,sha256(transport.read_bytes()).hexdigest())
        self.namespace["ARCHIVES"]=archives

    def test_changed_asset_is_refused_without_creating_output(self):
        archive = self.downloads/"desktop.zip"
        archive.write_bytes(b"wrong transport")
        with self.assertRaisesRegex(ValueError, "artifact archive digest"):
            self.m["assemble"](self.downloads,self.output)
        self.assertFalse(self.output.exists())

    def test_publication_patches_only_after_expected_draft_assets_verified(self):
        files = self.m["assemble"](self.downloads,self.output)
        self.assertEqual(set(files),set(self.pins)|{"SHA256SUMS.release","release.json"})
        events, state = [], None
        prefix = self.m["REPO_API"]
        def api(endpoint, method="GET", payload=None, path=None):
            nonlocal state
            events.append((method, endpoint))
            if endpoint == prefix+"/git/ref/tags/v0.1.3":
                return dict(ref="refs/tags/v0.1.3",object=dict(type="commit",sha=self.m["SOURCE"]))
            if endpoint == prefix+"/releases?per_page=100":
                return [[]]
            if endpoint == prefix+"/releases" and method == "POST":
                state = dict(id=42, assets=[], **payload)
                return deepcopy(state)
            if endpoint.startswith("https://uploads.github.com/"):
                asset = dict(name=path.name, digest="sha256:"+files[path.name], size=path.stat().st_size, state="uploaded",
                             browser_download_url=self.m["DOWNLOAD_BASE"]+path.name)
                state["assets"].append(asset)
                return deepcopy(asset)
            if endpoint == prefix+"/releases/42":
                if method == "PATCH":
                    self.assertEqual(len(state["assets"]),len(files))
                    state.update(payload)
                return deepcopy(state)
            raise AssertionError(endpoint)
        self.m["publish"](self.output,api)
        self.assertFalse(state["draft"])
        self.assertEqual(sum(method=="PATCH" for method,_ in events),1)

    def test_existing_unrelated_release_never_overwritten(self):
        prefix=self.m["REPO_API"]
        def api(endpoint,method="GET",**_):
            self.assertEqual(method,"GET")
            if endpoint==prefix+"/git/ref/tags/v0.1.3":
                return dict(ref="refs/tags/v0.1.3",object=dict(type="commit",sha=self.m["SOURCE"]))
            return [[dict(tag_name="v0.1.3",draft=False)]]
        self.m["assemble"](self.downloads,self.output)
        with self.assertRaisesRegex(ValueError,"already exists"):
            self.m["publish"](self.output,api)


if __name__=="__main__":
    unittest.main()
