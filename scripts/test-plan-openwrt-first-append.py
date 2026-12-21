import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path

PATH = Path(__file__).with_name("plan-openwrt-first-append.py")


class Append(unittest.TestCase):
    def setUp(self):
        self.m = runpy.run_path(str(PATH))
        self.incoming = {n: (120, "sha256:"+"f"*64) for n in self.m["OPENWRT"]}
        self.row = dict(id=490786332, tag_name="v0.1.3", immutable=False, draft=False, prerelease=False,
                        assets=[self.asset(n, proof) for n, proof in self.m["LINUX"].items()])

    def asset(self, name, proof):
        size, digest = proof
        return dict(name=name, state="uploaded", size=size, digest=digest,
                    browser_download_url="https://github.com/huluohu/Happy/releases/download/v0.1.3/"+name)

    def test_stage_requires_exact_signer_manifest_and_feed_package_bytes(self):
        staged = self.m["staged_downloads"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assets = {n: ("fixture "+n).encode() for n in self.m["OPENWRT"]-{"openwrt.json"}}
            pins = {n:hashlib.sha256(data).hexdigest() for n,data in assets.items()}
            release = dict(version="v0.1.3", sourceCommit=self.m["linux"]["SOURCE"],
                           sourceTree=self.m["linux"]["SOURCE_TREE"], signed=True,
                           products={"amd64":"f"*64,"arm64":"a"*64}, files=pins)
            raw = json.dumps(release, sort_keys=True).encode()
            for name, blob in (assets | {"openwrt.json":raw}).items():
                (root/name).write_bytes(blob)
            feed = {f"feeds/{name}":data for name,data in assets.items() if name.endswith((".apk",".ipk"))}
            feed["openwrt.json"] = raw
            self.assertEqual(set(staged(root, feed)), self.m["OPENWRT"])
            member=next(n for n in assets if n.endswith(".apk"))
            with self.assertRaisesRegex(ValueError, "differs"):
                staged(root, feed | {"feeds/"+member:b"changed"})
            with self.assertRaisesRegex(ValueError, "differs"):
                staged(root, feed | {"openwrt.json":raw+b" "})
            (root/member).write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "differs"):
                staged(root, feed)

    def test_partial_retry_only_adds_missing_openwrt_members(self):
        first = sorted(self.incoming)[0]
        self.row["assets"].append(self.asset(first, self.incoming[first]))
        self.assertEqual(self.m["plan_append"](self.row, self.incoming), sorted(set(self.incoming)-{first}))
        self.row["assets"] += [self.asset(n,p) for n,p in self.incoming.items() if n != first]
        self.assertEqual(self.m["plan_append"](self.row, self.incoming), [])

    def test_rejects_changed_linux_wrong_release_immutable_or_unexpected_assets(self):
        from copy import deepcopy
        def changed(key, value):
            return self.row | {key: value}
        edits = [changed("id", 490786333), changed("immutable", True),
                 changed("tag_name", "v0.1.4"), changed("draft", True), changed("prerelease", True),
                 changed("assets", self.row["assets"][:-1]),
                 changed("assets", self.row["assets"]+[self.row["assets"][0]]),
                 changed("assets", self.row["assets"]+[self.asset("surprise.zip", (120,"sha256:"+"a"*64))])]
        bad = deepcopy(self.row)
        bad["assets"][0]["digest"]="sha256:"+"b"*64
        edits.append(bad)
        for row in edits:
            with self.subTest(row=row.get("id")), self.assertRaises(ValueError):
                self.m["plan_append"](row,self.incoming)

    def test_refuses_existing_same_name_with_different_content_and_incomplete_signed_roster(self):
        first=sorted(self.incoming)[0]
        for proof in ((120,"sha256:"+"a"*64), (119, self.incoming[first][1])):
            with self.assertRaises(ValueError):
                self.m["plan_append"](self.row | {"assets":self.row["assets"]+[self.asset(first, proof)]}, self.incoming)
        with self.assertRaises(ValueError):
            self.m["plan_append"](self.row, {k:v for k,v in self.incoming.items() if k != first})


if __name__ == "__main__":
    unittest.main()
