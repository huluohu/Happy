#!/usr/bin/env python3
"""Offline release flow; synthetic packages, no network, credentials or release writes."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import runpy
import unittest
from unittest.mock import patch

m = runpy.run_path(str(Path(__file__).with_name("release-downloads.py")))
ops = m["publish_assets"].__globals__


class RetryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = (Path(__file__).resolve().parents[1]/".github/workflows/release.yml").read_text()

    def test_pass_exact_producer_ids_alongside_digests(self):
        for job, producer, pin, key in (("docker-publish","docker-build","digest","artifact_id"),
                                        ("feed","openwrt","feed_sha256","feed_artifact_id")):
            section = self.workflow.split("\n  "+job+":\n",1)[1].split("\n\n",1)[0]
            self.assertIn("actions: read",section)
            self.assertIn("if: github.event_name == 'push'",section)
            for name in (key,pin):
                self.assertIn("      "+name+": ${{ needs."+producer+".outputs."+name+" }}",section)
            self.assertNotIn("github.run_attempt", section)

    def test_retry_from_earlier_attempt_has_only_required_authority(self):
        # Re-run the publish jobs in the same run after the build jobs succeeded.
        folder = Path(__file__).resolve().parents[1]/".github/workflows"
        for caller, producer, child, param, access in (
            ("docker-publish","docker-build","docker-hub","artifact_id","read"),
            ("feed","openwrt","openwrt-feed","feed_artifact_id","write"),
        ):
            call = self.workflow.split("\n  "+caller+":\n",1)[1].split("\n\n",1)[0]
            self.assertIn("uses: ./.github/workflows/"+child+".yml",call)
            self.assertIn("      contents: "+access,call)
            self.assertIn("      actions: read",call)
            code = (folder/(child+".yml")).read_text()
            publish = code.split("\n  publish:\n",1)[1]
            scope = publish if child == "docker-hub" else code.split("\njobs:")[0]
            self.assertIn("actions: read", scope)
            self.assertIn("contents: "+access, scope)
            self.assertIn("github.ref_protected",publish)
            block = publish.split("actions/download-artifact@",1)[1].split("\n      - ",1)[0]
            self.assertIn("github-token: ${{ github.token }}",block)
            self.assertIn("repository: ${{ github.repository }}",block)
            output = "${{ needs."+producer+".outputs."+param+" }}"
            passed = call.split("\n      "+param+": ",1)[1].splitlines()[0].replace(output,"7101")
            for attempt in (1,2):
                rendered = block.replace("${{ inputs."+param+" }}",passed).replace(
                    "${{ github.run_id }}","9000").replace("${{ github.run_attempt }}",str(attempt))
                self.assertIn("run-id: 9000", [x.strip() for x in rendered.splitlines()])
                self.assertIn("artifact-ids: 7101", [x.strip() for x in rendered.splitlines()])
                self.assertNotIn("name:", rendered)

    def test_all_downloads_bind_run_not_attempt(self):
        downloads = self.workflow.split("- uses: actions/download-artifact@")[1:]
        self.assertEqual(len(downloads),5)
        for text in downloads:
            block = text.split("\n      - ",1)[0]
            for binding in ("artifact-ids: ${{ needs.", "run-id: ${{ github.run_id }}",
                            "repository: ${{ github.repository }}","github-token: ${{ github.token }}"):
                self.assertIn(binding,block)
            self.assertNotIn("github.run_attempt",block)

    def test_producer_preflight(self):
        import subprocess
        import textwrap
        gate = self.workflow.split("Require exact same-run artifact IDs",1)[1].split("\n      - ",1)[0]
        self.assertIn("OCI_ID: ${{ needs.docker-build.outputs.artifact_id }}",gate)
        self.assertIn("FEED_ID: ${{ needs.openwrt.outputs.feed_artifact_id }}",gate)
        command = textwrap.dedent(gate.split("run: |\n",1)[1])
        def accepted(**updates):
            env = dict(GITHUB_EVENT_NAME="push",DESKTOP="71",NAS="72",ROUTER="73",OCI_ID="74",FEED_ID="75",
                       OCI="sha256:"+"a"*64,FEED="b"*64)
            env.update(updates)
            return subprocess.run(["bash","-euo","pipefail","-c",command],env=env).returncode == 0
        self.assertTrue(accepted())
        self.assertTrue(accepted(GITHUB_EVENT_NAME="workflow_dispatch",FEED_ID="",FEED=""))
        self.assertFalse(accepted(FEED=""))
        for key in ("OCI_ID","FEED_ID"):
            for bad in ("","0","03","7,8","1234567890123456","*","7\n8","-1"):
                self.assertFalse(accepted(**{key:bad}), (key,bad))


class Release(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.desktop, self.router, self.nas, self.out = [root/n for n in ("desktop","router","nas","out")]
        for folder in (self.desktop, self.router, self.nas):
            folder.mkdir()
        tag = self.tag = "v1.2.3"
        source = self.identity = dict(version=tag, sourceCommit="1"*40, sourceTree="2"*40)
        products = {"amd64":"3"*64, "arm64":"4"*64}
        for folder, names, receipt, fields in (
            (self.desktop, m["linux_names"](tag)|{"SHA256SUMS"}, "desktop.json", dict(webDistSHA256="5"*64)),
            (self.router, m["router_names"](tag), "openwrt.json", dict(signed=True)),
        ):
            for name in names:
                (folder/name).write_bytes(name.encode())
            files = {name:m["sha"](folder/name) for name in names}
            m["write"](folder/receipt, dict(**source, products=products, files=files, **fields))
        for platform, builds in m["nas_groups"](tag,22).items():
            rows = []
            for arch,name in builds.items():
                (self.nas/name).write_bytes(name.encode())
                rows.append(dict(platform=platform, architecture=arch, path="/prior/"+name,
                                 sha256=m["sha"](self.nas/name)))
            row = dict(source=source["sourceCommit"], tree=source["sourceTree"],
                       binaries={k:products[k] for k in builds}, artifacts=rows)
            receipt = platform+"-pair.json"
            if platform == "fnos":
                receipt = "fnos.json"
                (self.nas/"Happy.lock.json").write_bytes(b"{}")
                row.update(version=tag[1:], signed=False, lockSHA256=m["sha"](self.nas/"Happy.lock.json"),
                           nativeArchiveSHA256=m["sha"](self.desktop/f"happy-native-{tag}-linux-amd64.tar.gz"))
            m["write"](self.nas/receipt, row)

        m["write"](self.nas/"nas-status.json", dict(dsmBuild=22, format="happy-nas-release-v1",
                 version=tag, source=source["sourceCommit"], tree=source["sourceTree"], binaries=products,
                 qnapFreshOnly=True, signed=False, state="ready", blocked={},
                 artifacts={p.name:m["sha"](p) for p in self.nas.iterdir()}))

    def gather(self, publish=True):
        return m["gather"](self.identity, self.desktop, self.router, self.nas, self.out, publish)

    def test_inventory_requires_one_frontend(self):
        packages = self.out
        evidence = packages/"native-evidence"/("happy-"+self.tag)
        evidence.mkdir(parents=True)
        for path in self.desktop.iterdir():
            if path.name != "desktop.json":
                (packages/path.name).write_bytes(path.read_bytes())
        for index, arch in enumerate(("amd64","arm64")):
            elf = packages/f"happy-{self.tag}-linux-{arch}/happy"
            elf.parent.mkdir()
            elf.write_bytes(arch.encode())
            path = evidence/f"{arch}-product.json"
            m["write"](path, dict(**self.identity, format="happy-native-build-verification-v2", kind="product",
                                  webDistSHA256=str(index+1)*64, sha256=m["sha"](elf)))
        with self.assertRaises(ValueError):
            m["inventory"](self.identity, packages)
        self.assertFalse((packages/"desktop.json").exists())
        path.write_text(json.dumps(dict(m["record"](path),webDistSHA256="1"*64)))
        m["inventory"](self.identity, packages)
        self.assertEqual(m["record"](packages/"desktop.json")["webDistSHA256"],"1"*64)

    def test_invalid_version(self):
        for tag in ("v0.0.0","main","v1.02.3","v1.2.3\n","v1.2.3-rc1","v1111.2222.3333"):
            with self.assertRaises(ValueError):
                m["numeric"](tag)

    def test_all_downloads(self):
        seal = self.gather()
        files = m["sealed"](self.identity, self.out, seal)
        self.assertEqual(len(files),22)
        self.assertNotIn("nas-status.json",files)
        self.assertIn("Happy-1.2.3-22-armv8.spk",files)
        self.assertNotIn("desktop.json",files)
        (self.out/"Happy_1.2.3_arm_64.qpkg").write_bytes(b"replacement")
        with self.assertRaises(ValueError):
            m["sealed"](self.identity,self.out,seal)

    def test_dry_only(self):
        for file in self.nas.iterdir():
            if file.name != "nas-status.json":
                file.unlink()
        with self.assertRaises(ValueError):
            self.gather()
        path = self.router/"openwrt.json"
        row = m["record"](path)
        row["signed"] = False
        path.write_text(json.dumps(row))
        status = self.nas/"nas-status.json"
        status.write_text(json.dumps(dict(m["record"](status), artifacts={}, state="blocked")))
        seal = self.gather(False)
        with self.assertRaises(ValueError):
            m["sealed"](self.identity,self.out,seal)

    def test_invalid_inputs(self):
        for path in [self.router/"openwrt.json",self.nas/"fnos.json",self.nas/"dsm-pair.json",
                     self.desktop/"desktop.json",self.nas/"qnap-pair.json"]:
            data = path.read_bytes()
            path.write_bytes(data.replace(b"3"*64,b"7"*64))
            with self.assertRaises(ValueError):
                self.gather()
            path.write_bytes(data)
        for folder in (self.nas,self.desktop,self.router):
            extra = folder/"docker.tar"
            extra.write_bytes(b"not a release attachment")
            with self.assertRaises(ValueError):
                self.gather()
            extra.unlink()

    def test_altered_apk(self):
        next(self.router.glob("*.apk")).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.gather()

    def test_unprotected_or_manual_refused(self):
        with patch.dict(os.environ, GITHUB_REPOSITORY="huluohu/Happy", GITHUB_EVENT_NAME="workflow_dispatch",
                        GITHUB_REF_PROTECTED="true", GITHUB_REF="refs/tags/v1.2.3"):
            with self.assertRaises(ValueError):
                m["remote_guard"](self.identity)
            os.environ.update(GITHUB_EVENT_NAME="push", GITHUB_REF_PROTECTED="false")
            with self.assertRaises(ValueError):
                m["remote_guard"](self.identity)

    def test_protected_annotated_tag_and_default_ancestry(self):
        tag = self.tag
        commit = self.identity["sourceCommit"]
        with patch.dict(os.environ, GITHUB_REPOSITORY="huluohu/Happy", GITHUB_EVENT_NAME="push",
                        GITHUB_REF_PROTECTED="true", GITHUB_REF="refs/tags/"+tag, DEFAULT_BRANCH="main"):
            replies = {"branches/main":{"protected":True,"commit":{"sha":"d"*40}},
                       "compare/"+commit+"..."+"d"*40+"?per_page=1":{"status":"ahead"},
                       "git/ref/tags/"+tag:{"ref":"refs/tags/"+tag,"object":{"type":"tag","sha":"e"*40}},
                       "git/tags/"+"e"*40:{"object":{"type":"commit","sha":commit}}}
            with patch.dict(ops, api=lambda key:replies[key.removeprefix("repos/huluohu/Happy/")]):
                self.assertEqual(m["remote_guard"](self.identity),"repos/huluohu/Happy")
                replies["git/tags/"+"e"*40]["object"]["sha"] = "a"*40
                with self.assertRaises(ValueError):
                    m["remote_guard"](self.identity)
                replies["branches/main"]["protected"] = False
                with self.assertRaises(ValueError):
                    m["remote_guard"](self.identity)

    def test_draft_then_publish_retry_and_conflict(self):
        seal = self.gather()
        state, writes = {}, []
        def api(url, data=None, method=None):
            if data is not None:
                writes.append(method or "POST")
                if method is None:
                    state.update(id=77,assets=[])
                state.update(data)
            return state
        def upload(repo, number, path):
            state["assets"].append(dict(state="uploaded",name=path.name,digest="sha256:"+m["sha"](path)))
        def call(*args,**kwargs):
            return json.dumps([[state]] if state else []).encode()
        with patch("builtins.print"), patch.dict(ops, api=api, upload=upload, remote_guard=lambda identity:"repos/owned/test"), \
             patch.dict(os.environ,HAPPY_RELEASE_ENABLED="true"), patch("subprocess.check_output",call):
            args = self.identity,self.out,seal
            self.assertEqual(m["publish_assets"](*args),77)
            self.assertTrue(state["draft"])
            m["publish_assets"](*args,77)
            self.assertFalse(state["draft"])
            m["publish_assets"](*args)
            m["publish_assets"](*args,77)
            state["assets"][0]["digest"] = "sha256:"+"9"*64
            with self.assertRaises(ValueError):
                m["publish_assets"](*args)
            self.assertEqual(writes,["POST","PATCH"])


if __name__ == "__main__":
    unittest.main()
