"""No keys, network, toolchain downloads, pushes or target devices."""
import importlib.util
import json
import os
import runpy
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1]/"release-feed.py"
spec = importlib.util.spec_from_file_location("openwrt_release", SCRIPT)
feed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feed)


class ReleaseFeed(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        change = patch.object(feed, "ROOT", self.root)
        change.start()
        self.addCleanup(change.stop)
        self.v = "v1.2.3"
        self.files = self.fixture(self.v)

    def fixture(self, version):
        return {name: (version+":"+name).encode() for name in feed.layout(version)}

    def test_formal_native_intake_is_exact_and_never_falls_back(self):
        names = ["amd64","amd64-product.json","arm64","arm64-product.json"]
        token = ":".join(c*64 for c in "abcd")
        for event,publish in (("push",True),("push",False),("workflow_dispatch",True)):
            with patch.dict(os.environ,GITHUB_EVENT_NAME=event), self.assertRaises(ValueError):
                feed.intake_pins("","",publish)
        with patch.dict(os.environ,GITHUB_EVENT_NAME="workflow_dispatch"):
            self.assertIsNone(feed.intake_pins("","",False))
        with patch.dict(os.environ,GITHUB_EVENT_NAME="push"):
            self.assertEqual(feed.intake_pins("314",token,True),dict(zip(names,token.split(":"))))
            for artifact,pins in (("",token),("314",""),("1,2",token),("0",token),("01",token),
                                  ("1",token.upper()),("1",token+":a"),("1",("a"*64+":")*3+"a"*64),
                                  ("1",token.replace("d"*64,"0"*64))):
                with self.subTest(artifact=artifact,pins=pins), self.assertRaises(ValueError):
                    feed.intake_pins(artifact,pins,True)

    def test_export_and_import_keep_the_original_pair_and_reject_changed_records(self):
        native = runpy.run_path(str(SCRIPT.parents[3]/"scripts/native-packages.py"))
        source = dict(sourceCommit="1"*40,sourceTree="2"*40,sourceDateEpoch=1780000000)
        settings = {}
        verify = native["_verified_program"].__globals__
        (self.root/".go-version").write_text("1.27.5\n")
        files = dict(feed.locations(self.v))
        def metadata(path):
            arch = path.parent.name.rsplit("-",1)[1]
            return f"{path}: go1.27.5\n\tpath\thappy.local/happy/cmd/happy\n"+"".join(
                f"\tbuild\t{key}={value}\n" for key,value in settings[arch].items())
        for arch,machine in (("amd64",62),("arm64",183)):
            settings[arch]=dict(native["target_environment"]("linux",arch),vcs="git",**{
                "vcs.modified":"false","vcs.revision":source["sourceCommit"]})
            raw=bytearray(64)
            raw[:7]=b"\x7fELF\x02\x01\x01"
            raw[18:20]=machine.to_bytes(2,"little")
            elf=bytes(raw)
            out=files[arch]
            feed.write(out,elf)
            record=dict(format="happy-native-build-verification-v2",kind="product",scope="compile-and-metadata-only",
                        **source,command=["sh","scripts/go.sh","build","-trimpath","-buildvcs=true",
                        "-ldflags","-s -w","-o",str(out),"./cmd/happy"],
                        environment=native["target_environment"]("linux",arch),exit=0,path=str(out),
                        sha256=feed.sha256(elf),size=len(elf),goVersion="go1.27.5",buildSettings=settings[arch],
                        webDistSHA256="3"*64)
            feed.write(files[arch+"-product.json"],json.dumps(record).encode())
        tmp=self.root/"scratch"
        tmp.mkdir()
        with patch.dict(verify,ROOT=self.root,offline_go_metadata=metadata), \
                patch.dict(native,source_identity=lambda *a:source), \
                patch.object(feed,"native_verifier",return_value=native), patch.object(feed,"output") as output:
            pins=feed.export_original(tmp,self.v)
            output.assert_any_call("native_pins",":".join(pins[n] for n in files))
            stage=tmp/"openwrt-native"
            self.assertEqual({f.name for f in stage.iterdir()},set(files))
            for name,path in files.items():
                self.assertEqual((stage/name).read_bytes(),path.read_bytes())
            wrong=dict(pins,arm64="d"*64)
            with self.assertRaises(ValueError):
                feed.verify_products(self.v,wrong)
            (stage/"unexpected").write_bytes(b"x")
            with self.assertRaises(ValueError):
                feed.transfer(tmp,self.v,pins,False)
            (stage/"unexpected").unlink()
            relocated=self.root/"relocated"
            with patch.object(feed,"ROOT",relocated), patch.dict(os.environ,GITHUB_SHA=source["sourceCommit"]), \
                    patch.object(feed,"git",return_value=source["sourceTree"]):
                feed.transfer(tmp,self.v,pins,True)
                self.assertEqual(feed.verify_products(self.v,pins),pins)
                for name,path in feed.locations(self.v):
                    self.assertEqual(path.read_bytes(),files[name].read_bytes())
            binary=files["arm64"]
            original=binary.read_bytes()
            binary.write_bytes(files["amd64"].read_bytes())
            arm_record=files["arm64-product.json"]
            original_record=arm_record.read_bytes()
            mismatch=json.loads(original_record)
            mismatch["sha256"]=feed.sha256(binary.read_bytes())
            arm_record.write_bytes(json.dumps(mismatch).encode())
            with self.assertRaisesRegex(ValueError,"Actual ELF machine"):
                feed.export_original(self.root/"other",self.v)
            binary.write_bytes(original)
            arm_record.write_bytes(original_record)
            arm=files["arm64-product.json"]
            row=json.loads(arm.read_bytes())
            row["webDistSHA256"]="4"*64
            arm.write_bytes(json.dumps(row).encode())
            with self.assertRaisesRegex(ValueError,"frontend"):
                feed.export_original(self.root/"other",self.v)
            self.assertFalse((self.root/"other").exists())

    def test_stable_fast_forward_and_frozen_version(self):
        first = feed.commit_feed(None, self.v, self.files)
        second = feed.commit_feed(first, "v1.10.0", self.fixture("v1.10.0"))
        self.assertEqual(feed.git("rev-parse", second+"^"), first)
        old = feed.tree_files(first)
        new = feed.tree_files(second)
        self.assertEqual(len(new), 34)
        for name, original in self.files.items():
            self.assertEqual(new[self.v+"/"+name], old["stable/"+name])
            self.assertEqual(feed.git("show", second+":"+self.v+"/"+name).encode(), original)
        for name in feed.layout("v1.10.0"):
            self.assertEqual(new["stable/"+name], new["v1.10.0/"+name])
        for arch in ("x86_64", "aarch64_generic"):
            self.assertIn(f"stable/25.12/{arch}/happy-1.10.0-r0-{arch}.apk", new)
            self.assertIn(f"stable/24.10/{arch}/happy_1.10.0-r0_{arch}.ipk", new)
            self.assertNotIn(f"stable/24.10/{arch}/happy_1.2.3-r0_{arch}.ipk", new)
        self.assertEqual(feed.commit_feed(second, "v1.10.0", self.fixture("v1.10.0")), second)
        for bad in ("v1.9.9", "v1.10.1-rc1", "v02.1.0", "v1000000.0.0"):
            with self.assertRaises(ValueError):
                feed.commit_feed(second, bad, self.fixture(bad))

    def test_mixed_attempt_retry_reads_the_exact_remote_commit_without_push(self):
        # This private file remote already contains the first attempt's commit.
        # Keep the real git fetch / ls-remote / object checks; never run git push.
        remote = self.root/"origin.git"
        subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
        feed.git("remote", "add", "origin", str(remote))
        source = feed.commit_feed(None, self.v, self.files)
        feed.git("update-ref", "HEAD", source)
        tree = feed.git("rev-parse", "HEAD^{tree}")
        folder = self.root/"openwrt-feed"
        meta = dict(sourceCommit=source, sourceTree=tree, signed=True, version=self.v,
                    products={"amd64":"1"*64, "arm64":"2"*64},
                    files={Path(n).name:feed.sha256(b) for n,b in self.files.items()
                           if n.endswith((".apk", ".ipk"))})
        self.files["openwrt.json"] = json.dumps(meta).encode()
        for name, data in self.files.items():
            feed.write(folder/name, data)
        old = feed.commit_feed(None, self.v, self.files)
        pin, _ = feed.bundle(folder, self.v, source)
        summary = self.root/"summary"
        real = feed.git

        def guard(*args, **kwargs):
            self.assertFalse(set(args).intersection({"push", "commit-tree", "-w"}))
            return real(*args, **kwargs)

        with patch.dict(os.environ, GIT_ALLOW_PROTOCOL="file", GITHUB_REPOSITORY="owner/repo",
                        PLANNED_FEED_COMMIT=old, PLANNED_FEED_PARENT="none",
                        GITHUB_RUN_ATTEMPT="2", GITHUB_STEP_SUMMARY=str(summary), FEED_SHA256=pin,
                        GITHUB_OUTPUT=str(self.root/"outputs")):
            def mirror(ref, oid):
                subprocess.run(["git", "-C", str(remote), "fetch", "-q", "--no-tags",
                                str(self.root), oid+":"+ref], check=True)
            mirror("refs/tags/"+self.v, source)
            mirror(feed.BRANCH, old)
            with patch.object(feed, "git", side_effect=guard):
                feed.publish(self.root, self.v, source)
                self.assertIn(old+"/"+self.v, summary.read_text())
                self.assertIn("/24.10/x86_64\n", summary.read_text())
                self.assertEqual((self.root/"outputs").read_text().splitlines(), [
                    "base_url=https://raw.githubusercontent.com/owner/repo/openwrt-feed/"+self.v,
                    "feed_sha256="+pin, "feed_commit="+old])
                (self.root/"outputs").unlink()
                read_tree = feed.tree_files
                def altered(ref):
                    files = read_tree(ref)
                    if ref == "FETCH_HEAD":
                        files.pop(self.v+"/25.12/x86_64/packages.adb")
                    return files
                with patch.object(feed, "tree_files", side_effect=altered), self.assertRaisesRegex(ValueError, "Remote version"):
                    feed.publish(self.root, self.v, source)
                self.assertFalse((self.root/"outputs").exists())
                subprocess.run(["git", "-C", str(remote), "update-ref", "refs/tags/"+self.v, old], check=True)
                with self.assertRaisesRegex(ValueError, "tag moved"):
                    feed.publish(self.root, self.v, source)
                subprocess.run(["git", "-C", str(remote), "update-ref", "refs/tags/"+self.v, source], check=True)
                with patch.dict(os.environ, FEED_SHA256="0"*64), self.assertRaises(ValueError):
                    feed.publish(self.root, self.v, source)
                # Even a new, matching transfer pin cannot bless changed bytes at the same version.
                signature = folder/"24.10/x86_64/Packages.sig"
                signature.write_bytes(b"other")
                alternate, _ = feed.bundle(folder, self.v, source)
                with patch.dict(os.environ, FEED_SHA256=alternate), self.assertRaises(ValueError):
                    feed.publish(self.root, self.v, source)
                signature.write_bytes(self.files["24.10/x86_64/Packages.sig"])
            later = feed.commit_feed(old, "v1.2.4", self.fixture("v1.2.4"))
            mirror(feed.BRANCH, later)
            with patch.object(feed, "git", side_effect=guard), self.assertRaises(ValueError):
                feed.publish(self.root, self.v, source)
            self.assertEqual(feed.git("ls-remote", "origin", feed.BRANCH).split()[0], later)
            self.assertFalse((self.root/"outputs").exists())

    def test_planning_is_read_only_and_exactly_reuses_the_intended_signed_bytes(self):
        remote = self.root/"origin.git"
        subprocess.run(["git","init","-q","--bare",str(remote)], check=True)
        feed.git("remote","add","origin",str(remote))
        source = feed.commit_feed(None,self.v,self.files)
        feed.git("update-ref","HEAD",source)
        tree = feed.git("rev-parse","HEAD^{tree}")
        folder = self.root/"openwrt-feed"
        router = self.root/"router"
        meta = dict(version=self.v,sourceCommit=source,sourceTree=tree,signed=True,
                    products={"amd64":"1"*64,"arm64":"2"*64},
                    files={Path(n).name:feed.sha256(b) for n,b in self.files.items() if n.endswith((".apk",".ipk"))})
        self.files["openwrt.json"] = json.dumps(meta).encode()
        for name, raw in self.files.items():
            feed.write(folder/name,raw)
        feed.write(router/"openwrt.json",self.files["openwrt.json"])
        pin,_=feed.bundle(folder,self.v,source)
        subprocess.run(["git","-C",str(remote),"fetch","-q","--no-tags",str(self.root),
                        source+":refs/tags/"+self.v],check=True)
        with patch.dict(os.environ,GIT_ALLOW_PROTOCOL="file",FEED_SHA256=pin):
            with patch.object(feed,"output") as result:
                feed.prepare_publication(self.root,self.v,source)
                first={x.args[0]:x.args[1] for x in result.call_args_list}
                result.reset_mock()
                with patch.dict(os.environ, GIT_AUTHOR_NAME="unrelated", GIT_COMMITTER_DATE="@1 +0000"):
                    feed.prepare_publication(self.root,self.v,source)
                self.assertEqual(first,{x.args[0]:x.args[1] for x in result.call_args_list})
            self.assertEqual(first["feed_parent"],"none")
            self.assertEqual(feed.git("ls-remote","origin",feed.BRANCH),"")
            self.assertEqual(feed.git("show",first["feed_commit"]+":"+self.v+"/24.10/x86_64/Packages.sig").encode(),
                             self.files["24.10/x86_64/Packages.sig"])
            self.assertNotEqual(feed.commit_feed(None,self.v,self.files,date="@1 +0000"),first["feed_commit"])
            (router/"openwrt.json").write_bytes(b"different")
            with self.assertRaises(ValueError):
                feed.prepare_publication(self.root,self.v,source)
            sent=[]
            real=feed.git
            def remote(*args, **kwargs):
                if args[0] != "push":
                    return real(*args, **kwargs)
                sent.append(args[2])
                # Model the single remote update of an empty ref using only
                # a fetch inside this test's own directory, never git push.
                self.assertEqual(args[2],first["feed_commit"]+":"+feed.BRANCH)
                subprocess.run(["git","-C",str(self.root/"origin.git"),"fetch","-q","--no-tags",
                                str(self.root),args[2]],check=True)
                return ""
            with patch.object(feed,"git",side_effect=remote), patch.dict(os.environ,
                            PLANNED_FEED_PARENT=first["feed_parent"],PLANNED_FEED_COMMIT=first["feed_commit"],
                            GITHUB_REPOSITORY="owner/repo",GITHUB_OUTPUT=str(self.root/"out"),
                            GITHUB_STEP_SUMMARY=str(self.root/"summary")):
                with patch.dict(os.environ,PLANNED_FEED_COMMIT="f"*40), self.assertRaises(ValueError):
                    feed.publish(self.root,self.v,source)
                self.assertEqual(sent,[])
                feed.publish(self.root,self.v,source)
                feed.publish(self.root,self.v,source)
                self.assertEqual(sent,[first["feed_commit"]+":"+feed.BRANCH])
                self.assertEqual((self.root/"out").read_text().count("feed_commit="+first["feed_commit"]),2)
                # A later protected run can start after a failed/suspended one.
                # Old partial retries must not advance or replace its feed.
                (router/"openwrt.json").write_bytes(self.files["openwrt.json"])
                newer = feed.commit_feed(first["feed_commit"],"v1.2.4",self.fixture("v1.2.4"))
                subprocess.run(["git","-C",str(self.root/"origin.git"),"fetch","-q","--no-tags",
                                str(self.root),newer+":"+feed.BRANCH],check=True)
                with self.assertRaisesRegex(ValueError,"Feed parent differs"):
                    feed.publish(self.root,self.v,source)
                with patch.object(feed,"output") as output, self.assertRaisesRegex(ValueError,"Older feed version"):
                    feed.prepare_publication(self.root,self.v,source)
                output.assert_not_called()
                self.assertEqual(sent,[first["feed_commit"]+":"+feed.BRANCH])
                self.assertEqual(feed.git("ls-remote","origin",feed.BRANCH).split()[0],newer)


    def test_retry_downloads_one_named_output_id_not_the_publisher_attempt(self):
        workflows = SCRIPT.parents[3]/".github/workflows"
        producer = (workflows/"openwrt.yml").read_text()
        consumer = (workflows/"openwrt-feed.yml").read_text()
        self.assertIn("steps.feed.outputs.artifact-id", producer)
        self.assertIn("jobs.packages.outputs.feed_artifact_id", producer)
        self.assertIn("artifact-ids: ${{ inputs.feed_artifact_id }}", consumer)
        self.assertIn("run-id: ${{ github.run_id }}", consumer)
        self.assertNotIn("github.run_attempt", consumer)
        self.assertNotIn("name: openwrt-feed-", consumer)
        self.assertIn("repository: ${{ github.repository }}", consumer)
        self.assertIn("github-token: ${{ github.token }}", consumer)
        gate = next(line.strip() for line in consumer.splitlines() if line.strip().startswith('[[ "$FEED_ID"'))
        for artifact, seal, accepted in (("314", "a"*64, True), ("", "a"*64, False),
                                         ("314,315", "a"*64, False), ("314x", "a"*64, False),
                                         ("314", "", False), ("0", "a"*64, False)):
            result = subprocess.run(["bash", "-c", gate], env=dict(FEED_ID=artifact, SEAL=seal,
                                    GITHUB_RUN_ID="777", GITHUB_RUN_ATTEMPT="2"))
            self.assertEqual(result.returncode == 0, accepted)

    def test_unrelated_or_incomplete_ref_rejected(self):
        rows = feed.plan({}, self.v, self.files)
        for changed in ({"README": "a"*40}, dict(rows, extra="a"*40),
                        {**rows, "stable/openwrt.json": "a"*40},
                        {k:v for k,v in rows.items() if "Packages.sig" not in k}):
            with self.assertRaises(ValueError):
                feed.plan(changed, "v2.0.0", self.fixture("v2.0.0"))

    def test_tag_event_policy(self):
        with patch.object(feed, "git", return_value="1"*40), patch.dict(
                os.environ, PROTECTED="true", GITHUB_REF="refs/tags/v1.2.3", GITHUB_EVENT_NAME="push"):
            feed.checked_event(self.v, "1"*40, True)
            for env in (dict(PROTECTED="false"), dict(GITHUB_EVENT_NAME="workflow_dispatch"),
                        dict(GITHUB_REF="refs/tags/v1.2.2")):
                with patch.dict(os.environ, env), self.assertRaises(ValueError):
                    feed.checked_event(self.v, "1"*40, True)
            with self.assertRaises(ValueError):
                feed.checked_event(self.v, "0"*40, True)

    def test_only_exact_feed_copies(self):
        sha = "a"*40
        root = self.root/"openwrt-feed"
        meta = {"sourceTree": "b"*40, "sourceCommit": sha, "version": self.v, "signed": True,
                "products": {"amd64":"1"*64, "arm64":"2"*64},
                "files": {Path(n).name:feed.sha256(b) for n,b in self.files.items()
                          if n.endswith((".apk", ".ipk"))}}
        self.files["openwrt.json"] = json.dumps(meta).encode()
        for name, data in self.files.items():
            feed.write(root/name, data)
        with patch.object(feed, "git", return_value="b"*40):
            pin, files = feed.bundle(root, self.v, sha)
            self.assertEqual(files, self.files)
            with patch.dict(os.environ, FEED_SHA256="0"*64), self.assertRaises(ValueError):
                feed.publish(self.root, self.v, sha)
            with patch.dict(os.environ, FEED_SHA256=pin):
                f = root/"24.10/x86_64/Packages.sig"
                f.write_bytes(b"other signature")
                with self.assertRaises(ValueError):
                    feed.publish(self.root, self.v, sha)
                f.unlink()
                f.symlink_to(root/"24.10/aarch64_generic/Packages.sig")
                with self.assertRaises(ValueError):
                    feed.bundle(root, self.v, sha)
                f.unlink()
                f.write_bytes(self.files["24.10/x86_64/Packages.sig"])
                meta["signed"] = False
                (root/"openwrt.json").write_text(json.dumps(meta))
                with self.assertRaises(ValueError):
                    feed.bundle(root, self.v, sha)

    def test_real_parser_contract_for_all_sign_and_verify_commands(self):
        # Run all five real parsers. Intentionally missing official archives
        # must stop inside their respective preflight, not in option parsing.
        keys = {key:(self.root/"absent", ["--public-key", self.root/"absent.pub",
                                         "--public-key-sha256", "d"*64]) for key in feed.KEYS}
        products = {a:self.root/a for a in feed.ARCH}
        common = ["--revision", "a"*40, "--version", "1.2.3-r0", "--amd64-sha256", "a"*64,
                  "--arm64-sha256", "b"*64]
        build = ["--native-version", self.v, "--relocated-product-pins", "a"*64+","+"b"*64]
        tools = {v:["--imagebuilder-release", v, "--amd64-imagebuilder", self.root/"x",
                    "--arm64-imagebuilder", self.root/"arm"] for v in ("25.12.6", "24.10.8")}
        commands = []
        def parse(script, *args):
            r = subprocess.run(["python3", "-IB", SCRIPT.parent/script, *args], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertNotIn("usage:", r.stderr)
            commands.append((script, args[0]))
            if args[0] == "--verify":
                return "verified_openwrt_ipk_pair_sha256 " + args[args.index("--receipt-sha256")+1]
            if args[0] in ("--build-apk-indexes", "--verify-apk-indexes"):
                prefix = "openwrt_index_sha256 "
                rows = []
                if args[0].startswith("--verify"):
                    rows.append("verified_openwrt_pair_sha256 " + args[args.index("--receipt-sha256")+1])
                    prefix = "verified_"+prefix
                for label in feed.ARCH.values():
                    target = self.root/"indexes"/label/"packages.adb"
                    if not target.exists():
                        feed.write(target, label.encode())
                    rows.append(prefix + label+" "+feed.sha256(target.read_bytes()))
                return "\n".join(rows)
            apk = script.endswith("apks.py")
            target = self.root/("apks/openwrt-pair.json" if apk else "ipks/openwrt-ipk-pair.json")
            feed.write(target, b"parser fixture")
            return ("openwrt_pair_sha256 " if apk else "openwrt_ipk_pair_sha256 ")+feed.sha256(target.read_bytes())
        with patch.object(feed, "run", side_effect=parse):
            feed.signed_packages(self.root, tools, common, build, "c"*40, products, keys)
        self.assertEqual(len(commands), 5)
