"""No keys, network, toolchain downloads, pushes or target devices."""
import importlib.util
import json
import os
import runpy
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1]/"release-feed.py"
spec = importlib.util.spec_from_file_location("openwrt_release", SCRIPT)
feed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feed)


def fixture_public_keys():
    return {name: ("fixture:"+name).encode() for name in feed.PUBLIC_ASSETS.values()}


def fixture_feed_pins(files):
    packages = {Path(n).name:raw for n,raw in files.items() if n.endswith((".apk", ".ipk"))}
    return {n:feed.sha256(raw) for n,raw in (packages | fixture_public_keys()).items()}


def closed_downloads(root, feed_files, *, substitute=None):
    downloads = root/"downloads"
    meta = json.loads(feed_files["openwrt.json"])
    pins = {}
    packages = {Path(path).name:raw for path,raw in feed_files.items() if path.endswith((".apk", ".ipk"))}
    for name, raw in (packages | fixture_public_keys()).items():
        data = raw if name != substitute else raw+b"reviewed as part of a different download set"
        feed.write(downloads/name, data)
        pins[name] = feed.sha256(data)
    doc = json.dumps({**meta, "files":pins, "mode":"release", "openwrtSigned":True}).encode()
    feed.write(downloads/"release.json", doc)
    seal = "".join(f"{pin}  {name}\n" for name, pin in sorted({**pins, "release.json":feed.sha256(doc)}.items())).encode()
    feed.write(downloads/"SHA256SUMS.release", seal)
    return feed.sha256(seal)


class PublicFeedReadback(unittest.TestCase):
    def test_all_public_paths_and_stale_alias_retry(self):
        version, commit = "v1.2.3", "7"*40
        files = {name: name.encode() for name in feed.layout(version)}
        seen = []
        def copy(path, data, deadline):
            seen.append(path)
            self.assertTrue(path.endswith("/"+data.decode()))
            return not (path.endswith("/stable/24.10/x86_64/Packages.sig") and seen.count(path) == 1)
        with patch.object(feed, "public_copy", side_effect=copy), patch.object(feed.time, "sleep") as sleep:
            feed.public_feed_copies(version, commit, files, feed.time.monotonic()+360)
            sleep.assert_called_once_with(10)
        wanted = {"/huluohu/Happy/"+channel+"/"+name
                  for channel in (commit+"/v1.2.3", "openwrt-feed/v1.2.3", "openwrt-feed/stable")
                  for name in files}
        self.assertEqual(set(seen), wanted)
        self.assertEqual((len(wanted), len(seen)), (33, 34))
        with patch.object(feed, "public_copy", return_value=False) as bad, patch.object(feed.time, "sleep"):
            with self.assertRaisesRegex(ValueError, "did not match"):
                feed.public_feed_copies(version, commit, files, feed.time.monotonic()+360)
            self.assertEqual(bad.call_count, 5*33)

    def test_stale_public_manifest_blocks_current_release_in_each_channel(self):
        version, commit = "v1.2.3", "7"*40
        files = {name: name.encode() for name in feed.layout(version)}
        for channel in (commit+"/"+version, "openwrt-feed/"+version, "openwrt-feed/stable"):
            with self.subTest(channel=channel):
                stale = "/huluohu/Happy/"+channel+"/openwrt.json"
                with patch.object(feed, "public_copy", side_effect=lambda path, *_: path != stale) as copy, \
                     patch.object(feed.time, "sleep"):
                    with self.assertRaisesRegex(ValueError, "did not match"):
                        feed.public_feed_copies(version, commit, files, feed.time.monotonic()+360)
                self.assertEqual(sum(call.args[0] == stale for call in copy.call_args_list), 5)

    def test_sealed_downloads_cannot_substitute_or_add_signer_public_keys(self):
        # The release and its own seal may agree on a substituted public
        # file; compare them to the independent signer receipt in the feed.
        files = {name: name.encode() for name in feed.layout("v1.2.3")}
        key = "happy-openwrt-index.pem"
        public = {name: (name+" fixture").encode() for name in (
            "happy-openwrt-apk.pem", key, "happy-openwrt-ipk.pub")}
        packages = {Path(n).name: raw for n, raw in files.items() if n.endswith((".apk", ".ipk"))}
        meta = dict(version="v1.2.3", sourceCommit="a"*40, sourceTree="b"*40, signed=True,
                    products={"amd64":"1"*64, "arm64":"2"*64},
                    files={n:feed.sha256(raw) for n,raw in (packages | public).items()})
        files["openwrt.json"] = json.dumps(meta).encode()

        def check(actual):
            data = {n:feed.sha256(raw) for n,raw in (packages | actual).items()}
            release = json.dumps({**meta, "mode":"release", "openwrtSigned":True, "files":data}).encode()
            raw_files = packages | actual | {"release.json":release}
            checksums = "".join(f"{feed.sha256(raw)}  {n}\n" for n,raw in sorted(raw_files.items())).encode()
            with patch.object(feed, "regular", side_effect=lambda path, *args: checksums
                              if path.name == "SHA256SUMS.release" else raw_files[path.name]):
                feed.require_sealed_download_packages(Path("/owned-download-fixture"), feed.sha256(checksums), files)

        check(public)
        apk = "happy-openwrt-apk.pem"
        for changed in ({**public, key: b"substituted"}, {**public, key:public[apk], apk:public[key]},
                        {n:b for n,b in public.items() if n != key},
                        {**public, "happy-openwrt-extra.key": b"not an allowed role"}):
            with self.subTest(names=list(changed)), self.assertRaisesRegex(ValueError, "OpenWrt public key"):
                check(changed)
        with self.assertRaisesRegex(ValueError, "Invalid Release checksum row"):
            check({**public, "happy-openwrt-../wrong.pem": b"not a safe asset name"})

    def test_exported_public_roles_never_open_private_signing_paths(self):
        # Generate ephemeral public PEM bytes through pipes. No signing.
        import base64

        def pem():
            generated = subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519"],
                                       capture_output=True, check=True)
            return subprocess.check_output(["openssl", "pkey", "-pubout"], input=generated.stdout)

        fixture = {"APK":pem(), "INDEX":pem(),
                   "IPK":b"untrusted comment: public key 0001020304050607\n"+base64.b64encode(b"Ed"+bytes(range(40)))+b"\n"}
        paths = {Path("/owned-public")/role:raw for role,raw in fixture.items()}
        keys = {role:(Path("/must-not-read")/role,
                      ["--public-key", Path("/owned-public")/role, "--public-key-sha256", feed.sha256(raw)])
                for role,raw in fixture.items()}
        with patch.dict(feed.contract, read_input=lambda path, limit: paths[path]):
            self.assertEqual(feed.approved_public_assets(keys),
                             {feed.PUBLIC_ASSETS[role]:raw for role,raw in fixture.items()})
            hidden = b"untrusted comment: private/operator/fixture\n" + fixture["IPK"].splitlines()[1] + b"\n"
            path = Path("/owned-public/IPK")
            paths[path] = hidden
            ipk = (keys["IPK"][0], ["--public-key", path, "--public-key-sha256", feed.sha256(hidden)])
            with self.assertRaisesRegex(ValueError, "stock public-key comment"):
                feed.approved_public_assets({**keys, "IPK":ipk})
            paths[path] = fixture["IPK"]
            for role in ("APK", "INDEX"):
                original = fixture[role]
                payload = base64.b64decode(b"".join(original.splitlines()[1:-1]), validate=True)
                appended = (b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(payload + b"fixture-extra")
                            + b"\n-----END PUBLIC KEY-----\n")
                self.assertEqual(feed.public_der(appended), feed.public_der(original))
                path = Path("/owned-public") / role
                paths[path] = appended
                args = ["--public-key", path, "--public-key-sha256", feed.sha256(appended)]
                with self.assertRaisesRegex(ValueError, "exact public DER"):
                    feed.approved_public_assets({**keys, role:(keys[role][0], args)})
                paths[path] = original
            paths[Path("/owned-public/INDEX")] = fixture["APK"]
            with self.assertRaisesRegex(ValueError, "changed during signing"):
                feed.approved_public_assets(keys)

    def test_historical_public_copies_include_both_versioned_manifests_but_not_stable(self):
        version, commit = "v1.2.3", "7"*40
        files = {name: (version+":"+name).encode() for name in feed.layout(version)}
        with patch.object(feed, "public_copy", return_value=True) as copy:
            feed.verify_public_feed(version, commit, files, include_stable=False, timeout=2)
        # The worker above invokes a separate process; inspect the exact path and
        # body contract directly in the parent without consuming HTTPS.
        seen = {}
        def read(path, data, deadline):
            self.assertNotIn(path, seen)
            seen[path] = data
            return True
        with patch.object(feed, "public_copy", side_effect=read):
            feed.public_feed_copies(version, commit, files, feed.time.monotonic()+1, include_stable=False)
        self.assertEqual(seen, {f"/huluohu/Happy/{channel}/{name}": data
                               for channel in (commit+"/"+version, "openwrt-feed/"+version)
                               for name, data in files.items()})

    def test_strict_https_and_exact_body(self):
        from io import BytesIO
        path = "/huluohu/Happy/openwrt-feed/stable/25.12/x86_64/packages.adb"
        for code, data, encoding, success in (
                (200, b"index", "identity", True), (200, b"inde", "identity", False),
                (200, b"index+", "identity", False), (200, b"stale", "identity", False),
                (200, b"index", "gzip", False), (404, b"index", "identity", False),
                (503, b"index", "identity", False), (302, b"index", "identity", None)):
            with self.subTest(code=code, data=data, encoding=encoding), \
                    patch.object(feed.http.client, "HTTPSConnection") as connect:
                conn = connect.return_value
                reply = conn.getresponse.return_value.__enter__.return_value
                reply.status = code
                reply.length = None
                reply.getheader.return_value = encoding
                reply.read1.side_effect = BytesIO(data).read1
                deadline = feed.time.monotonic()+60
                if success is None:
                    with self.assertRaisesRegex(ValueError, "unexpected public feed"):
                        feed.public_copy(path, b"index", deadline)
                else:
                    self.assertIs(feed.public_copy(path, b"index", deadline), success)
                connect.assert_called_once_with("raw.githubusercontent.com", timeout=20)
                conn.request.assert_called_once_with("GET", path, headers={"Accept-Encoding": "identity"})
                conn.close.assert_called_once()
        with patch.object(feed.http.client, "HTTPSConnection") as connect:
            self.assertFalse(feed.public_copy(path, b"index", feed.time.monotonic()-1))
            connect.assert_not_called()


    def test_public_worker_reports_success_and_refusal(self):
        version = "v1.2.3"
        files = {name: name.encode() for name in feed.layout(version)}
        with patch.object(feed, "public_copy", return_value=True):
            feed.verify_public_feed(version, "7"*40, files, timeout=2)
        with patch.object(feed, "public_copy", side_effect=ValueError("sanitized worker error")):
            with self.assertRaisesRegex(ValueError, "^public feed did not match signed bytes$"):
                feed.verify_public_feed(version, "7"*40, files, timeout=2)

    def test_hard_deadline_kills_stuck_http_worker(self):
        import time
        def stuck(*args):
            time.sleep(3)
        start = time.monotonic()
        with patch.object(feed, "public_copy", side_effect=stuck):
            with self.assertRaisesRegex(ValueError, "deadline"):
                feed.verify_public_feed("v1.2.3", "7"*40,
                                        {name: b"x" for name in feed.layout("v1.2.3")},
                                        timeout=0.15)
        self.assertLess(time.monotonic()-start, 2)

    def test_readback_failures_distinguish_unobserved_and_observed_updates(self):
        from contextlib import ExitStack
        from io import StringIO
        version, commit, sha = "v1.2.3", "7"*40, "8"*40
        files = {name: name.encode() for name in feed.layout(version)}
        expected = {version+"/"+name: name for name in files}
        cases = ("before observation", "push", "push verification", "lost reply wrong ref",
                 "healthy lost reply", "retry fetch",
                 "post-write fetch", "wrong fetched commit", "wrong version tree",
                 "tag before public readback", "public readback", "final ref", "final tag",
                 "healthy retry", "healthy initial")
        for stage in cases:
            with self.subTest(stage=stage), ExitStack() as stack:
                retry = stage in ("retry fetch", "healthy retry")
                counts = {"ls": 0, "push": 0, "tag": 0}
                def timeout(cmd):
                    raise subprocess.TimeoutExpired([cmd], 120)
                def git(cmd, *args, data=None, **kwargs):
                    if cmd == "ls-remote":
                        counts["ls"] += 1
                        n = counts["ls"]
                        if (n == 1 and stage == "before observation"
                                or n == 3 and stage == "push verification"
                                or n == 4 and stage == "final ref"):
                            timeout(cmd)
                        if n == 3 and stage in ("push", "lost reply wrong ref"):
                            return "9"*40+" "+feed.BRANCH if stage == "lost reply wrong ref" else ""
                        return commit+" "+feed.BRANCH if retry or n >= 3 else ""
                    if cmd == "push":
                        counts["push"] += 1
                        if stage in ("push", "lost reply wrong ref", "healthy lost reply"):
                            timeout(cmd)
                        return ""
                    if cmd == "fetch":
                        if stage in ("retry fetch", "post-write fetch"):
                            timeout(cmd)
                        return ""
                    if cmd == "rev-parse":
                        return "9"*40 if stage == "wrong fetched commit" else commit
                    if cmd == "hash-object":
                        return data.decode()
                    self.fail("unexpected Git operation: "+cmd)
                def tag(*args):
                    counts["tag"] += 1
                    if (counts["tag"] == 2 and stage == "tag before public readback"
                            or counts["tag"] == 3 and stage == "final tag"):
                        timeout("tag")
                stack.enter_context(patch.dict(os.environ, GITHUB_REPOSITORY="huluohu/Happy",
                                               PLANNED_FEED_COMMIT=commit, PLANNED_FEED_PARENT="none",
                                               GITHUB_STEP_SUMMARY="/unused"))
                stack.enter_context(patch("builtins.open", return_value=StringIO()))
                for name, options in {
                    "publication_input": {"return_value": ("0"*64, files)},
                    "git": {"side_effect": git},
                    "check_tag": {"side_effect": tag},
                    "commit_feed": {"return_value": commit},
                    "plan_date": {"return_value": "@1 +0000"},
                    "tree_files": {"return_value": {} if stage == "wrong version tree" else expected},
                }.items():
                    stack.enter_context(patch.object(feed, name, **options))
                out = stack.enter_context(patch.object(feed, "output"))
                public = stack.enter_context(patch.object(feed, "verify_public_feed",
                    side_effect=ValueError("public readback failed") if stage == "public readback" else None))
                if stage.startswith("healthy"):
                    feed.publish(Path("/unused"), version, sha)
                    self.assertEqual(out.call_count, 3)
                    public.assert_called_once()
                elif stage == "before observation":
                    with self.assertRaises(subprocess.TimeoutExpired):
                        feed.publish(Path("/unused"), version, sha)
                    out.assert_not_called()
                    public.assert_not_called()
                elif stage in ("push", "push verification", "lost reply wrong ref"):
                    with self.assertRaisesRegex(ValueError, "push outcome unconfirmed"):
                        feed.publish(Path("/unused"), version, sha)
                    out.assert_not_called()
                    public.assert_not_called()
                else:
                    with self.assertRaisesRegex(ValueError, "already observed on remote; public delivery unconfirmed"):
                        feed.publish(Path("/unused"), version, sha)
                    out.assert_not_called()
                    if stage not in ("public readback", "final ref", "final tag"):
                        public.assert_not_called()
                self.assertEqual(counts["push"], 0 if retry or stage == "before observation" else 1)
                if stage in ("push", "lost reply wrong ref"):
                    self.assertEqual(counts["ls"], 3)

    def test_git_subprocess_has_a_finite_timeout(self):
        with patch.object(feed.subprocess, "check_output", return_value=b"") as check:
            feed.git("ls-remote", "origin", feed.BRANCH)
        self.assertGreater(check.call_args.kwargs.get("timeout", 0), 0)
        self.assertLessEqual(check.call_args.kwargs["timeout"], 120)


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
        subprocess.run(["git", "-C", str(remote), "config", "uploadpack.allowFilter", "true"], check=True)
        feed.git("remote", "add", "origin", str(remote))
        source = feed.commit_feed(None, self.v, self.files)
        feed.git("update-ref", "HEAD", source)
        tree = feed.git("rev-parse", "HEAD^{tree}")
        folder = self.root/"openwrt-feed"
        meta = dict(sourceCommit=source, sourceTree=tree, signed=True, version=self.v,
                    products={"amd64":"1"*64, "arm64":"2"*64},
                    files=fixture_feed_pins(self.files))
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

        with patch.dict(os.environ, GIT_ALLOW_PROTOCOL="file", GITHUB_REPOSITORY="huluohu/Happy",
                        PLANNED_FEED_COMMIT=old, PLANNED_FEED_PARENT="none",
                        GITHUB_RUN_ATTEMPT="2", GITHUB_STEP_SUMMARY=str(summary), FEED_SHA256=pin,
                        GITHUB_OUTPUT=str(self.root/"outputs")):
            def mirror(ref, oid):
                subprocess.run(["git", "-C", str(remote), "fetch", "-q", "--no-tags",
                                str(self.root), oid+":"+ref], check=True)
            mirror("refs/tags/"+self.v, source)
            mirror(feed.BRANCH, old)
            with patch.object(feed, "git", side_effect=guard), patch.object(feed, "verify_public_feed") as verify:
                feed.publish(self.root, self.v, source)
                verify.assert_called_once_with(self.v, old, self.files)
                self.assertIn(old+"/"+self.v, summary.read_text())
                self.assertIn("/24.10/x86_64\n", summary.read_text())
                self.assertEqual((self.root/"outputs").read_text().splitlines(), [
                    "base_url=https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/"+self.v,
                    "feed_sha256="+pin, "feed_commit="+old])
                (self.root/"outputs").unlink()
                read_tree = feed.tree_files
                def altered(ref):
                    files = read_tree(ref)
                    if ref == "FETCH_HEAD":
                        files.pop(self.v+"/25.12/x86_64/packages.adb")
                    return files
                with patch.object(feed, "tree_files", side_effect=altered), self.assertRaisesRegex(ValueError, "already observed on remote") as error:
                    feed.publish(self.root, self.v, source)
                self.assertIn("Remote version", str(error.exception.__cause__))
                self.assertFalse((self.root/"outputs").exists())
                subprocess.run(["git", "-C", str(remote), "update-ref", "refs/tags/"+self.v, old], check=True)
                with self.assertRaisesRegex(ValueError, "already observed on remote") as error:
                    feed.publish(self.root, self.v, source)
                self.assertIn("tag moved", str(error.exception.__cause__))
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
            outputs = self.root/"outputs"
            exact = ["base_url=https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/"+self.v,
                     "feed_sha256="+pin, "feed_commit="+old]
            with patch.object(feed, "git", side_effect=guard), patch.object(feed, "verify_public_feed") as verify:
                feed.publish(self.root, self.v, source)
                verify.assert_called_once_with(self.v, old, self.files, include_stable=False)
                self.assertEqual(outputs.read_text().splitlines(), exact)
                # The recorded historical links must not advertise today's stable as this release.
                self.assertFalse(any("openwrt-feed/stable" in line for line in summary.read_text().splitlines()[-4:]))
                self.assertEqual(feed.git("ls-remote", "origin", feed.BRANCH).split()[0], later)
            outputs.unlink()
            # A full retry while the original commit was still the tip can
            # seal a no-write plan with feed_parent == feed_commit.
            with patch.dict(os.environ, PLANNED_FEED_PARENT=old), \
                 patch.object(feed, "git", side_effect=guard), patch.object(feed, "verify_public_feed") as verify:
                feed.publish(self.root, self.v, source)
                verify.assert_called_once_with(self.v, old, self.files, include_stable=False)
                self.assertEqual(outputs.read_text().splitlines(), exact)
            outputs.unlink()

            tree = real("rev-parse", later+"^{tree}")
            date = "@1760000000 +0000"
            orphan = real("commit-tree", tree, "-m", "same files, unrelated history", date=date)
            index = self.root/"wrong-version-index"
            real("read-tree", tree, index=index)
            wrong_blob = real("hash-object", "-w", "--stdin", data=b"replacement")
            real("update-index", "--index-info", index=index,
                 data=f"100644 {wrong_blob}\t{self.v}/24.10/x86_64/Packages.sig\n".encode())
            changed = real("commit-tree", real("write-tree", index=index), "-p", later,
                           "-m", "changed historical file", date=date)
            future = feed.commit_feed(later, "v1.2.5", self.fixture("v1.2.5"))
            subprocess.run(["git", "-C", str(remote), "fetch", "-q", "--no-tags", str(self.root),
                            orphan, changed, future], check=True)

            def set_remote(ref, oid):
                subprocess.run(["git", "-C", str(remote), "update-ref", ref, oid], check=True)

            for case, remote_tip, tag, seal, prior, message in (
                    ("unrelated tip", orphan, source, pin, "none", "ancestry"),
                    ("changed old file", changed, source, pin, "none", "Remote version"),
                    ("wrong tag", later, old, pin, "none", "tag moved"),
                    ("wrong artifact", later, source, "0"*64, "none", "Wrong run or feed digest"),
                    ("wrong parent with right seal", later, source, pin, source, "plan parent differs"),
                    ("branch during ancestry", later, source, pin, "none", "Feed changed during ancestry"),
                    ("branch during public receipt", later, source, pin, "none", "Feed moved"),
                    ("tag during public receipt", later, source, pin, "none", "tag moved")):
                with self.subTest(case=case):
                    set_remote(feed.BRANCH, remote_tip)
                    set_remote("refs/tags/"+self.v, tag)
                    def guarded(*args, **kwargs):
                        if case == "branch during ancestry" and args[:2] == ("fetch", "--depth=65"):
                            set_remote(feed.BRANCH, future)
                        return guard(*args, **kwargs)
                    def public(*args, **kwargs):
                        self.assertEqual(args, (self.v, old, self.files))
                        self.assertEqual(kwargs, {"include_stable": False})
                        if case == "branch during public receipt":
                            set_remote(feed.BRANCH, future)
                        elif case == "tag during public receipt":
                            set_remote("refs/tags/"+self.v, old)
                        else:
                            self.fail("unverified history reached public readback")
                    with patch.dict(os.environ, FEED_SHA256=seal, PLANNED_FEED_PARENT=prior), \
                         patch.object(feed, "git", side_effect=guarded), \
                         patch.object(feed, "verify_public_feed", side_effect=public), \
                         self.assertRaises(ValueError) as error:
                        feed.publish(self.root, self.v, source)
                    self.assertIn(message, str(error.exception.__cause__ or error.exception))
                    self.assertFalse(outputs.exists())

    def test_plan_refuses_different_but_internally_pinned_downloads_before_external_call(self):
        source = feed.commit_feed(None,self.v,self.files)
        feed.git("update-ref","HEAD",source)
        tree = feed.git("rev-parse", "HEAD^{tree}")
        self.files["openwrt.json"] = json.dumps(dict(version=self.v,sourceCommit=source,
            sourceTree=tree,signed=True,products={"amd64":"1"*64,"arm64":"2"*64},
            files=fixture_feed_pins(self.files))).encode()
        for name, raw in self.files.items():
            feed.write(self.root/"openwrt-feed"/name, raw)
        feed.write(self.root/"router"/"openwrt.json", self.files["openwrt.json"])
        pin, _ = feed.bundle(self.root/"openwrt-feed", self.v, source)
        name = feed.package_name(self.v, "aarch64_generic", "apk")
        sealed = closed_downloads(self.root, self.files, substitute=name)
        with patch.dict(os.environ, FEED_SHA256=pin, DOWNLOAD_SEAL=sealed), \
             patch.object(feed, "remote_feed") as remote, patch.object(feed, "check_tag") as tag, \
             patch.object(feed, "commit_feed") as commit, patch.object(feed, "output") as out, \
             self.assertRaisesRegex(ValueError, "OpenWrt package differs between sealed downloads and feed"):
            feed.prepare_publication(self.root, self.v, source)
        # Matching metadata alone must also fail if the actual download
        # was substituted after the collector issued its independent seal.
        shutil.rmtree(self.root/"downloads")
        sealed = closed_downloads(self.root, self.files)
        (self.root/"downloads"/name).write_bytes(b"changed after sealing")
        with patch.dict(os.environ, FEED_SHA256=pin, DOWNLOAD_SEAL=sealed), \
             patch.object(feed, "remote_feed") as drift, \
             self.assertRaisesRegex(ValueError, "OpenWrt package differs between sealed downloads and feed"):
            feed.prepare_publication(self.root, self.v, source)
        drift.assert_not_called()
        with patch.dict(os.environ, FEED_SHA256=pin, DOWNLOAD_SEAL="f"*64), \
             patch.object(feed, "remote_feed") as wrong_seal, \
             self.assertRaisesRegex(ValueError, "Wrong sealed Release downloads"):
            feed.prepare_publication(self.root, self.v, source)
        wrong_seal.assert_not_called()
        remote.assert_not_called()
        tag.assert_not_called()
        commit.assert_not_called()
        out.assert_not_called()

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
                    files=fixture_feed_pins(self.files))
        self.files["openwrt.json"] = json.dumps(meta).encode()
        for name, raw in self.files.items():
            feed.write(folder/name,raw)
        feed.write(router/"openwrt.json",self.files["openwrt.json"])
        pin,_=feed.bundle(folder,self.v,source)
        subprocess.run(["git","-C",str(remote),"fetch","-q","--no-tags",str(self.root),
                        source+":refs/tags/"+self.v],check=True)
        with patch.dict(os.environ,GIT_ALLOW_PROTOCOL="file",FEED_SHA256=pin,
                        DOWNLOAD_SEAL=closed_downloads(self.root,self.files)):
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
                # The remote accepted the exact commit, but Git never got its reply.
                raise subprocess.TimeoutExpired(["git", "push"], 120)
            with patch.object(feed,"git",side_effect=remote), patch.object(feed,"verify_public_feed") as verify, \
                    patch.dict(os.environ,
                            PLANNED_FEED_PARENT=first["feed_parent"],PLANNED_FEED_COMMIT=first["feed_commit"],
                            GITHUB_REPOSITORY="huluohu/Happy",GITHUB_OUTPUT=str(self.root/"out"),
                            GITHUB_STEP_SUMMARY=str(self.root/"summary")):
                with patch.dict(os.environ,PLANNED_FEED_COMMIT="f"*40), self.assertRaises(ValueError):
                    feed.publish(self.root,self.v,source)
                self.assertEqual(sent,[])
                verify.side_effect = ValueError("stale public alias")
                with self.assertRaisesRegex(ValueError,"already observed on remote"):
                    feed.publish(self.root,self.v,source)
                self.assertFalse((self.root/"out").exists())
                self.assertEqual(sent,[first["feed_commit"]+":"+feed.BRANCH])
                verify.side_effect = None
                feed.publish(self.root,self.v,source)
                feed.publish(self.root,self.v,source)
                self.assertEqual(sent,[first["feed_commit"]+":"+feed.BRANCH])
                self.assertEqual((self.root/"out").read_text().count("feed_commit="+first["feed_commit"]),2)
                # A later protected run can start after a failed/suspended one.
                # Only the exact old plan may receive a read-only reconciliation;
                # a fresh plan cannot advance or replace the newer feed.
                (router/"openwrt.json").write_bytes(self.files["openwrt.json"])
                newer = feed.commit_feed(first["feed_commit"],"v1.2.4",self.fixture("v1.2.4"))
                subprocess.run(["git","-C",str(self.root/"origin.git"),"fetch","-q","--no-tags",
                                str(self.root),newer+":"+feed.BRANCH],check=True)
                verify.reset_mock()
                feed.publish(self.root,self.v,source)
                verify.assert_called_once_with(self.v, first["feed_commit"], self.files, include_stable=False)
                self.assertEqual((self.root/"out").read_text().count("feed_commit="+first["feed_commit"]),3)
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
                os.environ, NEW_RELEASE_TAG="true", GITHUB_REF="refs/tags/v1.2.3", GITHUB_EVENT_NAME="push"):
            feed.checked_event(self.v, "1"*40, True)
            with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_ACTOR="github-actions[bot]"):
                feed.checked_event(self.v, "1"*40, True)
            for env in (dict(NEW_RELEASE_TAG="false"), dict(GITHUB_EVENT_NAME="workflow_dispatch"),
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
                "files": fixture_feed_pins(self.files)}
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
        def parse(script, *args, reviewed=False):
            r = subprocess.run(["python3", "-IB", SCRIPT.parent/script, *args], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertNotIn("usage:", r.stderr)
            commands.append((script, args[0], reviewed))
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
        # Five real parsers; only the IPK pair is built and verified by the reviewed packager.
        self.assertEqual([(script, reviewed) for script, _, reviewed in commands], [
            ("build-native-apks.py", False), ("build-native-ipks.py", True), ("build-native-ipks.py", True),
            ("build-native-apks.py", False), ("build-native-apks.py", False)])
