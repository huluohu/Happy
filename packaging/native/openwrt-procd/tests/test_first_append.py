"""First-release append: no keys, network, signing tools, pushes or Release writes."""
import contextlib
import hashlib
import importlib.util
import inspect
import io
import json
import os
import re
import runpy
import subprocess
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import ANY, call, patch

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parents[3]
spec = importlib.util.spec_from_file_location("openwrt_release", TESTS.parent/"release-feed.py")
feed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feed)
spec = importlib.util.spec_from_file_location("openwrt_first_release", ROOT/"scripts/append-openwrt-first-release.py")
upload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upload)
WORKFLOW = ROOT/".github/workflows/openwrt-first-append.yml"


def digest(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


class Append(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.scratch = self.root/"runner"
        self.scratch.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.test")
        (self.root/"file").write_text("first release\n")
        self.git("add", "file")
        self.git("commit", "-q", "-m", "first release")
        self.source = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.git("tag", "-a", "v0.1.3", "-m", "first")
        (self.root/"file").write_text("later commit\n")
        self.git("commit", "-q", "-am", "later commit")
        self.dispatch_commit = self.git("rev-parse", "HEAD")
        self.addCleanup(os.umask, os.umask(0o022))
        # The real pinned contract, pointed at this repository's own first commit.
        # run_path hands back a copy; the planners read their own globals.
        self.plan = runpy.run_path(str(ROOT/"scripts/plan-openwrt-first-append.py"))["plan_append"].__globals__
        self.assertIs(self.plan["staged_downloads"].__globals__, self.plan)
        self.linux = dict(self.plan["LINUX"])
        self.plan["linux"] = dict(self.plan["linux"], SOURCE=self.source, SOURCE_TREE=self.tree)
        for target, name, options in ((feed, "ROOT", {"new": self.root}), (feed, "append_plan", {"return_value": self.plan}),
                                      (upload, "plan", {"new": self.plan}), (upload.feed, "ROOT", {"new": self.root}),
                                      (upload.feed, "append_plan", {"return_value": self.plan})):
            replace = patch.object(target, name, **options)
            replace.start()
            self.addCleanup(replace.stop)

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.root, check=True, capture_output=True,
                              text=True).stdout.strip()

    def dispatch(self, **changes):
        env = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REPOSITORY="huluohu/Happy",
                   GITHUB_REF="refs/heads/main", GITHUB_SHA=self.dispatch_commit, VERSION="v0.1.3",
                   APPEND_VERSION="v0.1.3", RUNNER_TEMP=str(self.scratch), GITHUB_OUTPUT=str(self.root/"out"),
                   GITHUB_STEP_SUMMARY=str(self.root/"summary"))
        return patch.dict(os.environ, env | changes)

    def asset(self, name, proof):
        size, pin = proof
        return dict(name=name, state="uploaded", size=size, digest=pin,
                    browser_download_url=self.plan["DOWNLOAD_BASE"]+name)

    def row(self, extra):
        """The published first release with the given extra assets already present."""
        return dict(id=self.plan["RELEASE_ID"], tag_name="v0.1.3", draft=False, prerelease=False, immutable=False,
                    assets=[self.asset(n, p) for n, p in (self.linux | extra).items()])

    def archive(self, program, name, *, members=None):
        out = io.BytesIO()
        prefix = "happy" if name.startswith("happy-native-") else name[:-7]+"/happy"
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for kind, path in [("file", prefix)] if members is None else members:
                member = tarfile.TarInfo(path)
                if kind == "file":
                    member.size = len(program)
                    tar.addfile(member, io.BytesIO(program))
                else:
                    member.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
                    member.linkname = "elsewhere"
                    tar.addfile(member)
        return out.getvalue()

    def published(self):
        """Four published archives, each carrying its architecture's program; return their pins."""
        folder = self.scratch/"published"
        folder.mkdir(exist_ok=True)
        pins = {}
        for name, proof in self.linux.items():
            if name.endswith(".tar.gz"):
                raw = self.archive(("ELF-"+name.rsplit("-linux-", 1)[1][:-7]).encode(), name)
                (folder/name).write_bytes(raw)
                pins[name] = (len(raw), digest(raw))
            else:
                pins[name] = proof
        return pins

    def rebuilt(self, amd64="ELF-amd64", arm64="ELF-arm64"):
        pins = {a: hashlib.sha256(program.encode()).hexdigest() for a, program in (("amd64", amd64), ("arm64", arm64))}
        pins.update({a+"-product.json": c*64 for a, c in (("amd64", "a"), ("arm64", "b"))})
        return pins

    def signed(self):
        """A signed feed bundle and its nine Release downloads for the original commit."""
        names = feed.layout("v0.1.3")
        packages = {Path(n).name: ("signed:"+Path(n).name).encode() for n in names if n.endswith((".apk", ".ipk"))}
        public = {n: ("public:"+n).encode() for n in feed.PUBLIC_ASSETS.values()}
        manifest = json.dumps(dict(version="v0.1.3", sourceCommit=self.source, sourceTree=self.tree,
                                   products={"amd64": "1"*64, "arm64": "2"*64}, signed=True,
                                   files={n: feed.sha256(raw) for n, raw in (packages | public).items()}),
                              sort_keys=True).encode()+b"\n"
        files = {n: packages.get(Path(n).name, n.encode()) for n in names}
        files["openwrt.json"] = manifest
        release = packages | public | {"openwrt.json": manifest}
        for name, raw in files.items():
            feed.write(self.scratch/"openwrt-feed"/name, raw)
        for name, raw in release.items():
            feed.write(self.scratch/"openwrt-release"/name, raw)
        return files, release

    def sealed(self):
        files, release = self.signed()
        pins = {n: (len(raw), digest(raw)) for n, raw in release.items()}
        return feed.bundle(self.scratch/"openwrt-feed", "v0.1.3", self.source)[0], files, release, pins

    def test_append_is_a_manual_default_branch_run_and_never_borrows_the_tag_gate(self):
        with self.dispatch():
            feed.checked_append_event("v0.1.3")
            # The same environment is not a release tag event for the ordinary pipeline.
            with self.assertRaisesRegex(ValueError, "Only new release tag pushes"):
                feed.checked_event("v0.1.3", self.dispatch_commit, True)
            for changes in (dict(GITHUB_EVENT_NAME="push"), dict(GITHUB_REPOSITORY="someone/Happy"),
                            dict(GITHUB_REF="refs/tags/v0.1.3"), dict(GITHUB_REF="refs/heads/develop"),
                            dict(NEW_RELEASE_TAG="true"), dict(GITHUB_SHA=self.source)):
                with self.subTest(changes=changes), patch.dict(os.environ, changes), self.assertRaises(ValueError):
                    feed.checked_append_event("v0.1.3")
            with self.assertRaisesRegex(ValueError, "pinned first release"):
                feed.checked_append_event("v0.1.4")

    def test_original_worktree_is_created_once_and_must_stay_the_clean_pinned_commit(self):
        with self.dispatch():
            worktree = feed.append_source(self.scratch)
            self.assertEqual(worktree, self.scratch/"openwrt-source")
            self.assertIn("HEAD "+self.source, self.git("worktree", "list", "--porcelain").splitlines())
            with patch.object(feed, "APPEND_SOURCE", worktree):
                self.assertEqual(feed.append_identity(), self.source)
                self.assertEqual(feed.source_git("rev-parse", "HEAD^{tree}"), self.tree)
                # The dispatch checkout keeps its own head.
                self.assertEqual(feed.git("rev-parse", "HEAD"), self.dispatch_commit)
                with self.assertRaisesRegex(ValueError, "already exists"):
                    feed.append_source(self.scratch)
                (worktree/"stray").write_text("x")
                with self.assertRaisesRegex(ValueError, "clean pinned commit"):
                    feed.append_identity()
                (worktree/"stray").unlink()
                self.git("checkout", "-q", "--detach", self.dispatch_commit, cwd=worktree)
                with self.assertRaisesRegex(ValueError, "clean pinned commit"):
                    feed.append_identity()
                self.git("checkout", "-q", "--detach", self.source, cwd=worktree)
                feed.append_identity()
            # Another repository holding the same commit is not this checkout's worktree.
            other = self.root/"unrelated"
            other.mkdir()
            self.git("init", "-q", "-b", "main", cwd=other)
            (other/"file").write_text("first release\n")
            self.git("add", "file", cwd=other)
            self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-q", "-m", "x", cwd=other)
            for candidate in (other, self.scratch/"absent"):
                with self.subTest(candidate=candidate), patch.object(feed, "APPEND_SOURCE", candidate):
                    with self.assertRaises((ValueError, OSError)):
                        feed.append_identity()

    def test_missing_original_commit_is_fetched_by_its_tag(self):
        remote = self.root/"remote.git"
        self.git("clone", "-q", "--bare", str(self.root), str(remote))
        checkout = self.root/"dispatch"
        self.git("clone", "-q", "--depth=1", "--no-tags", "file://"+str(remote), str(checkout))
        present = subprocess.run(["git", "cat-file", "-e", self.source+"^{commit}"], cwd=checkout, capture_output=True)
        self.assertNotEqual(present.returncode, 0, "the dispatch clone must lack the original commit")
        with self.dispatch(), patch.object(feed, "ROOT", checkout), patch.dict(os.environ, GIT_ALLOW_PROTOCOL="file"):
            worktree = feed.append_source(self.scratch)
            self.assertEqual(feed.git("rev-parse", "HEAD"), self.dispatch_commit)
            with patch.object(feed, "APPEND_SOURCE", worktree):
                self.assertEqual(feed.append_identity(), self.source)
            self.assertEqual(feed.git("tag", "--list"), "", "no local tag is created")

    def test_originals_must_equal_both_published_archives(self):
        self.plan["LINUX"] = self.published()
        self.assertEqual(feed.append_published(), sorted(n for n in self.linux if n.endswith(".tar.gz")))
        with self.dispatch(), patch.object(feed, "verify_products", return_value=self.rebuilt()) as verify:
            feed.append_original(self.scratch, "v0.1.3")
            verify.assert_called_once_with("v0.1.3")
            self.assertEqual((self.root/"out").read_text(), "native_pins="+":".join(self.rebuilt()[n] for n in feed.NATIVE_FILES)+"\n")
            # Each rebuilt program must equal the published one for its own architecture.
            for rebuilt in (self.rebuilt(amd64="ELF-other"), self.rebuilt(arm64="ELF-other"),
                            self.rebuilt(amd64="ELF-arm64", arm64="ELF-amd64")):
                with self.subTest(rebuilt=rebuilt), patch.object(feed, "verify_products", return_value=rebuilt), \
                        self.assertRaisesRegex(ValueError, "Rebuilt program differs from the published download"):
                    feed.append_original(self.scratch, "v0.1.3")
        (self.scratch/"published"/"happy-v0.1.3-linux-arm64.tar.gz").write_bytes(b"replaced after pinning")
        with self.dispatch(), patch.object(feed, "verify_products", return_value=self.rebuilt()), \
                self.assertRaisesRegex(ValueError, "differs from its pin"):
            feed.append_original(self.scratch, "v0.1.3")
        (self.scratch/"published"/"happy-v0.1.3-linux-arm64.tar.gz").unlink()
        with self.dispatch(), patch.object(feed, "verify_products", return_value=self.rebuilt()), self.assertRaises(OSError):
            feed.append_original(self.scratch, "v0.1.3")

    def test_rebuilt_products_are_verified_in_the_original_worktree(self):
        self.plan["LINUX"] = self.published()
        original = self.root/"openwrt-source"
        self.git("worktree", "add", "-q", "--detach", str(original), self.source)
        self.addCleanup(self.git, "worktree", "remove", "--force", str(original))
        pins, roots = {}, []

        def verified(root, version, arch, kind, source, expected=None, offline_metadata=False):
            roots.append(root)
            return dict(sha256=pins[arch], verificationSHA256=pins[arch+"-product.json"])

        native = dict(source_identity=lambda root: roots.append(root) or self.source, _verified_program=verified,
                      product_web_pin=lambda root, *args: roots.append(root) or "web-pin",
                      OpenWrtProducts=types.SimpleNamespace(stamp=feed.regular))
        with self.dispatch(), patch.object(feed, "APPEND_SOURCE", original):
            # Only the worktree of the original commit holds the rebuilt products;
            # the dispatch checkout of a later commit holds none.
            for name, path in feed.locations("v0.1.3"):
                feed.write(path, b"ELF-"+name.encode() if not name.endswith(".json") else b"record "+name.encode())
                pins[name] = feed.sha256(path.read_bytes())
            with patch.object(feed, "native_verifier", return_value=native):
                self.assertEqual(feed.export_original(self.scratch, "v0.1.3"), pins)
                feed.append_original(self.scratch, "v0.1.3")
                with self.assertRaisesRegex(ValueError, "differ from the approved transfer"):
                    feed.verify_products("v0.1.3", dict(pins, amd64="0"*64))
        self.assertEqual(roots, [original]*15)
        self.assertFalse((self.root/"bin").exists())
        for name, pin in pins.items():
            self.assertEqual(feed.sha256(feed.regular(self.scratch/"openwrt-native"/name)), pin)

    def test_the_ipk_pair_is_signed_by_the_reviewed_packager_on_the_original_products(self):
        # The first release's own IPK packager writes data archives without directory entries, which
        # opkg cannot install completely. The append signs and verifies 24.10 with the reviewed copy
        # next to the dispatch checkout, and every other tool stays the first release's own copy.
        original = self.root/"openwrt-source"
        self.git("worktree", "add", "-q", "--detach", str(original), self.source)
        self.addCleanup(self.git, "worktree", "remove", "--force", str(original))
        calls = []

        def check_output(argv, **options):
            calls.append((Path(argv[2]), options.get("cwd"), options.get("env")))
            return b""

        own = original/"packaging/native/openwrt-procd"
        with self.dispatch(), patch.object(feed, "APPEND_SOURCE", original), \
                patch.object(feed.subprocess, "check_output", check_output):
            ambient = dict(os.environ)
            feed.run("build-native-apks.py", "build")
            feed.run("build-native-apks.py", "build", reviewed=True)
            feed.run("build-native-ipks.py", "build", reviewed=True)
        bound = dict(ambient, HAPPY_OPENWRT_SOURCE_ROOT=str(original))
        self.assertEqual(calls, [(own/"build-native-apks.py", original, None),
                                 (feed.HERE/"build-native-apks.py", original, bound),
                                 (feed.HERE/"build-native-ipks.py", original, bound)])
        self.assertNotEqual(feed.HERE, own)
        calls.clear()
        with self.dispatch(), patch.object(feed.subprocess, "check_output", check_output):
            # The tag pipeline has one checkout: reviewed or not, a tool is the one next to the script.
            feed.run("build-native-ipks.py", "build", reviewed=True)
        self.assertEqual(calls, [(feed.HERE/"build-native-ipks.py", feed.ROOT, None)])
        reviewed = [line.strip() for line in inspect.getsource(feed.signed_packages).splitlines() if "reviewed=True" in line]
        # Signing and verifying the IPK pair, and nothing else, use the reviewed copy.
        self.assertEqual(reviewed, [
            'b = run(ipk_tool, *ipk_args, *build, "--signing-key", ipk_key, "--output", ipk, reviewed=True)',
            '"--receipt-sha256", b_pin, reviewed=True).split() == ["verified_openwrt_ipk_pair_sha256", b_pin],'])
        self.assertEqual([line.strip() for line in inspect.getsource(feed.signed_packages).splitlines()
                          if line.strip().startswith("a = run(apk_tool")], [
            'a = run(apk_tool, *apk_args, *build, "--signing-key", apk_key, "--output", apk)'])
        self.assertIn("HAPPY_OPENWRT_SOURCE_ROOT", (feed.HERE/"build-native-ipks.py").read_text())

    def test_archive_member_must_be_one_regular_program(self):
        program, name = b"ELF-amd64", "happy-native-v0.1.3-linux-amd64.tar.gz"
        self.assertEqual(feed.archive_program(self.archive(program, name), name), program)
        portable = "happy-v0.1.3-linux-amd64.tar.gz"
        self.assertEqual(feed.archive_program(self.archive(program, portable), portable), program)
        for members in ([("symlink", "happy")], [("hardlink", "happy")], [("file", "happy"), ("file", "nested/happy")], []):
            with self.subTest(members=members), self.assertRaisesRegex(ValueError, "no single regular program"):
                feed.archive_program(self.archive(program, name, members=members), name)
        with self.assertRaisesRegex(ValueError, "unreadable"):
            feed.archive_program(b"not an archive at all", name)
        # A download cut short inside the compressed stream is unreadable, never a smaller program.
        truncated = self.archive(program+b"\0"*4096, name)
        with self.assertRaisesRegex(ValueError, "unreadable"):
            feed.archive_program(truncated[:len(truncated)//2], name)

    def test_products_and_feed_carry_the_original_commit_not_the_dispatch_commit(self):
        files = dict(feed.locations("v0.1.3"))
        stage = self.scratch/"openwrt-native"
        stage.mkdir()
        pins = {}
        for name, path in files.items():
            if name.endswith(".json"):
                raw = json.dumps(dict(format="happy-native-build-verification-v2", sourceCommit=self.source,
                                      sourceTree=self.tree, webDistSHA256=feed.sha256(name.encode()))).encode()
            else:
                raw = name.encode()
            pins[name] = feed.sha256(raw)
            feed.write(stage/name, raw)
            feed.write(path, raw)
        with self.dispatch():
            # An append binds every record to the original commit, whatever the event commit is.
            feed.transfer(self.scratch, "v0.1.3", pins, False, source=self.source)
            with self.assertRaisesRegex(ValueError, "Wrong native product record"):
                feed.transfer(self.scratch, "v0.1.3", pins, False)
            for record in (name for name in files if name.endswith(".json")):
                row = json.loads((stage/record).read_bytes())
                row["sourceCommit"] = self.dispatch_commit
                row["sourceTree"] = self.git("rev-parse", self.dispatch_commit+"^{tree}")
                for copy in (stage/record, files[record]):
                    copy.write_bytes(json.dumps(row).encode())
                pins[record] = feed.sha256((stage/record).read_bytes())
            with self.assertRaisesRegex(ValueError, "Wrong native product record"):
                feed.transfer(self.scratch, "v0.1.3", pins, False, source=self.source)
            # The tag pipeline still binds records to the event commit.
            feed.transfer(self.scratch, "v0.1.3", pins, False, source=self.dispatch_commit)
            feed.transfer(self.scratch, "v0.1.3", pins, False)
        seal, files, _, _ = self.sealed()
        with self.dispatch():
            self.assertEqual(feed.bundle(self.scratch/"openwrt-feed", "v0.1.3", self.source)[0], seal)
            with self.assertRaisesRegex(ValueError, "Feed differs from signed release"):
                feed.bundle(self.scratch/"openwrt-feed", "v0.1.3", self.dispatch_commit)

    def test_signed_downloads_are_bound_to_the_feed_before_anything_is_planned(self):
        seal, _, release, expected = self.sealed()
        with self.dispatch(FEED_SHA256=seal):
            self.assertEqual(feed.append_pins(self.scratch, "v0.1.3", self.source)[0], expected)
            with patch.dict(os.environ, FEED_SHA256="0"*64), self.assertRaisesRegex(ValueError, "Wrong run or feed digest"):
                feed.append_pins(self.scratch, "v0.1.3", self.source)
        folder = self.scratch/"openwrt-release"
        for name, raw in release.items():
            (folder/name).write_bytes(raw+b" ")
            with self.dispatch(FEED_SHA256=seal), self.assertRaisesRegex(ValueError, "differs from verified feed"):
                feed.append_pins(self.scratch, "v0.1.3", self.source)
            (folder/name).write_bytes(raw)
        (folder/"openwrt.json").unlink()
        with self.dispatch(FEED_SHA256=seal), self.assertRaisesRegex(ValueError, "download directory"):
            feed.append_pins(self.scratch, "v0.1.3", self.source)
        (folder/"openwrt.json").write_bytes(release["openwrt.json"]+b" ")
        with self.dispatch(FEED_SHA256=seal), self.assertRaisesRegex(ValueError, "receipt differs from verified feed"):
            feed.append_pins(self.scratch, "v0.1.3", self.source)

    def test_feed_is_planned_only_from_a_completed_release(self):
        seal, files, release, pins = self.sealed()
        complete = self.row(pins)
        real = feed.git
        git = lambda cmd, *args, **kwargs: "" if cmd == "ls-remote" else real(cmd, *args, **kwargs)
        with self.dispatch(FEED_SHA256=seal), patch.object(feed, "git", side_effect=git), \
                patch.object(feed, "release_row", return_value=self.row({})), patch.object(feed, "output") as out, \
                patch.object(feed, "commit_feed") as commit:
            with self.assertRaisesRegex(ValueError, "does not yet serve"):
                feed.prepare_append_publication(self.scratch, "v0.1.3", self.source)
            out.assert_not_called()
            commit.assert_not_called()
        with self.dispatch(FEED_SHA256=seal), patch.object(feed, "git", side_effect=git), \
                patch.object(feed, "release_row", return_value=complete), \
                patch.object(feed, "remote_feed", return_value=([], None)) as remote, patch.object(feed, "check_tag") as tag, \
                patch.object(feed, "commit_feed", return_value=self.dispatch_commit) as commit, patch.object(feed, "output") as out:
            feed.prepare_append_publication(self.scratch, "v0.1.3", self.source)
            remote.assert_called_once_with()
            self.assertEqual(tag.call_args_list, [call("v0.1.3", self.source)]*2)
            commit.assert_called_once_with(None, "v0.1.3", files, date=ANY)
            self.assertEqual({c.args[0]: c.args[1] for c in out.call_args_list},
                             {"feed_parent": "none", "feed_commit": self.dispatch_commit})

    def attempt(self, seal, *, present=(), extra=None, readback=None, foreign=None):
        """One upload run. present: assets already there, as name -> (size, digest);
        readback(name): the proof an uploaded name reads back with, or None when
        it is still absent; foreign: an extra asset appearing once two uploads
        were accepted."""
        sent, reads = [], []
        def read(route):
            self.assertEqual(route, "repos/huluohu/Happy/releases/"+str(self.plan["RELEASE_ID"]))
            reads.append(len(sent))
            uploaded = {name: proof for name in sent if (proof := readback(name))}
            late = foreign if foreign and len(sent) >= 2 else {}
            return self.row({n: p for n, p in (self.linux | dict(present) | uploaded).items()} | late)
        def put(route, path):
            self.assertEqual(route, "repos/huluohu/Happy/releases/"+str(self.plan["RELEASE_ID"]))
            self.assertEqual((path.parent, path.stat().st_size), (self.scratch/"openwrt-release", len(path.read_bytes())))
            sent.append(path.name)
        with self.dispatch(FEED_SHA256=seal, APPEND_UPLOAD="true"), patch.object(upload, "release", side_effect=read), \
                patch.object(upload, "upload", side_effect=put), contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                upload.main("upload")
            except ValueError as refusal:
                return str(refusal), sent
            return out.getvalue().splitlines()[-1], sent

    def test_upload_adds_only_what_is_missing_and_rereads_before_every_write(self):
        seal, _, release, pins = self.sealed()
        names = sorted(release)
        reads, sent = [], []
        def read(route):
            reads.append(1)
            return self.row({n: pins[n] for n in sent})
        def put(route, path):
            sent.append(path.name)
        with self.dispatch(FEED_SHA256=seal), patch.object(upload, "release", side_effect=read), \
                patch.object(upload, "upload", side_effect=put), contextlib.redirect_stdout(io.StringIO()) as out:
            # Planning reads once and writes nothing; it needs no upload grant.
            upload.main("plan")
            self.assertEqual(out.getvalue().split(), ["openwrt_append_missing"]+names)
            self.assertEqual(reads, [1])
            with self.assertRaisesRegex(ValueError, "explicit publish input"):
                upload.main("upload")
            self.assertEqual((sent, reads), ([], [1]))
            with patch.dict(os.environ, APPEND_UPLOAD="true"):
                upload.main("upload")
            self.assertEqual(sent, names)
            # A fresh read before and a readback after every write.
            self.assertEqual(len(reads), 2+2*len(names))
            self.assertEqual(out.getvalue().splitlines()[-1], "openwrt_append_missing none")
        # A rerun against the completed Release reads once and sends nothing.
        reads.clear()
        with self.dispatch(FEED_SHA256=seal, APPEND_UPLOAD="true"), patch.object(upload, "release", side_effect=read), \
                patch.object(upload, "upload", side_effect=put), contextlib.redirect_stdout(io.StringIO()) as out:
            upload.main("upload")
            self.assertEqual(reads, [1])
            self.assertEqual(out.getvalue().splitlines()[-1], "openwrt_append_missing none")

    def test_upload_stops_when_the_release_changes_or_an_upload_is_not_confirmed(self):
        seal, _, release, pins = self.sealed()
        names = sorted(release)
        first = names[0]
        linux = next(iter(self.linux))
        exact = pins.__getitem__
        # A healthy run.
        self.assertEqual(self.attempt(seal, readback=exact), ("openwrt_append_missing none", names))
        # A resumed run only adds what is still absent.
        self.assertEqual(self.attempt(seal, present={n: pins[n] for n in names[:4]}, readback=exact),
                         ("openwrt_append_missing none", names[4:]))
        # A starter asset or a changed Linux download stops the run before any write.
        for present in ({first: (1, digest(b"starter"))}, {linux: (1, digest(b"changed"))}):
            with self.subTest(present=list(present)):
                self.assertEqual(self.attempt(seal, present=present, readback=exact),
                                 ("Existing release asset differs; no upload allowed", []))
        # The readback does not show the uploaded bytes.
        self.assertEqual(self.attempt(seal, readback=lambda name: None),
                         ("Upload not confirmed; no further uploads sent", names[:1]))
        self.assertEqual(self.attempt(seal, readback=lambda name: (name, (1, digest(b"starter")))),
                         ("Existing release asset differs; no upload allowed", names[:1]))
        # An unrelated asset appears while the run is in flight.
        self.assertEqual(self.attempt(seal, readback=exact, foreign={"surprise.zip": (1, digest(b"x"))}),
                         ("Existing release asset differs; no upload allowed", names[:2]))
        # Any Release other than the pinned public one is refused by the plan itself.
        for changes in (dict(id=self.plan["RELEASE_ID"]+1), dict(immutable=True), dict(draft=True), dict(prerelease=True),
                        dict(tag_name="v0.1.4"), dict(assets=[self.asset(n, p) for n, p in list(self.linux.items())[:-1]])):
            with self.subTest(changes=list(changes)), self.assertRaisesRegex(ValueError, "Wrong or immutable|Invalid published"):
                self.plan["plan_append"](self.row(pins) | changes, pins)

    def test_append_commands_share_one_gate(self):
        with self.dispatch():
            feed.append_source(self.scratch)
            with contextlib.redirect_stdout(io.StringIO()) as out, patch.object(feed, "APPEND_SOURCE", None):
                feed.main("append-published")
            self.assertEqual(out.getvalue().split(), sorted(n for n in self.linux if n.endswith(".tar.gz")))
            for changes, message in ((dict(APPEND_VERSION="v0.1.4"), "version differs"), (dict(APPEND_VERSION=""), "Unexpected command"),
                                     (dict(GITHUB_REF="refs/heads/develop"), "default branch")):
                with self.subTest(changes=changes), patch.object(feed, "APPEND_SOURCE", None), patch.dict(os.environ, changes), \
                        self.assertRaisesRegex(ValueError, message):
                    feed.main("append-published")

    def test_workflow_gates_every_outward_step(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        head, jobs = text.split("\njobs:\n")
        self.assertLess(head.index("workflow_dispatch:"), head.index("permissions:"))
        self.assertIn("\n  contents: read\n  actions: read\n", head)
        starts = [m.start() for m in re.finditer(r"(?m)^  [a-z][a-z-]*:\n", jobs)]
        bodies = {jobs[a:b].split("\n")[0].strip()[:-1]: jobs[a:b] for a, b in zip(starts, starts[1:]+[len(jobs)])}
        self.assertEqual(list(bodies), ["native", "packages", "append", "feed-plan", "feed"])
        self.assertIn("if: github.repository == 'huluohu/Happy' && github.ref == 'refs/heads/main'", bodies["native"])
        self.assertIn("environment: openwrt-signing", bodies["packages"])
        self.assertIn("if: inputs.publish", bodies["packages"])
        self.assertIn("environment: happy-release", bodies["append"])
        self.assertIn("APPEND_UPLOAD: 'true'", bodies["append"])
        self.assertIn("environment: openwrt-feed", bodies["feed"])
        self.assertNotIn("GH_TOKEN", bodies["native"])
        for name in ("native", "feed-plan"):
            self.assertNotIn("secrets.", bodies[name], name)
        for name in ("native", "packages", "append", "feed-plan"):
            self.assertIn("persist-credentials: false", bodies[name], name)
        self.assertIn("persist-credentials: true", bodies["feed"])
        self.assertEqual(text.count("contents: write"), 2)
        self.assertIn("APPEND_VERSION: ${{ inputs.version }}", head)
        # Every command of the tool revalidates the original commit's worktree first.
        for name in ("native", "packages", "feed-plan", "feed"):
            self.assertLess(bodies[name].index('"$TOOL" append-source'), bodies[name].rindex('"$TOOL"'), name)
        # A resumed run never rebuilds, signs or uploads again.
        for name in ("resume_from_run", "resume_feed_sha256"):
            self.assertRegex(head, "(?m)^      " + name + r":\n(?:        .*\n)*?        required: false\n")
        self.assertIn("&& inputs.resume_from_run == ''", bodies["native"])
        self.assertIn("if: inputs.publish && inputs.resume_from_run == ''", bodies["packages"])
        for name in ("feed-plan", "feed"):
            self.assertIn("if: always() && inputs.publish", bodies[name])
            self.assertIn("run-id: ${{ inputs.resume_from_run || github.run_id }}", bodies[name])
            self.assertIn("inputs.resume_feed_sha256 || needs.packages.outputs.feed_sha256", bodies[name])
        self.assertIn("pick openwrt-append-feed-", bodies["feed-plan"])
        self.assertIn("pick openwrt-append-release-", bodies["feed-plan"])
        # Planning binds the Release downloads to the feed, so it reads both artifacts.
        self.assertEqual(bodies["feed-plan"].count("actions/download-artifact@"), 2)
        self.assertIn("path: ${{ runner.temp }}/openwrt-release", bodies["feed-plan"])
        self.assertIn("artifact-ids: ${{ steps.pick.outputs.release_id }}", bodies["feed-plan"])
        self.assertIn("artifact-ids: ${{ steps.pick.outputs.feed_id }}", bodies["feed-plan"])
        self.assertIn("artifact-ids: ${{ needs.feed-plan.outputs.feed_id }}", bodies["feed"])


if __name__ == "__main__":
    unittest.main()
