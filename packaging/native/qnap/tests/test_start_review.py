"""No target mounts or accounts: exact owned-start wire records only."""
import io
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

import test_prepare_qdk_project as fixture


TOOL = fixture.TOOL.with_name("prepare-start-review.py")
V1_MARKER_SHA = "89829cdd0b4fc8daa2bfc060cfc9db209001d81c00ad53ceaf8dce4a95ef5849"


class StartReview(unittest.TestCase):
    def setUp(self):
        self.render = runpy.run_path(str(TOOL))["render"]
        f = fixture.ProjectFixture()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.obs = f.root/"observed"
        self.owner = f.root/"owner"
        self.review = f.review
        self.paths = ["/package/Happy", "/app", "/用户&文件"]
        self.roots = [dict(Path=name, ID=i, FS=f"8:{i}", Basis="/", FSType="ext4",
                           Dev=2048+i, Ino=2, Writable=i > 1, Exact=i > 1)
                      for i, name in enumerate(self.paths, 1)]
        self.identity = dict(format="happy-qnap-start-roots-v2", uid=123, gid=456,
                             boot="a"*8+"-1234-1234-1234-"+"a"*12, roots=self.roots)
        self.obs.write_bytes(self.observed())
        self.files = {key:"c"*64 for key in fixture.REQUIRED}
        self.files.update({"Happy-local-actor.sh": "d"*64, "happy-qnap-owned-start":"e"*64})
        f.pin(format="happy-qdk-project-local-actor-input-v1", files=self.files)
        self.marker = f.root/"source.json"
        self.marker.write_bytes((json.dumps(dict(revision=fixture.REV, tree=fixture.TREE, sha256=self.files["happy"]),
                                            sort_keys=True)+"\n").encode())
        self.common = ["--observation", str(self.obs), "--observation-sha256", fixture.digest(self.obs.read_bytes()),
                       "--project-review", str(f.review), "--project-review-sha256", fixture.digest(f.review.read_bytes()),
                       "--source-marker", str(self.marker), "--source-marker-sha256", fixture.digest(self.marker.read_bytes()),
                       "--revision", fixture.REV, "--tree", fixture.TREE, "--qdk-arch", "x86_64",
                       "--uid", "123", "--gid", "456", "--package", self.paths[0],
                       "--app", self.paths[1], "--user-files", self.paths[2],
                       "--policy-sha256", "1"*64, "--state-sha256", "2"*64, "--marker-sha256", V1_MARKER_SHA]

    def observed(self):
        return (json.dumps(self.identity, ensure_ascii=False, separators=(",", ":")).replace("&", r"\u0026")+"\n").encode()

    def test_candidate_roles_rejected_before_first_workstation_lookup(self):
        reboot = self.reboot_inputs()
        actor = ["actor", *self.common, "--owner-review", str(self.owner),
                 "--owner-review-sha256", fixture.digest(self.owner.read_bytes())]
        for args, extra in ((["owner", *self.common], ()), (actor, ("--owner-review",)),
                            (reboot, ("--prior-owner", "--prior-actor"))):
            for flag in ("--project-review", "--source-marker", "--observation", *extra):
                for role in ("--package", "--app", "--user-files"):
                    for kind in ("equal", "inside", "above"):
                        bad = args.copy()
                        base = bad[bad.index(role)+1]
                        if kind == "above":
                            bad[bad.index(role)+1] = base+"/root"
                        bad[bad.index(flag)+1] = base+"/review" if kind == "inside" else base
                        with self.subTest(command=args[0], flag=flag, role=role, kind=kind), \
                                patch.object(Path, "resolve", side_effect=AssertionError("resolved")), \
                                patch.object(os, "open", side_effect=AssertionError("opened")), \
                                self.assertRaisesRegex(ValueError, "separate canonical"):
                            self.render(bad)

    def test_candidate_alias_never_resolved_or_read(self):
        args = self.reboot_inputs()
        alias = self.owner.with_name("alias")
        alias.symlink_to(self.owner.parent, target_is_directory=True)
        leaf = self.owner.with_name("leaf")
        leaf.symlink_to(self.owner)
        for name in (leaf, alias/self.owner.name):
            bad = args.copy()
            bad[bad.index("--prior-owner")+1] = str(name)
            with self.subTest(path=name), patch.object(Path, "resolve", side_effect=AssertionError("resolved")), \
                    patch.object(os, "pread", side_effect=AssertionError("read")), \
                    patch.object(os, "fdopen", side_effect=AssertionError("opened for reading")), \
                    self.assertRaisesRegex(ValueError, "detached review"):
                self.render(bad)

    def test_owner_then_separate_actor_exact_wire(self):
        expected = (b'{"format":"happy-qnap-reviewed-start-v2","identity":'+self.obs.read_bytes()[:-1]+
                    b',"productSHA256":"'+b"c"*64+b'","policySHA256":"'+b"1"*64+
                    b'","stateSHA256":"'+b"2"*64+b'","markerSHA256":"'+V1_MARKER_SHA.encode()+b'"}\n')
        self.assertEqual(self.render(["owner", *self.common]), expected)
        self.assertFalse(self.owner.exists())
        self.owner.write_bytes(expected)
        pin = fixture.digest(expected)
        args = ["actor", *self.common, "--owner-review", str(self.owner), "--owner-review-sha256", pin]
        self.assertEqual(self.render(args), b'{"format":"happy-qnap-package-actor-v1","uid":123,"gid":456,'
                         b'"reviewSHA256":"'+pin.encode()+b'"}\n')
        for wrong in (args[:-1]+["f"*64], [v if v!="2"*64 else "4"*64 for v in args]):
            with self.assertRaises(ValueError):
                self.render(wrong)
        self.owner.write_bytes(expected+b"\n")
        with self.assertRaises(ValueError):
            self.render(args[:-1]+[fixture.digest(self.owner.read_bytes())])

    def test_no_cross_role_mount_or_source_substitution_even_with_new_digest(self):
        for change in (dict(Path="/app/media"), dict(Writable=False), dict(Exact=False), dict(ID=2),
                       dict(FS="8:2"), dict(FSType="tmpfs"), dict(Ino=True), dict(ID=2**64), dict(other=1)):
            with self.subTest(change=change), patch.dict(self.roots[2], change):
                self.obs.write_bytes(self.observed())
                args = self.common.copy()
                args[args.index("--user-files")+1] = self.roots[2]["Path"]
                args[3] = fixture.digest(self.obs.read_bytes())
                with self.assertRaises(ValueError):
                    self.render(["owner", *args])
        self.obs.write_bytes(self.observed())
        for name, value in (("app", "/different"), ("uid", "0"), ("gid", "123"), ("revision", "d"*40),
                            ("tree", "c"*40), ("qdk-arch", "arm_64"), ("observation-sha256", "d"*64),
                            ("project-review-sha256", "e"*64), ("policy-sha256", "abc")):
            args = self.common.copy()
            args[args.index("--"+name)+1] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.render(["owner", *args])

    def test_same_source_marker_and_explicit_local_actor_profile_required(self):
        args = self.common.copy()
        project = json.loads(self.review.read_bytes())
        project["qdkArch"] = "arm_64"
        self.review.write_text(json.dumps(project))
        args[args.index("--project-review-sha256")+1] = fixture.digest(self.review.read_bytes())
        args[args.index("--qdk-arch")+1] = "arm_64"
        self.assertEqual(json.loads(self.render(["owner", *args]))["productSHA256"], self.files["happy"])
        marker = self.marker.read_bytes()
        self.marker.write_bytes(marker.replace(b"c"*64, b"d"*64))
        index = args.index("--source-marker-sha256")+1
        args[index] = fixture.digest(self.marker.read_bytes())
        with self.assertRaises(ValueError):
            self.render(["owner", *args])
        self.marker.write_bytes(marker)
        args[index] = fixture.digest(marker)
        project["format"] = "happy-qdk-project-input-v1"
        project["files"] = {k:self.files[k] for k in fixture.REQUIRED}
        self.review.write_text(json.dumps(project))
        args[args.index("--project-review-sha256")+1] = fixture.digest(self.review.read_bytes())
        with self.assertRaises(ValueError):
            self.render(["owner", *args])

    def test_never_adopts_unknown_shape_or_implicit_approval(self):
        for raw in (self.observed().replace(b'"uid":123,', b'"uid":123,"uid":123,'),
                    self.observed().replace(b'"uid":123,', b'"uid":123, '), self.observed().rstrip()):
            self.obs.write_bytes(raw)
            with self.assertRaises(ValueError):
                self.render(["owner", *self.common[:3], fixture.digest(raw), *self.common[4:]])
        for args in (["actor", *self.common], ["owner", *self.common, "--uid", "123"]):
            with patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit):
                self.render(args)

    def approved_pair(self):
        owner = self.render(["owner", *self.common])
        self.owner.write_bytes(owner)
        owner_args = ["--owner-review", str(self.owner), "--owner-review-sha256", fixture.digest(owner)]
        actor = self.render(["actor", *self.common, *owner_args])
        self.actor = self.owner.with_name("reviewed-actor")
        self.actor.write_bytes(actor)
        for path in (self.owner, self.actor):
            path.chmod(0o600)
        self.out = self.owner.with_name("approved-release")
        return ["handoff", *self.common, *owner_args, "--actor-review", str(self.actor),
                "--actor-review-sha256", fixture.digest(actor), "--output", str(self.out)]

    def test_received_pair(self):
        args = self.approved_pair()
        initial = self.first_handoff(args, *self.enrollment())
        self.render(initial)
        received = self.out.with_name("received")
        self.out.rename(received)
        check = ["check-handoff", *self.common, "--pair", str(received),
                 "--owner-review-sha256", fixture.digest(self.owner.read_bytes()),
                 "--actor-review-sha256", fixture.digest(self.actor.read_bytes())]
        self.owner.unlink()
        self.actor.unlink()

        def verify(argv, ok=False):
            r = subprocess.run([sys.executable, "-IBS", str(TOOL), *argv], capture_output=True, timeout=5)
            self.assertEqual(r.stdout, b"")
            self.assertEqual(r.returncode == 0, ok, r.stderr)

        before = {p:p.stat().st_ctime_ns for p in [received, *received.iterdir()]}
        verify(check + initial[-6:], True)
        verify(check + initial[-6:-2])
        verify(check + initial[-6:-1] + ["a"*64])
        verify(check + ["--pair", str(received)])
        verify(check[:-1] + ["d"*64])
        self.assertEqual(before, {p:p.stat().st_ctime_ns for p in [received, *received.iterdir()]})
        extra = received/"unexpected"
        extra.touch()
        verify(check)
        extra.unlink()
        received.chmod(0o755)
        verify(check)
        received.chmod(0o700)
        actor = received/"actor.json"
        actor.chmod(0o644)
        verify(check)
        actor.chmod(0o600)
        verify(check, True)
        actor.write_bytes((received/"owner.json").read_bytes())
        verify(check[:-1] + [fixture.digest(actor.read_bytes())])

    def media_args(self):
        stage = runpy.run_path(str(TOOL.parents[3]/"scripts/test-stage-native-folder-copy.py"))
        fixture_copy = stage["StageCopy"]()
        self.addCleanup(fixture_copy.doCleanups)
        fixture_copy.setUp()
        copy = fixture_copy.copy
        copy.original = copy.marker["mediaRoot"] = self.paths[2]
        copy.save_marker()
        fixture_copy.args["original_media_root"] = copy.original
        fixture_copy.args["registration_sha256"] = fixture.digest(copy.registration.read_bytes())
        reader = fixture_copy.args["reader_sha256"]
        for path, option, field in ((self.review, "--project-review-sha256", "files"),
                                    (self.marker, "--source-marker-sha256", "sha256")):
            obj = json.loads(path.read_bytes())
            if field == "files":
                obj[field]["happy"] = reader
            else:
                obj[field] = reader
            path.write_bytes((json.dumps(obj, sort_keys=True)+"\n").encode())
            self.common[self.common.index(option)+1] = fixture.digest(path.read_bytes())
        self.obs.write_bytes(self.observed())
        self.common[3] = fixture.digest(self.obs.read_bytes())
        args = self.approved_pair()
        self.render(args)
        args = ["stage-media", *args[1:-2]]
        for name in ("owner", "actor"):
            args[args.index("--"+name+"-review")+1] = str(self.out/(name+".json"))
        for key in ("reader", "reader_sha256", "copy", "private_parent", "private_parent_id"):
            args.extend(["--"+key.replace("_", "-"), fixture_copy.args[key]])
        pins = ["--registration-sha256", fixture_copy.args["registration_sha256"],
                "--media-sha256", fixture_copy.args["media_sha256"]]
        return fixture_copy, args, pins

    def test_stage_media_explicit_manifest_and_approved_pair(self):
        data, args, pins = self.media_args()
        raw = data.emit()
        path = data.copy.box/"manifest"
        approved = ["--approved-manifest-sha256", fixture.digest(raw)]

        def check(argv):
            with path.open() as source, patch.object(sys, "stdin", source):
                return json.loads(self.render(argv))

        for extra in ([], pins[:2], approved+pins, approved+pins[2:], [approved[0], "0"*64]):
            with self.assertRaises(ValueError):
                check(args+extra)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            check(args+approved)
        path.chmod(0o600)
        for key, value in (("originalRootSHA256", "a"*64), ("readerSHA256", "b"*64),
                           ("registrationSHA256", "e"*64), ("mediaSHA256", "c"*64),
                           ("bytes", 99), ("files", 9)):
            with self.subTest(key=key):
                changed = dict(json.loads(raw), **{key: value})
                path.write_bytes((json.dumps(changed, sort_keys=True, separators=(",", ":"))+"\n").encode())
                with self.assertRaises(ValueError):
                    check(args+[approved[0], fixture.digest(path.read_bytes())])
        path.write_bytes(raw)
        for option in ("--owner-review-sha256", "--actor-review-sha256", "--reader-sha256"):
            changed = args.copy()
            changed[changed.index(option)+1] = "f"*64
            with self.assertRaises(ValueError):
                check(changed+approved)
        self.assertFalse(data.directory.exists())
        result = check(args+approved)
        self.assertEqual(result["status"], "offline_media_staged")
        self.assertEqual(result["manifestSHA256"], approved[1])
        self.assertEqual((data.directory/"private-files-v1"/data.copy.blob).read_bytes(), data.copy.content)
        with self.assertRaises(ValueError):
            check(args+approved)

    def test_stage_media_legacy_split_pins_never_read_stdin(self):
        data, args, pins = self.media_args()
        with patch.object(sys, "stdin", None):
            result = json.loads(self.render(args+pins))
        self.assertEqual(result["status"], "offline_media_staged")
        self.assertNotIn("manifestSHA256", result)
        self.assertEqual((data.directory/"private-files-v1"/data.copy.blob).read_bytes(), data.copy.content)

    def test_stage_media_refuses_two_disjoint_binds_of_one_device(self):
        # These labels are distinct mounts for an ordinary legacy owner review.
        self.roots[1].update(Basis="/first")
        self.roots[2].update(Basis="/second", Ino=3, FS=self.roots[1]["FS"], Dev=self.roots[1]["Dev"])
        self.assert_media_refused_before_read()

    def test_stage_media_refuses_shared_filesystem_even_with_different_dev(self):
        self.roots[1].update(Basis="/app", FSType="btrfs")
        self.roots[2].update(Basis="/files", FSType="btrfs", FS=self.roots[1]["FS"])
        self.assertNotEqual(self.roots[1]["Dev"], self.roots[2]["Dev"])
        self.assert_media_refused_before_read()

    def assert_media_refused_before_read(self):
        data, args, pins = self.media_args()
        raw = data.emit()
        data.copy.run_reader.reset_mock()
        for extra in (pins, ["--approved-manifest-sha256", fixture.digest(raw)]):
            with ((data.copy.box/"manifest").open() as source, patch.object(sys, "stdin", source),
                  patch.dict(self.render.__globals__, stage_media=lambda *_: self.fail("entered media staging"))):
                with self.assertRaisesRegex(ValueError, "different devices"):
                    self.render(args+extra)
                self.assertEqual(source.tell(), 0)
        data.copy.run_reader.assert_not_called()
        self.assertFalse(data.directory.exists())

    def test_exact_v1_marker_before_either_review_or_handoff(self):
        args = self.approved_pair()
        owner, actor = self.owner.read_bytes(), self.actor.read_bytes()
        approved = fixture.digest(owner)
        def run(argv):
            return subprocess.run([sys.executable, "-IB", str(TOOL), *argv], capture_output=True, timeout=5)
        good = run(["owner", *self.common])
        self.assertEqual((good.returncode, good.stdout), (0, owner), good.stderr)
        for label, raw in (("missing-lf", b"happy-identity-required-v1"),
                           ("crlf", b"happy-identity-required-v1\r\n"),
                           ("source-marker", self.marker.read_bytes())):
            # Keep both approval digests internally consistent, just as two
            # reviewers could do after selecting the wrong marker file.
            pin = fixture.digest(raw)
            wrong_owner = owner.replace(V1_MARKER_SHA.encode(), pin.encode())
            wrong_actor = actor.replace(approved.encode(), fixture.digest(wrong_owner).encode())
            self.owner.write_bytes(wrong_owner)
            self.actor.write_bytes(wrong_actor)
            changed = args.copy()
            changed[changed.index("--marker-sha256")+1] = pin
            changed[changed.index("--owner-review-sha256")+1] = fixture.digest(wrong_owner)
            changed[changed.index("--actor-review-sha256")+1] = fixture.digest(wrong_actor)
            dest = self.out.with_name("wrong-"+label)
            changed[-1] = str(dest)
            for command, end in (("owner","--owner-review"), ("actor","--actor-review"), ("handoff",None)):
                with self.subTest(marker=label, command=command):
                    argv = [command, *changed[1:changed.index(end)]] if end else changed
                    bad = run(argv)
                    self.assertEqual((bad.returncode, bad.stdout), (1, b""), bad.stderr)
                    self.assertFalse(dest.exists())
        self.owner.write_bytes(owner)
        self.actor.write_bytes(actor)
        good = run(args)
        self.assertEqual((good.returncode, good.stdout), (0, b""), good.stderr)
        self.assertEqual((self.out/"owner.json").read_bytes(), owner)
        self.assertEqual((self.out/"actor.json").read_bytes(), actor)

    def enrollment(self):
        plan = dict(id="a"*48, operation="files.folders.enroll", expires="2026-12-14T12:44:01.123456789+08:00",
                    mediaRoot=self.paths[2], mediaProfile="mounted-media-v1")
        notice = "Create a new empty, separate folder library. Existing files will not be migrated or changed."
        return dict(plan=plan, notice=notice), dict(status="enrolled", registrationSHA256="e"*64)

    def first_handoff(self, args, *lines):
        receipt = self.owner.with_name("enrollment")
        wire = self.render.__globals__["wire"]
        raw = b"".join(x if type(x) is bytes else wire(x) for x in lines)
        receipt.write_bytes(raw)
        receipt.chmod(0o600)
        return [*args, "--first-enrollment", str(receipt), "--first-enrollment-sha256", fixture.digest(raw),
                "--registration-sha256", "e"*64]

    def test_first_enrollment_handoff_cli_requires_complete_pair(self):
        args = self.approved_pair()
        # Exact two-line Go JSON shape, not assembled via the production renderer.
        transcript = ('{"plan":{"id":"' + "a"*48 + '","operation":"files.folders.enroll",'
                      '"expires":"2026-12-14T04:44:01Z","mediaRoot":"/用户\\u0026文件",'
                      '"mediaProfile":"mounted-media-v1"},"notice":"Create a new empty, separate folder library. '
                      'Existing files will not be migrated or changed."}\n'
                      '{"status":"enrolled","registrationSHA256":"' + "e"*64 + '"}\n')
        flags = self.first_handoff(args, transcript.encode())
        for wrong in (flags[:-2], flags[:-4], flags[:-6]+flags[-4:], flags[:-4]+flags[-2:],
                      flags[:-1]+["d"*64], flags[:-3]+["1"*64]+flags[-2:], flags+flags[-2:]):
            with self.subTest(flags=wrong):
                r = subprocess.run([sys.executable, "-IBS", str(TOOL), *wrong], capture_output=True, timeout=5)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, b"")
                self.assertFalse(self.out.exists())
        r = subprocess.run([sys.executable, "-IBS", str(TOOL), *flags], capture_output=True, timeout=5)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, b"", b""))
        self.assertEqual({p.name:p.read_bytes() for p in self.out.iterdir()},
                         {"actor.json":self.actor.read_bytes(), "owner.json":self.owner.read_bytes()})

    def test_first_enrollment_refuses_wrong_media_or_unfinished_operation(self):
        args = self.approved_pair()
        first, done = self.enrollment()
        wire = self.render.__globals__["wire"]
        for change in (dict(mediaRoot="/other"), dict(mediaProfile="legacy"), dict(operation="other"),
                       dict(id=""), dict(expires="not a timestamp"), dict(expires="2026-02-31T10:00:00Z")):
            with self.subTest(change=change), patch.dict(first["plan"], change):
                with self.assertRaises(ValueError):
                    self.render(self.first_handoff(args, first, done))
        for values in ((first,), (done,), (done, first), (first, done, done), (first, dict(status="enrolled")),
                       (first, dict(done, status="pending")), (first, dict(done, registrationSHA256="0"*64)),
                       (first, wire(done).rstrip()), (first, wire(done).replace(b'{', b'{"status":"enrolled",')),
                       (dict(first, notice="unexpected"), done)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.render(self.first_handoff(args, *values))
        self.assertFalse(self.out.exists())

    def test_first_enrollment_rejects_two_mounts_of_one_device(self):
        self.roots[1].update(Basis="/state")
        self.roots[2].update(Basis="/files", Ino=3, FS=self.roots[1]["FS"], Dev=self.roots[1]["Dev"])
        self.obs.write_bytes(self.observed())
        self.common[3] = fixture.digest(self.obs.read_bytes())
        args = self.approved_pair()
        with self.assertRaises(ValueError):
            self.render(self.first_handoff(args, *self.enrollment()))
        self.assertFalse(self.out.exists())
        self.render(args)  # legacy pair path remains distinct

    def test_first_enrollment_holds_sixth_input_until_publication(self):
        args = self.first_handoff(self.approved_pair(), *self.enrollment())
        receipt = Path(args[-5])
        receipt.chmod(0o644)
        with self.assertRaises(ValueError):
            self.render(args)
        receipt.chmod(0o600)
        real = os.fsync
        changed = []

        def swap(fd):
            real(fd)
            if not changed and stat.S_ISDIR(os.fstat(fd).st_mode):
                other = receipt.with_name("same-bytes")
                other.write_bytes(receipt.read_bytes())
                other.chmod(0o600)
                other.replace(receipt)
                changed.append(True)

        with patch.object(os, "fsync", side_effect=swap), self.assertRaises(ValueError):
            self.render(args)
        self.assertEqual(changed, [True])
        self.assertFalse(self.out.exists())

    def test_handoff_stages_unchanged_approved_launcher_inputs_together(self):
        args = self.approved_pair()
        got = subprocess.run([sys.executable, "-IB", str(TOOL), *args], capture_output=True, timeout=5)
        self.assertEqual((got.returncode, got.stdout), (0, b""), got.stderr)
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)
        self.assertEqual(set(p.name for p in self.out.iterdir()), {"owner.json", "actor.json"})
        for src, name in ((self.actor, "actor.json"), (self.owner, "owner.json")):
            copy = self.out/name
            self.assertFalse(src.samefile(copy))
            self.assertEqual(stat.S_IMODE(copy.stat().st_mode), 0o600)
            self.assertEqual(copy.read_bytes(), src.read_bytes())
        # Same two independent pins and record paths consumed by --check-start-as.
        actor = json.loads((self.out/"actor.json").read_bytes())
        self.assertEqual(actor["reviewSHA256"], fixture.digest((self.out/"owner.json").read_bytes()))
        self.assertEqual(actor["reviewSHA256"], args[args.index("--owner-review-sha256")+1])
        self.assertEqual(fixture.digest((self.out/"actor.json").read_bytes()), args[-3])
        with self.assertRaises((OSError, ValueError)):
            self.render(args)

    def test_handoff_refuses_mix_even_with_both_independent_file_pins(self):
        args = self.approved_pair()
        for flag in ("--actor-review-sha256", "--owner-review-sha256", "--state-sha256"):
            wrong = args.copy()
            wrong[wrong.index(flag)+1] = "f"*64
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                self.render(wrong)
        other = self.actor.read_bytes().replace(fixture.digest(self.owner.read_bytes()).encode(), b"a"*64)
        self.actor.write_bytes(other)
        args[-3] = fixture.digest(other)
        with self.assertRaises(ValueError):
            self.render(args)
        self.assertFalse(self.out.exists())

    def test_handoff_refuses_partial_or_concurrent_publication(self):
        args = self.approved_pair()
        with patch.object(os, "fsync", side_effect=OSError("no sync")), self.assertRaises(OSError):
            self.render(args)
        self.assertFalse(self.out.exists())
        real = os.fsync
        def race(fd):
            real(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode) and not self.out.exists():
                self.out.mkdir(mode=0o700)
                (self.out/"keep").write_bytes(b"not this pair")
        with patch.object(os, "fsync", side_effect=race), self.assertRaises((ValueError, OSError)):
            self.render(args)
        self.assertEqual([p.name for p in self.out.iterdir()], ["keep"])
        self.assertEqual((self.out/"keep").read_bytes(), b"not this pair")

    def test_handoff_five_sources_held_through_publication(self):
        args = self.approved_pair()
        real = os.fsync
        for path in (self.obs, self.review, self.marker):
            for late in (False, True):
                with self.subTest(name=path.name, late=late):
                    out = self.out.with_name("pair-"+path.name+str(late))
                    before = path.read_bytes()
                    changed = []
                    def swap(fd):
                        real(fd)
                        if stat.S_ISDIR(os.fstat(fd).st_mode) and not changed and out.exists() == late:
                            changed.append(True)
                            if late:
                                path.write_bytes(before+b" ")
                            else:
                                old = path.rename(path.with_name("old-"+path.name))
                                path.write_bytes(old.read_bytes())  # Same hash, another file.
                    try:
                        with patch.object(os, "fsync", side_effect=swap), self.assertRaises(ValueError):
                            self.render(args[:-1]+[str(out)])
                    finally:
                        path.write_bytes(before)
                    self.assertEqual(changed, [True])
                    self.assertEqual(out.exists(), late)
                    if late:
                        self.assertEqual((out/"actor.json").read_bytes(), self.actor.read_bytes())
                        self.assertEqual((out/"owner.json").read_bytes(), self.owner.read_bytes())

    def test_handoff_refuses_any_source_in_roles_before_first_open(self):
        args = self.approved_pair()
        for flag in ("--observation", "--source-marker", "--project-review", "--actor-review", "--owner-review"):
            for path in self.paths:
                wrong = args.copy()
                wrong[wrong.index(flag)+1] = path+"/not-an-input"
                with self.subTest(flag=flag, role=path), patch.object(os, "open", side_effect=AssertionError("opened")):
                    with self.assertRaisesRegex(ValueError, "separate canonical"):
                        self.render(wrong)
        self.assertFalse(self.out.exists())

    def test_handoff_replaced_input_parent_not_followed(self):
        args = self.approved_pair()
        root = self.owner.with_name("input-only")
        root.mkdir(mode=0o700)
        obs = self.obs.rename(root/"observed")
        args[args.index("--observation")+1] = str(obs)
        real = os.fsync
        def swap(fd):
            real(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode) and not root.is_symlink():
                old = root.rename(root.with_name("retained"))
                root.symlink_to(old, target_is_directory=True)
        with patch.object(os, "fsync", side_effect=swap), self.assertRaises(ValueError):
            self.render(args)
        self.assertFalse(self.out.exists())

    def test_handoff_detects_review_replacement_before_rename(self):
        args = self.approved_pair()
        real = os.fsync
        def change(fd):
            real(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                old = self.actor.rename(self.actor.with_name("old"))
                self.actor.write_bytes(old.read_bytes())
                self.actor.chmod(0o600)
        with patch.object(os, "fsync", side_effect=change), self.assertRaises(ValueError):
            self.render(args)
        self.assertFalse(self.out.exists())

    def test_handoff_detects_changed_published_actor_without_cleanup(self):
        args = self.approved_pair()
        real = os.fsync
        def change(fd):
            real(fd)
            if self.out.exists():
                (self.out/"actor.json").write_bytes(b"changed")
        with patch.object(os, "fsync", side_effect=change), self.assertRaises(ValueError):
            self.render(args)
        self.assertEqual((self.out/"actor.json").read_bytes(), b"changed")

    def test_handoff_rejects_aliased_parent_and_exposed_record(self):
        args = self.approved_pair()
        link = self.owner.with_name("link")
        link.symlink_to(self.out.parent)
        with self.assertRaises(ValueError):
            self.render(args[:-1]+[str(link/self.out.name)])
        self.actor.chmod(0o644)
        with self.assertRaises(ValueError):
            self.render(args)
        self.assertFalse(self.out.exists())

    def reboot_inputs(self):
        owner = self.render(["owner", *self.common])
        self.owner.write_bytes(owner)
        actor = self.owner.with_name("actor")
        actor.write_bytes(self.render(["actor", *self.common, "--owner-review", str(self.owner),
                                       "--owner-review-sha256", fixture.digest(owner)]))
        self.identity["boot"] = "b"*8+"-1234-1234-1234-"+"b"*12
        for root in self.roots:
            root["ID"] += 50
        self.obs.write_bytes(self.observed())
        self.common[3] = fixture.digest(self.obs.read_bytes())
        return ["after-reboot", *self.common, "--prior-owner", str(self.owner),
                "--prior-owner-sha256", fixture.digest(owner), "--prior-actor", str(actor),
                "--prior-actor-sha256", fixture.digest(actor.read_bytes())]

    def test_reboot_requires_separate_new_owner_and_actor_approvals(self):
        args = self.reboot_inputs()
        previous = self.owner.read_bytes()
        new = self.render(args)
        self.assertNotEqual(new, previous)
        self.assertEqual(new, self.render(["owner", *self.common]))
        self.assertEqual(previous, self.owner.read_bytes())
        with self.assertRaises(ValueError):
            self.render(["actor", *self.common, "--owner-review", str(self.owner),
                         "--owner-review-sha256", fixture.digest(previous)])
        with patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit):
            self.render(args[:-2])
        for flag in ("--prior-owner-sha256", "--prior-actor-sha256", "--state-sha256",
                     "--policy-sha256", "--marker-sha256"):
            wrong = args.copy()
            wrong[wrong.index(flag)+1] = "f"*64
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                self.render(wrong)

    def test_reboot_rejects_different_storage_and_replayed_or_invalid_prior_records(self):
        args = self.reboot_inputs()
        for change in (dict(FS="8:7"), dict(Dev=709), dict(Ino=102), dict(Basis="/different"),
                       dict(FSType="xfs"), dict(Path="/another")):
            with self.subTest(change=change), patch.dict(self.roots[2], change):
                self.obs.write_bytes(self.observed())
                wrong = args.copy()
                wrong[wrong.index("--user-files")+1] = self.roots[2]["Path"]
                wrong[wrong.index("--observation-sha256")+1] = fixture.digest(self.obs.read_bytes())
                with self.assertRaises(ValueError):
                    self.render(wrong)
        self.obs.write_bytes(self.observed())
        owner = self.owner.read_bytes()
        actor = Path(args[args.index("--prior-actor")+1])
        actor_bytes = actor.read_bytes()
        actor.write_bytes(actor_bytes.replace(fixture.digest(owner).encode(), b"a"*64))
        with self.assertRaises(ValueError):
            self.render(args[:-1]+[fixture.digest(actor.read_bytes())])
        for before in (owner+b"\n", owner.replace(b'"ID":1,', b'"ID":2,'),
                       owner.replace(b'"ID":1,', b'"ID":true,'),
                       owner.replace(b'"productSHA256":"c', b'"productSHA256":"e'),
                       owner.replace(json.loads(owner)["identity"]["boot"].encode(),
                                     self.identity["boot"].encode())):
            self.owner.write_bytes(before)
            old_pin = fixture.digest(before)
            actor.write_bytes(actor_bytes.replace(fixture.digest(owner).encode(), old_pin.encode()))
            args[args.index("--prior-owner-sha256")+1] = old_pin
            args[-1] = fixture.digest(actor.read_bytes())
            with self.subTest(pin=old_pin), self.assertRaises(ValueError):
                self.render(args)
