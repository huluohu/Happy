"""Synthetic build evidence, real foreground layout and unmodified Go-wire checks."""
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_prepare_native_pair as native
import test_start_review as review


class Foreground(unittest.TestCase):
    def setUp(self):
        self.stage = runpy.run_path(str(native.HERE/"prepare-foreground.py"))["main"]
        self.producer = native.NativePair()
        self.producer.setUp()
        self.addCleanup(self.producer.doCleanups)
        self.f = self.producer.f
        self.enterContext(patch.dict(self.stage.__globals__, pair=native.pair))
        self.read_blob = native.pair.tracked_blob
        self.enterContext(patch.object(native.pair, "tracked_blob", return_value=b"notice\n"))
        self.enterContext(patch.object(native.pair, "reviewed_notices", return_value=b"full notices\n"))
        self.enterContext(patch("sys.stdout", new=io.StringIO()))
        self.enterContext(patch("sys.stderr", new=io.StringIO()))

    def args(self, target):
        return ["--target", target, "--native-version", "v1", "--product-sha256",
                getattr(self.producer.args, target), "--output", str(self.f.root/target)]

    def cli(self, *args, ok=True):
        run = subprocess.run([sys.executable, "-IBS", str(review.TOOL), *args],
                             capture_output=True, timeout=5)
        self.assertEqual(run.returncode == 0, ok, run.stderr)
        if not ok:
            self.assertEqual(run.stdout, b"")
        return run.stdout

    def test_detached_inputs_across_first_start_and_reboot(self):
        self.stage(self.args("x86_64"))
        out = self.f.root/"x86_64"
        fixture = review.StartReview()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        app = self.f.root/"app"
        work = self.f.root/"app-review"
        app.mkdir()
        work.mkdir()
        fixture.roots[1]["Path"] = str(app)
        common = fixture.common + ["--project-kind", "foreground"]
        common[common.index("--app")+1] = str(app)
        marker = work/"source.json"
        marker.write_bytes((out/"Happy/share/source.json").read_bytes())

        def use(key, path):
            common[common.index("--"+key)+1] = str(path)
            common[common.index("--"+key+"-sha256")+1] = review.fixture.digest(path.read_bytes())

        use("project-review", out/"foreground.json")
        use("source-marker", marker)
        fixture.obs.write_bytes(fixture.observed())
        use("observation", fixture.obs)
        owner = self.cli("owner", *common)
        fixture.owner.write_bytes(owner)
        owner_pin = review.fixture.digest(owner)
        actor_args = ["--owner-review", str(fixture.owner), "--owner-review-sha256", owner_pin]
        actor = self.cli("actor", *common, *actor_args)
        actor_file = work/"actor.json"
        actor_file.write_bytes(actor)
        next_boot = common.copy()
        next_obs = work/"new-observation"
        fixture.identity["boot"] = "b"*8+"-1234-1234-1234-"+"b"*12
        next_obs.write_bytes(fixture.observed())
        next_boot[next_boot.index("--observation")+1] = str(next_obs)
        next_boot[next_boot.index("--observation-sha256")+1] = review.fixture.digest(next_obs.read_bytes())
        reboot = ["after-reboot", *next_boot, "--prior-owner", str(fixture.owner),
                  "--prior-owner-sha256", owner_pin, "--prior-actor", str(actor_file),
                  "--prior-actor-sha256", review.fixture.digest(actor)]
        self.assertNotEqual(owner, self.cli(*reboot))

        alias = work/"link"
        alias.symlink_to(app, target_is_directory=True)
        for command, field, original in ((["owner", *common], "--source-marker", marker),
                                         (["actor", *common, *actor_args], "--owner-review", fixture.owner),
                                         (reboot, "--prior-actor", actor_file)):
            conflicting = app/original.name
            conflicting.write_bytes(original.read_bytes())
            for path in (conflicting, alias/original.name):
                with self.subTest(command=command[0], path=path):
                    bad = command.copy()
                    bad[bad.index(field)+1] = str(path)
                    self.cli(*bad, ok=False)
            self.assertEqual(conflicting.read_bytes(), original.read_bytes())

    def test_foreground_to_independent_actor_pair(self):
        for target in native.pair.TARGETS:
            self.stage(self.args(target))
            out = self.f.root/target
            package, project = out/"Happy", out/"foreground.json"
            pin = review.fixture.digest(project.read_bytes())
            spec = json.loads(project.read_bytes())
            self.assertEqual(spec["files"]["happy"], getattr(self.producer.args, target))
            self.assertEqual(set(out.iterdir()), {package, project})
            self.assertEqual({str(p.relative_to(package)) for p in package.rglob("*")}, {
                "bin", "share", "bin/happy", "bin/happy-qnap-owned-start",
                "share/THIRD_PARTY_NOTICES.md", "share/source.json"})
            with self.assertRaises(ValueError):
                native.pair.qdk.review(project, pin)
            verify = ["check-foreground", "--package", package, "--project-review", project,
                      "--project-review-sha256", pin, "--qdk-arch", target]
            self.assertEqual(self.cli(*verify), b"")
            fixture = review.StartReview()
            fixture.setUp()
            self.addCleanup(fixture.doCleanups)
            common = fixture.common.copy()
            marker = package/"share/source.json"
            for k, v in {"project-review":project, "project-review-sha256":pin,
                         "source-marker":marker, "source-marker-sha256":review.fixture.digest(marker.read_bytes()),
                         "qdk-arch":target}.items():
                common[common.index("--"+k)+1] = v
            self.cli("owner", *common, ok=False)
            common += ["--project-kind", "foreground"]
            owner = self.cli("owner", *common)
            self.assertEqual(json.loads(owner)["productSHA256"], spec["files"]["happy"])
            actor_file = fixture.owner.with_name("actor")
            ownerpin = review.fixture.digest(owner)
            fixture.owner.write_bytes(owner)
            fixture.owner.chmod(0o600)
            first = ["--owner-review", fixture.owner, "--owner-review-sha256", ownerpin]
            actor = self.cli("actor", *common, *first)
            self.assertEqual(json.loads(actor)["reviewSHA256"], ownerpin)
            actor_file.write_bytes(actor)
            actor_file.chmod(0o600)
            actorpin = review.fixture.digest(actor)
            received = fixture.owner.with_name("handoff")
            self.cli("handoff", *common, *first, "--actor-review", actor_file,
                     "--actor-review-sha256", actorpin, "--output", received)
            self.cli("check-handoff", *common, "--owner-review-sha256", ownerpin,
                     "--actor-review-sha256", actorpin, "--pair", received)
            self.check_received_kit(common, received, package, ownerpin, actorpin)
            self.cli("actor", *common, *first[:-1], "9"*64, ok=False)
            stale = common.copy()
            stale[stale.index("--state-sha256")+1] = "d"*64
            self.cli("actor", *stale, *first, ok=False)
            changed = received/"actor.json"
            altered_actor = dict(json.loads(actor), uid=0)
            changed.write_bytes((json.dumps(altered_actor, separators=(",", ":"))+"\n").encode())
            self.cli("check-handoff", *common, "--owner-review-sha256", ownerpin,
                     "--actor-review-sha256", review.fixture.digest(changed.read_bytes()), "--pair", received, ok=False)
            altered = dict(spec, extra="unknown")
            project.write_text(json.dumps(altered))
            common[common.index("--project-review-sha256")+1] = review.fixture.digest(project.read_bytes())
            self.cli("owner", *common, ok=False)

    def check_received_kit(self, common, pair, package, ownerpin, actorpin):
        args = ["check-handoff", *common, "--owner-review-sha256", ownerpin,
                "--actor-review-sha256", actorpin, "--pair", pair]
        flag = "--foreground-directory"
        # A marker copied independently for the review is not part of the
        # package being checked, even though the bytes must match.
        self.cli(*args, flag, package, ok=False)
        marker = pair.parent/"detached-source.json"
        marker.write_bytes((package/"share/source.json").read_bytes())
        args[args.index("--source-marker")+1] = marker
        self.assertEqual(self.cli(*args, flag, package), b"")
        self.cli(*args, flag, package, flag, package, ok=False)
        link = pair.parent/"kit-alias"
        link.symlink_to(package)
        for bad in (link, pair, pair.parent, package.parent, pair.parent/"missing", "", "."):
            self.cli(*args, flag, bad, ok=False)
        # The actor and owner are unchanged. A different helper alone must
        # invalidate the combined check, even if pair-only readback succeeds.
        helper = package/"bin/happy-qnap-owned-start"
        original = helper.read_bytes()
        helper.write_bytes(original+b"other-generation")
        self.cli(*args)
        self.cli(*args, flag, package, ok=False)
        helper.write_bytes(original)
        self.cli(*args, flag, package)
        # Even an identical replacement actor is not the original held file.
        render = runpy.run_path(str(review.TOOL))["render"]
        operation = render.__globals__["check_foreground"]
        def replace_after_read(*a, **kwargs):
            operation(*a, **kwargs)
            actor = pair/"actor.json"
            copy = pair.parent/"replacement"
            copy.write_bytes(actor.read_bytes())
            copy.chmod(0o600)
            copy.replace(actor)
        with patch.dict(render.__globals__, check_foreground=replace_after_read):
            with self.assertRaisesRegex(ValueError, "review source changed"):
                render([*map(str, args), flag, str(package)])
        # Rejection of target overlap must precede the first path access.
        with patch("os.open", side_effect=AssertionError("unexpected target read")):
            for name in ("--app", "--user-files", "--package"):
                with self.assertRaises(ValueError):
                    render([*map(str, args), flag, args[args.index(name)+1]+"/Happy"])

    def test_readback_declines_drift_alias_wrong_target_and_extra_service(self):
        self.stage(self.args("x86_64"))
        root = self.f.root/"x86_64"
        package, project = root/"Happy", root/"foreground.json"
        verify = ["check-foreground", "--package", package, "--project-review", project,
                  "--project-review-sha256", review.fixture.digest(project.read_bytes()), "--qdk-arch", "x86_64"]
        self.cli(*verify[:-1], "arm_64", ok=False)
        self.cli(*verify[:-3], "7"*64, *verify[-2:], ok=False)
        alias = self.f.root/"alias"
        alias.symlink_to(package)
        self.cli(*verify[:2], alias, *verify[3:], ok=False)
        hook = package/"Happy.sh"
        hook.write_text("not a service")
        self.cli(*verify, ok=False)
        hook.unlink()
        helper = package/"bin/happy-qnap-owned-start"
        linked = root/"linked"
        linked.hardlink_to(helper)
        self.cli(*verify, ok=False)
        linked.unlink()
        helper.chmod(0o777)
        self.cli(*verify, ok=False)
        helper.chmod(0o755)
        self.cli(*verify)
        helper.write_bytes(helper.read_bytes()+b"changed")
        self.cli(*verify, ok=False)

    def test_detached_workstation(self):
        tracked = self.producer.workstation_source()
        tracked[native.pair.NOTICE] = b"notice\n"
        expected = {k:review.fixture.digest(v) for k,v in tracked.items() if k != native.pair.NOTICE}
        with patch.object(native.pair, "tracked_blob", self.read_blob):
            for target in ("x86_64", "arm_64"):
                self.stage(self.args(target)+["--with-start-tools"])
                out = self.f.root/target
                self.assertEqual({p.name for p in out.iterdir()}, {"Happy","foreground.json","workstation"})
                moved = (out/"workstation").rename(self.f.root/("offline-"+target))
                self.assertEqual({str(p.relative_to(moved)):review.fixture.digest(p.read_bytes())
                                  for p in moved.rglob("*") if p.is_file()}, expected)
                project = out/"foreground.json"
                command = [sys.executable, "-IBS", "packaging/native/qnap/prepare-start-review.py",
                           "check-foreground", "--package", out/"Happy", "--project-review", project,
                           "--project-review-sha256", review.fixture.digest(project.read_bytes()),
                           "--qdk-arch", target]
                result = subprocess.run(command, cwd=moved, capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0,b"",b""))
                command[-1] = "arm_64" if target == "x86_64" else "x86_64"
                self.assertNotEqual(subprocess.run(command, cwd=moved, capture_output=True,
                                                   timeout=5).returncode, 0)
                with self.assertRaises(SystemExit):
                    self.stage(self.args(target)+["--with-start-tools"])
                self.assertFalse((out/"workstation").exists())

    def test_workstation_failure_before_publication(self):
        args = self.args("arm_64")+["--with-start-tools"]
        out = self.f.root/"arm_64"
        with self.assertRaises(SystemExit) as duplicate:
            self.stage(args+["--with-start-tools"])
        self.assertEqual(duplicate.exception.code, 2)
        original = native.pair.stage_start_tools
        for change in ("extra", "different", "missing"):
            def stage(directory, source):
                verify = original(directory, source)
                path = directory/native.pair.START_TOOLS[0]
                if change == "extra":
                    (directory/"unreviewed").write_bytes(b"extra")
                elif change == "different":
                    path.write_bytes(b"another generation")
                else:
                    path.unlink()
                return verify
            with patch.object(native.pair, "stage_start_tools", stage), self.assertRaises(SystemExit) as err:
                self.stage(args)
            self.assertEqual(err.exception.code, 1)
            self.assertFalse(out.exists())
        source = self.producer.source
        self.producer.identity.side_effect = [source, dict(source, sourceCommit="2"*40)]
        with self.assertRaises(SystemExit):
            self.stage(args)
        self.assertFalse(out.exists())

    def test_workstation_change_after_rename_not_confirmed_or_replaced(self):
        args = self.args("x86_64")+["--with-start-tools"]
        out = self.f.root/"x86_64"
        publish = native.pair.publish_pair
        def changed(ready, target):
            publish(ready, target)
            (target/"workstation"/"unexpected").write_bytes(b"preserve")
        with patch.object(native.pair, "publish_pair", changed), self.assertRaises(SystemExit) as err:
            self.stage(args)
        self.assertEqual(err.exception.code, 1)
        with self.assertRaises(SystemExit):
            self.stage(args)
        self.assertEqual((out/"workstation"/"unexpected").read_bytes(), b"preserve")

    def test_no_publication_on_wrong_pin_or_existing_directory(self):
        args = self.args("arm_64")
        with self.assertRaises(SystemExit):
            self.stage(args[:5]+["1"*64]+args[6:])
        self.assertFalse(Path(args[-1]).exists())
        Path(args[-1]).mkdir()
        with self.assertRaises(SystemExit):
            self.stage(args)
        self.producer.compile.assert_not_called()
