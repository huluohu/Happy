"""Real local unsigned archives with synthetic ELF, operator notes and V2 inventory."""
import argparse
import contextlib
import io
import json
import runpy
from pathlib import Path
import unittest
from unittest.mock import patch

import test_build_spk as fixture

HERE = Path(__file__).resolve().parents[1]
job = runpy.run_path(str(HERE/"prepare-upgrade-handoff.py"))
sha = fixture.sha


class Handoff(unittest.TestCase):
    def setUp(self):
        self.f = fixture.BuildSPK()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.base = self.f.base
        self.out = self.base/"transfer"
        self.out.mkdir(mode=0o700)
        self.old = self.package("before", "1.9-9")
        self.new = self.package("after", "1.10-10")
        self.approved = sha(self.f.program)
        b = job["backup"]
        def item(data):
            return dict(mode=0o600, size=len(data), sha256=sha(data))
        app = {key:item(b"private") for key in b["APP"]}
        app[b["MARKER"]] = item(b"happy-identity-required-v1\n")
        self.registration = app[b["REG"]]["sha256"]
        self.record = dict(format=b["V2"], binary=self.approved, registration=self.registration,
            observation="f"*64, archives=dict(app="2"*64, media="3"*64),
            members=dict(app=app, media={b["INDEX"]:item(b"secret index")}))
        self.match, self.receipt = self.base/"comparison", self.base/"receipt.json"
        self.seal()

    def package(self, label, version, target="geminilake", minimum="7.2-72806", machine=62):
        self.f.payload(machine)
        parent = self.base/label
        binary = self.base/(label+".bin")
        binary.write_bytes(self.f.program)
        binary.chmod(0o755)
        spk = job["spk"]
        record = job["stage"].prepare(argparse.Namespace(binary=binary,
            binary_sha256=sha(self.f.program), icons=self.f.stage, version=version, dsm_arch=target,
            minimum_dsm=minimum, revision=fixture.REV, tree=fixture.TREE, output=parent))
        review = parent/"review.json"
        archive = parent/"release.spk"
        digest = spk.assemble(archive, spk.read_stage(parent/"stage", record))
        return [str(review), sha(review.read_bytes()), str(archive), digest]

    def seal(self):
        raw = job["backup"]["canonical"](self.record)
        self.receipt.write_bytes(raw)
        self.match.write_text("matched-v2 "+sha(raw)+"\n")
        for p in (self.receipt, self.match):
            p.chmod(0o600)
        self.args = ["--prior", *self.old, "--next", *self.new, "--dsm-arch", "geminilake",
                     "--installed-version", "1.9-9", "--dsm-version", "7.2-72806",
                     "--receipt", str(self.receipt), "--receipt-sha256", sha(raw),
                     "--registration-sha256", self.registration, "--comparison", str(self.match),
                     "--output", str(self.out/"Happy-1.10-10-geminilake.spk")]

    def run_cli(self, args, ok=False):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if ok:
                job["main"](args)
            else:
                with self.assertRaises(SystemExit):
                    job["main"](args)
                self.assertEqual(out.getvalue(), "")
        for token in (self.record["observation"], self.registration, sha(b"secret index"), str(self.base)):
            self.assertNotIn(token, out.getvalue()+err.getvalue())
        if ok:
            return json.loads(out.getvalue())

    def repack_hooks(self, source, label, edit):
        spk = job["spk"]
        record = spk.review_input(*source[:2])
        content = spk.read_retained(Path(source[2]), source[3], record["dsmArch"], record)
        for hook in spk.HOOKS:
            name = "scripts/"+hook
            mode, raw = content[name]
            updated = edit(hook, raw)
            content[name] = (mode, updated)
            record["files"][name] = sha(updated)
        # Both new pins cover the changed envelope. Nothing is executed.
        review, archive = self.base/(label+".json"), self.base/(label+".spk")
        review.write_bytes(job["stage"].encode(record))
        return [str(review), sha(review.read_bytes()), str(archive), spk.assemble(archive, content)]

    def test_handoff_rejects_mismatched_generated_callbacks_even_if_repinned(self):
        def mixed(hook, raw):
            return b"#!/bin/sh\nexit 73\n" if hook == "preupgrade" else raw

        def wrong_build(hook, raw):
            return raw.replace(b' 1.10-10 "$@"', b' 1.9-9 "$@"', 1)

        def wrong_product(hook, raw):
            return raw.replace(self.approved.encode(), b"0"*64, 1) if hook == "postuninst" else raw

        def mixed_version(hook, raw):
            return raw.replace(b' 1.9-9 "$@"', b' "$@"', 1) if hook == "preuninst" else raw

        for i, (source, edit) in enumerate(((self.new, wrong_build), (self.old, wrong_product),
                                             (self.new, mixed), (self.old, mixed_version))):
            with self.subTest(case=edit.__name__):
                package = self.repack_hooks(source, "changed"+str(i), edit)
                self.assertNotEqual(package[3], source[3])
                command = self.args.copy()
                start = 1 if source is self.old else 6
                command[start:start+4] = package
                self.run_cli(command)
                self.assertEqual(list(self.out.iterdir()), [])

    def test_handoff_keeps_versionless_and_independently_reviewed_manual_hooks(self):
        self.old = self.repack_hooks(self.old, "legacy",
                                     lambda hook, raw: raw.replace(b' 1.9-9 "$@"', b' "$@"', 1))
        self.new = self.repack_hooks(self.new, "manual", lambda hook, raw: b"#!/bin/sh\nexit 73\n")
        self.seal()
        result = self.run_cli(self.args, True)
        self.assertEqual(result["archiveSHA256"], self.new[3])
        self.assertEqual(Path(self.args[-1]).read_bytes(), Path(self.new[2]).read_bytes())
        self.assertFalse(result["installationAuthorized"])
        self.assertFalse(result["compatibilityVerified"])

    def retention(self):
        vault = self.base/"vault"
        vault.mkdir(mode=0o700)
        saved = vault/"retained"
        return saved, self.args+["--retain-prior", str(saved)]

    def test_retained_inputs_rebuild_original_without_source_or_data(self):
        saved, args = self.retention()
        original = Path(self.old[2]).read_bytes()
        review = Path(self.old[0]).read_bytes()
        result = self.run_cli(args, True)
        self.assertFalse(result["installationAuthorized"])
        self.assertEqual(Path(self.args[-1]).read_bytes(), Path(self.new[2]).read_bytes())
        self.assertEqual({p.name for p in saved.iterdir()}, {"prior.spk", "review.json"})
        self.assertEqual(saved.stat().st_mode & 0o7777, 0o700)
        for path, data in ((saved/"prior.spk", original), (saved/"review.json", review)):
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(path.stat().st_mode & 0o7777, 0o600)
            self.assertEqual(path.stat().st_nlink, 1)
        Path(self.old[2]).rename(self.base/"hold-original")
        Path(self.old[0]).rename(self.base/"hold-review")
        recovered = self.out/"recreated.spk"
        cli = ["build-spk.py", "--retained-spk", str(saved/"prior.spk"),
               "--retained-sha256", self.old[3], "--retained-dsm-arch", "geminilake",
               "--review", str(saved/"review.json"), "--review-sha256", self.old[1],
               "--output", str(recovered)]
        with patch("sys.argv", cli), contextlib.redirect_stdout(io.StringIO()):
            job["spk"].main()
        self.assertEqual(recovered.read_bytes(), original)

    def test_retention_refuses_bad_input_and_competing_directory(self):
        saved, args = self.retention()
        for index in (2, 4, 7, 9):
            changed = args.copy()
            changed[index] = "0"*64
            self.run_cli(changed)
            self.assertFalse(saved.exists())
        self.run_cli(args+["--retain-prior", str(saved)])
        self.run_cli(self.args+["--retain-prior", str(self.out/"old")])
        self.assertFalse(saved.exists())
        publish = job["stage"].publish
        def occupied(source, target):
            target.mkdir()
            (target/"mine").write_bytes(b"keep")
            publish(source, target)
        with patch.object(job["stage"], "publish", side_effect=occupied):
            self.run_cli(args)
        self.assertEqual((saved/"mine").read_bytes(), b"keep")
        self.assertEqual(list(self.out.iterdir()), [])

    def test_retention_rechecks_old_review_and_both_files_after_publication(self):
        saved, args = self.retention()
        publish = job["stage"].publish
        def change(source, target):
            publish(source, target)
            member = target/"review.json"
            original = member.rename(self.base/"held-review")
            member.write_bytes(original.read_bytes())
            member.chmod(0o600)
        with patch.object(job["stage"], "publish", side_effect=change):
            self.run_cli(args)
        self.assertEqual((saved/"prior.spk").read_bytes(), Path(self.old[2]).read_bytes())
        self.assertFalse((saved/"review.json").samefile(self.base/"held-review"))
        self.assertEqual(list(self.out.iterdir()), [])

    def test_retention_failed_move_keeps_old_slot_and_replacement(self):
        saved, args = self.retention()
        vault = saved.parent
        held = self.base/"interrupted"
        replacement = []
        def fail(source, target):
            # The immediate vault child was exchanged before the error
            # reached the caller. Never recursively remove either name.
            slot = vault/source.relative_to(vault).parts[0]
            slot.rename(held)
            slot.mkdir(mode=0o700)
            (slot/"mine").write_bytes(b"mine")
            replacement.append(slot)
            raise OSError("lost publication")
        with patch.object(job["stage"], "publish", side_effect=fail):
            self.run_cli(args)
        self.assertFalse(saved.exists())
        self.assertEqual(len(replacement), 1)
        self.assertEqual((replacement[0]/"mine").read_bytes(), b"mine")
        for name, index in (("prior.spk", 2), ("review.json", 0)):
            self.assertEqual((held/name).read_bytes(), Path(self.old[index]).read_bytes())
        self.assertEqual(list(self.out.iterdir()), [])

    def test_retention_rejects_swapped_staging_before_old_review(self):
        saved, args = self.retention()
        spk = job["spk"]
        assemble = spk.assemble
        held = self.base/"original"
        def swapped(output, *values, **kwargs):
            digest = assemble(output, *values, **kwargs)
            if output.name == "prior.spk":
                output.parent.rename(held)
                output.parent.mkdir(mode=0o700)
                output.write_bytes((held/"prior.spk").read_bytes())
                output.chmod(0o600)
            return digest
        with patch.object(spk, "assemble", side_effect=swapped):
            self.run_cli(args)
        self.assertFalse(saved.exists())
        self.assertEqual((held/"prior.spk").read_bytes(), Path(self.old[2]).read_bytes())
        slot, = saved.parent.iterdir()
        self.assertEqual({p.name for p in slot.iterdir()}, {"prior.spk"})
        self.assertEqual(list(self.out.iterdir()), [])

    def test_retention_ack_lost_can_reconstruct_without_original(self):
        saved, args = self.retention()
        publish = job["stage"].publish
        def lost(source, target):
            publish(source, target)
            raise OSError("ack missing")
        with patch.object(job["stage"], "publish", side_effect=lost):
            self.run_cli(args)
        original = Path(self.old[2]).read_bytes()
        Path(self.old[0]).rename(self.base/"old-approved-review")
        Path(self.old[2]).rename(self.base/"old-approved-package")
        self.assertEqual(list(self.out.iterdir()), [])
        recovered = self.out/"recreated.spk"
        command = ["build-spk.py", "--retained-spk", str(saved/"prior.spk"),
                   "--retained-sha256", self.old[3], "--retained-dsm-arch", "geminilake",
                   "--review", str(saved/"review.json"), "--review-sha256", self.old[1],
                   "--output", str(recovered)]
        with patch("sys.argv", command), contextlib.redirect_stdout(io.StringIO()):
            job["spk"].main()
        self.assertEqual(recovered.read_bytes(), original)

    def check_retention_writer_failure(self, old):
        saved, args = self.retention()
        spk = job["spk"]
        publish = spk.publish_spk
        displaced = self.base/"displaced"
        mine = []
        def interrupt(candidate, target):
            if (target.name == "prior.spk" if old else target == Path(self.args[-1])):
                # Swap the disposable name, not the containing vault or
                # transfer directory. A failure must leave both untouched.
                slot = candidate if candidate.parent == target.parent else candidate.parent
                slot.rename(displaced)
                slot.mkdir(mode=0o700)
                other = slot/"mine"
                other.write_bytes(b"unrelated")
                mine.append(other)
                raise OSError("lost publication")
            publish(candidate, target)
        with patch.object(spk, "publish_spk", side_effect=interrupt):
            self.run_cli(args)
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0].read_bytes(), b"unrelated")
        held = displaced if displaced.is_file() else displaced/"candidate"
        self.assertEqual(held.read_bytes(), Path((self.old if old else self.new)[2]).read_bytes())
        self.assertEqual(held.stat().st_mode & 0o7777, 0o600)
        self.assertEqual(saved.exists(), not old)
        self.assertFalse(Path(self.args[-1]).exists())

    def test_retention_prior_writer_preserves_displaced_names(self):
        self.check_retention_writer_failure(True)

    def test_retention_forward_writer_preserves_displaced_names(self):
        self.check_retention_writer_failure(False)

    def test_retention_rejects_nonprivate_forward_parent_before_staging(self):
        saved, args = self.retention()
        self.out.chmod(0o755)
        self.run_cli(args)
        self.assertFalse(saved.exists())
        self.assertEqual(list(saved.parent.iterdir()), [])
        self.assertEqual(list(self.out.iterdir()), [])

    def test_retention_no_unpublished_next_directory(self):
        saved, args = self.retention()
        spk = job["spk"]
        publish = spk.publish_spk
        seen = []
        def observe(candidate, target):
            seen.append(target.name)
            publish(candidate, target)
        with patch.object(spk, "publish_spk", side_effect=observe):
            self.run_cli(args, True)
        self.assertEqual(seen, ["prior.spk", Path(self.args[-1]).name])
        self.assertEqual((saved/"prior.spk").read_bytes(), Path(self.old[2]).read_bytes())
        self.assertEqual(list(self.out.iterdir()), [Path(self.args[-1])])

    def test_retention_rejects_noncanonical_next_before_prior_commit(self):
        saved, args = self.retention()
        raw = Path(self.new[2]).read_bytes()+bytes(512)
        Path(self.new[2]).write_bytes(raw)
        args[9] = sha(raw)
        self.run_cli(args)
        self.assertFalse(saved.exists())
        self.assertEqual(list(self.out.iterdir()), [])

    def test_retained_tool_is_only_the_approved_old_copy(self):
        # This is the owned, test-instrumented journal reader, not a
        # downloaded program. Only its bytes are shared across the two
        # fixtures. Neither the synthetic ELF nor any hook is executed.
        import test_backup_pair
        pair = test_backup_pair.Pair()
        pair.setUp()
        self.addCleanup(pair.doCleanups)
        pair.journal_fixture()
        ticket = pair.journal_call()
        pair.journal_call(ticket)
        trusted = pair.offline.read_bytes()
        self.assertNotEqual(trusted, (HERE/"backup-pair.py").read_bytes())
        spk = job["spk"]
        original = spk.regular_at
        def fixture_tool(name, *args, **kwargs):
            if name == HERE/"backup-pair.py":
                return trusted
            return original(name, *args, **kwargs)
        with patch.object(spk, "regular_at", side_effect=fixture_tool):
            self.old = self.package("controlled-old", "1.9-9")
        self.seal()
        saved, args = self.retention()
        # New release and the checkout cannot substitute their own copy.
        option = "--retain-backup-tool-sha256"
        self.run_cli(args+[option, sha((HERE/"backup-pair.py").read_bytes())])
        self.assertFalse(saved.exists())
        result = self.run_cli(args+[option, sha(trusted)], True)
        self.assertFalse(result["installationAuthorized"])
        tool = saved/"backup-pair.py"
        self.assertEqual({p.name for p in saved.iterdir()}, {"backup-pair.py", "prior.spk", "review.json"})
        self.assertEqual(tool.stat().st_mode & 0o7777, 0o644)
        self.assertEqual(tool.stat().st_nlink, 1)
        self.assertEqual(tool.read_bytes(), trusted)
        pair.offline = tool
        pair.inspect_journal(ticket, "both-renamed")
        # Return only the disposable inactive fixtures under existing consent.
        pair.return_inactive(ticket)
        pair.inspect_journal(ticket, "both-staged")
        self.assertEqual(tool.read_bytes(), trusted)

    def test_retained_tool_requires_old_approval_and_generated_hooks(self):
        saved, args = self.retention()
        option = ["--retain-backup-tool-sha256", sha((HERE/"backup-pair.py").read_bytes())]
        for command in (self.args+option, args+option+option, args+[option[0], "0"*64]):
            self.run_cli(command)
            self.assertFalse(saved.exists())
        args[1:5] = self.repack_hooks(self.old, "manual-old", lambda hook, raw: b"#!/bin/sh\nexit 73\n")
        self.run_cli(args+option)
        self.assertFalse(saved.exists())
        self.assertEqual(list(self.out.iterdir()), [])

    def test_retention_missing_original_tool_never_substitutes_current_source(self):
        import tarfile
        original = job["stage"].payload
        def without_tool(product, review, code, backup, *, stage_readback):
            self.assertIs(stage_readback, False)
            old = io.BytesIO(original(product, review, code, backup, stage_readback=stage_readback))
            new = io.BytesIO()
            with tarfile.open(fileobj=old, mode="r:gz") as source, \
                 tarfile.open(fileobj=new, mode="w:gz", format=tarfile.USTAR_FORMAT) as target:
                for member in source:
                    if member.name != "share/happy/maintenance/backup-pair.py":
                        target.addfile(member, source.extractfile(member))
            return new.getvalue()
        with patch.object(job["stage"], "payload", side_effect=without_tool):
            self.old = self.package("no-tool", "1.9-9")
        self.seal()
        saved, args = self.retention()
        self.run_cli(args+["--retain-backup-tool-sha256", sha((HERE/"backup-pair.py").read_bytes())])
        self.assertFalse(saved.exists())
        self.assertEqual(list(self.out.iterdir()), [])
        self.run_cli(args, True)
        self.assertEqual({p.name for p in saved.iterdir()}, {"review.json", "prior.spk"})

    def test_retained_tool_rejects_same_bytes_new_inode_or_link(self):
        saved, args = self.retention()
        raw = (HERE/"backup-pair.py").read_bytes()
        publish = job["stage"].publish
        for change in ("linked", "replaced"):
            with self.subTest(change=change):
                def swap(source, target):
                    publish(source, target)
                    tool = target/"backup-pair.py"
                    held = self.base/change
                    if change == "linked":
                        held.hardlink_to(tool)
                    else:
                        tool.rename(held)
                        tool.write_bytes(raw)
                        tool.chmod(0o644)
                current = saved.with_name("saved-"+change)
                with patch.object(job["stage"], "publish", side_effect=swap):
                    self.run_cli(args[:-1]+[str(current), "--retain-backup-tool-sha256", sha(raw)])
                self.assertEqual((current/"backup-pair.py").read_bytes(), raw)
                self.assertEqual((self.base/change).read_bytes(), raw)
                self.assertEqual(list(self.out.iterdir()), [])

    def test_retention_survives_forward_publication_failure(self):
        saved, args = self.retention()
        publish = job["spk"].publish_spk
        def fail(source, target):
            if target == Path(self.args[-1]):
                raise OSError("late failure")
            publish(source, target)
        with patch.object(job["spk"], "publish_spk", side_effect=fail):
            self.run_cli(args)
        for name, index in (("prior.spk", 2), ("review.json", 0)):
            self.assertEqual((saved/name).read_bytes(), Path(self.old[index]).read_bytes())
        self.assertFalse(Path(self.args[-1]).exists())

    def test_reported_dsm_micro_version_keeps_original_spk(self):
        self.args[self.args.index("--dsm-version")+1] = "7.2.2-72806"
        originals = {Path(p):Path(p).read_bytes() for p in (self.old[0],self.old[2],self.new[0],self.new[2])}
        result = self.run_cli(self.args, True)
        for path, expected in originals.items():
            self.assertEqual(path.read_bytes(), expected)
        self.assertEqual(result["archiveSHA256"], self.new[-1])
        self.assertEqual(Path(self.args[-1]).read_bytes(), Path(self.new[2]).read_bytes())
        self.assertFalse(result["compatibilityVerified"])
        self.assertFalse(result["installationAuthorized"])

    def test_reported_dsm_update_arm_still_checks_both_package_minima(self):
        self.old = self.package("previous-arm", "1.9-9", "rtd1619b", "7.1-72806", 183)
        self.new = self.package("incoming-arm", "1.10-10", "rtd1619b", "7.2-72805", 183)
        self.record["binary"] = sha(self.f.program)
        self.seal()
        self.args[self.args.index("--dsm-arch")+1] = "rtd1619b"
        self.args[-1] = str(self.out/"Happy-1.10-10-rtd1619b.spk")
        i = self.args.index("--dsm-version")+1
        for value in ("7.2.2-72805 Update 3", "7.1.9-72806 Update 3"):
            self.args[i] = value
            self.run_cli(self.args)
            self.assertFalse(Path(self.args[-1]).exists())
        self.args[i] = "7.2.2-72806 Update 3"
        result = self.run_cli(self.args, True)
        self.assertEqual(result["archiveSHA256"], self.new[-1])
        self.assertFalse(result["liveStateVerified"])

    def test_reported_dsm_version_rejects_unknown_labels_and_overflow(self):
        for value in ("7.2.2-72805 Update 99", "7.2.2-72806 RC", "7.2.2-72806 Update 0",
                      "7.2.2-72806 Update 1x", "7.2.2-72806 Update 2147483648",
                      "7.2.2147483648-72806", "7.2.2-2147483648", "7.2.2.1-72806",
                      "7.2.2-72806\n", "DSM 7.2.2-72806", "8.0.0-80000"):
            with self.subTest(version=value):
                self.args[self.args.index("--dsm-version")+1] = value
                self.run_cli(self.args)
                self.assertFalse(Path(self.args[-1]).exists())

    def test_package_handoff_is_exact_and_not_authority(self):
        result = self.run_cli(self.args, True)
        self.assertEqual(result["status"], "unsigned-handoff-copied")
        self.assertEqual(result["archiveSHA256"], self.new[-1])
        self.assertFalse(result["installationAuthorized"])
        self.assertFalse(result["liveStateVerified"])
        self.assertEqual(result["comparisonSource"], "operator-supplied")
        current = Path(self.args[-1])
        self.assertEqual(current.read_bytes(), Path(self.new[2]).read_bytes())
        self.run_cli(self.args)
        self.assertEqual(sha(current.read_bytes()), self.new[-1])

    def test_arm_handoff_does_not_accept_other_elf_or_trailing_bytes(self):
        self.old = self.package("arm-before","1.9-9","rtd1619b", machine=183)
        self.new = self.package("arm-after","1.10-10","rtd1619b", machine=183)
        self.seal()
        self.args[self.args.index("--dsm-arch")+1] = "rtd1619b"
        self.args[-1] = str(self.out/"Happy-1.10-10-rtd1619b.spk")
        self.run_cli(self.args)
        self.record["binary"] = sha(self.f.program)
        self.seal()
        self.args[self.args.index("--dsm-arch")+1] = "rtd1619b"
        self.args[-1] = str(self.out/"Happy-1.10-10-rtd1619b.spk")
        for package, i in ((self.old, 4), (self.new, 9)):
            path = Path(package[2])
            original = path.read_bytes()
            path.write_bytes(original+b"noncanonical")
            changed = self.args.copy()
            changed[i] = sha(path.read_bytes())
            self.run_cli(changed)
            path.write_bytes(original)
            self.assertEqual(list(self.out.iterdir()), [])
        self.run_cli(self.args, True)
        self.assertEqual(sha(Path(self.args[-1]).read_bytes()), self.new[-1])

    def test_reject_other_pins_version_and_comparison(self):
        for i in (2,4,7,9,self.args.index("--receipt-sha256")+1,self.args.index("--registration-sha256")+1):
            args = self.args.copy()
            args[i] = "e"*64
            self.run_cli(args)
        for flag, value in (("--installed-version","1.8-8"),("--dsm-arch","x86_64"),("--dsm-version","7.2-72805")):
            args = self.args.copy()
            args[args.index(flag)+1] = value
            self.run_cli(args)
        self.run_cli(self.args+["--dsm-arch","geminilake"])
        self.match.write_text("cold-verified-v2 "+sha(self.receipt.read_bytes())+"\n")
        self.run_cli(self.args)
        self.match.write_text("matched-v2 "+"e"*64+"\n")
        self.run_cli(self.args)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_reject_regression_and_different_platform_and_changed_artifact(self):
        for i, fields in enumerate((("1.8-11",), ("1.10-9",), ("1.10-10","x86_64"),
                                    ("1.10-10","geminilake","7.3-75000"))):
            self.new = self.package("other"+str(i), *fields)
            self.seal()
            self.args[-1] = str(self.out/("Happy-"+fields[0]+"-geminilake.spk"))
            self.run_cli(self.args)
        self.new = self.package("spliced","1.10-10")
        self.seal()
        Path(self.new[2]).write_bytes(Path(self.old[2]).read_bytes())
        self.run_cli(self.args)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_reject_unrelated_receipt_even_if_operator_repins(self):
        self.record["binary"] = "e"*64
        self.seal()
        self.run_cli(self.args)
        self.record["binary"] = self.approved
        self.record["members"]["app"]["state.json"]["mode"] = 0o644
        self.seal()
        self.run_cli(self.args)
        self.assertEqual(list(self.out.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
