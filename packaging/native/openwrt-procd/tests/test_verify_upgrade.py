from contextlib import contextmanager
import gzip
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_stage import executable, stage


def digest(data):
    return hashlib.sha256(data).hexdigest()


class UpgradeVerification(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "upgrade.tar.gz"
        self.installed = self.root / "installed"
        self.candidate = self.root / "candidate"
        self.init = self.root / "happy.init"
        self.reader = self.root / "reader.uc"
        self.reader.write_bytes(stage.UCI_HELPER_SOURCE.read_bytes())
        self.installed.write_bytes(executable(62))
        self.candidate.write_bytes(executable(62) + b"new")
        self.init.write_bytes((stage.ROOT / "files" / "happy.init").read_bytes())
        stage.build(self.candidate, digest(self.candidate.read_bytes()), "linux-amd64",
                    self.archive, upgrade_from=digest(self.installed.read_bytes()))
        self.approved = digest(self.archive.read_bytes())

    def verify(self, *, approved=None, target="linux-amd64"):
        return stage.verify_upgrade(self.archive, self.approved if approved is None else approved,
                                    target, self.installed, self.init, self.reader)

    def test_matches_installed_binary_and_procd_without_mutating_inputs(self):
        expected = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()}
        receipt = self.verify()
        self.assertEqual(receipt["replacementBinarySha256"], digest(self.candidate.read_bytes()))
        self.assertEqual(receipt["installedBinarySha256"], digest(self.installed.read_bytes()))
        self.assertEqual(receipt["archiveSha256"], self.approved)
        self.assertEqual(receipt["installedSplitReaderSha256"], digest(self.reader.read_bytes()))
        self.assertEqual(receipt["target"], "linux-amd64")
        self.assertEqual(receipt["deviceQualification"], "not-run")
        self.assertEqual(expected, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()})

    def test_rejects_unapproved_archive_or_wrong_target(self):
        for options in ({"approved": "b" * 64}, {"approved": "B" * 64}, {"target": "linux-arm64"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.verify(**options)

    def test_rejects_wrong_installed_version_or_init(self):
        self.installed.write_bytes(executable(62) + b"unknown")
        with self.assertRaisesRegex(ValueError, "installed binary"):
            self.verify()
        self.installed.write_bytes(executable(62))
        self.init.write_bytes(b"# modified local init")
        with self.assertRaisesRegex(ValueError, "init script"):
            self.verify()


    def test_upgrade_refuses_missing_changed_and_alias_split_reader(self):
        self.reader.unlink()
        with self.assertRaises(OSError):
            self.verify()
        self.reader.write_bytes(b"wrong helper")
        with self.assertRaisesRegex(ValueError, "split reader"):
            self.verify()
        self.reader.unlink()
        self.reader.symlink_to(stage.UCI_HELPER_SOURCE)
        with self.assertRaises(OSError):
            self.verify()

    def test_reader_bounds_allocation_by_regular_file_size(self):
        original_open = os.fdopen
        expected = self.installed.read_bytes()

        @contextmanager
        def wrap(fd, mode):
            with original_open(fd, mode) as stream:
                instrumented = mock.Mock(wraps=stream)
                yield instrumented
                instrumented.read.assert_called_once_with(len(expected) + 1)

        with mock.patch.object(stage.os, "fdopen", side_effect=wrap):
            self.assertEqual(stage.read_input(self.installed, stage.MAX_BINARY), expected)

    def test_reader_rejects_same_size_rewrite_with_restored_mtime(self):
        original_open = os.fdopen

        @contextmanager
        def wrap(fd, mode):
            with original_open(fd, mode) as stream:
                instrumented = mock.Mock(wraps=stream)

                def read_and_rewrite(size):
                    content = stream.read(size)
                    before = os.fstat(fd)
                    self.installed.write_bytes(b"x" * before.st_size)
                    os.utime(self.installed, ns=(before.st_atime_ns, before.st_mtime_ns))
                    after = os.fstat(fd)
                    self.assertEqual((after.st_size, after.st_mtime_ns),
                                     (before.st_size, before.st_mtime_ns))
                    self.assertNotEqual(after.st_ctime_ns, before.st_ctime_ns)
                    return content

                instrumented.read.side_effect = read_and_rewrite
                yield instrumented

        with mock.patch.object(stage.os, "fdopen", side_effect=wrap):
            with self.assertRaisesRegex(ValueError, "input changed during read"):
                stage.read_input(self.installed, stage.MAX_BINARY)

    def test_rejects_symlink_even_if_bytes_match(self):
        original = self.init.with_suffix(".original")
        self.init.rename(original)
        self.init.symlink_to(original)
        with self.assertRaises(OSError):
            self.verify()

    def test_verifier_refuses_replaced_input_even_if_the_bytes_match(self):
        original = stage.require_split_reader_pin
        for path in (self.archive, self.installed, self.init, self.reader):
            with self.subTest(path=path):
                replacement = path.with_suffix(".replacement")
                replacement.write_bytes(path.read_bytes())

                def replace_after_last_read(*args):
                    original(*args)
                    replacement.replace(path)

                with mock.patch.object(stage, "require_split_reader_pin", side_effect=replace_after_last_read):
                    with self.assertRaisesRegex(ValueError, "upgrade input changed"):
                        self.verify()
                self.assertFalse(replacement.exists())
                self.assertEqual(self.verify()["deviceQualification"], "not-run")

    def test_rejects_first_install_archive_even_if_approved(self):
        self.archive.unlink()
        stage.build(self.candidate, digest(self.candidate.read_bytes()), "linux-amd64", self.archive)
        with self.assertRaises(ValueError):
            self.verify(approved=digest(self.archive.read_bytes()))

    def test_rejects_structurally_invalid_archive_even_if_approved(self):
        original = gzip.decompress(self.archive.read_bytes())
        manifest = original.index(b'"deviceQualification"')
        for body in (
            original.replace(b"payload/happy", b"../unsafe.bin", 1),
            original[:manifest] + b"!" + original[manifest + 1:],
            original[:1024],
            original + b"\x00",
        ):
            with self.subTest(bytes=len(body)):
                self.archive.write_bytes(gzip.compress(body))
                with self.assertRaises(ValueError):
                    self.verify(approved=digest(self.archive.read_bytes()))

    def test_requires_one_complete_gzip_stream_with_no_padding(self):
        original = self.archive.read_bytes()
        body = gzip.decompress(original)
        with self.subTest(limit="inflated"), mock.patch.object(stage, "MAX_ARCHIVE", len(body)-1), \
                self.assertRaises(ValueError):
            self.verify()
        for packed in (original + gzip.compress(b""), original + b"\0",
                       gzip.compress(body[:512]) + gzip.compress(body[512:])):
            self.archive.write_bytes(packed)
            with self.subTest(length=len(packed)), self.assertRaises(ValueError):
                self.verify(approved=digest(packed))

    def test_cli_refuses_duplicate_or_abbreviated_verification_inputs(self):
        import contextlib
        import io
        flags = ["--archive", str(self.archive), "--archive-sha256", self.approved,
                 "--target", "linux-amd64", "--installed-binary", str(self.installed),
                 "--installed-init", str(self.init), "--installed-split-reader", str(self.reader)]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            stage.verify_main(flags)
        self.assertIn(self.approved, output.getvalue())
        for extra in (["--target", "linux-arm64"], ["--archive-sha256", "a"*64],
                      ["--installed-init", "another"], ["--tar", "linux-amd64"]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as refusal:
                    stage.verify_main(extra + flags)
                self.assertEqual(refusal.exception.code, 2)

    def prepare(self, *, target="linux-amd64", approved=None, replacement=None, output=None, extra=()):
        import contextlib
        import io
        import sys
        argv = ["stage-openwrt.py", "--prepare-upgrade", "--target", target,
                "--archive", str(self.archive), "--archive-sha256", approved or self.approved,
                "--installed-binary", str(self.installed), "--installed-init", str(self.init),
                "--installed-split-reader", str(self.reader),
                "--replacement-sha256", replacement or digest(self.candidate.read_bytes()),
                "--output", str(output or self.root/"ready"), *extra]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()) as result:
            stage.main()
        return result.getvalue()

    def test_prepare_exact_non_executable_payload_once_for_each_architecture(self):
        for target, machine in stage.MACHINES.items():
            with self.subTest(target=target):
                self.installed.write_bytes(executable(machine))
                contents = executable(machine) + b"new"
                self.candidate.write_bytes(contents)
                self.archive = self.root / (target + ".tar.gz")
                stage.build(self.candidate, digest(contents), target, self.archive,
                            upgrade_from=digest(self.installed.read_bytes()))
                before = self.archive.read_bytes()
                out = self.root / target
                with mock.patch.object(stage, "read_input", wraps=stage.read_input) as reads:
                    receipt = self.prepare(target=target, approved=digest(before), output=out)
                self.assertEqual(sum(c.args[0] == self.archive for c in reads.call_args_list), 1)
                self.assertIn(digest(contents), receipt)
                self.assertEqual({p.relative_to(out).as_posix() for p in out.rglob("*")},
                                 {"payload", "payload/happy"})
                payload = out / "payload/happy"
                self.assertEqual(payload.read_bytes(), contents)
                self.assertEqual([p.stat().st_mode & 0o7777 for p in (out, out/"payload", payload)],
                                 [0o700, 0o700, 0o600])
                self.assertEqual(self.archive.read_bytes(), before)

    def check_state(self, **overrides):
        import contextlib
        import io
        import json
        import sys
        values = dict(target="linux-amd64", archive=self.archive, archive_sha256=self.approved,
                      prepared=self.root/"ready", previous_sha256=digest(executable(62)),
                      replacement_sha256=digest(executable(62) + b"new"), installed_binary=self.installed,
                      installed_init=self.init, installed_split_reader=self.reader,
                      installed_uci=self.uci, previous_uci_sha256=self.config_pin)
        values.update(overrides)
        argv = ["stage-openwrt.py", "--check-upgrade-state"]
        for key, value in values.items():
            argv.extend(["--" + key.replace("_", "-"), str(value)])
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()) as result:
            stage.main()
        return json.loads(result.getvalue())

    def retained_pair(self):
        self.uci = self.root / "copied-uci"
        self.uci.write_bytes((stage.ROOT / "files" / "happy.config").read_bytes())
        self.config_pin = digest(self.uci.read_bytes())
        self.prepare(extra=["--retain-previous-sha256", digest(self.installed.read_bytes())])

    def test_read_only_upgrade_state_before_and_after_replacement(self):
        self.retained_pair()
        for generation, raw in (("previous", executable(62)), ("replacement", executable(62) + b"new")):
            self.installed.write_bytes(raw)
            before = {p: stage.input_stamp(p.lstat()) for p in [self.uci, *self.root.rglob("*")]}
            result = self.check_state()
            self.assertEqual(result["observedProgram"], generation)
            self.assertEqual(result["installedBinarySha256"], digest(raw))
            self.assertEqual(result["previousBinarySha256"], digest(executable(62)))
            self.assertEqual(result["installedUciSha256"], self.config_pin)
            self.assertEqual(result["deviceQualification"], "not-run")
            self.assertEqual(before, {p: stage.input_stamp(p.lstat()) for p in [self.uci, *self.root.rglob("*")]})

    def test_upgrade_state_needs_complete_independent_inputs(self):
        self.retained_pair()
        out = self.root/"ready"
        for overrides in (dict(previous_sha256=digest(executable(62) + b"new")),
                          dict(replacement_sha256="a"*64), dict(archive_sha256="0"*64),
                          dict(previous_uci_sha256=digest(self.uci.read_bytes() + b"\n")),
                          dict(target="linux-arm64"),
                          dict(installed_binary=out/"previous"/"happy"),
                          dict(installed_binary=out/"payload"/"happy")):
            with self.subTest(overrides=overrides), self.assertRaises(SystemExit) as err:
                self.check_state(**overrides)
            self.assertEqual(err.exception.code, 1)
        self.installed.write_bytes(executable(62) + b"other")
        with self.assertRaises(SystemExit):
            self.check_state()
        self.installed.write_bytes(executable(62))
        for name in ("payload", "previous"):
            path = out/name/"happy"
            old = path.read_bytes()
            path.write_bytes(old + b"other")
            with self.assertRaises(SystemExit):
                self.check_state()
            path.write_bytes(old)
        (out/"previous").chmod(0o755)
        with self.assertRaises(SystemExit):
            self.check_state()

    def test_upgrade_state_rechecks_evidence_after_final_read(self):
        self.retained_pair()
        read = stage.read_input
        def changed(path, *args, **kwargs):
            data = read(path, *args, **kwargs)
            if path == self.uci:
                item = self.root/"ready"/"previous"/"happy"
                item.rename(item.with_name("saved"))
                item.symlink_to("saved")
            return data
        with mock.patch.object(stage, "read_input", changed), self.assertRaises(SystemExit) as err:
            self.check_state()
        self.assertEqual(err.exception.code, 1)

    def test_optional_previous_is_the_same_verified_copy_for_both_targets(self):
        import json
        for target, machine in stage.MACHINES.items():
            old = executable(machine)
            new = old + b"next"
            self.installed.write_bytes(old)
            self.candidate.write_bytes(new)
            self.archive = self.root / (target + ".tar.gz")
            stage.build(self.candidate, digest(new), target, self.archive, upgrade_from=digest(old))
            out = self.root / target
            with self.subTest(target=target), mock.patch.object(stage, "read_input", wraps=stage.read_input) as reads:
                receipt = json.loads(self.prepare(target=target, approved=digest(self.archive.read_bytes()),
                                                  output=out, extra=["--retain-previous-sha256", digest(old)]))
                self.assertEqual(sum(c.args[0] == self.installed for c in reads.call_args_list), 1)
                self.assertEqual(receipt["retainedPreviousSha256"], digest(old))
                self.assertEqual(set(out.iterdir()), {out / "payload", out / "previous"})
                for name, raw in (("payload", new), ("previous", old)):
                    folder = out / name
                    item = folder / "happy"
                    self.assertEqual(list(folder.iterdir()), [item])
                    self.assertEqual(item.read_bytes(), raw)
                    self.assertEqual(folder.stat().st_mode & 0o7777, 0o700)
                    self.assertEqual(item.stat().st_mode & 0o7777, 0o600)
                    self.assertFalse(item.samefile(self.installed))
                self.assertEqual(self.installed.read_bytes(), old)

    def test_optional_previous_must_be_independently_approved(self):
        flag = "--retain-previous-sha256"
        pin = digest(self.installed.read_bytes())
        for extra, rc in (([flag, ""], 1), ([flag, digest(self.candidate.read_bytes())], 1),
                          ([flag, pin, flag+"="+pin], 2)):
            with self.subTest(extra=extra), mock.patch.object(stage.os, "write") as writer, self.assertRaises(SystemExit) as refused:
                self.prepare(extra=extra)
            self.assertEqual(refused.exception.code, rc)
            writer.assert_not_called()
            self.assertFalse((self.root / "ready").exists())

    def test_previous_failure_never_publishes_a_partial_pair(self):
        old = self.installed.read_bytes()
        write = os.write
        for event in ("short", "changed", "source", "race"):
            out = self.root / event

            def change(fd, raw):
                if raw == old:
                    if event == "short":
                        return write(fd, raw[:-1])
                    if event == "changed":
                        return write(fd, b"x" * len(raw))
                    if event == "source":
                        newer = self.root / "different"
                        newer.write_bytes(old)
                        newer.replace(self.installed)
                    if event == "race":
                        out.mkdir(mode=0o700)
                        self.existing = out.stat()
                return write(fd, raw)

            with self.subTest(event=event), mock.patch.object(stage.os, "write", side_effect=change) as calls:
                with self.assertRaises(SystemExit):
                    self.prepare(output=out, extra=["--retain-previous-sha256", digest(old)])
                self.assertEqual(calls.call_count, 2)
                if event == "race":
                    self.assertTrue(os.path.samestat(self.existing, out.stat()))
                    self.assertEqual(list(out.iterdir()), [])
                else:
                    self.assertFalse(out.exists())

    def test_prepare_refuses_wrong_pins_target_duplicate_and_unapproved_layout(self):
        for options in (dict(approved="a"*64), dict(replacement="b"*64), dict(target="linux-arm64"),
                        dict(extra=["--replacement-sha256", "a"*64]), dict(extra=["--out", "alias"])):
            with self.subTest(options=options), self.assertRaises(SystemExit):
                self.prepare(**options)
            self.assertFalse((self.root/"ready").exists())
        packed = self.archive.read_bytes()
        body = gzip.decompress(packed)
        poisoned = stage.archive_member("../unsafe.bin", 0o755, self.candidate.stat().st_size).tobuf()
        for altered in (packed + b"\0", packed + gzip.compress(b""),
                        gzip.compress(poisoned + body[512:])):
            self.archive.write_bytes(altered)
            with self.assertRaises(SystemExit):
                self.prepare(approved=digest(altered))
            self.assertFalse((self.root/"ready").exists())
            self.assertFalse((self.root/"unsafe.bin").exists())

    def test_prepare_refuses_linked_or_public_parent_and_racing_empty_output(self):
        out = self.root / "ready"
        out.symlink_to(self.root/"absent")
        with self.assertRaises(SystemExit):
            self.prepare()
        self.assertTrue(out.is_symlink())
        out.unlink()
        alias = self.root / "link"
        alias.symlink_to(self.root)
        with self.assertRaises(SystemExit):
            self.prepare(output=alias/"ready")
        public = self.root / "public"
        public.mkdir()
        public.chmod(0o755)
        with self.assertRaises(SystemExit):
            self.prepare(output=public/"ready")
        sync = os.fsync

        def race(fd):
            sync(fd)
            if not out.exists():
                out.mkdir(mode=0o700)
                self.racing = out.stat()

        with mock.patch.object(stage.os, "fsync", side_effect=race), self.assertRaises(SystemExit):
            self.prepare()
        self.assertTrue(os.path.samestat(self.racing, out.stat()))
        self.assertEqual(list(out.iterdir()), [])

    def test_prepare_short_write_and_changed_inputs_or_file_never_publish(self):
        write = os.write
        sync = os.fsync
        for failure in ("short", "archive", "installed", "init", "reader", "staged", "mode"):
            with self.subTest(failure=failure):
                def short(fd, raw):
                    return write(fd, raw[:-1] if failure == "short" else raw)

                def change(fd):
                    sync(fd)
                    if failure != "short" and os.path.isfile(f"/proc/self/fd/{fd}"):
                        if failure == "staged":
                            Path(f"/proc/self/fd/{fd}").write_bytes(b"x" * self.candidate.stat().st_size)
                        elif failure == "mode":
                            os.fchmod(fd, 0o700)
                        else:
                            old = getattr(self, failure)
                            replacement = self.root / "copy"
                            replacement.write_bytes(old.read_bytes())
                            replacement.replace(old)

                with mock.patch.object(stage.os, "write", side_effect=short) as writes, \
                        mock.patch.object(stage.os, "fsync", side_effect=change), self.assertRaises(SystemExit):
                    self.prepare()
                writes.assert_called_once()
                self.assertFalse((self.root/"ready").exists())

    def test_manual_upgrade_rejects_ambiguous_staging_flags_before_build(self):
        import contextlib
        import io
        import sys
        flags = ["stage-openwrt.py", "--binary", str(self.candidate),
                 "--sha256", digest(self.candidate.read_bytes()), "--target", "linux-amd64",
                 "--output", str(self.root/"different"), "--upgrade-from", digest(self.installed.read_bytes())]
        for extra in (["--upgrade-from", "a"*64], ["--target", "linux-arm64"], ["--out", "other"]):
            with self.subTest(extra=extra), mock.patch.object(sys, "argv", flags + extra), \
                    mock.patch.object(stage, "build") as build, contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as refusal:
                    stage.main()
                self.assertEqual(refusal.exception.code, 2)
                build.assert_not_called()
