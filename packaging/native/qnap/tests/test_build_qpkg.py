"""Build and inspect a synthetic payload, never run a QPKG or a hook."""
import argparse
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

import test_prepare_qdk_project as fixture

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("builder", HERE/"build-qpkg.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class Build(unittest.TestCase):
    def setUp(self):
        f = fixture.ProjectFixture()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.args = argparse.Namespace(input=f.stage, review=f.review, review_sha256=f.pin(),
                                       qdk_deb=f.root/"qdk.deb", qdk_arch="x86_64",
                                       output=f.root/"Happy.qpkg")
        self.args.qdk_deb.write_bytes(b"not the approved vendor package")

    def test_inner_payload_repack_is_independent_of_build_time(self):
        import json

        f = self.f
        for arch, machine in (("x86_64", 62), ("arm_64", 183)):
            f.elf(machine)
            project = f.root/arch
            result = f.call(f.pin(arch), project=project)
            self.assertEqual(result.returncode, 0, result.stderr)
            roster = json.loads(result.stdout)["files"]
            payloads = []
            for clock in (1700000000, 1800000000):
                target = f.root/f"{arch}-{clock}.tar.gz"
                with patch("time.time", return_value=clock):
                    builder.pack_data(project, roster, arch, target)
                data = target.read_bytes()
                builder.verify_payload(data, roster)
                payloads.append(data)
            with self.subTest(arch=arch):
                self.assertEqual(fixture.digest(payloads[0]), fixture.digest(payloads[1]))
                self.assertEqual(payloads[0][:9], bytes.fromhex("1f8b08000000000002"))

    def test_standalone_data_and_independent_build_pin(self):
        import json
        import subprocess
        import sys

        f = self.f
        for arch, machine in (("x86_64", 62), ("arm_64", 183)):
            f.elf(machine)
            pin = f.pin(arch)
            project = f.root/arch
            proof = json.loads(f.call(pin, project=project).stdout)
            cmd = [sys.executable, "-IBS", HERE/"build-qpkg.py", "--review", f.review,
                   "--review-sha256", pin, "--qdk-arch", arch]
            flat = ["--input", f.stage]
            archived = ["--prepared-project", project, "--project-sha256", proof["projectSHA256"]]

            def run(args, error=None):
                r = subprocess.run(cmd + args, capture_output=True, timeout=10)
                if error is not None:
                    self.assertNotEqual(r.returncode, 0)
                    self.assertFalse(r.stdout)
                    self.assertIn(error, r.stderr)
                else:
                    self.assertEqual(r.returncode, 0, r.stderr)
                    return json.loads(r.stdout)

            name = f"Happy_0.1.2_{arch}.data.tar.gz"
            staged = []
            for role, inputs in (("flat", flat), ("archived", archived)):
                out = f.root/(arch+role)/name
                out.parent.mkdir(mode=0o700)
                flags = inputs+["--output", out, "--stage-data-only"]
                run(flags+["--stage-data-only"], b"supplied more than once")
                run(flags+["--qdk-deb", self.args.qdk_deb], b"not allowed")
                run(flags+["--data-sha256", "1"*64], b"--data-sha256")
                receipt = run(flags)
                self.assertEqual(receipt["status"], "qdk-data-only")
                self.assertEqual(receipt["sha256"], fixture.digest(out.read_bytes()))
                self.assertEqual(out.stat().st_mode & 0o777, 0o600)
                builder.verify_payload(out.read_bytes(), proof["files"])
                staged.append(out.read_bytes())
                run(flags, b"output must be")
            self.assertEqual(*staged)
            build = flat+["--qdk-deb", self.args.qdk_deb, "--output", self.args.output, "--data-sha256"]
            run(build+["0"*64], b"data differs")
            run(build+[fixture.digest(staged[0])], b"not the pinned QDK")
            self.assertFalse(self.args.output.exists())

    def test_private_builds_under_host_umasks(self):
        import json
        import os

        class DataReady(Exception):
            pass

        def inspect(work, project, out, arch):
            data = work/"data.tar.gz"
            self.assertFalse(data.stat().st_mode & 0o022)
            builder.verify_payload(data.read_bytes(), roster)
            raise DataReady

        f = self.f
        for arch, machine in (("x86_64", 62), ("arm_64", 183)):
            f.elf(machine)
            pin = f.pin(arch)
            for mask in (0o022, 0o077, 0o002):
                project = f.root/f"{arch}-{mask}"
                previous = os.umask(mask)
                try:
                    result = f.call(pin, project=project)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    roster = json.loads(result.stdout)["files"]
                    for prepared in (None, project):
                        args = argparse.Namespace(**(vars(self.args) | dict(
                            review_sha256=pin, qdk_arch=arch, prepared_project=prepared,
                            input=None if prepared else f.stage)))
                        with self.subTest(arch=arch, mask=oct(mask), archive=bool(prepared)), \
                                patch.object(builder, "vendor", return_value=b""), \
                                patch.object(builder, "invoke", side_effect=inspect), \
                                self.assertRaises(DataReady):
                            builder.build(args)
                finally:
                    self.assertEqual(os.umask(previous), mask)
        self.assertFalse(self.args.output.exists())

    def test_external_project_group_write_is_still_refused(self):
        f = self.f
        result = f.call(self.args.review_sha256)
        self.assertEqual(result.returncode, 0, result.stderr)
        shared = f.project/"shared"
        shared.chmod(0o775)
        self.args.input = None
        self.args.prepared_project = f.project
        with patch.object(builder, "vendor") as vendor, self.assertRaisesRegex(ValueError, "directory"):
            builder.build(self.args)
        vendor.assert_not_called()
        self.assertEqual(shared.stat().st_mode & 0o777, 0o775)

    def test_target_review_and_tool_pins(self):
        with patch.object(self.args, "qdk_arch", "arm_64"), self.assertRaisesRegex(ValueError, "target"):
            builder.build(self.args)
        with patch.object(self.args, "review_sha256", "a"*64), self.assertRaisesRegex(ValueError, "review"):
            builder.build(self.args)
        with self.assertRaisesRegex(ValueError, "QDK 2.5.4"):
            builder.build(self.args)
        self.assertFalse(self.args.output.exists())

    def test_no_replace_and_no_unapproved_elf(self):
        self.args.output.write_bytes(b"existing")
        with self.assertRaises(ValueError):
            builder.build(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"existing")
        self.args.output = self.f.root/"other.qpkg"
        self.f.elf(183)
        with self.assertRaisesRegex(ValueError, "approved bytes"):
            builder.build(self.args)
        self.assertFalse(self.args.output.exists())

    def test_prepared_project_rejects_changed_or_unknown_members_before_qdk(self):
        f = self.f
        result = f.call(self.args.review_sha256)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.args.input = None
        self.args.prepared_project = f.project
        with patch.object(builder, "vendor") as vendor:
            for name in ("qpkg.cfg","x86_64/share/source.json","shared/Happy.sh","package_routines",
                         "x86_64/bin/happy","shared/share/happy/THIRD_PARTY_NOTICES.md"):
                item = f.project/name
                raw = item.read_bytes()
                item.write_bytes(raw+b"changed")
                with self.subTest(path=name), self.assertRaises(ValueError):
                    builder.build(self.args)
                item.write_bytes(raw)
            for name in ("unexpected", "shared/share/extra", "arm_64"):
                extra = f.project/name
                extra.mkdir()
                with self.subTest(extra=name), self.assertRaises(ValueError):
                    builder.build(self.args)
                extra.rmdir()
            item = f.project/"shared/Happy.sh"
            item.chmod(0o644)
            with self.assertRaises(ValueError):
                builder.build(self.args)
            item.unlink()
            item.symlink_to(f.stage/"Happy.sh")
            with self.assertRaises((ValueError, OSError)):
                builder.build(self.args)
            vendor.assert_not_called()
        self.assertFalse(self.args.output.exists())

    def test_project_swapped_between_member_reads_is_not_rebuilt(self):
        f = self.f
        self.assertEqual(f.call(self.args.review_sha256).returncode, 0)
        self.args.input = None
        self.args.prepared_project = f.project
        read = builder.qdk.read_regular
        saved = f.root/"saved"

        def change(name, directory, limit):
            data = read(name, directory, limit)
            if name == "package_routines":
                f.project.rename(saved)
                f.project.mkdir()
            return data

        with patch.object(builder.qdk, "read_regular", side_effect=change), patch.object(builder, "vendor") as qdk:
            with self.assertRaisesRegex(ValueError, "project changed"):
                builder.build(self.args)
            qdk.assert_not_called()
        self.assertEqual(list(f.project.iterdir()), [])
        self.assertTrue((saved/"package_routines").is_file())
        self.assertFalse(self.args.output.exists())

    def test_single_cli_pins_original_project_before_regeneration(self):
        import json
        import subprocess
        import sys

        f = self.f
        for arch, machine in (("x86_64", 62), ("arm_64", 183)):
            f.elf(machine)
            project = f.root/arch
            pin = f.pin(arch)
            result = f.call(pin, project=project)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            current = report["projectSHA256"]
            legacy = builder.qdk.config_bytes(dict(version="0.1.2", minimumQTS="5.2.0"))
            prior = builder.qdk.project_digest(report["files"] | {"qpkg.cfg":fixture.digest(legacy)})
            self.assertNotEqual(current, prior)
            cmd = [sys.executable, "-IBS", str(HERE/"build-qpkg.py"), "--review", str(f.review),
                   "--review-sha256", pin, "--qdk-arch", arch, "--output", str(self.args.output),
                   "--qdk-deb", str(self.args.qdk_deb)]
            archived = ["--prepared-project", str(project)]
            def refused(options, code, reason):
                proc = subprocess.run(cmd+options, capture_output=True, timeout=15)
                self.assertEqual(proc.returncode, code, proc.stderr)
                self.assertIn(reason, proc.stderr)
                self.assertEqual(proc.stdout, b"")
                self.assertFalse(self.args.output.exists())
                self.assertFalse(list(f.root.glob(".happy-qdk-*")))

            # The inert, unapproved vendor fixture must be the first remaining refusal.
            gate = b"not the pinned QDK"
            swapped = b"reviewed archived QDK project differs"
            flag = "--project-sha256"
            refused(archived, 1, gate)
            refused(archived+[flag, current], 1, gate)
            refused(archived+[flag, prior], 1, swapped)
            refused(archived+[flag, current, flag+"="+current], 2, b"must not be repeated")
            refused(archived+[flag, "bad"], 2, b"--prepared-project")
            refused(["--input", str(f.stage), flag, current], 2, b"--prepared-project")
            (project/"qpkg.cfg").write_bytes(legacy)
            refused(archived+[flag, current], 1, swapped)
            refused(archived+[flag, prior], 1, gate)
            self.assertEqual((project/"qpkg.cfg").read_bytes(), legacy)

    def test_prepared_project_rebuilds_from_pinned_members_only(self):
        f = self.f
        self.assertEqual(f.call(self.args.review_sha256).returncode, 0)
        self.args.input = None
        self.args.prepared_project = f.project
        f.stage.rename(f.root/"offline")
        with self.assertRaisesRegex(ValueError, "QDK 2.5.4"):
            builder.build(self.args)
        self.assertFalse(self.args.output.exists())
        self.assertFalse(list(f.root.glob(".happy-qdk-*")))

    def test_official_rebuild_after_original_flat_input_is_offline(self):
        import json
        import os
        import subprocess
        import sys
        deb = os.environ.get("HAPPY_QDK_TEST_DEB")
        if not deb:
            self.skipTest("set HAPPY_QDK_TEST_DEB to the pinned local QDK 2.5.4 asset")
        for arch, machine in (("x86_64", 62), ("arm_64", 183)):
            f = self.f
            f.elf(machine)
            pin = f.pin(arch)
            if arch == "arm_64":
                f.put("Happy-local-actor.sh", (HERE/"Happy.sh").read_bytes())
                f.put("happy-qnap-owned-start", (f.stage/"happy").read_bytes()+b"actor")
                files = {p.name: fixture.digest(p.read_bytes()) for p in f.stage.iterdir()}
                pin = f.pin(arch, format=builder.qdk.ACTOR_FORMAT, files=files)
            project = f.root/arch
            result = f.call(pin, project=project)
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = json.loads(result.stdout)["files"]
            offline = f.root/"offline"
            f.stage.rename(offline)
            output = f.root/(arch+".qpkg")
            command = [sys.executable, "-IB", str(HERE/"build-qpkg.py"), "--prepared-project", str(project),
                       "--review", str(f.review), "--review-sha256", pin, "--qdk-arch", arch,
                       "--qdk-deb", deb, "--output", str(output)]
            for extra in (["--input",str(offline)], ["--review-sha256","0"*64]):
                refused = subprocess.run(command+extra, capture_output=True, timeout=5)
                self.assertEqual(refused.returncode, 2, refused.stderr)
                self.assertFalse(output.exists())
            built = subprocess.run(command, capture_output=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stderr)
            proof = json.loads(built.stdout)
            self.assertEqual(proof["sha256"], fixture.digest(output.read_bytes()))
            self.assertEqual(proof["qdkArch"], arch)
            self.assertFalse(proof["signed"] or proof["installed"] or proof["runtimeVerified"])
            self.assertEqual({str(p.relative_to(project)):fixture.digest(p.read_bytes())
                              for p in project.rglob("*") if p.is_file()}, expected)
            offline.rename(f.stage)

    def test_official_vendor_both_targets_and_tamper(self):
        import io
        import os
        import tarfile
        deb = os.environ.get("HAPPY_QDK_TEST_DEB")
        if not deb:
            self.skipTest("set HAPPY_QDK_TEST_DEB to the pinned local QDK 2.5.4 asset")
        self.args.qdk_deb = Path(deb)
        for target, machine in (("x86_64", 62), ("arm_64", 183)):
            with self.subTest(target=target):
                self.f.elf(machine)
                self.args.qdk_arch = target
                self.args.output = self.f.root/(target+".qpkg")
                if target == "arm_64":
                    self.f.put("Happy-local-actor.sh", (HERE/"Happy.sh").read_bytes())
                    self.f.put("happy-qnap-owned-start", (self.f.stage/"happy").read_bytes()+b"actor")
                    files = {p.name: fixture.digest(p.read_bytes()) for p in self.f.stage.iterdir()}
                    self.args.review_sha256 = self.f.pin(target, format=builder.qdk.ACTOR_FORMAT, files=files)
                else:
                    self.args.review_sha256 = self.f.pin(target)
                verify = builder.verify
                with patch.object(builder, "verify", wraps=verify) as observed:
                    digest = builder.build(self.args)
                raw, data, guarded, roster, version = observed.call_args.args
                self.assertEqual(self.args.output.read_bytes(), raw)
                self.assertEqual(digest, fixture.digest(raw))
                self.assertEqual(self.args.output.stat().st_mode & 0o777, 0o600)
                self.assertIn(b"happy_qdk_require_fresh_target", guarded)
                if target == "x86_64":
                    self.replay_fresh_status(guarded)
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                    self.assertEqual(archive.extractfile("./bin/happy").read(), (self.f.stage/"happy").read_bytes())
                    self.assertEqual(archive.extractfile("./Happy.sh").read(), self.f.service)
                    if target == "arm_64":
                        self.assertEqual(archive.extractfile("./Happy-local-actor.sh").read(),
                                         (HERE/"Happy.sh").read_bytes())
                        self.assertEqual(archive.extractfile("./bin/happy-qnap-owned-start").read(),
                                         (self.f.stage/"happy-qnap-owned-start").read_bytes())
                with self.assertRaisesRegex(ValueError, "installer"):
                    verify(raw, data, guarded+b"changed", roster, version)
                with self.assertRaisesRegex(ValueError, "payload"):
                    verify(raw, b"x"+data[1:], guarded, roster, version)
                self.assert_target_header(raw, data, guarded, roster, version, target)

    def replay_fresh_status(self, guarded):
        # Replay the exact status functions from the real QDK package.
        # No QDK installer, target device, vendor hook or real registry runs.
        import subprocess

        def function(name):
            prefix = b"\n"+name+b"(){\n" if name != b"happy_qdk_select_fresh_status" else b"\n"+name+b"() {\n"
            self.assertEqual(guarded.count(prefix), 1)
            body = guarded.split(prefix, 1)[1].split(b"\n}\n", 1)[0]
            return prefix+body+b"\n}\n"

        transport = rb"""
QPKG_NAME=Happy
SYS_QPKG_CONF_FIELD_ENABLE=Enable
SYS_QPKG_CONFIG_FILE=/fixture/qpkg.conf
CMD_GETCFG=read_initial
read_initial(){
    [ "$#:$1:$2:$3:$5:$6" = "6:Happy:Enable:-d:-f:/fixture/qpkg.conf" ] || return 2
    case "$case" in
        missing) printf '%s\n' "$4" ;;
        failed) printf '%s\n' TRUE; return 7 ;;
        invalid) printf 'TRUE\nFALSE\n' ;;
        explicit-true) printf '%s\n' TRUE ;;
        explicit-false) printf '%s\n' FALSE ;;
        disable-failed|disable-unconfirmed|pre-drift|post-drift|post-registry-drift) printf '%s\n' FALSE ;;
        *) return 2 ;;
    esac
}
happy_qdk_profile_matches(){ :; }
happy_qdk_field(){
    [ "$case" != disable-unconfirmed ] && [ "$1:$2:$status" = Enable:FALSE:FALSE ]
}
remove_obsolete_files(){ :; }
copy_qpkg_icons(){ :; }
link_start_stop_script(){ echo linked; }
register_qpkg(){ echo registered; }
call_defined_routine(){
    echo reviewed-post
    case "$case" in
        post-drift) SYS_QPKG_SERVICE_ENABLED=TRUE ;;
        post-registry-drift) status=TRUE ;;
    esac
}
happy_qdk_registry(){
    if [ "$case" = disable-unconfirmed ] && [ "$*" = FALSE ]; then return 1; fi
    [ "$#" = 0 ] || [ "$1" = "$status" ]
}
disable_qpkg(){
    echo disable
    [ "$case" != disable-failed ] || return 1
    status=FALSE
}
enable_qpkg(){ echo enable; status=TRUE; }
start_service(){ echo reviewed-start; }
"""
        body = (transport+function(b"get_qpkg_status")+function(b"happy_qdk_select_fresh_status")
                +function(b"post_install")+function(b"set_qpkg_status")
                +b"\nhappy_qdk_select_fresh_status || exit 1\n"
                 b"if [ \"$case\" = pre-drift ]; then SYS_QPKG_SERVICE_ENABLED=TRUE; fi\n"
                 b"post_install || exit 1\nset_qpkg_status || exit 1\necho installed\n")
        for case, code, trace in (
            ("missing", 0, b"disable\nlinked\nregistered\nreviewed-post\ndisable\ninstalled\n"),
            ("explicit-false", 0, b"disable\nlinked\nregistered\nreviewed-post\ndisable\ninstalled\n"),
            ("explicit-true", 0, b"linked\nregistered\nreviewed-post\nenable\nreviewed-start\ninstalled\n"),
            ("failed", 1, b""),
            ("invalid", 1, b""),
            ("disable-failed", 1, b"disable\n"),
            ("disable-unconfirmed", 1, b"disable\n"),
            ("pre-drift", 1, b""),
            ("post-drift", 1, b"disable\nlinked\nregistered\nreviewed-post\n"),
            ("post-registry-drift", 1, b"disable\nlinked\nregistered\nreviewed-post\n"),
        ):
            with self.subTest(status=case):
                got = subprocess.run(["/bin/sh", "-s"], input=("case="+case+"\n").encode()+body,
                                     capture_output=True, timeout=5)
                self.assertEqual((got.returncode, got.stdout), (code, trace), got.stderr)

    def test_official_disabled_semver_header(self):
        import os
        import re
        deb = os.environ.get("HAPPY_QDK_TEST_DEB")
        if not deb:
            self.skipTest("set HAPPY_QDK_TEST_DEB to the pinned local QDK 2.5.4 asset")
        self.args.qdk_deb = Path(deb)
        self.f.put("package_routines", (HERE/"disabled-install/package_routines").read_bytes())
        self.f.put(builder.qdk.ACTOR_HOOK, (HERE/"Happy.sh").read_bytes())
        for target, machine in (("x86_64", 62), ("arm_64", 183)):
            self.f.elf(machine)
            self.f.put(builder.qdk.ACTOR_HELPER, (self.f.stage/"happy").read_bytes()+b"inert actor")
            files = {p.name: fixture.digest(p.read_bytes()) for p in self.f.stage.iterdir()}
            for version in ("1.2.3", "12.345.678"):
                with self.subTest(target=target, version=version):
                    self.args.review_sha256 = self.f.pin(target, format=builder.qdk.ACTOR_FORMAT,
                                                        files=files, version=version)
                    self.args.qdk_arch = target
                    self.args.output = self.f.root/f"Happy_{version}_{target}.qpkg"
                    with patch.object(builder, "verify", wraps=builder.verify) as observed:
                        pin = builder.build(self.args)
                    raw, data, guarded, roster, actual = observed.call_args.args
                    self.assertEqual((actual, pin), (version, fixture.digest(self.args.output.read_bytes())))
                    size = int(re.search(rb"\nscript_len=([0-9]+)", raw)[1])
                    header = raw[:size]
                    positions = list(re.finditer(re.escape(version.encode()), header))
                    self.assertEqual(len(positions), 3)
                    # A literal left over from the original pinned build must
                    # fail too, not turn back into the expected template.
                    other = b"0.1.2" if version == "1.2.3" else b"12.345.679"
                    for index, field in enumerate(positions):
                        changed = raw[:field.start()]+other+raw[field.end():]
                        with self.subTest(field=index), self.assertRaisesRegex(ValueError, "QPKG header"):
                            builder.verify(changed, data, guarded, roster, version)
                    self.assert_target_header(raw, data, guarded, roster, version, target)

    def assert_target_header(self, raw, data, guarded, roster, version, target):
        # Exercise the generated outer script as bytes only. A changed CPU
        # also changes script_len; keep the control and data offsets valid.
        import re
        size = int(re.search(rb"\nscript_len=([0-9]+)\n", raw)[1])
        header = raw[:size]
        cpu, other = (b"x86_64", b"aarch64") if target == "x86_64" else (b"aarch64", b"x86_64")
        gate = b"arch_ok || wrong_arch"
        for kind, changed in (
            ("wrong CPU", header.replace(cpu, other)),
            ("commented", header.replace(gate, b"#"+gate[1:])),
            ("missing", header.replace(gate, b" "*len(gate))),
            ("late", header.replace(gate+b"\nfind_base", b"find_base\n"+gate)),
            ("wrong entry", header.replace(b"( cd $_EXTRACT_DIR && /bin/sh qinstall.sh ", b"# cd $_EXTRACT_DIR && /bin/sh qinstall.sh ")),
        ):
            self.assertNotEqual(header, changed)
            changed = changed.replace(f"script_len={size}".encode(), f"script_len={len(changed)}".encode())
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "QPKG header"):
                builder.verify(changed+raw[size:], data, guarded, roster, version)
