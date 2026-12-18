"""Synthetic Go records and helper compile; real QDK project generation only."""
import argparse
import ctypes
import importlib.util
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import unittest
from unittest.mock import patch

import test_prepare_qdk_project as fixture

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pair", HERE/"prepare-native-pair.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)


class PairArguments(unittest.TestCase):
    def test_preparation_choices_are_unique_before_staging(self):
        fields = {"version":"1.0.0", "native-version":"v1", "minimum-qts":"5.1.0",
                  "vendor-dir":"/vendor", "output":"/proposal", "x86_64-sha256":"a"*64,
                  "arm_64-sha256":"b"*64}
        argv = [arg for key, value in fields.items() for arg in ("--"+key, value)]
        with patch.object(pair,"prepare") as stage, patch("sys.stdout",new=io.StringIO()):
            pair.main(argv)
            expected = argparse.Namespace(version="1.0.0", native_version="v1", minimum_qts="5.1.0",
                vendor_dir=Path("/vendor"), output=Path("/proposal"), target=None,
                x86_64="a"*64, arm_64="b"*64, with_local_actor=False, include_runtime_notices=False,
                with_start_tools=False, with_media_tools=False, native_archives=None,
                amd64_native_pins=None, arm64_native_pins=None)
            stage.assert_called_once_with(expected)
            stage.reset_mock()
            pair.main(["--"+k+"="+v for k,v in fields.items()]+["--with-local-actor"])
            expected.with_local_actor = True
            stage.assert_called_once_with(expected)
            stage.reset_mock()
            for key, value in fields.items():
                for duplicate in (["--"+key, value], ["--"+key+"=other-input"]):
                    stage.reset_mock()
                    with self.subTest(key=key, same=len(duplicate)==2), patch("sys.stderr",new=io.StringIO()) as err:
                        with self.assertRaises(SystemExit) as refused:
                            pair.main(duplicate+argv)
                        self.assertEqual(refused.exception.code, 2)
                        self.assertIn("--"+key+" supplied more than once", err.getvalue())
                        self.assertNotIn("other-input", err.getvalue())
                        stage.assert_not_called()
            with patch("sys.stderr",new=io.StringIO()) as err, self.assertRaises(SystemExit) as refused:
                pair.main(argv+["--with-local-actor"]*2)
            self.assertEqual(refused.exception.code, 2)
            self.assertIn("--with-local-actor supplied more than once", err.getvalue())
            stage.assert_not_called()

            with patch("sys.stderr", new=io.StringIO()) as err, self.assertRaises(SystemExit):
                pair.main(argv+["--include-runtime-notices"]*2)
            self.assertIn("--include-runtime-notices supplied more than once", err.getvalue())
            stage.assert_not_called()

            with patch("sys.stderr", new=io.StringIO()) as err, self.assertRaises(SystemExit):
                pair.main(argv+["--with-local-actor"]+["--with-start-tools"]*2)
            self.assertIn("--with-start-tools supplied more than once", err.getvalue())
            stage.assert_not_called()

    def test_pins_and_paths_must_each_be_supplied_once(self):
        parse = runpy.run_path(str(HERE/"build-pair.py"))["parse"]
        fields = {"native-version":"v1", "review-dir":"/reviews", "output":"/packages",
                  "qdk-deb":"/input.deb", "x86_64-review-sha256":"a"*64, "arm_64-review-sha256":"b"*64}
        argv = [arg for key, value in fields.items() for arg in ("--"+key, value)]
        approved = parse(argv)
        self.assertEqual(approved, argparse.Namespace(native_version="v1", review_dir=Path("/reviews"), prepared_projects=None,
                         x86_64_project_sha256=None, arm_64_project_sha256=None,
                         x86_64_data_sha256=None, arm_64_data_sha256=None,
                         output=Path("/packages"), qdk_deb=Path("/input.deb"), x86_64="a"*64, arm_64="b"*64))
        self.assertEqual(parse(["--"+k+"="+v for k, v in fields.items()]), approved)
        flags = ["--prepared-projects", "/projects"]
        self.assertEqual(parse(argv+flags).prepared_projects, Path("/projects"))
        with patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit):
            parse(argv+flags+flags)
        for key, value in fields.items():
            other = "c"*64 if key.endswith("-sha256") else "v2" if key == "native-version" else "/changed"
            for duplicate in (["--"+key, value], ["--"+key+"="+other]):
                with self.subTest(key=key, same=len(duplicate) == 2), patch("sys.stderr", new=io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as refused:
                        parse(argv+duplicate)
                    self.assertEqual(refused.exception.code, 2)
                    self.assertIn("--"+key+" supplied more than once", err.getvalue())
                    self.assertNotIn(other, err.getvalue())


class NativePair(unittest.TestCase):
    def setUp(self):
        f = fixture.ProjectFixture()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.root = f.root/"checkout"
        self.args = argparse.Namespace(native_version="v1", version="1.0.0", minimum_qts="5.2.0",
            vendor_dir=f.stage, output=f.root/"pair", with_local_actor=False)
        self.source = dict(sourceCommit=fixture.REV, sourceTree=fixture.TREE, sourceDateEpoch=1)
        self.enterContext(patch.object(pair, "ROOT", self.root))
        self.identity = self.enterContext(patch.object(pair.native, "source_identity", return_value=self.source))
        compiler = "go"+(HERE.parents[2]/".go-version").read_text().strip()
        self.helper_role = "happy.local/happy/packaging/native/qnap/owned-start"
        self.extra = ""

        def fixture_metadata(exe):
            isa = "GOAMD64=v1" if exe.read_bytes()[18] == 62 else "GOARM64=v8.0"
            arch = "amd64" if isa.startswith("GOAMD64") else "arm64"
            role = "happy.local/happy/cmd/happy" if exe.name == "happy" else self.helper_role
            return (f"binary: {compiler}\n\tpath\t{role}\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH={arch}\n"
                    f"\tbuild\tCGO_ENABLED=0\n\tbuild\t{isa}\n\tbuild\tvcs=git\n\tbuild\tvcs.modified=false\n"
                    f"\tbuild\tvcs.revision={fixture.REV}\n"+(self.extra if exe.name != "happy" else ""))
        self.fixture_metadata = fixture_metadata

        def metadata(argv, **kwargs):
            self.assertEqual(argv[:4], ["sh","scripts/go.sh","version","-m"])
            return fixture_metadata(Path(argv[-1]))

        self.enterContext(patch.object(pair.native,"metadata_output",side_effect=metadata))
        for selector, arch, machine in (("x86_64","amd64",62),("arm_64","arm64",183)):
            f.elf(machine)
            exe = self.root/"bin/packages"/f"happy-v1-linux-{arch}"/"happy"
            exe.parent.mkdir(parents=True)
            (f.stage/"happy").rename(exe)
            exe.chmod(0o755)
            pin = fixture.digest(exe.read_bytes())
            setattr(self.args, selector, pin)
            record = pair.native.record_path(self.root,"v1",arch,"product")
            record.parent.mkdir(parents=True, exist_ok=True)
            _, settings = pair.native.build_metadata(exe,"linux",arch,self.source,"product")
            record.write_text(json.dumps(dict(format="happy-native-build-verification-v1",kind="product",
                scope="compile-and-metadata-only", **self.source, path=str(exe), sha256=pin, size=exe.stat().st_size,
                goVersion=compiler, buildSettings=settings, command=["fixture"],
                environment=pair.native.target_environment("linux",arch), exit=0)))

        def compile_helper(cmd, **kwargs):
            self.assertEqual(cmd[:5], ["sh","scripts/go.sh","-C","packaging/native/qnap/owned-start","build"])
            self.assertIn("-buildvcs=true",cmd)
            self.assertEqual(kwargs["env"]["GOFLAGS"],"")
            self.assertEqual(kwargs["env"]["GOWORK"],"off")
            arch = kwargs["env"]["GOARCH"]
            exe = self.root/"bin/packages"/f"happy-v1-linux-{arch}"/"happy"
            Path(cmd[cmd.index("-o")+1]).write_bytes(exe.read_bytes()+b"helper")
        self.compile = self.enterContext(patch.object(pair.subprocess,"check_call",side_effect=compile_helper))

    def pair_request(self):
        pair.prepare(self.args)
        tool = runpy.run_path(str(HERE/"build-pair.py"))
        self.enterContext(patch.dict(tool["prepare"], ROOT=self.root))
        self.enterContext(patch.dict(tool["build"].__globals__, native=pair.native))
        root = self.args.output
        args = tool["parse"](["--native-version","v1","--review-dir",str(root),
                             "--qdk-deb",str(self.f.root/"fixture.deb"),"--output",str(self.f.root/"qpkgs"),
                             "--x86_64-review-sha256",fixture.digest((root/"x86_64/review.json").read_bytes()),
                             "--arm_64-review-sha256",fixture.digest((root/"arm_64/review.json").read_bytes())])
        return tool, args

    def test_validate_both_before_vendor_build(self):
        tool, args = self.pair_request()
        build = self.enterContext(patch.object(tool["builder"], "build"))
        path = self.args.output/"arm_64/review.json"
        original = path.read_bytes()
        for changes in (dict(revision="e"*40), dict(tree="a"*40), dict(version="2.0"),
                        dict(minimumQTS="5.1.0"), dict(qdkArch="x86_64")):
            path.write_text(json.dumps(dict(json.loads(original),**changes)))
            with patch.object(args,"arm_64",fixture.digest(path.read_bytes())), self.assertRaises(ValueError):
                tool["build"](args)
        path.write_bytes(original)
        with patch.object(args,"arm_64",args.x86_64), self.assertRaises(ValueError):
            tool["build"](args)
        (self.args.output/"arm_64/input/happy").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            tool["build"](args)
        build.assert_not_called()
        self.assertFalse(args.output.exists())

    @staticmethod
    def fixture_header(cpu, control_size, data_size):
        # No vendor scripts: an inert prefix and the pinned variable fields.
        error = ('# [App Center] Failed to install Happy 1.0.0. '
                 'Installation package is incompatible. Use the correct package.\n')
        header = (f'#!/bin/sh\n# "Happy" "1.0.0"\n# expr match "$cpu_arch" "{cpu}"\n'
                  f'{error}{error}'
                  'script_len=000\n# fixture\n'
                  f'offset=$(/usr/bin/expr $script_len + {control_size})\n'
                  f'# count={(data_size+1023)//1024} of=fixture f.seek({data_size});\n'
                  f'offset=$(/usr/bin/expr $offset + {data_size})\n# /bin/sh qinstall.sh inert\n')
        header += 'exit 1\n'
        return header.replace('script_len=000', f'script_len={len(header)}').encode()

    def test_inert_header_cannot_be_a_vendor_cpu_gate(self):
        builder = pair.load("builder", HERE/"build-qpkg.py")
        for target, cpu in (("x86_64", "x86_64"), ("arm_64", "aarch64")):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "QPKG header"):
                builder.verify_header(self.fixture_header(cpu, 20480, 4100),
                                      {target+"/bin/happy": "pin"}, "1.0.0", 20480, 4100)

    @staticmethod
    def wrap_fixture(work, project, out, target):
        # Replace only vendor packaging. Keep the actual project, compressed
        # payload, control and QPKG readback and both cohort readers.
        def archive(mode, entries):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream,mode=mode,format=tarfile.USTAR_FORMAT) as tar:
                if "qinstall.sh" in entries:
                    root = tarfile.TarInfo(".")
                    root.type = tarfile.DIRTYPE
                    tar.addfile(root)
                for name,raw in entries.items():
                    entry = tarfile.TarInfo(name)
                    entry.size = len(raw)
                    entry.mode = 0o755 if name == "qinstall.sh" else 0o644
                    tar.addfile(entry,io.BytesIO(raw))
            return stream.getvalue()
        control = archive("w:gz", {"qpkg.cfg":(project/"qpkg.cfg").read_bytes(),
                                  "package_routines":(project/"package_routines").read_bytes(),
                                  "qinstall.sh":b"inert", "built_info":b"time = 20261212\n"})
        outer = archive("w:", {"control.tar.gz":control})
        data = (work/"data.tar.gz").read_bytes()
        cpu = {"arm_64":"aarch64","x86_64":"x86_64"}[target]
        header = NativePair.fixture_header(cpu, len(outer), len(data))
        footer = b" "*40+b"1234567890"+b" "*10+b"Happy".ljust(20)+b"1.0.0".ljust(10)+b"QNAPQPKG  "
        out.mkdir()
        (out/f"Happy_1.0.0_{target}.qpkg").write_bytes(header+outer+data+footer)

    def fixture_pair(self, actor=True):
        self.args.with_local_actor = actor
        tool, args = self.pair_request()
        self.enterContext(patch.object(tool["builder"], "vendor", return_value=b"inert"))
        # The mocked packer emits only the fixture template. Do not relax
        # the production QDK pin, even for this vendor-free test.
        self.enterContext(patch.object(tool["builder"], "HEADER_SHA256", {
            "x86_64": "8f050c3e5b01b7901d5cd88f7c9afb4c78f4bd2504962356cf2554377f037bdc",
            "arm_64": "3951ad839e069237a4b83b5beddb5019d6c47e6b2c3d5776edf48c571ae3dc59",
        }))
        return tool, args

    def test_checked_single_uses_current_product_and_actor_even_from_archived_project(self):
        tool, args = self.fixture_pair()
        builder = tool["builder"]
        tools = self.enterContext(patch.object(builder, "native_tools", create=True, return_value=pair))
        invoke = self.enterContext(patch.object(builder, "invoke", side_effect=self.wrap_fixture))
        for target, arch in pair.TARGETS.items():
            base = args.review_dir/target
            pin = getattr(args, target)
            request = argparse.Namespace(qdk_arch=target, input=base/"input", review=base/"review.json",
                                         review_sha256=pin, qdk_deb=args.qdk_deb, native_version="v1")
            review = pair.qdk.review(request.review, pin)
            project = self.f.root/target
            files = pair.qdk.approved_inputs(request.input, review)
            pair.qdk.write_project(project, self.f.root/("future-"+target), request.input, files, review)
            for mode in ("input", "prepared"):
                request.prepared_project = project if mode == "prepared" else None
                request.input = None if request.prepared_project else base/"input"
                for fault in ("source", "product", "actor", "late", "record", "valid", "offline"):
                    with self.subTest(target=target, mode=mode, fault=fault):
                        request.output = self.f.root/f"{target}-{mode}-{fault}.qpkg"
                        request.native_version = None if fault == "offline" else "v1"
                        tools.reset_mock()
                        invoke.reset_mock()
                        self.extra = "\tbuild\t-tags=fixture\n" if fault == "actor" else ""
                        changed = dict(self.source, sourceTree="c"*40)
                        self.identity.return_value = changed if fault == "source" else self.source
                        self.identity.side_effect = [self.source, changed] if fault == "late" else None
                        product = pair.native.verified_program
                        with patch.object(pair.native, "verified_program", wraps=product) as read:
                            if fault == "product":
                                read.return_value = {"sha256": "c"*64}
                            if fault == "record":
                                pin = review["files"]["happy"]
                                read.side_effect = [{"sha256": pin, "verificationSHA256": letter*64}
                                                    for letter in ("a", "b")]
                            if fault in ("valid", "offline"):
                                self.assertEqual(builder.build(request), fixture.digest(request.output.read_bytes()))
                                invoke.assert_called_once()
                                if fault == "offline":
                                    tools.assert_not_called()
                                    read.assert_not_called()
                                else:
                                    self.assertEqual(read.call_count, 2)
                                    read.assert_called_with(self.root, "v1", arch, "product", self.source)
                            else:
                                with self.assertRaises(ValueError):
                                    builder.build(request)
                                self.assertFalse(request.output.exists())
                                self.assertEqual(invoke.call_count, int(fault in ("late", "record")))

    def test_reviewed_actor_must_match_source_before_either_qbuild(self):
        tool, args = self.fixture_pair()
        projects = self.f.root/"projects"
        projects.mkdir(mode=0o700)
        for target in pair.TARGETS:
            base = args.review_dir/target
            review = pair.qdk.review(base/"review.json", getattr(args, target))
            files = pair.qdk.approved_inputs(base/"input", review)
            pair.qdk.write_project(projects/target, self.f.root/("future-"+target), base/"input", files, review)

        original = pair.native.metadata_output.side_effect
        vendor = self.enterContext(patch.object(tool["builder"], "build", side_effect=AssertionError("qbuild reached")))
        for mode in (None, projects):
            args.prepared_projects = mode
            for fault in ("commit", "fixture", "role", "isa", "replace", "valid"):
                seen = []

                def metadata(argv, **kwargs):
                    data = original(argv, **kwargs)
                    path = Path(argv[-1])
                    if path.name != pair.qdk.ACTOR_HELPER:
                        return data
                    seen.append(path.read_bytes()[18])
                    if seen[-1] == 62:
                        return data
                    if fault == "commit":
                        return data.replace(fixture.REV, "e"*40)
                    if fault == "fixture":
                        return data+"\tbuild\t-tags=qnap_owned_fixture\n"
                    if fault == "role":
                        return data.replace(self.helper_role,"happy.local/happy/cmd/happy")
                    if fault == "isa":
                        return data.replace("GOARM64=v8.0","GOARM64=v8.2")
                    if fault == "replace":
                        self.assertFalse(path.is_relative_to(args.review_dir))
                        self.assertFalse(path.is_relative_to(projects))
                        other = path.with_name("other")
                        other.write_bytes(path.read_bytes())
                        other.chmod(0o755)
                        other.replace(path)
                    return data

                vendor.reset_mock()
                with self.subTest(mode=mode,fault=fault), patch.object(pair.native, "metadata_output", side_effect=metadata):
                    if fault == "valid":
                        with self.assertRaisesRegex(AssertionError, "qbuild reached"):
                            tool["build"](args)
                        vendor.assert_called_once()
                    else:
                        with self.assertRaises(ValueError):
                            tool["build"](args)
                        vendor.assert_not_called()
                    self.assertEqual(seen, [62,183])
                    self.assertFalse(args.output.exists())

    def transferred(self, actor=True):
        tool, args = self.fixture_pair(actor)
        projects, records = self.f.root/"archived", self.f.root/"records"
        projects.mkdir(mode=0o700)
        records.mkdir(mode=0o700)
        cli = ["--native-version", "v1", "--review-dir", str(args.review_dir),
               "--qdk-deb", str(args.qdk_deb), "--output", str(args.output),
               "--prepared-projects", str(projects), "--received-evidence", str(records)]
        for target, arch in pair.TARGETS.items():
            base = args.review_dir/target
            pin = getattr(args, target)
            review = pair.qdk.review(base/"review.json", pin)
            files = pair.qdk.approved_inputs(base/"input", review)
            roster = pair.qdk.write_project(projects/target, self.f.root/("future-"+target), base/"input", files, review)
            original = pair.native.record_path(self.root, "v1", arch, "product")
            obj = json.loads(original.read_bytes())
            obj["command"] = ["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true",
                              "-ldflags", "-s -w", "-o", f"bin/packages/happy-v1-linux-{arch}/happy", "./cmd/happy"]
            raw = pair.native.json_bytes(obj)
            (records/original.name).write_bytes(raw)
            cli.extend(["--"+target+"-review-sha256", pin,
                        "--"+target+"-project-sha256", pair.qdk.project_digest(roster),
                        "--"+target+"-product-record-sha256", fixture.digest(raw)])
            (base/"input").rename(self.f.root/("offline-"+target))
        (self.root/"bin").rename(self.f.root/"offline-build")
        # A receiver has no compiler selector or producer checkout. Only the
        # pinned local metadata reader may inspect transferred executables.
        self.reader = self.enterContext(patch.object(pair.native, "offline_go_metadata",
                                                    side_effect=self.fixture_metadata))
        self.enterContext(patch.object(pair.native, "metadata_output", side_effect=AssertionError("toolchain selector")))
        return tool, cli

    def single_transfer(self, target, actor=True):
        tool, cli = self.transferred(actor)
        builder, group = tool["builder"], tool["parse"](cli)
        self.enterContext(patch.object(builder, "native_tools", return_value=pair))
        arch = pair.TARGETS[target]
        record = group.received_evidence/(arch+"-product.json")
        # No producer bin/tree, flat inputs or sibling evidence on the receiver.
        other = next(key for key in pair.TARGETS if key != target)
        for path in (group.review_dir/other, group.prepared_projects/other,
                     group.received_evidence/(pair.TARGETS[other]+"-product.json")):
            path.rename(self.f.root/("offline-"+path.parent.name+"-"+path.name))
        args = ["--native-version", "v1", "--review", str(group.review_dir/target/"review.json"),
                "--review-sha256", getattr(group, target), "--qdk-arch", target,
                "--prepared-project", str(group.prepared_projects/target),
                "--project-sha256", getattr(group, target+"_project_sha256"),
                "--received-product-record", str(record),
                "--product-record-sha256", getattr(group, target+"_product_record_sha256"),
                "--qdk-deb", str(group.qdk_deb), "--output", str(self.f.root/("Happy_1.0.0_"+target+".qpkg"))]
        return builder, args

    def assert_single_transfer(self, target):
        builder, cli = self.single_transfer(target)
        args = builder.parse(cli)
        with patch.object(pair.native, "verified_program", side_effect=AssertionError("producer tree")), \
                patch.object(builder, "invoke", side_effect=self.wrap_fixture) as pack:
            pin = builder.build(args)
        self.assertEqual(pin, fixture.digest(args.output.read_bytes()))
        self.assertEqual([call.args[-1] for call in pack.call_args_list], [target])
        self.assertEqual([call.args[0].name for call in self.reader.call_args_list],
                         ["happy", pair.qdk.ACTOR_HELPER] * 2)
        self.assertFalse((self.f.root/"qnap-pair.json").exists())
        self.assertEqual(list(self.f.root.glob("*.qpkg")), [args.output])

    def test_single_received_amd64_only(self):
        self.assert_single_transfer("x86_64")

    def test_single_received_arm64_only(self):
        self.assert_single_transfer("arm_64")

    def test_single_received_ordinary_v2_without_an_actor(self):
        builder, cli = self.single_transfer("arm_64", actor=False)
        args = builder.parse(cli)
        record = args.received_product_record
        product = json.loads(record.read_bytes())
        product.update(format="happy-native-build-verification-v2", webDistSHA256="0"*64)
        for pin in ("0"*64, "a"*64):
            product["webDistSHA256"] = pin
            record.write_bytes(pair.native.json_bytes(product))
            args.product_record_sha256 = fixture.digest(record.read_bytes())
            with patch.object(builder, "invoke", side_effect=self.wrap_fixture) as pack, \
                    patch.object(pair, "verify_helper", side_effect=AssertionError("unexpected actor")):
                if pin == "0"*64:
                    with self.assertRaises(ValueError):
                        builder.build(args)
                    pack.assert_not_called()
                else:
                    self.assertEqual(builder.build(args), fixture.digest(args.output.read_bytes()))
                    pack.assert_called_once()

    def test_single_received_never_degrades_to_an_unchecked_build(self):
        builder, cli = self.single_transfer("arm_64")
        with patch("sys.stderr", new=io.StringIO()):
            for option in ("--received-product-record", "--product-record-sha256", "--native-version",
                           "--project-sha256", "--review-sha256"):
                i = cli.index(option)
                with self.assertRaises(SystemExit):
                    builder.parse(cli[:i]+cli[i+2:])
                with self.assertRaises(SystemExit):
                    builder.parse(cli+cli[i:i+2])
            with self.assertRaises(SystemExit):
                builder.parse(["--input" if v == "--prepared-project" else v for v in cli])
        args = builder.parse(cli)
        with patch.object(args, "output", self.f.root/"Happy_1.0.0_x86_64.qpkg"), self.assertRaises(ValueError):
            builder.build(args)
        for name in ("review_sha256", "project_pin", "product_record_sha256"):
            with patch.object(args, name, "f"*64), self.assertRaises(ValueError):
                builder.build(args)
        path = args.received_product_record
        before = path.read_bytes()
        for change in (dict(sourceTree="d"*40), dict(buildSettings={}), dict(command=["unrelated"]),
                       dict(kind="helper"), dict(path="/other/happy"), dict(sha256=self.args.x86_64)):
            data = pair.native.json_bytes(dict(json.loads(before), **change))
            path.write_bytes(data)
            with patch.object(args, "product_record_sha256", fixture.digest(data)), self.assertRaises(ValueError):
                builder.build(args)
        path.write_bytes(before)
        self.extra = "\tbuild\t-tags=fixture\n"
        with self.assertRaises(ValueError):
            builder.build(args)
        builder.vendor.assert_not_called()
        self.assertFalse(args.output.exists())

    def test_single_received_cli_rejects_unapproved_vendor_files_before_metadata(self):
        builder, cli = self.single_transfer("x86_64")
        args = builder.parse(cli)
        for path in (args.prepared_project/"shared/Happy.sh", args.prepared_project/"package_routines"):
            before = path.read_bytes()
            try:
                path.write_bytes(before+b"\n# not approved\n")
                got = subprocess.run([sys.executable, "-IBS", str(HERE/"build-qpkg.py"), *cli],
                                     cwd=self.f.root, capture_output=True, timeout=10)
                self.assertEqual((got.returncode, got.stdout), (1, b""), got.stderr)
                self.assertIn(b"project differs from reviewed input", got.stderr)
                self.assertFalse(args.output.exists())
            finally:
                path.write_bytes(before)

    def test_single_received_rechecks_files_before_link(self):
        builder, cli = self.single_transfer("x86_64")
        args = builder.parse(cli)
        for path in (args.received_product_record, args.review, args.prepared_project/"x86_64/bin/happy",
                     args.prepared_project/"shared/Happy.sh", args.prepared_project/"package_routines"):
            def replace(work, project, out, target):
                self.wrap_fixture(work, project, out, target)
                old = path.rename(self.f.root/("retained-"+path.name))
                path.write_bytes(old.read_bytes())
                path.chmod(old.stat().st_mode & 0o777)
            with patch.object(builder, "invoke", side_effect=replace) as pack, \
                    self.assertRaisesRegex(ValueError, "transferred input changed"):
                builder.build(args)
            pack.assert_called_once()
            self.assertFalse(args.output.exists())

    def test_transferred_private_reviews_from_group_shared_builder(self):
        prepare = pair.prepare
        def shared_builder(args):
            old = pair.os.umask(0o002)
            try:
                prepare(args)
                for target in pair.TARGETS:
                    directory = args.output/target
                    for path in (directory, directory/"input"):
                        with self.subTest(directory=path.relative_to(args.output)):
                            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                            self.assertEqual(path.stat().st_uid, pair.os.geteuid())
            finally:
                pair.os.umask(old)

        with patch.object(pair, "prepare", side_effect=shared_builder):
            tool, cli = self.transferred()
        args = tool["parse"](cli)
        with patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture) as pack:
            pin = tool["build"](args)
            self.assertEqual([call.args[-1] for call in pack.call_args_list], list(pair.TARGETS))
        self.assertEqual(pin, fixture.digest((args.output/"qnap-pair.json").read_bytes()))

    def test_transferred_untrusted_review_directory_still_refused(self):
        tool, cli = self.transferred()
        args = tool["parse"](cli)
        for target in pair.TARGETS:
            directory = args.review_dir/target
            directory.chmod(0o775)
            try:
                with self.subTest(target=target), self.assertRaisesRegex(ValueError, "invalid transferred input"):
                    tool["build"](args)
                self.assertEqual(directory.stat().st_mode & 0o777, 0o775)
                self.assertFalse(args.output.exists())
                tool["builder"].vendor.assert_not_called()
            finally:
                directory.chmod(0o700)

    def data_pins(self, tool, group):
        # Use the single-target operator entry, not the pair's own output.
        pins = []
        for target in pair.TARGETS:
            base = group.review_dir/target
            out = self.f.root/f"Happy_1.0.0_{target}.data.tar.gz"
            cli = ["--stage-data-only", "--qdk-arch", target, "--review", str(base/"review.json"),
                   "--review-sha256", getattr(group, target), "--output", str(out)]
            if group.prepared_projects is None:
                cli += ["--input", str(base/"input")]
            else:
                cli += ["--prepared-project", str(group.prepared_projects/target),
                        "--project-sha256", getattr(group, target+"_project_sha256")]
            builder = tool["builder"]
            pin = builder.build(builder.parse(cli))
            self.assertEqual(pin, fixture.digest(out.read_bytes()))
            pins.extend(["--"+target+"-data-sha256", pin])
        return pins

    def test_data_pins_local_before_qdk(self):
        tool, group = self.fixture_pair(actor=False)
        pins = self.data_pins(tool, group)
        cli = ["--native-version", "v1", "--review-dir", str(group.review_dir),
               "--qdk-deb", str(group.qdk_deb), "--output", str(group.output),
               "--x86_64-review-sha256", group.x86_64, "--arm_64-review-sha256", group.arm_64]
        parse = tool["parse"]
        args = parse(cli + pins)
        with patch("sys.stderr", new=io.StringIO()):
            for bad in (pins[:2], pins[2:], pins + pins[:2], pins[:-1]+["bad"], pins[:-1]+[pins[1]]):
                with self.assertRaises(SystemExit):
                    parse(cli + bad)
        with patch.object(tool["builder"], "vendor", return_value=b"inert") as vendor, \
                patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture) as pack:
            for altered in ([pins[0],pins[3],pins[2],pins[1]], pins[:-1]+["0"*64]):
                with self.assertRaises(ValueError):
                    tool["build"](parse(cli + altered))
                self.assertFalse(group.output.exists())
                vendor.assert_not_called()
                pack.assert_not_called()
            self.assertEqual(tool["build"](args), fixture.digest((args.output/"qnap-pair.json").read_bytes()))
            self.assertEqual(pack.call_count, 2)

    def test_data_pins_received(self):
        tool, cli = self.transferred()
        args = tool["parse"](cli + self.data_pins(tool, tool["parse"](cli)))
        with patch.object(pair.native, "verified_program", side_effect=AssertionError("producer")), \
                patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture) as pack:
            self.assertEqual(tool["build"](args), fixture.digest((args.output/"qnap-pair.json").read_bytes()))
            self.assertEqual(pack.call_count, 2)

    def test_data_pins_repeated_before_each_qdk(self):
        tool, cli = self.transferred()
        args = tool["parse"](cli + self.data_pins(tool, tool["parse"](cli)))
        builder = tool["builder"]
        original = builder.pack_data
        calls = []

        def drift(project, roster, arch, path):
            original(project, roster, arch, path)
            calls.append(arch)
            if calls.count(arch) == 2 and arch == "arm_64":
                raw = bytearray(path.read_bytes())
                raw[4] ^= 1  # gzip mtime only; all members still identical
                path.write_bytes(raw)

        with patch.object(builder, "pack_data", side_effect=drift), \
                patch.object(builder, "invoke", side_effect=self.wrap_fixture) as pack:
            with self.assertRaises(ValueError):
                tool["build"](args)
            self.assertEqual(calls, list(pair.TARGETS)*2)
            self.assertEqual(pack.call_count, 1)
            self.assertFalse(args.output.exists())

    def local_web(self, arch, pin):
        path = pair.native.record_path(self.root, "v1", arch, "product")
        record = json.loads(path.read_bytes())
        record.update(format="happy-native-build-verification-v2", webDistSHA256=pin)
        path.write_bytes(pair.native.json_bytes(record))

    def test_local_review_needs_matching_web_inputs(self):
        self.local_web("amd64", "1"*64)
        for arm in (None, "2"*64):
            if arm:
                self.local_web("arm64", arm)
            with self.assertRaisesRegex(ValueError, "web input evidence differs"):
                pair.prepare(self.args)
            self.assertFalse(self.args.output.exists())
        self.local_web("arm64", "1"*64)
        pair.prepare(self.args)
        self.assertTrue((self.args.output/"arm_64/review.json").is_file())

    def test_local_pair_checks_both_web_inputs_before_pack(self):
        tool, args = self.fixture_pair(False)
        with patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture) as pack:
            self.local_web("amd64", "1"*64)
            for arm in (None, "2"*64):
                if arm:
                    self.local_web("arm64", arm)
                with self.assertRaisesRegex(ValueError, "web input evidence differs"):
                    tool["build"](args)
                self.assertFalse(args.output.exists())
            pack.assert_not_called()
            self.local_web("arm64", "1"*64)
            pin = tool["build"](args)
            self.assertEqual(pin, fixture.digest((args.output/"qnap-pair.json").read_bytes()))
            self.assertEqual([call.args[-1] for call in pack.call_args_list], list(pair.TARGETS))

    def test_local_pair_retains_original_inputs_through_second_build(self):
        tool, args = self.fixture_pair(False)
        paths = (self.root/"bin/packages/happy-v1-linux-amd64/happy",
                 pair.native.record_path(self.root, "v1", "amd64", "product"),
                 args.review_dir/"x86_64/review.json", args.review_dir/"x86_64/input/happy")
        for index, path in enumerate(paths):
            args.output = self.f.root/f"local-{index}"

            def replace(work, project, out, target):
                self.wrap_fixture(work, project, out, target)
                if target == "arm_64":
                    other = path.with_name("incoming")
                    other.write_bytes(path.read_bytes())
                    other.chmod(path.stat().st_mode & 0o777)
                    other.replace(path)

            with self.subTest(name=path.name), patch.object(tool["builder"], "invoke", side_effect=replace):
                with self.assertRaisesRegex(ValueError, "local QNAP input changed"):
                    tool["build"](args)
                self.assertFalse(args.output.exists())

    def test_local_evidence_changed_after_pair_readback_is_not_published(self):
        tool, args = self.fixture_pair(False)
        original = tool["check"]["qdk_pair"]

        def change(proof):
            original(proof)
            for arch in pair.TARGETS.values():
                self.local_web(arch, "3"*64)

        with patch.dict(tool["check"], qdk_pair=change), \
                patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture) as pack:
            with self.assertRaisesRegex(ValueError, "local QNAP input changed"):
                tool["build"](args)
            self.assertEqual(pack.call_count, 2)
            self.assertFalse(args.output.exists())

    def test_transferred_projects_need_matching_web_inputs_for_v2(self):
        tool, cli = self.transferred()
        args = tool["parse"](cli)

        def replace(target, pin):
            path = args.received_evidence/(pair.TARGETS[target]+"-product.json")
            record = json.loads(path.read_bytes())
            record.update(format="happy-native-build-verification-v2", webDistSHA256=pin)
            raw = pair.native.json_bytes(record)
            path.write_bytes(raw)
            setattr(args, target+"_product_record_sha256", fixture.digest(raw))

        with patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture) as pack:
            replace("x86_64", "1"*64)
            with self.assertRaises(ValueError):
                tool["build"](args)
            replace("arm_64", "2"*64)
            with self.assertRaises(ValueError):
                tool["build"](args)
            pack.assert_not_called()
            replace("arm_64", "1"*64)
            tool["build"](args)
            self.assertEqual([call.args[-1] for call in pack.call_args_list], list(pair.TARGETS))

    def test_transferred_actor_needs_local_reader_before_packaging(self):
        tool, cli = self.transferred()
        args = tool["parse"](cli)
        original = self.reader.side_effect

        def checked(path):
            if path.name == pair.qdk.ACTOR_HELPER and path.parent.parent.name == "arm_64":
                raise ValueError("Wrong local Go version")
            return original(path)

        self.reader.side_effect = checked
        with patch.object(tool["builder"], "invoke") as pack, self.assertRaisesRegex(ValueError, "Wrong local Go"):
            tool["build"](args)
        pack.assert_not_called()
        self.assertFalse(args.output.exists())

    def test_transferred_project_rebuilds_both_without_old_build_host(self):
        tool, cli = self.transferred()
        args = tool["parse"](cli)
        with patch.object(pair.native, "verified_program", side_effect=AssertionError("old host")), \
                patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture) as pack:
            tool["build"](args)
        self.assertEqual([call.args[-1] for call in pack.call_args_list], list(pair.TARGETS))
        receipt = args.output/"qnap-pair.json"
        result = tool["verify_received"](tool["parse"]([
            "--verify", "--pair", str(receipt), "--receipt-sha256", fixture.digest(receipt.read_bytes()),
            "--revision", fixture.REV, "--tree", fixture.TREE, "--version", "1.0.0",
            "--minimum-qts", "5.2.0", "--amd64-sha256", self.args.x86_64, "--arm64-sha256", self.args.arm_64]))
        self.assertFalse(result["installed"] or result["signatureVerified"])
        self.assertEqual(set(result["packagesSHA256"]), {"amd64", "arm64"})

    def test_transferred_requires_both_reviews_projects_and_build_records_before_qdk(self):
        tool, cli = self.transferred()
        with patch("sys.stderr", new=io.StringIO()):
            for key in ("--prepared-projects", "--received-evidence", "--x86_64-project-sha256",
                        "--arm_64-product-record-sha256", "--x86_64-review-sha256"):
                pos = cli.index(key)
                with self.assertRaises(SystemExit):
                    tool["parse"](cli[:pos]+cli[pos+2:])
                with self.assertRaises(SystemExit):
                    tool["parse"](cli+cli[pos:pos+2])
        for suffix in ("-review-sha256", "-project-sha256", "-product-record-sha256"):
            other = cli.copy()
            other[cli.index("--arm_64"+suffix)+1] = cli[cli.index("--x86_64"+suffix)+1]
            with self.assertRaises(ValueError):
                tool["build"](tool["parse"](other))
        args = tool["parse"](cli)
        path = args.received_evidence/"arm64-product.json"
        original = path.read_bytes()
        for changes in (dict(sourceDateEpoch=2), dict(kind="helper"), dict(command=["unreviewed"]),
                        dict(path="/unrelated/happy"), dict(buildSettings={}), dict(sourceTree="e"*40)):
            raw = pair.native.json_bytes(dict(json.loads(original), **changes))
            path.write_bytes(raw)
            with patch.object(args, "arm_64_product_record_sha256", fixture.digest(raw)), self.assertRaises(ValueError):
                tool["build"](args)
        path.write_bytes(original)
        self.extra = "\tbuild\t-tags=fixture\n"
        with self.assertRaises(ValueError):
            tool["build"](args)
        tool["builder"].vendor.assert_not_called()
        self.assertFalse(args.output.exists())

    def test_transferred_late_identical_replacements_never_publish(self):
        tool, cli = self.transferred()
        args = tool["parse"](cli)
        for path in (args.received_evidence/"amd64-product.json", args.review_dir/"arm_64/review.json",
                     args.prepared_projects/"x86_64/x86_64/bin/happy"):
            def replace(work, project, out, target):
                self.wrap_fixture(work, project, out, target)
                if target == "arm_64":
                    old = path.rename(self.f.root/("retained-"+path.name))
                    path.write_bytes(old.read_bytes())
                    path.chmod(old.stat().st_mode & 0o777)
            with patch.object(tool["builder"], "invoke", side_effect=replace) as pack, \
                    self.assertRaisesRegex(ValueError, "transferred input changed"):
                tool["build"](args)
            self.assertEqual(pack.call_count, 2)
            self.assertFalse(args.output.exists())

    def test_rebuild_archived_pair_checks_both_before_vendor_and_never_falls_back(self):
        tool, args = self.fixture_pair()
        projects = self.f.root/"projects"
        projects.mkdir(mode=0o700)
        args.prepared_projects = projects
        for target in pair.TARGETS:
            base = args.review_dir/target
            review = pair.qdk.review(base/"review.json", getattr(args, target))
            files = pair.qdk.approved_inputs(base/"input", review)
            pair.qdk.write_project(projects/target, self.f.root/("future-"+target), base/"input", files, review)
        # Both flat inputs are still valid: a corrupt archive must not
        # silently cause a different input source to be used.
        with patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture) as pack:
            for relative in ("qpkg.cfg", "arm_64/share/source.json", "arm_64/bin/happy"):
                item = projects/"arm_64"/relative
                saved = item.read_bytes()
                item.write_bytes(saved+b"changed")
                with self.subTest(member=relative), self.assertRaises(ValueError):
                    tool["build"](args)
                item.write_bytes(saved)
            with patch.object(args, "output", projects/"new"), self.assertRaises(ValueError):
                tool["build"](args)
            tool["builder"].vendor.assert_not_called()
            pack.assert_not_called()
            self.assertFalse(args.output.exists())
            for target in pair.TARGETS:
                (args.review_dir/target/"input").rename(self.f.root/("offline-"+target))
            tool["build"](args)
            self.assertEqual([call.args[-1] for call in pack.call_args_list], list(pair.TARGETS))
        receipt = json.loads((args.output/"qnap-pair.json").read_bytes())
        self.assertEqual(receipt["binaries"], {arch:getattr(self.args, target) for target, arch in pair.TARGETS.items()})
        self.assertEqual({row["architecture"] for row in receipt["artifacts"]}, set(pair.TARGETS.values()))
        for row in receipt["artifacts"]:
            self.assertEqual(row["sha256"], fixture.digest(Path(row["path"]).read_bytes()))

    def test_pair_receipt_preserves_replaced_work_before_publish(self):
        tool, args = self.fixture_pair()
        original = tool["check"]["qdk_pair"]
        saved = self.f.root/"retained-before"
        markers = []
        def change(proof):
            original(proof)
            work, = self.f.root.glob(".qnap-pair-*")
            work.rename(saved)
            work.mkdir(mode=0o700)
            markers.append(work/"keep")
            markers[0].write_bytes(b"other")
        with patch.dict(tool["check"], qdk_pair=change), \
             patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture), \
             self.assertRaises((ValueError, OSError)):
            tool["build"](args)
        self.assertFalse(args.output.exists())
        self.assertEqual(len(list((saved/"pair").glob("*.qpkg"))), 2)
        self.assertTrue(markers[0].exists())
        self.assertEqual(markers[0].read_bytes(), b"other")

    def test_pair_receipt_preserves_replaced_work_after_publish(self):
        tool, args = self.fixture_pair()
        saved = self.f.root/"retained-after"
        real = pair.os.fsync
        markers = []
        def change(fd):
            if args.output.exists() and not markers:
                work, = self.f.root.glob(".qnap-pair-*")
                work.rename(saved)
                work.mkdir(mode=0o700)
                markers.append(work/"keep")
                markers[0].write_bytes(b"other")
            return real(fd)
        with patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture), \
             patch.object(pair.os, "fsync", side_effect=change), self.assertRaises((ValueError, OSError)):
            tool["build"](args)
        self.assertEqual(len(list(args.output.iterdir())), 3)
        self.assertEqual(list(saved.iterdir()), [])
        self.assertTrue(markers[0].exists())
        self.assertEqual(markers[0].read_bytes(), b"other")

    def test_pair_receipt_retains_verified_publication(self):
        tool, args = self.fixture_pair()
        with patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture):
            pin = tool["build"](args)
        self.assertEqual(pin, fixture.digest((args.output/"qnap-pair.json").read_bytes()))
        self.assertEqual(args.output.stat().st_mode & 0o7777, 0o700)
        self.assertEqual(list(self.f.root.glob(".qnap-pair-*")), [])
        self.assertEqual(len(list(args.output.iterdir())), 3)
        self.assertTrue(all(p.stat().st_mode & 0o7777 == 0o600 for p in args.output.iterdir()))
        verified = tool["verify_received"](argparse.Namespace(
            pair=args.output/"qnap-pair.json", receipt_sha256=pin, revision=fixture.REV, tree=fixture.TREE,
            amd64_sha256=self.args.x86_64, arm64_sha256=self.args.arm_64, version="1.0.0", minimum_qts="5.2.0",
            review_dir=args.review_dir, x86_64=args.x86_64, arm_64=args.arm_64))
        self.assertEqual(verified["status"], "unsigned-pair-reviewed-inputs-only")
        self.assertFalse(verified["releaseApproved"])

    def test_pair_receipt_refuses_identical_prepublication_replacement(self):
        tool, args = self.fixture_pair()
        original = tool["check"]["qdk_pair"]
        def change(proof):
            original(proof)
            first, = self.f.root.glob(".qnap-pair-*/pair/Happy_1.0.0_x86_64.qpkg")
            moved = first.rename(self.f.root/"first.qpkg")
            first.write_bytes(moved.read_bytes())
            first.chmod(0o600)
        with patch.dict(tool["check"], qdk_pair=change), \
             patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture), self.assertRaises(ValueError):
            tool["build"](args)
        self.assertFalse(args.output.exists())

    def test_pair_receipt_failed_sync_does_not_confirm(self):
        tool, args = self.fixture_pair()
        real = pair.os.fsync
        for late in (False, True):
            args.output = self.f.root/("sync-"+str(late))
            def sync(fd):
                if late and args.output.exists():
                    raise OSError("parent sync failed")
                if not late and Path("/proc/self/fd",str(fd)).readlink().name == "qnap-pair.json":
                    raise OSError("receipt sync failed")
                return real(fd)
            with self.subTest(late=late), patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture), \
                 patch.object(pair.os, "fsync", side_effect=sync):
                with self.assertRaisesRegex(OSError, "sync failed"):
                    tool["build"](args)
                self.assertEqual(args.output.exists(), late)
                if late:
                    self.assertEqual(len(list(args.output.iterdir())), 3)

    def test_pair_receipt_unconfirmed_late_changes_preserve_output(self):
        from types import SimpleNamespace
        tool, args = self.fixture_pair()
        # Each inner QDK project also uses renameat2. Intercept only the
        # final pair publication so the late changes happen after that move.
        pair_ctypes = SimpleNamespace(**vars(ctypes))
        self.enterContext(patch.dict(tool["build_pair"].__globals__, ctypes=pair_ctypes))
        real = ctypes.CDLL(None, use_errno=True).renameat2
        real.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        real.restype = ctypes.c_int
        for case in ("receipt", "amd64", "arm64", "other", "directory"):
            args.output = self.f.root/("late-"+case)
            def change(*argv):
                self.assertEqual(real(*argv), 0)
                if case == "directory":
                    args.output.rename(self.f.root/"original-pair")
                    args.output.mkdir(mode=0o700)
                    (args.output/"keep").write_bytes(b"other")
                elif case == "receipt":
                    (args.output/"qnap-pair.json").write_bytes(b"{}")
                elif case == "other":
                    (args.output/"keep").write_bytes(b"other")
                elif case == "amd64":
                    (args.output/"Happy_1.0.0_x86_64.qpkg").chmod(0o644)
                else:
                    path = args.output/"Happy_1.0.0_arm_64.qpkg"
                    prior = path.rename(self.f.root/"kept-arm64")
                    path.write_bytes(prior.read_bytes())
                    path.chmod(0o600)
                return 0
            with self.subTest(case=case), patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture), \
                 patch.object(pair_ctypes, "CDLL") as lib:
                lib.return_value.renameat2.side_effect = change
                with self.assertRaises((ValueError, OSError)):
                    tool["build"](args)
                lib.return_value.renameat2.assert_called_once()
                self.assertTrue(args.output.is_dir())
                if case in ("directory", "other"):
                    self.assertEqual((args.output/"keep").read_bytes(), b"other")
                if case == "receipt":
                    self.assertEqual((args.output/"qnap-pair.json").read_bytes(), b"{}")

    def test_review_to_pair_to_join_with_fixture_vendor(self):
        tool, args = self.fixture_pair()
        def fail_second(work, project, out, target):
            if target == "arm_64":
                raise ValueError("second package")
            self.wrap_fixture(work, project, out, target)
        with patch.object(tool["builder"], "invoke", side_effect=fail_second), self.assertRaisesRegex(ValueError,"second package"):
            tool["build"](args)
        self.assertFalse(args.output.exists())
        competitor = self.f.root/"concurrent"
        def race(work, project, out, target):
            if target == "arm_64":
                competitor.mkdir()
            self.wrap_fixture(work, project, out, target)
        with patch.object(args, "output", competitor), patch.object(tool["builder"], "invoke", side_effect=race):
            with self.assertRaises(FileExistsError):
                tool["build"](args)
        self.assertEqual(list(competitor.iterdir()), [])
        with patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture):
            tool["build"](args)
        join = runpy.run_path(str(HERE.parents[2]/"scripts/test-join-platform-cohort.py"))["Join"]()
        self.addCleanup(join.doCleanups)
        join.native_products = {arch:(self.args.output/target/"input/happy").read_bytes()
                                for target,arch in pair.TARGETS.items()}
        join.setUp()
        join.a.qnap_pair = args.output/"qnap-pair.json"
        join.a.qnap_amd64 = join.a.qnap_arm64 = None
        join.join(join.a)
        candidate = json.loads(join.a.output.read_bytes())
        self.assertEqual(len(candidate["artifacts"]),11)
        receipt = json.loads(join.a.qnap_pair.read_bytes())
        self.assertEqual([r for r in candidate["artifacts"] if r["platform"]=="qnap"],receipt["artifacts"])
        # Rebuild arm64 with each independently valid alternate review.
        # A fresh receipt that pins both real output files must still fail
        # when those files did not come from one common release profile.
        from copy import deepcopy
        base = args.review_dir/"arm_64"
        review = json.loads((base/"review.json").read_bytes())
        for field in ("minimumQTS","Happy.sh","package_routines","THIRD_PARTY_NOTICES.md"):
            alternate = deepcopy(review)
            if field == "minimumQTS":
                alternate[field] = "5.1.0"
            else:
                member = base/"input"/field
                original = member.read_bytes()
                member.write_bytes(original+b"\n# independent alternative\n")
                alternate["files"][field] = fixture.digest(member.read_bytes())
            proposal = base/"alternative.json"
            proposal.write_text(json.dumps(alternate))
            request = argparse.Namespace(input=base/"input",review=proposal,qdk_arch="arm_64",
                review_sha256=fixture.digest(proposal.read_bytes()),qdk_deb=args.qdk_deb,
                output=args.output/(field+".qpkg"))
            mixed = deepcopy(receipt)
            row = mixed["artifacts"][1]
            with patch.object(tool["builder"], "invoke", side_effect=self.wrap_fixture):
                row.update(path=str(request.output),sha256=tool["builder"].build(request))
            tool["check"]["artifact"](row,mixed["source"],mixed["tree"],mixed["binaries"]["arm64"],None)
            join.a.qnap_pair.write_text(json.dumps(mixed))
            join.a.output = self.f.root/("mixed-"+field)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "QPKG pair"):
                join.join(join.a)
            if field != "minimumQTS":
                member.write_bytes(original)
        join.a.qnap_pair.write_text(json.dumps(receipt))
        Path(receipt["artifacts"][1]["path"]).write_bytes(b"changed")
        join.a.output = self.f.root/"bad"
        with self.assertRaisesRegex(ValueError,"digest"):
            join.join(join.a)
        self.assertFalse(join.a.output.exists())

    def test_publication_failure_leaves_neither_review_and_retry_works(self):
        output = self.args.output
        rename = Path.rename

        def fail_second(path, dest):
            if dest == output/"arm_64":
                raise OSError("second publication failed")
            return rename(path, dest)

        # Inject the corresponding failure on the old per-target and new
        # whole-directory publication paths; never fail private staging.
        with patch.object(Path, "rename", fail_second), patch("ctypes.CDLL") as libc:
            libc.return_value.renameat2.return_value = -1
            with self.assertRaises(OSError):
                pair.prepare(self.args)
        self.assertFalse(output.exists())
        self.assertFalse(list(output.parent.glob(".happy-qdk-input-*")))
        pair.prepare(self.args)
        self.assertEqual(set(output.iterdir()), {output/t for t in pair.TARGETS})

    def test_review_changed_during_second_target_preparation_is_not_published(self):
        write = Path.write_bytes

        def changed(path, raw):
            if path.name == "review.json" and path.parent.name == "arm_64":
                write(path.parent.parent/"x86_64/review.json", b"{}")
            return write(path, raw)

        with patch.object(Path, "write_bytes", changed), self.assertRaises(ValueError):
            pair.prepare(self.args)
        self.assertFalse(self.args.output.exists())

    def test_racing_empty_directory_is_not_replaced(self):
        output = self.args.output
        saved = []

        def identity():
            if self.identity.call_count == 2:
                output.mkdir()
                saved.append(output.stat().st_ino)
            return self.source

        self.identity.side_effect = identity
        with self.assertRaises(OSError):
            pair.prepare(self.args)
        self.assertEqual(saved, [output.stat().st_ino])
        self.assertEqual(list(output.iterdir()), [])
        self.assertFalse(list(output.parent.glob(".happy-qdk-input-*")))

    def test_no_renameat2_never_falls_back_to_unprotected_rename(self):
        with patch("ctypes.CDLL", return_value=object()), self.assertRaisesRegex(OSError, "renameat2"):
            pair.prepare(self.args)
        self.assertFalse(self.args.output.exists())

    def workstation_source(self, extras=()):
        default = pair.native.metadata_output.side_effect
        members = ("packaging/native/qnap/README.md", "packaging/native/qnap/prepare-start-review.py",
                   "packaging/native/qnap/prepare-qdk-project.py", "docs/local-identity.md",
                   "docs/password-policy.md", "docs/native-management-https.md")
        tracked = {name:(HERE.parents[2]/name).read_bytes() for name in members + extras}

        def metadata(cmd, **kw):
            if cmd[0] != "git":
                return default(cmd, **kw)
            self.assertEqual(cmd[:4], ["git", "--no-optional-locks", "--no-replace-objects", "cat-file"])
            self.assertEqual(kw["env"]["GIT_NO_LAZY_FETCH"], "1")
            revision, name = cmd[-1].split(":")
            self.assertEqual(revision, fixture.REV)
            data = tracked[name]
            return (str(len(data))+"\n").encode() if cmd[-2] == "-s" else data

        self.enterContext(patch.object(pair.native, "metadata_output", new=metadata))
        return tracked

    def test_workstation_detached_media_cli(self):
        import test_start_review
        files = ("scripts/stage-native-folder-copy.py", "scripts/verify-native-folder-copy.py",
                 "docker/cold-storage-pair.py", "docker/restore-cold-volume.py",
                 "docker/stage-cold-restore.py", "docker/verify-cold-backup.py")
        tracked = self.workstation_source(files)
        out = self.args.output
        argv = ["--version","1.0.0","--native-version","v1","--minimum-qts","5.2.0",
                "--vendor-dir",str(self.f.stage),"--output",str(out),
                "--x86_64-sha256",self.args.x86_64,"--arm_64-sha256",self.args.arm_64,
                "--with-local-actor","--with-media-tools"]
        with patch("sys.stderr", new=io.StringIO()):
            for invalid in (argv, argv+["--with-start-tools", "--with-media-tools"]):
                with self.assertRaises(SystemExit):
                    pair.main(invalid)
                self.assertFalse(out.exists())
        with patch("sys.stdout", new=io.StringIO()):
            pair.main(argv+["--with-start-tools"])
        detached = (out/"workstation").rename(self.f.root/"detached")
        self.assertEqual({str(p.relative_to(detached)):p.read_bytes()
                          for p in detached.rglob("*") if p.is_file()}, tracked)
        case = test_start_review.StartReview()
        self.addCleanup(case.doCleanups)
        case.setUp()
        data, args, pins = case.media_args()
        tool = detached/"packaging/native/qnap/prepare-start-review.py"
        # The fixture simulates the approved catalog reader only. Exercise
        # the transferred CLI, archive read and staged file readback.
        with patch.object(sys, "argv", [str(tool), *args, *pins]), patch("sys.stdout") as stdout:
            stdout.buffer = io.BytesIO()
            runpy.run_path(str(tool), run_name="__main__")
            self.assertEqual(json.loads(stdout.buffer.getvalue())["status"], "offline_media_staged")
        self.assertGreaterEqual(data.copy.run_reader.call_count, 2)
        self.assertEqual((data.directory/"private-files-v1"/data.copy.blob).read_bytes(), data.copy.content)

    def test_workstation_detached_start_review_cli(self):
        tracked = self.workstation_source()
        out = self.args.output
        with patch("sys.stdout", new=io.StringIO()):
            pair.main(["--version","1.0.0","--native-version","v1","--minimum-qts","5.2.0",
                       "--vendor-dir",str(self.f.stage),"--output",str(out),
                       "--x86_64-sha256",self.args.x86_64,"--arm_64-sha256",self.args.arm_64,
                       "--with-local-actor","--with-start-tools"])
        self.assertEqual({p.name for p in out.iterdir()}, {"x86_64","arm_64","workstation"})
        station = (out/"workstation").rename(self.f.root/"detached")
        self.assertEqual({str(p.relative_to(station)):p.read_bytes() for p in station.rglob("*") if p.is_file()},
                         tracked)
        for p in (station, *station.rglob("*")):
            self.assertFalse(p.is_symlink())
            self.assertEqual(p.stat().st_mode & 0o7777, 0o700 if p.is_dir() else 0o644)
        for target in pair.TARGETS:
            self.assertEqual({p.name for p in (out/target/"input").iterdir()},
                             fixture.REQUIRED | {"Happy-local-actor.sh", "happy-qnap-owned-start"})

        def run(*args):
            return subprocess.run([sys.executable,"-IB","packaging/native/qnap/prepare-start-review.py",*args],
                                  cwd=station, capture_output=True, check=True).stdout

        self.assertIn(b"handoff", run("--help"))
        roots = [dict(Path=name, ID=i, FS=f"8:{i}", Basis="/", FSType="ext4",
                      Dev=2048+i, Ino=2, Writable=i > 1, Exact=i > 1)
                 for i, name in enumerate(("/pkg/Happy","/app","/files"), 1)]
        observed = dict(format="happy-qnap-start-roots-v2", uid=123, gid=456,
                        boot="a"*8+"-1234-1234-1234-"+"a"*12, roots=roots)
        base = self.f.root
        def pin(name, raw):
            path = base/name
            path.write_bytes(raw)
            path.chmod(0o600)
            return ["--"+name, str(path), "--"+name+"-sha256", fixture.digest(raw)]

        common = pin("observation", (json.dumps(observed, separators=(",",":"))+"\n").encode())
        review = (out/"arm_64/review.json").read_bytes()
        common += pin("project-review", review) + pin("source-marker", pair.qdk.source_marker(json.loads(review)))
        common += ["--revision",fixture.REV,"--tree",fixture.TREE,"--qdk-arch","arm_64","--uid","123","--gid","456",
                   "--package","/pkg/Happy","--app","/app","--user-files","/files","--policy-sha256","1"*64,
                   "--state-sha256","2"*64,"--marker-sha256",fixture.digest(b"happy-identity-required-v1\n")]
        owner = run("owner", *common)
        self.assertEqual(json.loads(owner)["productSHA256"], self.args.arm_64)
        common += pin("owner-review", owner)
        actor = run("actor", *common)
        self.assertEqual(json.loads(actor)["reviewSHA256"], fixture.digest(owner))
        common += pin("actor-review", actor)
        result = base/"handoff"
        self.assertEqual(run("handoff", *common, "--output",str(result)), b"")
        self.assertEqual({p.name:p.read_bytes() for p in result.iterdir()}, {"owner.json":owner,"actor.json":actor})

    def test_workstation_no_ordinary_profile_or_missing_tool(self):
        self.args.with_start_tools = True
        with self.assertRaisesRegex(ValueError, "local actor"):
            pair.prepare(self.args)
        self.identity.assert_not_called()
        tracked = self.workstation_source()
        self.args.with_local_actor = True
        tracked["packaging/native/qnap/prepare-qdk-project.py"] = b""
        with self.assertRaisesRegex(ValueError, "workstation input"):
            pair.prepare(self.args)
        self.assertFalse(self.args.output.exists())

    def notice_inputs(self):
        module = "golang.org/x/sys"
        filename = "golang.org__x__sys@v0.50.0/LICENSE"
        text = b"retained fixture\n"
        base = self.root/pair.native.RUNTIME_NOTICE_ROOT
        path = base/filename
        path.parent.mkdir(parents=True)
        path.write_bytes(text)
        index = json.dumps(dict(qualification="fixture", modules={module:dict(
            version="v0.50.0", source="fixture", files={filename:fixture.digest(text)})})).encode()
        (base/"inventory.json").write_bytes(index)
        tracked = {"web/public/licenses/Vue-MIT.txt":b"vue fixture\n",
                   "web/public/licenses/ip2region-MIT.md":b"region fixture",
                   str(pair.native.RUNTIME_NOTICE_ROOT/"inventory.json"):index}
        default = pair.native.metadata_output.side_effect
        compiler = "go"+(HERE.parents[2]/".go-version").read_text().strip()
        self.missing = None
        self.observed = set()

        def metadata(cmd, **kw):
            if cmd[0] == "git":
                self.assertEqual(kw["env"]["GIT_NO_LAZY_FETCH"], "1")
                revision, name = cmd[-1].split(":")
                self.assertEqual(revision, fixture.REV)
                data = tracked[name]
                return (str(len(data))+"\n").encode() if cmd[-2] == "-s" else data
            if not cmd[-1].startswith("/dev/fd/"):
                return default(cmd, **kw)
            self.assertEqual(kw["pass_fds"], (int(Path(cmd[-1]).name),))
            raw = Path(cmd[-1]).read_bytes()
            role = "actor" if raw.endswith(b"helper") else "product"
            key = raw[18], role
            self.observed.add(key)
            dep = "" if self.missing == key and role == "actor" else (
                "\tdep\tgolang.org/x/sys\t" + ("v0.51.0" if self.missing == key else "v0.50.0") + "\n")
            return f"{cmd[-1]}: {compiler}\n\tpath\tfixture/{role}\n" + dep

        self.enterContext(patch.object(pair.native, "metadata_output", new=metadata))
        return path, tracked

    def test_runtime_notices_enter_original_review_and_project(self):
        license_file, tracked = self.notice_inputs()
        name = "THIRD_PARTY_NOTICES.md"
        original = (self.f.stage/name).read_bytes()
        for actor in (False, True):
            out = self.f.root/("actor-notices" if actor else "standard-notices")
            argv = ["--version","1.0.0","--native-version","v1","--minimum-qts","5.2.0",
                    "--vendor-dir",str(self.f.stage),"--output",str(out),"--include-runtime-notices",
                    "--x86_64-sha256",self.args.x86_64,"--arm_64-sha256",self.args.arm_64]
            with patch("sys.stdout", new=io.StringIO()):
                pair.main(argv + (["--with-local-actor"] if actor else []))
            expected = original
            for key in ("web/public/licenses/Vue-MIT.txt", "web/public/licenses/ip2region-MIT.md"):
                expected += b"\n\n## "+key.encode()+b"\n\n"+tracked[key]
            expected += b"\n\n## golang.org__x__sys@v0.50.0/LICENSE\n\n"+license_file.read_bytes()
            for target in pair.TARGETS:
                proposal = out/target/"review.json"
                review = pair.qdk.review(proposal, fixture.digest(proposal.read_bytes()))
                self.assertEqual(review["files"][name], fixture.digest(expected))
                stage = out/target/"input"
                files = pair.qdk.approved_inputs(stage, review)
                project = out/("project-"+target)
                pair.qdk.write_project(project, out/("future-"+target), stage, files, review)
                notice = project/"shared/share/happy"/name
                self.assertEqual(notice.read_bytes(), expected)
                self.assertEqual(notice.stat().st_mode & 0o7777, 0o644)
            self.assertEqual(self.observed, {(machine, role) for machine in (62,183)
                                            for role in (["product","actor"] if actor else ["product"])})
            self.assertEqual((self.f.stage/name).read_bytes(), original)

    def test_runtime_notices_reject_missing_inputs_before_pair_publish(self):
        path, tracked = self.notice_inputs()
        self.args.include_runtime_notices = True
        self.args.with_local_actor = True
        for key in ((183,"actor"), (183,"product"), (62,"product")):
            self.missing = key
            with self.subTest(key=key), self.assertRaises(ValueError):
                pair.prepare(self.args)
            self.assertFalse(self.args.output.exists())
        self.missing = None
        path.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "digest differs"):
            pair.prepare(self.args)
        self.assertFalse(self.args.output.exists())
        path.write_bytes(b"retained fixture\n")
        tracked["web/public/licenses/Vue-MIT.txt"] = b""
        with self.assertRaisesRegex(ValueError, "frontend notice"):
            pair.prepare(self.args)
        self.assertFalse(self.args.output.exists())

    def test_runtime_notice_second_target_text_drift_never_publishes(self):
        _, tracked = self.notice_inputs()
        self.args.include_runtime_notices = True
        original = pair.reviewed_notices

        def alter_between_targets(*args):
            out = original(*args)
            tracked["web/public/licenses/Vue-MIT.txt"] = b"different text"
            return out

        with patch.object(pair, "reviewed_notices", side_effect=alter_between_targets):
            with self.assertRaisesRegex(ValueError, "notices differ between targets"):
                pair.prepare(self.args)
        self.assertFalse(self.args.output.exists())

    def test_explicit_actor_and_default_enter_real_project_tool(self):
        for actor in (False, True):
            self.args.with_local_actor = actor
            out = self.args.output = self.f.root/("local" if actor else "ordinary")
            argv = ["--version", self.args.version, "--native-version", self.args.native_version,
                    "--minimum-qts", self.args.minimum_qts, "--vendor-dir", str(self.args.vendor_dir),
                    "--x86_64-sha256", self.args.x86_64, "--arm_64-sha256", self.args.arm_64,
                    "--output", str(out)]
            with patch("sys.stdout", new=io.StringIO()) as notice:
                pair.main(argv + (["--with-local-actor"] if actor else []))
                self.assertIn("Unapproved QDK inputs: x86_64 and arm_64", notice.getvalue())
            self.assertFalse((out/"workstation").exists())
            self.assertEqual(self.compile.call_count, 2 if actor else 0)
            for target in ("x86_64","arm_64"):
                proposed = out/target/"review.json"
                files = out/target/"input"
                extra = {"Happy-local-actor.sh","happy-qnap-owned-start"} if actor else set()
                expected = {f.name:fixture.digest(f.read_bytes()) for f in files.iterdir()}
                self.assertEqual(set(expected),fixture.REQUIRED | extra)
                self.assertEqual(expected["happy"],getattr(self.args,target))
                self.assertEqual((files/"Happy.sh").read_bytes(),self.f.service)
                self.assertEqual((files/"THIRD_PARTY_NOTICES.md").read_bytes(),b"review fixture only\n")
                raw = proposed.read_bytes()
                self.assertEqual(json.loads(raw)["files"],expected)
                project = out/(target+"-project")
                cmd = [sys.executable,"-IB",str(fixture.TOOL),"--input",str(files),
                       "--review",str(proposed),"--review-sha256",fixture.digest(raw),
                       "--output",str(project),"--qbuild-output",str(out/(target+"-future"))]
                result = subprocess.run(cmd, capture_output=True, check=True)
                self.assertFalse(json.loads(result.stdout)["qbuildExecuted"])
                self.assertEqual((project/"shared/Happy-local-actor.sh").exists(),actor)
                self.assertEqual((project/target/"bin/happy-qnap-owned-start").exists(),actor)
                self.assertEqual((project/"shared/Happy.sh").read_bytes(),self.f.service)

    def test_only_selected_product_and_proposal(self):
        for selected, other in (("x86_64", "arm_64"), ("arm_64", "x86_64")):
            with self.subTest(selector=selected):
                output = self.f.root/("only-" + selected)
                argv = ["--version", self.args.version, "--native-version", self.args.native_version,
                        "--minimum-qts", self.args.minimum_qts, "--vendor-dir", str(self.f.stage),
                        "--output", str(output), "--target", selected,
                        "--"+selected+"-sha256", getattr(self.args, selected)]
                if selected == "arm_64":
                    argv.append("--with-local-actor")
                hidden = pair.native.record_path(self.root, "v1", pair.TARGETS[other], "product")
                saved = hidden.rename(hidden.with_suffix(".absent"))
                try:
                    with patch("sys.stdout", new=io.StringIO()) as notice:
                        pair.main(argv)
                finally:
                    saved.rename(hidden)
                self.assertIn("Unapproved QDK input: "+selected+" only", notice.getvalue())
                self.assertEqual(list(output.iterdir()), [output/selected])
                proposed = output/selected/"review.json"
                review = pair.qdk.review(proposed, fixture.digest(proposed.read_bytes()))
                self.assertEqual(review["qdkArch"], selected)
                self.assertEqual(review["files"]["happy"], getattr(self.args, selected))
                self.assertEqual(pair.qdk.ACTOR_HELPER in review["files"], selected == "arm_64")
                pair.qdk.approved_inputs(output/selected/"input", review)
                self.assertEqual(self.compile.call_count, int(selected == "arm_64"))

    def test_single_selection_never_guesses_or_discards_a_pin(self):
        base = ["--version", self.args.version, "--native-version", self.args.native_version,
                "--minimum-qts", self.args.minimum_qts, "--vendor-dir", str(self.f.stage),
                "--output", str(self.args.output)]
        x86 = ["--x86_64-sha256", self.args.x86_64]
        arm = ["--arm_64-sha256", self.args.arm_64]
        target = ["--target", "x86_64"]
        for flags in (x86, target, target+arm, target+x86+arm, target+target+x86,
                      target+x86+x86, target+["--x86_64-sha256", self.args.arm_64]):
            with patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit) as refused:
                pair.main(base+flags)
            self.assertNotEqual(refused.exception.code, 0)
            self.assertFalse(self.args.output.exists())
        self.compile.assert_not_called()

    def test_wrong_source_profile_and_elf_are_refused(self):
        args = self.args
        args.with_local_actor = True
        with patch.object(args,"arm_64",args.x86_64), self.assertRaises(ValueError):
            pair.prepare(args)
        self.compile.assert_not_called()
        for field, bad in [("helper_role","happy.local/happy/cmd/happy"),
                           ("extra","\tbuild\t-tags=qnap_owned_fixture\n")]:
            with patch.object(self,field,bad), self.assertRaises(ValueError):
                pair.prepare(args)
            self.assertFalse(args.output.exists())
        self.identity.side_effect = [self.source, dict(self.source,sourceTree="f"*40)]
        with self.assertRaises(ValueError):
            pair.prepare(args)
        self.assertFalse(args.output.exists())

    def test_template_action_rejected_before_review_or_build(self):
        for actor in (False, True):
            self.args.with_local_actor = actor
            for action in (b"START", b"STOP"):
                with self.subTest(actor=actor, action=action):
                    self.f.put("Happy.sh", self.f.service + b"    : ADD " + action + b" ACTIONS HERE\n")
                    with self.assertRaisesRegex(ValueError, "QDK service placeholder"):
                        pair.prepare(self.args)
                    self.identity.assert_not_called()
                    self.compile.assert_not_called()
                    self.assertFalse(self.args.output.exists())

    def test_vendor_hook_cannot_be_actor_and_private_files_are_not_packaged(self):
        (self.f.stage/"Happy.sh").write_bytes((HERE/"Happy.sh").read_bytes())
        with self.assertRaises(ValueError):
            pair.prepare(self.args)
        (self.f.stage/"Happy.sh").write_bytes(self.f.service)
        self.f.put("owner.json",b"not a package input")
        with self.assertRaises(ValueError):
            pair.prepare(self.args)
        self.assertFalse(self.args.output.exists())

    def test_vendor_directory_replaced_mid_read_is_not_a_reviewable_snapshot(self):
        vendor = self.f.stage
        saved = self.f.root/"original"
        replacement = self.f.root/"replacement"
        replacement.mkdir()
        for file in vendor.iterdir():
            (replacement/file.name).write_bytes(file.read_bytes()+b"\n")
        original = pair.qdk.read_regular
        observed = []

        def swap_after_first(name, fd, limit):
            raw = original(name, fd, limit)
            if Path(name).name in {"Happy.sh", "package_routines", "THIRD_PARTY_NOTICES.md"}:
                observed.append((fd, raw))
                if len(observed) == 1:
                    vendor.rename(saved)
                    replacement.rename(vendor)
            return raw

        with patch.object(pair.qdk, "read_regular", side_effect=swap_after_first):
            with self.assertRaisesRegex(ValueError, "input directory changed"):
                pair.prepare(self.args)
        self.assertEqual(len(observed), 3)
        self.assertIsNotNone(observed[0][0])
        self.assertEqual(len({fd for fd,_ in observed}), 1)
        self.assertEqual({raw for _,raw in observed}, {p.read_bytes() for p in saved.iterdir()})
        self.compile.assert_not_called()
        self.identity.assert_not_called()
        self.assertFalse(self.args.output.exists())

    def test_vendor_member_changed_after_its_read_is_rejected(self):
        original = pair.qdk.read_regular

        def change_earlier_member(name, fd, limit):
            raw = original(name, fd, limit)
            if name == "package_routines":
                (self.f.stage/"Happy.sh").write_bytes(self.f.service+b"\n")
            return raw

        with patch.object(pair.qdk, "read_regular", side_effect=change_earlier_member):
            with self.assertRaisesRegex(ValueError, "input member changed"):
                pair.prepare(self.args)
        self.compile.assert_not_called()
        self.identity.assert_not_called()
        self.assertFalse(self.args.output.exists())
