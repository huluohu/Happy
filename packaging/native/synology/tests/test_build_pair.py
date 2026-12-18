"""Two genuine local SPK assemblies, synthetic Go products and metadata."""
import argparse
import contextlib
import io
import importlib.util
import json
import os
from pathlib import Path
import runpy
import tarfile
import unittest
from unittest.mock import patch

import test_build_spk as fixture

HERE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("pair", HERE/"build-pair.py")
pair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pair)
join = runpy.run_path(str(HERE.parents[2]/"scripts/join-platform-cohort.py"))


class Pair(unittest.TestCase):
    def setUp(self):
        self.f = fixture.BuildSPK()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.root = self.f.base/"checkout"
        self.args = argparse.Namespace(native_version="v1", icons=self.f.stage, output=self.f.base/"pair")
        self.native = pair.builder.native
        source = dict(sourceCommit=fixture.REV, sourceTree=fixture.TREE, sourceDateEpoch=100)
        self.enterContext(patch.object(pair.builder, "ROOT", self.root))
        self.enterContext(patch.object(self.native, "source_identity", return_value=source))
        compiler = "go"+(HERE.parents[2]/".go-version").read_text().strip()

        def metadata(argv, **kwargs):
            self.assertEqual(argv[:4], ["sh", "scripts/go.sh", "version", "-m"])
            arch = "amd64" if Path(argv[-1]).read_bytes()[18] == 62 else "arm64"
            isa = "GOAMD64=v1" if arch == "amd64" else "GOARM64=v8.0"
            return (f"happy: {compiler}\n\tpath\thappy.local/happy/cmd/happy\n"
                    f"\tbuild\tGOOS=linux\n\tbuild\tGOARCH={arch}\n\tbuild\t{isa}\n"
                    "\tbuild\tCGO_ENABLED=0\n\tbuild\tvcs=git\n\tbuild\tvcs.modified=false\n"
                    f"\tbuild\tvcs.revision={fixture.REV}\n")
        self.enterContext(patch.object(pair.builder.subprocess, "check_output", side_effect=metadata))
        for arch, platform, machine in (("amd64","geminilake",62), ("arm64","rtd1619b",183)):
            self.f.payload(machine)
            exe = self.root/"bin/packages"/("happy-v1-linux-"+arch)/"happy"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(self.f.program)
            exe.chmod(0o755)
            record = self.native.record_path(self.root,"v1",arch,"product")
            record.parent.mkdir(parents=True,exist_ok=True)
            _, settings = self.native.build_metadata(exe,"linux",arch,source,"product")
            record.write_text(json.dumps(dict(format="happy-native-build-verification-v1",kind="product",
                scope="compile-and-metadata-only", **source, path=str(exe), sha256=self.native.digest(exe),
                size=exe.stat().st_size, goVersion=compiler, buildSettings=settings, command=["fixture"],
                environment=self.native.target_environment("linux",arch), exit=0)))
            review = self.f.base/arch/"review.json"
            pair.builder.stage.prepare(argparse.Namespace(binary=exe,binary_sha256=self.native.digest(exe),
                icons=self.f.stage,version="1.2-7",minimum_dsm="7.2-72806",dsm_arch=platform,
                revision=fixture.REV,tree=fixture.TREE,output=review.parent))
            setattr(self.args, arch, [str(review),self.native.digest(review)])

    def test_native_pair_rejects_inconsistent_icons_before_assembly(self):
        # Each pin separately authorizes valid artwork, but the one --icons
        # directory must describe a single release across both architectures.
        for name, side in (("PACKAGE_ICON.PNG", 64), ("PACKAGE_ICON_256.PNG", 256)):
            with self.subTest(icon=name):
                icon = self.args.icons/name
                original = icon.read_bytes()
                compress = fixture.zlib.compress
                with patch.object(fixture.zlib, "compress", lambda data: compress(data, 1)):
                    alternate = fixture.image(side)
                self.assertNotEqual(original, alternate)
                review = Path(self.args.arm64[0])
                record = json.loads(review.read_bytes())
                record["files"][name] = fixture.sha(alternate)
                second = self.f.base/(name+".json")
                second.write_text(json.dumps(record))
                request = argparse.Namespace(**vars(self.args))
                request.arm64 = [str(second), self.native.digest(second)]
                request.output = self.f.base/("pair-"+name)
                build = pair.builder.build

                def rotate(args):
                    digest = build(args)
                    if args.dsm_arch == "geminilake":
                        icon.write_bytes(alternate)
                    return digest

                try:
                    with patch.object(pair.builder, "build", side_effect=rotate) as make:
                        with self.assertRaisesRegex(ValueError, "icons differ"):
                            pair.build(request)
                        make.assert_not_called()
                    self.assertFalse(request.output.exists())
                finally:
                    icon.write_bytes(original)

    def test_native_pair_unchanged_pins_block_mid_build_icon_swap(self):
        icon = self.args.icons/"PACKAGE_ICON.PNG"
        compress = fixture.zlib.compress
        with patch.object(fixture.zlib, "compress", lambda data: compress(data, 1)):
            alternate = fixture.image(64)
        build = pair.builder.build

        def rotate(args):
            digest = build(args)
            icon.write_bytes(alternate)
            return digest

        with patch.object(pair.builder, "build", side_effect=rotate) as make:
            with self.assertRaises(ValueError):
                pair.build(self.args)
            self.assertEqual(make.call_count, 2)
        self.assertFalse(self.args.output.exists())

    def test_pair_reads_back_and_joins(self):
        pair.build(self.args)
        receipt = self.args.output/"dsm-pair.json"
        doc = json.loads(receipt.read_bytes())
        self.assertEqual(len(doc["artifacts"]),2)
        args = argparse.Namespace(dsm_pair=receipt,dsm_amd64=None,dsm_arm64=None)
        rows = join["dsm_rows"](args,doc)
        for row in rows:
            pin = doc["binaries"][row["architecture"]]
            self.assertEqual(join["check"]["artifact"](row,fixture.REV,fixture.TREE,pin,None)["happySHA256"],pin)
        with self.assertRaises((ValueError, FileExistsError)):
            pair.build(self.args)
        args.dsm_amd64 = ["other","receipt"]
        with self.assertRaises(ValueError):
            join["dsm_rows"](args,doc)
        args.dsm_amd64 = None
        with self.assertRaises(ValueError):
            join["dsm_rows"](args,dict(doc,tree="f"*40))

    def test_pair_never_exposes_first_spk_before_publishing_the_set(self):
        output = self.args.output
        publish = pair.builder.spk.publish_spk

        def observe(src, dst):
            # Neither individual SPK is visible to readers before the
            # complete private pair and its receipt are published.
            self.assertFalse(os.path.lexists(output))
            publish(src, dst)
            self.assertEqual(dst.lstat().st_nlink, 1)
            self.assertFalse(os.path.lexists(output))

        with patch.object(pair.builder.spk, "publish_spk", side_effect=observe) as observed:
            pair.build(self.args)
        self.assertEqual(observed.call_count, 2)
        receipt = json.loads((output/"dsm-pair.json").read_bytes())
        for row in receipt["artifacts"]:
            self.assertEqual(fixture.sha(Path(row["path"]).read_bytes()), row["sha256"])

    def test_pair_receipt_truncated_before_publish_refuses_both_packages(self):
        args = self.args
        cli = ["--native-version", args.native_version, "--icons", str(args.icons),
               "--amd64", *args.amd64, "--arm64", *args.arm64, "--output", str(args.output)]
        digest = pair.check["sha"]
        changed = []

        def truncate(path):
            value = digest(path)
            receipt = path.parent/"dsm-pair.json"
            if not changed and path.suffix == ".spk" and receipt.exists():
                receipt.write_bytes(b"{")
                changed.append(path.name)
            return value

        with patch.dict(pair.check, {"sha": truncate}), contextlib.redirect_stdout(io.StringIO()) as log, \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
            pair.main(cli)
        self.assertEqual((failure.exception.code, len(changed), log.getvalue()), (1, 1, ""))
        self.assertFalse(args.output.exists())
        with contextlib.redirect_stdout(io.StringIO()) as retry:
            pair.main(cli)
        self.assertEqual(retry.getvalue().strip(), "dsm_pair_sha256 "+digest(args.output/"dsm-pair.json"))

    def test_pair_receipt_replaced_after_publish_is_not_endorsed(self):
        _, cli = self.stages()
        publish = pair.publish
        previous = self.f.base/"preserved"

        def replace(stage, output):
            publish(stage, output)
            receipt = output/"dsm-pair.json"
            receipt.rename(previous)
            receipt.write_bytes(previous.read_bytes())
            receipt.chmod(0o600)

        with patch.object(pair, "publish", side_effect=replace), contextlib.redirect_stdout(io.StringIO()) as log, \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
            pair.main(cli)
        self.assertEqual((failure.exception.code, log.getvalue()), (1, ""))
        current = self.args.output/"dsm-pair.json"
        self.assertFalse(current.samefile(previous))
        self.assertEqual(current.read_bytes(), previous.read_bytes())
        for row in json.loads(previous.read_bytes())["artifacts"]:
            self.assertEqual(self.native.digest(Path(row["path"])), row["sha256"])

    def test_pair_refuses_late_empty_destination(self):
        output = self.args.output
        encode = self.native.json_bytes

        def competing_writer(doc):
            output.mkdir(mode=0o700)
            return encode(doc)

        with patch.object(self.native, "json_bytes", side_effect=competing_writer):
            with self.assertRaises(FileExistsError):
                pair.build(self.args)
        self.assertEqual(list(output.iterdir()), [])

    def test_changed_first_package_does_not_publish_a_partial_result(self):
        build = pair.builder.build
        packages = []

        def assemble(request):
            pin = build(request)
            packages.append(request.output)
            if len(packages) == 2:
                packages[0].write_bytes(b"stale")
            return pin

        with patch.object(pair.builder, "build", side_effect=assemble):
            with self.assertRaisesRegex(ValueError, "changed before publication"):
                pair.build(self.args)
        self.assertFalse(self.args.output.exists())

    def test_first_spk_must_remain_the_private_original_until_second_finishes(self):
        _, reviewed = self.stages()
        args = self.args
        native = ["--native-version", args.native_version, "--icons", str(args.icons),
                  "--amd64", *args.amd64, "--arm64", *args.arm64, "--output", str(args.output)]
        artifact = pair.check["artifact"]
        for change, cli in (("link", native), ("mode", reviewed), ("replace", reviewed)):
            with self.subTest(change=change):
                first = []
                saved = self.f.base/(change+".spk")
                output = self.f.base/("pair-"+change)
                request = [str(output) if item == str(args.output) else item for item in cli]

                def check(row, *rest):
                    proof = artifact(row, *rest)
                    if row["architecture"] == "amd64":
                        first.append(Path(row["path"]))
                    else:
                        path, = first
                        if change == "link":
                            os.link(path, saved)
                        elif change == "mode":
                            path.chmod(0o660)
                        else:
                            path.rename(saved)
                            path.write_bytes(saved.read_bytes())
                            path.chmod(0o600)
                    return proof

                with patch.dict(pair.check, {"artifact": check}), contextlib.redirect_stdout(io.StringIO()) as log, \
                        contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as failure:
                    pair.main(request)
                self.assertEqual((failure.exception.code, log.getvalue()), (1, ""))
                self.assertIn("changed before publication", error.getvalue())
                self.assertFalse(output.exists())
                if change != "mode":
                    self.assertTrue(saved.is_file())

    def test_pair_requires_matching_release_and_both_verified_products(self):
        path = Path(self.args.arm64[0])
        self.args.arm64[1] = "0"*64
        with self.assertRaises(ValueError):
            pair.build(self.args)
        raw = path.read_bytes()
        path.write_text(json.dumps(dict(json.loads(raw),version="1.2-8")))
        self.args.arm64[1] = self.native.digest(path)
        with self.assertRaisesRegex(ValueError,"version"):
            pair.build(self.args)
        path.write_bytes(raw)
        self.args.arm64[1] = self.native.digest(path)
        self.native.record_path(self.root,"v1","arm64","product").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            pair.build(self.args)
        self.assertFalse(self.args.output.exists())

    def prepare_inputs(self):
        spec = importlib.util.spec_from_file_location("prepare", HERE/"prepare-pair.py")
        prepare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(prepare)
        # Same local metadata fixture as the real reviewed pair builder.
        prepare.builder = pair.builder
        args = argparse.Namespace(native_version="v1", version="1.2-7",
                                  icons=self.f.stage, output=self.f.base/"for-review")
        for arch in ("amd64", "arm64"):
            review = json.loads(Path(getattr(self.args, arch)[0]).read_bytes())
            setattr(args, arch, [review["dsmArch"], review["minimumDSM"], review["binarySHA256"]])
        return prepare, args

    def test_pair_cli_does_not_replace_a_target_approval_or_output(self):
        prepare, args = self.prepare_inputs()
        for module, inputs in ((prepare, args), (pair, self.args)):
            command = ["--native-version", inputs.native_version, "--icons", str(inputs.icons),
                       "--amd64", *inputs.amd64, "--arm64", *inputs.arm64, "--output", str(inputs.output)]
            conflicts = [["--native-version=other"], ["--icons", "other"], ["--output=other"]]
            if module is prepare:
                command.extend(["--version", inputs.version])
                conflicts.append(["--version", "2.0-1"])
            for arch in ("amd64", "arm64"):
                conflicts.append(["--"+arch, *getattr(inputs, arch)[:-1], "0"*64])
            for index, conflict in enumerate(conflicts):
                output = inputs.output.with_name(f"{inputs.output.name}-conflict-{index}")
                attempt = command.copy()
                attempt[attempt.index("--output")+1] = str(output)
                before = self.native.source_identity.call_count
                error = io.StringIO()
                with self.subTest(module=module.__name__, flag=conflict[0]), contextlib.redirect_stderr(error):
                    with self.assertRaises(SystemExit) as refused:
                        module.main(conflict + attempt)
                    self.assertEqual(refused.exception.code, 2)
                    self.assertIn(conflict[0].split("=")[0], error.getvalue().splitlines()[-1])
                    self.assertEqual(self.native.source_identity.call_count, before)
                    self.assertFalse(output.exists())
            with contextlib.redirect_stdout(io.StringIO()):
                module.main(command)
            if module is prepare:
                for arch in ("amd64", "arm64"):
                    path = args.output/arch/"review.json"
                    self.assertEqual(self.native.digest(path), getattr(self.args, arch)[1])
                    getattr(self.args, arch)[0] = str(path)
        self.assertEqual(len(list(self.args.output.glob("*.spk"))), 2)
        self.assertTrue((self.args.output/"dsm-pair.json").is_file())

    def test_pair_requires_persistent_data_support_on_each_architecture(self):
        for arch in ("amd64", "arm64"):
            prepare, args = self.prepare_inputs()
            getattr(args, arch)[1] = "7.0-40313"
            with self.assertRaisesRegex(ValueError, "7.0-40314"):
                prepare.prepare(args)
            self.assertFalse(args.output.exists())
        prepare, args = self.prepare_inputs()
        args.amd64[1] = "7.0-40314"
        prepare.prepare(args)
        for arch in ("amd64", "arm64"):
            review = json.loads((args.output/arch/"review.json").read_bytes())
            self.assertEqual(review["minimumDSM"], getattr(args, arch)[1])

    def test_preparation_rejects_two_valid_but_inconsistent_icon_sets(self):
        prepare, args = self.prepare_inputs()
        stage = prepare.builder.stage.prepare
        compress = fixture.zlib.compress
        with patch.object(fixture.zlib, "compress", lambda data: compress(data, 1)):
            alternate = fixture.image(64)
        icon = args.icons/"PACKAGE_ICON.PNG"
        self.assertNotEqual(icon.read_bytes(), alternate)

        def rotate(request):
            result = stage(request)
            if request.output.name == "amd64":
                icon.write_bytes(alternate)
            return result

        with patch.object(prepare.builder.stage, "prepare", side_effect=rotate):
            with self.assertRaisesRegex(ValueError, "icon"):
                prepare.prepare(args)
        self.assertFalse(args.output.exists())

    def test_preparation_rechecks_both_stages_and_proposals_before_publication(self):
        prepare, args = self.prepare_inputs()
        stage = prepare.builder.stage.prepare
        for name in ("stage/scripts/preinst", "review.json"):
            args.output = self.f.base/("for-review-"+Path(name).name)
            def damage(request):
                result = stage(request)
                if request.output.name == "arm64":
                    (request.output.parent/"amd64"/name).write_bytes(b"changed")
                return result

            with self.subTest(name=name), patch.object(prepare.builder.stage, "prepare", side_effect=damage):
                with self.assertRaises(ValueError):
                    prepare.prepare(args)
                self.assertFalse(args.output.exists())

    def test_preparation_never_merges_into_an_empty_competing_destination(self):
        prepare, args = self.prepare_inputs()
        stage = prepare.builder.stage.prepare
        existing = []

        def compete(request):
            result = stage(request)
            if request.output.name == "arm64":
                args.output.mkdir()
                existing.append(args.output.stat().st_ino)
            return result

        with patch.object(prepare.builder.stage, "prepare", side_effect=compete):
            with self.assertRaises(FileExistsError):
                prepare.prepare(args)
        self.assertEqual(existing, [args.output.stat().st_ino])
        self.assertEqual(list(args.output.iterdir()), [])

    def test_preparation_refuses_stale_release_before_first_proposal_read(self):
        prepare, args = self.prepare_inputs()
        stage = prepare.builder.stage.prepare
        for arch, field in (("amd64", "version"), ("arm64", "version"),
                            ("amd64", "tree"), ("arm64", "tree")):
            args.output = self.f.base/("stale-"+arch+field)

            def replace(request):
                original = stage(request)
                if request.output.name == arch:
                    stale = dict(original)
                    stale[field] = "1.2-6" if field == "version" else (
                        "0" if original[field][0] != "0" else "1") + original[field][1:]
                    (request.output/"review.json").write_bytes(prepare.builder.stage.encode(stale))
                return original

            with self.subTest(arch=arch, field=field), patch.object(prepare.builder.stage, "prepare", side_effect=replace):
                with self.assertRaisesRegex(ValueError, "proposal changed"):
                    prepare.prepare(args)
                self.assertFalse(args.output.exists())

    def test_publication_failure_leaves_no_one_architecture_directory(self):
        prepare, args = self.prepare_inputs()
        rename = Path.rename

        def fail_second(path, dest):
            if dest == args.output/"arm64":
                raise OSError("second publication failed")
            return rename(path, dest)

        with patch.object(Path, "rename", fail_second), patch("ctypes.CDLL") as libc:
            libc.return_value.renameat2.return_value = -1
            with self.assertRaises(OSError):
                prepare.prepare(args)
        self.assertFalse(args.output.exists())
        self.assertFalse(list(args.output.parent.glob(".happy-dsm-review-*")))

    def test_explicit_readback_pair_replays_both_approved_payloads(self):
        prepare, args = self.prepare_inputs()
        command = ["--stage-readback", "--version", args.version, "--native-version", "v1",
                   "--icons", str(args.icons), "--output", str(args.output)]
        for arch in ("amd64", "arm64"):
            command += ["--"+arch, *getattr(args, arch)]
        with contextlib.redirect_stdout(io.StringIO()):
            prepare.main(command)
        plan = runpy.run_path(str(HERE.parents[2]/"scripts/prepare-dsm-readback-plan.py"))
        build = ["--native-version", "v1", "--icons", str(args.icons)]
        pins = []
        for arch in ("amd64", "arm64"):
            proposed = args.output/arch/"review.json"
            pin = self.native.digest(proposed)
            self.assertNotEqual(pin, getattr(self.args, arch)[1])
            pins += ["--"+arch, str(proposed), pin]
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            pair.main(build+pins+["--output", str(self.args.output)])
        self.assertFalse(self.args.output.exists())
        previous = self.f.base/"previous"
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            pair.main(build+["--stage-readback", "--amd64", *self.args.amd64,
                             "--arm64", *self.args.arm64, "--output", str(previous)])
        self.assertFalse(previous.exists())
        with contextlib.redirect_stdout(io.StringIO()):
            pair.main(build+pins+["--stage-readback", "--output", str(self.args.output)])
        receipt = json.loads((self.args.output/"dsm-pair.json").read_bytes())
        for row in receipt["artifacts"]:
            arch = row["architecture"]
            reviewed = json.loads((args.output/arch/"review.json").read_bytes())
            package = self.f.base/(arch+".tgz")
            with tarfile.open(row["path"], "r:") as spk:
                package.write_bytes(spk.extractfile("package.tgz").read())
            approved = argparse.Namespace(package=str(package), package_sha256=reviewed["files"]["package.tgz"],
                       reader_sha256=receipt["binaries"][arch], tool_sha256=self.native.digest(HERE/"backup-pair.py"))
            self.assertEqual(set(plan["approved_sources"](approved)), set(pair.builder.stage.READBACK))
        replay = self.f.base/"replayed"
        with contextlib.redirect_stdout(io.StringIO()):
            pair.main(["--reviewed-stages", str(args.output), "--stage-readback", "--output", str(replay)]+pins)
        retained = self.f.base/"retained"
        originals = [value for row in receipt["artifacts"] for value in (row["path"],row["sha256"])]
        with contextlib.redirect_stdout(io.StringIO()):
            pair.main(["--retained-pair", *originals, "--stage-readback", "--output", str(retained)]+pins)
        for row in receipt["artifacts"]:
            for destination in (replay, retained):
                self.assertEqual(self.native.digest(destination/Path(row["path"]).name), row["sha256"])

    def test_prepared_pair_enters_existing_reviewed_assembler_without_editing(self):
        prepare, args = self.prepare_inputs()
        prepare.prepare(args)
        for arch in ("amd64", "arm64"):
            original, independent_pin = getattr(self.args, arch)
            output = args.output/arch
            proposed = output/"review.json"
            self.assertEqual(proposed.read_bytes(), Path(original).read_bytes())
            reviewed = pair.builder.spk.review_input(proposed, independent_pin)
            pair.builder.spk.read_stage(output/"stage", reviewed)
            setattr(self.args, arch, [str(proposed), independent_pin])
        self.assertFalse(any(args.output.rglob("*.spk")))
        self.assertFalse(self.args.output.exists())
        with self.assertRaises((ValueError, FileExistsError)):
            prepare.prepare(args)
        pair.build(self.args)
        receipt = json.loads((self.args.output/"dsm-pair.json").read_bytes())
        self.assertEqual([r["architecture"] for r in receipt["artifacts"]], ["amd64", "arm64"])
        self.assertEqual(len(list(self.args.output.glob("*.spk"))), 2)

    def test_preparation_refuses_crossed_target_pin_source_or_stale_product(self):
        prepare, args = self.prepare_inputs()
        for index, bad in [(0,"geminilake"), (1,"6.0-1"), (2,args.amd64[2])]:
            original = args.arm64[index]
            args.arm64[index] = bad
            with self.assertRaises(ValueError):
                prepare.prepare(args)
            self.assertFalse(args.output.exists())
            args.arm64[index] = original
        with patch.object(self.native, "source_identity", side_effect=[
                self.native.source_identity(), dict(self.native.source_identity(), sourceTree="f"*40)]):
            with self.assertRaises(ValueError):
                prepare.prepare(args)
        self.assertFalse(args.output.exists())
        (self.root/"bin/packages/happy-v1-linux-arm64/happy").write_bytes(b"stale")
        with self.assertRaises(ValueError):
            prepare.prepare(args)
        self.assertFalse(args.output.exists())

    def archive_inputs(self):
        prepare, args = self.prepare_inputs()
        native = self.native
        root = args.native_archives = self.f.base/"transferred"
        evidence = root/"native-evidence/happy-v1"
        evidence.mkdir(parents=True)
        original = native.subprocess.check_output.side_effect

        def metadata(argv, **kwargs):
            self.assertEqual(os.environ.get("GOPROXY"), "off")
            result = original(argv, **kwargs)
            if Path(argv[-1]).name == "happy-native":
                return result.replace(native.PROGRAM_PATHS["product"], native.PROGRAM_PATHS["helper"])
            return result

        for arch in ("amd64","arm64"):
            source = native.closed_json(native.record_path(self.root, "v1", arch, "product"))
            product = Path(source["path"]).read_bytes()
            identity = dict(arch=arch, os="linux", sourceCommit=fixture.REV, sourceTree=fixture.TREE,
                            goVersion=source["goVersion"], cgoEnabled=False, isa="v1" if arch=="amd64" else "v8.0")
            inv = dict(format="happy-native-inventory-v1", sourceDateEpoch=100,
                       payloadFiles=[], compatibilityFiles=[], predecessors=[])
            files = {"happy":product, "happy-native":product+b"helper", "happy.service.in":b"unit\n"}
            manifest = dict(identity, files=[], format="happy-native-linux-v1", adapterABI=1,
                            releaseSequence=1, releaseId="candidate-"+fixture.REV)
            for name, data in files.items():
                mode = 0o644 if name == "happy.service.in" else 0o755
                item = dict(path=name, mode=mode, size=len(data), sha256=fixture.sha(data))
                manifest["files"].append(item)
                if mode == 0o644:
                    inv["payloadFiles"].append(dict(item, sourcePath="/absent/old-host/"+name))
                    continue
                kind = "product" if name=="happy" else "helper"
                command = ["sh","scripts/go.sh","build","-trimpath","-buildvcs=true","-ldflags","-s -w",
                           "-o",name,"./"+native.PROGRAM_PATHS[kind].split("/",2)[2]]
                record = dict(source, path="/absent/old-host/"+name, kind=kind, size=len(data),
                              command=command, sha256=item["sha256"])
                proof = evidence/(arch+"-"+kind+".json")
                proof.write_bytes(native.json_bytes(record))
                inv[kind] = dict(identity, path=record["path"], sha256=item["sha256"],
                                 verificationSHA256=native.digest(proof))
            inventory = evidence/(arch+"-inventory.json")
            inventory.write_bytes(native.json_bytes(inv))
            package = root/f"happy-native-v1-linux-{arch}.tar.gz"
            with tarfile.open(package, "w:gz") as tar:
                for name, data in {**files, "manifest.json":native.json_bytes(manifest)}.items():
                    info = tarfile.TarInfo(name)
                    info.mode = 0o755 if name in ("happy","happy-native") else 0o644
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            setattr(args, arch+"_native_pins", [native.digest(package), native.digest(inventory)])
        for path in (root, *root.rglob("*")):
            path.chmod(0o700 if path.is_dir() else 0o600)
        self.root.rename(self.f.base/"retired-checkout")
        self.enterContext(patch.object(native.subprocess, "check_output", side_effect=metadata))
        return prepare, args

    def test_transferred_native_archives_reach_reviewed_pair_without_old_host(self):
        prepare, args = self.archive_inputs()
        cli = ["--native-version", "v1", "--version", args.version, "--icons", str(args.icons),
               "--output", str(args.output), "--native-archives", str(args.native_archives)]
        replay = ["--reviewed-stages", str(args.output), "--output", str(self.args.output)]
        for arch in ("amd64","arm64"):
            cli.extend(["--"+arch, *getattr(args, arch), "--"+arch+"-native-pins",
                        *getattr(args,arch+"_native_pins")])
            replay.extend(["--"+arch, str(args.output/arch/"review.json"), getattr(self.args,arch)[1]])
        before = os.environ.get("GOPROXY")
        with contextlib.redirect_stdout(io.StringIO()):
            prepare.main(cli)
            self.assertEqual(self.native.subprocess.check_output.call_count, 4)
            self.assertEqual(os.environ.get("GOPROXY"), before)
            self.assertEqual(set(os.listdir(args.output)), {"amd64","arm64"})
            self.assertFalse(any(args.output.rglob("*.spk")))
            pair.main(replay)
        self.assertEqual(len(list(self.args.output.glob("*.spk"))), 2)

    def test_transferred_native_archives_prepare_qnap_formal_review_without_old_host(self):
        _, args = self.archive_inputs()
        qnap = runpy.run_path(str(HERE.parent/"qnap/prepare-native-pair.py"))
        vendor = self.f.base/"vendor"
        vendor.mkdir(mode=0o700)
        (vendor/"Happy.sh").write_bytes(
            b'#!/bin/sh\ncase "$1" in\nstart|stop|remove) exit 73;;\n*) exit 1;;\nesac\n')
        (vendor/"package_routines").write_bytes(
            b"pkg_pre_install() { return 73; }\npkg_post_install() { return 73; }\nPKG_PRE_REMOVE='false'\n")
        (vendor/"THIRD_PARTY_NOTICES.md").write_bytes(b"inert owned fixture, not reviewed vendor production")
        output = self.f.base/"qnap-proposal"
        cli = ["--native-version", "v1", "--version", "2.4.1", "--minimum-qts", "5.1.0",
               "--vendor-dir", str(vendor), "--output", str(output),
               "--native-archives", str(args.native_archives)]
        for arch, target in (("amd64","x86_64"), ("arm64","arm_64")):
            product = self.native.closed_json(args.native_archives/f"native-evidence/happy-v1/{arch}-product.json")
            cli.extend(["--"+target+"-sha256", product["sha256"], "--"+arch+"-native-pins",
                        *getattr(args,arch+"_native_pins")])
        source = self.native.source_identity()
        with patch.object(qnap["native"], "source_identity", return_value=source), contextlib.redirect_stdout(io.StringIO()):
            for label, invalid in (
                ("missing arm64 pair", cli[:-2]),
                ("wrong inventory pin", cli[:-1]+["1"*64]),
                ("mixed archive roles", [args.arm64_native_pins[0] if item == args.amd64_native_pins[0]
                                         else item for item in cli]),
                ("combined actor lane", cli+["--with-local-actor"]),
                ("combined single-target lane", cli+["--target","x86_64"]),
            ):
                with self.subTest(label=label), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as refused:
                        qnap["main"](invalid)
                    self.assertNotEqual(refused.exception.code, 0)
                    self.assertFalse(output.exists())
            original = args.native_archives/"happy-native-v1-linux-arm64.tar.gz"
            renamed = self.f.base/"original-arm64.tar.gz"
            original.rename(renamed)
            original.symlink_to(renamed)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                qnap["main"](cli)
            self.assertFalse(output.exists())
            original.unlink()
            amd_archive = args.native_archives/"happy-native-v1-linux-amd64.tar.gz"
            original.write_bytes(amd_archive.read_bytes())
            swapped = [args.amd64_native_pins[0] if item == args.arm64_native_pins[0]
                       else item for item in cli]
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                qnap["main"](swapped)
            self.assertFalse(output.exists())
            original.unlink()
            renamed.rename(original)
            qnap["main"](cli)
        self.assertEqual(set(os.listdir(output)), {"x86_64","arm_64"})
        self.assertFalse(list(output.rglob("*.qpkg")))
        for arch, target in (("amd64","x86_64"), ("arm64","arm_64")):
            root = output/target
            proposal = json.loads((root/"review.json").read_bytes())
            self.assertEqual((proposal["version"], proposal["revision"], proposal["tree"], proposal["qdkArch"]),
                             ("2.4.1", fixture.REV, fixture.TREE, target))
            with tarfile.open(args.native_archives/f"happy-native-v1-linux-{arch}.tar.gz") as archive:
                self.assertEqual((root/"input/happy").read_bytes(), archive.extractfile("happy").read())
            self.assertEqual((root/"input/Happy.sh").read_bytes(), (vendor/"Happy.sh").read_bytes())
            tool = HERE.parent/"qnap/prepare-qdk-project.py"
            project = self.f.base/("qdk-"+target)
            report = io.StringIO()
            with patch("sys.argv", [str(tool), "--input", str(root/"input"),
                      "--review", str(root/"review.json"),
                      "--review-sha256", fixture.sha((root/"review.json").read_bytes()),
                      "--output", str(project), "--qbuild-output", str(self.f.base/("future-"+target))]), \
                    contextlib.redirect_stdout(report):
                runpy.run_path(str(tool), run_name="__main__")
            self.assertEqual((project/target/"bin/happy").read_bytes(), (root/"input/happy").read_bytes())
            self.assertEqual(json.loads(report.getvalue())["status"], "qdk-project-prepared-and-read-back")
            self.assertFalse(json.loads(report.getvalue())["qbuildExecuted"])

    def test_transferred_native_archives_refuse_wrong_or_incomplete_approvals(self):
        prepare, args = self.archive_inputs()
        def reject():
            with self.assertRaises((OSError, ValueError)):
                prepare.prepare(args)
            self.assertFalse(args.output.exists())
        for key, value in (("arm64_native_pins",None), ("amd64_native_pins",args.arm64_native_pins),
                           ("native_archives",None), ("amd64_native_pins",[args.amd64_native_pins[0],"0"*64]),
                           ("arm64", [*args.arm64[:2], args.amd64[2]])):
            with self.subTest(key=key), patch.object(args,key,value):
                reject()
        with patch.object(self.native,"source_identity",return_value=dict(
                sourceCommit=fixture.REV, sourceTree="c"*40, sourceDateEpoch=100)):
            reject()
        with patch.object(self.native,"source_identity",return_value=dict(
                sourceCommit=fixture.REV, sourceTree=fixture.TREE, sourceDateEpoch=101)):
            reject()
        with patch.object(args,"output",args.native_archives/"do-not-write"):
            reject()
        proof = args.native_archives/"native-evidence/happy-v1/arm64-helper.json"
        proof.write_bytes(proof.read_bytes()+b" ")
        reject()

    def test_transferred_native_archives_refuse_wrong_role_and_late_replacement(self):
        prepare, args = self.archive_inputs()
        original = self.native.subprocess.check_output.side_effect
        def wrong(argv, **kwargs):
            return original(argv, **kwargs).replace(self.native.PROGRAM_PATHS["helper"],
                                                     self.native.PROGRAM_PATHS["product"])
        with patch.object(self.native.subprocess, "check_output", side_effect=wrong):
            with self.assertRaises(ValueError):
                prepare.prepare(args)
        self.assertFalse(args.output.exists())
        step = pair.builder.stage.prepare
        def replace(request):
            result = step(request)
            if request.output.name == "arm64":
                path = args.native_archives/"happy-native-v1-linux-amd64.tar.gz"
                path.rename(self.f.base/"retained-archive")
                path.write_bytes((self.f.base/"retained-archive").read_bytes())
                path.chmod(0o600)
            return result
        with patch.object(pair.builder.stage,"prepare",side_effect=replace) as called:
            with self.assertRaisesRegex(ValueError,"inputs changed"):
                prepare.prepare(args)
            self.assertEqual(called.call_count,2)
        self.assertFalse(args.output.exists())

    def stages(self):
        prepare, args = self.prepare_inputs()
        prepare.prepare(args)
        cli = ["--reviewed-stages", str(args.output), "--output", str(self.args.output)]
        for arch in ("amd64", "arm64"):
            cli.extend(["--"+arch, str(args.output/arch/"review.json"), getattr(self.args, arch)[1]])
        return args.output, cli

    def test_gzip_default_change_keeps_reviewed_pair_and_retained_inputs(self):
        # GzipFile defaults to 9 before Python 3.15, then 6. Keep real
        # compression and change only the default between workstations.
        gzip = pair.builder.stage.gzip

        def workstation(level):
            class LocalGzipFile(gzip.GzipFile):
                def __init__(self, filename=None, mode=None, compresslevel=level, fileobj=None, mtime=None):
                    super().__init__(filename, mode, compresslevel, fileobj, mtime)
            return patch.object(gzip, "GzipFile", LocalGzipFile)

        prepare, args = self.prepare_inputs()
        args.amd64[1] = "7.0-40314"
        with workstation(9):
            prepare.prepare(args)
        cli = ["--reviewed-stages", str(args.output), "--output", str(self.args.output)]
        for arch in ("amd64", "arm64"):
            review = args.output/arch/"review.json"
            cli.extend(["--"+arch, str(review), self.native.digest(review)])
        with workstation(6), contextlib.redirect_stdout(io.StringIO()):
            pair.main(cli)

        receipt = self.args.output/"dsm-pair.json"
        args.next_after = [str(receipt), self.native.digest(receipt)]
        args.output = self.f.base/"next"
        self.assertEqual(prepare.previous_release(args), args.version)
        for row in json.loads(receipt.read_bytes())["artifacts"]:
            spk = pair.builder.spk
            content = spk.read_pinned_archive(Path(row["path"]), row["sha256"], generated=True)
            info = spk.META.decode_info(content["INFO"][1])
            self.assertEqual(info["os_min_ver"], getattr(args, row["architecture"])[1])
            self.assertEqual(content["package.tgz"][1][8], 2)  # gzip maximum compression

    def test_group_umask_private_stage_and_offline_pair_replay(self):
        reference = self.f.base/"reference"
        pair.build(argparse.Namespace(**{**vars(self.args), "output":reference}))
        original = os.umask(0o002)
        try:
            root, cli = self.stages()
            for arch in ("amd64", "arm64"):
                stage = root/arch/"stage"
                for directory in (stage, stage/"scripts", stage/"conf"):
                    self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
                self.assertEqual(self.native.digest(root/arch/"review.json"), getattr(self.args, arch)[1])
            with contextlib.redirect_stdout(io.StringIO()):
                pair.main(cli)
        finally:
            after = os.umask(original)
        self.assertEqual(after, 0o002)
        rows = json.loads((self.args.output/"dsm-pair.json").read_bytes())["artifacts"]
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["sha256"], self.native.digest(reference/Path(row["path"]).name))

    def test_group_umask_offline_replay_keeps_caller_checks(self):
        root, cli = self.stages()
        stage = root/"amd64"/"stage"
        parent = self.f.base/"shared"
        parent.mkdir()
        parent.chmod(0o775)
        original = os.umask(0o002)
        try:
            def refused(command):
                with self.assertRaises(SystemExit) as failure, contextlib.redirect_stderr(io.StringIO()):
                    pair.main(command)
                self.assertEqual(failure.exception.code, 1)
                self.assertFalse(Path(command[3]).exists())
            refused(cli[:3]+[str(parent/"pair")]+cli[4:])
            for path in (stage/"scripts", stage/"PACKAGE_ICON.PNG"):
                mode = path.stat().st_mode & 0o777
                path.chmod(mode | 0o020)
                refused(cli)
                self.assertEqual(path.stat().st_mode & 0o777, mode | 0o020)
                path.chmod(mode)
            with contextlib.redirect_stdout(io.StringIO()):
                pair.main(cli)
        finally:
            os.umask(original)
        self.assertTrue((self.args.output/"dsm-pair.json").is_file())

    def test_offline_assembly_matches_pair_and_joins_without_native_build_inputs(self):
        root, cli = self.stages()
        other = self.f.base/"reference"
        pair.build(argparse.Namespace(**{**vars(self.args), "output":other}))
        (self.root/"bin").rename(self.root/"unavailable")
        self.f.stage.rename(self.f.stage.with_name("original-icons-unavailable"))
        with patch.object(self.native, "verified_program", side_effect=AssertionError("unexpected Go input")), \
                patch.object(self.native, "build_metadata", side_effect=AssertionError("unexpected tool")), \
                contextlib.redirect_stdout(io.StringIO()) as log:
            pair.main(cli)
        receipt = self.args.output/"dsm-pair.json"
        self.assertEqual(log.getvalue().strip(), "dsm_pair_sha256 "+self.native.digest(receipt))
        doc = json.loads(receipt.read_bytes())
        args = argparse.Namespace(dsm_pair=receipt,dsm_amd64=None,dsm_arm64=None)
        rows = join["dsm_rows"](args, doc)
        self.assertEqual(len(rows), 2)
        for row in rows:
            package = Path(row["path"])
            self.assertEqual(package.read_bytes(), (other/package.name).read_bytes())
            self.assertEqual(row["sha256"], self.native.digest(package))
            pin = doc["binaries"][row["architecture"]]
            self.assertEqual(join["check"]["artifact"](row, fixture.REV, fixture.TREE, pin, None)["happySHA256"], pin)
        self.assertFalse(any(root.rglob("*.spk")))

    def test_offline_assembly_rejects_mixed_approvals_and_output_inside_inputs(self):
        root, cli = self.stages()
        def reject(command):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                pair.main(command)
            self.assertFalse(self.args.output.exists())
        for conflict in (["--native-version", "v1"], ["--icons", str(self.f.stage)], cli[:2]):
            reject(cli+conflict)
        reject(cli[:-1]+["0"*64])
        reject(cli[:3]+[str(root/"results")]+cli[4:])
        self.assertFalse((root/"results").exists())
        reject(cli[:5]+[self.args.amd64[0]]+cli[6:])
        review = root/"arm64/review.json"
        original = json.loads(review.read_bytes())
        for change in (dict(tree="f"*40), dict(version="1.2-11")):
            review.write_text(json.dumps(dict(original, **change)))
            reject(cli[:-1]+[self.native.digest(review)])

    def test_offline_assembly_refuses_changed_or_reapproved_nonrepository_hooks(self):
        root, cli = self.stages()
        review = root/"arm64/review.json"
        name = "scripts/postinst"
        hook = review.parent/"stage"/name
        hook.write_bytes(hook.read_bytes()+b"# changed\n")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            pair.main(cli)
        self.assertFalse(self.args.output.exists())
        record = json.loads(review.read_bytes())
        record["files"][name] = self.native.digest(hook)
        review.write_text(json.dumps(record))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            pair.main(cli[:-1]+[self.native.digest(review)])
        self.assertFalse(self.args.output.exists())

    def test_offline_assembly_rejects_inconsistent_reviewed_icons(self):
        root, cli = self.stages()
        name = "PACKAGE_ICON.PNG"
        icon = root/"arm64"/"stage"/name
        compress = fixture.zlib.compress
        with patch.object(fixture.zlib, "compress", lambda data: compress(data, 1)):
            alternate = fixture.image(64)
        self.assertNotEqual(icon.read_bytes(), alternate)
        icon.write_bytes(alternate)
        review = root/"arm64/review.json"
        record = json.loads(review.read_bytes())
        record["files"][name] = self.native.digest(icon)
        review.write_text(json.dumps(record))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            pair.main(cli[:-1]+[self.native.digest(review)])
        self.assertFalse(self.args.output.exists())

    def predecessor(self):
        pair.build(self.args)
        receipt = self.args.output/"dsm-pair.json"
        prepare, args = self.prepare_inputs()
        args.version = None
        args.next_after = [str(receipt), self.native.digest(receipt)]
        return prepare, args, receipt

    def relocated_pair(self):
        prepare, args, old = self.predecessor()
        moved = self.f.base/"portable"
        old.parent.rename(moved)
        receipt = moved/old.name
        args.relocated_predecessor = [str(receipt), args.next_after[1]]
        args.next_after = None
        return prepare, args, receipt

    def check_separate_output(self, fixture, flag):
        prepare, args, receipt = fixture()
        archive = receipt.parent
        subdir = archive/"private"
        subdir.mkdir(mode=0o700)
        cli = ["--native-version", args.native_version, "--icons", str(args.icons),
               "--amd64", *args.amd64, "--arm64", *args.arm64, flag, str(receipt),
               self.native.digest(receipt), "--output"]

        def snapshot():
            result = {}
            for path in [archive, *archive.rglob("*")]:
                info = path.lstat()
                result[path] = (info.st_ino, info.st_ctime_ns,
                                path.read_bytes() if path.is_file() else None)
            return result

        before = snapshot()
        for parent in (archive, subdir):
            with self.subTest(parent=parent), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    prepare.main(cli+[str(parent/"candidate")])
                self.assertEqual(error.exception.code, 1)
                self.assertEqual(snapshot(), before)
        with contextlib.redirect_stdout(io.StringIO()):
            prepare.main(cli+[str(args.output)])
        for arch in ("amd64", "arm64"):
            review = json.loads((args.output/arch/"review.json").read_bytes())
            self.assertEqual(review["version"], "1.2-8")
        self.assertEqual(snapshot(), before)

    def test_separate_output_for_retained_pair(self):
        self.check_separate_output(self.predecessor, "--next-after")

    def test_separate_output_for_relocated_pair(self):
        self.check_separate_output(self.relocated_pair, "--relocated-predecessor")

    def check_predecessor_hooks(self, fixture, option):
        prepare, args, receipt = fixture()
        spk = pair.builder.spk
        rows = json.loads(receipt.read_bytes())
        paths = [receipt.parent/Path(row["path"]).name for row in rows["artifacts"]]
        originals = [spk.read_pinned_archive(path, row["sha256"], generated=True)
                     for path, row in zip(paths, rows["artifacts"])]
        hook = "scripts/preuninst"

        def reapprove(contents):
            for path, row, content in zip(paths, rows["artifacts"], contents):
                path.unlink()
                row["sha256"] = spk.assemble(path, content)
            receipt.write_bytes(self.native.json_bytes(rows))
            getattr(args, option)[1] = self.native.digest(receipt)

        def legacy(content):
            return {k: (mode, raw.replace(b' 1.2-7 "$@"', b' "$@"', 1) if k.startswith("scripts/") else raw)
                    for k, (mode, raw) in content.items()}

        left, right = originals
        self.assertEqual(prepare.previous_release(args), "1.2-7")
        for reason, changed in (
                ("other-elf", {hook: left[hook]}),
                ("other-action", {hook: right["scripts/preinst"]}),
                ("other-version", {hook: (0o755, right[hook][1].replace(b' 1.2-7 "$@"', b' 1.2-9 "$@"', 1))}),
                ("other-body", {k: (mode, raw.replace(b"\nHAPPY_PY\n", b"\n# different\nHAPPY_PY\n"))
                                for k, (mode, raw) in right.items() if k.startswith("scripts/")}),
                ("mixed-generation", legacy(right))):
            with self.subTest(reason=reason):
                reapprove([left, right | changed])
                with self.assertRaisesRegex(ValueError, "lifecycle"):
                    prepare.previous_release(args)
        def maintenance(content, change):
            body = io.BytesIO()
            prefix = "share/happy/maintenance/"
            with tarfile.open(fileobj=io.BytesIO(content["package.tgz"][1]), mode="r:gz") as source, \
                    tarfile.open(fileobj=body, mode="w:gz", format=tarfile.USTAR_FORMAT) as output:
                for member in source:
                    if member.name.startswith(prefix) and change == "before-tools":
                        continue
                    data = source.extractfile(member).read()
                    if member.name == prefix+"lifecycle.py":
                        if change == "missing":
                            continue
                        if change == "edition":
                            data += b"\n# different installed edition\n"
                            member.size = len(data)
                        if change == "mode":
                            member.mode = 0o755
                    output.addfile(member, io.BytesIO(data))
            return content | {"package.tgz": (0o644, body.getvalue())}

        for index in (0, 1):
            for change in ("edition", "missing", "mode"):
                with self.subTest(index=index, change=change):
                    changed = list(originals)
                    changed[index] = maintenance(originals[index], change)
                    reapprove(changed)
                    with self.assertRaisesRegex(ValueError, "lifecycle"):
                        prepare.previous_release(args)
        reapprove([maintenance(legacy(item), "before-tools") for item in originals])
        self.assertEqual(prepare.previous_release(args), "1.2-7")
        # An older generated wrapper omitted the release argument on every
        # hook. The inspected bodies are opaque data, never run here.
        reapprove([legacy(left), legacy(right)])
        self.assertNotEqual(legacy(left)[hook], left[hook])
        self.assertEqual(prepare.previous_release(args), "1.2-7")
        prepare.prepare(args)
        for arch in ("amd64", "arm64"):
            self.assertEqual(json.loads((args.output/arch/"review.json").read_bytes())["version"], "1.2-8")

    def test_predecessor_hooks_original(self):
        self.check_predecessor_hooks(self.predecessor, "next_after")

    def test_predecessor_hooks_relocated(self):
        self.check_predecessor_hooks(self.relocated_pair, "relocated_predecessor")

    def test_relocated_predecessor_new_host_reaches_both_reviewed_stages(self):
        prepare, args, receipt = self.relocated_pair()
        before = {p.name:p.read_bytes() for p in receipt.parent.iterdir()}
        cli = ["--native-version", args.native_version, "--icons", str(args.icons),
               "--output", str(args.output), "--amd64", *args.amd64, "--arm64", *args.arm64]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refused:
            prepare.main(cli+["--next-after", *args.relocated_predecessor])
        self.assertEqual(refused.exception.code, 1)
        self.assertFalse(args.output.exists())
        with contextlib.redirect_stdout(io.StringIO()):
            prepare.main(cli+["--relocated-predecessor", *args.relocated_predecessor,
                              "--next-feature", "1.3"])
        for arch in ("amd64","arm64"):
            review = json.loads((args.output/arch/"review.json").read_bytes())
            self.assertEqual(review["version"], "1.3-8")
            self.assertEqual(review["dsmArch"], getattr(args, arch)[0])
        self.assertEqual(before, {p.name:p.read_bytes() for p in receipt.parent.iterdir()})

    def test_relocated_refuses_changed_parent_or_noncanonical_prior_names(self):
        prepare, args, receipt = self.relocated_pair()
        original = receipt.read_bytes()
        for bad in ("relative", "other-parent", "traversal", "swapped", "wrong-version", "duplicate"):
            doc = json.loads(original)
            first, second = doc["artifacts"]
            path = Path(second["path"])
            second["path"] = {"relative": path.name, "other-parent": str(path.parent/"other"/path.name),
                              "traversal": str(path.parent/"other"/".."/path.name),
                              "swapped": first["path"], "wrong-version": str(path).replace("1.2-7", "1.2-6"),
                              "duplicate": str(path)}[bad]
            if bad == "duplicate":
                second["architecture"] = first["architecture"]
            receipt.write_bytes(self.native.json_bytes(doc))
            args.relocated_predecessor[1] = self.native.digest(receipt)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                prepare.prepare(args)
            self.assertFalse(args.output.exists())

    def test_relocated_never_uses_original_path_or_replacement(self):
        prepare, args, receipt = self.relocated_pair()
        prior = Path(json.loads(receipt.read_bytes())["artifacts"][0]["path"])
        prior.parent.mkdir()
        local = receipt.parent/prior.name
        local.rename(prior)
        for mode in ("missing", "symlink", "damaged"):
            if mode == "symlink":
                local.symlink_to(prior)
            if mode == "damaged":
                local.unlink()
                local.write_bytes(prior.read_bytes()[:-1])
            with self.subTest(mode=mode), self.assertRaises((OSError, ValueError)):
                prepare.prepare(args)
            self.assertFalse(args.output.exists())
        local.write_bytes(prior.read_bytes())
        args.relocated_predecessor[1] = "0"*64
        with self.assertRaises(ValueError):
            prepare.prepare(args)
        args.relocated_predecessor[1] = self.native.digest(receipt)
        validate = prepare.builder.spk.validate_payload
        def change(*values, **kwargs):
            validate(*values, **kwargs)
            if local.exists() and not (self.f.base/"saved").exists():
                local.rename(self.f.base/"saved")
                local.write_bytes(prior.read_bytes())
        with patch.object(prepare.builder.spk, "validate_payload", side_effect=change), self.assertRaises(ValueError):
            prepare.prepare(args)
        self.assertFalse(args.output.exists())

    def test_next_serial_pair_reaches_distinct_review_and_real_assembly(self):
        prepare, args, receipt = self.predecessor()
        before = {p.name:p.read_bytes() for p in receipt.parent.iterdir()}
        cli = ["--native-version", args.native_version, "--icons", str(args.icons),
               "--output", str(args.output), "--amd64", *args.amd64, "--arm64", *args.arm64,
               "--next-after", *args.next_after]
        with contextlib.redirect_stdout(io.StringIO()):
            prepare.main(cli)
        candidate = argparse.Namespace(native_version="v1", icons=args.icons, output=self.f.base/"assembled")
        for arch in ("amd64", "arm64"):
            review = args.output/arch/"review.json"
            amd = json.loads(review.read_bytes())
            self.assertEqual(amd["version"], "1.2-8")
            self.assertEqual(amd["dsmArch"], getattr(args, arch)[0])
            self.assertEqual(amd["binarySHA256"], getattr(args, arch)[2])
            previous_pin = getattr(self.args, arch)[1]
            with self.assertRaises(ValueError):
                pair.builder.spk.review_input(review, previous_pin)
            # Reproduce the expected review independently from the known ELF and inputs.
            expected = self.f.base/("reviewed-"+arch)
            pair.builder.stage.prepare(argparse.Namespace(
                binary=self.root/"bin/packages"/("happy-v1-linux-"+arch)/"happy",
                binary_sha256=getattr(args, arch)[2], icons=args.icons, version="1.2-8",
                minimum_dsm=getattr(args, arch)[1], dsm_arch=getattr(args, arch)[0],
                revision=fixture.REV, tree=fixture.TREE, output=expected))
            setattr(candidate, arch, [str(review), self.native.digest(expected/"review.json")])
        pair.build(candidate)
        self.assertEqual({p.name:p.read_bytes() for p in receipt.parent.iterdir()}, before)
        self.assertEqual({p.name for p in candidate.output.glob("*.spk")},
                         {"Happy-1.2-8-geminilake.spk", "Happy-1.2-8-rtd1619b.spk"})

    def test_next_approved_feature_or_reject_downgrade_and_serial_overflow(self):
        prepare, args, _ = self.predecessor()
        for feature in ("1.1.99", "1.1", "2.0-8", "", "2147483648.0"):
            args.next_feature = feature
            with self.assertRaises(ValueError):
                prepare.prepare(args)
            self.assertFalse(args.output.exists())
        with self.assertRaises(ValueError):
            prepare.next_release("1.2-2147483647", "3")
        args.next_feature = "1.3.1"
        prepare.prepare(args)
        for arch in ("amd64", "arm64"):
            self.assertEqual(json.loads((args.output/arch/"review.json").read_bytes())["version"], "1.3.1-8")

    def test_next_pair_rejects_inconsistent_receipt_and_changed_spk(self):
        prepare, args, receipt = self.predecessor()
        original = receipt.read_bytes()
        args.next_after[1] = "0"*64
        with self.assertRaises(ValueError):
            prepare.prepare(args)
        for change in ("duplicate", "source", "pins", "same-elf", "swap"):
            doc = json.loads(original)
            a, b = doc["artifacts"]
            if change == "duplicate":
                doc["artifacts"] = [a, a]
            elif change == "source":
                doc["tree"] = "0"*40
            elif change == "pins":
                b["sha256"] = a["sha256"]
            elif change == "same-elf":
                doc["binaries"]["arm64"] = doc["binaries"]["amd64"]
            else:
                a["path"], b["path"] = b["path"], a["path"]
                a["sha256"], b["sha256"] = b["sha256"], a["sha256"]
            receipt.write_bytes(self.native.json_bytes(doc))
            args.next_after[1] = self.native.digest(receipt)
            with self.subTest(change=change), self.assertRaises(ValueError):
                prepare.prepare(args)
            self.assertFalse(args.output.exists())
        receipt.write_bytes(original)
        args.next_after[1] = self.native.digest(receipt)
        args.amd64[0] = "x86_64"
        with self.assertRaises(ValueError):
            prepare.prepare(args)
        args.amd64[0] = "geminilake"
        Path(json.loads(original)["artifacts"][1]["path"]).write_bytes(b"truncated")
        with self.assertRaises(ValueError):
            prepare.prepare(args)
        self.assertFalse(args.output.exists())

    def test_next_rejects_ambiguous_cli_before_build(self):
        prepare, args, receipt = self.predecessor()
        command = ["--native-version", args.native_version, "--icons", str(args.icons),
                   "--output", str(args.output), "--amd64", *args.amd64, "--arm64", *args.arm64]
        old = ["--next-after", *args.next_after]
        moved = ["--relocated-predecessor", *args.next_after]
        for options in (old+moved, moved+moved, moved+["--version", "1.2-8"], old+old, old+["--version","1.2-8"], ["--version","1.2-8","--next-feature","1.3"],
                        old+["--next-feature","1.3","--next-feature","1.4"]):
            with self.assertRaises(SystemExit) as err, contextlib.redirect_stderr(io.StringIO()):
                prepare.main(command+options)
            self.assertEqual(err.exception.code, 2)
            self.assertFalse(args.output.exists())

    def test_next_rejects_two_complete_archives_from_different_releases(self):
        prepare, args, receipt = self.predecessor()
        name = "Happy-1.2-9-rtd1619b.spk"
        folder = self.f.base/"another-review"
        pair.builder.stage.prepare(argparse.Namespace(
            binary=self.root/"bin/packages/happy-v1-linux-arm64/happy", binary_sha256=args.arm64[2],
            icons=args.icons, version="1.2-9", minimum_dsm=args.arm64[1], dsm_arch=args.arm64[0],
            revision=fixture.REV, tree=fixture.TREE, output=folder))
        review = folder/"review.json"
        output = receipt.parent/name
        pin = pair.builder.build(argparse.Namespace(review=review, review_sha256=self.native.digest(review),
            dsm_arch=args.arm64[0], icons=args.icons,
            binary=self.root/"bin/packages/happy-v1-linux-arm64/happy", output=output))
        old = json.loads(receipt.read_bytes())
        old["artifacts"][1].update(path=str(output), sha256=pin)
        receipt.write_bytes(self.native.json_bytes(old))
        args.next_after[1] = self.native.digest(receipt)
        with self.assertRaisesRegex(ValueError, "versions differ"):
            prepare.prepare(args)
        self.assertFalse(args.output.exists())
