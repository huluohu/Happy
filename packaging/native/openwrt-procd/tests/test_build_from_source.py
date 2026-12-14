import importlib.util
import json
import runpy
import sys
import tarfile
import tempfile
from pathlib import Path
import subprocess
import unittest
from unittest import mock

entry_path = Path(__file__).resolve().parents[1] / "build-from-source.py"
spec = importlib.util.spec_from_file_location("happy_openwrt_build", entry_path)
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class SourceBuild(unittest.TestCase):
    def setUp(self):
        self.checkout = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        web = self.checkout / "web"
        self.assets = web / "dist/assets"
        self.assets.mkdir(parents=True)
        (web / "dist/index.html").write_text(
            '<script type="module" src="/assets/start.js"></script>'
            '<link rel="stylesheet" href="/assets/start.css"><div id="app"></div>')
        (self.assets / "start.js").write_bytes(b"app")
        (self.assets / "start.css").write_bytes(b"css")
        self.modules = web / "node_modules"
        for name in ("vue", "@xterm/xterm", "vite"):
            folder = self.modules / name
            folder.mkdir(parents=True)
            (folder / "package.json").write_text(json.dumps({"name": name, "version": "1.0.0"}))
        self.vite = self.modules / "vite/bin/vite.js"
        self.vite.parent.mkdir()
        self.vite.write_text("fixture only")
        self.vite.chmod(0o755)
        self.launcher = self.modules / ".bin/vite"
        self.launcher.parent.mkdir()
        self.launcher.symlink_to("../vite/bin/vite.js")
        root = dict(name="web", version="1", dependencies={"vue":"1", "@xterm/xterm":"1"},
                    devDependencies={"vite":"1"})
        packages = {"":root, "node_modules/vue":{"version":"1.0.0"},
                    "node_modules/@xterm/xterm":{"version":"1.0.0"},
                    "node_modules/vite":{"version":"1.0.0", "bin":{"vite":"bin/vite.js"}}}
        (web / "package.json").write_text(json.dumps(root))
        self.lockfile = web / "package-lock.json"
        self.lockfile.write_text(json.dumps(dict(lockfileVersion=3, packages=packages)))
        self.node = (entry.ROOT / ".node-version").read_text().strip()
        (self.checkout / ".node-version").write_text(self.node)
        self.enterContext(mock.patch.object(entry, "ROOT", self.checkout))
        self.output = Path("/owned/output/happy.tar.gz")
        self.binary = Path("/owned/output/.scratch/happy")
        self.archive = self.binary.with_name("stage.tar.gz")
        self.source = {"sourceCommit": "a" * 40}
        self.addCleanup(mock.patch.stopall)
        self.source_read = mock.patch.object(entry.native, "source_identity", return_value=self.source).start()
        self.occupied = mock.patch.object(entry.os.path, "lexists", return_value=False).start()
        self.tmp = mock.patch.object(entry.tempfile, "TemporaryDirectory").start()
        self.tmp.return_value.__enter__.return_value = str(self.binary.parent)
        self.tools = mock.patch.object(entry.subprocess, "check_output",
            side_effect=lambda argv, **kw: {"node": ("v"+self.node).encode(), "npm": b"11.19.1"}[argv[0]]).start()
        self.run = mock.patch.object(entry.subprocess, "run").start()
        self.digest = mock.patch.object(entry.native, "digest", return_value="b" * 64).start()
        self.metadata = mock.patch.object(entry.native, "build_metadata").start()
        self.stage = mock.patch.object(entry.stage, "build").start()
        self.verify = mock.patch.object(entry, "verify_fresh").start()
        self.publish = mock.patch.object(entry.os, "link").start()

    def test_each_target_builds_locked_frontend_before_pinned_product_and_stages_it(self):
        for arch, flag, isa in (("amd64", "GOAMD64", "v1"), ("arm64", "GOARM64", "v8.0")):
            with self.subTest(arch=arch):
                self.run.reset_mock()
                target = "linux-" + arch
                entry.build(target, self.output)
                calls = self.run.call_args_list
                self.assertEqual(len(calls), 3)
                self.assertEqual(calls[:2], [
                    mock.call(["npm", "ci", "--ignore-scripts", "--include=dev"], cwd=entry.ROOT / "web", check=True),
                    mock.call(["npm", "run", "build"], cwd=entry.ROOT / "web", check=True),
                ])
                self.assertEqual(calls[2].args[0], ["sh", "scripts/go.sh", "build", "-trimpath",
                    "-buildvcs=true", "-ldflags", "-s -w", "-o", str(self.binary), "./cmd/happy"])
                environment = calls[2].kwargs["env"]
                self.assertEqual((environment["GOOS"], environment["GOARCH"],
                                  environment["CGO_ENABLED"], environment[flag]), ("linux", arch, "0", isa))
                self.metadata.assert_called_with(self.binary, "linux", arch, self.source, "product")
                self.stage.assert_called_with(self.binary, "b" * 64, target, self.archive)
                self.verify.assert_called_with(self.archive, self.stage.return_value, target, "b" * 64, [])
                self.publish.assert_called_with(self.archive, self.output)

    def test_production_environment_still_installs_locked_dev_tools(self):
        for target in ("linux-amd64", "linux-arm64"):
            with self.subTest(target=target), mock.patch.dict(entry.os.environ,
                    {"NODE_ENV":"production", "npm_config_omit":"dev"}):
                self.run.reset_mock()
                self.tools.reset_mock()
                entry.build(target, self.output)
                self.assertEqual(self.tools.call_args_list, [
                    mock.call(["node", "--version"], cwd=self.checkout/"web"),
                    mock.call(["npm", "--offline", "--version"], cwd=self.checkout/"web")])
                self.assertIn("--include=dev", self.run.call_args_list[0].args[0])
                self.assertEqual(self.run.call_args_list[-1].args[0][0], "sh")

    def test_incomplete_or_changed_embed_never_reaches_stage(self):
        script = self.assets / "start.js"
        script.unlink()
        with self.assertRaises(ValueError):
            entry.build("linux-amd64", self.output)
        self.assertEqual(self.run.call_count, 2)
        script.write_bytes(b"app")
        def during_compile(argv, **options):
            if argv[0] == "sh":
                script.write_bytes(b"changed")
        self.run.side_effect = during_compile
        with self.assertRaisesRegex(ValueError, "entry assets changed"):
            entry.build("linux-arm64", self.output)
        self.stage.assert_not_called()
        self.publish.assert_not_called()

    def test_wrong_build_tool_never_installs_or_compiles(self):
        for node, npm in ((b"v22.0.0", b"11.19.1"), (("v"+self.node).encode(), b"11.19.0")):
            self.tools.side_effect = [node, npm]
            with self.assertRaises(ValueError):
                entry.build("linux-arm64", self.output)
            self.run.assert_not_called()
            self.publish.assert_not_called()

    def test_absent_vite_or_wrong_local_launcher_never_runs_build(self):
        self.launcher.unlink()
        for replacement in (None, self.modules/"vue/package.json"):
            if replacement:
                self.launcher.symlink_to(replacement)
            with self.assertRaises((OSError, ValueError)):
                entry.build("linux-amd64", self.output)
            self.run.assert_called_once()
            self.run.reset_mock()
        self.launcher.unlink()
        self.launcher.symlink_to(self.vite)
        (self.modules/"vite/package.json").write_text('{"name":"vite","version":"2.0.0"}')
        with self.assertRaises(ValueError):
            entry.build("linux-arm64", self.output)
        self.run.assert_called_once()
        self.publish.assert_not_called()

    def test_web_build_cannot_change_the_lock_before_go(self):
        def mutate(argv, **kwargs):
            if argv[:2] == ["npm", "run"]:
                self.lockfile.write_bytes(self.lockfile.read_bytes() + b" ")
        self.run.side_effect = mutate
        with self.assertRaises(ValueError):
            entry.build("linux-amd64", self.output)
        self.assertEqual(self.run.call_count, 2)
        self.publish.assert_not_called()

    def test_dirty_final_source_does_not_publish_archive(self):
        self.source_read.side_effect = [self.source, {"sourceCommit": "c" * 40}]
        with self.assertRaisesRegex(ValueError, "Source changed"):
            entry.build("linux-arm64", self.output)
        self.stage.assert_called_once()
        self.publish.assert_not_called()

    def test_lock_install_failure_never_builds_or_publishes(self):
        self.run.side_effect = subprocess.CalledProcessError(1, ["npm", "ci"])
        with self.assertRaises(subprocess.CalledProcessError):
            entry.build("linux-amd64", self.output)
        self.run.assert_called_once()
        self.stage.assert_not_called()
        self.publish.assert_not_called()

    def test_existing_output_is_untouched_before_side_effects(self):
        self.occupied.return_value = True
        with self.assertRaises(FileExistsError):
            entry.build("linux-amd64", self.output)
        self.run.assert_not_called()
        self.tmp.assert_not_called()
        self.publish.assert_not_called()


class NativeHandoff(unittest.TestCase):
    """Use genuine record verification and archive staging; only Git and Go metadata are synthetic."""

    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.output = Path(directory) / "candidate.tar.gz"
        self.root = Path(directory) / "checkout"
        self.enterContext(mock.patch.object(entry, "ROOT", self.root))
        self.source = dict(sourceCommit="a"*40, sourceTree="b"*40, sourceDateEpoch=123)
        self.read = self.enterContext(mock.patch.object(entry.native, "source_identity", return_value=self.source))
        self.run = self.enterContext(mock.patch.object(subprocess, "run", side_effect=AssertionError("unexpected build")))
        self.metadata = self.enterContext(mock.patch.object(subprocess, "check_output"))
        self.executable = runpy.run_path(str(entry_path.parent/"tests/test_stage.py"))["executable"]

    def product(self, arch, machine=None):
        native = entry.native
        binary = self.root / f"bin/packages/happy-v1-linux-{arch}/happy"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(self.executable(machine or entry.stage.MACHINES["linux-"+arch]))
        binary.chmod(0o755)
        compiler = "go"+(native.ROOT/".go-version").read_text().strip()
        settings = {"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0", "vcs": "git",
                    "vcs.modified": "false", "vcs.revision": self.source["sourceCommit"]}
        settings.update({"GOAMD64": "v1"} if arch == "amd64" else {"GOARM64": "v8.0"})
        self.metadata.return_value = (f"happy: {compiler}\n\tpath\thappy.local/happy/cmd/happy\n" +
                                      "".join(f"\tbuild\t{k}={v}\n" for k, v in settings.items()))
        digest = native.digest(binary)
        self.record = native.record_path(self.root, "v1", arch, "product")
        self.record.parent.mkdir(parents=True, exist_ok=True)
        self.record.write_text(json.dumps(dict(format="happy-native-build-verification-v1",
            kind="product", scope="compile-and-metadata-only", **self.source, path=str(binary),
            sha256=digest, size=binary.stat().st_size, goVersion=compiler, buildSettings=settings,
            command=["fixture"], environment=native.target_environment("linux", arch), exit=0)))
        self.options = dict(native_version="v1", revision=self.source["sourceCommit"], sha256=digest)
        return binary

    def transferred(self, arch):
        binary = self.product(arch)
        row = json.loads(self.record.read_text())
        old = self.root.parent/"absent"/binary.relative_to(self.root)
        self.assertFalse(old.exists())
        row.update(path=str(old), command=["sh", "scripts/go.sh", "build", "-trimpath",
                   "-buildvcs=true", "-ldflags", "-s -w", "-o", str(old), "./cmd/happy"],
                   format="happy-native-build-verification-v2", webDistSHA256="c"*64)
        self.record.write_text(json.dumps(row))
        return binary, entry.native.digest(self.record)

    def pair_inputs(self, *, split=False):
        products, records, metadata = {}, [], {}
        for arch in ("amd64", "arm64"):
            binary, _ = self.transferred(arch)
            metadata[str(binary)] = self.metadata.return_value
            products[arch] = entry.native.digest(binary)
            if split and arch == "arm64":
                row = json.loads(self.record.read_text())
                row["webDistSHA256"] = "e"*64
                self.record.write_text(json.dumps(row))
            records.append(entry.native.digest(self.record))
        self.metadata.side_effect = lambda cmd, **kw: metadata[str(cmd[-1])]
        return ["build-from-source.py", "--stage-native-pair", "--output", str(self.output),
                "--revision", self.source["sourceCommit"], "--native-version", "v1",
                "--amd64-sha256", products["amd64"], "--arm64-sha256", products["arm64"],
                "--relocated-product-pins", ",".join(records)]

    def test_stage_transferred_pair_without_build_or_signing(self):
        argv = self.pair_inputs()
        with mock.patch.object(sys, "argv", argv):
            entry.main()
        self.assertEqual({d.name for d in self.output.iterdir()}, {"linux-amd64", "linux-arm64"})
        for arch in ("amd64", "arm64"):
            target = "linux-"+arch
            packed = self.output/target/"happy.tar.gz"
            original = self.root/("bin/packages/happy-v1-"+target)/"happy"
            with tarfile.open(packed, "r:gz") as tar:
                self.assertEqual(tar.extractfile("usr/sbin/happy").read(), original.read_bytes())
            self.assertEqual(packed.stat().st_mode & 0o777, 0o600)
        with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit):
            entry.main()
        self.run.assert_not_called()

    def test_first_record_replaced_during_second_readback(self):
        argv = self.pair_inputs()
        original = entry.verify_fresh
        record = entry.native.record_path(self.root, "v1", "amd64", "product")

        def swap(archive, expected, target, approved, pins):
            original(archive, expected, target, approved, pins)
            if target == "linux-arm64":
                other = record.with_suffix(".new")
                other.write_bytes(record.read_bytes())
                other.replace(record)

        before = record.stat().st_ino
        with mock.patch.object(entry, "verify_fresh", swap), mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit):
            entry.main()
        self.assertNotEqual(record.stat().st_ino, before)
        self.assertFalse(self.output.exists())

    def test_refuse_partial_or_changed_transferred_pair(self):
        argv = self.pair_inputs()
        for invalid in (argv[:-2], argv+argv[-2:], argv+["--target", "linux-amd64"],
                        argv[:-1]+[",".join(reversed(argv[-1].split(",")))],
                        argv[:11]+["0"*64]+argv[12:]):
            with mock.patch.object(sys, "argv", invalid), self.assertRaises(SystemExit):
                entry.main()
            self.assertFalse(self.output.exists())
        with mock.patch.object(sys, "argv", self.pair_inputs(split=True)), self.assertRaises(SystemExit):
            entry.main()
        self.assertFalse(self.output.exists())
        self.run.assert_not_called()

    def test_transferred_single_product_cli_fresh_and_upgrade(self):
        for arch, upgrade in (("amd64", False), ("arm64", True)):
            with self.subTest(arch=arch):
                binary, pin = self.transferred(arch)
                options = dict(self.options, transferred_product_sha256=pin)
                if upgrade:
                    options.update(self.predecessor(arch))
                args = [str(entry_path), "--target", "linux-"+arch, "--output", str(self.output)]
                for key, value in options.items():
                    args.extend(("--" + key.replace("_", "-"), str(value)))
                with mock.patch.object(sys, "argv", args):
                    entry.main()
                self.metadata.assert_called_with(["sh", "scripts/go.sh", "version", "-m", str(binary)],
                                                 cwd=entry.native.ROOT, text=True)
                with tarfile.open(self.output) as tar:
                    name = "payload/happy" if upgrade else "usr/sbin/happy"
                    self.assertEqual(tar.extractfile(name).read(), binary.read_bytes())
                    self.assertEqual(json.load(tar.extractfile("manifest.json"))["deviceQualification"], "not-run")
                self.output.unlink()
        self.run.assert_not_called()

    def test_transferred_record_cannot_replace_approval_or_source(self):
        binary, pin = self.transferred("amd64")
        def refuse(**opts):
            with self.assertRaises(ValueError):
                entry.build("linux-amd64", self.output, **opts)
            self.assertFalse(self.output.exists())
        refuse(**self.options)
        refuse(transferred_product_sha256=pin)
        refuse(**self.options, transferred_product_sha256=self.options["sha256"])
        refuse(**dict(self.options, sha256="f"*64), transferred_product_sha256=pin)
        alias = binary.with_name("linked")
        alias.hardlink_to(binary)
        refuse(**self.options, transferred_product_sha256=pin)
        alias.unlink()
        row = json.loads(self.record.read_text())
        for key, wrong in (("sourceTree","d"*40), ("sourceCommit","e"*40), ("sourceDateEpoch", 124),
                           ("command", ["fixture"]), ("path", row["path"].replace("amd64", "arm64")),
                           ("path", row["path"].replace("-v1-", "-v2-"))):
            altered = dict(row, **{key: wrong})
            if key == "path":
                altered["command"] = [wrong if x == row["path"] else x for x in row["command"]]
            self.record.write_text(json.dumps(altered))
            refuse(**self.options, transferred_product_sha256=entry.native.digest(self.record))
        self.record.write_text(json.dumps(row))
        self.assertEqual(entry.native.digest(self.record), pin)
        def swap():
            if self.read.call_count == 2:
                other = binary.with_name("replacement")
                other.write_bytes(binary.read_bytes())
                other.replace(binary)
            return self.source
        self.read.reset_mock()
        self.read.side_effect = swap
        refuse(**self.options, transferred_product_sha256=pin)
        self.assertEqual(self.read.call_count, 2)
        self.run.assert_not_called()

    def test_transferred_upgrade_requires_distinct_predecessor_approval(self):
        _, pin = self.transferred("arm64")
        old = self.predecessor("arm64")
        for case in (dict(old, upgrade_from=pin), dict(old, upgrade_from="0"*64),
                     dict(old, installed_init=None)):
            with self.assertRaises(ValueError):
                entry.build("linux-arm64", self.output, transferred_product_sha256=pin,
                            **self.options, **case)
            self.assertFalse(self.output.exists())
        self.run.assert_not_called()

    def test_reuse_cli_reads_real_archive_for_each_target_without_recompiling(self):
        for arch in ("amd64", "arm64"):
            binary = self.product(arch)
            output = self.output.with_name(arch + ".tar.gz")
            args = [str(entry_path), "--target", "linux-"+arch, "--output", str(output),
                    "--native-version", "v1", "--revision", self.options["revision"],
                    "--sha256", self.options["sha256"]]
            with mock.patch.object(sys, "argv", args):
                entry.main()
            self.metadata.assert_called_with(["sh", "scripts/go.sh", "version", "-m", str(binary)],
                                             cwd=entry.native.ROOT, text=True)
            with tarfile.open(output) as archive:
                self.assertEqual(archive.extractfile("usr/sbin/happy").read(), binary.read_bytes())
                manifest = json.load(archive.extractfile("manifest.json"))
                self.assertEqual(manifest["target"], "linux-"+arch)
                self.assertEqual(manifest["deviceQualification"], "not-run")
                self.assertEqual(archive.extractfile("etc/config/happy").read(),
                                 (entry_path.parent/"files/happy.config").read_bytes())
            with self.assertRaises(FileExistsError):
                entry.build("linux-"+arch, output, **self.options)
        self.run.assert_not_called()

    def test_fresh_publication_checks_the_exact_staged_file_and_consumer(self):
        self.product("arm64")
        original = entry.stage.build
        for fault in ("malformed", "replaced", "after_read", "competing", "wrong_payload"):
            paths = []
            def produce(binary, approved, target, archive):
                paths.append(archive)
                if fault == "wrong_payload":
                    other = archive.with_name("other")
                    other.write_bytes(binary.read_bytes()+b"different")
                    return original(other, entry.native.digest(other), target, archive)
                result = original(binary, approved, target, archive)
                if fault == "malformed":
                    archive.write_bytes(b"not gzip")
                elif fault == "replaced":
                    copy = archive.with_name("copy")
                    copy.write_bytes(archive.read_bytes())
                    copy.replace(archive)
                return result

            def source():
                if paths and fault == "after_read":
                    paths[0].write_bytes(b"changed")
                if paths and fault == "competing":
                    self.output.write_bytes(b"occupied")
                return self.source

            self.read.side_effect = source
            with self.subTest(fault=fault), mock.patch.object(entry.stage, "build", side_effect=produce), \
                    self.assertRaises((ValueError, FileExistsError)):
                entry.build("linux-arm64", self.output, **self.options)
            if fault == "competing":
                self.assertEqual(self.output.read_bytes(), b"occupied")
                self.output.unlink()
            else:
                self.assertFalse(self.output.exists())
        self.run.assert_not_called()

    def test_no_ambiguous_target_or_destination_before_source_or_build(self):
        base = ["--target", "linux-arm64", "--output", str(self.output)]
        for flags in (base+["--target=linux-amd64"], base+["--output", str(self.output)],
                      ["--tar", "linux-arm64", "--output", str(self.output)]):
            with self.subTest(flags=flags), mock.patch.object(sys, "argv", [str(entry_path)]+flags), \
                    mock.patch("sys.stderr"), mock.patch.object(entry, "build") as build:
                with self.assertRaises(SystemExit) as refused:
                    entry.main()
                self.assertEqual(refused.exception.code, 2)
                build.assert_not_called()
        self.read.assert_not_called()

    def test_partial_inputs_wrong_revision_pin_or_missing_record_never_rebuild(self):
        self.product("amd64")
        for key in self.options:
            partial = dict(self.options)
            partial.pop(key)
            with self.subTest(missing=key), self.assertRaises(ValueError):
                entry.build("linux-amd64", self.output, **partial)
        for changes in (dict(revision="c"*40), dict(sha256="c"*64), dict(native_version="")):
            with self.subTest(change=changes), self.assertRaises(ValueError):
                entry.build("linux-amd64", self.output, **(self.options | changes))
        self.record.unlink()
        with self.assertRaises(FileNotFoundError):
            entry.build("linux-amd64", self.output, **self.options)
        self.run.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_partial_cli_or_conflicting_pins_do_not_select_another_mode(self):
        self.product("amd64")
        args = [str(entry_path), "--target", "linux-amd64", "--output", str(self.output),
                "--native-version", "v1", "--revision", self.options["revision"]]
        for extra in ([], ["--sha256", "0"*64, "--sha256", self.options["sha256"]]):
            with self.subTest(extra=extra), mock.patch.object(sys, "argv", args+extra), mock.patch("sys.stderr"):
                with self.assertRaises(SystemExit) as refused:
                    entry.main()
                self.assertNotEqual(refused.exception.code, 0)
                self.assertFalse(self.output.exists())
        self.run.assert_not_called()

    def test_mixed_source_wrong_role_isa_or_replaced_binary_refused(self):
        binary = self.product("arm64")
        data = json.loads(self.record.read_text())
        for changes in (dict(sourceTree="f"*40), dict(kind="helper"), dict(sourceCommit="e"*40)):
            self.record.write_text(json.dumps(data | changes))
            with self.subTest(change=changes), self.assertRaises(ValueError):
                entry.build("linux-arm64", self.output, **self.options)
        self.record.write_text(json.dumps(data))
        binary.write_bytes(binary.read_bytes() + b"changed")
        with self.assertRaises(ValueError):
            entry.build("linux-arm64", self.output, **self.options)
        self.product("arm64", machine=62)
        with self.assertRaises(ValueError):
            entry.build("linux-arm64", self.output, **self.options)
        self.product("arm64")
        self.metadata.return_value = self.metadata.return_value.replace("GOARM64=v8.0", "GOARM64=v8.5")
        with self.assertRaisesRegex(ValueError, "ISA"):
            entry.build("linux-arm64", self.output, **self.options)
        self.product("arm64")
        self.read.side_effect = [self.source, dict(self.source, sourceTree="d"*40)]
        with self.assertRaisesRegex(ValueError, "Source changed"):
            entry.build("linux-arm64", self.output, **self.options)
        self.assertFalse(self.output.exists())
        self.run.assert_not_called()

    def predecessor(self, arch):
        old = self.output.with_name(arch + "-prior")
        old.write_bytes(self.executable(entry.stage.MACHINES["linux-"+arch])[:-1] + b"\x02")
        init = self.output.with_name("old.init")
        init.write_bytes((entry_path.parent/"files/happy.init").read_bytes())
        helper = self.output.with_name("old.uc")
        helper.write_bytes(entry.stage.UCI_HELPER_SOURCE.read_bytes())
        return dict(upgrade_from=entry.native.digest(old), installed_binary=old,
                    installed_init=init, installed_split_reader=helper)

    def test_reviewed_native_upgrade_only_publishes_verified_replacement(self):
        for arch in ("amd64", "arm64"):
            binary = self.product(arch)
            old = self.predecessor(arch)
            output = self.output.with_name(arch+"-upgrade.tar.gz")
            args = [str(entry_path), "--target", "linux-"+arch, "--output", str(output)]
            for key, value in (self.options | old).items():
                args.extend(("--" + key.replace("_", "-"), str(value)))
            with mock.patch.object(sys, "argv", args):
                entry.main()
            with tarfile.open(output) as archive:
                self.assertEqual(archive.getnames(), ["payload/happy", "manifest.json"])
                self.assertEqual(archive.extractfile("payload/happy").read(), binary.read_bytes())
            result = entry.stage.verify_upgrade(output, entry.native.digest(output), "linux-"+arch,
                old["installed_binary"], old["installed_init"], old["installed_split_reader"])
            self.assertEqual(result["installedBinarySha256"], old["upgrade_from"])
            self.assertEqual(result["replacementBinarySha256"], self.options["sha256"])
            self.assertEqual(result["deviceQualification"], "not-run")
        self.run.assert_not_called()

    def test_reuse_rejects_rebuild_during_final_source_check(self):
        for arch in ("amd64", "arm64"):
            for upgrade in (False, True):
                for change in ("program", "record", "same-program", "same-record"):
                    binary = self.product(arch)
                    old = self.predecessor(arch) if upgrade else {}
                    output = self.output.with_name(f"{arch}-{upgrade}-{change}.tar.gz")
                    observed = []

                    def rebuild():
                        if observed:
                            target = self.record if change.endswith("record") else binary
                            replacement = target.with_name("other")
                            data = target.read_bytes()
                            replacement.write_bytes(data if change.startswith("same-") else data + b" ")
                            replacement.chmod(target.stat().st_mode & 0o777)
                            replacement.replace(target)
                        observed.append(True)
                        return self.source

                    self.read.side_effect = rebuild
                    with self.subTest(arch=arch, upgrade=upgrade, change=change):
                        with self.assertRaises(ValueError):
                            entry.build("linux-" + arch, output, **self.options, **old)
                        self.assertEqual(len(observed), 2)
                        self.assertFalse(output.exists())
        self.run.assert_not_called()

    def test_upgrade_cannot_fall_back_or_stage_against_wrong_predecessor(self):
        self.product("amd64")
        old = self.predecessor("amd64")
        all_inputs = self.options | old
        with mock.patch.object(entry.stage, "build", side_effect=AssertionError("staged prematurely")):
            for missing in all_inputs:
                bad = all_inputs.copy()
                bad.pop(missing)
                with self.subTest(missing=missing), self.assertRaises(ValueError):
                    entry.build("linux-amd64", self.output, **bad)
            for key in ("installed_binary", "installed_init", "installed_split_reader"):
                saved = old[key].read_bytes()
                old[key].write_bytes(saved + b"changed")
                with self.subTest(key=key), self.assertRaises(ValueError):
                    entry.build("linux-amd64", self.output, **all_inputs)
                old[key].write_bytes(saved)
            wrong = self.predecessor("arm64")
            with self.assertRaises(ValueError):
                entry.build("linux-amd64", self.output, **self.options, **wrong)
        self.run.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_upgrade_rechecks_archive_and_copied_material_before_link(self):
        self.product("amd64")
        verify = entry.stage.verify_upgrade
        for fault in ("verify", "archive", "predecessor", "output"):
            old = self.predecessor("amd64")
            def change(archive, *args):
                if fault == "verify":
                    raise ValueError("readback refused")
                result = verify(archive, *args)
                if fault == "archive":
                    archive.write_bytes(b"changed")
                elif fault == "predecessor":
                    replacement = self.output.with_name("replaced.init")
                    replacement.write_bytes(old["installed_init"].read_bytes())
                    replacement.replace(old["installed_init"])
                else:
                    self.output.write_bytes(b"occupied")
                return result
            with self.subTest(fault=fault), mock.patch.object(entry.stage, "verify_upgrade", side_effect=change), \
                    self.assertRaises((ValueError, FileExistsError)):
                entry.build("linux-amd64", self.output, **self.options, **old)
            if fault == "output":
                self.assertEqual(self.output.read_bytes(), b"occupied")
            else:
                self.assertFalse(self.output.exists())

    def test_upgrade_refuses_substituted_or_shared_writer_before_self_digest(self):
        self.product("amd64")
        old = self.predecessor("amd64")
        original = entry.stage.build
        for fault in ("copy", "alias", "mode"):
            def substitute(binary, approved, target, archive, **options):
                written = original(binary, approved, target, archive, **options)
                other = archive.with_name("other")
                if fault == "copy":
                    other.write_bytes(archive.read_bytes())
                    other.replace(archive)
                elif fault == "mode":
                    archive.chmod(0o644)
                else:
                    other.hardlink_to(archive)
                return written

            with self.subTest(fault=fault), mock.patch.object(entry.stage, "build", side_effect=substitute):
                with self.assertRaises(ValueError):
                    entry.build("linux-amd64", self.output.with_name(fault), **self.options, **old)
                self.assertFalse(self.output.with_name(fault).exists())
