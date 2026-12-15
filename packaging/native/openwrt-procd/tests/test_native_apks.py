"""Real native evidence, ELF and receipt; no key, Go invocation or signing tool."""
import argparse
import importlib.util
import io
import hashlib
import shutil
import sys
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_stage import executable

path = Path(__file__).resolve().parents[1] / "build-native-apks.py"
spec = importlib.util.spec_from_file_location("native_apks", path)
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)


class APKPairCLI(unittest.TestCase):
    required = dict(native_version="fixture", version="1.2.3-r1", revision="a"*40,
                    amd64_sha256="a"*64, arm64_sha256="b"*64, public_key_sha256="c"*64,
                    amd64_host=Path("/x86"), arm64_host=Path("/arm"), signing_key=Path("/sign"),
                    public_key=Path("/pub"), output=Path("/reviewed"))
    feed = dict(ipk_host=Path("/host"), ipk_signing_key=Path("/usign"),
                ipk_public_key=Path("/trust"), ipk_public_key_sha256="d"*64)

    def argv(self, options):
        return [str(path)] + ["--" + key.replace("_", "-") + "=" + str(value)
                              for key, value in options.items()]

    def test_opkg_rebuild_does_not_nest_in_a_retained_pair_or_single_feed(self):
        script = pair.load("openwrt_ipks", path.with_name("build-native-ipks.py"))

        class Admitted(Exception):
            pass

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(script.native, "package_request", side_effect=Admitted), \
                patch.object(script.ipk, "build", side_effect=AssertionError("no signing")):
            root = Path(tmp)
            old = root / "retained"
            old.mkdir(mode=0o700)
            for label in ("x86_64", "aarch64_generic"):
                (old / label).mkdir(mode=0o700)
            (old / "openwrt-ipk-pair.json").touch()
            deep = old / "x86_64" / "other"
            deep.mkdir(mode=0o700)
            single = root / "single"
            single.mkdir(mode=0o700)
            for name in ("Packages.gz", "Packages.sig", "happy_1.2.3-r1_aarch64_generic.ipk"):
                (single / name).touch()

            def dispatch(output):
                argv = [script.__file__, *self.argv(dict(self.required, output=output))[1:]]
                with patch.object(sys, "argv", argv), patch.object(sys, "stderr", new_callable=io.StringIO):
                    script.main()

            def snapshot():
                return {p.relative_to(root): (p.stat().st_ino, p.stat().st_ctime_ns) for p in root.rglob("*")}

            original = snapshot()
            for parent in (old, old / "x86_64", old / "aarch64_generic", deep, single):
                with self.subTest(parent=parent):
                    with self.assertRaises(SystemExit) as error:
                        dispatch(parent / "rebuilt")
                    self.assertEqual(error.exception.code, 1)
            self.assertEqual(snapshot(), original)
            # A sibling root and an incomplete, unrelated directory remain eligible.
            partial = root / "other"
            partial.mkdir(mode=0o700)
            (partial / "openwrt-ipk-pair.json").touch()
            (partial / "Packages.gz").touch()
            for parent in (root, partial):
                with self.assertRaises(Admitted):
                    dispatch(parent / "rebuilt")

    def test_opkg_imagebuilders_build_verify_and_refuse_before_signing(self):
        script = pair.load("dual_ipk", path.with_name("build-native-ipks.py"))
        selection = dict(self.required, imagebuilder_release="24.10.8")
        pins = {}
        with tempfile.TemporaryDirectory() as tmp:
            for arch, board in (("amd64", "x86-64"), ("arm64", "armsr-armv8")):
                selection.pop(arch+"_host")
                name = f"openwrt-imagebuilder-24.10.8-{board}.Linux-x86_64.tar.zst"
                self.assertEqual(script.archives.IPK_OFFICIAL[arch][0], name)
                archive = Path(tmp)/name
                selection[arch+"_imagebuilder"] = archive
                with patch.dict(pair.OFFICIAL, {arch: (name, "")}):
                    def usign(put):
                        put("bin/usign", b"launcher /.usign.bin")
                        put("bin/.usign.bin", arch.encode())
                    data = self.image_tar(arch, other=usign)
                archive.write_bytes(data)
                pins[arch] = (name, hashlib.sha256(data).hexdigest())

            def run(options, *, check=False, reject=False):
                argv = self.argv(options)
                if check:
                    argv.insert(1, "--verify")
                seen = []
                def received(**args):
                    for arch in pins:
                        host = args[arch+"_host"]
                        seen.append(host)
                        self.assertEqual(script.ipk.host_usign(host).read_bytes(), b"launcher /.usign.bin")
                        self.assertEqual((host/"bin/.usign.bin").read_bytes(), arch.encode())
                        self.assertEqual({p.name for p in (host/"bin").iterdir()}, {"usign", ".usign.bin"})
                    return "fixture"
                with patch.object(sys, "argv", argv), patch.object(sys, "stderr", io.StringIO()), \
                        patch.object(sys, "stdout", io.StringIO()), \
                        patch.object(script, "verify" if check else "build", side_effect=received) as call:
                    if reject:
                        with self.assertRaises(SystemExit) as error:
                            script.main()
                        self.assertNotEqual(error.exception.code, 0)
                        call.assert_not_called()
                    else:
                        script.main()
                        call.assert_called_once()
                        self.assertTrue(all(not host.exists() for host in seen))

            # The public pins must reject both miniature inputs before decompression.
            with patch.object(script.archives, "_zstd_reader", side_effect=AssertionError):
                run(selection, reject=True)
            with patch.dict(script.archives.IPK_OFFICIAL, pins), \
                    patch.object(script.archives, "_zstd_reader", side_effect=io.BytesIO):
                run(selection)
                retained = dict(selection, pair=Path(tmp), receipt_sha256="0"*64, tree="f"*40)
                for key in ("native_version", "signing_key", "output"):
                    retained.pop(key)
                run(retained, check=True)
                run(dict(selection, amd64_host=Path(tmp)), reject=True)
                run(dict(selection, amd64_imagebuilder=selection["arm64_imagebuilder"],
                         arm64_imagebuilder=selection["amd64_imagebuilder"]), reject=True)
                arm = selection["arm64_imagebuilder"]
                raw = arm.read_bytes()
                arm.write_bytes(selection["amd64_imagebuilder"].read_bytes())
                run(selection, reject=True)
                with patch.dict(script.archives.IPK_OFFICIAL, {"arm64": (arm.name, pins["amd64"][1])}):
                    run(selection, reject=True)  # Wrong architecture inside a correctly named test archive.
                arm.write_bytes(raw[:-1])
                run(retained, check=True, reject=True)
                # Even with a test pin for the truncated body, the tar must parse.
                arm.write_bytes(raw[:700])
                script.archives.IPK_OFFICIAL["arm64"] = (arm.name, hashlib.sha256(raw[:700]).hexdigest())
                run(selection, reject=True)

    def image_tar(self, arch, *, link="libfakeroot.so.0", other=None, omit=None):
        import tarfile
        base = pair.OFFICIAL[arch][0].removesuffix(".tar.zst") + "/staging_dir/host/"
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:") as tar:
            def put(name, data=b"x", kind=tarfile.REGTYPE, dest=""):
                row = tarfile.TarInfo(base + name)
                row.mode, row.type, row.linkname, row.size = 0o755, kind, dest, len(data)
                tar.addfile(row, io.BytesIO(data))
            for name in ("apk","fakeroot","faked"):
                put("bin/"+name, b"launcher /."+name.encode()+b".bin")
                if name != omit:
                    put("bin/."+name+".bin", arch.encode())
            put("lib/libfakeroot.so.0", b"library")
            put("lib/libfakeroot.so", b"", tarfile.SYMTYPE, link)
            put("lib/alias", b"", tarfile.LNKTYPE, base+"lib/libfakeroot.so.0")
            put("lib/runas.so")
            put("lib/ld-linux-x86-64.so.2")
            put("bin/unrelated")
            if other:
                other(put)
        return stream.getvalue()

    def test_fallback_zstd_rewind_and_validate_every_frame(self):
        try:
            import zstandard as z
        except ImportError:
            self.skipTest("optional zstandard not installed")
        if (z.__version__, z.backend) != ("0.25.0", "cext"):
            self.skipTest("requires pinned zstandard C extension")
        compressor = z.ZstdCompressor(write_checksum=True, write_content_size=False)
        a, b = b"first"*120000, bytes(range(256))*517
        x, y = compressor.compress(a), compressor.compress(b)
        with patch.dict(sys.modules, {"compression": None}):
            with pair._zstd_reader(x+y) as stream:
                self.assertEqual(stream.read(), a+b)
                self.assertTrue(stream.seekable())
                self.assertEqual(stream.seek(0), 0)
                self.assertEqual(stream.read(27), a[:27])
                self.assertEqual(stream.seek(len(a)-8), len(a)-8)
                self.assertEqual(stream.read(20), a[-8:]+b[:12])
                self.assertEqual(stream.seek(7), 7)
                self.assertEqual(stream.read(), (a+b)[7:])
            for bad in (b"", x[:-1], x+y[:-1], x+b"trailing bytes", x+y[:-1]+bytes([y[-1]^1])):
                with self.subTest(size=len(bad)), self.assertRaises((ValueError, EOFError)):
                    with pair._zstd_reader(bad) as stream:
                        stream.read()
            with patch.object(pair, "_FALLBACK_MAX", len(a)):
                with pair._zstd_reader(x) as stream:
                    self.assertEqual(stream.read(), a)
                with self.assertRaises(ValueError):
                    with pair._zstd_reader(x+y) as stream:
                        stream.read()
            with patch.object(z, "__version__", "0.24.0"), self.assertRaises(SystemExit):
                pair._zstd_reader(x)

    def test_fallback_rle_bound_and_real_rewound_projector(self):
        try:
            import zstandard as z
        except ImportError:
            self.skipTest("optional zstandard not installed")
        if (z.__version__, z.backend) != ("0.25.0", "cext"):
            self.skipTest("requires pinned zstandard C extension")
        # One 518-byte frame with 128 RLE blocks of 128 KiB each; no size hint.
        frame = bytes.fromhex("28b52ffd0038") + bytes.fromhex("02001061")*127 + bytes.fromhex("03001061")
        sizes = [len(block) for block in pair._fallback_blocks(z, frame)]
        self.assertEqual(sum(sizes), 16 << 20)
        self.assertLessEqual(max(sizes), 12 * (128 << 10))
        with self.assertRaises(ValueError), pair._fallback_reader(frame[:5]+b"\x90"+frame[6:]) as stream:
            stream.read(1)  # A declared 256 MiB window exceeds the C decoder cap.
        preview = pair.load("zstd_preview", path.with_name("stage-unsigned-apks.py"))
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules, {"compression": None}):
            root = Path(tmp).resolve()
            name = pair.OFFICIAL["arm64"][0]
            image = root/name
            options = argparse.Namespace(imagebuilder=image)
            raw = self.image_tar("arm64")
            compressed = z.compress(raw[:2000])+z.compress(raw[2000:])
            for data in (compressed[:-1], compressed+b"junk", compressed):
                image.write_bytes(data)
                with patch.dict(preview.pair.OFFICIAL, {"arm64": (name, hashlib.sha256(data).hexdigest())}):
                    if data != compressed:
                        with self.assertRaises((ValueError, EOFError)):
                            preview.project(options, root, [], only="arm64")
                        self.assertFalse((root/"arm64").exists())
                    else:
                        preview.project(options, root, [], only="arm64")
                        self.assertEqual((root/"arm64/bin/.apk.bin").read_bytes(), b"arm64")

    def test_imagebuilder_zstd_round_trip_without_executing_tools(self):
        try:
            from compression import zstd
        except ImportError:
            try:
                import zstandard as zstd
            except ImportError:
                self.skipTest("requires a supported zstd decoder")
            if (zstd.__version__, zstd.backend) != ("0.25.0", "cext"):
                self.skipTest("requires pinned zstandard C extension")
        with tempfile.TemporaryDirectory() as tmp, pair.ExitStack() as scope:
            root = Path(tmp).resolve()
            selection = dict(imagebuilder_release="25.12.6", amd64_host=None, arm64_host=None)
            official = {}
            for arch, (name, _) in pair.OFFICIAL.items():
                raw = zstd.compress(self.image_tar(arch))
                (root/name).write_bytes(raw)
                official[arch] = name, hashlib.sha256(raw).hexdigest()
                selection[arch+"_imagebuilder"] = root/name
            with patch.dict(pair.OFFICIAL, official):
                pair._official_hosts(selection, scope)
            for arch in official:
                self.assertEqual((selection[arch+"_host"]/"bin/.apk.bin").read_bytes(), arch.encode())

    def test_select_official_archives_before_existing_build_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            options = dict(self.required, imagebuilder_release="25.12.6")
            official = {}
            for arch in ("amd64","arm64"):
                del options[arch+"_host"]
                name = pair.OFFICIAL[arch][0]
                source = root/name
                source.write_bytes(self.image_tar(arch))
                official[arch] = name, hashlib.sha256(source.read_bytes()).hexdigest()
                options[arch+"_imagebuilder"] = source
            def consume(**selected):
                for arch in official:
                    host = selected.pop(arch+"_host")
                    pair.apk.packaging_tools(host)
                    self.assertEqual((host/"bin/.apk.bin").read_bytes(), arch.encode())
                    self.assertEqual((host/"bin/apk").read_bytes(), b"launcher /.apk.bin")
                    self.assertEqual((host/"lib/libfakeroot.so").read_bytes(), b"library")
                    self.assertEqual((host/"lib/alias").read_bytes(), b"library")
                    self.assertFalse(any(p.is_symlink() for p in host.rglob("*")))
                    self.assertFalse((host/"bin/unrelated").exists())
                self.assertEqual(selected["version"], self.required["version"])
                self.assertNotIn("imagebuilder_release", selected)
                return pair.BuiltPair({}, "f"*64, None)
            def dispatch(values):
                with patch.object(sys, "argv", self.argv(values)), patch.object(sys, "stdout", io.StringIO()), \
                        patch.object(sys, "stderr", io.StringIO()):
                    pair.main()
            with patch.object(pair, "build", side_effect=consume) as launch, \
                    patch.object(pair, "_zstd_reader", side_effect=io.BytesIO) as decoder:
                # Real built-in pins reject unsigned fixture data before decompressing.
                with self.assertRaises(SystemExit):
                    dispatch(options)
                decoder.assert_not_called()
                with patch.dict(pair.OFFICIAL, official):
                    for change in ({"amd64_host":root}, {"imagebuilder_release":"24.10"},
                                   {"arm64_imagebuilder":options["amd64_imagebuilder"]}):
                        with self.assertRaises(SystemExit):
                            dispatch(dict(options, **change))
                    broken = options["arm64_imagebuilder"]
                    other = broken.with_name("renamed")
                    broken.rename(other)
                    broken.symlink_to(other)
                    with self.assertRaises(SystemExit):
                        dispatch(options)
                    broken.unlink()
                    other.rename(broken)
                    partial = options.copy()
                    del partial["arm64_imagebuilder"]
                    with self.assertRaises(SystemExit):
                        dispatch(partial)
                    launch.assert_not_called()
                    dispatch(options)
                    launch.assert_called_once()
                    self.assertFalse(launch.call_args.kwargs["amd64_host"].exists())
                    options["arm64_imagebuilder"].write_bytes(b"different")
                    with self.assertRaises(SystemExit):
                        dispatch(options)
                    launch.assert_called_once()

    def test_private_imagebuilder_projection_refuses_nonlocal_or_ambiguous_members(self):
        import tarfile
        for raw in (self.image_tar("amd64", omit="apk"),
                    self.image_tar("amd64", link="libfakeroot.so"),
                    self.image_tar("amd64", link="../bin/unrelated"),
                    self.image_tar("amd64", link="/other"),
                    self.image_tar("amd64", link="../outside/tool"),
                    self.image_tar("amd64", other=lambda put: put("bin/apk")),
                    self.image_tar("amd64", other=lambda put: put("lib/special", b"", tarfile.FIFOTYPE)),
                    self.image_tar("amd64", other=lambda put: put("bin/apk/child")),
                    self.image_tar("arm64")):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                pair._project_tools(io.BytesIO(raw), "amd64", Path(tmp)/"host")

    def test_dispatch_preserves_reviewed_inputs(self):
        for extra in ({}, self.feed, dict(self.feed, ipk_target="linux-arm64")):
            options = dict(self.required, **extra)
            with self.subTest(feed=list(extra)), patch.object(sys, "argv", self.argv(options)), \
                    patch.object(pair, "build") as build, patch.object(pair.native, "digest"), \
                    patch.object(sys, "stdout", new_callable=io.StringIO):
                pair.main()
                expected = dict.fromkeys([*self.feed, "ipk_target", "ipk_amd64_host", "ipk_arm64_host"])
                expected.update(options)
                build.assert_called_once_with(**expected)

    def test_reject_duplicate_or_empty_inputs_before_build(self):
        options = dict(self.required, **self.feed, ipk_target="linux-arm64")
        for key, value in options.items():
            flag = "--" + key.replace("_", "-")
            other = dict(version="9.8.7-r3", output="/other", ipk_target="linux-amd64").get(key, str(value))
            rest = {k: v for k, v in options.items() if k != key}
            for tail in ([flag, other], [flag + "=" + str(value)], [flag + "="]):
                argv = self.argv(rest if tail == [flag + "="] else options) + tail
                with self.subTest(tail=tail), patch.object(sys, "argv", argv), \
                        patch.object(sys, "stderr", new_callable=io.StringIO), \
                        patch.object(sys, "stdout", new_callable=io.StringIO), \
                        patch.object(pair, "build") as build, patch.object(pair.native, "digest") as digest:
                    with self.assertRaises(SystemExit) as exc:
                        pair.main()
                    self.assertEqual(exc.exception.code, 2)
                    build.assert_not_called()
                    digest.assert_not_called()


class NativeAPKs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.output = self.root / "release"
        self.source = dict(sourceCommit="a"*40, sourceTree="b"*40, sourceDateEpoch=37)
        self.public = self.root / "fixture.pem"
        self.public.write_bytes(b"not a real key")
        self.options = dict(native_version="fixture", version="1.2.3-r1", revision=self.source["sourceCommit"],
                            amd64_host=self.root/"x86", arm64_host=self.root/"arm",
                            signing_key=self.root/"not-present", public_key=self.public,
                            public_key_sha256=pair.native.digest(self.public), output=self.output)
        self.patch(pair, "ROOT", new=self.root)
        self.identity = self.patch(pair.native, "source_identity", return_value=self.source)
        compiler = "go" + (pair.native.ROOT/".go-version").read_text().strip()
        metadata = self.metadata = {}
        self.records = {}
        for arch, machine in (("amd64", 62), ("arm64", 183)):
            for name in ("bin/apk", "bin/fakeroot", "bin/faked", "lib/libfakeroot.so"):
                tool = self.options[arch + "_host"] / name
                tool.parent.mkdir(parents=True, exist_ok=True)
                tool.touch(mode=0o700)
            program = self.root / ("bin/packages/happy-fixture-linux-" + arch) / "happy"
            program.parent.mkdir(parents=True)
            program.write_bytes(executable(machine))
            env = pair.native.target_environment("linux", arch)
            settings = {**env, "vcs": "git", "vcs.modified": "false", "vcs.revision": self.source["sourceCommit"]}
            metadata[str(program)] = ("happy: " + compiler + "\n\tpath\thappy.local/happy/cmd/happy\n" +
                                      "".join("\tbuild\t" + k + "=" + v + "\n" for k, v in settings.items()))
            record = dict(format="happy-native-build-verification-v1", kind="product",
                          scope="compile-and-metadata-only", **self.source, command=["go", "build"],
                          environment=env, exit=0, path=str(program), sha256=pair.native.digest(program),
                          size=program.stat().st_size, goVersion=compiler, buildSettings=settings)
            p = pair.native.record_path(self.root, "fixture", arch, "product")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(record))
            self.records[arch] = p
            self.options[arch + "_sha256"] = record["sha256"]
        source = pair.apk.REPO
        self.docs = ("THIRD_PARTY_NOTICES.md", "docs/terminal/xterm-LICENSE.txt")
        self.licenses = "docs/reference/licenses"
        names = list(self.docs) + [p.relative_to(source).as_posix()
                                   for p in (source/self.licenses).rglob("*")
                                   if p.is_file() and p.name != ".DS_Store"]
        def entry(name):
            data = (source/name).read_bytes()
            blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
            return f"100644 blob {blob}\t{name}\0".encode()
        self.listing = b"".join(map(entry, sorted(names)))

        def output(argv, **kwargs):
            if argv[0] == "git":
                self.assertEqual(argv, ["git", "--no-optional-locks", "--no-replace-objects", "ls-tree",
                                        "-rz", self.source["sourceCommit"], "--", *self.docs, self.licenses])
                self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
                return self.listing
            if "fresh_root" in self.options:
                program = Path(argv[-1])
                return metadata[str(self.root/"bin/packages"/program.parent.name/"happy")]
            return metadata[argv[-1]]
        self.patch(pair.native.subprocess, "check_output", side_effect=output)
        self.real_build = pair.apk.build
        self.builder = self.patch(pair.apk, "build", side_effect=self.package)

    def patch(self, obj, name, **kwargs):
        ctx = patch.object(obj, name, **kwargs)
        self.addCleanup(ctx.stop)
        return ctx.start()

    def package(self, binary, approved, version, host, key, public, dest, target):
        arch = target.removeprefix("linux-")
        self.assertEqual(host, self.options[arch + "_host"])
        self.assertEqual(version, "1.2.3-r1")
        self.assertEqual(approved, pair.native.digest(binary))
        self.assertEqual(public.read_bytes(), b"not a real key")
        self.assertEqual(binary.read_bytes(), executable(62 if arch == "amd64" else 183))
        dest.write_bytes(b"local fixture " + binary.read_bytes())
        return pair.native.digest(dest)

    def fresh_archives(self):
        self.transferred_records()
        root = self.root/"fresh"
        root.mkdir(mode=0o700)
        pins = []
        for arch in ("amd64", "arm64"):
            target = "linux-" + arch
            path = self.records[arch]
            data = json.loads(path.read_bytes())
            data.update(format="happy-native-build-verification-v2", webDistSHA256="6"*64)
            path.write_bytes(pair.native.json_bytes(data))
            binary = self.root/"bin/packages"/("happy-fixture-" + target)/"happy"
            archive = root/target/"happy.tar.gz"
            archive.parent.mkdir(mode=0o700)
            pair.apk.STAGE.build(binary, data["sha256"], target, archive)
            pins.append(pair.native.digest(archive))
            binary.unlink()
        self.options.update(fresh_root=root, fresh_pins=",".join(pins), relocated_product_pins=self.record_pins())
        return root

    def unsigned_preview(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = self.options["output"] = Path(tmp.name).resolve() / "preview"
        script = pair.load("native_ipks", path.with_name("build-native-ipks.py"))
        self.patch(script, "ROOT", new=self.root)
        self.patch(script, "native", new=pair.native)
        self.patch(script.ipk, "build", side_effect=AssertionError("no feed signing"))
        self.patch(script.ipk, "host_usign", side_effect=AssertionError("no signing tools"))
        self.fresh_archives()
        self.options["tree"] = self.source["sourceTree"]
        for name in ("amd64_host", "arm64_host", "public_key", "public_key_sha256", "signing_key"):
            self.options.pop(name)

        def offline(program):
            key = str(self.root / "bin/packages" / program.parent.name / "happy")
            return self.metadata[key]

        self.patch(pair.native, "offline_go_metadata", side_effect=offline)

        def run(*extra, reject=False):
            argv = [script.__file__, "--stage-unsigned", *extra]
            for key, value in self.options.items():
                argv.extend(["--" + key.replace("_", "-"), str(value)])
            with patch.object(sys, "argv", argv), patch.object(sys, "stdout", io.StringIO()) as out, \
                    patch.object(sys, "stderr", io.StringIO()):
                if reject:
                    with self.assertRaises(SystemExit) as error:
                        script.main()
                    self.assertNotEqual(error.exception.code, 0)
                    self.assertEqual(out.getvalue(), "")
                else:
                    script.main()
            return out.getvalue()
        return script, run

    def test_unsigned_ipks_are_exact_packages_not_feeds(self):
        script, run = self.unsigned_preview()
        text = run()
        receipt = self.output / "review/UNSIGNED.json"
        self.assertEqual(text, "unsigned_openwrt_ipks_sha256 " + pair.native.digest(receipt) + "\n")
        doc = json.loads(receipt.read_bytes())
        self.assertEqual(doc["format"], "happy-openwrt-24.10-unsigned-ipks-v1")
        self.assertEqual((doc["source"], doc["tree"], doc["nativeVersion"], doc["version"]),
                         ("a"*40, "b"*40, "fixture", "1.2.3-r1"))
        self.assertEqual(doc["webDistSHA256"], "6"*64)
        files = {receipt}
        for i, (arch, label) in enumerate((("amd64", "x86_64"), ("arm64", "aarch64_generic"))):
            target = "linux-" + arch
            artifact = self.output / label / ("happy_1.2.3-r1_" + label + ".ipk")
            files.add(artifact)
            pin = self.options["fresh_pins"].split(",")[i]
            program = self.options[arch+"_sha256"]
            given = script.ipk.APK.FreshArchive(self.options["fresh_root"]/target/"happy.tar.gz", pin)
            with script.ipk.APK.source_notices(self.options["revision"]):
                packed, index = script.ipk.make_ipk(given, program, "1.2.3-r1", target)
                self.assertEqual(artifact.read_bytes(), packed)
                self.assertEqual(script.ipk.verify_split_reader_member(packed, index, target), program)
            self.assertEqual(doc["artifacts"][arch], dict(architecture=label, filename=artifact.name,
                sha256=pair.native.digest(artifact), size=len(packed), binarySha256=program,
                archiveSha256=pin, recordSha256=pair.native.digest(self.records[arch])))
        self.assertEqual({p for p in self.output.rglob("*") if p.is_file()}, files)
        run(reject=True)
        self.assertEqual(pair.native.digest(receipt), text.split()[-1])
        self.assertFalse(list((self.root/"bin/packages").rglob("happy")))

    def test_unsigned_ipks_refuse_unbound_inputs_and_drift(self):
        script, run = self.unsigned_preview()
        for option in ("fresh_pins", "relocated_product_pins", "revision", "tree", "amd64_sha256", "arm64_sha256"):
            original = self.options.pop(option)
            run(reject=True)
            self.options[option] = original
        for option, wrong in (("tree", "c"*40), ("version", "2.1"), ("native_version", "wrong"),
                              ("amd64_sha256", "f"*64), ("fresh_pins", "a"*64),
                              ("relocated_product_pins", self.record_pins()[::-1])):
            with self.subTest(option=option):
                original = self.options[option]
                self.options[option] = wrong
                run(reject=True)
                self.options[option] = original
                self.assertFalse(self.output.exists())
        for opt in ("--signing-key", "--amd64-host", "--version"):
            run(opt, "wrong", reject=True)
        original = script.ipk.make_ipk
        def swapped(*args):
            data, index = original(*args)
            return data, index.replace(b"happy_1.2.3-r1_", b"happy_1.2.3-r2_")
        with patch.object(script.ipk, "make_ipk", side_effect=swapped):
            run(reject=True)
        self.assertFalse(self.output.exists())
        def changed(*args):
            result = original(*args)
            self.records["amd64"].write_bytes(b"changed")
            return result
        with patch.object(script.ipk, "make_ipk", side_effect=changed):
            run(reject=True)
        self.assertFalse(self.output.exists())

    def test_fresh_pair_combined_without_exposed_programs(self):
        self.combined()
        self.fresh_archives()
        output = self.transferred_cli(pair)
        self.assertIn("openwrt_pair_sha256", output)
        self.assertIn("openwrt_ipk_pair_sha256", output)
        self.assertEqual(len(list(self.output.rglob("*.ipk"))), 2)
        for call in self.builder.call_args_list:
            self.assertFalse(call.args[0].exists())
        self.assertEqual(self.builder.call_count, 2)
        self.assertFalse(list((self.root/"bin/packages").rglob("happy")))

    def test_fresh_pair_apks_standalone(self):
        self.fresh_archives()
        self.assertIn("openwrt_pair_sha256", self.transferred_cli(pair))
        self.assertEqual(len(list(self.output.glob("*.apk"))), 2)
        self.assertFalse((self.output/"opkg-24.10").exists())

    def test_fresh_pair_ipks_standalone(self):
        module, _ = self.opkg_pair()
        self.fresh_archives()
        self.assertIn("openwrt_ipk_pair_sha256", self.transferred_cli(module))
        self.assertEqual(len(list(self.output.rglob("*.ipk"))), 2)

    def test_fresh_pair_refuses_ambiguous_or_divergent_inputs(self):
        root = self.fresh_archives()
        def refuse():
            with patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
                self.transferred_cli(pair)
            self.builder.assert_not_called()
            self.assertFalse(self.output.exists())

        for name in ("fresh_pins", "fresh_root", "relocated_product_pins"):
            value = self.options.pop(name)
            refuse()
            self.options[name] = value
        archive = root/"linux-amd64/happy.tar.gz"
        archive.chmod(0o644)
        refuse()
        archive.chmod(0o600)
        raw = self.root/"bin/packages/happy-fixture-linux-amd64/happy"
        raw.write_bytes(executable(62))
        refuse()
        raw.unlink()
        pins = self.options["fresh_pins"]
        self.options["fresh_pins"] = ",".join(reversed(pins.split(",")))
        refuse()
        self.options["fresh_pins"] = pins
        record = self.records["arm64"]
        original = json.loads(record.read_bytes())
        for change in (dict(webDistSHA256="7"*64), dict(sourceTree="c"*40), dict(sourceCommit="c"*40),
                       dict(format="happy-native-build-verification-v1")):
            changed = {**original, **change}
            if "format" in change:
                del changed["webDistSHA256"]
            record.write_bytes(pair.native.json_bytes(changed))
            self.options["relocated_product_pins"] = self.record_pins()
            refuse()
        record.write_bytes(pair.native.json_bytes(original))
        self.options["relocated_product_pins"] = self.record_pins()
        bad = root/"linux-arm64/happy.tar.gz"
        bad.write_bytes(bad.read_bytes()+b"extra bytes")
        self.options["fresh_pins"] = pins[:65]+pair.native.digest(bad)
        refuse()

    def test_unsigned_four_packages_one_native_pair(self):
        ipks, run = self.unsigned_preview()
        run()
        original = self.output
        preview = pair.load("unsigned_four", path.with_name("stage-unsigned-apks.py"))
        self.patch(preview, "ROOT", new=self.root)
        self.patch(preview, "native", new=pair.native)
        self.patch(preview, "project")
        def fake_preview(host, work, archive, approved, target, version, observed):
            data = b"opaque apk " + target.encode()
            return data, hashlib.sha256(data).hexdigest()
        self.patch(preview, "preview", side_effect=fake_preview)
        out = original.with_name("four")
        self.options.update(imagebuilder_release="25.12.6", amd64_imagebuilder="/test-amd64",
                            arm64_imagebuilder="/test-arm64", output=out, include_ipks="24.10")
        def refuse():
            with patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
                self.transferred_cli(preview)
            self.assertFalse(out.exists())
        for wrong in (dict(include_ipks="25.12"), dict(signing_key="unused"),
                      dict(fresh_pins=",".join(reversed(self.options["fresh_pins"].split(","))))):
            with patch.dict(self.options, **wrong):
                refuse()
        make = ipks.ipk.make_ipk
        def different_version(source, approved, version, target):
            return make(source, approved, "9.0.0-r0" if target == "linux-arm64" else version, target)
        with patch.object(preview.pair, "load", return_value=ipks):
            with patch.object(ipks.ipk, "make_ipk", side_effect=different_version):
                refuse()
            with patch.object(ipks.ipk, "verify_split_reader_member", side_effect=[
                    self.options["amd64_sha256"], self.options["amd64_sha256"]]):
                refuse()
            produce = ipks.unsigned_packages
            def extra(*args):
                rows, copies = produce(*args)
                copies["extra"] = copies["x86_64"]
                return rows, copies
            with patch.object(ipks, "unsigned_packages", side_effect=extra):
                refuse()
            link = original.with_name("alias")
            link.symlink_to(original, target_is_directory=True)
            with patch.dict(self.options, output=link/"preview"):
                refuse()
            self.assertFalse((original/"preview").exists())
            retained = original.with_name("retained")
            retained.mkdir(mode=0o700)
            for name in ("Packages.gz", "Packages.sig", "happy_1.2.3-r1_x86_64.ipk"):
                (retained/name).touch()
            with patch.dict(self.options, output=retained/"new"):
                refuse()
            self.assertFalse((retained/"new").exists())
        msg = self.transferred_cli(preview)
        receipt = out/"review/UNSIGNED.json"
        self.assertEqual(msg.split(), ["unsigned_openwrt_apks_ipks_sha256", pair.native.digest(receipt)])
        doc = json.loads(receipt.read_bytes())
        self.assertEqual(doc["format"], "happy-openwrt-25.12-24.10-unsigned-v1")
        self.assertIs(doc["signed"], False)
        self.assertEqual(doc["deviceQualification"], "not-run")
        expected = {receipt}
        for arch, label in (("amd64", "x86_64"), ("arm64", "aarch64_generic")):
            apk = doc["artifacts"]["apk"][arch]
            ipk = doc["artifacts"]["ipk"][arch]
            self.assertEqual(ipk["architecture"], label)
            for field in ("binarySha256", "recordSha256", "archiveSha256"):
                self.assertEqual(apk[field], ipk[field])
            for kind, item in (("apk", apk), ("ipk", ipk)):
                file = out/(kind+"-"+label)/item["filename"]
                self.assertEqual(item["sha256"], pair.native.digest(file))
                self.assertEqual(item["size"], file.stat().st_size)
                expected.add(file)
            self.assertEqual((out/("ipk-"+label)/ipk["filename"]).read_bytes(),
                             (original/label/ipk["filename"]).read_bytes())
        self.assertEqual(expected, {file for file in out.rglob("*") if file.is_file()})
        with patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
            self.transferred_cli(preview)
        self.assertEqual(msg.split()[1], pair.native.digest(receipt))

    def test_unsigned_apk_stream_projection_and_preview(self):
        from test_current_apk_readback import shape
        preview = pair.load("private_apks", path.with_name("stage-unsigned-apks.py"))
        self.patch(preview, "ROOT", new=self.root)
        self.patch(preview, "native", new=pair.native)
        self.patch(preview.apk, "read_signing_key", side_effect=AssertionError("no signing inputs"))
        self.patch(preview.apk, "verify_signed_fd", side_effect=AssertionError("no trusted verification"))
        self.patch(pair.native, "offline_go_metadata", side_effect=lambda p:
                   self.metadata[str(self.root/"bin/packages"/p.parent.name/"happy")])
        self.fresh_archives()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.output = Path(temp.name).resolve()/"preview"
        self.options.update(tree="b"*40, output=self.output, imagebuilder_release="25.12.6")
        for key in ("amd64_host","arm64_host","signing_key","public_key","public_key_sha256"):
            del self.options[key]
        pins = {}
        for arch, (name, _) in preview.pair.OFFICIAL.items():
            archive = self.root/name
            archive.write_bytes(APKPairCLI().image_tar(arch))
            pins[arch] = name, pair.native.digest(archive)
            self.options[arch+"_imagebuilder"] = archive
        calls = []
        fault = None
        def run(argv, **kwargs):
            self.assertNotIn("--sign-key", argv)
            self.assertIn("mkpkg", argv)
            self.assertNotIn("--allow-untrusted", argv)
            root = Path(argv[argv.index("--files")+1])
            target = "linux-" + root.parent.name
            calls.append(target)
            if "scratch_root" in self.options:
                self.assertIn(self.options["scratch_root"], root.parents)
            output = Path(argv[argv.index("--output")+1])
            if fault == "alias":
                output.symlink_to(root/"etc/config/happy")
            else:
                output.write_bytes(b"" if fault == "empty" else b"simulated opaque package")
        def dump(argv, env, fd):
            self.assertEqual(argv, [str(Path(env["STAGING_DIR_HOST"])/"bin/apk"), "--no-network",
                                    "--no-cache", "--no-logfile", "--repositories-file", "/dev/null",
                                    "--keys-dir", str(Path(env["HOME"])/"empty"), "adbdump", "--format",
                                    "json", f"/proc/self/fd/{fd}"])
            self.assertEqual(list((Path(env["HOME"])/"empty").iterdir()), [])
            root = Path(env["HOME"])/"root"
            docs = {p.relative_to(root).as_posix():p.read_bytes() for p in (root/"usr/share/doc").rglob("*")
                    if p.is_file()}
            if fault == "changed":
                original = Path(argv[-1]).resolve()
                original.write_bytes(b"changed")
            raw = shape(calls[-1], self.options["version"], fault, staged_docs=docs,
                        package_list=(root/"lib/apk/packages/happy.list").read_bytes())
            if fault == "large-metadata":
                return raw.ljust(preview.apk.MAX_ADBDUMP+1, b" ")
            return raw
        self.patch(preview.subprocess, "run", side_effect=run)
        reader = self.patch(preview.apk, "bounded_adbdump", side_effect=dump)
        decoder = self.patch(preview.pair, "_zstd_reader", side_effect=io.BytesIO)
        def refused():
            with patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
                self.transferred_cli(preview)
            self.assertFalse(self.output.exists())
        refused()
        decoder.assert_not_called()
        with patch.dict(preview.pair.OFFICIAL, pins):
            with patch.object(preview, "MAX_TAR", 100):
                refused()
            class NotSeekable(io.BytesIO):
                def seekable(self):
                    return False
            with patch.object(preview.pair, "_zstd_reader", side_effect=NotSeekable):
                refused()
            with patch.dict(preview.pair.OFFICIAL, arm64=(pins["arm64"][0], "0"*64)):
                decoder.reset_mock()
                refused()
                decoder.assert_not_called()
            with patch.dict(self.options, signing_key="not-accepted"):
                refused()
            with patch.dict(self.options, amd64_host="not-accepted"):
                refused()
            with patch.dict(self.options, arm64_imagebuilder=self.options["amd64_imagebuilder"]):
                refused()
            bad = self.options["arm64_imagebuilder"]
            original = bad.read_bytes()
            bad.write_bytes(APKPairCLI().image_tar("arm64", link="../bin/unrelated"))
            with patch.dict(preview.pair.OFFICIAL, arm64=(bad.name, pair.native.digest(bad))):
                refused()
            bad.write_bytes(original)
            self.assertFalse(calls)
            for fault in ("empty", "alias"):
                refused()
                with patch.dict(self.options, include_ipks="24.10"):
                    refused()
            fault = None
            with patch.object(preview.apk, "MAX_APK", len(b"simulated opaque package")):
                refused()
            reader.assert_not_called()
            for fault in ("changed", "wrong-size-init", "missing-doc", "wrong-mode-init",
                          "traversal", "large-metadata"):
                with self.subTest(fault=fault):
                    refused()
            fault = None
            calls.clear()
            text = self.transferred_cli(preview)
            self.assertEqual(calls, ["linux-amd64", "linux-arm64"])
            receipt = self.output/"review/UNSIGNED.json"
            self.assertEqual(text.split(), ["unsigned_openwrt_apks_sha256", pair.native.digest(receipt)])
            self.assertFalse(json.loads(receipt.read_bytes())["signed"])
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.output.rglob("*") if p.is_file()))
            files = {p.name for p in self.output.rglob("*") if p.is_file()}
            self.assertEqual(files, {"happy-1.2.3-r1-x86_64.apk","happy-1.2.3-r1-aarch64_generic.apk","UNSIGNED.json"})

            scratch = self.scratch()
            other = self.output.with_name("alternate")
            with patch.dict(self.options, output=other), self.no_default_scratch():
                with self.assertRaises(SystemExit):
                    self.transferred_cli(preview)
                self.assertFalse(other.exists())
                with patch.dict(self.options, scratch_root=scratch):
                    self.assertEqual(text, self.transferred_cli(preview))
            self.assertEqual((other/"review/UNSIGNED.json").read_bytes(), receipt.read_bytes())
            self.assertEqual(list(scratch.iterdir()), [])

            four = self.output.with_name("quartet")
            with patch.dict(self.options, include_ipks="24.10", output=four):
                with patch.object(preview.apk, "MAX_APK", len(b"simulated opaque package")), \
                        patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
                    self.transferred_cli(preview)
                self.assertFalse(four.exists())
                self.transferred_cli(preview)
                self.assertEqual(len(list(four.rglob("*.ipk"))), 2)
                for item in self.output.rglob("*.apk"):
                    self.assertEqual(item.read_bytes(), (four/("apk-"+item.parent.name)/item.name).read_bytes())

    def no_default_scratch(self):
        original = tempfile.TemporaryDirectory
        def limited(*args, **kwargs):
            if kwargs.get("dir") in (None, "/tmp"):
                raise OSError(28, "fixture: no temporary space")
            return original(*args, **kwargs)
        return patch.object(tempfile, "TemporaryDirectory", side_effect=limited)

    def scratch(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()/"scratch"
        root.mkdir(mode=0o700)
        return root

    def test_private_preview_compares_bound_backing_paths(self):
        preview = pair.load("bound_preview", path.with_name("stage-unsigned-apks.py"))
        rows = [line.split() for line in (
            "190 1 254:16 / /workspace ro",
            "214 1 254:16 /scratch/team /workspace/team rw",
            "177 1 0:39 / /tmp ro",
            "201 1 0:39 / /tmp rw",
            "215 1 254:16 /scratch/team/source /checkout ro",
            "216 1 254:16 /scratch/team/input /fresh ro",
            "217 1 254:16 /scratch/team/out /dest rw",
        )]
        def check(mount, folder, lines=rows):
            preview.check_backing(lines, [(mount, Path(folder), "0:39" if mount == "201" else "254:16"),
                                          ("215", Path("/checkout"), "254:16"),
                                          ("216", Path("/fresh"), "254:16"),
                                          ("217", Path("/dest"), "254:16")])
        check("214", "/workspace/team/scratch")
        check("201", "/tmp/scratch")
        for folder in ("source/work", "input/work", "out", "out/child", "."):
            with self.subTest(folder=folder), self.assertRaises(ValueError):
                check("214", "/workspace/team/"+folder)
        for invalid in (rows[1:], rows + [rows[1]], rows + ["222 1 254:16 /scratch/team/scratch /checkout/sub ro".split()]):
            with self.assertRaises(ValueError):
                check("214" if len(invalid) >= len(rows) else "190", "/workspace/team/scratch", invalid)

    def test_private_preview_scratch_identity_and_cleanup(self):
        preview = pair.load("scratch_preview", path.with_name("stage-unsigned-apks.py"))
        for change in ("child", "ancestor", "nested"):
            with self.subTest(change=change):
                scratch = self.scratch()
                with self.assertRaises((ValueError, OSError)):
                    with preview.private_child(scratch) as top:
                        with preview.private_child(top) as nested:
                            victim = {"ancestor": scratch, "child": top, "nested": nested}[change]
                            victim.rename(victim.with_name("old"))
                            victim.mkdir(mode=0o700)
                            marker = victim/"operator"
                            marker.write_bytes(b"keep")
                self.assertEqual(marker.read_bytes(), b"keep")
        scratch = self.scratch()
        with self.assertRaisesRegex(ValueError, "interrupted"):
            with preview.private_child(scratch) as top:
                (top/"partial").write_bytes(b"partial")
                raise ValueError("interrupted")
        self.assertEqual(list(scratch.iterdir()), [])

    def test_single_unsigned_apk_requires_only_selected_bindings(self):
        from test_current_apk_readback import shape
        preview = pair.load("single_apk", path.with_name("stage-unsigned-apks.py"))
        self.patch(preview, "ROOT", new=self.root)
        self.patch(preview, "native", new=pair.native)
        stage = self.fresh_archives()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        parent = Path(temp.name).resolve()
        self.patch(preview.pair, "_zstd_reader", side_effect=io.BytesIO)
        verified = []
        def offline(program):
            verified.append(program)
            return self.metadata[str(self.root/"bin/packages"/program.parent.name/"happy")]
        self.patch(pair.native, "offline_go_metadata", side_effect=offline)
        def make(argv, **kwargs):
            self.assertIn("mkpkg", argv)
            self.assertNotIn("--sign-key", argv)
            self.assertFalse(verified[-1].exists())
            if "scratch_root" in flags:
                self.assertIn(scratch, verified[-1].parents)
                self.assertIn(scratch, Path(argv[0]).parents)
            self.assertEqual(Path(argv[0]).parents[1].name, arch)
            Path(argv[argv.index("--output")+1]).write_bytes(b"synthetic APK")
        def dump(argv, env, fd):
            root = Path(env["HOME"])/"root"
            docs = {p.relative_to(root).as_posix():p.read_bytes() for p in (root/"usr/share/doc").rglob("*")
                    if p.is_file()}
            return shape(target, flags["version"], staged_docs=docs,
                         package_list=(root/"lib/apk/packages/happy.list").read_bytes())
        tool = self.patch(preview.subprocess, "run", side_effect=make)
        self.patch(preview.apk, "bounded_adbdump", side_effect=dump)
        for arch in ("amd64","arm64"):
            target = "linux-" + arch
            label = preview.apk.APK_ARCH[target]
            name = preview.pair.OFFICIAL[arch][0]
            image = parent/name
            image.write_bytes(APKPairCLI().image_tar(arch))
            selected = stage/target/"happy.tar.gz"
            output = parent/arch
            flags = dict(single=target, version="1.2.3-r1", native_version="fixture", tree="b"*40,
                         revision="a"*40, imagebuilder_release="25.12.6", imagebuilder=image,
                         fresh_root=stage, archive_sha256=pair.native.digest(selected), output=output,
                         sha256=self.options[arch+"_sha256"], record_sha256=pair.native.digest(self.records[arch]))
            options = self.options
            self.options = flags
            def refused():
                with patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
                    self.transferred_cli(preview)
                self.assertFalse(output.exists())
            tool.reset_mock()
            refused()  # Real official digest must reject a tiny image.
            with patch.dict(preview.pair.OFFICIAL, {arch:(name, pair.native.digest(image))}):
                for key in ("record_sha256","archive_sha256","sha256","tree","revision",
                            "imagebuilder_release","native_version"):
                    with patch.dict(flags, {key:"0"*64}):
                        refused()
                for key in ("signing_key","arm64_host","fresh_pins"):
                    with patch.dict(flags, {key:"unexpected"}):
                        refused()
                selected.chmod(0o644)
                refused()
                selected.chmod(0o600)
                other = "arm64" if arch == "amd64" else "amd64"
                with patch.dict(flags, single="linux-"+other):
                    refused()
                tool.assert_not_called()
                # No fallback to a peer receipt, stage or tool.
                record = self.records[other]
                other_archive = stage/("linux-"+other)/"happy.tar.gz"
                record.rename(parent/"saved")
                other_archive.rename(parent/"spare")
                text = self.transferred_cli(preview)
                (parent/"saved").rename(record)
                (parent/"spare").rename(other_archive)
                tool.assert_called_once()
                receipt = output/"review/UNSIGNED.json"
                self.assertEqual(text.split(), ["unsigned_openwrt_apk_sha256", pair.native.digest(receipt)])
                doc = json.loads(receipt.read_bytes())
                self.assertEqual(doc["target"], target)
                self.assertFalse(doc["signed"])
                self.assertNotIn("artifacts", doc)
                self.assertEqual({p.name for p in output.rglob("*") if p.is_file()},
                                 {"UNSIGNED.json", "happy-1.2.3-r1-"+label+".apk"})
                scratch = self.scratch()
                output = parent/(arch+"-alternate")
                alias = scratch.with_name("alias")
                alias.symlink_to(scratch, target_is_directory=True)
                overlap = self.root/"unrelated"
                overlap.mkdir(mode=0o700, exist_ok=True)
                with patch.dict(flags, output=output), self.no_default_scratch():
                    refused()
                with patch.dict(flags, output=output, scratch_root=scratch):
                    for bad in (".", "", str(scratch)+"/.", alias, overlap, stage, parent, self.records[arch].parent):
                        with self.subTest(bad=bad), patch.dict(flags, scratch_root=bad):
                            refused()
                    scratch.chmod(0o755)
                    refused()
                    scratch.chmod(0o700)
                    marker = scratch/"occupied"
                    marker.write_bytes(b"operator")
                    refused()
                    self.assertEqual(marker.read_bytes(), b"operator")
                    marker.unlink()
                    for field in ("sha256", "archive_sha256", "record_sha256"):
                        with patch.dict(flags, {field: "d"*64}):
                            refused()
                    with patch.dict(preview.pair.OFFICIAL, {arch:(name, "e"*64)}):
                        refused()
                    self.assertEqual(list(scratch.iterdir()), [])
                    tool.assert_called_once()
                    with self.no_default_scratch():
                        self.assertEqual(self.transferred_cli(preview), text)
                    self.assertEqual(list(scratch.iterdir()), [])
                    self.assertEqual((output/"review/UNSIGNED.json").read_bytes(), receipt.read_bytes())
            self.options = options

    def test_fresh_pair_input_turnover_blocks_publication(self):
        root = self.fresh_archives()
        archive = root/"linux-amd64/happy.tar.gz"
        def change(*args):
            digest = self.package(*args)
            if args[-1] == "linux-arm64":
                replacement = self.root/"copy"
                replacement.write_bytes(archive.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(archive)
            return digest
        self.builder.side_effect = change
        with patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit):
            self.transferred_cli(pair)
        self.assertEqual(self.builder.call_count, 2)
        self.assertFalse(self.output.exists())

    def transferred_records(self):
        for arch, path in self.records.items():
            data = json.loads(path.read_bytes())
            # Neither producer path exists on the receiving workstation.
            old = "/previous/" + arch + "/bin/packages/happy-fixture-linux-" + arch + "/happy"
            data.update(path=old, command=["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true",
                                          "-ldflags", "-s -w", "-o", old, "./cmd/happy"])
            path.write_bytes(pair.native.json_bytes(data))
        return self.record_pins()

    def record_pins(self):
        return ",".join(pair.native.digest(self.records[a]) for a in ("amd64", "arm64"))

    def transferred_cli(self, module):
        argv = [module.__file__]
        for key, value in self.options.items():
            argv.extend(["--" + key.replace("_", "-"), str(value)])
        with patch.object(sys, "argv", argv), patch.object(sys, "stdout", io.StringIO()) as out:
            module.main()
        return out.getvalue()

    def test_transferred_pair_requires_explicit_pins_even_with_exact_binary(self):
        pins = self.transferred_records()
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        for value in ("", pins[:64], pins[::-1], pins[65:] + "," + pins[:64],
                      pins[:64] + "," + pins[:64], pins + "," + "f"*64):
            with self.subTest(value=value), self.assertRaises(ValueError):
                pair.build(**self.options, relocated_product_pins=value)
        self.builder.assert_not_called()
        self.options["relocated_product_pins"] = pins
        self.assertIn("openwrt_pair_sha256", self.transferred_cli(pair))
        self.assertEqual(self.builder.call_count, 2)
        self.assertEqual(self.record_pins(), pins)

    def test_transferred_ipk_pair(self):
        module, tool = self.opkg_pair()
        self.options["relocated_product_pins"] = self.transferred_records()
        self.assertIn("openwrt_ipk_pair_sha256", self.transferred_cli(module))
        self.assertEqual(sum(c.args[0][1] == "-S" for c in tool.call_args_list), 2)
        self.assertEqual(self.record_pins(), self.options["relocated_product_pins"])

    def test_transferred_combined_pair_keeps_source_and_command(self):
        _, tool = self.combined()
        pins = self.transferred_records()
        record = self.records["arm64"]
        raw = record.read_bytes()
        original = json.loads(raw)
        for changed in (dict(sourceCommit="c"*40), dict(sourceTree="d"*40), dict(sourceDateEpoch=38),
                        dict(command=["go", "build"]), dict(command=original["command"][:-1]+["./other"]),
                        dict(path=original["path"].replace("arm64", "amd64")),
                        dict(buildSettings=dict(original["buildSettings"], GOARCH="amd64"))):
            record.write_bytes(pair.native.json_bytes({**original, **changed}))
            with self.subTest(change=changed), self.assertRaises(ValueError):
                pair.build(**self.options, relocated_product_pins=self.record_pins())
        record.write_bytes(raw)
        self.builder.assert_not_called()
        tool.assert_not_called()
        self.options["relocated_product_pins"] = pins
        output = self.transferred_cli(pair)
        self.assertIn("openwrt_pair_sha256", output)
        self.assertIn("openwrt_ipk_pair_sha256", output)
        self.assertEqual(self.builder.call_count, 2)
        self.assertEqual(len(list(self.output.rglob("*.ipk"))), 2)
        self.assertEqual(self.record_pins(), pins)

    def test_transferred_record_replaced_during_packaging(self):
        pins = self.transferred_records()
        record = self.records["amd64"]
        def changed(*args):
            if args[-1] == "linux-amd64":
                replacement = self.root / "copy"
                replacement.write_bytes(record.read_bytes())
                replacement.replace(record)
            return self.package(*args)
        self.builder.side_effect = changed
        with self.assertRaises(ValueError):
            pair.build(**self.options, relocated_product_pins=pins)
        self.assertEqual(self.builder.call_count, 1)
        self.assertFalse(self.output.exists())

    def test_default_umask_pair_matches_private_cohort_receiver(self):
        import os
        import runpy
        receive = runpy.run_path(str(path.parents[3]/"scripts/verify-platform-cohort.py"))["received_openwrt"]

        def packaged(*args):
            digest = self.package(*args)
            # Match verify_signed_fd's existing producer-only APK mode.
            args[-2].chmod(0o600)
            return digest

        self.builder.side_effect = packaged
        previous = os.umask(0o022)
        try:
            result = pair.build(**self.options)
        finally:
            self.assertEqual(os.umask(previous), 0o022)
        receipt = self.output/"openwrt-pair.json"
        trust = result.apk_pin, self.public, self.options["public_key_sha256"]
        rows, version, _ = receive(receipt, trust, result)
        self.assertEqual(version, self.options["version"])
        self.assertEqual(rows, result["artifacts"])
        self.assertEqual({p.stat().st_mode & 0o777 for p in self.output.iterdir()}, {0o600})
        # No adoption or permission repair of a pre-existing package.
        receipt.chmod(0o644)
        with self.assertRaises(FileExistsError):
            pair.build(**self.options)
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o644)
        with self.assertRaises(ValueError):
            receive(receipt, trust, result)

    def test_exact_pair_and_non_overwrite(self):
        receipt = pair.build(**self.options)
        self.assertEqual(receipt, json.loads((self.output/"openwrt-pair.json").read_bytes()))
        self.assertEqual({entry.name for entry in self.output.iterdir()},
                         {"happy-1.2.3-r1-x86_64.apk", "happy-1.2.3-r1-aarch64_generic.apk", "openwrt-pair.json"})
        self.assertEqual(set(receipt), {"source", "tree", "binaries", "artifacts"})
        self.assertEqual((receipt["source"], receipt["tree"]), ("a"*40, "b"*40))
        self.assertEqual([r["architecture"] for r in receipt["artifacts"]], ["amd64", "arm64"])
        for row in receipt["artifacts"]:
            self.assertEqual(set(row), {"platform", "architecture", "path", "sha256", "key", "key_sha256"})
            self.assertEqual(row["platform"], "openwrt")
            self.assertEqual(row["key"], str(self.public))
            self.assertEqual(row["key_sha256"], pair.native.digest(self.public))
            self.assertEqual(row["sha256"], pair.native.digest(Path(row["path"])))
            arch = row["architecture"]
            self.assertEqual(receipt["binaries"][arch], json.loads(self.records[arch].read_bytes())["sha256"])
        with self.assertRaises(FileExistsError):
            pair.build(**self.options)
        self.assertEqual(self.builder.call_count, 2)

    def test_second_leg_and_publish_failure_leave_no_partial_pair(self):
        def fail_second(*args):
            digest = self.package(*args)
            if args[-1] == "linux-arm64":
                raise OSError("second artifact failed")
            return digest

        self.builder.side_effect = fail_second
        with self.assertRaises(OSError):
            pair.build(**self.options)
        self.assertFalse(self.output.exists())
        self.builder.side_effect = self.package
        with patch.object(pair.os, "fsync", side_effect=OSError("cannot sync staged directory")):
            with self.assertRaises(OSError):
                pair.build(**self.options)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".happy-apks-*")))

    def test_changed_output_parent_never_receives_the_pair(self):
        parent = self.root / "private"
        parent.mkdir(mode=0o700)
        self.options["output"] = parent / "release"

        def replace_parent(*args):
            if not (self.root / "old").exists():
                parent.rename(self.root / "old")
                parent.mkdir(mode=0o700)
            return self.source

        self.identity.side_effect = replace_parent
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.assertEqual(list(parent.iterdir()), [])
        self.assertEqual(list((self.root / "old").iterdir()), [])

    def test_late_empty_destination_is_not_replaced(self):
        sync = pair.os.fsync

        def race(fd):
            sync(fd)
            if not self.output.exists():
                self.output.mkdir(mode=0o700)
                self.observed = self.output.stat()

        with patch.object(pair.os, "fsync", side_effect=race):
            with self.assertRaises(OSError):
                pair.build(**self.options)
        self.assertTrue(pair.os.path.samestat(self.observed, self.output.stat()))
        self.assertEqual(list(self.output.iterdir()), [])

    def test_mutated_apk_during_final_sync_is_not_published(self):
        sync = pair.os.fsync

        def mutate(fd):
            sync(fd)
            apk = next(self.root.glob(".happy-apks-*/pair/*x86_64.apk"))
            apk.write_bytes(b"replaced late")

        with patch.object(pair.os, "fsync", side_effect=mutate):
            with self.assertRaises(ValueError):
                pair.build(**self.options)
        self.assertFalse(self.output.exists())

    def test_unexpected_pair_members_never_ship(self):
        def extra(*args):
            digest = self.package(*args)
            (args[-2].parent / "unexpected").touch()
            return digest

        self.builder.side_effect = extra
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.assertFalse(self.output.exists())

    def test_missing_elf_approval_never_starts_a_subprocess(self):
        for absent in ("amd64_sha256", "arm64_sha256"):
            argv = [str(path)]
            for name, value in self.options.items():
                if name != absent:
                    argv.extend(["--" + name.replace("_", "-"), str(value)])
            with self.subTest(absent=absent), patch.object(sys, "argv", argv), \
                    patch.object(sys, "stderr", new_callable=io.StringIO) as error, \
                    patch.object(pair.subprocess, "Popen") as child:
                with self.assertRaises(SystemExit) as caught:
                    pair.main()
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("--" + absent.replace("_", "-"), error.getvalue())
                child.assert_not_called()
        pair.native.subprocess.check_output.assert_not_called()
        self.identity.assert_not_called()
        self.builder.assert_not_called()
        self.assertFalse(self.output.exists())

    def closed_apk_release(self, root, *, indexes=False):
        root.mkdir(mode=0o700, exist_ok=True)
        for cpu in ("x86_64", "aarch64_generic"):
            folder = root
            if indexes:
                folder = root/cpu
                folder.mkdir(mode=0o700)
                (folder/"packages.adb").write_bytes(b"fixture")
            (folder/f"happy-1.0.0-r0-{cpu}.apk").write_bytes(b"fixture")
        if not indexes:
            (root/"openwrt-pair.json").write_bytes(b"fixture")
        return root

    def test_apk_cli_never_stages_inside_retained_pair_or_repositories(self):
        saved = self.closed_apk_release(self.root/"saved")
        repos = self.closed_apk_release(self.root/"old-repos", indexes=True)
        alias = self.root/"old"
        alias.symlink_to(repos, target_is_directory=True)

        def dispatch(parent):
            with patch.object(sys, "argv", APKPairCLI().argv(dict(self.options, output=parent/"new"))), \
                    patch.object(sys, "stderr", new_callable=io.StringIO), \
                    patch.object(sys, "stdout", new_callable=io.StringIO) as out:
                pair.main()
                return out.getvalue()

        def previous():
            return {p:pair.apk.STAGE.input_stamp(p.lstat()) for d in (saved,repos) for p in (d,*d.rglob("*"))}

        original = previous()
        for parent in (saved, repos, repos/"x86_64", repos/"aarch64_generic", alias/"x86_64"):
            with self.assertRaises(SystemExit) as exc:
                dispatch(parent)
            self.assertEqual(exc.exception.code, 1)
            self.assertEqual(previous(), original)
            self.builder.assert_not_called()
            self.identity.assert_not_called()
        # A sibling and a lone marker in a workspace are not releases.
        other = self.root/"other"
        other.mkdir(mode=0o700)
        (other/"openwrt-pair.json").touch()
        for parent in (other, self.root):
            self.assertTrue(dispatch(parent).startswith("openwrt_pair_sha256 "))
        self.assertEqual(previous(), original)

    def test_index_cli_preserves_other_retained_apks_before_tools(self):
        opts = self.indexes(apks_only=True)
        saved = self.closed_apk_release(self.root/"saved")
        repos = self.closed_apk_release(self.root/"old-repos", indexes=True)
        for parent in (saved, repos, repos/"x86_64", repos/"aarch64_generic"):
            before = pair.apk.STAGE.input_stamp(parent.lstat())
            self.index_cli(dict(opts, output=parent/"new"), mode="--build-apk-indexes", reject=True)
            self.assertEqual(pair.apk.STAGE.input_stamp(parent.lstat()), before)
            self.assertEqual(self.signs, [])
        self.index_cli(opts, mode="--build-apk-indexes")
        self.assertEqual(len(self.signs), 2)

    def test_recheck_retained_apks_before_final_rename(self):
        parent = self.root/"concurrent"
        parent.mkdir(mode=0o700)
        output = parent/"new"
        sync = pair.os.fsync

        def late(fd):
            sync(fd)
            if pair.stat.S_ISDIR(pair.os.fstat(fd).st_mode) and not (parent/"openwrt-pair.json").exists():
                self.closed_apk_release(parent)

        with patch.object(pair.os, "fsync", side_effect=late), self.assertRaisesRegex(ValueError, "outside retained"):
            pair.build(**dict(self.options, output=output))
        self.assertEqual({p.name for p in parent.iterdir()},
                         {"openwrt-pair.json","happy-1.0.0-r0-x86_64.apk","happy-1.0.0-r0-aarch64_generic.apk"})

    def test_apk_cli_requires_distinct_approved_imagebuilders(self):
        def run():
            argv = [str(path)] + ["--" + k.replace("_", "-") + "=" + str(v)
                                  for k, v in self.options.items()]
            with patch.object(sys, "argv", argv), patch.object(sys, "stderr", new_callable=io.StringIO), \
                    patch.object(sys, "stdout", new_callable=io.StringIO) as out:
                pair.main()
                return out.getvalue()

        host = self.options["amd64_host"]
        alias = self.root/"same-host"
        alias.symlink_to(host, target_is_directory=True)
        with patch.object(pair.apk, "read_signing_key") as signing, patch.object(pair.subprocess, "run") as tool:
            for duplicate in (host, alias, self.root/"arm"/".."/"x86"):
                with patch.dict(self.options, arm64_host=duplicate):
                    with self.assertRaises(SystemExit) as error:
                        run()
                    self.assertEqual(error.exception.code, 1)
                    self.identity.assert_not_called()
                    pair.native.subprocess.check_output.assert_not_called()
                    self.builder.assert_not_called()
                    self.assertFalse(self.output.exists())
            # Two independent hosts remain valid even with byte-identical host tools.
            self.assertEqual(run().split(), ["openwrt_pair_sha256", pair.native.digest(self.output/"openwrt-pair.json")])
            self.assertEqual([call.args[3] for call in self.builder.call_args_list],
                             [host, self.options["arm64_host"]])
            signing.assert_not_called()
            tool.assert_not_called()

    def test_invalid_approvals_fail_before_metadata_or_packaging(self):
        for value in ("", "A"*64, self.options["arm64_sha256"]):
            with self.subTest(pin=value), self.assertRaisesRegex(ValueError, "distinct approved"):
                pair.build(**{**self.options, "amd64_sha256": value})
        pair.native.subprocess.check_output.assert_not_called()
        self.identity.assert_not_called()
        self.builder.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_updated_elf_and_matching_record_still_need_independent_approval(self):
        feed = self.feed_options()
        for arch, record in self.records.items():
            spec = json.loads(record.read_bytes())
            program = Path(spec["path"])
            raw = program.read_bytes()
            program.write_bytes(raw[:-1] + b"\x02")
            record.write_text(json.dumps({**spec, "sha256": pair.native.digest(program)}))
            with self.subTest(arch=arch), patch.object(pair.subprocess, "run") as tool:
                with self.assertRaisesRegex(ValueError, arch + " product differs from approved"):
                    pair.build(**self.options, **feed)
                tool.assert_not_called()
            program.write_bytes(raw)
            record.write_text(json.dumps(spec))
        self.builder.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_mixed_source_or_wrong_machine_blocks_both_before_signing(self):
        record = self.records["arm64"]
        spec = json.loads(record.read_bytes())
        record.write_text(json.dumps({**spec, "sourceTree": "c"*40}))
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        path = Path(spec["path"])
        path.write_bytes(executable(62))
        record.write_text(json.dumps({**spec, "sha256": pair.native.digest(path)}))
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.builder.assert_not_called()

    def test_arm64_static_profile_refusal_precedes_either_signing_request(self):
        # Native Go metadata and independent digest agree, but PT_INTERP
        # is not an installable static OpenWrt product.
        record = self.records["arm64"]
        spec = json.loads(record.read_bytes())
        program = Path(spec["path"])
        program.write_bytes(executable(183, kind=3))
        self.options["arm64_sha256"] = pair.native.digest(program)
        record.write_text(json.dumps({**spec, "sha256": self.options["arm64_sha256"]}))
        self.assert_no_signing_request()

    def test_incomplete_second_host_precedes_either_signing_request(self):
        for name in ("bin/apk", "bin/fakeroot", "bin/faked", "lib/libfakeroot.so"):
            tool = self.options["arm64_host"] / name
            with self.subTest(missing=name):
                tool.unlink()
                try:
                    self.assert_no_signing_request()
                finally:
                    tool.touch(mode=0o700)

    def assert_no_signing_request(self):
        # Use the real staging path; intercept before any private input is opened.
        self.builder.side_effect = self.real_build
        with patch.object(pair.apk, "read_signing_key", side_effect=ValueError("signing attempted")) as key, \
                patch.object(pair.subprocess, "run") as tool:
            with self.assertRaises(ValueError):
                pair.build(**self.options)
            key.assert_not_called()
            tool.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_second_build_still_checks_inputs_after_first_build(self):
        program = Path(json.loads(self.records["arm64"].read_bytes())["path"])
        tool = self.options["arm64_host"] / "bin/faked"
        for changed, reason in ((program, "binary SHA-256"), (tool, "tools are incomplete")):
            def late_change(*args):
                if args[-1] == "linux-arm64":
                    return self.real_build(*args)
                digest = self.package(*args)
                if changed == program:
                    program.write_bytes(executable(183) + b"changed")
                else:
                    tool.unlink()
                return digest

            self.builder.side_effect = late_change
            with self.subTest(changed=changed.name), patch.object(pair.apk, "read_signing_key") as key, \
                    patch.object(pair.subprocess, "run") as child:
                with self.assertRaisesRegex(ValueError, reason):
                    pair.build(**self.options)
                key.assert_not_called()
                child.assert_not_called()
                self.assertFalse(self.output.exists())
            program.write_bytes(executable(183))
            tool.touch(mode=0o700)

    def test_public_key_pin_and_scope_are_required_before_signing(self):
        with self.assertRaises(ValueError):
            pair.build(**{**self.options, "public_key_sha256": "c"*64})
        (self.root/"another.pub").write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.builder.assert_not_called()

    def test_first_apk_rechecked_after_second_build(self):
        outputs = []
        def changed(*args):
            value = self.package(*args)
            outputs.append(args[-2])
            if len(outputs) == 2:
                outputs[0].write_bytes(b"changed")
            return value
        self.builder.side_effect = changed
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.assertEqual(self.builder.call_count, 2)
        self.assertFalse(self.output.exists())

    def test_late_source_change_never_publishes(self):
        self.identity.side_effect = [self.source, {**self.source, "sourceTree": "c"*40}]
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.assertFalse(self.output.exists())

    def test_changed_native_record_has_no_receipt(self):
        def late_edit(*args):
            digest = self.package(*args)
            if args[-1] == "linux-arm64":
                self.records["amd64"].write_text("{}")
            return digest
        self.builder.side_effect = late_edit
        with self.assertRaisesRegex(ValueError, "build evidence changed"):
            pair.build(**self.options)
        self.assertFalse(self.output.exists())

    def feed_options(self):
        host = self.root / "opkg"
        usign = host / "bin/usign"
        usign.parent.mkdir(parents=True)
        usign.write_bytes(b"never launched")
        usign.chmod(0o700)
        public = host / "operator.pub"
        public.write_bytes(b"fixture opkg public")
        return dict(ipk_host=host, ipk_public_key=public,
                    ipk_public_key_sha256=pair.native.digest(public),
                    ipk_signing_key=host / "not-present")

    def test_feed_incomplete_or_untrusted_never_builds_apks(self):
        options = self.feed_options()
        for field in options:
            with self.subTest(field=field), self.assertRaises(ValueError):
                pair.build(**self.options, **{**options, field: None})
        with self.assertRaises(ValueError):
            pair.build(**self.options, **{**options, "ipk_public_key_sha256": "d"*64})
        self.builder.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_feed_reuses_exact_native_amd64_and_checks_final_signed_selection(self):
        self.check_feed("amd64", "x86_64")

    def test_explicit_arm64_feed(self):
        self.check_feed("arm64", "aarch64_generic")

    def test_no_target_only_or_unrecognized_feed_before_signing(self):
        with self.assertRaises(ValueError):
            pair.build(**self.options, ipk_target="linux-arm64")
        with self.assertRaises(ValueError):
            pair.build(**self.options, **self.feed_options(), ipk_target="aarch64_generic")
        self.builder.assert_not_called()

    def test_reject_different_native_isa_before_signing(self):
        options = self.feed_options()
        for arch, key, bad in (("amd64", "GOAMD64", "v3"), ("arm64", "GOARM64", "v8.2")):
            record = self.records[arch]
            original = record.read_bytes()
            data = json.loads(original)
            program = data["path"]
            before = self.metadata[program]
            self.metadata[program] = before.replace(key + "=" + data["environment"][key], key + "=" + bad)
            data["environment"][key] = bad
            data["buildSettings"][key] = bad
            record.write_text(json.dumps(data))
            with self.subTest(arch=arch), self.assertRaises(ValueError):
                pair.build(**self.options, ipk_target="linux-" + arch, **options)
            record.write_bytes(original)
            self.metadata[program] = before
        self.builder.assert_not_called()

    def check_feed(self, arch, label):
        options = self.feed_options()
        target = "linux-" + arch
        if arch == "arm64":
            options["ipk_target"] = target
        feed = pair.load("fixture_ipk", path.with_name("build-signed-ipk-feed.py"))
        self.patch(pair, "load", return_value=feed)
        self.patch(feed.APK, "read_signing_key", return_value=b"not a key")
        def fake_tool(args, **kw):
            self.assertEqual(args[0], str(options["ipk_host"] / "bin/usign"))
            sig = Path(args[args.index("-x") + 1])
            if args[1] == "-S":
                sig.write_bytes(b"synthetic")
            else:
                self.assertEqual(args[1], "-V")
                self.assertEqual(sig.read_bytes(), b"synthetic")
                self.assertEqual(Path(args[args.index("-p") + 1]).read_bytes(), b"fixture opkg public")
        tool = self.patch(feed.subprocess, "run", side_effect=fake_tool)
        original = feed.verify
        with patch.object(feed, "verify", side_effect=lambda *a, **kw: {
                **original(*a, **kw), "binarySha256": "c"*64}):
            with self.assertRaises(ValueError):
                pair.build(**self.options, **options)
        self.assertFalse(self.output.exists())
        tool.reset_mock()
        argv = [str(path)]
        for key, value in {**self.options, **options}.items():
            argv.extend(["--" + key.replace("_", "-"), str(value)])
        with patch.object(sys, "argv", argv), patch.object(sys, "stdout", new_callable=io.StringIO):
            pair.main()
        receipt = json.loads((self.output / "openwrt-pair.json").read_bytes())
        out = self.output / "opkg-24.10"
        name = f"happy_1.2.3-r1_{label}.ipk"
        manifest = json.loads((out / "manifest.json").read_bytes())
        self.assertEqual(manifest["architecture"], label)
        self.assertEqual(manifest["binarySha256"], self.options[arch + "_sha256"])
        self.assertEqual({p.name for p in out.iterdir()}, {name, "Packages.gz", "Packages.sig", "manifest.json"})
        # Sign, verify, reread the private feed, then check again at the pair boundary.
        self.assertEqual([call.args[0][1] for call in tool.call_args_list], ["-S", "-V", "-V", "-V"])
        verified = original(out, options["ipk_host"], options["ipk_public_key"], options["ipk_public_key_sha256"], target=target)
        self.assertEqual(verified["binarySha256"], self.options[arch + "_sha256"])
        self.assertEqual(verified["binarySha256"], receipt["binaries"][arch])
        self.assertNotEqual(verified["binarySha256"], receipt["binaries"]["amd64" if arch == "arm64" else "arm64"])
        self.assertEqual(verified["packageSha256"], pair.native.digest(out / name))
        self.assertEqual(len(receipt["artifacts"]), 2)

    def opkg_pair(self):
        script = pair.load("native_ipks", path.with_name("build-native-ipks.py"))
        self.patch(script, "ROOT", new=self.root)
        self.patch(script, "native", new=pair.native)
        self.options["signing_key"].touch(mode=0o600)
        self.options["signing_key"].write_bytes(b"not a key")
        for arch in ("amd64", "arm64"):
            host = self.options[arch + "_host"]
            (host/"bin/usign").touch(mode=0o700)
            (host/"bin/apk").unlink()

        hosts = self.options.copy()
        expected_public = self.public
        def fake_usign(args, **kwargs):
            index = Path(args[args.index("-m")+1]).read_bytes()
            host = "arm64_host" if b"Architecture: aarch64_generic\n" in index else "amd64_host"
            self.assertEqual(args[0], str(hosts[host]/"bin/usign"))
            sig = Path(args[args.index("-x")+1])
            if args[1] == "-S":
                sig.write_bytes(b"fixture:" + index)
            else:
                self.assertEqual(args[1], "-V")
                self.assertEqual(sig.read_bytes(), b"fixture:" + index)
                self.assertEqual(Path(args[args.index("-p")+1]).read_bytes(), expected_public.read_bytes())

        tool = self.patch(script.ipk.subprocess, "run", side_effect=fake_usign)
        return script, tool

    def combined(self):
        script, tool = self.opkg_pair()
        self.patch(pair, "load", return_value=script)
        for name in ("amd64_host", "arm64_host", "signing_key", "public_key", "public_key_sha256"):
            self.options["ipk_"+name] = self.options[name]
        for arch in ("amd64", "arm64"):
            host = self.root/("apk-"+arch)
            self.options[arch+"_host"] = host
            for name in ("bin/apk", "bin/fakeroot", "bin/faked", "lib/libfakeroot.so"):
                (host/name).parent.mkdir(parents=True, exist_ok=True)
                (host/name).touch(mode=0o700)
        private = self.root/"apk-private"
        private.write_bytes(b"apk signer fixture")
        private.chmod(0o600)
        self.public = self.root/"apk-trust"/"operator.pem"
        self.public.parent.mkdir()
        self.public.write_bytes(b"not a real key")
        self.options["ipk_public_key"].write_bytes(b"separate ipk operator")
        self.options["ipk_public_key_sha256"] = pair.native.digest(self.options["ipk_public_key"])
        self.options.update(public_key=self.public, signing_key=private)
        return script, tool

    def notice_copy(self, script):
        source = pair.apk.REPO
        for name in self.docs:
            (self.root/name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source/name, self.root/name)
        shutil.copytree(source/self.licenses, self.root/self.licenses,
                        ignore=shutil.ignore_patterns(".DS_Store"))
        for module in (pair.apk, script.ipk.APK):
            self.patch(module, "REPO", new=self.root)
        return self.root/self.licenses

    def test_four_outputs_only_use_tracked_notices(self):
        script, tool = self.combined()
        folder = self.notice_copy(script)
        def docs(module):
            return {key: data for key, _, data in module.package_rows(
                executable(62), "linux-amd64", "fixture") if key.startswith("usr/share/doc/happy/")}
        clean = docs(pair.apk)
        observed = []
        def pack(*args):
            observed.append(docs(pair.apk))
            return self.package(*args)
        self.builder.side_effect = pack
        pair.build(**self.options)
        def hashes():
            return [pair.native.digest(p) for p in sorted(self.output.rglob("*.ipk"))]
        clean_ipks = hashes()
        self.assertEqual(len(clean_ipks), 2)
        self.output = self.root/"second"
        (folder/"runtime"/".DS_Store").write_bytes(b"ignored workstation metadata")
        pair.build(**dict(self.options, output=self.output))
        self.assertEqual(hashes(), clean_ipks)
        self.assertEqual(observed, [clean]*4)
        # Non-source-bound standalone readback has no Git dependency.
        self.assertNotEqual(docs(pair.apk), clean)

    def test_ipk_pair_refuses_untracked_replacement_before_signing(self):
        script, tool = self.opkg_pair()
        folder = self.notice_copy(script)
        notice = folder/"IETF-STUN.md"
        original = notice.read_bytes()
        notice.write_bytes(b"different notice")
        with self.assertRaises(ValueError):
            script.build(**self.options)
        notice.unlink()
        with self.assertRaises(OSError):
            script.build(**self.options)
        other = self.root/"same"
        other.write_bytes(original)
        notice.symlink_to(other)
        with self.assertRaises((ValueError, OSError)):
            script.build(**self.options)
        self.assertFalse(self.output.exists())
        tool.assert_not_called()

    def test_apk_pair_refuses_wrong_source_mode_or_nonportable_name(self):
        original = self.listing
        for listing in (original.replace(b"100644 blob", b"120000 blob", 1),
                        original.replace(b"IETF-STUN.md", b"../IETF-STUN.md"),
                        original.replace(b"IETF-STUN.md", b"other\\IETF-STUN.md")):
            self.listing = listing
            with self.assertRaises(ValueError):
                pair.build(**self.options)
        self.builder.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_cli_one_revision_both_architectures_and_package_families(self):
        script, tool = self.combined()
        argv = APKPairCLI().argv(self.options)
        with patch.object(sys, "argv", argv), patch.object(sys, "stdout", new_callable=io.StringIO) as out:
            pair.main()
        feeds = self.output/"opkg-24.10"
        apk = self.output/"openwrt-pair.json"
        ipk = feeds/"openwrt-ipk-pair.json"
        self.assertEqual(out.getvalue().split(), ["openwrt_pair_sha256", pair.native.digest(apk),
                                                 "openwrt_ipk_pair_sha256", pair.native.digest(ipk)])
        a, b = json.loads(apk.read_bytes()), json.loads(ipk.read_bytes())
        self.assertEqual((a["source"], a["tree"]), (b["source"], b["tree"]))
        self.assertEqual(a["binaries"], {arch: row["binarySha256"] for arch,row in b["feeds"].items()})
        self.assertEqual({row["platform"] for row in a["artifacts"]}, {"openwrt"})
        self.assertEqual(len(a["artifacts"]), 2)
        self.assertEqual(self.builder.call_count, 2)
        self.assertEqual([c.args[0][1] for c in tool.call_args_list].count("-S"), 2)
        for arch, label in (("amd64", "x86_64"), ("arm64", "aarch64_generic")):
            self.assertTrue((self.output/f"happy-1.2.3-r1-{label}.apk").is_file())
            self.assertTrue((feeds/label/f"happy_1.2.3-r1_{label}.ipk").is_file())
            self.assertEqual(b["feeds"][arch]["operatorPublicKeySha256"], self.options["ipk_public_key_sha256"])

    def test_published_receipt_swap_at_parent_sync_fails_without_advertising_pins(self):
        self.combined()
        sync = pair.os.fsync
        record = self.output/"opkg-24.10/openwrt-ipk-pair.json"

        def swap(fd):
            sync(fd)
            if record.exists() and not record.with_suffix(".original").exists():
                record.rename(record.with_suffix(".original"))
                record.write_bytes(b"later writer")

        with patch.object(pair.os, "fsync", side_effect=swap), \
                patch.object(sys, "argv", APKPairCLI().argv(self.options)), \
                patch.object(sys, "stdout", new_callable=io.StringIO) as out, \
                patch.object(sys, "stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as failure:
                pair.main()
        self.assertEqual(failure.exception.code, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(record.read_bytes(), b"later writer")

    def test_cli_reports_only_original_two_pins_after_return(self):
        self.combined()
        original = pair.build
        pins = []

        def late_writer(**options):
            result = original(**options)
            for filename in ("openwrt-pair.json", "opkg-24.10/openwrt-ipk-pair.json"):
                record = self.output/filename
                pins.append(pair.native.digest(record))
                record.write_bytes(b"new bytes after build returned")
            return result

        with patch.object(pair, "build", side_effect=late_writer), \
                patch.object(sys, "argv", APKPairCLI().argv(self.options)), \
                patch.object(sys, "stdout", new_callable=io.StringIO) as out:
            pair.main()
        self.assertEqual(out.getvalue().split(), ["openwrt_pair_sha256", pins[0],
                                                 "openwrt_ipk_pair_sha256", pins[1]])

    def received(self, *, apks_only=False):
        if apks_only:
            self.patch(pair, "load", side_effect=AssertionError("no IPK toolchain"))
            tool = self.patch(pair.subprocess, "run", side_effect=AssertionError("no external process"))
        else:
            _, tool = self.combined()
        pair.build(**self.options)
        self.output = self.output.rename(self.root/"received")
        options = {k: v for k, v in self.options.items()
                   if k not in ("output", "native_version", "signing_key", "ipk_signing_key")}
        options["public_key"] = self.public.rename(self.root/"other.pem")
        options.update(pair=self.output, tree=self.source["sourceTree"],
                       receipt_sha256=pair.native.digest(self.output/"openwrt-pair.json"))
        if not apks_only:
            options["ipk_receipt_sha256"] = pair.native.digest(self.output/"opkg-24.10/openwrt-ipk-pair.json")
        for arch, record in self.records.items():
            options[arch+"_binary"] = Path(json.loads(record.read_bytes())["path"])
        tool.reset_mock()
        usign = tool.side_effect

        def verify_only(cmd, **kw):
            if "verify" in cmd:
                self.assertIn("--no-network", cmd)
                self.assertEqual((Path(cmd[cmd.index("--keys-dir")+1])/"operator.pem").read_bytes(),
                                 options["public_key"].read_bytes())
                return
            self.assertEqual(cmd[1], "-V")
            usign(cmd, **kw)

        def dump(cmd, env, fd):
            root = Path(env["HOME"])/"root"
            arch = next(a for a in self.records if cmd[0] == str(options[a+"_host"]/"bin/apk"))
            self.assertEqual(pair.native.digest(root/"usr/sbin/happy"), options[arch+"_sha256"])
            def acl(p):
                return dict(user="root", group="root", mode=p.stat().st_mode & 0o777)
            paths, size = [], 0
            for directory in [root, *(p for p in root.rglob("*") if p.is_dir())]:
                row = dict(acl=acl(directory), files=[])
                if directory != root:
                    row["name"] = str(directory.relative_to(root))
                for p in directory.iterdir():
                    if p.is_file():
                        size += p.stat().st_size
                        row["files"].append(dict(name=p.name, acl=acl(p), size=p.stat().st_size,
                                                 mtime=0, hash=pair.native.digest(p)))
                paths.append(row)
            info = dict(name="happy", version="1.2.3-r1", hashes="1"*40, origin="happy",
                        arch=pair.apk.APK_ARCH["linux-"+arch], license="LicenseRef-Happy",
                        description=pair.apk.DESCRIPTION, depends=list(pair.apk.APK_RUNTIME_DEPENDS))
            info["installed-size"] = size
            return json.dumps(dict(paths=paths, info=info)).encode()

        tool.side_effect = verify_only
        self.patch(pair.apk, "bounded_adbdump", side_effect=dump)
        self.identity.side_effect = AssertionError("no producer checkout")
        self.builder.side_effect = AssertionError("no new signing")
        return options, tool

    def indexes(self, *, apks_only=False):
        options, tool = self.received(apks_only=apks_only)
        signing = self.root/"explicit-placeholder"
        signing.touch(mode=0o600)
        signing.write_bytes(b"placeholder, no private material")
        public = self.root/"index.pem"
        public.write_bytes(b"separate index trust fixture")
        options.update(index_signing_key=signing, index_public_key=public,
                       index_public_key_sha256=pair.native.digest(public), output=self.root/"indexes")
        verify, dump = tool.side_effect, pair.apk.bounded_adbdump.side_effect
        self.signs, self.index_checks = [], []

        def signed(cmd):
            arch = next(a for a in self.records if cmd[0] == str(options[a+"_host"]/"bin/apk"))
            return b"signed placeholder " + arch.encode("ascii")

        def run(cmd, **kw):
            if "mkndx" in cmd:
                self.assertIn("--no-network", cmd)
                self.assertNotIn("--index", cmd)
                self.assertEqual(cmd[cmd.index("--hash")+1], "sha256")
                dst = Path(cmd[cmd.index("--output")+1])
                if "--sign-key" in cmd:
                    self.assertEqual(cmd[cmd.index("--sign-key")+1], str(signing))
                    self.assertEqual(cmd[cmd.index("--pkgname-spec")+1], "${name}-${version}-${arch}.apk")
                    self.assertEqual(Path(cmd[-1]).read_bytes(), (self.output/Path(cmd[-1]).name).read_bytes())
                    self.signs.append(dst)
                    dst.write_bytes(signed(cmd))
                else:
                    dst.write_bytes(b"comparison")
            elif "verify" in cmd and Path(cmd[-1]).read_bytes() == signed(cmd):
                self.assertEqual((Path(cmd[cmd.index("--keys-dir")+1])/"operator.pem").read_bytes(),
                                 public.read_bytes())
                self.index_checks.append(cmd[0])
                if self.reject_index and len(self.index_checks) == 2:
                    raise pair.subprocess.CalledProcessError(1, cmd)
            else:
                verify(cmd, **kw)

        def stock(cmd, env, fd, **kwargs):
            if not kwargs:
                return dump(cmd, env, fd)
            arch = next(a for a in self.records if cmd[0] == str(options[a+"_host"]/"bin/apk"))
            label = pair.apk.APK_ARCH["linux-"+arch]
            row = dict(name="happy", version=options["version"], arch=label, hashes=("a" if arch=="amd64" else "b")*64)
            row["file-size"] = next(self.output.glob("*-"+label+".apk")).stat().st_size
            result = {"packages":[row]}
            if Path(cmd[-1]).read_bytes() == signed(cmd):
                result["pkgname-spec"] = "${name}-${version}-${arch}.apk"
                if arch == "arm64":
                    self.alter(result)
            return json.dumps(result).encode()

        self.reject_index = False
        self.alter = lambda _: None
        tool.side_effect = run
        pair.apk.bounded_adbdump.side_effect = stock
        return options

    def index_cli(self, options, *tail, reject=False, mode="--build-indexes"):
        argv = [str(path), mode, *APKPairCLI().argv(options)[1:], *tail]
        with patch.object(sys, "argv", argv), patch.object(sys, "stderr", new_callable=io.StringIO) as err, \
                patch.object(sys, "stdout", new_callable=io.StringIO) as out:
            if reject:
                with self.assertRaises(SystemExit) as exc:
                    pair.main()
                self.assertIn(exc.exception.code, (1,2))
                self.assertFalse(out.getvalue())
            else:
                pair.main()
            self.assertNotIn("explicit-placeholder", err.getvalue()+out.getvalue())
            return out.getvalue()

    def retained_indexes(self, *, apks_only=True):
        options = self.indexes(apks_only=apks_only)
        result = self.index_cli(options, mode="--build-apk-indexes" if apks_only else "--build-indexes")
        pins = {line.split()[1]:line.split()[2] for line in result.splitlines()}
        options["repositories"] = options.pop("output").rename(self.root/"moved")
        options.pop("index_signing_key").unlink()
        options.update(amd64_index_sha256=pins["x86_64"], arm64_index_sha256=pins["aarch64_generic"])
        self.assertNotEqual(options["amd64_index_sha256"], options["arm64_index_sha256"])
        self.signs.clear()
        self.index_checks.clear()
        return options

    def test_verify_indexes_keeps_both_compatibility_feeds_with_original_pair(self):
        opts = self.retained_indexes(apks_only=False)
        for key in ("ipk_public_key_sha256", "ipk_receipt_sha256", "amd64_index_sha256",
                    "arm64_index_sha256", "tree", "amd64_sha256", "arm64_sha256"):
            self.index_cli({k: v for k, v in opts.items() if k != key}, mode="--verify-indexes", reject=True)
            self.index_cli(dict(opts, **{key: "f"*len(opts[key])}), mode="--verify-indexes", reject=True)
        self.index_cli(dict(opts, index_public_key=opts["ipk_public_key"],
                            index_public_key_sha256=opts["ipk_public_key_sha256"]),
                       mode="--verify-indexes", reject=True)
        self.index_cli(opts, "--index-signing-key", "unused", mode="--verify-indexes", reject=True)
        self.index_cli(opts, "--output", "unused", mode="--verify-indexes", reject=True)
        self.index_cli({k: v for k, v in opts.items() if not k.startswith("ipk_")},
                       mode="--verify-apk-indexes", reject=True)
        self.index_checks.clear()
        out = self.index_cli(opts, mode="--verify-indexes")
        self.assertEqual(out.splitlines(), [
            "verified_openwrt_pair_sha256 "+opts["receipt_sha256"],
            "verified_openwrt_ipk_pair_sha256 "+opts["ipk_receipt_sha256"],
            "verified_openwrt_index_sha256 x86_64 "+opts["amd64_index_sha256"],
            "verified_openwrt_index_sha256 aarch64_generic "+opts["arm64_index_sha256"]])
        self.assertEqual(len(set(self.index_checks)), 2)
        self.assertFalse(self.signs)

    def test_verify_indexes_withdraws_both_results_on_late_ipk_change(self):
        opts = self.retained_indexes(apks_only=False)
        feeds = opts["pair"]/"opkg-24.10"
        for victim in (feeds/"openwrt-ipk-pair.json", feeds/"x86_64/Packages.gz",
                       feeds/"aarch64_generic/Packages.sig", opts["ipk_public_key"]):
            def change(_):
                temp = self.root/"replacement"
                temp.write_bytes(victim.read_bytes())
                temp.replace(victim)
            self.alter = change
            self.index_checks.clear()
            self.index_cli(opts, mode="--verify-indexes", reject=True)
            self.assertEqual(len(set(self.index_checks)), 2)
            self.assertFalse(self.signs)

    def test_readonly_archive_selection_reuses_exact_pair_and_indexes(self):
        self.check_archive_indexes(apks_only=True)

    def test_readonly_archive_selection_reuses_combined_feeds_and_indexes(self):
        self.check_archive_indexes(apks_only=False)

    def check_archive_indexes(self, *, apks_only):
        opts = self.retained_indexes(apks_only=apks_only)
        command = "--verify-apk-indexes" if apks_only else "--verify-indexes"
        select = dict(opts, imagebuilder_release="25.12.6")
        pins = {}
        for arch, (name, _) in pair.OFFICIAL.items():
            del select[arch+"_host"]
            data = APKPairCLI().image_tar(arch)
            source = self.root/name
            source.write_bytes(data)
            pins[arch] = name, hashlib.sha256(data).hexdigest()
            select[arch+"_imagebuilder"] = source
        pair_only = {k:v for k,v in select.items() if k != "repositories" and "index" not in k}
        seen = []
        project = pair._official_hosts

        def capture(selected, scope):
            project(selected, scope)
            # Existing synthetic apk/adbdump callbacks associate the exact
            # expected host path with each arch; never invoke a binary.
            for arch in pins:
                host = selected[arch+"_host"]
                self.assertEqual((host/"bin/.apk.bin").read_bytes(), arch.encode())
                opts[arch+"_host"] = host
                seen.append(host)

        with patch.object(pair, "_zstd_reader", side_effect=io.BytesIO) as decode, \
                patch.object(pair, "_official_hosts", side_effect=capture):
            self.index_cli(select, mode=command, reject=True)
            decode.assert_not_called()
            with patch.dict(pair.OFFICIAL, pins):
                for wrong in (dict(select, receipt_sha256="e"*64), dict(select, amd64_host=self.root),
                              {k:v for k,v in select.items() if k != "arm64_imagebuilder"}):
                    self.index_cli(wrong, mode=command, reject=True)
                for mode in ("--verify", "--build-apk-indexes", "--build-indexes"):
                    self.index_cli(opts, "--imagebuilder-release", "25.12.6", mode=mode, reject=True)
                expected = ["verified_openwrt_pair_sha256", opts["receipt_sha256"]]
                if not apks_only:
                    self.index_cli(dict(select, ipk_receipt_sha256="d"*64), mode=command, reject=True)
                    expected.extend(["verified_openwrt_ipk_pair_sha256", opts["ipk_receipt_sha256"]])
                decode.assert_not_called()
                mode = "--verify-apks" if apks_only else "--verify"
                self.assertEqual(self.index_cli(pair_only, mode=mode).split(), expected)
                result = self.index_cli(select, mode=command)
                self.assertEqual(result.split()[:len(expected)], expected)
                self.assertIn("x86_64 "+opts["amd64_index_sha256"], result)
                self.assertIn("aarch64_generic "+opts["arm64_index_sha256"], result)
                self.assertEqual(len(set(self.index_checks)), 2)
                self.index_cli(dict(select, arm64_index_sha256="f"*64),
                               mode=command, reject=True)
        self.assertEqual(len(seen), 6)
        self.assertTrue(all(not p.exists() for p in seen))
        self.assertFalse(self.signs)

    def test_verify_apk_indexes_from_relocated_signed_pair_no_signing(self):
        opts = self.retained_indexes()
        root = opts["repositories"]
        def files():
            return {p:pair.native.digest(p) for p in root.rglob("*") if p.is_file()}
        before = files()
        out = self.index_cli(opts, mode="--verify-apk-indexes")
        self.assertEqual(out.splitlines(), [
            "verified_openwrt_pair_sha256 "+opts["receipt_sha256"],
            "verified_openwrt_index_sha256 x86_64 "+opts["amd64_index_sha256"],
            "verified_openwrt_index_sha256 aarch64_generic "+opts["arm64_index_sha256"]])
        self.assertEqual(len(set(self.index_checks)), 2)
        self.assertFalse(self.signs)
        self.assertEqual(files(), before)

    def test_verify_apk_indexes_requires_both_exact_approvals_and_layout(self):
        opts = self.retained_indexes()
        def reject(options, *tail):
            self.index_cli(options, *tail, mode="--verify-apk-indexes", reject=True)
            self.assertFalse(self.signs)
        for key in ("index_public_key_sha256", "amd64_index_sha256", "arm64_index_sha256", "receipt_sha256"):
            reject({k:v for k,v in opts.items() if k != key})
            reject(dict(opts, **{key:"f"*64}))
        reject(dict(opts, amd64_index_sha256=opts["arm64_index_sha256"], arm64_index_sha256=opts["amd64_index_sha256"]))
        reject(dict(opts, index_public_key=opts["public_key"], index_public_key_sha256=opts["public_key_sha256"]))
        reject(opts, "--index-public-key", str(opts["index_public_key"]))
        reject(opts, "--index-signing-key", "unused")
        reject(opts, "--output", "unused")
        root = opts["repositories"]
        leg = root/"aarch64_generic"
        for extra in (root/"extra", leg/"extra"):
            extra.touch()
            reject(opts)
            extra.unlink()
        moved = (leg/"packages.adb").rename(self.root/"moved-index")
        (leg/"packages.adb").symlink_to(moved)
        reject(opts)
        (leg/"packages.adb").unlink()
        moved.rename(leg/"packages.adb")
        apk = next(leg.glob("*.apk"))
        original = apk.read_bytes()
        apk.write_bytes(next((root/"x86_64").glob("*.apk")).read_bytes())
        reject(opts)
        apk.write_bytes(original)
        for change in (lambda d: d.update({"pkgname-spec":"wrong.apk"}),
                       lambda d: d["packages"].append({"name":"other"})):
            self.alter = change
            reject(opts)

    def test_verify_apk_indexes_refuses_late_changes_in_either_tree(self):
        opts = self.retained_indexes()
        for victim in (opts["repositories"]/"x86_64/packages.adb", opts["pair"]/"openwrt-pair.json",
                       opts["index_public_key"]):
            def change(_):
                # Same bytes, new inode after the first leg has already been read.
                temp = self.root/"replacement"
                temp.write_bytes(victim.read_bytes())
                temp.replace(victim)
            self.alter = change
            self.index_checks.clear()
            self.index_cli(opts, mode="--verify-apk-indexes", reject=True)
            self.assertEqual(len(set(self.index_checks)), 2)
            self.assertFalse(self.signs)

    def test_default_apks_verify_without_any_compatibility_feed(self):
        opts, tool = self.received(apks_only=True)
        argv = [str(path), "--verify-apks", *APKPairCLI().argv(opts)[1:]]
        before = {p.name:pair.native.digest(p) for p in self.output.iterdir()}
        with patch.object(sys, "argv", argv), patch.object(sys, "stdout", new_callable=io.StringIO) as out:
            pair.main()
        self.assertEqual(out.getvalue().split(), ["verified_openwrt_pair_sha256", opts["receipt_sha256"]])
        self.assertEqual(tool.call_count, 2)
        self.assertEqual(before, {p.name:pair.native.digest(p) for p in self.output.iterdir()})
        for cmd in ([str(path), "--verify", *argv[2:]], argv+["--ipk-receipt-sha256", "a"*64],
                    argv+["--receipt-sha256", opts["receipt_sha256"]], argv+["--signing-key", "/unused"]):
            with patch.object(sys, "argv", cmd), patch.object(sys, "stderr", new_callable=io.StringIO), \
                    self.assertRaises(SystemExit):
                pair.main()
        self.assertEqual(tool.call_count, 2)

    def test_default_apk_indexes_require_exact_pair_and_separate_approval(self):
        opts = self.indexes(apks_only=True)
        def run(options, *tail, reject=True):
            return self.index_cli(options, *tail, mode="--build-apk-indexes", reject=reject)
        self.index_cli(opts, reject=True)  # The four-output mode still needs the IPKs.
        run(opts, "--ipk-amd64-host", str(self.root))
        run(opts, "--index-signing-key", str(opts["index_signing_key"]))
        run({k:v for k,v in opts.items() if k != "index_signing_key"})
        run(dict(opts, index_public_key=opts["public_key"], index_public_key_sha256=opts["public_key_sha256"]))
        run(dict(opts, arm64_host=opts["amd64_host"]))
        for key in ("revision", "tree", "receipt_sha256", "public_key_sha256", "amd64_sha256", "arm64_sha256"):
            run(dict(opts, **{key:"f"*len(opts[key])}))
        extra = self.output/"opkg-24.10"
        extra.mkdir()
        run(opts)
        extra.rmdir()
        package = next(self.output.glob("*-aarch64_generic.apk"))
        saved = package.read_bytes()
        package.write_bytes(saved+b"changed")
        run(opts)
        package.write_bytes(saved)
        self.assertFalse(self.signs)
        self.assertFalse(opts["output"].exists())
        result = run(opts, reject=False)
        self.assertEqual(len(self.signs), 2)
        self.assertEqual(len(set(self.index_checks)), 2)
        for label in ("x86_64", "aarch64_generic"):
            folder = opts["output"]/label
            name = "happy-1.2.3-r1-"+label+".apk"
            self.assertEqual({p.name for p in folder.iterdir()}, {"packages.adb", name})
            self.assertEqual((folder/name).read_bytes(), (self.output/name).read_bytes())
            self.assertIn(label+" "+pair.native.digest(folder/"packages.adb"), result)

    def test_apk_index_key_must_be_acceptable_to_receiver_before_build(self):
        opts = self.indexes(apks_only=True)
        alias = self.root/"second-index-key-name.pem"
        alias.hardlink_to(opts["index_public_key"])
        self.index_cli(opts, mode="--build-apk-indexes", reject=True)
        self.assertFalse(self.signs)
        self.assertFalse(self.index_checks)
        self.assertFalse(opts["output"].exists())
        alias.unlink()
        self.index_cli(opts, mode="--build-apk-indexes")
        self.assertEqual(len(self.signs), 2)
        self.assertEqual(len(set(self.index_checks)), 2)

    def test_default_apk_indexes_no_partial_result_on_second_leg_refusal(self):
        opts = self.indexes(apks_only=True)
        self.reject_index = True
        self.index_cli(opts, mode="--build-apk-indexes", reject=True)
        self.assertEqual(len(self.index_checks), 2)
        self.assertFalse(opts["output"].exists())

    def test_index_pair_from_moved_release(self):
        opts = self.indexes()
        result = self.index_cli(opts)
        self.assertEqual(len(self.signs), 2)
        self.assertEqual(len(set(self.index_checks)), 2)
        for label in ("x86_64", "aarch64_generic"):
            folder = opts["output"]/label
            name = "happy-1.2.3-r1-"+label+".apk"
            self.assertEqual({p.name for p in folder.iterdir()}, {"packages.adb", name})
            self.assertEqual((folder/name).read_bytes(), (self.output/name).read_bytes())
            self.assertIn(label+" "+pair.native.digest(folder/"packages.adb"), result)
        self.index_cli(opts, reject=True)
        self.assertEqual(len(self.signs), 2)

    def test_index_pair_trust_before_signing(self):
        opts = self.indexes()
        for key in ("revision", "tree", "version", "amd64_sha256", "ipk_receipt_sha256",
                    "receipt_sha256", "index_public_key_sha256", "public_key_sha256"):
            self.index_cli(dict(opts, **{key:"2.0.0-r1" if key=="version" else "0"*len(opts[key])}), reject=True)
        self.index_cli(opts, "--index-signing-key", str(opts["index_signing_key"]), reject=True)
        self.index_cli({k:v for k,v in opts.items() if k != "index_signing_key"}, reject=True)
        x, y = self.output.glob("*.apk")
        x.write_bytes(y.read_bytes())
        self.index_cli(opts, reject=True)
        self.assertFalse(self.signs)
        self.assertFalse(opts["output"].exists())

    def test_index_pair_reject_untrusted_second_signature(self):
        opts = self.indexes()
        self.reject_index = True
        self.index_cli(opts, reject=True)
        self.assertEqual(len(self.index_checks), 2)
        self.assertFalse(opts["output"].exists())

    def test_index_pair_no_implicit_or_shared_key(self):
        opts = self.indexes()
        signing = opts["index_signing_key"]
        alias = self.root/"alias"
        alias.symlink_to(signing)
        self.index_cli(dict(opts, index_signing_key=alias), reject=True)
        self.index_cli(dict(opts, index_public_key=opts["public_key"],
                            index_public_key_sha256=opts["public_key_sha256"]), reject=True)
        self.index_cli(dict(opts, index_signing_key=opts["index_public_key"]), reject=True)
        signing.chmod(0o644)
        self.index_cli(opts, reject=True)
        self.assertFalse(self.signs)
        self.assertFalse(opts["output"].exists())

    def test_index_pair_second_leg_refusal_never_exposes_first(self):
        opts = self.indexes()
        for change in (lambda r: r["packages"][0].update(hashes="a"*64),
                       lambda r: r.update({"pkgname-spec":"wrong"}),
                       lambda r: r["packages"].append({"name":"other"}),
                       lambda r: r["packages"][0].update(arch="x86_64"),
                       lambda r: r["packages"][0].update(version="2.0.0-r1"),
                       lambda r: self.signs[-2].write_bytes(b"changed")):
            self.alter = change
            self.signs.clear()
            self.index_cli(opts, reject=True)
            self.assertEqual(len(self.signs), 2)
            self.assertFalse(opts["output"].exists())

    def test_verify_relocated_four_outputs_never_builds(self):
        options, tool = self.received()
        argv = [str(path), "--verify", *APKPairCLI().argv(options)[1:]]
        before = {p:pair.native.digest(p) for p in self.output.rglob("*") if p.is_file()}
        with patch.object(sys, "argv", argv), patch.object(sys, "stdout", new_callable=io.StringIO) as out:
            pair.main()
        self.assertEqual(out.getvalue().split(), ["verified_openwrt_pair_sha256", options["receipt_sha256"],
                                                 "verified_openwrt_ipk_pair_sha256", options["ipk_receipt_sha256"]])
        self.assertEqual(tool.call_count, 4)
        self.assertEqual(before, {p:pair.native.digest(p) for p in self.output.rglob("*") if p.is_file()})
        for extra in (["--signing-key", "/unused"], ["--pair", str(self.output)], ["--output", "/unused"]):
            with patch.object(sys, "argv", argv+extra), patch.object(sys, "stderr", new_callable=io.StringIO):
                with self.assertRaises(SystemExit):
                    pair.main()
        self.assertEqual(tool.call_count, 4)

    def test_four_require_both_trust_roots_same_release_and_exact_files(self):
        options, _ = self.received()
        for key in ("revision", "tree", "version", "public_key_sha256", "ipk_public_key_sha256",
                    "amd64_sha256", "arm64_sha256", "receipt_sha256", "ipk_receipt_sha256",
                    "arm64_binary", "ipk_arm64_host"):
            wrong = {"version":"1.2.4-r1", "arm64_binary":options["amd64_binary"],
                     "ipk_arm64_host":options["arm64_host"]}.get(key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                pair.verify(argparse.Namespace(**{**options, key: wrong or "f"*len(options[key])}))
        args = argparse.Namespace(**options)
        for p in (next(self.output.glob("*.apk")), next(self.output.rglob("*.ipk")),
                  self.output/"opkg-24.10/aarch64_generic/Packages.gz"):
            data = p.read_bytes()
            p.write_bytes(data+b"changed")
            with self.subTest(p=p), self.assertRaises(ValueError):
                pair.verify(args)
            p.write_bytes(data)
        (self.output/"extra").touch()
        with self.assertRaises(ValueError):
            pair.verify(args)

    def test_four_missing_or_crossed_reapproved_legs(self):
        options, _ = self.received()
        record = self.output/"openwrt-pair.json"
        receipt = json.loads(record.read_bytes())
        x, y = receipt["artifacts"]
        first = self.output/Path(x["path"]).name
        first.rename(self.root/"absent")
        with self.assertRaises(ValueError):
            pair.verify(argparse.Namespace(**options))
        (self.root/"absent").rename(first)
        x["architecture"], y["architecture"] = y["architecture"], x["architecture"]
        record.write_bytes(pair.native.json_bytes(receipt))
        options["receipt_sha256"] = pair.native.digest(record)
        with self.assertRaises(ValueError):
            pair.verify(argparse.Namespace(**options))

    def test_four_keep_first_family_pinned_across_other_verifier(self):
        options, _ = self.received()
        old = self.output/"opkg-24.10/x86_64/Packages.sig"
        original = pair.apk.verify_local_apk
        def replace(args):
            result = original(args)
            old.rename(self.root/args.target)
            old.write_bytes((self.root/args.target).read_bytes())
            return result
        with patch.object(pair.apk, "verify_local_apk", side_effect=replace), self.assertRaises(ValueError):
            pair.verify(argparse.Namespace(**options))

    def test_dual_feeds_reject_partial_or_crossed_options_before_signing(self):
        _, tool = self.combined()
        for key, value in (("ipk_host", self.root), ("ipk_target", "linux-arm64"), ("ipk_arm64_host", None),
                           ("ipk_signing_key", self.options["signing_key"]), ("ipk_public_key_sha256", "a"*64),
                           ("ipk_public_key", self.options["signing_key"]), ("ipk_amd64_host", self.options["arm64_host"]), ("ipk_arm64_host", self.root/"missing")):
            with self.subTest(key=key), self.assertRaises((ValueError, OSError)):
                pair.build(**{**self.options, key:value})
        tool.assert_not_called()
        self.builder.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_dual_feeds_and_both_apks_are_one_publication(self):
        script, _ = self.combined()
        original = script.ipk.build
        for fault in ("ipk", "apk", "revision", "tree", "version", "arm64_sha256", "replacement", "extra", "race"):
            def leg(*args):
                if fault == "ipk" and args[-1] == "linux-arm64":
                    raise ValueError("second IPK failed")
                return original(*args)
            def publish(*args):
                result = self.package(*args)
                if args[-1] == "linux-arm64":
                    if fault == "apk":
                        raise ValueError("second APK failed")
                    if fault == "race":
                        self.output.mkdir()
                        self.existing = self.output.stat()
                return result
            verify = script.verify
            def last_check(**kwargs):
                if fault in ("revision", "tree", "version", "arm64_sha256"):
                    kwargs[fault] = "9.8.7-r5" if fault == "version" else "f"*len(kwargs[fault])
                result = verify(**kwargs)
                if fault == "extra":
                    (kwargs["pair"]/"extra").touch()
                if fault == "replacement":
                    index = kwargs["pair"]/"x86_64"/"Packages.gz"
                    copy = self.root/"copy"
                    copy.write_bytes(index.read_bytes())
                    copy.replace(index)
                return result
            self.builder.side_effect = publish
            with self.subTest(fault=fault), patch.object(script.ipk, "build", side_effect=leg), \
                    patch.object(script, "verify", side_effect=last_check), self.assertRaises((ValueError, OSError)):
                pair.build(**self.options)
            if fault == "race":
                self.assertEqual(self.output.stat().st_ino, self.existing.st_ino)
                self.assertEqual(list(self.output.iterdir()), [])
            else:
                self.assertFalse(self.output.exists())

    def test_opkg_pair_cli_without_apk_or_separate_signing_requests_for_apk(self):
        script, tool = self.opkg_pair()
        argv = [script.__file__]
        for key, value in self.options.items():
            argv.extend(["--"+key.replace("_", "-"), str(value)])
        with patch.object(sys, "argv", argv + ["--version", "1.2.3-r2"]), \
                patch.object(sys, "stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
            script.main()
        tool.assert_not_called()
        with patch.object(sys, "argv", argv), patch.object(sys, "stdout", new_callable=io.StringIO) as out:
            script.main()
        self.builder.assert_not_called()
        record = self.output/"openwrt-ipk-pair.json"
        self.assertEqual(out.getvalue().split(), ["openwrt_ipk_pair_sha256", pair.native.digest(record)])
        receipt = json.loads(record.read_bytes())
        self.assertEqual(set(p.name for p in self.output.iterdir()), {"x86_64","aarch64_generic",record.name})
        self.assertEqual((receipt["source"], receipt["tree"]), ("a"*40, "b"*40))
        self.assertNotIn(str(self.root), record.read_text())
        for arch, label in (("amd64", "x86_64"), ("arm64", "aarch64_generic")):
            feed = self.output/label
            row = receipt["feeds"][arch]
            self.assertEqual(row["architecture"], label)
            self.assertEqual(row["binarySha256"], self.options[arch+"_sha256"])
            self.assertEqual(row["manifestSha256"], pair.native.digest(feed/"manifest.json"))
            self.assertEqual(row["packageSha256"], pair.native.digest(feed/f"happy_1.2.3-r1_{label}.ipk"))
        self.assertEqual([c.args[0][1] for c in tool.call_args_list].count("-S"), 2)
        tool.reset_mock()
        with self.assertRaises(ValueError):
            script.build(**self.options)
        tool.assert_not_called()

    def test_opkg_pair_requires_independent_hosts_before_either_signature(self):
        script, tool = self.opkg_pair()
        opts = self.options
        with self.assertRaises(ValueError):
            script.build(**dict(opts, arm64_host=opts["amd64_host"]))
        for source in (opts["public_key"], opts["arm64_host"]/"bin/usign"):
            alias = self.root/"extra-name"
            alias.hardlink_to(source)
            with self.subTest(source=source), self.assertRaises(ValueError):
                script.build(**opts)
            alias.unlink()
        tool.assert_not_called()
        self.assertFalse(self.output.exists())
        # Same bytes in two separate ImageBuilder trees are legitimate.
        a, b = (opts[key]/"bin/usign" for key in ("amd64_host", "arm64_host"))
        self.assertEqual(a.read_bytes(), b.read_bytes())
        self.assertFalse(a.samefile(b))
        script.build(**opts)
        self.assertEqual([c.args[0][0] for c in tool.call_args_list if c.args[0][1] == "-S"], [str(a), str(b)])

    def test_opkg_pair_rejects_second_leg_or_wrong_trust_before_signing(self):
        script, tool = self.opkg_pair()
        for key, value in (("arm64_sha256", "c"*64), ("public_key_sha256", "c"*64),
                           ("revision", "d"*40), ("arm64_host", self.root/"missing")):
            with self.subTest(key=key), self.assertRaises((ValueError, OSError)):
                script.build(**{**self.options, key:value})
        tool.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_opkg_pair_late_failure_never_exposes_partial_feed(self):
        script, tool = self.opkg_pair()
        sign = script.ipk.build
        for fault in ("failure", "manifest", "extra", "source", "substitute", "concurrent"):
            def change(*args, **kwargs):
                digest = sign(*args, **kwargs)
                if args[7] == "linux-arm64":
                    first = args[6].parent/"x86_64"
                    if fault == "failure":
                        raise ValueError("stopped before publication")
                    if fault == "manifest":
                        (first/"manifest.json").write_bytes(b"{}")
                    if fault == "extra":
                        (first/"extra").touch()
                    if fault == "source":
                        self.identity.return_value = dict(self.source, sourceTree="e"*40)
                    if fault == "substitute":
                        before = first/"Packages.gz"
                        other = first/"copy"
                        other.write_bytes(before.read_bytes())
                        other.chmod(0o600)
                        other.replace(before)
                    if fault == "concurrent":
                        self.output.mkdir()
                        (self.output/"keep").touch()
                return digest
            self.identity.return_value = self.source
            with self.subTest(fault=fault), patch.object(script.ipk, "build", side_effect=change):
                with self.assertRaises((ValueError, OSError)):
                    script.build(**self.options)
                if fault == "concurrent":
                    self.assertEqual(list(self.output.iterdir()), [self.output/"keep"])
                else:
                    self.assertFalse(self.output.exists())

    def retained_pair(self):
        script, tool = self.opkg_pair()
        receipt = script.build(**self.options)
        self.options["signing_key"].unlink()
        self.patch(script, "build", side_effect=AssertionError("no rebuild"))
        self.patch(script.ipk.APK, "read_signing_key", side_effect=AssertionError("no key"))
        self.patch(script.native, "source_identity", side_effect=AssertionError("no checkout needed"))
        self.patch(script.native, "verified_program", side_effect=AssertionError("no build records needed"))
        tool.reset_mock()
        args = {k:v for k,v in self.options.items() if k not in ("output","native_version","signing_key")}
        args.update(pair=self.output, tree=self.source["sourceTree"], receipt_sha256=receipt)
        return script, tool, args

    def test_retained_ipks_verify_only_two_architectures_without_signing(self):
        script, tool, args = self.retained_pair()
        argv = [script.__file__, "--verify"]
        for key, value in args.items():
            argv.extend(["--"+key.replace("_","-"), str(value)])
        for extra in (["--receipt-sha256", "f"*64], ["--signing-key", "never"], ["--out", "never"]):
            with patch.object(sys,"argv",argv+extra), patch.object(sys,"stderr",new_callable=io.StringIO), \
                    self.assertRaises(SystemExit):
                script.main()
        tool.assert_not_called()
        def snapshot():
            return {p:script.stage.input_stamp(p.lstat()) for p in self.output.rglob("*")}
        before = snapshot()
        with patch.object(sys, "argv", argv), patch.object(sys, "stdout", new_callable=io.StringIO) as out:
            script.main()
        self.assertEqual(out.getvalue().split(), ["verified_openwrt_ipk_pair_sha256", args["receipt_sha256"]])
        self.assertEqual([c.args[0][1] for c in tool.call_args_list], ["-V", "-V"])
        self.assertEqual(snapshot(), before)
        tool.side_effect = [None, script.subprocess.CalledProcessError(1, "fixture")]
        with patch.object(sys, "argv", argv), patch.object(sys, "stdout", new_callable=io.StringIO) as out, \
                patch.object(sys, "stderr", new_callable=io.StringIO), self.assertRaises(SystemExit) as denied:
            script.main()
        self.assertEqual(denied.exception.code, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(snapshot(), before)

    def test_retained_ipks_refuse_reused_host_before_either_verification(self):
        script, tool, args = self.retained_pair()
        with self.assertRaises(ValueError):
            script.verify(**dict(args, arm64_host=args["amd64_host"]))
        tool.assert_not_called()
        self.assertEqual(script.verify(**args), args["receipt_sha256"])
        self.assertEqual([c.args[0][0] for c in tool.call_args_list],
                         [str(args[key]/"bin/usign") for key in ("amd64_host", "arm64_host")])

    def test_retained_ipks_require_independent_source_trust_and_exact_layout(self):
        script, tool, args = self.retained_pair()
        for key in ("receipt_sha256", "public_key_sha256", "tree", "revision",
                    "amd64_sha256","arm64_sha256","version"):
            wrong = "9.8.7-r5" if key == "version" else "f"*len(args[key])
            with self.subTest(key=key), self.assertRaises((ValueError, OSError)):
                script.verify(**{**args,key:wrong})
        tool.assert_not_called()
        for folder in (self.output, self.output/"aarch64_generic"):
            extra = folder/"extra"
            extra.touch()
            with self.assertRaises(ValueError):
                script.verify(**args)
            extra.unlink()
        tool.assert_not_called()
        alias = self.root/"link"
        alias.symlink_to(self.output)
        with self.assertRaises(ValueError):
            script.verify(**{**args,"pair":alias})
        old = self.output/"openwrt-ipk-pair.json"
        raw = old.read_bytes()
        row = json.loads(raw)
        feeds = row["feeds"]
        feeds["amd64"],feeds["arm64"] = feeds["arm64"],feeds["amd64"]
        for bad in (raw+b"\n", script.native.json_bytes(row), raw.replace(b'{"format"', b'{"extra":1,"format"')):
            old.write_bytes(bad)
            with self.assertRaises(ValueError):
                script.verify(**{**args,"receipt_sha256":script.native.digest(old)})
        old.write_bytes(raw)
        for path in (self.output/"x86_64").iterdir():
            data = path.read_bytes()
            path.write_bytes(data+b"!")
            with self.subTest(path=path.name), self.assertRaises((ValueError,OSError)):
                script.verify(**args)
            path.write_bytes(data)

    def test_retained_ipks_pin_both_legs_and_receipt_across_verification(self):
        script, tool, args = self.retained_pair()
        original = script.ipk.verify
        for path in (self.output/"x86_64/Packages.gz", self.output/"aarch64_generic/Packages.sig",
                     self.output/"openwrt-ipk-pair.json", self.public):
            def replace(*pos, **kw):
                result = original(*pos, **kw)
                if kw["target"] == "linux-amd64":
                    copy = self.root/"substitute"
                    copy.write_bytes(path.read_bytes())
                    copy.chmod(path.stat().st_mode)
                    copy.replace(path)
                return result
            with self.subTest(path=path), patch.object(script.ipk, "verify", side_effect=replace), \
                    self.assertRaises(ValueError):
                script.verify(**args)
