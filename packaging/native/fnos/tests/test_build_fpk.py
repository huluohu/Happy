"""Exercise the real native project path without invoking a vendor tool."""
import base64
import gzip
import hashlib
import io
import tarfile
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
fixture = runpy.run_path(str(HERE / "tests/test_stage_project.py"))


class ArchiveTail(unittest.TestCase):
    def test_readback_requires_full_gzip_and_tar_end(self):
        check = runpy.run_path(str(HERE / "build-fpk.py"))["check_members"]
        # Both layers pass through this reader. Keep every reviewed member
        # byte-identical; only damage bytes past the final member.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tar:
            item = tarfile.TarInfo("manifest")
            item.size = 1
            tar.addfile(item, io.BytesIO(b"x"))
        body = buf.getvalue()[:1024]
        valid = gzip.compress(body + bytes(1024))

        def read(data):
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                return check(archive, {}, {"manifest": 64})

        for raw in (valid, gzip.compress(buf.getvalue())):
            self.assertEqual(read(raw), {"manifest": b"x"})
        for label, raw in (
            ("truncated gzip", valid[:-8]),
            ("wrong gzip CRC", valid[:-8] + bytes([valid[-8] ^ 1]) + valid[-7:]),
            ("missing tar end", gzip.compress(body)),
            ("one zero block", gzip.compress(body + bytes(512))),
            ("partial padding", gzip.compress(body + bytes(1025))),
            ("garbage after members", gzip.compress(body + b"x" + bytes(1023))),
            ("trailing data", valid + gzip.compress(b"unexpected")),
        ):
            with self.subTest(label=label), self.assertRaises((OSError, EOFError, ValueError, tarfile.TarError)):
                read(raw)


class BuildFPK(unittest.TestCase):
    def setUp(self):
        self.cmd = runpy.run_path(str(HERE / "build-fpk.py"))
        self.project = fixture["Project"]()
        self.project.setUp()
        self.addCleanup(self.project.doCleanups)
        self.record = {"sha256": fixture["sha"](self.project.elf)}
        self.source = {"sourceCommit": "1" * 40, "sourceTree": "2" * 40, "sourceDateEpoch": 0}

    def release(self):
        # Only Git/Go provenance is synthetic. Use production staging,
        # readback, paths, cohort validation and filesystem publication.
        root = self.project.root
        packages = root/"bin/packages"
        packages.mkdir(parents=True, exist_ok=True)
        self.bundle = packages/"happy-native-v1-linux-amd64.tar.gz"
        self.project.args[0].rename(self.bundle)
        self.output = packages/"happy-fnos-v1-1.2.3"
        self.args = ("v1", self.source["sourceCommit"], self.project.args[1], *self.project.args[3:7], root/"fnpack")
        tools = HERE.parents[2]/"scripts"
        native = runpy.run_path(str(tools/"native-packages.py"))
        # Even synthetic provenance must retain the installed build slots
        # until the local package is published.
        program = packages/"happy-v1-linux-amd64/happy"
        record = native["record_path"](root, "v1", "amd64", "product")
        for path in (program, record):
            path.parent.mkdir(mode=0o700, parents=True)
        program.write_bytes(self.project.elf)
        program.chmod(0o755)
        record.write_bytes(json.dumps(self.record).encode())
        native.update(source_identity=lambda *_: self.source, verified_program=lambda *_: self.record)
        self.cohort = runpy.run_path(str(tools/"verify-platform-cohort.py"))
        scripts = {"native-packages.py":native, "verify-platform-cohort.py":self.cohort}
        self.build = self.cmd["build"]
        self.enterContext(patch.dict(self.build.__globals__, ROOT=root))
        original = runpy.run_path
        self.enterContext(patch.object(runpy, "run_path", side_effect=lambda path:
            scripts.get(Path(path).name) or original(path)))

    def pack_fixture(self, tool, staged):
        # A local test archive, not the vendor executable.
        with tarfile.open(staged/"app.tgz", "w:gz", format=tarfile.USTAR_FORMAT) as app:
            for item in sorted((staged/"app").iterdir()):
                app.add(item, arcname=item.name)
        checksum = hashlib.md5((staged/"app.tgz").read_bytes(), usedforsecurity=False).hexdigest()
        with (staged/"manifest").open("a") as out:
            out.write("checksum="+checksum+"\n")
        package = staged/"fixture.fpk"
        items = sorted(staged.iterdir())
        with tarfile.open(package, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for item in items:
                if item.name != "app":
                    tar.add(item, arcname=item.name)
        return package

    def check_output(self, receipt):
        row, = receipt["artifacts"]
        self.assertEqual(Path(row["path"]), self.output/"Happy-1.2.3-x86-unsigned.fpk")
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {"Happy.lock.json", "fnos.json", Path(row["path"]).name})
        with tarfile.open(row["path"], "r:gz") as outer:
            with outer.extractfile("app.tgz") as payload, tarfile.open(fileobj=payload, mode="r:gz") as app:
                for name, expected in fixture["DISTRIBUTION"].items():
                    item = app.getmember("share/happy/" + name)
                    self.assertEqual(item.mode, 0o644)
                    self.assertEqual(app.extractfile(item).read(), expected)
        raw = (self.output/"fnos.json").read_bytes()
        self.assertEqual(json.loads(raw),receipt)
        linux = dict(platform="linux", architecture="amd64", path=str(self.bundle), sha256=self.args[2])
        self.cohort["verify_fnos_receipt"](dict(receipt,artifacts=[linux,row]), fixture["sha"](raw))

    def review_cli(self):
        options = ("bundle", "sha256", "source", "version", "icons", "icon-sha256", "large-icon-sha256", "output")
        argv = [str(HERE / "stage-project.py")]
        for name, value in zip(options, self.project.args, strict=True):
            argv.extend(["--" + name, str(value)])
        with patch("sys.argv", argv):
            runpy.run_path(argv[0], run_name="__main__")

    def test_review_cli_requires_complete_native_archive_before_project(self):
        bundle, _, source = self.project.args[:3]
        original = bundle.read_bytes()
        with tarfile.open(fileobj=io.BytesIO(original), mode="r:gz") as native:
            native.getmembers()
            end = native.offset
        contents = gzip.decompress(original)
        body = contents[:end]
        exact = gzip.compress(body + bytes(1024))
        read = self.cmd["project"]["project_native"]
        self.assertEqual(read(original, source), read(exact, source))
        for label, data in (("omitted gzip trailer", original[:-8]),
                            ("one tar block", gzip.compress(body + bytes(512))),
                            ("partial padding", gzip.compress(body + bytes(1025))),
                            ("second tar", exact + original)):
            with self.subTest(label=label):
                self.project.args[-1] = output = self.project.root / label
                bundle.write_bytes(data)
                self.project.args[1] = fixture["sha"](data)
                with self.assertRaises(SystemExit) as caught:
                    self.review_cli()
                self.assertEqual(caught.exception.code, 2)
                self.assertFalse(output.exists())
        self.project.args[-1] = self.project.out
        bundle.write_bytes(original)
        self.project.args[1] = fixture["sha"](original)
        self.review_cli()
        self.assertTrue((self.project.out / "Happy.lock.json").is_file())

    def test_review_cli_partial_lock_then_same_arguments(self):
        output = self.project.out
        before = set(output.parent.iterdir())

        def fail(lock, stream, **kwargs):
            stream.write("{")
            raise OSError("interrupted lock write")

        with patch.object(json, "dump", fail), self.assertRaises(SystemExit) as error:
            self.review_cli()
        self.assertEqual(error.exception.code, 2)
        self.assertEqual(set(output.parent.iterdir()), before)
        self.review_cli()
        raw = (output / "Happy.lock.json").read_bytes()
        self.assertNotIn(str(output.parent).encode(), raw)
        self.assertNotIn(b".fnos-review-", raw)
        self.assertEqual(set(p.name for p in output.iterdir()), {"Happy", "Happy.lock.json"})
        args = self.cmd["reviewed_inputs"](output, fixture["sha"](raw), output.parent / "fnpack")
        self.assertEqual(args["approved_lock"], raw)
        self.assertEqual(args["icons"], output / "Happy")
        # A private fresh stage with a different location must reproduce the lock.
        self.project.stage(*self.project.args[:-1], output.parent / "fresh")
        self.assertEqual((output.parent / "fresh/Happy.lock.json").read_bytes(), raw)

    def test_review_cli_must_read_lock_back_before_publication(self):
        def truncated(lock, stream, **kwargs):
            stream.write("{}")

        with patch.object(json, "dump", truncated), self.assertRaises(SystemExit) as error:
            self.review_cli()
        self.assertEqual(error.exception.code, 2)
        self.assertFalse(os.path.lexists(self.project.out))

    def test_review_cli_racing_empty_directory_wins(self):
        output = self.project.out
        dump = json.dump

        def race(lock, stream, **kwargs):
            dump(lock, stream, **kwargs)
            self.assertFalse(os.path.lexists(output))
            output.mkdir()
            self.winner = output.stat()

        with patch.object(json, "dump", race), self.assertRaises(SystemExit) as error:
            self.review_cli()
        self.assertEqual(error.exception.code, 2)
        self.assertTrue(os.path.samestat(output.stat(), self.winner))
        self.assertEqual(list(output.iterdir()), [])
        (output / "keep").write_bytes(b"other stage")
        with self.assertRaises(SystemExit):
            self.review_cli()
        self.assertEqual((output / "keep").read_bytes(), b"other stage")

    def stage_request(self):
        parent = tempfile.TemporaryDirectory()
        self.addCleanup(parent.cleanup)
        self.review = Path(parent.name)/"reviewed"
        self.project.stage(*self.project.args[:-1], self.review)
        self.lock = self.review/"Happy.lock.json"
        self.release()
        return ["--native-version", "v1", "--fnpack", str(self.args[-1]),
                "--reviewed-stage", str(self.review), "--lock-sha256", fixture["sha"](self.lock.read_bytes())]

    def transfer_request(self, *, arch="amd64", reviewed=True):
        # Retain a helper and the unit together with the projected distribution.
        sha = fixture["sha"]
        base = self.project.args[0]
        with tarfile.open(base, "r:gz") as bundle:
            rows = {m.name: bundle.extractfile(m).read() for m in bundle}
        doc = json.loads(rows.pop("manifest.json"))
        doc.update(goVersion="go1.27.4", arch=arch, releaseSequence=1, releaseId="candidate-"+doc["sourceCommit"])
        rows["happy.service.in"] = b"fixture unit\n"
        doc["files"].append(dict(path="happy.service.in", size=len(rows["happy.service.in"]),
                                 mode=0o644, sha256=sha(rows["happy.service.in"])))
        rows["manifest.json"] = json.dumps(doc).encode()
        with tarfile.open(base, "w:gz", format=tarfile.USTAR_FORMAT) as bundle:
            for name, data in rows.items():
                member = tarfile.TarInfo(name)
                member.mode = 0o755 if name in ("happy", "happy-native") else 0o644
                member.size = len(data)
                bundle.addfile(member, io.BytesIO(data))
        self.project.args[1] = sha(base.read_bytes())
        args = self.stage_request() if reviewed else None
        if args is None:
            self.release()
            args = ["--native-version", "v1", "--fnpack", str(self.args[-1])]
            for flag, arg in zip(("revision", "sha256", "version", "icons", "icon-sha256", "large-icon-sha256"),
                                 self.args[1:-1], strict=True):
                args.extend(["--"+flag, str(arg)])
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        cache = Path(work.name)/"cache"
        self.output = Path(work.name)/"received"
        cache.mkdir(mode=0o700)
        self.bundle = self.bundle.rename(cache/self.bundle.name)
        evidence = cache/"native-evidence/happy-v1"
        evidence.mkdir(parents=True)
        payload = [dict(item, sourcePath="/original/build/"+item["path"]) for item in doc["files"]
                   if item["path"] not in ("happy", "happy-native")]
        inventory = dict(format="happy-native-inventory-v1", sourceDateEpoch=0,
                         payloadFiles=payload, compatibilityFiles=[])
        native = runpy.run_path(str(HERE.parents[2]/"scripts/native-packages.py"))
        env = native["target_environment"]("linux", "amd64")
        settings = dict(env, vcs="git", **{"vcs.modified":"false", "vcs.revision":self.source["sourceCommit"]})
        for role, name in (("product", "happy"), ("helper", "happy-native")):
            path = "/original/build/"+name
            common = dict(path=path, sourceCommit=doc["sourceCommit"], sourceTree=doc["sourceTree"],
                          sha256=sha(rows[name]), goVersion=doc["goVersion"])
            command = ["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true", "-ldflags",
                       "-s -w", "-o", path, "./"+native["PROGRAM_PATHS"][role].split("/", 2)[2]]
            record = dict(common, format="happy-native-build-verification-v1", kind=role,
                          scope="compile-and-metadata-only", exit=0, sourceDateEpoch=0, environment=env,
                          size=len(rows[name]), command=command, buildSettings=settings)
            raw = json.dumps(record).encode()
            (evidence/("amd64-"+role+".json")).write_bytes(raw)
            inventory[role] = dict(common, verificationSHA256=sha(raw), os="linux", arch="amd64",
                                   isa="v1", cgoEnabled=False)
        raw = json.dumps(inventory).encode()
        (evidence/"amd64-inventory.json").write_bytes(raw)
        self.inspected = []

        def inspect(path, system, target, source, role):
            self.assertEqual((system, target, source), ("linux", "amd64", self.source))
            self.assertEqual(os.environ["GOPROXY"], "off")
            self.assertEqual(path.read_bytes(), rows["happy" if role == "product" else "happy-native"])
            self.assertFalse(path.is_relative_to(cache))
            self.inspected.append(role)
            return doc["goVersion"], settings

        self.enterContext(patch.dict(native, build_metadata=inspect,
                                     verified_program=lambda *_: self.fail("read local build slot")))
        return [*args, "--output", str(self.output), "--native-archives", str(cache),
                "--native-inventory-sha256", sha(raw), "--native-product-sha256", self.record["sha256"]]

    def local_review(self):
        native = runpy.run_path(str(HERE.parents[2]/"scripts/native-packages.py"))
        self.release()
        root = self.project.root
        program = root/"bin/packages/happy-v1-linux-amd64/happy"
        record = native["record_path"](root, "v1", "amd64", "product")
        env = native["target_environment"]("linux", "amd64")
        settings = dict(env, vcs="git", **{"vcs.modified":"false", "vcs.revision":self.source["sourceCommit"]})
        doc = dict(self.source, format="happy-native-build-verification-v1", kind="product",
                   scope="compile-and-metadata-only", exit=0, environment=env, path=str(program),
                   size=program.stat().st_size, sha256=fixture["sha"](self.project.elf),
                   command=["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true", "-ldflags",
                            "-s -w", "-o", str(program), "./cmd/happy"],
                   goVersion="go1.27.4", buildSettings=settings)
        record.write_bytes(json.dumps(doc).encode())
        # Only Git identity and Go binary metadata are synthetic; use the
        # real local build-record reader against the original absolute paths.
        self.enterContext(patch.dict(native["verified_program"].__globals__,
                                     build_metadata=lambda *_: ("go1.27.4", settings)))
        scripts = runpy.run_path(str(HERE.parents[2]/"scripts/native-packages.py"))
        scripts["verified_program"] = native["verified_program"]
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        reviewed = Path(work.name)/"review"
        flags = ("native-version", "revision", "sha256", "version", "icons", "icon-sha256", "large-icon-sha256")
        args = [arg for key, value in zip(flags, self.args[:-1], strict=True) for arg in ("--"+key, str(value))]
        return args + ["--stage-only", "--output", str(reviewed)], reviewed, program, record

    def test_local_review_then_pack_without_transferred_inputs(self):
        args, reviewed, program, record = self.local_review()
        with patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")), \
                patch("sys.stdout", new=io.StringIO()) as out:
            self.cmd["main"](args)
        report = json.loads(out.getvalue())
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(report["nativeProductEvidenceSHA256"], fixture["sha"](record.read_bytes()))
        self.assertEqual(report["happySHA256"], fixture["sha"](program.read_bytes()))
        self.assertEqual(set(reviewed.iterdir()), {reviewed/"Happy", reviewed/"Happy.lock.json"})
        raw = (reviewed/"Happy.lock.json").read_bytes()
        self.assertEqual(report["lockSHA256"], fixture["sha"](raw))
        self.assertFalse(self.output.exists())
        with patch.dict(self.build.__globals__, pack=self.pack_fixture), patch("sys.stdout", new=io.StringIO()) as out:
            self.cmd["main"](["--native-version", "v1", "--fnpack", str(self.args[-1]),
                              "--reviewed-stage", str(reviewed), "--lock-sha256", fixture["sha"](raw)])
        self.check_output(json.loads(out.getvalue()))
        self.assertEqual((self.output/"Happy.lock.json").read_bytes(), raw)

    def signed_fixture(self, tool, staged, *, tamper=None):
        # fnpack's signature material beside the unsigned layout: the readback
        # must accept exactly this shape and nothing looser.
        package = self.pack_fixture(tool, staged)
        certificate = (HERE / "developer.crt").read_bytes()
        members = {}
        with tarfile.open(package, "r:gz") as tar:
            for item in tar:
                if item.isfile():
                    members[item.name] = tar.extractfile(item).read()
        checksums = dict(version=1, hash="sha256", files=[
            dict(path=name, sha256=hashlib.sha256(raw).hexdigest()) for name, raw in sorted(members.items())])
        signature = dict(version=1, algorithm="RSA-SHA256",
                         certificate_sha256=self.build.__globals__["certificate_digest"](certificate),
                         signature=base64.b64encode(bytes(256)).decode())
        if tamper == "uncovered":
            checksums["files"].pop()
        if tamper == "checksum":
            checksums["files"][0]["sha256"] = "0" * 64
        if tamper == "signer":
            certificate = certificate.replace(b"fnOS Development", b"fnOS Devel0pment")
        if tamper == "signature":
            signature["algorithm"] = "RSA-SHA1"
        meta = {"META-INF/checksums.json": json.dumps(checksums).encode(), "META-INF/developer.crt": certificate,
                "META-INF/signature.json": json.dumps(signature).encode()}
        signed = staged/"fixture-signed.fpk"
        with tarfile.open(signed, "w:gz", format=tarfile.USTAR_FORMAT) as out:
            with tarfile.open(package, "r:gz") as tar:
                for item in tar:
                    out.addfile(item, tar.extractfile(item) if item.isfile() else None)
            info = tarfile.TarInfo("META-INF")
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            out.addfile(info)
            for name, raw in meta.items():
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(raw), 0o644
                out.addfile(info, io.BytesIO(raw))
        return signed

    def signed_review(self):
        args, reviewed, program, record = self.local_review()
        with patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")), \
                patch("sys.stdout", new=io.StringIO()):
            self.cmd["main"](args)
        raw = (reviewed/"Happy.lock.json").read_bytes()
        work = self.enterContext(tempfile.TemporaryDirectory())
        key = Path(work)/"developer.key"
        key.write_bytes(b"test key")
        key.chmod(0o600)
        return ["--native-version", "v1", "--fnpack", str(self.args[-1]), "--reviewed-stage", str(reviewed),
                "--lock-sha256", fixture["sha"](raw), "--key", str(key)], key

    def test_signed_build_passes_the_key_and_records_the_signer(self):
        argv, key = self.signed_review()
        seen = []
        def pack(tool, staged, key=None):
            seen.append(key)
            return self.signed_fixture(tool, staged)
        with patch.dict(self.build.__globals__, pack=pack), patch("sys.stdout", new=io.StringIO()) as out:
            self.cmd["main"](argv)
        receipt = json.loads(out.getvalue())
        self.assertEqual(seen, [key])
        row, = receipt["artifacts"]
        self.assertIs(receipt["signed"], True)
        self.assertEqual(receipt["certificateSHA256"],
                         self.build.__globals__["certificate_digest"]((HERE / "developer.crt").read_bytes()))
        self.assertEqual(Path(row["path"]), self.output/"Happy-1.2.3-x86.fpk")
        self.assertEqual({p.name for p in self.output.iterdir()}, {"Happy.lock.json", "fnos.json", "Happy-1.2.3-x86.fpk"})
        with tarfile.open(row["path"], "r:gz") as outer:
            self.assertEqual(outer.extractfile("META-INF/developer.crt").read(), (HERE / "developer.crt").read_bytes())

    def test_signed_readback_refuses_tampered_signature_material(self):
        argv, key = self.signed_review()
        for tamper in ("uncovered", "checksum", "signer", "signature"):
            with self.subTest(tamper=tamper), patch("sys.stderr", new=io.StringIO()), \
                    patch.object(self, "output", self.output.with_name(self.output.name + "-" + tamper)), \
                    patch.dict(self.build.__globals__, pack=lambda tool, staged, key=None, t=tamper:
                               self.signed_fixture(tool, staged, tamper=t)):
                with self.assertRaises(SystemExit) as result:
                    self.cmd["main"](argv + ["--output", str(self.output)])
                self.assertEqual(result.exception.code, 1)
                self.assertFalse(self.output.exists())

    def test_unsigned_build_refuses_signature_material_and_key_rules(self):
        argv, key = self.signed_review()
        with patch("sys.stderr", new=io.StringIO()):
            # signature members in a build that was not asked to sign
            with patch.dict(self.build.__globals__, pack=lambda tool, staged, key=None:
                            self.signed_fixture(tool, staged)), patch.object(
                            self, "output", self.output.with_name(self.output.name + "-smuggled")):
                with self.assertRaises(SystemExit) as result:
                    self.cmd["main"](argv + ["--output", str(self.output)])
                self.assertEqual(result.exception.code, 1)
                self.assertFalse(self.output.exists())
            # --key without --fnpack, and signing material offered to a review
            for bad in (argv[:argv.index("--fnpack")] + argv[argv.index("--reviewed-stage"):],
                        argv + ["--stage-only"]):
                with self.assertRaises(SystemExit) as result:
                    self.cmd["main"](bad)
                self.assertEqual(result.exception.code, 2)
            # the key must be a private regular file owned by the builder
            held = self.cmd["held_private"]
            held(key, 16 << 10, "supply a private developer key file")
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                held(key, 16 << 10, "supply a private developer key file")

    def test_local_review_refuses_changed_product_or_evidence(self):
        args, reviewed, program, record = self.local_review()
        original = self.build.__globals__["prepare"]
        with patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")), \
                patch("sys.stderr", new=io.StringIO()):
            for bad in (args[:-2], args + ["--native-inventory-sha256", "1"*64]):
                with self.assertRaises(SystemExit) as result:
                    self.cmd["main"](bad)
                self.assertEqual(result.exception.code, 2)
            raw = record.read_bytes()
            record.write_bytes(json.dumps(dict(json.loads(raw), sourceTree="0"*40)).encode())
            with self.assertRaises(SystemExit) as result:
                self.cmd["main"](args)
            self.assertEqual(result.exception.code, 1)
            record.write_bytes(raw)
            for path in (program, record, self.bundle):
                def changed(*items):
                    result = original(*items)
                    old = path.rename(path.with_name(path.name + ".old"))
                    path.write_bytes(old.read_bytes())
                    path.chmod(old.stat().st_mode & 0o777)
                    return result
                with patch.dict(self.build.__globals__, prepare=changed), self.assertRaises(SystemExit) as result:
                    self.cmd["main"](args)
                self.assertEqual(result.exception.code, 1)
                self.assertTrue(path.with_name(path.name + ".old").exists())
                self.assertFalse(reviewed.exists())
            self.assertFalse(self.output.exists())

    def local_pack_replacement(self, reviewed_input):
        args, reviewed, program, record = self.local_review()
        pack_args = ["--fnpack", str(self.args[-1])]
        if reviewed_input:
            with patch("sys.stdout", new=io.StringIO()):
                self.cmd["main"](args)
            pin = fixture["sha"]((reviewed/"Happy.lock.json").read_bytes())
            pack_args += args[:2] + ["--reviewed-stage", str(reviewed), "--lock-sha256", pin]
        else:
            pack_args += args[:-3]
        for changed in (program, record, self.bundle):
            def replace(tool, project):
                built = self.pack_fixture(tool, project)
                old = changed.rename(changed.with_name(changed.name + ".prior"))
                changed.write_bytes(old.read_bytes())
                changed.chmod(old.stat().st_mode & 0o777)
                return built

            with patch.dict(self.build.__globals__, pack=replace), patch("sys.stdout", new=io.StringIO()) as out, \
                    patch("sys.stderr", new=io.StringIO()) as err, self.assertRaises(SystemExit) as result:
                self.cmd["main"](pack_args)
            self.assertEqual(result.exception.code, 1)
            self.assertIn("local native inputs changed", err.getvalue())
            self.assertEqual(out.getvalue(), "")
            self.assertFalse(self.output.exists())
        with patch.dict(self.build.__globals__, pack=self.pack_fixture), patch("sys.stdout", new=io.StringIO()) as out:
            self.cmd["main"](pack_args)
        self.check_output(json.loads(out.getvalue()))

    def test_direct_local_pack_replacement(self):
        self.local_pack_replacement(False)

    def test_reviewed_local_pack_replacement(self):
        self.local_pack_replacement(True)

    def stage_transfer(self):
        args = self.transfer_request(reviewed=False)
        return args[:2] + ["--stage-only"] + args[4:]

    def test_verified_transfer_stage_then_rebuild(self):
        args = self.stage_transfer()
        reviewed = self.output
        with patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")), \
                patch("sys.stdout", new=io.StringIO()) as out:
            self.cmd["main"](args)
        report = json.loads(out.getvalue())
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(self.inspected, ["product", "helper"])
        self.assertEqual(set(reviewed.iterdir()), {reviewed/"Happy", reviewed/"Happy.lock.json"})
        original = (reviewed/"Happy.lock.json").read_bytes()
        self.assertEqual(report["lockSHA256"], fixture["sha"](original))
        self.assertNotIn("artifacts", report)
        self.output = reviewed.parent/"rebuild"
        # The fixture's approval is local to this test. Reproduce the entire
        # project from clean inputs, not from the staged executable or hooks.
        rebuild = [*args[:2], "--fnpack", str(self.args[-1]), "--reviewed-stage", str(reviewed),
                   "--lock-sha256", fixture["sha"](original), "--output", str(self.output),
                   *args[args.index("--native-archives"):]]
        with patch.dict(self.build.__globals__, pack=self.pack_fixture), patch("sys.stdout", new=io.StringIO()) as out:
            self.cmd["main"](rebuild)
        self.assertEqual(self.inspected, ["product", "helper"] * 2)
        self.check_output(json.loads(out.getvalue()))
        self.assertEqual((self.output/"Happy.lock.json").read_bytes(), original)
        self.assertEqual((reviewed/"Happy.lock.json").read_bytes(), original)

    def test_stage_only_refuses_ambiguous_or_changed_inputs(self):
        args = self.stage_transfer()
        with patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")), \
                patch("sys.stderr", new=io.StringIO()):
            for bad in (args + ["--fnpack", str(self.args[-1])], args + ["--stage-only"],
                        args[:args.index("--native-archives")], args[:-1] + ["0" * 64],
                        args[:3] + ["--reviewed-stage", str(self.project.root), "--lock-sha256", "0"*64]
                        + args[args.index("--output"):]):
                with self.subTest(args=bad), self.assertRaises(SystemExit):
                    self.cmd["main"](bad)
                self.assertFalse(self.output.exists())
            original = self.build.__globals__["prepare"]
            def changed(*items):
                result = original(*items)
                self.bundle.touch()
                self.bundle.chmod(0o600 if self.bundle.stat().st_mode & 0o777 != 0o600 else 0o400)
                return result
            with patch.dict(self.build.__globals__, prepare=changed), self.assertRaises(SystemExit) as err:
                self.cmd["main"](args)
            self.assertEqual(err.exception.code, 1)
            self.assertFalse(self.output.exists())

    def test_received_cache_rebuilds_approved_stage_without_original_host(self):
        args = self.transfer_request()
        with patch.dict(self.build.__globals__, pack=self.pack_fixture), patch("sys.stdout", new=io.StringIO()) as stdout:
            self.cmd["main"](args)
        self.assertEqual(self.inspected, ["product", "helper"])
        receipt = json.loads(stdout.getvalue())
        self.assertIs(receipt["signed"], False)
        self.assertEqual(receipt["lockSHA256"], fixture["sha"](self.lock.read_bytes()))
        self.check_output(receipt)

    def test_received_cache_with_explicit_release_inputs(self):
        args = self.transfer_request(reviewed=False)
        with patch.dict(self.build.__globals__, pack=self.pack_fixture), patch("sys.stdout", new=io.StringIO()) as out:
            self.cmd["main"](args)
        self.check_output(json.loads(out.getvalue()))

    def test_received_cache_refuses_changed_helper_metadata(self):
        args = self.transfer_request()
        native = runpy.run_path(str(HERE.parents[2]/"scripts/native-packages.py"))
        original = native["build_metadata"]
        def inspect(*items):
            compiler, settings = original(*items)
            if items[-1] == "helper":
                return compiler, dict(settings, GOARCH="arm64")
            return compiler, settings
        with patch.dict(native, build_metadata=inspect), patch("sys.stderr", new=io.StringIO()), \
                patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")), \
                self.assertRaises(SystemExit):
            self.cmd["main"](args)
        self.assertEqual(self.inspected, ["product", "helper"])
        self.assertFalse(self.output.exists())

    def test_received_cache_requires_whole_approval_and_both_roles(self):
        args = self.transfer_request()
        helper = self.bundle.parent/"native-evidence/happy-v1/amd64-helper.json"
        with patch("sys.stderr", new=io.StringIO()), patch("subprocess.run") as run:
            for changed in (args[:-2], args[:-1]+["a"*64], args[:-3]+["f"*64]+args[-2:],
                            args[:-8]+args[-6:], args+args[-2:]):
                with self.assertRaises(SystemExit):
                    self.cmd["main"](changed)
            self.source["sourceDateEpoch"] = 1
            with self.assertRaises(SystemExit):
                self.cmd["main"](args)
            self.source["sourceDateEpoch"] = 0
            helper.unlink()
            with self.assertRaises(SystemExit):
                self.cmd["main"](args)
            run.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_received_cache_refuses_other_native_architecture(self):
        args = self.transfer_request(arch="arm64", reviewed=False)
        with patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit):
            self.cmd["main"](args)
        self.assertFalse(self.inspected)
        self.assertFalse(self.output.exists())

    def test_received_cache_replacement_while_packing_never_published(self):
        args = self.transfer_request()
        def replace(tool, project):
            built = self.pack_fixture(tool, project)
            old = self.bundle.rename(self.bundle.with_suffix(".prior"))
            self.bundle.write_bytes(old.read_bytes())
            return built
        with patch.dict(self.build.__globals__, pack=replace), patch("sys.stderr", new=io.StringIO()), \
                self.assertRaises(SystemExit):
            self.cmd["main"](args)
        self.assertEqual(self.inspected, ["product", "helper"])
        self.assertFalse(self.output.exists())

    def restamp_native(self, *, mixed=False):
        self.source["sourceDateEpoch"] = 1797124966
        path = self.project.args[0]
        with tarfile.open(path, "r:gz") as archive:
            rows = [(entry, archive.extractfile(entry).read()) for entry in archive]
        with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
            for entry, raw in rows:
                entry.mtime = self.source["sourceDateEpoch"] + int(mixed and entry.name == "happy-native")
                archive.addfile(entry, io.BytesIO(raw))
        self.project.args[1] = fixture["sha"](path.read_bytes())

    def test_reviewed_and_private_stages_keep_native_epoch(self):
        self.restamp_native()
        argv = self.stage_request()

        def profile(root):
            return {str(path.relative_to(root)): path.stat().st_mtime_ns
                    for path in (root, *root.rglob("*"))}

        reviewed = profile(self.review/"Happy")
        self.assertTrue({".", "cmd/main", "wizard", "app/bin/happy", "app/libexec/owned-worker.py"} <= reviewed.keys())
        self.assertEqual(set(reviewed.values()), {self.source["sourceDateEpoch"] * 10**9})

        def inspect(tool, directory):
            self.assertEqual(profile(directory), reviewed)
            return self.pack_fixture(tool, directory)

        with patch.dict(self.build.__globals__, pack=inspect), patch("sys.stdout", new=io.StringIO()) as stdout:
            self.cmd["main"](argv)
        self.check_output(json.loads(stdout.getvalue()))
        self.assertEqual(self.lock.read_bytes(), (self.output/"Happy.lock.json").read_bytes())

    def test_mixed_native_member_epochs_do_not_produce_review(self):
        self.restamp_native(mixed=True)
        with self.assertRaisesRegex(ValueError, "epoch"):
            self.project.stage(*self.project.args)
        self.assertFalse(self.project.out.exists())

    def test_native_epoch_must_match_checkout_before_pack(self):
        self.restamp_native()
        self.release()
        self.source["sourceDateEpoch"] += 1
        with patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")):
            with self.assertRaisesRegex(ValueError, "epoch"):
                self.build(*self.args)
        self.assertFalse(self.output.exists())

    def test_reviewed_stage_rebuilds_in_private_and_publishes_exact_lock(self):
        argv = self.stage_request()
        old = self.review/"Happy/cmd/main"
        # Reuse only the approved lock and art, never an external script.
        old.write_bytes(b"not an executable hook")
        def inspect(tool, staged):
            self.assertFalse(staged.is_relative_to(self.review))
            self.assertEqual((staged/"cmd/main").read_bytes(), (HERE/"cmd/main").read_bytes())
            return self.pack_fixture(tool, staged)
        with patch.dict(self.build.__globals__, pack=inspect), patch("sys.stdout", new=io.StringIO()) as stdout:
            self.cmd["main"](argv)
        receipt = json.loads(stdout.getvalue())
        self.check_output(receipt)
        self.assertEqual(receipt["lockSHA256"], argv[-1])
        self.assertEqual(self.lock.read_bytes(), (self.output/"Happy.lock.json").read_bytes())
        self.assertEqual(old.read_bytes(), b"not an executable hook")

    def test_reviewed_stage_bad_or_mixed_inputs_never_pack(self):
        argv = self.stage_request()
        def refuse(command):
            with patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit) as error:
                self.cmd["main"](command)
            self.assertNotEqual(error.exception.code, 0)
            self.assertFalse(self.output.exists())
        with patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")):
            refuse(argv[:3]+[str(self.review/"fnpack")]+argv[4:])
            refuse(argv[:-2])
            refuse(argv[:4]+argv[6:])
            refuse(argv[:-1]+["0"*64])
            refuse(argv+["--lock-sha256",argv[-1]])
            for flag in ("version","revision","sha256","icons","icon-sha256","large-icon-sha256"):
                with self.subTest(flag=flag):
                    refuse(argv+["--"+flag,"override"])
            raw = self.lock.read_bytes()
            lock = json.loads(raw)
            lock["members"]["cmd/main"]["sha256"] = "f"*64
            self.lock.write_text(json.dumps(lock, sort_keys=True, indent=2)+"\n")
            refuse(argv[:-1]+[fixture["sha"](self.lock.read_bytes())])
            self.lock.write_bytes(raw)
            icon = self.review/"Happy/ICON.PNG"
            icon.write_bytes(b"different")
            refuse(argv)
            icon.unlink()
            icon.symlink_to(self.project.root/"ICON.PNG")
            refuse(argv)

    def test_rebuild_in_private_output_preserves_stationary_receipt(self):
        argv = self.stage_request()
        parent = tempfile.TemporaryDirectory()
        self.addCleanup(parent.cleanup)
        output = Path(parent.name)/"separate"
        fixed = self.output
        with patch.dict(self.build.__globals__, pack=self.pack_fixture), patch("sys.stdout", new=io.StringIO()):
            self.cmd["main"](argv)
        def saved():
            return {p.name: (p.stat().st_ino, p.read_bytes()) for p in fixed.iterdir()}
        original = saved()
        def repack(tool, stage):
            self.assertEqual(stage.parent.parent.parent, output.parent)
            self.assertFalse(os.path.lexists(output))
            return self.pack_fixture(tool, stage)
        with patch.dict(self.build.__globals__, pack=repack), patch("sys.stdout", new=io.StringIO()) as stdout:
            self.cmd["main"](argv + ["--output", str(output)])
        self.assertEqual(original, saved())
        self.assertEqual(output.stat().st_mode & 0o777, 0o700)
        self.assertEqual(list(output.parent.iterdir()), [output])
        self.output = output
        self.check_output(json.loads(stdout.getvalue()))
        self.assertEqual((output/"Happy.lock.json").read_bytes(), self.lock.read_bytes())
        for p in output.iterdir():
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        before = (output/"fnos.json").read_bytes()
        with patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")), self.assertRaises(SystemExit):
            self.cmd["main"](argv + ["--output", str(output)])
        self.assertEqual((output/"fnos.json").read_bytes(), before)

    def test_custom_output_refuses_unsafe_or_overlapping_roots_before_pack(self):
        argv = self.stage_request()
        parent = tempfile.TemporaryDirectory()
        self.addCleanup(parent.cleanup)
        base = Path(parent.name)
        shared = base/"shared"
        shared.mkdir()
        shared.chmod(0o775)
        alias = base/"alias"
        alias.symlink_to(base, target_is_directory=True)
        for path in (Path("relative"), self.project.root/"outside-packages", self.review/"result",
                     self.review/"Happy/out", shared/"candidate", alias/"candidate", self.args[-1]):
            with self.subTest(path=path), patch.dict(self.build.__globals__, pack=lambda *_: self.fail("unexpected pack")), \
                    self.assertRaises(SystemExit) as error:
                self.cmd["main"](argv + ["--output", str(path)])
            self.assertEqual(error.exception.code, 1)
            self.assertFalse(os.path.lexists(path))
        self.assertFalse(os.path.lexists(self.output))

    def test_custom_output_late_race_never_clobbers_winner(self):
        argv = self.stage_request()
        parent = tempfile.TemporaryDirectory()
        self.addCleanup(parent.cleanup)
        output = Path(parent.name)/"separate"
        def race(*args):
            output.mkdir()
            self.winner = output.stat()
            return self.pack_fixture(*args)
        with patch.dict(self.build.__globals__, pack=race), self.assertRaises(SystemExit) as error:
            self.cmd["main"](argv + ["--output", str(output)])
        self.assertEqual(error.exception.code, 1)
        self.assertTrue(os.path.samestat(self.winner, output.stat()))
        self.assertEqual(list(output.iterdir()), [])
        self.assertEqual(list(output.parent.iterdir()), [output])
        self.assertFalse(os.path.lexists(self.output))

    def test_original_explicit_input_cli_still_publishes(self):
        self.release()
        options = ("native-version","revision","sha256","version","icons","icon-sha256","large-icon-sha256","fnpack")
        argv = [item for k,v in zip(options,self.args) for item in ("--"+k,str(v))]
        with patch.dict(self.build.__globals__, pack=self.pack_fixture), patch("sys.stdout", new=io.StringIO()) as stdout:
            self.cmd["main"](argv)
        self.check_output(json.loads(stdout.getvalue()))

    def test_linux_only_output_under_shared_umask_supports_fpk(self):
        # Run the real package entry up to the SBOM step, before any compiler.
        root = self.project.root
        (root/"scripts").mkdir()
        (root/"scripts/web_build_sbom.py").write_text("raise SystemExit(17)\n")
        result = subprocess.run(["sh", str(HERE.parents[2]/"scripts/package.sh"), "--linux-only", "v1"],
                                cwd=root, umask=0o002, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 17, result.stderr)
        self.release()
        with patch.dict(self.build.__globals__, pack=self.pack_fixture):
            self.check_output(self.build(*self.args))
        for path in (root/"bin", root/"bin/packages"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)

    def test_reject_then_retry_identical_inputs(self):
        self.release()
        with self.assertRaises(FileNotFoundError):
            self.build(*self.args)
        self.assertFalse(os.path.lexists(self.output))
        with patch.dict(self.build.__globals__, pack=self.pack_fixture):
            def failed_publish(stage, output):
                self.assertEqual(len(list(stage.iterdir())), 3)
                self.assertEqual(output, self.output)
                raise OSError("publication failed")
            with patch.dict(self.build.__globals__, publish=failed_publish):
                with self.assertRaisesRegex(OSError,"publication failed"):
                    self.build(*self.args)
            self.assertFalse(os.path.lexists(self.output))
            self.check_output(self.build(*self.args))

    def test_empty_destination_race_never_replaces_a_directory(self):
        self.release()
        def race(*args):
            self.output.mkdir()
            self.original = self.output.stat().st_ino
            return self.pack_fixture(*args)
        with patch.dict(self.build.__globals__, pack=race), self.assertRaises(FileExistsError):
            self.build(*self.args)
        self.assertEqual(self.output.stat().st_ino, self.original)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_concurrent_publisher_and_existing_output_untouched(self):
        self.release()
        def concurrent(*args):
            self.assertFalse(os.path.lexists(self.output))
            with patch.dict(self.build.__globals__, pack=self.pack_fixture):
                self.winner = self.build(*self.args)
            self.before = {p.name:p.stat().st_ino for p in self.output.iterdir()}
            return self.pack_fixture(*args)
        with patch.dict(self.build.__globals__, pack=concurrent), self.assertRaises(FileExistsError):
            self.build(*self.args)
        self.check_output(self.winner)
        with self.assertRaises(FileExistsError):
            self.build(*self.args)
        self.assertEqual({p.name:p.stat().st_ino for p in self.output.iterdir()},self.before)

    def test_native_stage_is_bound_to_both_build_record_and_git_tree(self):
        lock = self.cmd["prepare"](self.source, self.record, *self.project.args)
        self.assertEqual(json.loads((self.project.out / "Happy.lock.json").read_bytes()), lock)
        self.assertEqual(lock["members"]["app/bin/happy"]["sha256"], self.record["sha256"])
        self.assertIn("app/libexec/configure-launch.py", lock["members"])
        self.assertIn("cmd/main", lock["members"])
        for field in ("sourceCommit", "sourceTree"):
            with self.assertRaises(ValueError):
                self.cmd["match"](lock, dict(self.source, **{field: "3" * 40}), self.record)
        with self.assertRaises(ValueError):
            self.cmd["match"](lock, self.source, {"sha256": "f" * 64})

    def test_no_unpinned_or_non_executable_packer(self):
        launch = self.cmd["pack"]
        with tempfile.TemporaryDirectory() as tmp, patch("subprocess.run") as command:
            binary = Path(tmp) / "fnpack"
            binary.write_bytes(b"inert input")
            for mode in (0o400, 0o500):
                binary.chmod(mode)
                with self.assertRaises(ValueError):
                    launch(binary, Path(tmp))
            command.assert_not_called()

    def test_manifest_must_preserve_all_release_settings(self):
        fields = self.cmd["manifest"]
        config = self.cmd["project"]["metadata"]("1.2.3")["manifest"]
        checksum = hashlib.md5(b"compressed bytes", usedforsecurity=False).hexdigest()
        expected = (config + "checksum=" + checksum + "\n").encode()
        fields(expected, "1.2.3", checksum)
        defaults = b"desktop_uidir              = \n" b"desktop_applaunchname      = \n"
        official = expected.replace(b"checksum=", defaults + b"checksum=")
        fields(official, "1.2.3", checksum)
        for changed in (expected + b"desktop_uidir=\n", expected + b"desktop_applaunchname=\n",
                        expected + b"desktop_uidir=ui\ndesktop_applaunchname=\n",
                        expected + b"desktop_uidir=\ndesktop_applaunchname=Happy\n",
                        official + b"desktop_uidir=\n", official + b"service_port=88\n",
                        official.replace(checksum.encode(), b"0" * 32), official.replace(b"Happy", b"Other"),
                        expected.replace(b"Happy", b"Other"), expected + b"service_port=88\n",
                        expected + b"appname=Happy\n", expected.replace(checksum.encode(), b"0" * 32)):
            with self.assertRaises(ValueError):
                fields(changed, "1.2.3", checksum)

    def test_readback_checks_staged_application_members_including_actual_hooks(self):
        lock = self.cmd["prepare"](self.source, self.record, *self.project.args)
        staged = self.project.out / "Happy"
        for root in ("app", "cmd"):
            directory = staged / root
            expected = {name[len(root) + 1:]: pin for name, pin in lock["members"].items()
                        if name.startswith(root + "/")}
            # Exercise the member reader with the small real staged files;
            # no vendor or purported FPK output is produced.
            for changed in (False, True):
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
                    for member in sorted(directory.iterdir()):
                        tar.add(member, arcname=member.name)
                data.seek(0)
                with tarfile.open(fileobj=data, mode="r:gz") as archive:
                    if changed:
                        pin = "bin/happy" if root == "app" else "main"
                        modified = {**expected, pin: dict(expected[pin], mode=0o644)}
                        with self.assertRaises(ValueError):
                            self.cmd["check_members"](archive, modified, {})
                    else:
                        self.assertEqual(self.cmd["check_members"](archive, expected, {}), {})
