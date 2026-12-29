"""Synthetic, non-executable ELF fragments and private local archives only."""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
TOOL = HERE/"verify-native-linux-pair.py"
native = runpy.run_path(str(HERE/"native-packages.py"))
archive = runpy.run_path(str(HERE/"test-join-platform-cohort.py"))["archive"]


def digest(data):
    return sha256(data).hexdigest()


class PackageCollision(unittest.TestCase):
    def test_linux_entry_retains_selected_build_inputs_before_sbom(self):
        # Stop the real package.sh at its first preparation step on success.
        # A late arm64 collision must not alter an earlier amd64 product.
        evidence = "bin/packages/native-evidence/happy-v1/"
        helper = "bin/native-helper/happy-native-v1-linux-"
        def run(flag, name, deny, link=False):
            with self.subTest(flag=flag, name=name, link=link), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp).resolve()
                scripts = work/"scripts"
                scripts.mkdir()
                (scripts/"web_build_sbom.py").write_text("raise SystemExit(73)\n")
                existing = work/name
                for parent in reversed(existing.parents):
                    if work in parent.parents:
                        parent.mkdir(mode=0o700)
                if link:
                    existing.symlink_to("absent")
                else:
                    existing.write_bytes(b"original")
                stamp = existing.lstat()
                result = subprocess.run(["sh", HERE/"package.sh", flag, "v1"], cwd=work,
                                        env=dict(PATH=str(Path(sys.executable).parent)+os.pathsep+os.defpath,
                                                 TMPDIR=str(work)), capture_output=True, timeout=10)
                if deny:
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(b"Retained Linux build input", result.stderr)
                else:
                    self.assertEqual(result.returncode, 73, result.stderr)
                self.assertEqual(existing.lstat().st_ino, stamp.st_ino)
                self.assertEqual(existing.lstat().st_ctime_ns, stamp.st_ctime_ns)
                self.assertFalse((work/"bin/packages/happy-v1-linux-amd64").exists())
        for arch in ("amd64", "arm64"):
            for name in [helper+arch, *(evidence+arch+"-"+role+".json"
                                       for role in ("product", "helper", "inventory"))]:
                run("--linux-only", name, True)
                run("--linux-amd64", name, arch == "amd64")
        for name in ("bin/native-helper", "bin/packages/native-evidence", evidence.rstrip("/"),
                     evidence+"arm64-product.json", helper+"arm64"):
            run("--linux-only", name, True, link=True)
        run("--linux-only", evidence.replace("v1/", "v2/")+"amd64-helper.json", False)
        run("--linux-only", helper.replace("v1-", "v2-")+"arm64", False)


class Transfer(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.evidence = self.root/"native-evidence/happy-v1"
        self.evidence.mkdir(parents=True)
        self.args = dict(directory=str(self.root), version="v1", revision="a"*40, tree="b"*40)
        self.make("amd64")
        self.make("arm64")

    def make(self, arch, *, epoch=100, unit=b"unit", abi=1, sequence=1, crossed=False, changed=False,
             checker=None, changed_checker=False, web=None):
        isa = "GOAMD64" if arch == "amd64" else "GOARM64"
        env = native["target_environment"]("linux", arch)
        source = dict(sourceCommit=self.args["revision"], sourceTree=self.args["tree"])
        target = dict(source, arch=arch, os="linux", isa=env[isa], goVersion="go"+(HERE.parent/".go-version").read_text().strip(), cgoEnabled=False)
        inventory = dict(format="happy-native-inventory-v1", sourceDateEpoch=epoch, predecessors=[],
                         compatibilityFiles=[], payloadFiles=[])
        manifest = dict(target, format="happy-native-linux-v1", adapterABI=abi, cliProfile="happy-060bf561-v1",
                        releaseId="candidate-"+source["sourceCommit"], releaseSequence=sequence, upgradeFrom=[], files=[])
        files = {}
        for kind, name in (("product","happy"), ("helper","happy-native")):
            machine = 62 if (arch == "amd64") != crossed else 183
            raw = b"\x7fELF\x02\x01"+bytes(12)+machine.to_bytes(2, "little")+name.encode()
            pin = self.args[arch+"-"+kind+"-sha256"] = digest(raw)
            files[name] = raw
            manifest["files"].append(dict(path=name, sha256=pin, size=len(raw), mode=0o755))
            package = "./"+native["PROGRAM_PATHS"][kind].split("/",2)[2]
            settings = {key:env[key] for key in ("GOOS","GOARCH","CGO_ENABLED",isa)}
            settings.update({"vcs":"git","vcs.modified":"false","vcs.revision":source["sourceCommit"]})
            old = "/producer-not-present/bin/"+(f"packages/happy-v1-linux-{arch}/happy" if kind == "product" else f"native-helper/happy-native-v1-linux-{arch}")
            record = dict(source, kind=kind, format="happy-native-build-verification-v1",
                          scope="compile-and-metadata-only", sourceDateEpoch=epoch, environment=env,
                          exit=0, sha256=pin, size=len(raw), goVersion=target["goVersion"], path=old,
                          command=["sh","scripts/go.sh","build","-trimpath","-buildvcs=true","-ldflags",
                                   "-s -w","-o",old,package], buildSettings=settings)
            if kind == "product" and web is not None:
                record.update(format="happy-native-build-verification-v2", webDistSHA256=web)
            encoded = json.dumps(record).encode()
            (self.evidence/(arch+"-"+kind+".json")).write_bytes(encoded)
            inventory[kind] = dict(target, sha256=pin, path=old, verificationSHA256=digest(encoded))
        meta = dict(path="happy.service.in", size=len(unit), mode=0o644, sha256=digest(unit))
        manifest["files"].append(meta)
        inventory["payloadFiles"].append(dict(meta, sourcePath="/producer-not-present/packaging/native/linux-systemd/internal/native/assets/happy.service.in"))
        files["happy.service.in"] = b"edit" if changed else unit
        if checker is not None:
            name = "scripts/check-native-storage-layout.py"
            row = dict(path=name, size=len(checker), mode=0o644, sha256=digest(checker))
            manifest["files"].append(row)
            inventory["payloadFiles"].append(dict(row, sourcePath="/producer-not-present/"+name))
            files[name] = checker + b"\n" if changed_checker else checker
        raw = archive({"manifest.json":json.dumps(manifest).encode(), **files})
        encoded = json.dumps(inventory).encode()
        (self.evidence/(arch+"-inventory.json")).write_bytes(encoded)
        # The product build also records the console embed input (console_record_path).
        console = dict(source, kind="console", format="happy-console-build-verification-v1",
                       scope="compile-and-metadata-only", sourceDateEpoch=epoch, consoleDistSHA256="c"*64)
        (self.evidence/(arch+"-console.json")).write_bytes(json.dumps(console).encode())
        (self.root/f"happy-native-v1-linux-{arch}.tar.gz").write_bytes(raw)
        self.args[arch+"-archive-sha256"] = digest(raw)
        self.args[arch+"-inventory-sha256"] = digest(encoded)

    def invoke(self, *extra, success=False):
        def snapshot():
            return {p:(p.stat().st_ino,p.stat().st_ctime_ns) for p in self.root.rglob("*")}
        before = snapshot()
        argv = ["--"+k+"="+v for k,v in self.args.items()]
        result = subprocess.run([sys.executable, "-IBS", TOOL, *argv, *extra], cwd=self.root,
                                capture_output=True, timeout=10, env={"PATH":"/nonexistent"})
        self.assertEqual(before, snapshot())
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(str(self.root).encode(), result.stdout)
            self.assertNotIn(b"/producer-not-present", result.stdout)
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_linux_entry_does_not_create_group_writable_handoff(self):
        # Run the real shell, parent checks and staging mkdirs. Stand-ins for
        # the compilers and packager only write the synthetic bytes prepared
        # above, using the release process's inherited creation mask.
        for flags, mask in ((["--linux-only"], 0o002), (["--linux-amd64"], 0o002),
                            (["--linux-only"], 0o077), (["--linux-only"], 0o022),
                            ([], 0o002)):
            with self.subTest(flags=flags, mask=mask), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp).resolve()
                scripts = work/"scripts"
                scripts.mkdir()
                (scripts/"go.sh").write_text("exit 0\n")
                for name in ("cp", "tar", "python3"):
                    shim = work/name
                    body = "exit 0\n"
                    if name == "python3":
                        body = """if [ "$1" = -IB ]; then exec "$PYTHON" "$@"; fi
if [ "$2" = native ]; then exec "$PYTHON" -IBS scripts/stub.py "$@"; fi
exit 0
"""
                    shim.write_text("#!/bin/sh\n"+body)
                    shim.chmod(0o700)
                (scripts/"stub.py").write_text("""
import os, shutil, sys
from pathlib import Path
source, target = Path(os.environ["FIXTURE"]), Path("bin/packages")
evidence = Path("native-evidence/happy-v1")
(target/evidence).mkdir(parents=True)
for arch in (["amd64"] if "--linux-amd64" in sys.argv else ["amd64","arm64"]):
    for role in ("product","helper","inventory"):
        member = evidence/f"{arch}-{role}.json"
        shutil.copyfile(source/member, target/member)
    archive = f"happy-native-v1-linux-{arch}.tar.gz"
    shutil.copyfile(source/archive, target/archive)
""")
                env = dict(PATH=str(work)+os.pathsep+os.defpath, FIXTURE=str(self.root),
                           PYTHON=sys.executable, TMPDIR=str(work))
                result = subprocess.run(["sh", HERE/"package.sh", *flags, "v1"], cwd=work,
                                        env=env, umask=mask, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                out = work/"bin/packages"
                evidence = out/"native-evidence/happy-v1"
                if flags == ["--linux-only"]:
                    with patch.object(self, "root", out), patch.dict(self.args, directory=str(out)):
                        self.assertEqual(self.invoke(success=True)["status"], "linux-pair-content-only")
                expected = mask | 0o022 if flags else mask
                arches = ["amd64"] if flags == ["--linux-amd64"] else ["amd64","arm64"]
                self.assertEqual(len(list(evidence.iterdir())), len(arches)*3)
                for directory in (evidence.parent, evidence, *(out/f"happy-v1-linux-{a}" for a in arches)):
                    self.assertEqual(directory.stat().st_mode & 0o777, 0o777 & ~expected)
                for member in (*evidence.iterdir(), *(out/f"happy-native-v1-linux-{a}.tar.gz" for a in arches)):
                    self.assertEqual(member.stat().st_mode & 0o777, 0o666 & ~expected)

    def stage(self, dest, arch, *extra, success=False):
        args = ["--"+k+"="+v for k,v in self.args.items()]
        result = subprocess.run([sys.executable, "-IBS", HERE/"receive-native-helper.py", "from-pair",
                                 *args, "--arch", arch, "--helper-directory", dest, *extra],
                                cwd=self.root, capture_output=True, timeout=12, env={"PATH":"/nonexistent"})
        if not success:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads(result.stdout)
        self.assertEqual(row["status"], "helper_staged_not_executed")
        self.assertEqual(row["architecture"], arch)
        self.assertEqual(row["bundleSHA256"], self.args[arch+"-archive-sha256"])
        self.assertEqual(row["helperSHA256"], self.args[arch+"-helper-sha256"])

    @unittest.skipUnless(sys.platform == "linux", "Linux helper staging")
    def test_from_pair_stages_only_selected_helper(self):
        before = {p:p.stat().st_ctime_ns for p in self.root.rglob("*")}
        for arch in ("amd64","arm64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp).resolve()
                self.stage(dest, arch, success=True)
                helper = dest/"happy-native"
                self.assertEqual(list(dest.iterdir()), [helper])
                self.assertEqual(helper.stat().st_mode & 0o777, 0o500)
                self.assertEqual(digest(helper.read_bytes()), self.args[arch+"-helper-sha256"])
                inode = helper.stat().st_ino
                self.stage(dest, arch)
                self.assertEqual(helper.stat().st_ino, inode)
        self.assertEqual(before, {p:p.stat().st_ctime_ns for p in self.root.rglob("*")})

    @unittest.skipUnless(sys.platform == "linux", "Linux helper staging")
    def test_from_pair_requires_both_inputs_and_separate_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp).resolve()
            inner = self.root/"empty"
            inner.mkdir(mode=0o700)
            self.stage(inner, "amd64")
            self.assertEqual(list(inner.iterdir()), [])
            for option in ("--arch=arm64", "--arm64-product-sha256=" + self.args["arm64-product-sha256"],
                           "--helper-directory="+str(dest), "--bundle=/unused"):
                self.stage(dest, "amd64", option)
            for key in ("amd64-helper-sha256", "arm64-inventory-sha256", "revision", "tree"):
                with patch.dict(self.args, {key:"0"*len(self.args[key])}):
                    self.stage(dest, "amd64")
            with patch.dict(self.args):
                del self.args["arm64-helper-sha256"]
                self.stage(dest, "amd64")
            # Even with matching outer bytes, the unselected archive must
            # pass the actual receiver, not just the general tar reader.
            other = self.root/"happy-native-v1-linux-arm64.tar.gz"
            original = other.read_bytes()
            other.write_bytes(original + original)
            with patch.dict(self.args, {"arm64-archive-sha256":digest(original + original)}):
                self.stage(dest, "amd64")
            other.write_bytes(original)
            (self.evidence/"arm64-product.json").write_bytes(b"{}")
            self.stage(dest, "amd64")
            self.assertEqual(list(dest.iterdir()), [])

    @unittest.skipUnless(sys.platform == "linux", "Linux helper staging")
    def test_from_pair_other_arch_replacement_before_or_after_link(self):
        main = runpy.run_path(str(HERE/"receive-native-helper.py"))["main"]
        other = self.evidence/"arm64-helper.json"
        def replace():
            candidate = other.with_suffix(".copy")
            candidate.write_bytes(other.read_bytes())
            candidate.replace(other)
        real_sync, real_link = os.fsync, os.link
        def changed_on_flush(fd):
            real_sync(fd)
            replace()
        def changed_on_link(*args, **kwargs):
            real_link(*args, **kwargs)
            replace()
        for method, action in (("fsync", changed_on_flush), ("link", changed_on_link)):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp).resolve()
                args = ["from-pair", *("--"+k+"="+v for k,v in self.args.items()),
                        "--arch", "amd64", "--helper-directory", str(dest)]
                with patch.object(os, method, side_effect=action) as operation, patch("builtins.print"):
                    self.assertEqual(main(args), 1)
                    operation.assert_called_once()
                self.assertEqual(list(dest.iterdir()), [dest/"happy-native"] if method == "link" else [])

    def review(self, dest, arch, *extra, user="happy_svc", success=False):
        def snapshot():
            return {p:(p.lstat().st_ino, p.lstat().st_ctime_ns) for base in (dest, self.root)
                    for p in (base, *base.rglob("*"))}
        args = ["review-install", *("--"+k+"="+v for k,v in self.args.items()),
                "--arch", arch, "--helper-directory", str(dest)]
        if user is not None:
            args.extend(("--service-user", user))
        before = snapshot()
        result = subprocess.run([sys.executable, "-IBS", HERE/"receive-native-helper.py", *args, *extra],
                                cwd=self.root, capture_output=True, timeout=12, env={"PATH":"/nonexistent"})
        self.assertEqual(before, snapshot())
        if not success:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    @unittest.skipUnless(sys.platform == "linux", "Linux helper review")
    def test_review_install_exact_fresh_argv_no_execution(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory(prefix="review space ") as tmp:
                dest = Path(tmp).resolve()
                self.stage(dest, arch, success=True)
                report = self.review(dest, arch, success=True)
                helper = str(dest/"happy-native")
                bundle = self.root/f"happy-native-v1-linux-{arch}.tar.gz"
                tail = ["--bundle", str(bundle), "--bundle-sha256", self.args[arch+"-archive-sha256"],
                        "--service-user", "happy_svc"]
                self.assertEqual(report["preflightArgv"], [helper, "preflight", "--operation", "install", *tail])
                self.assertEqual(report["installArgv"], [helper, "install", *tail])
                self.assertEqual(report["helperSHA256"], self.args[arch+"-helper-sha256"])
                self.assertEqual(report["architecture"], arch)
                self.assertEqual(report["sourceCommit"], self.args["revision"])
                self.assertEqual(report["sourceTree"], self.args["tree"])
                self.assertEqual(report["status"], "fresh_install_review_only")
                for key in ("signatureVerified", "installationApproved", "hostChecked",
                            "accountVerified", "preflightExecuted", "installExecuted"):
                    self.assertIs(report[key], False)

    @unittest.skipUnless(sys.platform == "linux", "Linux helper review")
    def test_review_install_rejects_other_account_scope_and_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp).resolve()
            self.review(dest, "amd64")
            self.stage(dest, "amd64", success=True)
            for user in (None, "", "root", "0", "happy!", "a"*33):
                self.review(dest, "amd64", user=user)
            for arg in ("--reuse-retained=old", "--enable-at-boot", "--service-user=other"):
                self.review(dest, "amd64", arg)
            self.review(dest, "arm64")
            with patch.dict(self.args, {"arm64-helper-sha256":"0"*64}):
                self.review(dest, "amd64")
            helper = dest/"happy-native"
            extra = dest/"extra"
            extra.touch()
            self.review(dest, "amd64")
            extra.unlink()
            helper.chmod(0o700)
            self.review(dest, "amd64")
            helper.write_bytes(b"wrong")
            helper.chmod(0o500)
            self.review(dest, "amd64")
            helper.unlink()
            helper.symlink_to(self.evidence/"amd64-inventory.json")
            self.review(dest, "amd64")

    @unittest.skipUnless(sys.platform == "linux", "Linux helper review")
    def test_review_install_same_bytes_replaced_during_read(self):
        receiver = runpy.run_path(str(HERE/"receive-native-helper.py"))
        main, original = receiver["main"], receiver["read_helper"]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp).resolve()
            self.stage(dest, "amd64", success=True)
            args = ["review-install", *("--"+k+"="+v for k,v in self.args.items()),
                    "--arch", "amd64", "--helper-directory", str(dest), "--service-user", "happy_svc"]
            for path in (dest/"happy-native", self.evidence/"arm64-inventory.json"):
                changed = []
                def replace(stream, arch, *pins):
                    raw = original(stream, arch, *pins)
                    if arch == "amd64":
                        new = path.with_name("replacement")
                        new.write_bytes(path.read_bytes())
                        new.chmod(path.stat().st_mode & 0o777)
                        new.replace(path)
                        changed.append(path)
                    return raw
                with self.subTest(path=path), patch.dict(main.__globals__, read_helper=replace), \
                        patch("builtins.print"):
                    self.assertEqual(main(args), 1)
                    self.assertEqual(changed, [path])

    @unittest.skipUnless(sys.platform == "linux", "Linux helper review")
    def test_review_install_media_exact_proposed_layout_and_owner_command(self):
        checker = (HERE/"check-native-storage-layout.py").read_bytes()
        for arch in ("amd64", "arm64"):
            self.make(arch, checker=checker)
        media, owner = "/future files/library", "/future owner/input.json"
        flags = ["--media-root", media, "--owner-input", owner,
                 "--storage-checker-sha256", digest(checker)]
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp).resolve()
                self.stage(dest, arch, success=True)
                plain = self.review(dest, arch, success=True)
                report = self.review(dest, arch, *flags, success=True)
                setup = report.pop("mountedMediaSetup")
                self.assertEqual(report, plain)
                product = self.args[arch+"-product-sha256"]
                release = "/opt/happy/releases/candidate-" + self.args["revision"] + "-" + product[:16]
                self.assertEqual(setup["productSHA256"], product)
                self.assertEqual(setup["checkerSHA256"], digest(checker))
                self.assertEqual(setup["serviceUser"], "happy_svc")
                layout = ["--data", "/var/lib/happy", "--media-root", media,
                          "--media-profile", "mounted-media-v1"]
                self.assertEqual(setup["layoutCheckArgv"], ["/usr/bin/python3", "-IBS",
                    release + "/scripts/check-native-storage-layout.py", *layout])
                self.assertEqual(setup["ownerEnrollmentArgv"], [release + "/happy", "folders-enroll",
                    *layout, "--owner-input", owner, "--registration-receipt", "sha256"])
                for key in ("mountChecked", "enrollmentApproved", "enrollmentExecuted"):
                    self.assertIs(setup[key], False)

    @unittest.skipUnless(sys.platform == "linux", "Linux helper review")
    def test_review_install_owner_parent_cannot_be_an_abi1_root_ancestor(self):
        checker = (HERE/"check-native-storage-layout.py").read_bytes()
        for arch in ("amd64", "arm64"):
            self.make(arch, checker=checker)
        flags = ["--media-root=/future-files", "--storage-checker-sha256="+digest(checker)]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp).resolve()
            self.stage(dest, "amd64", success=True)
            for parent in ("/", "/var", "/var/lib", "/opt", "/etc", "/etc/systemd"):
                with self.subTest(parent=parent):
                    owner = str(Path(parent)/"owner.json")
                    self.review(dest, "amd64", *flags, "--owner-input="+owner)
            # A separate service-owned 0700 child can satisfy both contracts.
            for parent in ("/var/lib/happy-input", "/opt/private", "/etc/systemd/owner-input"):
                with self.subTest(parent=parent):
                    owner = parent+"/owner.json"
                    report = self.review(dest, "amd64", *flags, "--owner-input="+owner, success=True)
                    self.assertIn(owner, report["mountedMediaSetup"]["ownerEnrollmentArgv"])

    @unittest.skipUnless(sys.platform == "linux", "Linux helper review")
    def test_review_install_media_requires_matching_checker_and_separate_paths(self):
        checker = (HERE/"check-native-storage-layout.py").read_bytes()
        flags = ["--media-root=/future-files", "--owner-input=/future-private/owner.json",
                 "--storage-checker-sha256="+digest(checker)]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp).resolve()
            self.stage(dest, "amd64", success=True)
            self.review(dest, "amd64", *flags)  # no checker in either original archive
            for arch in ("amd64", "arm64"):
                self.make(arch, checker=checker)
            for i in range(3):
                self.review(dest, "amd64", *flags[:i], *flags[i+1:])
                self.review(dest, "amd64", *flags, flags[i])
            for path in ("/", "/var/lib", "/var/lib/happy/new", "/opt/happy/releases",
                         "/future-private", "relative", "../files", "//files", "/mnt/../new",
                         "/mnt//new", "/mnt/", "/mnt\nnew", str(dest), str(self.root/"files")):
                with self.subTest(path=path):
                    self.review(dest, "amd64", "--media-root="+path, *flags[1:])
            for owner in ("/future-files/owner.json", "/var/lib/happy/input", "private/file", ""):
                self.review(dest, "amd64", flags[0], "--owner-input="+owner, flags[2])
            self.review(dest, "amd64", *flags[:2], "--storage-checker-sha256=" + "f"*64)
            # The pair's independent inventory and bundle pins change too.
            # An unreviewed checker still cannot inherit the operator's pin.
            self.make("amd64", checker=checker, changed_checker=True)
            self.review(dest, "amd64", *flags)
            self.make("amd64", checker=checker)
            self.make("arm64", checker=checker+b"\n")
            self.review(dest, "amd64", *flags)
            self.make("amd64", checker=checker+b"\n")
            self.review(dest, "amd64", *flags)

    @unittest.skipUnless(sys.platform == "linux", "Linux helper review")
    def test_review_install_media_never_probes_future_paths(self):
        import builtins
        import io
        from contextlib import ExitStack
        checker = (HERE/"check-native-storage-layout.py").read_bytes()
        for arch in ("amd64", "arm64"):
            self.make(arch, checker=checker)
        receiver = runpy.run_path(str(HERE/"receive-native-helper.py"))
        def guard(call):
            def wrapped(*args, **kwargs):
                path = args[0] if args else kwargs.get("path", kwargs.get("file"))
                if isinstance(path, (str, bytes, Path)) and os.fsdecode(path).lstrip("/").startswith("future-"):
                    self.fail("probed future owner or media path")
                return call(*args, **kwargs)
            return wrapped
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp).resolve()
            self.stage(dest, "amd64", success=True)
            argv = ["review-install", *("--"+k+"="+v for k,v in self.args.items()),
                    "--arch", "amd64", "--helper-directory", str(dest), "--service-user", "happy_svc",
                    "--media-root", "/future-files/vault", "--owner-input", "/future-owner/input.json",
                    "--storage-checker-sha256", digest(checker)]
            with ExitStack() as stack:
                for obj, name in ((os, "open"), (os, "stat"), (os, "lstat"), (os, "readlink"),
                                  (os, "listdir"), (io, "open"), (builtins, "open")):
                    stack.enter_context(patch.object(obj, name, guard(getattr(obj, name))))
                stack.enter_context(patch("builtins.print"))
                self.assertEqual(receiver["main"](argv), 0)

    def test_web_input_evidence_must_match_or_be_absent_on_both(self):
        self.invoke(success=True)  # v1: no assertion about matching UI inputs
        self.make("amd64", web="1"*64)
        self.invoke()
        self.make("arm64", web="2"*64)
        self.invoke()
        self.make("arm64", web="1"*64)
        self.invoke(success=True)
        for bad in ("0"*64, "A"*64, "1"*63, False):
            for arch in ("amd64", "arm64"):
                self.make(arch, web=bad)
            self.invoke()

    def test_preview_evidence_rejoins_original_desktop_archives_offline(self):
        self.make("amd64", web="1"*64)
        self.make("arm64", web="1"*64)
        exporter = runpy.run_path(str(HERE/"stage-linux-preview-evidence.py"))
        outer = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        received = outer/"received"
        self.assertEqual(self.invoke(success=True)["status"], "linux-pair-content-only")
        exporter["stage"](self.root, "v1", received, Path("/producer-not-present"))
        exported = {p.relative_to(received).as_posix() for p in received.rglob("*") if p.is_file()}
        self.assertEqual(exported, {"native-evidence/happy-v1/"+n for n in exporter["RECORDS"]})
        for record in self.evidence.iterdir():
            self.assertEqual((received/"native-evidence/happy-v1"/record.name).read_bytes(),record.read_bytes())
        for archive in self.root.glob("*.tar.gz"):
            (received/archive.name).write_bytes(archive.read_bytes())
        self.args["directory"] = str(received)
        self.assertEqual(self.invoke(success=True)["status"],"linux-pair-content-only")

    def test_preview_evidence_refuses_extra_and_unportable_input(self):
        self.make("amd64", web="1"*64)
        self.make("arm64", web="1"*64)
        exporter = runpy.run_path(str(HERE/"stage-linux-preview-evidence.py"))
        outer = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        out = outer/"received"
        add = self.evidence/"extra.json"
        add.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            exporter["stage"](self.root, "v1", out, Path("/producer-not-present"))
        add.unlink()
        record = self.evidence/"amd64-helper.json"
        changed = json.loads(record.read_bytes())
        changed["path"] = "/private/nonproducer/path"
        record.write_text(json.dumps(changed))
        with self.assertRaises(ValueError):
            exporter["stage"](self.root, "v1", out, Path("/producer-not-present"))
        self.assertFalse(out.exists())

    def test_preview_evidence_refuses_paths_embedded_in_values_or_hidden_members(self):
        self.make("amd64", web="1"*64)
        self.make("arm64", web="1"*64)
        exporter = runpy.run_path(str(HERE/"stage-linux-preview-evidence.py"))
        outer = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        out = outer/"received"
        record = self.evidence/"amd64-helper.json"
        inventory = self.evidence/"amd64-inventory.json"
        before, before_inv = record.read_bytes(), inventory.read_bytes()
        for field, value in (("flag", "prefix=/private/topsecret"), ("flag", "-I /private/topsecret"),
                             ("flag", "../private"), ("flag", "totally-arbitrary"), ("path", ".git/config")):
            with self.subTest(field=field,value=value):
                doc, inv = json.loads(before),json.loads(before_inv)
                if field == "flag":
                    doc["buildSettings"]["arbitraryFlag"] = value
                else:
                    doc["path"] = "/producer-not-present/"+value
                    doc["command"][-2] = doc["path"]
                    inv["helper"]["path"] = doc["path"]
                changed = json.dumps(doc).encode()
                record.write_bytes(changed)
                inv["helper"]["verificationSHA256"] = digest(changed)
                inventory.write_text(json.dumps(inv))
                with self.assertRaises(ValueError):
                    exporter["stage"](self.root, "v1", out, Path("/producer-not-present"))
                self.assertFalse(out.exists())

    def test_preview_evidence_refuses_untracked_licenses_and_old_compiler_records(self):
        exporter = runpy.run_path(str(HERE/"stage-linux-preview-evidence.py"))
        outer = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        out = outer/"received"
        for fault in ("regular license","runtime license","v1 product","alternate Go patch"):
            with self.subTest(fault=fault):
                self.make("amd64", web="1"*64)
                self.make("arm64", web="1"*64)
                record = self.evidence/"amd64-product.json"
                inventory = self.evidence/"amd64-inventory.json"
                doc, inv = json.loads(record.read_bytes()), json.loads(inventory.read_bytes())
                if fault in ("regular license","runtime license"):
                    name = "licenses/NamedPrivateOwner.md" if fault == "regular license" else "licenses/runtime/privateowner@v1.0.0/LICENSE"
                    original = ("/producer-not-present/bin/packages/happy-v1-linux-amd64/"+name if fault == "regular license"
                                else "/producer-not-present/docs/reference/licenses/runtime/privateowner@v1.0.0/LICENSE")
                    inv["payloadFiles"].append(dict(path=name,sourcePath=original,mode=0o644,size=1,sha256="a"*64))
                elif fault == "v1 product":
                    doc["format"] = "happy-native-build-verification-v1"
                    del doc["webDistSHA256"]
                else:
                    doc["goVersion"] = inv["product"]["goVersion"] = "go1.27.99"
                encoded = json.dumps(doc).encode()
                record.write_bytes(encoded)
                inv["product"]["verificationSHA256"] = digest(encoded)
                inventory.write_text(json.dumps(inv))
                with self.assertRaises(ValueError):
                    exporter["stage"](self.root, "v1", out, Path("/producer-not-present"))
                self.assertFalse(out.exists())

    def test_relocated_pair_without_producer_or_engine(self):
        report = self.invoke(success=True)
        self.assertEqual(report["status"], "linux-pair-content-only")
        for key in ("signatureVerified","releaseApproved","installationApproved","upgradeApproved","dockerBuildAuthorized"):
            self.assertIs(report[key], False)
        for arch in ("amd64","arm64"):
            self.assertEqual(report["products"][arch], self.args[arch+"-product-sha256"])

    def test_every_pin_required_once_and_matches(self):
        for key in self.args:
            if key == "directory":
                continue
            original = self.args[key]
            with self.subTest(key=key):
                self.invoke("--"+key, original)
                self.args[key] = "f"*len(original)
                self.invoke()
                self.args[key] = original

    def test_same_commit_different_release_or_shared_bytes(self):
        for options in (dict(abi=2),dict(sequence=2),dict(epoch=101),dict(unit=b"else"),
                        dict(crossed=True),dict(changed=True)):
            with self.subTest(options=options):
                self.make("arm64", **options)
                self.invoke()

    def test_swapped_or_changed_inputs(self):
        left, right = [self.root/f"happy-native-v1-linux-{a}.tar.gz" for a in ("amd64","arm64")]
        left.write_bytes(right.read_bytes())
        self.invoke()
        self.make("amd64")
        (self.evidence/"arm64-product.json").write_bytes(b"{}")
        self.invoke()
        self.make("arm64")
        (self.evidence/"arm64-inventory.json").unlink()
        self.invoke()

    def test_same_bytes_replaced_after_first_read(self):
        tool = runpy.run_path(str(TOOL))
        args = tool["parse"](["--"+k+"="+v for k,v in self.args.items()])
        first = self.evidence/"amd64-inventory.json"
        original = tool["cohort"]["artifact"]
        def inspect(*argv):
            proof = original(*argv)
            if proof["architecture"] == "arm64":
                tmp = first.with_suffix(".new")
                tmp.write_bytes(first.read_bytes())
                tmp.replace(first)
            return proof
        with patch.dict(tool["cohort"], artifact=inspect), self.assertRaises(ValueError):
            tool["verify"](args)


if __name__ == "__main__":
    unittest.main()
