"""Exercise the parallel release dispatcher. No Engine, Go, QDK, fnpack or signing."""
from contextlib import redirect_stdout
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent


class Parallel(unittest.TestCase):
    def setUp(self):
        fixtures = runpy.run_path(str(HERE/"test-join-platform-cohort.py"))
        self.linux = linux = fixtures["FromLinuxBuild"]()
        self.addCleanup(linux.doCleanups)
        linux.native_products = getattr(self, "native_products", None)
        linux.setUp()
        self.a = a = linux.a
        self.check = linux.tool["check"]
        fixtures["Join"].received_apks(self)
        verify = self.check["verify_candidate"].__globals__
        self.qnap_builder = fixtures["single_qpkg"]
        self.qnap_change = None
        original = verify["artifact"]
        def inspect(row, *args):
            if row["platform"] == "qnap" and hasattr(self, "archived_proof"):
                # Archived-project selection tests substitute qbuild's readback
                # only. Ordinary cases parse both complete control/data archives.
                return dict(row, **self.archived_proof[row["architecture"]])
            if row["platform"] in ("openwrt", "qnap"):
                return self.check["artifact"](row,*args)
            return original(row,*args)
        self.enterContext(patch.dict(verify,artifact=inspect))
        self.main = runpy.run_path(str(HERE/"build-platform-cohort.py"))["main"]
        self.root = linux.root
        self.packages = linux.sums.parent
        self.parents = a.output.parent
        self.out = self.parents/"assembly"
        self.args = ["--version","v1","--revision","a"*40,"--repository","example/happy",
                     "--output",str(self.out), "--openwrt",str(a.openwrt), "--apk-root",str(a.apk_root),
                     "--openwrt-pair-sha256",a.openwrt_pair_sha256,
                     "--openwrt-key",str(a.openwrt_key[0]),"--openwrt-key-sha256",a.openwrt_key_sha256]
        for name in ("qdk-deb","fnpack","dsm-stages","qnap-reviews","fnos-stage"):
            self.args.extend(["--"+name, str(self.parents/name)])
        self.cohort = json.loads(a.docker.read_bytes())
        self.cohort.pop("artifacts")
        for arch, target in (("amd64","x86_64"),("arm64","arm_64")):
            pin = self.cohort["binaries"][arch]
            self.review("dsm-"+arch, "dsm-stages/"+arch+"/review.json",
                        dict(revision="a"*40, tree="b"*40, elfArch=arch, binarySHA256=pin))
            self.review("qnap-"+arch, "qnap-reviews/"+target+"/review.json",
                        dict(revision="a"*40, tree="b"*40, qdkArch=target, version="1.0", minimumQTS="5.1.0",
                             format="happy-qdk-project-input-v1",
                             storage="application-state-and-user-files-outside-package-root",
                             files={"happy":pin, "Happy.sh":sha256(b"service").hexdigest(),
                                    "package_routines":sha256(b"routines").hexdigest(),
                                    "THIRD_PARTY_NOTICES.md":sha256(b"notices").hexdigest()}))
            (self.parents/"qnap-reviews"/target/"review.json").chmod(0o600)
        self.review("fnos-lock", "fnos-stage/Happy.lock.json", dict(sourceCommit="a"*40,
                    sourceTree="b"*40, version="1.2.3", archiveSHA256=sha256(
                        (self.packages/"happy-native-v1-linux-amd64.tar.gz").read_bytes()).hexdigest(),
                    members={"app/bin/happy":{"sha256":self.cohort["binaries"]["amd64"]}}))
        self.calls = {}
        self.barrier = threading.Barrier(4, timeout=5)
        self.failure = self.mixed = None
        self.enterContext(patch.dict(self.main.__globals__, JOIN=linux.tool, ROOT=self.root,
                                     invoke=self.produce))

    def review(self, name, path, data):
        dest = self.parents/path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(data))
        self.args.extend(["--"+name+"-sha256",sha256(dest.read_bytes()).hexdigest()])

    def produce(self, command):
        self.assertEqual(command[:3], [sys.executable,"-I","-B"])
        script = Path(command[3]).relative_to(self.root)
        role = {"scripts/build-docker-native.py":"docker",
                "packaging/native/qnap/build-pair.py":"qnap",
                "packaging/native/synology/build-pair.py":"dsm",
                "packaging/native/fnos/build-fpk.py":"fnos"}[str(script)]
        self.calls[role] = command
        self.barrier.wait()
        if self.failure == role:
            raise subprocess.CalledProcessError(8, command)
        if role == "docker":
            dest = self.packages/"happy-docker-v1/docker-pair.json"
            doc = json.loads(self.a.docker.read_bytes())
        elif role == "fnos":
            dest = self.packages/"happy-fnos-v1-1.2.3/fnos.json"
            doc = json.loads(self.a.fnos.read_bytes())
            doc["artifacts"][0]["path"] = str(dest.with_name("example.fpk"))
        else:
            dest = Path(command[command.index("--output")+1])/(role+"-pair.json")
            doc = dict(self.cohort, artifacts=[])
            for arch in ("amd64","arm64"):
                spk = getattr(self.a,"dsm_"+arch)[0]
                row = dict(platform=role,architecture=arch,path=str(spk),
                           sha256=sha256(spk.read_bytes()).hexdigest())
                if role == "qnap":
                    row.update(qdkFormat="native-fresh-pair-v1",path=str(dest.parent/(arch+".qpkg")))
                doc["artifacts"].append(row)
        if role == self.mixed:
            doc["source"] = "b"*40
        dest.parent.mkdir(mode=0o700)
        # Real files for the final handoff stamp/hash checks. The Join
        # fixture still substitutes fnpack payload parsing.
        if role == "fnos":
            body = b"unsigned test-only payload"
            dest.with_name("example.fpk").write_bytes(body)
            doc["artifacts"][0]["sha256"] = sha256(body).hexdigest()
            lock = (self.parents/"fnos-stage/Happy.lock.json").read_bytes()
            doc["lockSHA256"] = sha256(lock).hexdigest()
            dest.with_name("Happy.lock.json").write_bytes(lock)
        elif role == "qnap":
            for row in doc["artifacts"]:
                arch = row["architecture"]
                product = (self.packages/f"happy-v1-linux-{arch}/happy").read_bytes()
                body = self.qnap_builder(arch, product, changed=self.qnap_change)
                Path(row["path"]).write_bytes(body)
                Path(row["path"]).chmod(0o600)
                row["sha256"] = sha256(body).hexdigest()
        dest.write_text(json.dumps(doc))
        if role == "qnap":
            dest.chmod(0o600)
        if role == "fnos":
            self.a.fnos = dest

    def prepare_args(self):
        selected = {"--version", "--revision", "--output", "--qdk-deb", "--qnap-reviews",
                    "--qnap-amd64-sha256", "--qnap-arm64-sha256", "--fnpack", "--fnos-stage", "--fnos-lock-sha256"}
        return (["--prepare-only","--role","qnap","--role","fnos"] +
                [v for i in range(0,len(self.args),2) if self.args[i] in selected for v in self.args[i:i+2]])

    def test_prepare_selected_roles_without_openwrt(self):
        self.barrier = threading.Barrier(2, timeout=5)
        artifact = self.check["artifact"]
        # Fixture fnpack output is only a stub; retain real digest checking,
        # complete QPKG parsing and the production per-role receipt gates.
        def inspect(row,*args):
            if row["platform"] != "fnos":
                return artifact(row,*args)
            self.assertEqual(sha256(Path(row["path"]).read_bytes()).hexdigest(),row["sha256"])
            return row
        def fnos_receipt(cohort,pin):
            self.assertEqual(sha256(self.a.fnos.read_bytes()).hexdigest(),pin)
            self.assertEqual(cohort["source"],"a"*40)
        with patch.dict(self.check,artifact=inspect,verify_fnos_receipt=fnos_receipt), redirect_stdout(io.StringIO()) as stream:
            self.main(self.prepare_args())
        result = json.loads(stream.getvalue())
        self.assertEqual(result["status"],"local-preparation-only")
        self.assertEqual(set(result["verified"]),{"qnap","fnos"})
        self.assertEqual(set(self.calls), {"qnap", "fnos"})
        self.assertTrue((self.out/"qnap/qnap-pair.json").is_file())
        self.assertTrue((self.packages/"happy-fnos-v1-1.2.3/fnos.json").is_file())
        self.assertFalse((self.out/"candidate.json").exists())
        self.assertFalse((self.out/"partial.json").exists())

    def test_prepare_failure_keeps_only_independently_verified_results(self):
        self.barrier = threading.Barrier(2, timeout=5)
        self.failure = "fnos"
        with redirect_stdout(io.StringIO()) as stream, self.assertRaises(SystemExit) as error:
            self.main(self.prepare_args())
        self.assertEqual(error.exception.code,1)
        result = json.loads(stream.getvalue())
        self.assertEqual(list(result["verified"]),["qnap"])
        self.assertEqual(result["failed"],["fnos"])
        self.assertEqual(set(self.calls), {"qnap","fnos"})
        self.assertTrue((self.out/"qnap/qnap-pair.json").is_file())
        self.assertFalse((self.out/"candidate.json").exists())

    def test_prepare_never_reports_wrong_source_or_runs_strict_join(self):
        self.barrier = threading.Barrier(2, timeout=5)
        self.mixed, self.failure = "qnap","fnos"
        never = lambda *a, **k: self.fail("unselected release gate called")
        with patch.dict(self.check,openwrt_trust=never), patch.dict(self.linux.tool,main=never), \
                redirect_stdout(io.StringIO()) as stream, self.assertRaises(SystemExit) as error:
            self.main(self.prepare_args())
        self.assertEqual(error.exception.code,1)
        self.assertEqual(json.loads(stream.getvalue())["verified"],{})
        self.assertFalse((self.out/"candidate.json").exists())

    def test_prepare_wrong_checkout_launches_nothing(self):
        args = self.prepare_args()
        args[args.index("--revision")+1] = "f"*40
        with self.assertRaises(SystemExit) as error:
            self.main(args)
        self.assertEqual(error.exception.code,1)
        self.assertEqual(self.calls,{})
        self.assertFalse(self.out.exists())

    def test_prepare_rejects_duplicate_unselected_and_full_release_options(self):
        for extra in (["--role","qnap"], ["--dsm-stages","/unused"], ["--openwrt","/unused"],
                      ["--record-on-failure"], ["--qnap-amd64-project-sha256",""],
                      ["--qnap-amd64-project-sha256","","--qnap-arm64-project-sha256",""]):
            with self.subTest(extra=extra), self.assertRaises(SystemExit) as error:
                self.main(self.prepare_args()+extra)
            self.assertEqual(error.exception.code,2)
        self.assertEqual(self.calls,{})
        self.assertFalse(self.out.exists())

    def interrupt(self):
        # Keep two real Docker saves and DSM archives. The other two
        # subprocesses report failure; only these may be retried.
        self.args[self.args.index("example/happy")] = "example/Happy"
        self.products = {arch:(self.packages/f"happy-v1-linux-{arch}/happy").read_bytes()
                         for arch in ("amd64","arm64")}
        base = runpy.run_path(str(HERE/"test-join-platform-cohort.py"))["Join"]
        src = base.docker_delivery(self)
        def first(command):
            role = Path(command[3]).parts[-2]
            self.calls[role] = command
            self.barrier.wait()
            if role == "scripts":
                target = self.packages/"happy-docker-v1"
                src.rename(target)
                self.a.docker = target/"docker-pair.json"
                pair = json.loads(self.a.docker.read_bytes())
                for row in pair["artifacts"]:
                    row["path"] = str(target/Path(row["path"]).name)
                self.a.docker.write_text(json.dumps(pair))
            elif role == "synology":
                d = self.out/"dsm"
                d.mkdir(mode=0o700)
                doc = dict(self.cohort,artifacts=[])
                for arch in ("amd64","arm64"):
                    path = d/(arch+".spk")
                    path.write_bytes(getattr(self.a,"dsm_"+arch)[0].read_bytes())
                    doc["artifacts"].append(dict(platform="dsm",architecture=arch,path=str(path),
                                                 sha256=sha256(path.read_bytes()).hexdigest()))
                (d/"dsm-pair.json").write_text(json.dumps(doc))
            else:
                raise subprocess.CalledProcessError(8,command)
        with patch.dict(self.main.__globals__,invoke=first), self.assertRaises(SystemExit):
            self.main(self.args+["--record-on-failure"])
        self.assertEqual(len(self.calls),4)
        self.assertFalse((self.out/"candidate.json").exists())
        self.calls.clear()
        self.barrier = threading.Barrier(2,timeout=5)
        self.record = self.out/"partial.json"
        self.args.extend(["--resume-sha256",sha256(self.record.read_bytes()).hexdigest()])

    def test_retry_only_failed_then_join_with_intact_approved_products(self):
        self.interrupt()
        self.main(self.args)
        doc = json.loads((self.out/"candidate.json").read_bytes())
        self.assertEqual(set(self.calls),{"qnap","fnos"})
        self.assertEqual(len(doc["artifacts"]),11)
        self.assertEqual(doc["binaries"],self.cohort["binaries"])

    def test_changed_archive_or_existing_missing_branch_prevents_retry(self):
        self.interrupt()
        for path in (self.out/"dsm/arm64.spk",self.a.docker.with_name("happy-linux-amd64.tar"),
                     self.a.docker,self.record):
            raw = path.read_bytes()
            with self.subTest(path=path), self.assertRaises(SystemExit):
                path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                self.main(self.args)
            path.write_bytes(raw)
        (self.out/"qnap").mkdir()
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(self.calls,{})
        self.assertFalse((self.out/"candidate.json").exists())

    def test_retry_requires_original_reviews_account_and_source(self):
        self.interrupt()
        for flag,value in (("--repository","another/Happy"),("--version","v2"),
                           ("--resume-sha256","d"*64),("--revision","b"*40)):
            args = self.args.copy()
            args[args.index(flag)+1] = value
            with self.subTest(flag=flag), self.assertRaises(SystemExit):
                self.main(args)
        # A different review may independently match the same native program.
        path = self.parents/"dsm-stages/arm64/review.json"
        path.write_bytes(path.read_bytes()+b"\n")
        self.args[self.args.index("--dsm-arm64-sha256")+1] = sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(self.calls,{})
        self.assertFalse((self.out/"candidate.json").exists())

    def test_replaced_root_and_same_bytes_are_not_the_original_target(self):
        self.interrupt()
        old = self.parents/"displaced"
        self.out.rename(old)
        self.out.mkdir(mode=0o700)
        (old/"dsm").rename(self.out/"dsm")
        (old/"partial.json").rename(self.record)
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(self.calls,{})

    def test_retained_file_changed_during_rebuild_is_not_published(self):
        self.interrupt()
        path = self.out/"dsm/arm64.spk"
        def change(command):
            self.produce(command)
            if Path(command[3]).name == "build-fpk.py":
                path.write_bytes(b"replaced")
        with patch.dict(self.main.__globals__,invoke=change), self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(set(self.calls),{"qnap","fnos"})
        self.assertFalse((self.out/"candidate.json").exists())

    def after_join(self, mutate):
        self.interrupt()
        original = self.linux.tool["main"]
        called = []
        def joined(args):
            original(args)
            self.assertTrue(Path(args[args.index("--output")+1]).is_file())
            mutate()
            called.append(True)
        with patch.dict(self.linux.tool, main=joined), self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(called,[True])
        self.assertEqual(set(self.calls),{"qnap","fnos"})
        self.assertFalse((self.out/"candidate.json").exists())

    def test_new_qpkg_changed_after_join_is_not_published(self):
        def change():
            (self.out/"qnap/arm64.qpkg").write_bytes(b"other")
        self.after_join(change)

    def test_new_fpk_directory_replaced_after_join_is_not_published(self):
        def change():
            parent = self.a.fnos.parent
            old = self.parents/"old-fnos"
            parent.rename(old)
            parent.mkdir(mode=0o700)
            for member in old.iterdir():
                member.rename(parent/member.name)
        self.after_join(change)

    def test_new_failure_never_replaces_approved_record_or_creates_draft(self):
        self.interrupt()
        before = self.record.read_bytes()
        self.failure = "fnos"
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(set(self.calls),{"qnap","fnos"})
        self.assertEqual(before,self.record.read_bytes())
        self.assertFalse((self.out/"candidate.json").exists())

    def test_source_comparison_precedes_dispatch_and_survives_resume(self):
        fixture = runpy.run_path(str(HERE/"test-join-platform-cohort.py"))["Join"]
        source = fixture.docker_source_fixture(self)
        for bad in (source[:-2], source[:-1]+["6"*64], source+source[2:4]):
            with self.assertRaises(SystemExit):
                self.main(self.args+bad)
            self.assertFalse(self.calls)
            self.assertFalse(self.out.exists())
        self.args.extend(source)
        self.interrupt()
        with self.assertRaises(SystemExit):
            self.main(self.args[:self.args.index("--docker-source-reports")]+self.args[-2:])
        self.assertFalse(self.calls)
        self.main(self.args)
        doc = json.loads((self.out/"candidate.json").read_bytes())
        self.assertEqual(doc["dockerSourceEvidence"]["selectionSHA256"], "3"*64)
        self.assertEqual(doc["binaries"], self.cohort["binaries"])
        self.assertEqual(set(self.calls), {"qnap","fnos"})

    def test_archive_indexes_stay_pinned_in_build_and_resume(self):
        self.products = {arch:(self.packages/f"happy-v1-linux-{arch}/happy").read_bytes()
                         for arch in ("amd64","arm64")}
        base = runpy.run_path(str(HERE/"test-join-platform-cohort.py"))["Join"]
        inputs = base.received_indexes(self, archives=True)
        self.args.extend(inputs)
        bad = self.args.copy()
        bad[bad.index("--openwrt-index-arm64-apk-sha256")+1] = "0"*64
        with self.assertRaises(SystemExit):
            self.main(bad)
        self.assertFalse(self.calls)
        self.assertFalse(self.out.exists())
        self.interrupt()
        self.assertNotIn(b"happy-ib-", self.record.read_bytes())
        archive = Path(inputs[-1])
        saved = archive.read_bytes()
        archive.write_bytes(b"changed")
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertFalse(self.calls)
        archive.write_bytes(saved)
        self.main(self.args)
        self.assertEqual(set(self.calls), {"qnap","fnos"})
        doc = json.loads((self.out/"candidate.json").read_bytes())
        for arch, (_, pin) in self.official.items():
            self.assertEqual(doc["openwrtAPKIndexSHA256"][arch+"-imagebuilder"], pin)
        self.assertTrue(self.projections)
        self.assertTrue(all(not p.exists() for p in self.projections))

    def test_reviewed_indexes_before_dispatch_and_in_join(self):
        self.products = {arch:(self.packages/f"happy-v1-linux-{arch}/happy").read_bytes()
                         for arch in ("amd64","arm64")}
        base = runpy.run_path(str(HERE/"test-join-platform-cohort.py"))["Join"]
        indexes = base.received_indexes(self)
        for option in ("amd64-apk-sha256", "arm64-sha256", "key-sha256"):
            wrong = indexes.copy()
            wrong[wrong.index("--openwrt-index-"+option)+1] = "0"*64
            with self.assertRaises(SystemExit):
                self.main(self.args+wrong)
            self.assertFalse(self.calls)
            self.assertFalse(self.out.exists())
        self.index_calls.clear()
        self.main(self.args+indexes)
        doc = json.loads((self.out/"candidate.json").read_bytes())
        self.assertEqual(doc["openwrtAPKIndexSHA256"]["arm64"], indexes[-1])
        self.assertEqual(self.index_calls, ["linux-amd64", "linux-arm64"]*2)

    def test_concurrent_then_real_join(self):
        self.main(self.args)
        doc = json.loads((self.out/"candidate.json").read_bytes())
        self.assertEqual(doc["binaries"], self.cohort["binaries"])
        self.assertEqual(len(doc["artifacts"]),11)
        self.assertEqual(doc["openwrtHandoffSHA256"],self.a.openwrt_pair_sha256)
        self.assertEqual(len(set(self.linux.reads)),4)
        self.assertEqual(self.out.stat().st_mode & 0o777,0o700)
        self.assertEqual(set(self.calls), {"docker","fnos","qnap","dsm"})
        self.assertIn("--x86_64-review-sha256",self.calls["qnap"])
        self.assertIn("--arm_64-review-sha256",self.calls["qnap"])
        self.assertIn("--reviewed-stages",self.calls["dsm"])
        self.assertIn("--reviewed-stage",self.calls["fnos"])
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(doc,json.loads((self.out/"candidate.json").read_bytes()))

    def test_one_failed_keeps_other_results_no_draft(self):
        self.failure = "qnap"
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(len(self.calls),4)
        self.assertTrue((self.out/"dsm/dsm-pair.json").is_file())
        self.assertFalse((self.out/"candidate.json").exists())

    def test_mixed_output_refused_by_real_join(self):
        self.mixed = "docker"
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(len(self.calls),4)
        self.assertFalse((self.out/"candidate.json").exists())

    def local_archives(self):
        directory = self.parents/"offline dependencies"
        directory.mkdir()
        tools = runpy.run_path(str(HERE/"frp-native-supplement.py"))
        files = {arch:directory/f"frp_{tools['VERSION']}_linux_{arch}.tar.gz"
                 for arch in ("amd64","arm64")}
        for arch, path in files.items():
            path.write_bytes(arch.encode())
            path.chmod(0o400)
        return directory, files

    def fixture_archives(self):
        # Retain the production directory/permission checks and two reads;
        # replace only the release fingerprints for inert test bytes.
        original = runpy.run_path
        def supplement(path, *args, **kwargs):
            tool = original(path,*args,**kwargs)
            if Path(path).name == "frp-native-supplement.py":
                def check(arch, raw):
                    if raw != arch.encode():
                        raise ValueError("fixture digest differs")
                    return {"frpc":b"fixture-client", "frps":b"fixture-server", "LICENSE":b"fixture-license"}
                tool["checked_members"] = check
            return tool
        return patch.object(runpy, "run_path", supplement)

    def test_local_archives_route_only_to_docker(self):
        directory, files = self.local_archives()
        flags = ["--frp-archives",str(directory)]
        with self.assertRaises(SystemExit):
            self.main(self.args+flags)  # Actual release hashes reject fixture bytes.
        with self.fixture_archives():
            for bad in (flags*2, ["--frp-archives","relative"]):
                with self.assertRaises(SystemExit):
                    self.main(self.args+bad)
            files["arm64"].unlink()
            with self.assertRaises(SystemExit):
                self.main(self.args+flags)
            self.assertFalse(self.out.exists())
            self.assertFalse(self.calls)
            files["arm64"].write_bytes(b"arm64")
            files["arm64"].chmod(0o400)
            self.main(self.args+flags)
        for name, command in self.calls.items():
            if name == "docker":
                self.assertEqual(command[-2:], flags)
                self.assertEqual(command.count("--frp-archives"),1)
                # Parse the exact argv with the real Docker CLI; stop at the
                # parser boundary, before any source checks or build.
                import argparse
                parse = argparse.ArgumentParser.parse_args
                class Parsed(Exception):
                    pass
                def consume(parser):
                    result = parse(parser, command[4:])
                    self.assertEqual(result.frp_archives, directory)
                    raise Parsed
                with patch.object(argparse.ArgumentParser, "parse_args", consume), self.assertRaises(Parsed):
                    runpy.run_path(str(HERE/"build-docker-native.py"),run_name="__main__")
            else:
                self.assertNotIn("--frp-archives", command)
        self.assertTrue((self.out/"candidate.json").is_file())

    def test_local_archives_cannot_redirect_an_interrupted_build(self):
        directory, files = self.local_archives()
        with self.fixture_archives():
            self.args.extend(["--frp-archives",str(directory)])
            self.interrupt()
            index = self.args.index("--frp-archives")
            without = self.args[:index] + self.args[index+2:]
            with self.assertRaises(SystemExit):
                self.main(without)
            other = self.parents/"other"
            directory.rename(other)
            with self.assertRaises(SystemExit):
                self.main(without+["--frp-archives",str(other)])
            other.rename(directory)
            files["amd64"].unlink()
            files["amd64"].write_bytes(b"arm64")
            files["amd64"].chmod(0o400)
            with self.assertRaises(SystemExit):
                self.main(self.args)
            self.assertFalse(self.calls)
            self.assertFalse((self.out/"candidate.json").exists())
            files["amd64"].unlink()
            files["amd64"].write_bytes(b"amd64")
            files["amd64"].chmod(0o400)
            self.main(self.args)
            self.assertEqual(set(self.calls), {"qnap","fnos"})

    def test_local_archives_cannot_change_default_recovery(self):
        directory, _ = self.local_archives()
        self.interrupt()
        with self.fixture_archives(), self.assertRaises(SystemExit):
            self.main(self.args+["--frp-archives",str(directory)])
        self.assertFalse(self.calls)
        self.main(self.args)
        self.assertEqual(set(self.calls), {"qnap","fnos"})

    def test_mixed_qnap_approvals_prevent_any_dispatch(self):
        path = self.parents/"qnap-reviews/arm_64/review.json"
        original = path.read_bytes()
        for field, value in (("version", "1.1"), ("minimumQTS", "5.2.0"), ("Happy.sh", "9"*64),
                             ("storage", "inside-package"), ("format", "happy-qdk-project-local-actor-input-v1")):
            data = json.loads(original)
            if field == "Happy.sh":
                data["files"][field] = value
            else:
                data[field] = value
            if field == "format":
                data["files"].update({"Happy-local-actor.sh":"8"*64, "happy-qnap-owned-start":"7"*64})
            path.write_text(json.dumps(data))
            args = self.args.copy()
            args[args.index("--qnap-arm64-sha256")+1] = sha256(path.read_bytes()).hexdigest()
            out = self.parents/("mixed-"+field)
            args[args.index("--output")+1] = str(out)
            started = []
            with self.subTest(field=field), patch.dict(self.main.__globals__, invoke=started.append):
                with self.assertRaises(SystemExit):
                    self.main(args)
                self.assertEqual(started, [])
                self.assertFalse(out.exists())

    def test_only_matching_qnap_output_can_enter_interruption_record(self):
        # Leave two real synthetic QPKGs but no other successful jobs.
        self.barrier = threading.Barrier(1, timeout=5)
        def producer(command):
            if Path(command[3]).parts[-2] != "qnap":
                raise subprocess.CalledProcessError(8, command)
            self.produce(command)
        for i, change in enumerate((None, "minimum", "./Happy.sh", "package_routines")):
            self.qnap_change = change
            out = self.parents/f"partial-{i}"
            args = self.args.copy()
            args[args.index("--output")+1] = str(out)
            with self.subTest(change=change), patch.dict(self.main.__globals__, invoke=producer):
                with self.assertRaises(SystemExit):
                    self.main(args+["--record-on-failure"])
                self.assertTrue((out/"qnap/qnap-pair.json").is_file())
                self.assertFalse((out/"candidate.json").exists())
                if change is None:
                    self.assertEqual(set(json.loads((out/"partial.json").read_bytes())["completed"]), {"qnap"})
                else:
                    self.assertFalse((out/"partial.json").exists())

    def test_consistent_but_different_qts_pair_cannot_enter_final_draft(self):
        self.qnap_change = "minimum"
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(len(self.calls), 4)
        self.assertFalse((self.out/"candidate.json").exists())

    def test_qnap_output_replaced_after_readback_no_draft(self):
        original = self.check["verify_candidate"]
        observed = []
        def swap(*args, **kwargs):
            proof = original(*args, **kwargs)
            path = self.out/"qnap/arm64.qpkg"
            other = self.parents/"other.qpkg"
            other.write_bytes(path.read_bytes())
            other.chmod(0o600)
            other.replace(path)
            observed.append(True)
            return proof
        with patch.dict(self.check, verify_candidate=swap), self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(observed, [True])
        self.assertFalse((self.out/"candidate.json").exists())

    def test_resumed_new_pair_must_match_original_service(self):
        self.interrupt()
        saved = self.record.read_bytes()
        self.qnap_change = "./Happy.sh"
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(set(self.calls), {"qnap", "fnos"})
        self.assertEqual(saved, self.record.read_bytes())
        self.assertFalse((self.out/"candidate.json").exists())

    def test_same_two_reviewed_qpkg_versions_must_match_actual_output(self):
        # Linux v1 and QPKG 1.1 are separate valid release names. The
        # QPKGs returned by both builder substitutes are still 1.0.
        for arch, target in (("amd64","x86_64"),("arm64","arm_64")):
            path = self.parents/"qnap-reviews"/target/"review.json"
            approval = json.loads(path.read_bytes())
            approval["version"] = "1.1"
            path.write_text(json.dumps(approval))
            self.args[self.args.index("--qnap-"+arch+"-sha256")+1] = sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(len(self.calls), 4)
        self.assertFalse((self.out/"candidate.json").exists())

    def test_qdk_output_rejected_before_any_dispatch(self):
        project = runpy.run_path(str(HERE.parent/"packaging/native/qnap/prepare-qdk-project.py"))
        for name in ("Happy builds", "待审"):
            outer = self.parents/name
            outer.mkdir(mode=0o700)
            # Same parent and leaf shape the QNAP subprocess would receive.
            with self.assertRaisesRegex(ValueError, "QDK-safe"):
                project["output_path"](outer/"qnap")
            outer.rmdir()
            args = self.args.copy()
            args[args.index("--output")+1] = str(outer)
            started = []
            with self.subTest(name=name), patch.dict(self.main.__globals__, invoke=started.append):
                with self.assertRaises(SystemExit):
                    self.main(args+["--record-on-failure"])
                self.assertEqual(len(started), 0)
                self.assertFalse(outer.exists())

    def test_qdk_output_does_not_constrain_review_directory(self):
        reviews = self.parents/"待审 inputs"
        (self.parents/"qnap-reviews").rename(reviews)
        self.args[self.args.index("--qnap-reviews")+1] = str(reviews)
        self.main(self.args)
        self.assertEqual(set(self.calls), {"docker","fnos","qnap","dsm"})
        self.assertTrue((self.out/"candidate.json").is_file())

    def test_missing_or_changed_approvals_and_wrong_checkout_never_launch(self):
        for flag, value in (("--revision","d"*40),("--qnap-arm64-sha256","d"*64),
                            ("--openwrt-key-sha256","d"*64),("--fnos-lock-sha256","d"*64),
                            ("--dsm-amd64-sha256",None)):
            args = self.args.copy()
            i = args.index(flag)
            args[i:i+2] = [] if value is None else [flag,value]
            with self.subTest(flag=flag), self.assertRaises(SystemExit):
                self.main(args)
            self.assertEqual(self.calls,{})
            self.assertFalse(self.out.exists())


class ArchivedQNAP(unittest.TestCase):
    """Generate real reviewed projects with inert ELF headers. No vendor commands."""
    def setUp(self):
        self.qnap = HERE.parent/"packaging/native/qnap"
        fixture = runpy.run_path(str(self.qnap/"tests/test_prepare_qdk_project.py"))["ProjectFixture"]
        self.job = job = Parallel()
        self.addCleanup(job.doCleanups)
        job.native_products = {}
        job.archived_proof = {}
        self.projects = {}
        for target, arch, machine in (("x86_64","amd64",62),("arm_64","arm64",183)):
            f = fixture()
            self.addCleanup(f.doCleanups)
            f.setUp()
            f.elf(machine)
            self.projects[arch] = (target,f)
            job.native_products[arch] = (f.stage/"happy").read_bytes()
        job.setUp()
        self.folder = job.parents/"prepared"
        self.folder.mkdir(mode=0o700)
        self.flags = ["--qnap-prepared-projects",str(self.folder)]
        for arch in self.projects:
            self.prepare(arch)

    def prepare(self, arch, **changes):
        job = self.job
        target, f = self.projects[arch]
        pin = f.pin(target,**changes)
        record = json.loads(f.review.read_bytes())
        files = record["files"]
        job.archived_proof[arch] = dict(qpkgVersion=record["version"], minimumQTS=record["minimumQTS"],
                                        routinesSHA256=files["package_routines"], serviceSHA256=files["Happy.sh"],
                                        noticesSHA256=files["THIRD_PARTY_NOTICES.md"], installerSHA256="1"*64)
        job.args[job.args.index("--qnap-"+arch+"-sha256")+1] = pin
        (job.parents/"qnap-reviews"/target/"review.json").write_bytes(f.review.read_bytes())
        result = f.call(pin,project=self.folder/target)
        self.assertEqual(result.returncode,0,result.stderr)
        report = json.loads(result.stdout)
        # Original preparation output, not a hash obtained by walking received files.
        digest = sha256(json.dumps(report["files"],sort_keys=True,separators=(",",":")).encode()).hexdigest()
        self.assertEqual(report["projectSHA256"],digest)
        flag = "--qnap-"+arch+"-project-sha256"
        if flag in self.flags:
            self.flags[self.flags.index(flag)+1] = digest
        else:
            self.flags.extend([flag,digest])

    def reject(self, flags):
        job = self.job
        started = []
        with patch.dict(job.main.__globals__,invoke=started.append), self.assertRaises(SystemExit):
            job.main(job.args+flags)
        self.assertEqual(started,[])
        self.assertFalse((job.out/"candidate.json").exists())

    def test_archived_only_routes_to_qnap_and_parses(self):
        job = self.job
        job.main(job.args+self.flags)
        for role,cmd in job.calls.items():
            if role != "qnap":
                self.assertNotIn(str(self.folder),cmd)
                continue
            parse = runpy.run_path(str(self.qnap/"build-pair.py"))["parse"]
            args = parse(cmd[4:])
            self.assertEqual(args.prepared_projects,self.folder)
            self.assertEqual(args.x86_64_project_sha256,self.flags[3])
            self.assertEqual(args.arm_64_project_sha256,self.flags[5])
            with self.assertRaises(SystemExit):
                parse(cmd[4:-2])
        self.assertEqual(set(job.calls),{"qnap","fnos","dsm","docker"})
        self.assertTrue((job.out/"candidate.json").is_file())

    def test_partial_or_crossed_selection_refuses_before_any_dispatch(self):
        f = self.flags
        for bad in (f[:2],f[2:],f[:-2],f+f[-2:],f[:3]+[f[5],f[4],f[3]]):
            self.reject(bad)
        self.assertFalse(self.job.out.exists())

    def test_no_flat_fallback_and_no_mixed_release(self):
        arm = self.folder/"arm_64"
        arm.rename(self.folder/"old")
        self.reject(self.flags)
        self.prepare("arm64",version="0.1.3")
        self.reject(self.flags)
        self.assertFalse(self.job.out.exists())

    def test_resume_pins_exact_old_projects_and_only_retries_missing(self):
        job = self.job
        job.args.extend(self.flags)
        job.interrupt()
        saved = job.record.read_bytes()
        job.args[-8:-2] = []
        self.reject([])
        cfg = self.folder/"arm_64/qpkg.cfg"
        current = cfg.read_bytes()
        # Earlier ordinary cfg is legitimate for standalone replay but not
        # interchangeable with the exact project this operator approved.
        cfg.write_bytes(current.split(b"happy_vendor_v1=")[0])
        self.reject(self.flags)
        cfg.write_bytes(current)
        self.assertEqual(job.record.read_bytes(),saved)
        job.main(job.args+self.flags)
        self.assertEqual(set(job.calls),{"qnap","fnos"})
        self.assertTrue((job.out/"candidate.json").is_file())

    def test_live_interruption_cannot_switch_to_prepared(self):
        self.job.interrupt()
        self.reject(self.flags)


if __name__ == "__main__":
    unittest.main()
