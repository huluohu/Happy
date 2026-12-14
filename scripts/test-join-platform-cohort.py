"""Owned producer fixtures. Real Linux and SPK readback, no APK tool or devices."""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch


def digest(raw):
    return sha256(raw).hexdigest()


def archive(files, mode="w:gz", *, modes=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode=mode) as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            if data is None:
                entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(entry)
                continue
            if name in ("happy", "happy-native"):
                entry.mode = 0o755
            if modes and name in modes:
                entry.mode = modes[name]
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def single_qpkg(arch, product, *, changed=None, payload=None):
    """Synthetic bytes only. The joined QNAP rows use the real archive readers."""
    project = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/qnap/prepare-qdk-project.py"))
    minimum = "5.2.0" if changed == "minimum" else "5.1.0"
    cfg = project["config_bytes"](dict(version="1.0", minimumQTS=minimum))
    controls = {".":None, "built_info":b"time = 20261201\n", "qpkg.cfg":cfg,
                "package_routines":b"routines", "qinstall.sh":b"installer"}
    if changed in ("package_routines", "qinstall.sh"):
        controls[changed] += b" other"
    if changed == "missing":
        del controls["package_routines"]
    wrapper = archive({"control.tar.gz":archive(controls, modes={"qinstall.sh":0o755})}, "w:")
    marker = dict(revision="a"*40, tree="b"*40, sha256=digest(product))
    members = {"./bin":None, "./share":None, "./share/happy":None, "./bin/happy":product,
               "./share/source.json":json.dumps(marker).encode(), "./Happy.sh":b"service",
               "./share/happy/THIRD_PARTY_NOTICES.md":b"notices"}
    if changed in ("./Happy.sh", "./share/happy/THIRD_PARTY_NOTICES.md"):
        members[changed] += b" other"
    if payload is None:
        payload = archive(members, modes={"./bin/happy":0o755,"./Happy.sh":0o755})
    cpu = {"amd64":"x86_64", "arm64":"aarch64"}[arch]
    header = (f'#!/bin/sh\n[ $(/usr/bin/expr match "$cpu_arch" "{cpu}") -ne 0 ] || return 1\n'
              f'script_len=1024\noffset=$(/usr/bin/expr $script_len + {len(wrapper)})\n'
              f'offset=$(/usr/bin/expr $offset + {len(payload)})\n/bin/sh qinstall.sh || exit 1\n')
    footer = b" "*40+b"1234567890"+b" "*10+b"Happy".ljust(20)+b"1.0".ljust(10)+b"QNAPQPKG  "
    return header.encode().ljust(1016)+b"\nexit 1\n"+wrapper+payload+footer


class Join(unittest.TestCase):
    def setUp(self):
        tool = runpy.run_path(str(Path(__file__).with_name("join-platform-cohort.py")))
        self.join = tool["join"]
        self.check = tool["check"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.a = argparse.Namespace(version="v1",dsm_pair=None,qnap_pair=None, output=root/"draft", apk_root=root,
                                    native_checksums=root/"SHA256SUMS.linux")
        source, tree = "a"*40, "b"*40
        products = getattr(self, "native_products", None) or {a: b"\x7fELF\x02\x01"+bytes(12)+m.to_bytes(2, "little")+b"owned"
                    for a,m in (("amd64",62),("arm64",183))}
        self.products = products
        records = []
        self.evidence = root/"native-evidence/happy-v1"
        self.evidence.mkdir(parents=True)
        for arch, data in products.items():
            identity = dict(arch=arch, sourceCommit=source, sourceTree=tree, os="linux",
                            goVersion="go1.27.4", cgoEnabled=False, isa="v1" if arch=="amd64" else "v8.0")
            manifest = dict(identity, files=[], format="happy-native-linux-v1", adapterABI=1,
                            releaseId="candidate-"+source, releaseSequence=1)
            inventory = dict(format="happy-native-inventory-v1", sourceDateEpoch=10)
            programs = {"happy": data, "happy-native": data+b"-helper"}
            for kind, member in (("product","happy"),("helper","happy-native")):
                program = programs[member]
                pin = digest(program)
                manifest["files"].append(dict(path=member, size=len(program), mode=0o755, sha256=pin))
                settings = dict(tool["native"]["target_environment"]("linux", arch))
                del settings["GOARM64" if arch=="amd64" else "GOAMD64"]
                settings.update({"vcs":"git", "vcs.revision":source, "vcs.modified":"false"})
                command = "./"+tool["native"]["PROGRAM_PATHS"][kind].split("/",2)[2]
                record = dict(format="happy-native-build-verification-v1", kind=kind,
                              scope="compile-and-metadata-only", sourceCommit=source, sourceTree=tree,
                              sourceDateEpoch=10, command=["sh","scripts/go.sh","build","-trimpath",
                                "-buildvcs=true","-ldflags","-s -w","-o",member,command],
                              environment=tool["native"]["target_environment"]("linux", arch), exit=0,
                              path="/fixture/"+member, sha256=pin, size=len(program),
                              goVersion=identity["goVersion"], buildSettings=settings)
                encoded = json.dumps(record).encode()
                (self.evidence/(arch+"-"+kind+".json")).write_bytes(encoded)
                inventory[kind] = dict(identity, sha256=pin, path=record["path"], verificationSHA256=digest(encoded))
            inventory.update(payloadFiles=[], compatibilityFiles=[], predecessors=[])
            for name, raw in (("happy.service.in", b"current unit\n"), ("docs/rollback.md", b"current guide\n")):
                meta = dict(path=name, size=len(raw), mode=0o644, sha256=digest(raw))
                manifest["files"].append(meta)
                inventory["payloadFiles"].append(dict(meta, sourcePath="/not-present/"+name))
                programs[name] = raw
            (self.evidence/(arch+"-inventory.json")).write_text(json.dumps(inventory))
            raw = archive({"manifest.json":json.dumps(manifest).encode(), **programs})
            name = f"happy-native-v1-linux-{arch}.tar.gz"
            (root/name).write_bytes(raw)
            records.extend([digest(raw)+"  "+name, "f"*64+"  happy-v1-linux-"+arch+".tar.gz"])
            marker = dict(revision=source, tree=tree, sha256=digest(data))
            package = archive({"share/source.json":json.dumps(marker).encode(), "bin/happy":data})
            spk = root/(arch+".spk")
            target = {"amd64":"geminilake", "arm64":"rtd1619b"}[arch]
            info = (f'package="Happy"\narch="{target}"\nversion="1.2-7"\nos_min_ver="7.2-72806"\n'
                    'maintainer="Happy Team"\ndescription="Happy fixture"\n').encode()
            spk.write_bytes(archive({"package.tgz":package,"INFO":info}, mode="w:"))
            dsm = root/(arch+".spk.json")
            dsm.write_text(json.dumps(dict(status="unsigned-spk-assembled-and-read-back", signed=False,
                sha256=digest(spk.read_bytes()), runtimeVerified=False, installationVerified=False,
                dsmCompatibilityVerified=False)))
            setattr(self.a, "dsm_"+arch, [spk,dsm])
            qnap = root/(arch+".qpkg.json")
            qnap.write_text(json.dumps(dict(status="unsigned-fresh-qpkg-read-back", signed=False,
                qdkVersion="2.5.4", qdkArch={"amd64":"x86_64","arm64":"arm_64"}[arch],
                installed=False, runtimeVerified=False,sha256="c"*64)))
            setattr(self.a, "qnap_"+arch, [root/(arch+".qpkg"),qnap])
        self.a.native_checksums.write_text("\n".join(sorted(records))+"\n")
        for platform in ("docker","openwrt","fnos"):
            arches = ["amd64"] if platform == "fnos" else list(products)
            rows = [dict(platform=platform,architecture=a,path=str(root/(platform+a)),sha256="d"*64)
                    for a in arches]
            if platform == "openwrt":
                for row in rows:
                    row.update(key=str(root/"public.pem"), key_sha256="a"*64)
            receipt = root/(platform+".json")
            receipt.write_text(json.dumps(dict(source=source,tree=tree,artifacts=rows,
                                                binaries={a:digest(products[a]) for a in arches})))
            setattr(self.a, platform, receipt)
        # Other producers have dedicated binary fixtures in test-verify-platform-cohort.
        verify = self.check["artifact"]
        self.seen = []
        self.qpkg_versions = {"amd64":"1.0","arm64":"1.0"}
        def read(row, *args):
            self.seen.append(row["platform"])
            if row["platform"] == "docker" and getattr(self, "require_docker_reader", False):
                return verify(row,*args)
            if row["platform"] in ("linux","dsm") or (row["platform"] == "qnap" and self.a.qnap_pair
                                                    and getattr(self, "native_products", None)):
                return verify(row,*args)
            if row["platform"] == "qnap":
                if getattr(self, "real_singles", False):
                    return verify(row,*args)
                return dict(row, qpkgVersion=self.qpkg_versions[row["architecture"]], minimumQTS="5.1.0",
                            installerSHA256="1"*64, routinesSHA256="2"*64, serviceSHA256="3"*64,
                            noticesSHA256="4"*64)
            if row["platform"] == "openwrt":
                if getattr(self, "use_received_apks", False):
                    return verify(row, *args)
                return dict(row, apkVersion="1.0.0-r1")
            return row
        override = patch.dict(self.check["verify_candidate"].__globals__,
                              artifact=read, verify_fnos_receipt=lambda c,p: self.assertEqual(
                                  p, digest(self.a.fnos.read_bytes())))
        override.start()
        self.addCleanup(override.stop)

    def docker_delivery(self, *, change=None):
        root = self.a.output.parent/"received"
        root.mkdir(mode=0o700, exist_ok=True)
        pair = json.loads(self.a.docker.read_bytes())
        for row in pair["artifacts"]:
            arch = row["architecture"]
            layer = archive({"usr/local/bin/happy": self.products[arch]}, mode="w:",
                            modes={"usr/local/bin/happy":0o755})
            labels = {"org.opencontainers.image.revision": pair["source"],
                      "org.opencontainers.image.source": "https://github.com/example/Happy"}
            runtime = dict(Labels=labels, Entrypoint=["/usr/local/bin/happy"],
                           Cmd=["-data", "/var/lib/happy", "-listen", "127.0.0.1:16666",
                                "-container-bind", "0.0.0.0:16666", "-password-policy",
                                "/var/lib/happy/password-policy.json"],
                           User="10001:10001", WorkingDir="/var/lib/happy", StopSignal="SIGTERM",
                           Healthcheck={"Test":["CMD","/usr/local/bin/happy","-healthcheck"]})
            cfg = dict(architecture=arch, os="linux", config=runtime, created="1970-01-01T00:00:10Z",
                       rootfs={"type":"layers", "diff_ids":["sha256:"+digest(layer)]})
            manifest = dict(Config="image.json", Layers=["top.tar"])
            if arch == "arm64" and change:
                change(cfg, manifest)
            image = archive({"manifest.json":json.dumps([manifest]).encode(),
                             "image.json":json.dumps(cfg).encode(), "top.tar":layer}, mode="w:")
            path = root/f"happy-linux-{arch}.tar"
            path.write_bytes(image)
            path.chmod(0o600)
            row.update(path="/absent-producer/"+path.name, sha256=digest(image))
        self.require_docker_reader = True
        self.a.docker = root/"docker-pair.json"
        self.a.docker.write_text(json.dumps(pair, sort_keys=True))
        self.a.docker.chmod(0o600)
        self.a.docker_pair_sha256 = digest(self.a.docker.read_bytes())
        self.a.docker_repository = ["example/Happy"]
        return root

    def test_docker_receives_only_fixed_local_archives_and_rechecks_pins(self):
        root = self.docker_delivery()
        original = Path.stat
        def check(path,*args,**kw):
            self.assertFalse(str(path).startswith("/absent-producer"))
            return original(path,*args,**kw)
        with patch.object(Path, "stat", check):
            self.join(self.a)
            draft = json.loads(self.a.output.read_bytes())
            rows = [r for r in draft["artifacts"] if r["platform"] == "docker"]
            self.assertEqual([Path(r["path"]).parent for r in rows], [root,root])
            verify = self.check["verify_candidate"]
            trust = self.a.docker_pair_sha256, "example/Happy"
            self.assertEqual(len(verify(draft, None, docker=trust)),11)
            for pins in (None, ("0"*64,trust[1]), (trust[0],"example/Other")):
                with self.assertRaises(ValueError):
                    verify(draft, None, docker=pins)
            rows[1]["path"] = rows[0]["path"]
            with self.assertRaises(ValueError):
                verify(draft, None, docker=trust)

    def test_docker_received_pair_checks_real_second_image_and_native_epoch(self):
        for change in (lambda c,m: c.update(created="1970-01-01T00:00:11Z"),
                       lambda c,m: c["config"]["Labels"].update({"org.opencontainers.image.source":
                                                                "https://github.com/other/Happy"}),
                       lambda c,m: c.update(architecture="amd64"),
                       lambda c,m: m.update(RepoTags=["happy:test"]),
                       lambda c,m: c["config"].update(User="0:0")):
            self.docker_delivery(change=change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())

    def test_received_docker_refuses_changed_bytes_mixed_sources_and_substitution(self):
        root = self.docker_delivery()
        for file in list(root.iterdir()):
            file.chmod(0o644)
            with self.assertRaises(ValueError):
                self.join(self.a)
            file.chmod(0o600)
            data = file.read_bytes()
            file.write_bytes(data+b"changed")
            with self.subTest(file=file.name), self.assertRaises(ValueError):
                self.join(self.a)
            file.write_bytes(data)
        extra = root/"extra"
        extra.touch()
        with self.assertRaises(ValueError):
            self.join(self.a)
        extra.unlink()
        raw = self.a.docker.read_bytes()
        for edit in (lambda d:d.update(tree="c"*40), lambda d:d["binaries"].update(arm64="e"*64),
                     lambda d:d["artifacts"][1].update(architecture="amd64")):
            doc = json.loads(raw)
            edit(doc)
            self.a.docker.write_text(json.dumps(doc))
            self.a.docker_pair_sha256 = digest(self.a.docker.read_bytes())
            with self.assertRaises(ValueError):
                self.join(self.a)
        self.a.docker.write_bytes(raw)
        self.a.docker_pair_sha256 = digest(raw)
        verify = self.check["verify_candidate"]
        def switched(*args, **kwargs):
            proof = verify(*args, **kwargs)
            path = root/"happy-linux-amd64.tar"
            old = path.rename(root.parent/"old")
            path.write_bytes(old.read_bytes())
            path.chmod(0o600)
            return proof
        with patch.dict(self.check,verify_candidate=switched), self.assertRaisesRegex(ValueError,"changed before draft"):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

    def docker_source_fixture(self):
        root = self.a.output.parent/"source-reports"
        root.mkdir()
        for arch in ("amd64","arm64"):
            leg = root/("linux_"+arch)
            leg.mkdir()
            (leg/("linux-"+arch+".json")).write_bytes(arch.encode())
        def compare(directory, revision, amd, arm):
            self.assertEqual(directory, root)
            return "b"*40, dict(status="source-report-comparison-only", commit=revision,
                selectionSHA256="3"*64, reportSHA256=dict(amd64="1"*64, arm64="2"*64),
                reportedHappySHA256=dict(amd64="4"*64, arm64="5"*64), recipeIdentity="git-only",
                imageVerified=False, builderAttested=False)
        # Only the external reader is substituted here; the Git + Node fixture
        # in test-docker-source-evidence.cjs exercises the real report verifier.
        self.enterContext(patch.dict(self.check["verify_candidate"].__globals__,
                                       _source_comparison=compare))
        return ["--docker-source-reports", str(root), "--docker-source-revision", "a"*40,
                "--docker-source-amd64-sha256", "1"*64, "--docker-source-arm64-sha256", "2"*64]

    def attach_source_reports(self):
        flags = self.docker_source_fixture()
        options = argparse.ArgumentParser(allow_abbrev=False)
        self.check["docker_source_options"](options)
        options.parse_args(flags, namespace=self.a)
        return Path(flags[1])

    def test_source_comparison_cannot_hide_a_changed_native_archive(self):
        self.attach_source_reports()
        reader = self.check["source_appendix"].__globals__
        original = reader["_source_comparison"]
        archive = self.a.output.parent/"happy-native-v1-linux-arm64.tar.gz"
        seen = []
        def replace(*args):
            result = original(*args)
            seen.append(args[0])
            if len(seen) == 2:
                archive.write_bytes(b"other generation")
            return result
        with patch.dict(reader, _source_comparison=replace), self.assertRaises(ValueError):
            self.join(self.a)
        self.assertEqual(len(seen), 2)
        self.assertFalse(self.a.output.exists())

    def test_source_snapshot_holds_through_last_pair_check(self):
        root = self.attach_source_reports()
        self.docker_delivery()
        original = self.check["received_docker"]
        seen = []
        def change(*args, **kw):
            rows = original(*args, **kw)
            seen.append(args[0])
            if len(seen) == 2:
                old = root/"linux_arm64/linux-arm64.json"
                new = root/"linux_arm64/replacement"
                new.write_bytes(old.read_bytes())
                new.replace(old)
            return rows
        with patch.dict(self.check, received_docker=change), self.assertRaisesRegex(ValueError, "source reports changed"):
            self.join(self.a)
        self.assertEqual(len(seen), 2)
        self.assertFalse(self.a.output.exists())

    def test_docker_source_appendix_never_substitutes_for_received_images(self):
        root = self.docker_delivery()
        source = self.docker_source_fixture()
        pair = ["--docker-pair-sha256", self.a.docker_pair_sha256, "--docker-repository", "example/Happy"]
        inputs = [*pair]
        for label in ("version", "docker", "native_checksums", "openwrt", "fnos", "apk_root", "output",
                      "qnap_amd64", "qnap_arm64", "dsm_amd64", "dsm_arm64"):
            v = getattr(self.a, label)
            inputs.extend(["--"+label.replace("_", "-"), *map(str, v if type(v) is list else [v])])
        main = self.join.__globals__["main"]
        for bad in (source[:-2], source+source[:2], source[:-1]+["1"*64],
                    source[:-1]+["6"*64], source[:3]+["0"*40]+source[4:]):
            with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
                main(inputs+bad)
            self.assertFalse(self.a.output.exists())
        with patch("sys.stdout", new_callable=io.StringIO):
            main(inputs+source)
        doc = json.loads(self.a.output.read_bytes())
        appendix = doc["dockerSourceEvidence"]
        self.assertFalse(appendix["imageVerified"])
        self.assertFalse(appendix["builderAttested"])
        self.assertNotEqual(doc["binaries"], appendix["reportedHappySHA256"])
        verify = ["verify", "--receipt", str(self.a.output), "--receipt-sha256", digest(self.a.output.read_bytes())]
        with patch("sys.argv", verify+pair+source), patch("sys.stdout",new_callable=io.StringIO) as status:
            self.check["main"]()
        observed = json.loads(status.getvalue())
        self.assertFalse(observed["release"])
        self.assertEqual(observed["dockerSourceEvidence"], appendix)
        self.assertEqual({r["architecture"]:r["happySHA256"] for r in observed["artifacts"]
                          if r["platform"] == "docker"}, doc["binaries"])
        for bad in (pair, source, pair+source[:-1]+["0"*64]):
            with patch("sys.argv", verify+bad), patch("sys.stderr",new_callable=io.StringIO), self.assertRaises(SystemExit):
                self.check["main"]()
        (root/"happy-linux-arm64.tar").write_bytes(b"changed")
        with patch("sys.argv", verify+pair+source), patch("sys.stderr",new_callable=io.StringIO), self.assertRaises(SystemExit):
            self.check["main"]()

    def test_docker_receipt_cli_requires_exact_independent_pair_and_repository(self):
        self.docker_delivery()
        options = ["--docker-pair-sha256", self.a.docker_pair_sha256, "--docker-repository", "example/Happy"]
        inputs = [*options]
        for label in ("version", "docker", "native_checksums", "openwrt", "fnos", "apk_root", "output",
                      "qnap_amd64", "qnap_arm64", "dsm_amd64", "dsm_arm64"):
            v = getattr(self.a, label)
            inputs.extend(["--"+label.replace("_", "-"), *map(str, v if type(v) is list else [v])])
        with patch("sys.stdout", new_callable=io.StringIO):
            self.join.__globals__["main"](inputs)
        base = ["verify", "--receipt", str(self.a.output), "--receipt-sha256", digest(self.a.output.read_bytes())]
        with patch("sys.argv", base+options), patch("sys.stdout", new_callable=io.StringIO) as status:
            self.check["main"]()
        self.assertFalse(json.loads(status.getvalue())["release"])
        for flags in (options[:2], options[2:], options+options[:2], options+options[2:], options[:-1]+["example/../Happy"]):
            with patch("sys.argv", base+flags), patch("sys.stderr",new_callable=io.StringIO), self.assertRaises(SystemExit):
                self.check["main"]()

    def received_apks(self):
        self.use_received_apks = True
        base = self.a.output.parent
        directory = base/"received-apks"
        directory.mkdir(mode=0o700)
        trust = base/"apk-trust"
        trust.mkdir(mode=0o700)
        key = trust/"local.pem"
        key.write_bytes(b"approved public fixture")
        self.a.openwrt_key = [key]
        self.a.openwrt_key_sha256 = digest(key.read_bytes())
        doc = json.loads(self.a.openwrt.read_bytes())
        self.a.openwrt = directory/"openwrt-pair.json"
        self.dumps = {}
        for row, cpu in zip(doc["artifacts"], ("x86_64", "aarch64_generic")):
            name = f"happy-1.2.3-r1-{cpu}.apk"
            body = ("fixture "+cpu).encode()
            self.dumps[name] = ("info:\n  name: happy\n  version: 1.2.3-r1\n  arch: "+cpu+"\npaths:\n"
                            "  - name: usr/sbin\n    files:\n      - name: happy\n        hash: "
                            +doc["binaries"][row["architecture"]]+"\n")
            (directory/name).write_bytes(body)
            (directory/name).chmod(0o600)
            row.update(path="/absent-producer/build/"+name, sha256=digest(body),
                       key="/absent-producer/keys/original.pub", key_sha256=self.a.openwrt_key_sha256)
        self.a.openwrt.write_bytes((json.dumps(doc, separators=(",",":"))+"\n").encode())
        self.a.openwrt.chmod(0o600)
        self.a.openwrt_pair_sha256 = digest(self.a.openwrt.read_bytes())
        def inspect(path, row, wanted, root):
            self.assertEqual((path.parent, row["key"]), (directory, str(key)))
            return self.check["verify_apk_dump"](self.dumps[path.name], row["architecture"], wanted)
        ctx = patch.dict(self.check["artifact"].__globals__, apk=inspect)
        ctx.start()
        self.addCleanup(ctx.stop)
        return directory, (self.a.openwrt_pair_sha256, key, self.a.openwrt_key_sha256)

    def received_indexes(self, *, archives=False):
        # Real native pair+repository reader; replace only the two ImageBuilder
        # calls. Never generate a signature or execute a received tool.
        base = self.a.output.parent
        source = self.a.openwrt.parent
        repositories = base/"retained-25"
        repositories.mkdir()
        key = base/"index.pem"
        key.write_bytes(b"independent index key")
        opts = {"repositories":repositories, "key":key, "key-sha256":digest(key.read_bytes())}
        self.index_calls = []
        for arch, label in (("amd64","x86_64"), ("arm64","aarch64_generic")):
            host = base/("tools-"+arch)
            tool = host/"bin/apk"
            tool.parent.mkdir(parents=True)
            tool.write_bytes(("fixture only "+arch).encode())
            binary = base/("index-happy-"+arch)
            binary.write_bytes(self.products[arch])
            folder = repositories/label
            folder.mkdir()
            name = f"happy-1.2.3-r1-{label}.apk"
            (folder/name).write_bytes((source/name).read_bytes())
            index = folder/"packages.adb"
            index.write_bytes(("fixture repository "+label).encode())
            opts[arch+"-host"] = host
            opts[arch+"-apk-sha256"] = digest(tool.read_bytes())
            opts[arch+"-binary"] = binary
            opts[arch+"-sha256"] = digest(index.read_bytes())

        official = {}
        if archives:
            self.projections = []
            self.projected = {}
            opts["imagebuilder-release"] = "25.12.6"
            for arch in ("amd64", "arm64"):
                host = opts.pop(arch+"-host")
                source = base/("test-"+arch+".tar.zst")
                prefix = source.name.removesuffix(".tar.zst")+"/staging_dir/host/"
                files = {prefix+"bin/apk":(host/"bin/apk").read_bytes(), prefix+"bin/.apk.bin":arch.encode(),
                         prefix+"bin/fakeroot":b"fake", prefix+"bin/faked":b"fake", prefix+"lib/libfakeroot.so":b"lib"}
                raw = archive(files, mode="w:", modes=dict.fromkeys(files,0o755))
                source.write_bytes(raw)
                opts[arch+"-imagebuilder"] = source
                official[arch] = source.name, digest(raw)
            self.official = official

        def local(args):
            arch = args.target.removeprefix("linux-")
            if archives:
                self.assertEqual(args.imagebuilder_host, self.projected[arch])
                self.assertEqual((args.imagebuilder_host/"bin/.apk.bin").read_bytes(), arch.encode())
            else:
                self.assertEqual(args.imagebuilder_host, opts[arch+"-host"])
            self.assertEqual(args.public_key, self.a.openwrt_key[0])
            if digest(args.binary.read_bytes()) != args.sha256 or digest(args.apk.read_bytes()) != args.apk_sha256:
                raise ValueError("fixture program or APK differs")

        def retained(args, *, exact_spec):
            local(args)
            self.assertEqual(exact_spec, "${name}-${version}-${arch}.apk")
            self.assertEqual(args.index_public_key, key)
            if digest(args.index.read_bytes()) != args.index_sha256:
                raise ValueError("fixture index differs")
            self.index_calls.append(args.target)

        def load(path, *args, **kwargs):
            module = runpy.run_path(path, *args, **kwargs)
            if Path(path).name == "build-native-apks.py":
                if archives:
                    # Replace only the approved fixture hashes and zstd decoding.
                    project = module["_official_hosts"]
                    project.__globals__.update(OFFICIAL=official, _zstd_reader=io.BytesIO)
                    module["OFFICIAL"] = official
                    def record(selected, held):
                        project(selected, held)
                        for arch in official:
                            self.projected[arch] = selected[arch+"_host"]
                            self.projections.append(selected[arch+"_host"])
                    module["_official_hosts"] = record
                module["apk"].verify_local_apk = local
                module["apk"].verify_repository_apk = retained
            return module

        self.enterContext(patch.dict(self.check["verify_candidate"].__globals__,
                                     runpy=argparse.Namespace(run_path=load)))
        return [v for k, value in opts.items() for v in ("--openwrt-index-"+k, str(value))]

    def test_official_index_inputs_remain_bound_through_join_and_detached_review(self):
        _, (pin, key, public) = self.received_apks()
        approvals = ["--openwrt-pair-sha256", pin, "--openwrt-key", str(key), "--openwrt-key-sha256", public]
        indexes = self.received_indexes(archives=True)
        inputs = approvals.copy()
        for label in ("version", "docker", "native_checksums", "openwrt", "fnos", "apk_root", "output",
                      "qnap_amd64", "qnap_arm64", "dsm_amd64", "dsm_arm64"):
            v = getattr(self.a, label)
            inputs.extend(["--"+label.replace("_", "-"), *map(str, v if type(v) is list else [v])])
        main = self.join.__globals__["main"]
        for bad in (indexes[:-2], indexes+indexes[-2:], indexes+["--openwrt-index-amd64-host", str(key.parent)],
                    indexes+["--openwrt-ipk-key",str(key)]):
            with patch("sys.stderr",new_callable=io.StringIO), self.assertRaises(SystemExit):
                main(inputs+bad)
            self.assertFalse(self.a.output.exists())
        def changed(proof):
            (self.projected["amd64"]/"bin/.apk.bin").write_bytes(b"changed")
        with patch("sys.stderr",new_callable=io.StringIO), self.assertRaises(SystemExit):
            main(inputs+indexes,before_publish=changed)
        self.assertFalse(self.a.output.exists())
        self.assertEqual(self.index_calls, ["linux-amd64", "linux-arm64"])
        with patch("sys.stdout",new_callable=io.StringIO):
            main(inputs+indexes)
        raw = self.a.output.read_bytes()
        record = json.loads(raw)["openwrtAPKIndexSHA256"]
        for arch, (name, pin) in self.official.items():
            self.assertEqual(record[arch+"-imagebuilder"], pin)
            self.assertNotIn(name.encode(), raw)
        verify = ["verify", "--receipt", str(self.a.output), "--receipt-sha256", digest(raw),
                  "--apk-root", str(self.a.apk_root), *approvals]
        with patch("sys.argv", verify+indexes), patch("sys.stdout",new_callable=io.StringIO) as out:
            self.check["main"]()
        self.assertFalse(json.loads(out.getvalue())["release"])
        self.assertEqual(self.index_calls, ["linux-amd64", "linux-arm64"]*3)
        self.assertEqual(len(self.projections), 6)
        self.assertTrue(all(not p.exists() for p in self.projections))
        for p in self.projections:
            self.assertNotIn(str(p).encode(), raw)
        # A matching launcher alone cannot substitute for the chosen distribution.
        manual = indexes[:indexes.index("--openwrt-index-imagebuilder-release")]
        for arch in ("amd64","arm64"):
            manual += ["--openwrt-index-"+arch+"-host", str(self.a.output.parent/("tools-"+arch))]
        Path(indexes[-1]).write_bytes(b"different")
        for choice in (manual,indexes):
            with patch("sys.argv",verify+choice), patch("sys.stderr",new_callable=io.StringIO), self.assertRaises(SystemExit):
                self.check["main"]()

    def test_received_indexes_cli_join_and_independent_verification(self):
        _, (pin, key, public) = self.received_apks()
        approvals = ["--openwrt-pair-sha256", pin, "--openwrt-key", str(key), "--openwrt-key-sha256", public]
        indexes = self.received_indexes()
        inputs = [*approvals]
        for label in ("version", "docker", "native_checksums", "openwrt", "fnos", "apk_root", "output",
                      "qnap_amd64", "qnap_arm64", "dsm_amd64", "dsm_arm64"):
            v = getattr(self.a, label)
            inputs.extend(["--"+label.replace("_", "-"), *map(str, v if type(v) is list else [v])])
        main = self.join.__globals__["main"]
        for bad in (indexes[:-2], indexes + indexes[:2], indexes+["--openwrt-ipk-key", str(key)],
                    indexes[:-1]+["d"*64]):
            with patch("sys.stderr",new_callable=io.StringIO), self.assertRaises(SystemExit):
                main(inputs+bad)
            self.assertFalse(self.a.output.exists())
        self.index_calls.clear()
        with patch("sys.stdout", new_callable=io.StringIO):
            main(inputs+indexes)
        self.assertEqual(self.index_calls, ["linux-amd64", "linux-arm64"])
        doc = json.loads(self.a.output.read_bytes())
        pins = doc["openwrtAPKIndexSHA256"]
        self.assertEqual(pins, {k:indexes[indexes.index("--openwrt-index-"+k+"-sha256")+1]
                                for k in ("amd64", "arm64", "key")})
        verify = ["verify", "--receipt", str(self.a.output), "--receipt-sha256", digest(self.a.output.read_bytes()),
                  "--apk-root", str(self.a.apk_root), *approvals]
        with patch("sys.argv", verify+indexes), patch("sys.stdout", new_callable=io.StringIO) as status:
            self.check["main"]()
        proof = json.loads(status.getvalue())
        self.assertFalse(proof["release"])
        self.assertEqual({r["architecture"]:r["indexSHA256"] for r in proof["artifacts"]
                          if r["platform"] == "openwrt"}, {a:pins[a] for a in ("amd64", "arm64")})
        self.assertEqual(self.index_calls, ["linux-amd64", "linux-arm64"]*2)
        for bad in ([], indexes[:-1]+["e"*64]):
            with patch("sys.argv",verify+bad), patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
                self.check["main"]()
        (Path(indexes[1])/"aarch64_generic/packages.adb").write_bytes(b"changed")
        with patch("sys.argv",verify+indexes), patch("sys.stderr",new_callable=io.StringIO), self.assertRaises(SystemExit):
            self.check["main"]()

    def test_relocated_apks_join_and_detached_require_the_same_independent_pins(self):
        directory, trust = self.received_apks()
        self.received_pair()
        original = Path.resolve
        def local_only(path, *args, **kwargs):
            self.assertNotIn("absent-producer", path.parts)
            return original(path, *args, **kwargs)
        with patch.object(Path, "resolve", local_only):
            self.join(self.a)
        raw = self.a.output.read_bytes()
        self.assertNotIn(b"absent-producer", raw)
        cohort = json.loads(raw)
        self.assertEqual(cohort["openwrtHandoffSHA256"], trust[0])
        rows = [r for r in cohort["artifacts"] if r["platform"] == "openwrt"]
        self.assertEqual({Path(r["path"]) for r in rows}, set(directory.glob("*.apk")))
        verify = self.check["verify_candidate"]
        for wrong in (None, ("c"*64, *trust[1:]), (*trust[:2], "c"*64)):
            with self.assertRaises(ValueError):
                verify(cohort, None, openwrt=wrong, qnap_pin=self.a.qnap_pair_sha256)
        self.assertEqual(len(verify(cohort, None, openwrt=trust, qnap_pin=self.a.qnap_pair_sha256)), 11)
        rows[1]["key"] = rows[0]["path"]
        with self.assertRaises(ValueError):
            verify(cohort, None, openwrt=trust, qnap_pin=self.a.qnap_pair_sha256)

    def test_received_apk_cli_uses_both_local_key_and_receipt_pins(self):
        _, (pin, key, public) = self.received_apks()
        options = ["--openwrt-pair-sha256", pin, "--openwrt-key", str(key), "--openwrt-key-sha256", public]
        inputs = [*options]
        for label in ("version", "docker", "native_checksums", "openwrt", "fnos", "apk_root", "output",
                      "qnap_amd64", "qnap_arm64", "dsm_amd64", "dsm_arm64"):
            v = getattr(self.a, label)
            inputs.extend(["--"+label.replace("_", "-"), *map(str, v if type(v) is list else [v])])
        with patch("sys.stdout", new_callable=io.StringIO):
            self.join.__globals__["main"](inputs)
        verify = ["verify", "--receipt", str(self.a.output), "--receipt-sha256", digest(self.a.output.read_bytes()),
                  "--apk-root", str(self.a.apk_root), *options]
        with patch("sys.argv", verify), patch("sys.stdout", new_callable=io.StringIO) as status:
            self.check["main"]()
        self.assertFalse(json.loads(status.getvalue())["release"])
        for extra in (["--openwrt-key",str(key)], ["--openwrt-pair-sha256",pin], ["--openwrt-key-sha256", public]):
            with patch("sys.argv", verify+extra), patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
                self.check["main"]()

    def test_relocated_apks_refuse_mixed_versions_and_changed_inputs(self):
        directory, trust = self.received_apks()
        for name in self.dumps:
            self.dumps[name] = self.dumps[name].replace("1.2.3-r1", "1.2.3-r2")
        with self.assertRaises(ValueError):
            self.join(self.a)
        for name in self.dumps:
            self.dumps[name] = self.dumps[name].replace("1.2.3-r2", "1.2.3-r1")
        extra = directory/"extra"
        extra.touch()
        with self.assertRaises(ValueError):
            self.join(self.a)
        extra.unlink()
        for path in (self.a.openwrt, trust[1], *directory.glob("*.apk")):
            before = path.read_bytes()
            path.write_bytes(before+b"changed")
            with self.subTest(filename=path.name), self.assertRaises(ValueError):
                self.join(self.a)
            path.write_bytes(before)
        self.assertFalse(self.a.output.exists())

    def test_relocated_apks_require_all_independent_inputs_and_preserve_snapshot(self):
        directory, trust = self.received_apks()
        for name in ("openwrt_pair_sha256", "openwrt_key", "openwrt_key_sha256"):
            before = getattr(self.a, name)
            setattr(self.a, name, None)
            with self.assertRaises(ValueError):
                self.join(self.a)
            setattr(self.a, name, before)
        verify = self.check["verify_candidate"]
        def change(*args, **kw):
            proof = verify(*args, **kw)
            path = next(directory.glob("*.apk"))
            saved = path.rename(self.a.output.parent/"old")
            path.write_bytes(saved.read_bytes())
            path.chmod(0o600)
            return proof
        with patch.dict(self.check, verify_candidate=change), self.assertRaisesRegex(ValueError, "changed before draft"):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

    def test_join_and_no_replace(self):
        self.join(self.a)
        data = self.a.output.read_bytes()
        self.assertEqual(len(self.seen),11)
        result = json.loads(data)
        self.assertEqual(len(result["artifacts"]),11)
        for r in result["artifacts"]:
            if r["platform"] == "qnap":
                self.assertEqual(r["qdkFormat"],"native-fresh-singles-v1")
        with self.assertRaises(FileExistsError):
            self.join(self.a)
        self.assertEqual(data,self.a.output.read_bytes())

    def test_repackaged_linux_requires_both_distinct_programs_and_their_manifest_records(self):
        path = self.a.output.parent/"happy-native-v1-linux-amd64.tar.gz"
        with tarfile.open(path) as tar:
            files = {m.name:tar.extractfile(m).read() for m in tar}
        original = json.loads(files["manifest.json"])
        for case in ("missing", "renamed", "wrong-arch", "duplicate-pin", "alias", "wrong-size", "wrong-mode"):
            with self.subTest(case=case):
                parts = dict(files)
                doc = json.loads(files["manifest.json"])
                if case == "missing":
                    del parts["happy-native"]
                elif case in ("renamed", "wrong-arch"):
                    data = files["happy"] if case=="renamed" else files["happy-native"].replace(b"\x3e\x00", b"\xb7\x00")
                    parts["happy-native"] = data
                    doc["files"][1].update(size=len(data),sha256=digest(data))
                elif case == "alias":
                    parts["./happy-native"] = parts["happy-native"]
                elif case == "duplicate-pin":
                    doc["files"].append(doc["files"][1])
                elif case == "wrong-size":
                    doc["files"][1]["size"] += 1
                else:
                    doc["files"][1]["mode"] = 0o644
                parts["manifest.json"] = json.dumps(doc).encode()
                raw = archive(parts)
                path.write_bytes(raw)
                receipt = dict(platform="linux", architecture="amd64", path=str(path), sha256=digest(raw))
                with self.assertRaises(ValueError):
                    self.check["artifact"](receipt, "a"*40,"b"*40, original["files"][0]["sha256"],None)

    def test_linux_inventory_rejects_repackaged_foreign_release_identity(self):
        path = self.a.output.parent/"happy-native-v1-linux-arm64.tar.gz"
        with tarfile.open(path) as tar:
            files = {m.name:tar.extractfile(m).read() for m in tar}
        inventory = digest((self.evidence/"arm64-inventory.json").read_bytes())
        for field, value in (("releaseId", "candidate-"+"c"*40), ("releaseSequence", 2),
                             ("releaseSequence", True), ("format", "happy-native-linux-v2"),
                             ("adapterABI", 2), ("adapterABI", True), ("releaseId", None)):
            with self.subTest(field=field, value=value):
                manifest = json.loads(files["manifest.json"])
                if value is None:
                    del manifest[field]
                else:
                    manifest[field] = value
                raw = archive({**files, "manifest.json":json.dumps(manifest).encode()})
                path.write_bytes(raw)
                row = dict(platform="linux", architecture="arm64", path=str(path),
                           sha256=digest(raw), nativeInventorySHA256=inventory)
                with self.assertRaisesRegex(ValueError, "native candidate release identity"):
                    self.check["artifact"](row, "a"*40, "b"*40, manifest["files"][0]["sha256"], None)

    def test_linux_payload_must_match_reviewed_inventory_before_draft(self):
        path = self.a.output.parent/"happy-native-v1-linux-arm64.tar.gz"
        sums = self.a.native_checksums.read_text()
        old = digest(path.read_bytes())
        with tarfile.open(path) as tar:
            files = {m.name:tar.extractfile(m).read() for m in tar}
        for case in ("previous unit", "previous guide", "relisted", "missing", "unlisted", "mode", "member-mode"):
            with self.subTest(case=case):
                self.a.output = path.parent / ("draft-" + case)
                parts = dict(files)
                manifest = json.loads(files["manifest.json"])
                name = "docs/rollback.md" if case == "previous guide" else "happy.service.in"
                item = next(f for f in manifest["files"] if f["path"] == name)
                if case == "missing":
                    del parts[name]
                    manifest["files"].remove(item)
                elif case == "unlisted":
                    parts["other.txt"] = b"extra"
                    manifest["files"].append(dict(path="other.txt", mode=0o644, size=5, sha256=digest(b"extra")))
                elif case == "mode":
                    item["mode"] = 0o600
                elif case != "member-mode":
                    parts[name] = files[name].replace(b"current", b"earlier")
                    if case == "relisted":
                        item["sha256"] = digest(parts[name])
                parts["manifest.json"] = json.dumps(manifest).encode()
                raw = archive(parts, modes={name:0o600} if case == "member-mode" else None)
                path.write_bytes(raw)
                self.a.native_checksums.write_text(sums.replace(old, digest(raw)))
                with self.assertRaisesRegex(ValueError, "native payload"):
                    self.join(self.a)
                self.assertFalse(self.a.output.exists())

    def test_architecture_specific_records_cannot_change_the_shared_linux_unit(self):
        path = self.a.output.parent/"happy-native-v1-linux-arm64.tar.gz"
        with tarfile.open(path) as tar:
            parts = {m.name:tar.extractfile(m).read() for m in tar}
        inventory = self.evidence/"arm64-inventory.json"
        data = json.loads(inventory.read_bytes())
        doc = json.loads(parts["manifest.json"])
        name = "happy.service.in"
        parts[name] = b"earlier unit\n"
        for records in (data["payloadFiles"], doc["files"]):
            member = next(r for r in records if r["path"] == name)
            member.update(sha256=digest(parts[name]), size=len(parts[name]))
        inventory.write_text(json.dumps(data))
        parts["manifest.json"] = json.dumps(doc).encode()
        old = digest(path.read_bytes())
        path.write_bytes(archive(parts))
        sums = self.a.native_checksums
        sums.write_text(sums.read_text().replace(old, digest(path.read_bytes())))
        with self.assertRaisesRegex(ValueError, "Linux native pair differs"):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

    def test_reverify_requires_one_source_epoch_across_both_native_inventories(self):
        self.join(self.a)
        cohort = json.loads(self.a.output.read_bytes())
        proof = self.check["verify_candidate"](cohort, self.a.apk_root)
        linux = [p for p in proof if p["platform"] == "linux"]
        self.assertEqual(len(linux), 2)
        for row in linux:
            self.assertEqual(set(row), {"platform", "architecture", "artifactSHA256", "happySHA256",
                                        "helperSHA256", "nativeInventorySHA256"})
        path = self.evidence/"amd64-inventory.json"
        inv = json.loads(path.read_bytes())
        inv["sourceDateEpoch"] += 1
        for kind in ("product", "helper"):
            record = self.evidence/f"amd64-{kind}.json"
            obj = json.loads(record.read_bytes())
            obj["sourceDateEpoch"] = inv["sourceDateEpoch"]
            record.write_text(json.dumps(obj))
            inv[kind]["verificationSHA256"] = digest(record.read_bytes())
        path.write_text(json.dumps(inv))
        row = next(r for r in cohort["artifacts"] if r["platform"] == "linux" and r["architecture"] == "amd64")
        row["nativeInventorySHA256"] = digest(path.read_bytes())
        with self.assertRaisesRegex(ValueError, "Linux native pair differs"):
            self.check["verify_candidate"](cohort, self.a.apk_root)
        self.a.output = self.a.output.with_name("mixed-epoch-draft")
        with self.assertRaisesRegex(ValueError, "Linux native pair differs"):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

    def test_one_compiler_for_both_inventory_backed_linux_archives(self):
        self.join(self.a)
        cohort = json.loads(self.a.output.read_bytes())
        self.check["verify_candidate"](cohort, self.a.apk_root)
        row = next(r for r in cohort["artifacts"] if r["platform"] == "linux" and r["architecture"] == "arm64")
        path = Path(row["path"])
        with tarfile.open(path) as tar:
            parts = {m.name: tar.extractfile(m).read() for m in tar}
        doc = json.loads(parts["manifest.json"])
        inventory = self.evidence/"arm64-inventory.json"
        inv = json.loads(inventory.read_bytes())
        # The second producer is internally consistent. Keep the actual
        # fixture binaries and rebuild every affected pin, including both
        # role records and the detached candidate's outer checksums.
        doc["goVersion"] = "go1.27.3"
        for kind in ("product", "helper"):
            record = self.evidence/f"arm64-{kind}.json"
            obj = json.loads(record.read_bytes())
            obj["goVersion"] = inv[kind]["goVersion"] = doc["goVersion"]
            record.write_text(json.dumps(obj))
            inv[kind]["verificationSHA256"] = digest(record.read_bytes())
        inventory.write_text(json.dumps(inv))
        row["nativeInventorySHA256"] = digest(inventory.read_bytes())
        parts["manifest.json"] = json.dumps(doc).encode()
        path.write_bytes(archive(parts))
        sums = self.a.native_checksums
        old = row["sha256"]
        row["sha256"] = digest(path.read_bytes())
        sums.write_text(sums.read_text().replace(old, row["sha256"]))
        self.a.output = self.a.output.with_name("mixed-compiler-draft")
        with self.subTest(step="verify"), self.assertRaisesRegex(ValueError, "Linux native pair differs"):
            self.check["verify_candidate"](cohort, self.a.apk_root)
        with self.subTest(step="join"):
            with self.assertRaisesRegex(ValueError, "Linux native pair differs"):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())

    def test_tagged_owner_cannot_join_ordinary_native_inventory(self):
        evidence = self.evidence/"arm64-product.json"
        inv = self.evidence/"arm64-inventory.json"
        record, inventory = json.loads(evidence.read_bytes()), json.loads(inv.read_bytes())
        record["buildSettings"]["-tags"] = "happy_managed_stcp_owner"
        evidence.write_text(json.dumps(record))
        inventory["product"]["verificationSHA256"] = digest(evidence.read_bytes())
        inv.write_text(json.dumps(inventory))
        with self.assertRaisesRegex(ValueError, "build tags"):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

    def test_no_join_with_stale_helper_even_when_inventory_is_rehashed(self):
        evidence = self.evidence/"arm64-helper.json"
        inv = self.evidence/"arm64-inventory.json"
        record, inventory = json.loads(evidence.read_bytes()), json.loads(inv.read_bytes())
        record["buildSettings"]["vcs.revision"] = "f"*40
        evidence.write_text(json.dumps(record))
        inventory["helper"]["verificationSHA256"] = digest(evidence.read_bytes())
        inv.write_text(json.dumps(inventory))
        with self.assertRaises(ValueError):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

    def test_reverify_binds_the_exact_inventory_and_build_records(self):
        self.join(self.a)
        cohort = json.loads(self.a.output.read_bytes())
        for file in ("amd64-inventory.json", "arm64-helper.json", "amd64-product.json"):
            path = self.evidence/file
            raw = path.read_bytes()
            path.write_bytes(raw+b" ")
            with self.subTest(file=file), self.assertRaisesRegex(ValueError, "native build evidence differs"):
                self.check["verify_candidate"](cohort, self.a.apk_root)
            path.write_bytes(raw)

    def test_two_single_qpkg_receipts_require_same_controls_and_service(self):
        self.real_singles = True
        def install(arch, mismatch=None):
            package, receipt = getattr(self.a, "qnap_"+arch)
            raw = single_qpkg(arch, self.products[arch], changed=mismatch)
            package.write_bytes(raw)
            result = json.loads(receipt.read_bytes())
            result["sha256"] = digest(raw)
            receipt.write_text(json.dumps(result))

        install("amd64")
        for changed in ("minimum", "package_routines", "qinstall.sh", "./Happy.sh",
                        "./share/happy/THIRD_PARTY_NOTICES.md", "missing"):
            install("arm64", changed)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())
        install("amd64", "missing")  # missing controls on both sides are not equivalent
        with self.assertRaises(ValueError):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())
        install("amd64")
        install("arm64")
        self.join(self.a)
        draft = json.loads(self.a.output.read_bytes())
        rows = [r for r in draft["artifacts"] if r["platform"] == "qnap"]
        self.assertEqual([r["qdkFormat"] for r in rows], ["native-fresh-singles-v1"]*2)
        self.check["verify_candidate"](draft, None)
        for kind in ("native-fresh-v1", "native-fresh-pair-v1"):
            rows[0]["qdkFormat"] = kind
            with self.assertRaises(ValueError):
                self.check["verify_candidate"](draft, None)
        for row in rows:
            row["qdkFormat"] = "native-fresh-v1"
        self.check["verify_candidate"](draft, None)  # previously retained independent profile

    def received_pair(self, *, changed=None, version="1.0"):
        root = self.a.output.parent / "received"
        root.mkdir(mode=0o700, exist_ok=True)
        self.a.qnap_pair = root / "qnap-pair.json"
        self.a.qnap_amd64 = self.a.qnap_arm64 = None
        doc = json.loads(self.a.docker.read_bytes())
        for row in doc["artifacts"]:
            arch = row["architecture"]
            target = {"amd64": "x86_64", "arm64": "arm_64"}[arch]
            name = f"Happy_{version}_{target}.qpkg"
            raw = single_qpkg(arch, self.products[arch], changed=changed if arch == "arm64" else None)
            (root/name).write_bytes(raw)
            row.update(platform="qnap", qdkFormat="native-fresh-pair-v1", sha256=digest(raw),
                       path="/absent-producer/approved/"+name)
        self.a.qnap_pair.write_text(json.dumps(doc))
        self.a.qnap_pair_sha256 = digest(self.a.qnap_pair.read_bytes())
        return root

    def test_received_qnap_rebases_only_pinned_pair_and_rechecks_detached(self):
        directory = self.received_pair()
        pin = self.a.qnap_pair_sha256
        for wrong in (None, "0"*64):
            self.a.qnap_pair_sha256 = wrong
            with self.assertRaises(ValueError):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())
        self.a.qnap_pair_sha256 = pin
        original = Path.resolve
        def local_only(path, *args, **kwargs):
            self.assertNotIn("absent-producer", path.parts)
            return original(path, *args, **kwargs)
        with patch.object(Path, "resolve", local_only):
            self.join(self.a)
        raw = self.a.output.read_bytes()
        self.assertNotIn(b"absent-producer", raw)
        c = json.loads(raw)
        self.assertEqual(c["qnapHandoffSHA256"], pin)
        qrows = [r for r in c["artifacts"] if r["platform"] == "qnap"]
        self.assertEqual({Path(r["path"]) for r in qrows}, set(directory.glob("*.qpkg")))
        verify = self.check["verify_candidate"]
        verify(c, None, qnap_pin=pin)
        for options in ({}, {"qnap_pin": "f"*64}, {"qnap_pin": pin, "fnos_pin": pin}):
            with self.assertRaises(ValueError):
                verify(c, None, **options)
        old = qrows[0]["path"]
        qrows[0]["path"] = qrows[1]["path"]
        with self.assertRaises(ValueError):
            verify(c, None, qnap_pin=pin)
        qrows[0]["path"] = old
        for outsider in ("other", "old.qpkg"):
            extra = directory / outsider
            extra.write_bytes(b"extra")
            with self.assertRaises(ValueError):
                verify(c, None, qnap_pin=pin)
            extra.unlink()
        Path(old).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            verify(c, None, qnap_pin=pin)

    def test_received_qnap_rechecks_snapshot_and_independent_fnos_pin(self):
        directory = self.received_pair()
        self.a.output = directory.parent / "drafts" / "candidate"
        self.a.output.parent.mkdir(mode=0o700)
        self.a.fnos_receipt_sha256 = "a"*64
        fnos_row = json.loads(self.a.fnos.read_bytes())["artifacts"][0]
        check = self.check["verify_candidate"]
        # Other platform's held reader is tested independently. Exercise dispatch
        # and ensure neither pin can stand in for the other.
        with patch.dict(self.check, received_fnos=lambda *args: (fnos_row, lambda: None)), \
                patch.dict(check.__globals__, received_fnos=lambda *args: fnos_row):
            original = self.check["verify_candidate"]
            def replaced_after_check(*args, **kwargs):
                proof = original(*args, **kwargs)
                old = next(directory.glob("*.qpkg"))
                copy = directory.parent / "staged"
                copy.write_bytes(old.read_bytes())
                copy.replace(old)
                return proof
            with patch.dict(self.check, verify_candidate=replaced_after_check), self.assertRaisesRegex(ValueError, "changed before draft"):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())
            self.join(self.a)
            c = json.loads(self.a.output.read_bytes())
            pins = dict(fnos_pin=self.a.fnos_receipt_sha256, qnap_pin=self.a.qnap_pair_sha256)
            self.assertEqual(len(check(c, None, **pins)), len(c["artifacts"]))
            for key in pins:
                with self.assertRaises(ValueError):
                    check(c, None, **dict(pins, **{key:None}))
                with self.assertRaises(ValueError):
                    check(c, None, **dict(pins, **{key:"9"*64}))

    def test_received_pair_requires_exact_architecture_controls_and_release(self):
        for changed in ("minimum", "package_routines", "qinstall.sh", "./Happy.sh"):
            self.received_pair(changed=changed)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.join(self.a)
        root = self.received_pair()
        original = json.loads(self.a.qnap_pair.read_bytes())
        for key in ("tree", "source", "binary", "directory", "cross", "wrong_arch", "link"):
            doc = json.loads(json.dumps(original))
            row, other = doc["artifacts"]
            path = root/Path(row["path"]).name
            if key in ("tree", "source"):
                doc[key] = "d"*40
            elif key == "binary":
                doc["binaries"]["amd64"] = "f"*64
            elif key == "directory":
                row["path"] = row["path"].replace("approved", "new")
            elif key == "cross":
                row["path"] = other["path"]
            elif key == "wrong_arch":
                path.write_bytes((root/Path(other["path"]).name).read_bytes())
                row["sha256"] = other["sha256"]
            else:
                old = root.parent/"saved"
                path.rename(old)
                path.symlink_to(old)
            self.a.qnap_pair.write_text(json.dumps(doc))
            self.a.qnap_pair_sha256 = digest(self.a.qnap_pair.read_bytes())
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())
            if key == "link":
                path.unlink()
            self.received_pair()
        for path in root.glob("*.qpkg"):
            path.unlink()
        self.received_pair(version="1.1")
        with self.assertRaises(ValueError):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

    def test_pair_or_two_single_qpkgs_not_both(self):
        root = self.a.output.parent
        self.a.qnap_pair = root/"qnap-pair.json"
        doc = json.loads(self.a.docker.read_bytes())
        for row in doc["artifacts"]:
            row.update(platform="qnap", qdkFormat="native-fresh-pair-v1",
                       path=str(root/(row["architecture"]+".qpkg")))
        self.a.qnap_pair.write_text(json.dumps(doc))
        with self.assertRaises(ValueError):
            self.join(self.a)
        self.a.qnap_amd64 = self.a.qnap_arm64 = None
        rows = doc["artifacts"]
        for change in (dict(tree="d"*40), dict(binaries={}), dict(artifacts=rows[:1]*2),
                       dict(artifacts=[rows[0],dict(rows[1],qdkFormat="held-shell-v1")]),
                       dict(artifacts=[dict(r,qdkFormat="native-fresh-v1") for r in rows]),
                       dict(signed=True)):
            self.a.qnap_pair.write_text(json.dumps(dict(doc,**change)))
            with self.assertRaises(ValueError):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())
        self.a.qnap_pair.write_text(json.dumps(doc))
        self.join(self.a)
        cohort = json.loads(self.a.output.read_bytes())
        self.assertEqual([r for r in cohort["artifacts"] if r["platform"] == "qnap"],rows)

    def test_mixed_native_qpkg_versions_never_publish_a_draft(self):
        self.qpkg_versions["arm64"] = "1.1"
        with self.assertRaisesRegex(ValueError, "QPKG pair"):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

    def test_independent_verifier_reads_spk_identity_without_join(self):
        self.join(self.a)
        cohort = json.loads(self.a.output.read_bytes())
        verify = self.check["verify_candidate"]
        arm = next(r for r in cohort["artifacts"] if (r["platform"], r["architecture"]) == ("dsm", "arm64"))
        path = Path(arm["path"])
        with tarfile.open(path, "r:") as spk:
            payload = spk.extractfile("package.tgz").read()
            info = spk.extractfile("INFO").read()
        for label, changed in (("version", info.replace(b"1.2-7", b"1.2-8")),
                               ("target", info.replace(b"rtd1619b", b"x86_64")),
                               ("package", info.replace(b'package="Happy"', b'package="Other"')),
                               ("missing", None)):
            with self.subTest(label=label):
                members = {"package.tgz":payload}
                if changed is not None:
                    members["INFO"] = changed
                raw = archive(members, mode="w:")
                path.write_bytes(raw)
                arm["sha256"] = digest(raw)
                with self.assertRaisesRegex(ValueError, "DSM|INFO"):
                    verify(cohort, None)
        cohort["artifacts"].remove(arm)
        proof = verify(cohort, None)
        self.assertEqual([set(item) for item in proof if item["platform"] == "dsm"],
                         [{"platform","architecture","artifactSHA256","happySHA256"}])

    def test_spk_info_must_agree_even_with_exact_elf_and_new_outer_digest(self):
        package, receipt = self.a.dsm_arm64
        original = package.read_bytes()
        for old, new in ((b"1.2-7",b"1.2-8"), (b'arch="rtd1619b"', b'arch="x86_64"  ')):
            raw = original.replace(old,new)
            self.assertNotEqual(raw,original)
            package.write_bytes(raw)
            receipt.write_text(json.dumps(dict(json.loads(receipt.read_bytes()),sha256=digest(raw))))
            with self.assertRaises(ValueError):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())

    def test_missing_optional_arm_and_mixed_inputs(self):
        self.a.dsm_arm64 = None
        for path, change in ((self.a.openwrt, {"tree":"c"*40}), (self.a.fnos, {"source":"c"*40}),
                             (self.a.openwrt, {"binaries":{}}), (self.a.docker, {"artifacts":[]}),
                             (self.a.qnap_arm64[1], {"qdkArch":"x86_64"}),
                             (self.a.dsm_amd64[1], {"sha256":"f"*64})):
            original = path.read_bytes()
            path.write_text(json.dumps(dict(json.loads(original),**change)))
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())
            path.write_bytes(original)
        self.join(self.a)
        self.assertEqual(len(json.loads(self.a.output.read_bytes())["artifacts"]),10)



class ReceivedDSM(unittest.TestCase):
    """Assemble real generated unsigned sibling SPKs. Never execute the fixture ELF."""
    def setUp(self):
        here = Path(__file__).resolve().parents[1]/"packaging/native/synology"
        f = runpy.run_path(str(here/"tests/test_build_spk.py"))["BuildSPK"]()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.fixture = Join()
        self.fixture.native_products = {}
        for arch, machine in (("amd64",62), ("arm64",183)):
            f.payload(machine)
            self.fixture.native_products[arch] = f.program
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.a, self.join, self.check = self.fixture.a, self.fixture.join, self.fixture.check
        root = self.a.output.parent/"received-dsm"
        root.mkdir(mode=0o700)
        self.a.dsm_pair = root/"dsm-pair.json"
        self.a.dsm_amd64 = self.a.dsm_arm64 = None
        self.doc = json.loads(self.a.docker.read_bytes())
        stage = runpy.run_path(str(here/"prepare-stage.py"))
        spk = stage["SPK"]
        for row, target in zip(self.doc["artifacts"], ("geminilake", "rtd1619b")):
            arch = row["architecture"]
            exe = f.base/arch
            exe.write_bytes(self.fixture.native_products[arch])
            exe.chmod(0o755)
            out = f.base/target
            record = stage["prepare"](argparse.Namespace(binary=exe, binary_sha256=digest(exe.read_bytes()),
                version="1.2-7",minimum_dsm="7.2-72806",dsm_arch=target,icons=f.stage,
                revision=self.doc["source"],tree=self.doc["tree"],output=out))
            path = root/f"Happy-1.2-7-{target}.spk"
            pin = spk.assemble(path, spk.read_stage(out/"stage", record))
            row.update(platform="dsm", sha256=pin, path="/absent-producer/synology/"+path.name)
        self.pin()

    def pin(self):
        self.a.dsm_pair.write_text(json.dumps(self.doc))
        self.a.dsm_pair.chmod(0o600)
        self.a.dsm_pair_sha256 = digest(self.a.dsm_pair.read_bytes())

    def test_received_dsm_rechecks_both_local_archives_without_original_host(self):
        pin = self.a.dsm_pair_sha256
        resolve, stat = Path.resolve, Path.stat
        def guard(method):
            def local(path, *args, **kwargs):
                self.assertNotIn("absent-producer", path.parts)
                return method(path, *args, **kwargs)
            return local
        with patch.object(Path, "resolve", guard(resolve)), patch.object(Path, "stat", guard(stat)):
            self.join(self.a)
            raw = self.a.output.read_bytes()
            self.assertNotIn(b"absent-producer", raw)
            c = json.loads(raw)
            self.assertEqual(c["dsmHandoffSHA256"], pin)
            verify = self.check["verify_candidate"]
            proof = verify(c, None, dsm_pin=pin)
        self.assertEqual({p["architecture"] for p in proof if p["platform"] == "dsm"}, {"amd64","arm64"})
        for options in ({}, {"dsm_pin":"f"*64}):
            with self.assertRaises(ValueError):
                verify(c, None, **options)
        row = next(r for r in c["artifacts"] if r["platform"] == "dsm")
        path = Path(row["path"])
        row["path"] = "/not/the/pair/"+path.name
        with self.assertRaises((OSError, ValueError)):
            verify(c, None, dsm_pin=pin)
        row["path"] = str(path)
        path.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            verify(c, None, dsm_pin=pin)

    def test_received_dsm_requires_two_correctly_named_and_bound_packages(self):
        def refuse():
            with self.assertRaises((OSError, ValueError)):
                self.join(self.a)
            self.assertFalse(self.a.output.exists())
        self.a.dsm_pair_sha256 = "0"*64
        refuse()
        self.pin()
        extra = self.a.dsm_pair.parent/"extra"
        extra.write_bytes(b"extra")
        refuse()
        extra.unlink()
        row = self.doc["artifacts"][1]
        old = Path(row["path"])
        local = self.a.dsm_pair.parent/old.name
        for name in ("Happy-1.2-8-rtd1619b.spk","Happy-1.2-7-x86_64.spk"):
            moved = local.rename(local.with_name(name))
            row["path"] = str(old.with_name(name))
            self.pin()
            refuse()
            moved.rename(local)
        row["path"] = str(old)
        row["sha256"] = "a"*64
        self.pin()
        refuse()

    def test_received_dsm_keeps_independent_qnap_and_fnos_approvals(self):
        self.fixture.received_pair()
        received = self.a.output.parent/"received-fnos"
        received.mkdir(mode=0o700)
        self.a.fnos = self.a.fnos.rename(received/"fnos.json")
        doc = json.loads(self.a.fnos.read_bytes())
        fnos = doc["artifacts"][0]
        fnos["path"] = str(received/Path(fnos["path"]).name)
        self.a.fnos.write_text(json.dumps(doc))
        self.a.fnos.chmod(0o600)
        self.a.fnos_receipt_sha256 = digest(self.a.fnos.read_bytes())
        with self.assertRaisesRegex(ValueError, "outside the received fnOS trio"):
            self.join(argparse.Namespace(**dict(vars(self.a), output=received/"draft")))
        self.assertFalse((received/"draft").exists())
        verify = self.check["verify_candidate"]
        with patch.dict(self.check, received_fnos=lambda *args: (fnos, lambda: None)), \
                patch.dict(verify.__globals__, received_fnos=lambda *args: fnos):
            self.join(self.a)
            c = json.loads(self.a.output.read_bytes())
            pins = dict(dsm_pin=self.a.dsm_pair_sha256, qnap_pin=self.a.qnap_pair_sha256,
                        fnos_pin=self.a.fnos_receipt_sha256)
            verify(c, None, **pins)
            for missing in pins:
                with self.assertRaises(ValueError):
                    verify(c, None, **{k:v for k,v in pins.items() if k != missing})

    def test_received_dsm_does_not_publish_after_same_bytes_replaced(self):
        original = self.check["verify_candidate"]
        def replace(*args, **kwargs):
            proof = original(*args, **kwargs)
            spk = next(self.a.dsm_pair.parent.glob("*.spk"))
            copy = self.a.output.parent/"replacement"
            copy.write_bytes(spk.read_bytes())
            copy.chmod(0o600)
            copy.replace(spk)
            return proof
        with patch.dict(self.check, verify_candidate=replace), self.assertRaisesRegex(ValueError, "changed before draft"):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())


class FromLinuxBuild(unittest.TestCase):
    """Real command line, records and Linux/SPK archives. Synthetic Git and Go metadata."""

    def setUp(self):
        fixture = Join()
        fixture.native_products = getattr(self, "native_products", None) or {
            a: b"\x7fELF\x02\x01"+bytes(12)+m.to_bytes(2, "little")+bytes(44)
            for a,m in (("amd64",62),("arm64",183))}
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.a = fixture.a
        self.join = fixture.join
        self.tool = self.join.__globals__
        native = self.tool["native"]
        self.root = self.a.output.parent/"checkout"
        packages = self.root/"bin/packages"
        packages.mkdir(parents=True)
        self.sums = packages/"SHA256SUMS.linux"
        self.a.native_checksums.rename(self.sums)
        fixture.evidence.parent.rename(packages/"native-evidence")
        self.enterContext(patch.dict(native, ROOT=self.root))
        self.enterContext(patch.dict(native["verified_program"].__globals__, ROOT=self.root))
        (self.root/".go-version").write_text("1.27.4\n")
        self.git = {"status":"", "HEAD":"a"*40, "HEAD^{tree}":"b"*40, "show":"10"}
        self.reads = []
        records = {}
        for arch, data in fixture.native_products.items():
            name = f"happy-native-v1-linux-{arch}.tar.gz"
            (self.a.output.parent/name).rename(packages/name)
            evidence = packages/"native-evidence/happy-v1"
            inventory = evidence/(arch+"-inventory.json")
            doc = json.loads(inventory.read_bytes())
            for kind, program in (("product", packages/f"happy-v1-linux-{arch}/happy"),
                                  ("helper", self.root/f"bin/native-helper/happy-native-v1-linux-{arch}")):
                program.parent.mkdir(parents=True, exist_ok=True)
                program.write_bytes(data if kind == "product" else data+b"-helper")
                record = evidence/f"{arch}-{kind}.json"
                build = json.loads(record.read_bytes())
                doc[kind]["path"] = build["path"] = build["command"][-2] = str(program)
                record.write_text(json.dumps(build))
                doc[kind]["verificationSHA256"] = digest(record.read_bytes())
                records[str(program)] = build
            inventory.write_text(json.dumps(doc))

        def metadata(cmd, **kwargs):
            self.assertEqual(kwargs["cwd"], self.root)
            if cmd[0] == "git":
                return self.git[cmd[-1] if cmd[2] == "rev-parse" else cmd[2]]
            self.assertEqual(cmd[:4], ["sh", "scripts/go.sh", "version", "-m"])
            self.assertEqual(os.environ.get("GOPROXY"), "off")
            self.reads.append(cmd[-1])
            record = records[cmd[-1]]
            role = native["PROGRAM_PATHS"][record["kind"]]
            return "file: go1.27.4\n\tpath\t"+role+"\n"+"".join(
                f"\tbuild\t{k}={v}\n" for k,v in record["buildSettings"].items())

        self.enterContext(patch.dict(native["verified_program"].__globals__, metadata_output=metadata))
        self.args = ["--version","v1", "--from-linux-build", self.git["HEAD"]]
        for key in ("docker", "openwrt", "fnos", "apk_root", "output",
                    "dsm_amd64","dsm_arm64","qnap_amd64","qnap_arm64"):
            value = getattr(self.a, key)
            self.args += ["--"+key.replace("_","-"), *map(str, value if isinstance(value,list) else [value])]

    def test_checked_out_dual_programs_drive_the_same_receipt(self):
        with patch.dict(os.environ, GOPROXY="unchanged"), patch("sys.stdout", new=io.StringIO()):
            self.tool["main"](self.args)
            self.assertEqual(os.environ["GOPROXY"], "unchanged")
        self.assertEqual(len(set(self.reads)), 4)
        actual = self.a.output.read_bytes()
        self.a.native_checksums = self.sums
        self.a.output = self.a.output.with_name("offline")
        self.join(self.a)
        self.assertEqual(actual, self.a.output.read_bytes())

    def refuse(self, argv):
        with patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit) as refused:
            self.tool["main"](argv)
        self.assertNotEqual(refused.exception.code, 0)
        self.assertFalse(self.a.output.exists())

    def test_no_checkout_fallback_for_dirty_old_or_mixed_releases(self):
        for key, value in (("status"," M source"), ("HEAD","c"*40), ("HEAD^{tree}","0"*40)):
            with self.subTest(key=key), patch.dict(self.git, {key:value}):
                self.refuse(self.args)
        self.refuse(self.args+["--native-checksums",str(self.sums)])
        self.refuse(self.args+["--from-linux-build",self.git["HEAD"]])
        self.refuse(self.args[:3]+["a"*7]+self.args[4:])
        self.assertEqual(self.reads, [])
        (self.root/"bin/native-helper/happy-native-v1-linux-arm64").write_bytes(b"stale")
        self.refuse(self.args)

    def test_foreign_product_receipt_cannot_define_the_cohort(self):
        doc = json.loads(self.a.docker.read_bytes())
        doc["binaries"]["arm64"] = "0"*64
        self.a.docker.write_text(json.dumps(doc))
        self.refuse(self.args)
        self.assertEqual(len(set(self.reads)), 4)

    def test_source_change_after_archive_readback_blocks_output(self):
        check = self.tool["check"]
        verify = check["verify_candidate"]

        def changed(*args):
            result = verify(*args)
            self.git["HEAD"] = "d"*40
            return result

        with patch.dict(check, verify_candidate=changed):
            self.refuse(self.args)
        self.assertEqual(self.git["HEAD"], "d"*40)


if __name__ == "__main__":
    unittest.main()
