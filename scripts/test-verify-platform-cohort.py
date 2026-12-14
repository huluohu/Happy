"""Small self-owned cohort fixtures: no NAS, Docker, runtime or apk process."""
import gzip
import hashlib
import io
import json
import runpy
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

TOOL = Path(__file__).with_name("verify-platform-cohort.py")
ROLES = (("linux", "amd64"), ("linux", "arm64"), ("docker", "amd64"), ("docker", "arm64"),
         ("openwrt", "amd64"), ("openwrt", "arm64"), ("dsm", "amd64"), ("qnap", "amd64"),
         ("qnap", "arm64"), ("fnos", "amd64"))
SOURCE, TREE = "a"*40, "b"*40


def h(data):
    return hashlib.sha256(data).hexdigest()


class DockerfileLayout(unittest.TestCase):
    def test_happy_is_the_final_docker_filesystem_instruction(self):
        dockerfile = (TOOL.parent.parent / "Dockerfile").read_text(encoding="utf-8")
        instructions = [line.strip() for line in dockerfile.splitlines()
                        if line.split(None, 1)
                        and line.split(None, 1)[0] in {"FROM", "COPY", "ADD", "RUN"}]
        final_stage = instructions[max(i for i, line in enumerate(instructions)
                                       if line.startswith("FROM ")):]
        payload = "COPY --from=core /out/happy /usr/local/bin/happy"
        self.assertEqual(final_stage.count(payload), 1)
        self.assertEqual(final_stage[-1], payload)


class OpenWrtPair(unittest.TestCase):
    def test_pair_uses_the_versions_in_both_package_dumps(self):
        tool = runpy.run_path(str(TOOL))
        verify = tool["verify_candidate"]
        fixture = Path(__file__).resolve()  # inert bytes; no package tool is run
        binary = {"amd64": "1"*64, "arm64": "2"*64}
        rows = [dict(platform=p, architecture=a) for p, a in ROLES]
        for row in rows:
            if row["platform"] == "openwrt":
                row.update(path=str(fixture), sha256=h(fixture.read_bytes()), key="unused", key_sha256="3"*64)
        cohort = dict(source=SOURCE, tree=TREE, binaries=binary, artifacts=rows)
        versions = dict(amd64="1.0.0-r2", arm64="1.0.0-r2")

        def package(path, row, wanted, root):
            arch = row["architecture"]
            abi = {"amd64": "x86_64", "arm64": "aarch64_generic"}[arch]
            dump = (f"info:\n  name: happy\n  version: {versions[arch]}\n  arch: {abi}\npaths:\n"
                    f"  - name: usr/sbin\n    files: # 1 items\n      - name: happy\n        hash: {wanted}\n")
            return tool["verify_apk_dump"](dump, arch, wanted)

        def read(row, *args):
            if row["platform"] == "dsm":
                return dict(row, dsmVersion="1.2-7")
            return tool["artifact"](row, *args) if row["platform"] == "openwrt" else row

        with patch.dict(verify.__globals__, apk=package, artifact=read):
            for version in ("1.0.0-r2", "2.0.0-r3"):
                versions.update(amd64=version, arm64=version)
                proof = verify(cohort, None)
                for item in proof:
                    if item["platform"] == "openwrt":
                        self.assertEqual(set(item), {"platform", "architecture", "artifactSHA256", "happySHA256"})
            for other in ("2.0.0-r2", "1.0.0-r3"):
                versions["amd64"] = other
                with self.subTest(other=other), self.assertRaisesRegex(ValueError, "OpenWrt package versions differ"):
                    verify(cohort, None)

    def test_requires_one_canonical_package_version(self):
        check = runpy.run_path(str(TOOL))["verify_apk_dump"]
        for field in ("", "  version: 1.0.0-r1\n  version: 1.0.0-r1\n", "  version: 1.0.0\n",
                      "  version: 01.0.0-r1\n", "  version: 1.0.0-r0000001\n"):
            dump = (f"info:\n  name: happy\n{field}  arch: x86_64\npaths:\n"
                    "  - name: usr/sbin\n    files: # 1 items\n      - name: happy\n        hash: "+"1"*64+"\n")
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "OpenWrt package version"):
                check(dump, "amd64", "1"*64)


class Cohort(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.receipt = self.root/"receipt.json"
        self.archive = self.root/"linux.tar.gz"
        self.r = {"source":SOURCE, "tree":TREE, "binaries":{"amd64":"1"*64,"arm64":"2"*64},
                  "artifacts":[{"platform":p,"architecture":a,"path":str(self.archive),"sha256":"0"*64}
                               for p,a in ROLES]}

    def test_optional_arm64_dsm_does_not_replace_required_roles(self):
        arm = dict(self.r["artifacts"][0], platform="dsm", architecture="arm64")
        self.r["artifacts"].append(arm)
        self.archive.write_bytes(b"not yet reviewed")
        self.refuse("artifact digest or size differs")  # Passed role validation.
        self.r["artifacts"] = [r for r in self.r["artifacts"]
                               if (r["platform"], r["architecture"]) != ("dsm", "amd64")]
        self.refuse("incomplete, duplicate")

    def fnos_fixture(self):
        fnos = TOOL.parent.parent / "packaging/native/fnos"
        fixture = runpy.run_path(str(fnos/"tests/test_stage_project.py"))["Project"]()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        producer = runpy.run_path(str(fnos/"build-fpk.py"))
        fixture.stage(*fixture.args)
        lock_file = fixture.out/"Happy.lock.json"
        lock = json.loads(lock_file.read_bytes())
        staged = fixture.out/"Happy"
        app = io.BytesIO()
        with tarfile.open(fileobj=app, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for item in sorted((staged/"app").iterdir()):
                tar.add(item, arcname=item.name)
        (staged/"app.tgz").write_bytes(app.getvalue())
        checksum = hashlib.md5(app.getvalue(), usedforsecurity=False).hexdigest()
        with (staged/"manifest").open("a") as out:
            out.write("checksum="+checksum+"\n")
        package = fixture.out/"Happy-1.2.3-x86-unsigned.fpk"

        def write_fixture():
            with tarfile.open(package, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
                for item in sorted(staged.iterdir()):
                    if item.name != "app":
                        tar.add(item, arcname=item.name)
            return h(package.read_bytes())

        row = dict(platform="fnos", architecture="amd64", path=str(package), sha256=write_fixture())
        linux = dict(platform="linux", architecture="amd64", path=str(fixture.args[0]),
                     sha256=h(fixture.args[0].read_bytes()))
        source, tree = lock["sourceCommit"], lock["sourceTree"]
        binaries = {"amd64": h(fixture.elf)}
        cohort = dict(source=source, tree=tree, binaries=binaries, artifacts=[linux, row])
        receipt = dict(source=source, tree=tree, binaries=binaries, artifacts=[row],
                       fnpackSHA256=producer["FNPACK"], lockSHA256=h(lock_file.read_bytes()),
                       nativeArchiveSHA256=linux["sha256"], version=lock["version"], signed=False)
        return fixture, staged, write_fixture, cohort, receipt, linux, row

    def test_fnos_producer_receipt_matches_native_archive_and_embedded_hooks(self):
        fixture, staged, write_fixture, cohort, receipt, linux, row = self.fnos_fixture()
        source, tree, binaries = cohort["source"], cohort["tree"], cohort["binaries"]
        tool = runpy.run_path(str(TOOL))
        for item in (linux, row):
            tool["artifact"](item, source, tree, binaries["amd64"], None)

        def check(**updates):
            raw = json.dumps(dict(receipt, **updates)).encode()
            (fixture.out/"fnos.json").write_bytes(raw)
            tool["verify_fnos_receipt"](cohort, h(raw))

        check()
        for key in ("nativeArchiveSHA256", "lockSHA256", "fnpackSHA256", "tree", "source"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(**{key: "e"*len(receipt[key])})
        (staged/"cmd/main").write_bytes(b"unreviewed")
        row["sha256"] = write_fixture()
        with self.assertRaisesRegex(ValueError, "reviewed project"):
            check()

    def test_received_fnos_publisher_at_cohort_cli(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            self.skipTest("requires cryptography for a disposable Ed25519 signer")
        fixture, staged, _, _, receipt, linux, row = self.fnos_fixture()
        staged.rename(fixture.root/"outside-trio")
        artifact = Path(row["path"])
        sidecar = fixture.out/"fnos.json"
        sidecar.write_bytes(json.dumps(receipt).encode())
        pin = h(sidecar.read_bytes())
        self.r.update(source=receipt["source"], tree=receipt["tree"], fnosHandoffSHA256=pin)
        self.r["binaries"].update(receipt["binaries"])
        self.r["artifacts"][0] = linux
        self.r["artifacts"][-1] = row
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        signature = key.sign(b"Happy/fnOS/unsigned-receipt/v1\x00"+bytes.fromhex(pin)).hex()
        flags = ["--fnos-happy-public-key", public.hex(), "--fnos-happy-key-sha256", h(public),
                 "--fnos-happy-receipt-signature", signature]
        tool = runpy.run_path(str(TOOL))
        main = tool["main"]
        def read(item, *args):
            if item["platform"] == "linux" and item["architecture"] == "amd64":
                return tool["artifact"](item, *args)
            self.assertNotEqual(item["platform"], "fnos")
            return dict(item, apkVersion="1.0.0-r0", dsmVersion="1.0-1")

        def invoke(options, *, ok=False, received=True):
            raw = json.dumps(self.r).encode()
            self.receipt.write_bytes(raw)
            args = [str(TOOL), "--receipt", str(self.receipt), "--receipt-sha256", h(raw)]
            if received:
                args.extend(["--fnos-receipt-sha256", pin])
            with patch.dict(main.__globals__, artifact=read), patch.object(sys, "argv", args+options), \
                    patch.object(sys, "stdout", io.StringIO()) as out, patch.object(sys, "stderr", io.StringIO()):
                if not ok:
                    with self.assertRaises(SystemExit) as refused:
                        main()
                    self.assertNotEqual(refused.exception.code, 0)
                    self.assertEqual(out.getvalue(), "")
                    return
                main()
                result = json.loads(out.getvalue())
                self.assertFalse(result["release"] or result["runtimeVerified"])
                return next(item for item in result["artifacts"] if item["platform"] == "fnos")

        legacy = invoke([], ok=True)
        self.assertNotIn("happyReceiptSignerSHA256", legacy)
        proof = invoke(flags, ok=True)
        self.assertEqual(proof, dict(legacy, signed=False, happyReceiptSignerSHA256=h(public),
                                     happyReceiptSHA256=pin))
        for i in (0, 2, 4):
            invoke(flags[:i]+flags[i+2:])
            invoke(flags+flags[i:i+2])
            invoke(flags[:i+1]+["0"*len(flags[i+1])]+flags[i+2:])
        invoke(flags, received=False)
        invoke(flags[:-1]+[key.sign(bytes.fromhex(pin)).hex()])
        for field, value in (("source", "c"*40), ("tree", "d"*40), ("fnosHandoffSHA256", "e"*64)):
            with patch.dict(self.r, {field: value}):
                invoke(flags)
        with patch.dict(row, {"sha256": "e"*64}):
            invoke(flags)
        # Replace just the inode while the real cryptographic check runs.
        original = runpy.run_path
        def replacing(path, *args, **kwargs):
            module = original(path, *args, **kwargs)
            if str(path).endswith("/verify-fpk.py"):
                verify = module["verify_publisher"]
                def changed(*args):
                    signer = verify(*args)
                    twin = fixture.root/"twin"
                    twin.write_bytes(artifact.read_bytes())
                    twin.replace(artifact)
                    return signer
                module["verify_publisher"] = changed
            return module
        with patch.object(runpy, "run_path", side_effect=replacing):
            invoke(flags)

    def test_qnap_native_fresh_receipt_uses_real_layout_and_native_pins(self):
        verify = runpy.run_path(str(TOOL))["artifact"]
        path = self.root/"native.qpkg"
        fixture = runpy.run_path(str(TOOL.parent.parent / "packaging/native/qnap/tests/test_prepare_qdk_project.py"))["ProjectFixture"]()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        proofs = {}
        for arch, cpu, machine in (("amd64", "x86_64", 62), ("arm64", "aarch64", 183)):
            row = dict(platform="qnap", architecture=arch, path=str(path), qdkFormat="native-fresh-v1")
            fixture.elf(machine)
            helper = (fixture.stage/"happy").read_bytes()
            fixture.elf(183 if machine == 62 else 62)
            wrong = (fixture.stage/"happy").read_bytes()
            for case in ("valid", "actor", "same-program", "wrong-helper", "bad-version", "missing-helper", "duplicate", "wrong-tree", "wrong-hash",
                         "inert", "misrouted", "suffix", "manual-offset"):
                with self.subTest(arch=arch, case=case):
                    elf = helper if case == "same-program" else helper+b"product"
                    marker = dict(revision=SOURCE, tree="e"*40 if case == "wrong-tree" else TREE,
                                  sha256=h(elf))
                    contents = [("bin", None), ("share", None), ("share/happy", None),
                                ("share/happy/THIRD_PARTY_NOTICES.md", b"fixture"),
                                ("Happy.sh", b"fixture"), ("share/source.json", json.dumps(marker).encode()),
                                ("bin/happy", elf+b"!" if case == "wrong-hash" else elf)]
                    if case in ("actor", "same-program", "missing-helper", "wrong-helper"):
                        contents.append(("Happy-local-actor.sh", b"actor"))
                    if case in ("actor", "same-program", "wrong-helper"):
                        contents.append(("bin/happy-qnap-owned-start", wrong if case == "wrong-helper" else helper))
                    if case == "duplicate":
                        contents.append(("bin/happy", elf))
                    stream = io.BytesIO()
                    with tarfile.open(fileobj=stream, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
                        for name, body in contents:
                            member = tarfile.TarInfo("./"+name)
                            if body is None:
                                member.type, member.mode = tarfile.DIRTYPE, 0o755
                                tar.addfile(member)
                            else:
                                if name.endswith(".sh") or name.startswith("bin/") and case != "inert":
                                    member.mode = 0o755
                                member.size = len(body)
                                tar.addfile(member, io.BytesIO(body))
                    data = stream.getvalue()
                    header = ('#!/bin/sh\n[ $(/usr/bin/expr match "$cpu_arch" "'+cpu+'") -ne 0 ] || return 1\n'
                              'script_len=1024\noffset=$(/usr/bin/expr $script_len + 10240)\n'
                              f'offset=$(/usr/bin/expr $offset + {len(data)})\n'
                              '( cd $_EXTRACT_DIR && /bin/sh qinstall.sh || echo "Installation Abort." )\n')
                    if case == "misrouted":
                        header = header.replace(cpu, "wrong")
                    footer = b" "*40+b"1234567890"+b" "*10+b"Happy".ljust(20)+b"1.0".ljust(10)+b"QNAPQPKG  "
                    if case == "bad-version":
                        footer = footer.replace(b"1.0", b"1..")
                    path.write_bytes(header.encode().ljust(1016)+b"\nexit 1\n"+bytes(10240)+data+footer
                                     + (b"!" if case == "suffix" else b""))
                    receipt = dict(row, sha256=h(path.read_bytes()))
                    if case == "manual-offset":
                        receipt["dataOffset"] = 11264
                    if case in ("valid", "actor"):
                        proof = verify(receipt, SOURCE, TREE, h(elf), None)
                        self.assertEqual(proof["happySHA256"], h(elf))
                        self.assertEqual(proof["qpkgVersion"], "1.0")
                        if case == "actor":
                            self.assertEqual(proof["actorHelperSHA256"], h(helper))
                            self.assertEqual(proof["actorHookSHA256"], h(b"actor"))
                        proofs[arch, case] = proof
                    else:
                        with self.assertRaises(ValueError):
                            verify(receipt, SOURCE, TREE, h(elf), None)

        pair = runpy.run_path(str(TOOL))["qdk_pair"]
        a, b = proofs["amd64", "actor"], proofs["arm64", "actor"]
        pair([a,b])
        pair([proofs["arm64","valid"],proofs["amd64","valid"]])
        for mismatch in (dict(b, qpkgVersion="1.1"), dict(b, actorHookSHA256="0"*64),
                         proofs["arm64","valid"], {"platform":"qnap","architecture":"arm64"}):
            with self.assertRaisesRegex(ValueError, "QPKG pair"):
                pair([a,mismatch])

    def test_qnap_explicit_held_shell_layout(self):
        verify = runpy.run_path(str(TOOL))["artifact"]
        marker = (b'#!/bin/sh\nprintf "%s\\n" "Held Happy QDK fixture: disabled; '
                  b'native lifecycle not qualified" >&2\nexit 1\n')
        binary = b"\x7fELF\x02\x01" + b"\0" * 12 + (62).to_bytes(2, "little") + b"owned"
        qpkg = self.root / "held.qpkg"
        prefix = b"fixture wrapper is never evaluated"
        footer = b" " * 40 + b"1234567890" + b" " * 10 + b"OwnedFixture".ljust(20) + b"0.0.2".ljust(8) + b"  QNAPQPKG  "
        variants = (
            ("valid", [("happy", binary), ("happy-held.sh", marker)], {}),
            ("legacy-selection", [("happy", binary), ("happy-held.sh", marker)], {"qdkFormat": None}),
            ("unknown-selection", [("happy", binary), ("happy-held.sh", marker)], {"qdkFormat": "auto"}),
            ("bad-marker", [("happy", binary), ("happy-held.sh", marker[:-1])], {}),
            ("extra-member", [("happy", binary), ("happy-held.sh", marker), ("extra", b"!")], {}),
            ("duplicate", [("happy", binary), ("happy-held.sh", marker), ("happy", binary)], {}),
            ("wrong-approved-binary", [("happy", binary + b"!"), ("happy-held.sh", marker)], {}),
            ("suffix", [("happy", binary), ("happy-held.sh", marker)], {"suffix": b"!"}),
            ("wrong-footer", [("happy", binary), ("happy-held.sh", marker)], {"footer": b"!" * 100}),
        )
        for name, entries, edits in variants:
            with self.subTest(name=name):
                out = io.BytesIO()
                with tarfile.open(fileobj=out, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
                    for member, data in entries:
                        header = tarfile.TarInfo(member)
                        header.size = len(data)
                        archive.addfile(header, io.BytesIO(data))
                payload = out.getvalue()
                qpkg.write_bytes(prefix + payload + edits.get("footer", footer) + edits.get("suffix", b""))
                receipt = {"platform": "qnap", "architecture": "amd64", "path": str(qpkg),
                           "sha256": h(qpkg.read_bytes()), "dataOffset": len(prefix),
                           "dataBytes": len(payload), "payloadSHA256": h(payload),
                           "qdkFormat": edits.get("qdkFormat", "held-shell-v1")}
                if receipt["qdkFormat"] is None:
                    del receipt["qdkFormat"]
                if name == "valid":
                    self.assertEqual(verify(receipt, SOURCE, TREE, h(binary), None)["happySHA256"], h(binary))
                else:
                    with self.assertRaises(ValueError):
                        verify(receipt, SOURCE, TREE, h(binary), None)

    def check(self, raw=None, pin=None):
        if raw is None:
            raw = json.dumps(self.r).encode()
        self.receipt.write_bytes(raw)
        return subprocess.run([sys.executable, "-I", "-B", str(TOOL), "--receipt", str(self.receipt),
                               "--receipt-sha256", pin if pin is not None else h(raw)],
                              capture_output=True, text=True, timeout=10)

    def refuse(self, reason, **kw):
        got = self.check(**kw)
        self.assertEqual((got.returncode, got.stdout), (1, ""))
        self.assertIn(reason, got.stderr)

    def test_rejects_wrong_detached_pin_and_duplicate_keys(self):
        self.refuse("detached trusted receipt differs", pin="c"*64)
        self.refuse("duplicate JSON key", raw=b'{"source":"a","source":"b"}')

    def test_rejects_missing_and_duplicate_roles_without_reading_packages(self):
        missing = self.r["artifacts"].pop()
        self.refuse("incomplete, duplicate")
        self.r["artifacts"].append(self.r["artifacts"][0])
        self.refuse("incomplete, duplicate")
        self.r["artifacts"][-1] = missing

    def test_archive_outer_hash_cannot_hide_wrong_inner_program_or_source(self):
        for claimed, payload, failure in (
            (SOURCE, b"\x7fELF\x02\x01" + bytes(12) + bytes([62, 0]) + b"fixture", "different native Happy binary"),
            ("d"*40, b"not used", "Linux native source or platform differs"),
            (SOURCE, b"\x7fELF\x02\x01" + bytes(12) + bytes([183, 0]), "wrong payload ELF architecture"),
        ):
            with self.subTest(failure=failure):
                with tarfile.open(self.archive, "w:gz") as bundle:
                    for name, data in (
                        ("manifest.json", json.dumps(dict(sourceCommit=claimed,sourceTree=TREE,arch="amd64")).encode()),
                        ("happy", payload),
                    ):
                        entry = tarfile.TarInfo(name)
                        entry.size = len(data)
                        bundle.addfile(entry, io.BytesIO(data))
                self.r["artifacts"][0]["sha256"] = h(self.archive.read_bytes())
                self.refuse(failure)

    def test_docker_executable_is_bound_to_the_verified_layer_chain(self):
        verify = runpy.run_path(str(TOOL))["artifact"]
        def layer(name, data, mode=0o755):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w") as tar:
                info = tarfile.TarInfo(name)
                info.mode = mode
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            return out.getvalue()

        for arch, machine in (("amd64", 62), ("arm64", 183)):
            binary = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little") + b"owned"
            base, top = layer("etc/fixture", b"owned base"), layer("usr/local/bin/happy", binary)
            blocked = layer("usr/local/bin/happy", binary, 0o644)
            owner_only = layer("usr/local/bin/happy", binary, 0o700)
            startup_faults = {
                "wrong entrypoint": {"Entrypoint": ["/bin/true"]},
                "missing cmd": {"Cmd": None},
                "wrong runtime user": {"User": "10002:10002"},
                "wrong health probe": {"Healthcheck": {"Test": ["CMD", "/bin/true"]}},
                "lowercase entrypoint": {"Entrypoint": None, "entrypoint": ["/usr/local/bin/happy"]},
            }
            for case, diff_ids, lower, final in (
                ("not executable", [h(base), h(blocked)], base, blocked),
                ("owner only", [h(base), h(owner_only)], base, owner_only),
                ("exact", [h(base), h(top)], base, top),
                ("compressed", [h(base), h(top)], gzip.compress(base), gzip.compress(top)),
                ("wrong base", [h(base), h(top)], layer("etc/fixture", b"other base"), top),
                ("wrong top", [h(base), h(base)], base, top),
                ("missing layer identity", [h(top)], base, top),
                *((case, [h(base), h(top)], base, top) for case in startup_faults),
            ):
                with self.subTest(arch=arch, case=case):
                    runtime = {
                        "Labels": {"org.opencontainers.image.revision": SOURCE},
                        "Entrypoint": ["/usr/local/bin/happy"],
                        "Cmd": ["-data", "/var/lib/happy", "-listen", "127.0.0.1:16666",
                                "-container-bind", "0.0.0.0:16666", "-password-policy",
                                "/var/lib/happy/password-policy.json"],
                        "User": "10001:10001", "WorkingDir": "/var/lib/happy", "StopSignal": "SIGTERM",
                        "Healthcheck": {"Test": ["CMD", "/usr/local/bin/happy", "-healthcheck"]},
                    }
                    runtime.update(startup_faults.get(case, {}))
                    if case == "lowercase entrypoint":
                        del runtime["Entrypoint"]
                    cfg = dict(architecture=arch, os="linux", config=runtime,
                               rootfs={"type":"layers", "diff_ids":["sha256:" + v for v in diff_ids]})
                    manifest = [{"Config":"image.json", "Layers":["base.tar", "top.tar"]}]
                    with tarfile.open(self.archive, "w") as bundle:
                        data = (("manifest.json", json.dumps(manifest).encode()),
                                ("image.json", json.dumps(cfg).encode()),
                                ("base.tar", lower), ("top.tar", final))
                        for name, member in data:
                            info = tarfile.TarInfo(name)
                            info.size = len(member)
                            bundle.addfile(info, io.BytesIO(member))
                    row = {"platform":"docker", "architecture":arch, "path":str(self.archive),
                           "sha256":h(self.archive.read_bytes())}
                    if case in {"exact", "compressed"}:
                        self.assertEqual(verify(row, SOURCE, TREE, h(binary), None)["happySHA256"], h(binary))
                    elif case in startup_faults:
                        with self.assertRaisesRegex(ValueError, "Docker archive default (startup|health probe) differs"):
                            verify(row, SOURCE, TREE, h(binary), None)
                    elif case in {"not executable", "owner only"}:
                        with self.assertRaisesRegex(ValueError, "Docker Happy payload is not executable by the container user"):
                            verify(row, SOURCE, TREE, h(binary), None)
                    else:
                        with self.assertRaisesRegex(ValueError, "diff ID|layer count"):
                            verify(row, SOURCE, TREE, h(binary), None)

    def test_docker_archive_oci_and_legacy_views_must_agree(self):
        verify = runpy.run_path(str(TOOL))["artifact"]
        def blob(data, kind):
            return ("blobs/sha256/" + h(data),
                    {"digest": "sha256:" + h(data), "mediaType": "application/vnd.oci.image." + kind,
                     "size": len(data)})

        for arch, machine in (("amd64", 62), ("arm64", 183)):
            elf = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little") + b"owned"
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w") as layer:
                item = tarfile.TarInfo("usr/local/bin/happy")
                item.mode, item.size = 0o755, len(elf)
                layer.addfile(item, io.BytesIO(elf))
            payload = out.getvalue()
            layer_path, layer_row = blob(payload, "layer.v1.tar")
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w") as layer:
                item = tarfile.TarInfo("etc/owned-fixture")
                item.size = 2
                layer.addfile(item, io.BytesIO(b"ok"))
            base = out.getvalue()
            base_path, base_row = blob(base, "layer.v1.tar")
            runtime = {"Labels": {"org.opencontainers.image.revision": SOURCE},
                       "Entrypoint": ["/usr/local/bin/happy"],
                       "Cmd": ["-data", "/var/lib/happy", "-listen", "127.0.0.1:16666",
                               "-container-bind", "0.0.0.0:16666", "-password-policy",
                               "/var/lib/happy/password-policy.json"],
                       "User": "10001:10001", "WorkingDir": "/var/lib/happy", "StopSignal": "SIGTERM",
                       "Healthcheck": {"Test": ["CMD", "/usr/local/bin/happy", "-healthcheck"]}}
            cfg = {"architecture": arch, "os": "linux", "config": runtime,
                   "rootfs": {"type": "layers", "diff_ids": ["sha256:" + h(base), "sha256:" + h(payload)]}}
            data = json.dumps(cfg).encode()
            cfg_path, cfg_row = blob(data, "config.v1+json")
            other = json.dumps({**cfg, "comment": "different owned image metadata"}).encode()
            other_path, other_row = blob(other, "config.v1+json")
            legacy = json.dumps([{"Config": cfg_path, "RepoTags": ["happy:0.1.2", "registry.example:5443/team/happy:0.1.2"],
                                  "Layers": [base_path, layer_path]}]).encode()

            for case, mismatch in (("matches", None), ("two-aliases", None), ("wrong-platform", "OCI platform disagrees"),
                                   ("wrong-config", "OCI config disagrees"), ("wrong-layer-order", "OCI layers disagree"),
                                   ("wrong-tag", "OCI tag disagrees"), ("mismatched-alias", "OCI tag disagrees"),
                                   ("alternate-alias", "OCI aliases resolve to different images"),
                                   ("missing-peer", "incomplete OCI layout")):
                with self.subTest(arch=arch, case=case):
                    layers = [layer_row, base_row] if case == "wrong-layer-order" else [base_row, layer_row]
                    child = json.dumps({"schemaVersion": 2, "layers": layers,
                                        "config": other_row if case == "wrong-config" else cfg_row}).encode()
                    child_path, child_row = blob(child, "manifest.v1+json")
                    other_arch = "arm64" if arch == "amd64" else "amd64"
                    child_row["platform"] = {"os": "linux", "architecture": other_arch if case == "wrong-platform" else arch}
                    child_row["annotations"] = {
                        "io.containerd.image.name": "docker.io/library/other:0.1.2" if case == "wrong-tag"
                        else "docker.io/library/happy:0.1.2",
                        "org.opencontainers.image.ref.name": "registry.example:5443/team/happy:0.1.2"
                        if case == "mismatched-alias" else "0.1.2",
                    }
                    choices = [child_row]
                    alternate = json.dumps({"schemaVersion": 2, "layers": [base_row, layer_row],
                                            "config": other_row}).encode()
                    alternate_path, alternate_row = blob(alternate, "manifest.v1+json")
                    if case in {"two-aliases", "alternate-alias"}:
                        choice = child_row if case == "two-aliases" else alternate_row
                        choices.append({**choice, "annotations": {
                            "io.containerd.image.name": "registry.example:5443/team/happy:0.1.2",
                            "org.opencontainers.image.ref.name": "0.1.2",
                        }})
                    index = json.dumps({"schemaVersion": 2, "manifests": choices}).encode()
                    with tarfile.open(self.archive, "w") as bundle:
                        members = [("manifest.json", legacy), (cfg_path, data), (other_path, other),
                                   (base_path, base), (layer_path, payload), (child_path, child),
                                   ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')]
                        if case == "alternate-alias":
                            members.append((alternate_path, alternate))
                        if case != "missing-peer":
                            members.append(("index.json", index))
                        for name, member in members:
                            item = tarfile.TarInfo(name)
                            item.size = len(member)
                            bundle.addfile(item, io.BytesIO(member))
                    row = {"platform": "docker", "architecture": arch, "path": str(self.archive),
                           "sha256": h(self.archive.read_bytes())}
                    if mismatch is None:
                        self.assertEqual(verify(row, SOURCE, TREE, h(elf), None)["happySHA256"], h(elf))
                    else:
                        with self.assertRaisesRegex(ValueError, mismatch):
                            verify(row, SOURCE, TREE, h(elf), None)

    def test_malformed_docker_manifest_and_empty_layers_refuse_without_traceback(self):
        self.r["artifacts"].insert(0, self.r["artifacts"].pop(2))
        for rows in ([None], [{"Config": "image.json", "Layers": []}],
                     [{"Config": "image.json", "Layers": "layer.tar"}]):
            with self.subTest(rows=rows):
                with tarfile.open(self.archive, "w") as bundle:
                    for name, data in (("manifest.json", json.dumps(rows).encode()),
                                       ("image.json", json.dumps({
                                           "architecture": "amd64", "os": "linux",
                                           "config": {"Labels": {"org.opencontainers.image.revision": SOURCE}},
                                       }).encode())):
                        entry = tarfile.TarInfo(name)
                        entry.size = len(data)
                        bundle.addfile(entry, io.BytesIO(data))
                self.r["artifacts"][0]["sha256"] = h(self.archive.read_bytes())
                got = self.check()
                self.assertEqual((got.returncode, got.stdout), (1, ""))
                self.assertIn("invalid Docker manifest", got.stderr)
                self.assertNotIn("Traceback", got.stderr)

    def test_openwrt_signed_dump_requires_happy_package_identity_as_well_as_file(self):
        check = runpy.run_path(str(TOOL)).get("verify_apk_dump")
        self.assertIsNotNone(check, "missing explicit package identity check")
        wanted = "9"*64
        typical = ("info:\n  name: happy\n  version: 0.0.0-r1\n  arch: x86_64\npaths:\n"
                   "  - name: usr/sbin\n    files: # 1 items\n"
                   "      - name: happy\n        hash: "+wanted+"\n")
        check(typical, "amd64", wanted)
        for mismatch in (typical.replace("  name: happy\n", "  name: other\n", 1),
                         typical.replace("  name: happy\n", "  name: happy\n  name: other\n", 1)):
            with self.subTest(dump=mismatch), self.assertRaisesRegex(ValueError, "OpenWrt package name differs"):
                check(mismatch, "amd64", wanted)

    def test_untrusted_or_missing_apk_tool_root_fails_before_commands(self):
        self.archive.write_bytes(b"synthetic, not an APK")
        row = dict(self.r["artifacts"][4], sha256=h(self.archive.read_bytes()),
                   key=str(self.root/"dummy"), key_sha256="0"*64)
        self.r["artifacts"].remove(self.r["artifacts"][4])
        self.r["artifacts"].insert(0, row)
        self.refuse("unreviewed OpenWrt verifier")


if __name__ == "__main__":
    unittest.main()
