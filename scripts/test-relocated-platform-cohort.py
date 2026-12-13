"""Read-only integration of independently approved, relocated candidate artifacts."""

import contextlib
import gzip
import io
import json
import os
import struct
import sys
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

# The established fixture generates unsigned synthetic SPKs and Docker layers.
# It models unavailable vendor tool and package checks; this is candidate
# assembly and independent readback, not signed platform release verification.
fixtures = runpy.run_path(str(Path(__file__).with_name("test-join-platform-cohort.py")))


class RelocatedPlatforms(unittest.TestCase):
    def setUp(self):
        fixture = fixtures["ReceivedDSM"]()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture, self.a = fixture.fixture, fixture.a
        self.join, self.check = fixture.join, fixture.check

    def test_separate_private_handoffs_form_one_six_platform_cohort(self):
        # Each archive must have its own private approved trio. No producer
        # pathname is usable on this verification host.
        docker_root = self.fixture.docker_delivery()
        received_docker = docker_root.with_name("received-docker")
        docker_root.rename(received_docker)
        self.a.docker = received_docker / "docker-pair.json"
        self.fixture.received_pair()
        _, apk = self.fixture.received_apks()

        verify = self.check["verify_candidate"]
        pins = dict(
            dsm_pin=self.a.dsm_pair_sha256,
            qnap_pin=self.a.qnap_pair_sha256,
            openwrt=apk,
            docker=(self.a.docker_pair_sha256, self.a.docker_repository[0]),
        )
        resolve = Path.resolve

        def local_only(path, *args, **kwargs):
            self.assertNotIn("absent-producer", path.parts)
            return resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", local_only):
            self.join(self.a)
            raw = self.a.output.read_bytes()
            self.assertNotIn(b"absent-producer", raw)
            candidate = json.loads(raw)
            rows = verify(candidate, None, **pins)
            self.assertEqual(len(rows), 11)
            self.assertEqual(
                {row["platform"] for row in rows},
                {"linux", "docker", "openwrt", "dsm", "qnap", "fnos"},
            )
            # Independent approvals are not interchangeable or optional.
            for absent in pins:
                with self.subTest(absent=absent), self.assertRaises(ValueError):
                    verify(candidate, None, **{k: v for k, v in pins.items() if k != absent})


class IPKCompanion(unittest.TestCase):
    """Real feed, archive and FD checks. Synthetic fs-verity and signature boundaries."""

    def setUp(self):
        RelocatedPlatforms.setUp(self)
        self.fixture.received_pair()
        self.received, apk = self.fixture.received_apks()
        base = self.received.parent
        self.feed = self.received/"opkg-24.10"
        self.feed.mkdir(mode=0o700)
        key = base/"operator.pub"
        key.write_bytes(b"local public fixture")
        digest = fixtures["digest"]
        key_pin = digest(key.read_bytes())
        builder = runpy.run_path(str(Path(__file__).resolve().parents[1]/
                                    "packaging/native/openwrt-procd/build-native-ipks.py"))
        ipk = builder["ipk"]
        version = "1.2.3-r1"
        self.record = self.feed/"openwrt-ipk-pair.json"
        self.doc = dict(format="happy-openwrt-24.10-ipk-pair-v1", version=version,
                        source="a"*40, tree="b"*40, feeds={}, deviceQualification="not-run")
        tools, expected = [], {}
        self.guarded = set()
        self.host_elf = self.fixture.products["amd64"]
        for arch, program in self.fixture.products.items():
            target = "linux-"+arch
            label = ipk.opkg_arch(target)
            binary = base/("ipk-fixture-"+arch)
            binary.write_bytes(program)
            raw, index = ipk.make_ipk(binary, digest(program), version, target)
            name = f"happy_{version}_{label}.ipk"
            folder = self.feed/label
            folder.mkdir(mode=0o700)
            members = {name:raw, "Packages.gz":gzip.compress(index), "Packages.sig":arch.encode()}
            manifest = dict(format="happy-openwrt-24.10-signed-opkg-feed-v1", architecture=label,
                            version=version, binarySha256=digest(program), operatorPublicKeySha256=key_pin,
                            deviceQualification="not-run", artifacts={n:digest(b) for n,b in members.items()})
            members["manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2)+"\n").encode()
            for n,b in members.items():
                (folder/n).write_bytes(b)
                (folder/n).chmod(0o600)
            self.doc["feeds"][arch] = dict(architecture=label, manifestSha256=digest(members["manifest.json"]),
                package=name, packageSha256=digest(raw), operatorPublicKeySha256=key_pin, binarySha256=digest(program))
            host = base/("host-"+arch)
            tool = host/"bin/usign"
            tool.parent.mkdir(parents=True)
            tool.write_bytes(self.host_elf+arch.encode())
            tool.chmod(0o555)
            for directory in (host, tool.parent):
                directory.chmod(0o555)
                self.addCleanup(directory.chmod, 0o700)
                self.guarded.add(directory)
            expected[str(tool)] = (index, key.read_bytes(), arch.encode())
            tools += ["--openwrt-ipk-"+arch+"-host",str(host),
                      "--openwrt-ipk-"+arch+"-usign-sha256",digest(tool.read_bytes())]
        self.flags = ["--openwrt-ipk-pair-sha256",None,"--openwrt-ipk-key",str(key),
                      "--openwrt-ipk-key-sha256",key_pin,*tools]
        self.pin()
        a = self.a
        self.shared = ["--openwrt-pair-sha256",apk[0],"--openwrt-key",str(apk[1]),
                       "--openwrt-key-sha256",apk[2],"--dsm-pair-sha256",a.dsm_pair_sha256,
                       "--qnap-pair-sha256",a.qnap_pair_sha256,"--apk-root",str(base)]
        self.inputs = ["--native-checksums",str(a.native_checksums),"--version","v1",
                       "--docker",str(a.docker),"--openwrt",str(a.openwrt),"--qnap-pair",str(a.qnap_pair),
                       "--dsm-pair",str(a.dsm_pair),"--fnos",str(a.fnos),"--output",str(a.output)]
        if os.geteuid() == 0:
            # Root is not the verification account. Model only these two read-only
            # tool roots in a privileged runner; descriptor checks remain real.
            access = os.access
            def as_reviewer(path, mode, **kw):
                if path in self.guarded and mode == os.W_OK:
                    return bool(path.stat().st_mode & 0o222)
                return access(path, mode, **kw)
            self.enterContext(patch("os.access", side_effect=as_reviewer))

        def measure(fd, command, data, mutable):
            self.assertEqual((command, mutable, bytes(data)), (0xc0046686, True, struct.pack("<HH",0,64)+bytes(64)))
            self.assertIn(os.readlink(f"/proc/self/fd/{fd}"), expected)
            data[:36] = struct.pack("<HH", 1, 32)+b"v"*32
            return 0
        self.verity = self.enterContext(patch("fcntl.ioctl", side_effect=measure))
        def usign(cmd, **kw):
            fd, = kw["pass_fds"]
            self.assertEqual(kw["executable"], f"/proc/self/fd/{fd}")
            self.assertTrue(os.path.samestat(os.fstat(fd), Path(cmd[0]).stat()))
            self.assertEqual(os.pread(fd, 8192, 0), self.host_elf+expected[cmd[0]][2])
            self.assertEqual(cmd[1], "-V")
            self.assertEqual(tuple(Path(cmd[cmd.index(flag)+1]).read_bytes() for flag in ("-m","-p","-x")),
                             expected[cmd[0]])
        self.run_tool = self.enterContext(patch("subprocess.run", side_effect=usign))

    def pin(self):
        data = self.join.__globals__["native"]["json_bytes"](self.doc)
        self.record.write_bytes(data)
        self.record.chmod(0o600)
        self.flags[1] = fixtures["digest"](data)

    def assemble(self, extra):
        self.join.__globals__["main"](self.inputs + self.shared + extra)

    def readback(self, extra):
        path = self.a.output
        argv = ["verify-platform-cohort.py","--receipt",str(path),
                "--receipt-sha256",fixtures["digest"](path.read_bytes()), *self.shared, *extra]
        output = io.StringIO()
        with patch.object(sys,"argv",argv), contextlib.redirect_stdout(output):
            self.check["main"]()
        return json.loads(output.getvalue())

    def test_both_families_on_the_same_six_roles(self):
        with self.assertRaises(SystemExit):
            self.assemble([])
        self.assertFalse(self.a.output.exists())
        self.run_tool.assert_not_called()
        self.assemble(self.flags)
        self.assertEqual(self.run_tool.call_count, 2)
        report = self.readback(self.flags)
        self.assertEqual(self.run_tool.call_count, 4)
        self.assertFalse(report["release"] or report["runtimeVerified"])
        rows = [i for i in report["artifacts"] if i["platform"] == "openwrt"]
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["ipkArtifactSHA256"], self.doc["feeds"][row["architecture"]]["packageSha256"])
        with self.assertRaises(SystemExit):
            self.readback([])
        (self.feed/"aarch64_generic/Packages.gz").write_bytes(b"changed")
        with self.assertRaises(SystemExit):
            self.readback(self.flags)

    def test_incomplete_approvals_and_foreign_release_never_launch(self):
        for i in range(0,len(self.flags),2):
            for options in (self.flags[:i]+self.flags[i+2:], self.flags+self.flags[i:i+2]):
                with self.subTest(i=i), self.assertRaises(SystemExit):
                    self.assemble(options)
        for i in (1,5,9,13):
            with self.subTest(i=i), self.assertRaises(SystemExit):
                self.assemble(self.flags[:i]+["0"*64]+self.flags[i+1:])
        for field, value in (("source","d"*40),("tree","e"*40),("version","2.0.0-r1")):
            previous = self.doc[field]
            self.doc[field] = value
            self.pin()
            with self.assertRaises(SystemExit):
                self.assemble(self.flags)
            self.doc[field] = previous
        self.doc["feeds"]["amd64"],self.doc["feeds"]["arm64"] = (
            self.doc["feeds"]["arm64"],self.doc["feeds"]["amd64"])
        self.pin()
        with self.assertRaises(SystemExit):
            self.assemble(self.flags)
        self.run_tool.assert_not_called()
        self.assertFalse(self.a.output.exists())

    def test_parallel_checks_before_dispatch_and_forwards_only_to_join(self):
        job = runpy.run_path(str(Path(__file__).with_name("test-build-platform-cohort.py")))["Parallel"]()
        self.addCleanup(job.doCleanups)
        job.native_products = self.fixture.products
        job.setUp()
        self.feed.rename(job.a.openwrt.parent/self.feed.name)
        with self.assertRaises(SystemExit):
            job.main(job.args+self.flags[:-1]+["0"*64])
        self.assertFalse(job.calls)
        self.run_tool.assert_not_called()
        job.main(job.args+self.flags)
        self.assertEqual(self.run_tool.call_count, 4)
        self.assertEqual(json.loads((job.out/"candidate.json").read_bytes())["openwrtIPKHandoffSHA256"],
                         self.flags[1])
        for command in job.calls.values():
            self.assertFalse(any(arg.startswith("--openwrt-ipk-") for arg in command))

    def test_no_verity_or_mutable_tool_root_refuses_both(self):
        def missing(*args):
            if self.verity.call_count == 2:
                raise OSError("no fs-verity")
            return measure(*args)
        measure = self.verity.side_effect
        self.verity.side_effect = missing
        with self.assertRaises(SystemExit):
            self.assemble(self.flags)
        self.assertEqual(self.verity.call_count, 2)
        self.verity.side_effect = measure
        Path(self.flags[11]).chmod(0o755)
        with self.assertRaises(SystemExit):
            self.assemble(self.flags)
        self.run_tool.assert_not_called()
        self.assertFalse(self.a.output.exists())

    def test_other_target_elf_is_never_host_code_even_with_matching_hash(self):
        tool = Path(self.flags[11])/"bin/usign"
        tool.chmod(0o700)
        tool.write_bytes(self.fixture.products["arm64"])
        tool.chmod(0o555)
        self.flags[13] = fixtures["digest"](tool.read_bytes())
        with self.assertRaises(SystemExit):
            self.assemble(self.flags)
        self.run_tool.assert_not_called()
        self.assertFalse(self.a.output.exists())

    def test_changed_verifier_at_dispatch_never_reopens_by_name(self):
        captured = self.run_tool.side_effect
        def replace(cmd, **kw):
            captured(cmd, **kw)
            tool = Path(cmd[0])
            tool.parent.chmod(0o755)
            tool.rename(tool.with_suffix(".moved"))
            tool.write_bytes(b"replacement must never be used")
            self.assertEqual(Path(kw["executable"]).read_bytes(), self.host_elf+b"amd64")
        self.run_tool.side_effect = replace
        with self.assertRaises(SystemExit):
            self.assemble(self.flags)
        self.run_tool.assert_called_once()
        self.assertFalse(self.a.output.exists())

    def test_usign_refusal_is_not_an_apk_only_success(self):
        import subprocess
        self.run_tool.side_effect = subprocess.CalledProcessError(1, ["usign", "-V"])
        with self.assertRaises(SystemExit):
            self.assemble(self.flags)
        self.run_tool.assert_called_once()
        self.assertFalse(self.a.output.exists())

    def test_replaced_after_provisional_verification_blocks_join(self):
        old = self.check["verify_candidate"]
        def changed(*args, **kw):
            result = old(*args, **kw)
            f = self.feed/"x86_64/Packages.sig"
            f.write_bytes(f.read_bytes())
            return result
        with patch.dict(self.check, verify_candidate=changed), self.assertRaises(SystemExit):
            self.assemble(self.flags)
        self.assertEqual(self.run_tool.call_count, 2)
        self.assertFalse(self.a.output.exists())


if __name__ == "__main__":
    unittest.main()
