"""Owned producer fixtures. Real Linux and SPK readback, no APK tool or devices."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch


def digest(raw):
    return sha256(raw).hexdigest()


def archive(files, mode="w:gz"):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode=mode) as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return output.getvalue()


class Join(unittest.TestCase):
    def setUp(self):
        tool = runpy.run_path(str(Path(__file__).with_name("join-platform-cohort.py")))
        self.join = tool["join"]
        self.check = tool["check"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.a = argparse.Namespace(version="v1",dsm_pair=None, output=root/"draft", apk_root=root,
                                    native_checksums=root/"SHA256SUMS.linux")
        source, tree = "a"*40, "b"*40
        products = {a: b"\x7fELF\x02\x01"+bytes(12)+m.to_bytes(2, "little")+b"owned"
                    for a,m in (("amd64",62),("arm64",183))}
        records = []
        for arch, data in products.items():
            manifest = dict(arch=arch, sourceCommit=source, sourceTree=tree)
            raw = archive({"manifest.json":json.dumps(manifest).encode(), "happy":data})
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
            if row["platform"] in ("linux","dsm"):
                return verify(row,*args)
            if row["platform"] == "qnap":
                return dict(row, qpkgVersion=self.qpkg_versions[row["architecture"]])
            return row
        override = patch.dict(self.check["verify_candidate"].__globals__,
                              artifact=read, verify_fnos_receipt=lambda c,p: self.assertEqual(
                                  p, digest(self.a.fnos.read_bytes())))
        override.start()
        self.addCleanup(override.stop)

    def test_join_and_no_replace(self):
        self.join(self.a)
        data = self.a.output.read_bytes()
        self.assertEqual(len(self.seen),11)
        result = json.loads(data)
        self.assertEqual(len(result["artifacts"]),11)
        for r in result["artifacts"]:
            if r["platform"] == "qnap":
                self.assertEqual(r["qdkFormat"],"native-fresh-v1")
        with self.assertRaises(FileExistsError):
            self.join(self.a)
        self.assertEqual(data,self.a.output.read_bytes())

    def test_mixed_native_qpkg_versions_never_publish_a_draft(self):
        self.qpkg_versions["arm64"] = "1.1"
        with self.assertRaisesRegex(ValueError, "QPKG pair"):
            self.join(self.a)
        self.assertFalse(self.a.output.exists())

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


if __name__ == "__main__":
    unittest.main()
