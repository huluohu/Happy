"""Real local OpenSSL, disposable in-memory test keys, synthetic non-installable packages."""
import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

QNAP = Path(__file__).resolve().parents[1]
fixture = runpy.run_path(str(QNAP.parents[2]/"scripts/test-join-platform-cohort.py"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.unsigned, self.signed = self.base/"unsigned", self.base/"signed"
        for folder in (self.unsigned, self.signed):
            folder.mkdir(mode=0o700)
        self.fds = []
        self.certs = {}
        for name in ("root", "other", "publisher", "second"):
            fd = os.memfd_create("fixture")
            self.addCleanup(os.close, fd)
            self.fds.append(fd)
            key = f"/proc/self/fd/{fd}"
            cert = self.base/name
            self.certs[name] = (str(cert), key)
            request = ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                       "-noenc", "-keyout", key, "-subj", "/CN=fixture-"+name]
            if name in ("root", "other"):
                self.ssl(*request, "-x509", "-days", "1", "-out", str(cert),
                         "-addext", "basicConstraints=critical,CA:true", "-addext", "keyUsage=critical,keyCertSign")
            else:
                ca, ca_key = self.certs["root"]
                ext = self.base/"extensions"
                ext.write_text("basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n"
                               "extendedKeyUsage=codeSigning\n")
                self.ssl("x509", "-req", "-CA", ca, "-CAkey", ca_key, "-set_serial", str(len(self.fds)),
                         "-days", "1", "-extfile", str(ext), "-out", str(cert), data=self.ssl(*request))
        self.args = dict(pair=self.unsigned/"qnap-pair.json", signed_dir=self.signed, version="1.0",
                         minimum_qts="5.1.0", revision="a"*40, tree="b"*40)
        for name, label in (("root", "root_ca"), ("publisher", "signer")):
            self.args[label] = self.base/name
            self.args[label+"_der_sha256"] = self.pin(name)
        self.files = {}
        self.make_pair()

    def pin(self, name):
        return sha(self.ssl("x509", "-in", self.certs[name][0], "-outform", "DER"))

    def ssl(self, *cmd, data=b""):
        return subprocess.run(["/usr/bin/openssl", *cmd], input=data, pass_fds=self.fds, cwd=self.base,
                              capture_output=True, check=True, timeout=10, env={"LANG":"C"}).stdout

    def make_pair(self, mismatch=None):
        receipt = dict(source="a"*40, tree="b"*40, artifacts=[], binaries={})
        for arch, suffix, machine in (("amd64","x86_64",62), ("arm64","arm_64",183)):
            product = b"\x7fELF\x02\x01"+bytes(12)+bytes([machine, 0])
            payload = fixture["single_qpkg"](arch, product, changed=mismatch if arch == "arm64" else None)
            name = f"Happy_1.0_{suffix}.qpkg"
            self.files[arch] = name
            (self.unsigned/name).write_bytes(payload)
            receipt["binaries"][arch] = self.args[arch+"_sha256"] = sha(product)
            receipt["artifacts"].append(dict(platform="qnap", architecture=arch,
                path="/absent/"+name, qdkFormat="native-fresh-pair-v1", sha256=sha(payload)))
            self.wrap(arch)
        raw = json.dumps(receipt).encode()
        self.args["pair"].write_bytes(raw)
        self.args["receipt_sha256"] = sha(raw)

    def wrap(self, arch, *, signer="publisher", extra=(), detached=False, other_digest=False, trailer=b""):
        name = self.files[arch]
        raw = (self.unsigned/name).read_bytes()
        msg = hashlib.sha1(raw[:-100]).digest()
        cert, key = self.certs[signer]
        cms = self.ssl("cms", "-sign", "-binary", "-signer", cert, "-inkey", key,
                       *([] if detached else ["-nodetach"]), *extra, data=bytes(20) if other_digest else msg)
        signed = raw[:-100]+b"QDK\xfe"+len(cms).to_bytes(4, "big")+cms+b"\xff"+trailer+raw[-100:]
        (self.signed/name).write_bytes(signed)
        self.args[arch+"_signed_sha256"] = sha(signed)

    def check(self, success=False, **changes):
        command = [sys.executable, "-IBS", str(QNAP/"verify-offline-pair.py")]
        for k,v in {**self.args, **changes}.items():
            command.extend(["--"+k.replace("_","-"), str(v)])
        r = subprocess.run(command, capture_output=True, timeout=15, cwd=self.base)
        if success:
            self.assertEqual(r.returncode, 0, r.stderr)
            receipt = json.loads(r.stdout)
            self.assertEqual(receipt["signerDERSHA256"], self.pin("publisher"))
            self.assertEqual(receipt["signedPackagesSHA256"],
                             {a:self.args[a+"_signed_sha256"] for a in self.files})
            self.assertFalse(receipt["releaseApproved"])
        else:
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertFalse(r.stdout)

    def test_real_two_architectures(self):
        self.check(True)

    def test_original_and_signed_pins_required(self):
        for field in ("receipt_sha256", "amd64_sha256", "arm64_sha256", "signer_der_sha256",
                      "root_ca_der_sha256", "amd64_signed_sha256", "arm64_signed_sha256", "tree", "revision"):
            with self.subTest(field=field):
                self.check(**{field:"0"*len(self.args[field])})
        self.check(version="1.1")
        self.check(minimum_qts="5.0.0")
        self.make_pair("minimum")
        self.check()

    def test_different_issuer_or_leaf(self):
        self.check(root_ca=self.base/"other", root_ca_der_sha256=self.pin("other"))
        self.wrap("arm64", signer="second")
        self.check()

    def test_single_embedded_leaf_only(self):
        self.wrap("arm64", extra=("-certfile", self.certs["second"][0]))
        self.check()
        self.wrap("arm64", extra=("-signer", self.certs["second"][0], "-inkey", self.certs["second"][1]))
        self.check()
        self.wrap("arm64", detached=True)
        self.check()
        self.wrap("arm64", other_digest=True)
        self.check()

    def test_canonical_cms_with_corrupt_signature_and_new_artifact_pin(self):
        path = self.signed/self.files["arm64"]
        signed = path.read_bytes()
        start = len((self.unsigned/path.name).read_bytes())-100
        head, body = signed[start+8:-101].split(b"\n\n", 1)
        der = bytearray(base64.b64decode(body))
        der[-1] ^= 1
        encoded = base64.b64encode(der)
        changed = head+b"\n\n"+b"\n".join(encoded[i:i+64] for i in range(0,len(encoded),64))+b"\n\n"
        self.assertEqual(len(changed), len(signed[start+8:-101]))
        self.assertEqual(self.ssl("cms", "-cmsout", "-outform", "SMIME", data=changed), changed)
        path.write_bytes(signed[:start+8]+changed+signed[-101:])
        self.check(arm64_signed_sha256=sha(path.read_bytes()))

    def test_extra_certificate_in_approved_file(self):
        path = self.base/"publisher"
        path.write_bytes(path.read_bytes()+(self.base/"second").read_bytes())
        self.check()

    def test_changed_layout_and_swapped_content(self):
        self.wrap("arm64", trailer=b"unexpected")
        self.check()
        p = self.signed/self.files["arm64"]
        p.write_bytes((self.signed/self.files["amd64"]).read_bytes())
        self.check(arm64_signed_sha256=sha(p.read_bytes()))
        self.wrap("arm64")
        p.write_bytes(p.read_bytes().replace(b"#!/bin/sh", b"#!/bin/xx", 1))
        self.check(arm64_signed_sha256=sha(p.read_bytes()))
