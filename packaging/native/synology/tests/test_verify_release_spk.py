"""Check offline first-install receipts against synthetic SPKs. Never run a hook."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
STAGE = runpy.run_path(str(HERE/"prepare-stage.py"))
SPK = STAGE["SPK"]
VERSION = "1.2.3-7"
TARGETS = {"amd64": "x86_64", "arm64": "armv8"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def elf(machine):
    entry = 0x400078
    raw = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI", 2, machine, 1) + bytes(40))
    struct.pack_into("<QQ", raw, 24, entry, 64)
    struct.pack_into("<HHH", raw, 52, 64, 56, 1)
    return raw + struct.pack("<IIQQQQQQ", 1, 5, 120, entry, 0, 1, 1, 4096) + b"\0"


class VerifyReleaseSPK(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pair = dict(source="a"*40, tree="b"*40, binaries={}, artifacts=[])
        self.files = {}
        for name, pixels in SPK.ICONS.items():
            (self.root/name).write_bytes(
                b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"+struct.pack(">II", pixels, pixels)+bytes(9))
        for arch, target in TARGETS.items():
            bin = elf(SPK.MACHINES[arch])
            row = dict(version=VERSION, minimumDSM="7.0-40314", dsmArch=target,
                       revision=self.pair["source"], tree=self.pair["tree"], binarySHA256=digest(bin))
            content = STAGE["generated_content"](bin, row, self.root)
            archive = io.BytesIO()
            SPK.write_envelope(archive, content)
            path = self.root/f"Happy-{VERSION}-{target}.spk"
            path.write_bytes(archive.getvalue())
            self.files[target] = path
            self.pair["binaries"][arch] = digest(bin)
            self.pair["artifacts"].append(dict(platform="dsm", architecture=arch,
                path="/original/runner/path-not-mounted/"+path.name, sha256=digest(archive.getvalue())))

    def run_check(self, target, **kwargs):
        path = kwargs.get("path", self.files[target])
        pair = self.root/"dsm-pair.json"
        pair.write_bytes(json.dumps(self.pair).encode())
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        result = subprocess.run([sys.executable, "-IBS", str(HERE/"verify-release-spk.py"),
            "--spk", str(path), "--spk-sha256", kwargs.get("spk_pin", digest(path.read_bytes())),
            "--pair", str(pair), "--pair-sha256", kwargs.get("pair_pin", digest(pair.read_bytes())),
            "--dsm-arch", target, "--version", kwargs.get("version", VERSION)],
            capture_output=True, text=True, timeout=8)
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})
        return result

    def test_selected_spk_supplies_the_elf_pin_without_peer_or_producer_paths(self):
        for arch, target in TARGETS.items():
            with self.subTest(target=target):
                peer = next(p for k, p in self.files.items() if k != target)
                hidden = peer.with_suffix(".absent")
                peer.rename(hidden)
                try:
                    result = self.run_check(target)
                finally:
                    hidden.rename(peer)
                self.assertEqual(result.returncode, 0, result.stderr)
                out = json.loads(result.stdout)
                self.assertEqual(out["binarySHA256"], self.pair["binaries"][arch])
                self.assertEqual((out["version"], out["dsmArch"], out["elfArch"]), (VERSION, target, arch))
                self.assertEqual(out["scope"], "offline_release_spk_readback")
                self.assertFalse(out["installationVerified"])
                self.assertNotIn("path", out)

    def test_refuses_wrong_inputs_without_returning_an_elf_pin(self):
        for fault in (
                {"spk_pin": "f"*64}, {"pair_pin": "f"*64}, {"version": "1.2.3-8"},
                {"path": self.files["armv8"]}):
            with self.subTest(fault=fault):
                result = self.run_check("x86_64", **fault)
                self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
        self.pair["binaries"]["amd64"] = "e"*64
        result = self.run_check("x86_64")
        self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
        self.assertIn("refused", result.stderr.lower())


    def formal_check(self, target, fault=None):
        tag = "v1.2.3"
        pair = json.loads(json.dumps(self.pair))
        selected = self.files[target]
        with tempfile.TemporaryDirectory(dir=self.root) as raw:
            directory = Path(raw)
            build = 8 if fault in ("build", "renamed-archive") else 7
            if fault == "renamed-archive":
                for row in pair["artifacts"]:
                    row["path"] = row["path"].replace("-7-", "-8-")
                selected = selected.with_name(selected.name.replace("-7-", "-8-"))
            local_spk = directory/selected.name
            local_spk.write_bytes(self.files[target].read_bytes())
            profile = fault in ("profile", "profile-missing", "profile-unknown", "profile-pin", "profile-extra",
                                "profile-altered-package")
            if fault == "unattested-profile" or (profile and fault != "profile-missing"):
                arch = next(key for key, value in TARGETS.items() if value == target)
                binary = elf(SPK.MACHINES[arch])
                review = dict(version=VERSION, minimumDSM="7.0-40314", dsmArch=target,
                              revision=pair["source"], tree=pair["tree"], binarySHA256=digest(binary))
                original = STAGE["readback_members"]
                def altered(*args, **kwargs):
                    return tuple((name, mode, data + b"\n# alternate bytes\n" if i == 0 else data)
                                 for i, (name, mode, data) in enumerate(original(*args, **kwargs)))
                stage_globals = STAGE["generated_content"].__globals__
                stage_globals["readback_members"] = (altered if fault == "profile-altered-package" else original)
                try:
                    content = STAGE["generated_content"](binary, review, self.root, stage_readback=True)
                finally:
                    stage_globals["readback_members"] = original
                with local_spk.open("wb") as stream:
                    SPK.write_envelope(stream, content)
                next(row for row in pair["artifacts"] if row["architecture"] == arch)["sha256"] = digest(
                    local_spk.read_bytes())
            local_pair = directory/"dsm-pair.json"
            local_pair.write_text(json.dumps(pair))
            assets = {Path(row["path"]).name: row["sha256"] for row in pair["artifacts"]}
            assets.update({"dsm-pair.json":digest(local_pair.read_bytes()),
                           "Some-other-platform.zip":"4"*64})
            manifest = dict(version=tag, mode="release", openwrtSigned=True,
                            nasSigned=False, qnapFreshOnly=True, dsmBuild=build,
                            sourceCommit=pair["source"], sourceTree=pair["tree"],
                            products=pair["binaries"].copy(), files=assets)
            if profile:
                members = {name:digest(data) for name, _, data in STAGE["readback_members"]()}
                if fault == "profile-extra":
                    members["extra.py"] = "f"*64
                if fault == "profile-pin":
                    members[next(iter(members))] = "f"*64
                manifest["dsmReadback"] = dict(profile=("wrong" if fault == "profile-unknown"
                    else STAGE["READBACK_PROFILE"]), members=members)
            if fault == "source":
                manifest["sourceCommit"] = "c"*40
            if fault == "tree":
                manifest["sourceTree"] = "d"*40
            if fault == "product":
                manifest["products"][next(k for k, v in TARGETS.items() if v == target)] = "d"*64
            if fault == "preview":
                manifest["mode"] = "dry-run"
            if fault == "wrong-signed-policy":
                manifest["nasSigned"] = True
            if fault == "peer-pin":
                name = next(k for k in assets if k.endswith(".spk") and k != local_spk.name)
                assets[name] = "d"*64
            meta = directory/"release.json"
            meta.write_text(json.dumps(manifest))
            checksums = directory/"SHA256SUMS.release"
            rows = dict(assets, **{"release.json":digest(meta.read_bytes())})
            checksums.write_text("".join(f"{rows[name]}  {name}\n" for name in sorted(rows)))
            if fault == "duplicate":
                checksums.write_text(checksums.read_text()+f"{rows[local_spk.name]}  {local_spk.name}\n")
            seal = digest(checksums.read_bytes())
            altered = {"checksums":checksums, "manifest":meta, "pair":local_pair, "spk":local_spk}.get(fault)
            if altered is not None:
                with altered.open("ab") as stream:
                    stream.write(b"changed")
            args = ["--release-directory", str(directory),
                    "--release-tag", "v1.2.4" if fault == "tag" else tag,
                    "--dsm-arch", ("armv8" if target == "x86_64" else "x86_64") if fault == "arch" else target]
            if fault != "missing-seal":
                args.extend(["--release-seal-sha256", seal])
            if fault == "mixed-flags":
                args.extend(["--version", VERSION])
            before = {p: p.read_bytes() for p in directory.iterdir()}
            result = subprocess.run([sys.executable, "-IBS", str(HERE/"verify-release-spk.py"), *args],
                                    capture_output=True, text=True, timeout=8)
            self.assertEqual(before, {p: p.read_bytes() for p in directory.iterdir()})
            return result, seal

    def test_formal_release_checks_each_selected_spk_without_peer_or_host_effect(self):
        for arch, target in TARGETS.items():
            with self.subTest(target=target):
                result, seal = self.formal_check(target)
                self.assertEqual(result.returncode, 0, result.stderr)
                out = json.loads(result.stdout)
                self.assertEqual((out["releaseTag"], out["releaseSealSHA256"]), ("v1.2.3", seal))
                self.assertEqual((out["version"], out["dsmArch"], out["elfArch"]), (VERSION, target, arch))
                self.assertEqual(out["binarySHA256"], self.pair["binaries"][arch])
                self.assertIs(out["signatureVerified"], False)
                self.assertIs(out["installationVerified"], False)
                self.assertNotIn("dsmReadback", out)

    def test_formal_staged_readback_verified_for_selected_architecture(self):
        for target in TARGETS.values():
            with self.subTest(target=target):
                result, _ = self.formal_check(target, "profile")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["dsmReadback"], STAGE["READBACK_PROFILE"])

    def test_historical_formal_staged_package_does_not_claim_profile(self):
        result, _ = self.formal_check("x86_64", "unattested-profile")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("dsmReadback", json.loads(result.stdout))

    def test_formal_staged_readback_refuses_resealed_mismatch(self):
        for fault in ("profile-missing", "profile-unknown", "profile-pin", "profile-extra", "profile-altered-package"):
            with self.subTest(fault=fault):
                result, _ = self.formal_check("x86_64", fault)
                self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)

    def test_formal_release_refuses_wrong_identity_or_tampered_inputs(self):
        for fault in ("build", "renamed-archive", "source", "tree", "product", "preview", "wrong-signed-policy",
                      "peer-pin", "duplicate", "checksums", "manifest", "pair", "spk", "tag", "arch",
                      "missing-seal", "mixed-flags"):
            with self.subTest(fault=fault):
                result, _ = self.formal_check("x86_64", fault)
                code = 2 if fault in ("missing-seal", "mixed-flags") else 1
                self.assertEqual((result.returncode, result.stdout), (code, ""), result.stderr)


if __name__ == "__main__":
    unittest.main()
