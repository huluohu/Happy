"""Mocks the signing boundary, never executes a vendor tool or uses keys."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from test_signed_apk import apk
from test_stage import executable


def shape(target, version, fault=None, *, package_list, staged_docs):
    acl = lambda mode: {"user": "root", "group": "root", "mode": mode}
    helper = apk.STAGE.split_reader()
    config = (apk.ROOT / "files/happy.config").read_bytes()

    def file(name, data, mode=0o644):
        return {"name": name, "size": len(data), "mtime": 0,
                "acl": acl(mode), "hash": hashlib.sha256(data).hexdigest()}

    h = file("openwrt-split-uci.uc", helper)
    cfg = file("happy", config)
    # Same field shape and an unnamed root as actual stock 7e adbdump.
    meta = {"info": {"name": "happy", "version": version, "arch": apk.APK_ARCH[target],
                     "origin": "happy", "license": "LicenseRef-Happy",
                     "description": "Happy native private network management",
                     "depends": sorted(apk.APK_RUNTIME_DEPENDS), "hashes": "a" * 40},
            "paths": [{"acl": acl(0o755)},
                      *({"name": d, "acl": acl(0o755)} for d in ("etc", "usr", "usr/libexec")),
                      {"name": "usr/libexec/happy", "acl": acl(0o755), "files": [h]},
                      {"name": "etc/config", "acl": acl(0o755), "files": [cfg]}]}
    closure = {
        "executable": ("usr/sbin", "happy", executable(62 if target == "linux-amd64" else 183), 0o755),
        "init": ("etc/init.d", "happy", (apk.ROOT / "files/happy.init").read_bytes(), 0o755),
        "conffiles": ("lib/apk/packages", "happy.conffiles", b"/etc/config/happy\n", 0o644),
        "package-list": ("lib/apk/packages", "happy.list", package_list, 0o644),
        "conffiles-static": ("lib/apk/packages", "happy.conffiles_static",
                            ("/etc/config/happy " + hashlib.sha256(config).hexdigest() + "\n").encode(), 0o644),
    }
    all_dirs = {e.get("name", ""): e for e in meta["paths"]}
    for label, (directory, name, content, mode) in closure.items():
        pieces = directory.split("/")
        for n in range(1, len(pieces) + 1):
            d = "/".join(pieces[:n])
            if d not in all_dirs:
                entry = {"name": d, "acl": acl(0o755)}
                all_dirs[d] = entry
                meta["paths"].append(entry)
        if fault == "missing-" + label:
            continue
        member = file(name, content, mode)
        if fault == "wrong-" + label:
            member["hash"] = "c" * 64
        if fault == "wrong-mode-" + label:
            member["acl"]["mode"] = 0o600
        if fault == "wrong-size-" + label:
            member["size"] += 1
        all_dirs[directory].setdefault("files", []).append(member)
    for name, content in staged_docs.items():
        directory, _, basename = name.rpartition("/")
        parts = directory.split("/")
        for n in range(1, len(parts) + 1):
            d = "/".join(parts[:n])
            if d not in all_dirs:
                entry = {"name": d, "acl": acl(0o755)}
                all_dirs[d] = entry
                meta["paths"].append(entry)
        if fault != "missing-doc" or not name.endswith("/manifest.json"):
            all_dirs[directory].setdefault("files", []).append(file(basename, content))
    if fault in ("notice-equal-size-substitution", "notice-wrong-mode", "manifest-equal-size-substitution",
                 "notice-wrong-owner"):
        selected = "manifest.json" if fault.startswith("manifest") else "THIRD_PARTY_NOTICES.md"
        notice, = (f for f in all_dirs["usr/share/doc/happy"]["files"] if f["name"] == selected)
        if fault.endswith("substitution"):
            original = staged_docs["usr/share/doc/happy/" + selected]
            different = bytes([original[0] ^ 1]) + original[1:]
            notice["hash"] = hashlib.sha256(different).hexdigest()
        elif fault.endswith("mode"):
            notice["acl"]["mode"] = 0o600
        else:
            notice["acl"]["user"] = "happy"
    meta["info"]["installed-size"] = sum(
        member["size"] for directory in meta["paths"] for member in directory.get("files", [])
    )
    unexpected_info = {
        "unexpected-provides": ("provides", ["private-fixture=1"]),
        "unexpected-replaces": ("replaces", ["private-fixture"]),
        "unexpected-install-if": ("install-if", ["private-fixture"]),
        "unknown-info": ("test-unknown", True),
        "wrong-description": ("description", "fixture text differs"),
        "invalid-package-hash": ("hashes", "not-a-stock-package-digest"),
    }
    if fault in unexpected_info:
        field, value = unexpected_info[fault]
        meta["info"][field] = value
    if fault == "missing-description":
        del meta["info"]["description"]
    elif fault == "missing-package-hash":
        del meta["info"]["hashes"]
    if fault == "missing-installed-size":
        del meta["info"]["installed-size"]
    elif fault == "understated-installed-size":
        meta["info"]["installed-size"] -= 1
    elif fault == "overstated-installed-size":
        meta["info"]["installed-size"] += 1
    elif fault == "noninteger-installed-size":
        meta["info"]["installed-size"] = str(meta["info"]["installed-size"])
    elif fault == "wrong-doc-size-with-same-total":
        files = all_dirs["usr/share/doc/happy"]["files"]
        files[0]["size"] += 1
        files[1]["size"] -= 1
    if fault == "extra-runtime-file":
        meta["paths"].append({"name": "etc/rc.d", "acl": acl(0o755),
                              "files": [file("synthetic-unexpected", b"not executed", 0o755)]})
    elif fault == "extra-directory":
        meta["paths"].append({"name": "etc/unexpected", "acl": acl(0o755)})
    elif fault == "extra-existing-directory-file":
        all_dirs["usr/sbin"]["files"].append(file("unexpected", b"not executed", 0o755))
    if fault == "missing-helper":
        meta["paths"][4]["files"].clear()
    elif fault == "wrong-helper-mode":
        h["acl"]["mode"] = 0o777
    elif fault == "wrong-helper-owner":
        h["acl"]["user"] = "happy"
    elif fault == "wrong-helper-hash":
        h["hash"] = "b" * 64
    elif fault == "wrong-dependencies":
        meta["info"]["depends"].remove("ucode-mod-uci")
    elif fault == "missing-runtime-timeout":
        meta["info"]["depends"].remove("coreutils-timeout")
    elif fault == "extra-dependency":
        meta["info"]["depends"].append("unrelated")
    elif fault == "wrong-name":
        meta["info"]["name"] = "other"
    elif fault == "wrong-version":
        meta["info"]["version"] = "0.1.2-r4"
    elif fault == "wrong-arch":
        meta["info"]["arch"] = "x86"
    elif fault == "wrong-config":
        cfg["hash"] = hashlib.sha256(config.replace(b"enabled '0'", b"enabled '1'")).hexdigest()
    elif fault == "duplicate-dir":
        meta["paths"].append(meta["paths"][4])
    elif fault == "duplicate-file":
        meta["paths"][4]["files"].append(h)
    elif fault == "directory-alias":
        meta["paths"][4]["name"] = "usr/libexec//happy"
    elif fault == "traversal":
        meta["paths"][4]["name"] = "usr/libexec/other/../happy"
    elif fault == "directory-file-collision":
        meta["paths"][3]["files"] = [file("happy", helper)]
    elif fault == "link":
        h["target"] = "somewhere"
    elif fault == "script":
        meta["scripts"] = {}
    raw = json.dumps(meta).encode()
    if fault == "duplicate-key":
        raw = raw.replace(b'"version":', b'"version":"old", "version":', 1)
    return raw


class ExactCurrentAPKReadback(unittest.TestCase):
    def invoke(self, fault, target):
        version = "0.1.2-r5"
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            tool = td / "host"
            (tool / "bin").mkdir(parents=True)
            (tool / "lib").mkdir()
            for name in ("apk", "fakeroot", "faked"):
                f = tool / "bin" / name
                f.write_bytes(b"not executed")
                f.chmod(0o700)
            (tool / "lib/libfakeroot.so").write_bytes(b"not executed")
            binary = td / "fixture-elf"
            binary.write_bytes(executable(62 if target == "linux-amd64" else 183))
            pub = td / "synthetic-public-data"
            pub.write_bytes(b"not a public key")
            output = td / "candidate.apk"
            signed_bytes = b"only a mock result"
            seen = []
            witness = {}

            def stub(argv, **kwargs):
                if "mkpkg" in argv:
                    seen.append("mkpkg")
                    if fault == "required-runtime-timeout":
                        info = [argv[i + 1] for i, value in enumerate(argv) if value == "--info"]
                        deps, = (row.removeprefix("depends:").split() for row in info if row.startswith("depends:"))
                        self.assertEqual(deps.count("coreutils-timeout"), 1)
                    witness["scratch"] = Path(argv[argv.index("--output") + 1])
                    witness["scratch"].write_bytes(signed_bytes)
                    staged = Path(argv[argv.index("--files") + 1])
                    witness["package_list"] = (staged / "lib/apk/packages/happy.list").read_bytes()
                    docs = staged / "usr/share/doc/happy"
                    witness["staged_docs"] = {p.relative_to(staged).as_posix(): p.read_bytes()
                                              for p in docs.rglob("*") if p.is_file()}
                elif "verify" in argv:
                    seen.append("verify")
                    self.assertEqual(argv[0], str(tool / "bin/apk"))
                    witness["fd"], = kwargs["pass_fds"]
                    self.assertEqual(argv[-1], f"/proc/self/fd/{witness['fd']}")
                    self.assertEqual(Path(argv[-1]).read_bytes(), signed_bytes)
                    witness["offline"] = argv[1:-2]
                    if fault == "bad-signature":
                        raise subprocess.CalledProcessError(1, argv)
                else:
                    self.fail("unexpected tool request")
                return subprocess.CompletedProcess(argv, 0)

            def adbdump(argv, env, fd):
                seen.append("adbdump")
                self.assertEqual(fd, witness["fd"])
                self.assertEqual(argv[-1], f"/proc/self/fd/{fd}")
                self.assertEqual(argv[0], str(tool / "bin/apk"))
                self.assertEqual(argv[1:-4], witness["offline"])
                self.assertIn("--no-network", argv)
                self.assertIn("--no-cache", argv)
                self.assertIn("--no-logfile", argv)
                self.assertNotIn("--allow-untrusted", argv)
                self.assertEqual(Path(argv[-1]).read_bytes(), signed_bytes)
                if fault == "changed-inode":
                    witness["scratch"].unlink()
                    witness["scratch"].write_bytes(signed_bytes)
                if fault == "changed-bytes":
                    witness["scratch"].write_bytes(b"tampered mock body")
                if fault == "grew":
                    with witness["scratch"].open("ab") as stream:
                        stream.write(b"extra")
                if fault == "shortened":
                    witness["scratch"].write_bytes(b"short")
                if fault == "oversize":
                    return bytes(apk.MAX_ADBDUMP + 1)
                if fault == "timeout":
                    raise subprocess.TimeoutExpired(argv, 25)
                return shape(target, version, fault, package_list=witness["package_list"],
                             staged_docs=witness["staged_docs"])

            with mock.patch.object(apk.subprocess, "run", side_effect=stub), \
                 mock.patch.object(apk, "bounded_adbdump", side_effect=adbdump), \
                 mock.patch.object(apk, "read_signing_key", return_value=b"mock token, not a key"):
                args = (binary, hashlib.sha256(binary.read_bytes()).hexdigest(), version,
                        tool, td / "unused-private-input", pub, output, target)
                if fault and fault != "required-runtime-timeout":
                    with self.assertRaises((ValueError, subprocess.SubprocessError)):
                        apk.build(*args)
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(apk.build(*args), hashlib.sha256(signed_bytes).hexdigest())
                    self.assertEqual(output.read_bytes(), signed_bytes)
            self.assertEqual(seen, ["mkpkg", "verify"] if fault == "bad-signature"
                             else ["mkpkg", "verify", "adbdump"])

    def test_current_signed_profile_both_arches(self):
        for target in ("linux-amd64", "linux-arm64"):
            with self.subTest(target=target):
                self.invoke(None, target)

    def test_stock_https_timeout_is_required_by_both_apk_profiles(self):
        for target in ("linux-amd64", "linux-arm64"):
            with self.subTest(target=target, phase="builder"):
                self.invoke("required-runtime-timeout", target)
            with self.subTest(target=target, phase="missing signed dependency"):
                self.invoke("missing-runtime-timeout", target)

    def test_no_publication_for_failed_or_mismatched_current_profile(self):
        for fault in ("bad-signature", "missing-helper", "wrong-helper-mode", "wrong-helper-owner",
                      "wrong-helper-hash", "wrong-dependencies", "extra-dependency", "wrong-name",
                      "wrong-version", "wrong-arch", "wrong-config", "duplicate-dir", "duplicate-file",
                      "directory-alias", "traversal", "duplicate-key", "directory-file-collision",
                      "link", "script", "changed-inode", "changed-bytes", "grew", "shortened", "oversize", "timeout"):
            with self.subTest(fault=fault):
                self.invoke(fault, "linux-amd64")

    def test_missing_or_changed_staged_package_closure_is_refused(self):
        for name in ("executable", "init", "conffiles", "conffiles-static", "package-list"):
            for kind in ("missing", "wrong", "wrong-mode", "wrong-size"):
                with self.subTest(member=name, fault=kind):
                    self.invoke(kind + "-" + name, "linux-amd64")

    def test_no_publication_if_stock_payload_roster_differs_from_stage(self):
        for fault in ("extra-runtime-file", "extra-directory", "extra-existing-directory-file", "missing-doc"):
            with self.subTest(fault=fault):
                self.invoke(fault, "linux-arm64")

    def test_signed_info_is_exact_and_has_no_implicit_package_actions(self):
        for target in ("linux-amd64", "linux-arm64"):
            for fault in ("unexpected-provides", "unexpected-replaces", "unexpected-install-if",
                          "unknown-info", "wrong-description", "missing-description",
                          "invalid-package-hash", "missing-package-hash"):
                with self.subTest(target=target, fault=fault):
                    self.invoke(fault, target)

    def test_installed_size_matches_staged_regular_file_bytes(self):
        for target in ("linux-amd64", "linux-arm64"):
            for fault in ("missing-installed-size", "understated-installed-size", "overstated-installed-size",
                          "noninteger-installed-size", "wrong-doc-size-with-same-total"):
                with self.subTest(target=target, fault=fault):
                    self.invoke(fault, target)

    def test_no_publication_if_signed_license_or_manifest_custody_differs(self):
        for target in ("linux-amd64", "linux-arm64"):
            for fault in ("notice-equal-size-substitution", "notice-wrong-mode", "notice-wrong-owner",
                          "manifest-equal-size-substitution"):
                with self.subTest(target=target, fault=fault):
                    self.invoke(fault, target)

    def test_fd_hash_reads_only_initial_size_plus_growth_sentinel(self):
        class CountingStream(io.BytesIO):
            bytes_read = 0

            def read(self, size):
                assert 0 < size <= 1 << 20
                out = super().read(size)
                self.bytes_read += len(out)
                return out

        pinned = b"a" * ((1 << 20) + 3)
        stream = CountingStream(pinned)
        self.assertEqual(apk.bounded_fd_sha256(stream, len(pinned)), hashlib.sha256(pinned).hexdigest())
        self.assertEqual(stream.bytes_read, len(pinned))
        stream = CountingStream(pinned + b"x" * (2 << 20))
        with self.assertRaisesRegex(ValueError, "grew"):
            apk.bounded_fd_sha256(stream, len(pinned))
        self.assertEqual(stream.bytes_read, len(pinned) + 1)
        stream = CountingStream(pinned[:-1])
        with self.assertRaisesRegex(ValueError, "shortened"):
            apk.bounded_fd_sha256(stream, len(pinned))
        self.assertEqual(stream.bytes_read, len(pinned) - 1)

    def test_readback_bounds_as_output_arrives(self):
        with open(os.devnull, "rb") as data:
            env = {"PATH": os.defpath, "LC_ALL": "C"}
            py = [sys.executable, "-B", "-c"]
            self.assertEqual(apk.bounded_adbdump(py + ["print('small',end='')"], env, data.fileno(),
                                                 timeout=3, limit=5), b"small")
            with self.assertRaisesRegex(ValueError, "readback bound"):
                apk.bounded_adbdump(py + ["print('a'*16384)"], env, data.fileno(),
                                    timeout=3, limit=128)
            with self.assertRaises(subprocess.TimeoutExpired):
                apk.bounded_adbdump(py + ["import time; time.sleep(3)"], env, data.fileno(),
                                    timeout=.15, limit=128)
