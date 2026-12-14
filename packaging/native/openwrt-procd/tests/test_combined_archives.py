"""Relocated four-product reader: real CLI/layout, synthetic tools, no signer."""
import hashlib
import io
import unittest
from unittest.mock import patch

import test_native_apks as native


class CombinedArchives(unittest.TestCase):
    def test_official_apk_index_build(self):
        self.check_indexes(apks_only=True)

    def test_official_combined_index_build(self):
        self.check_indexes(apks_only=False)

    def check_indexes(self, *, apks_only):
        fixture = native.NativeAPKs()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        original = fixture.indexes(apks_only=apks_only)
        mode = "--build-apk-indexes" if apks_only else "--build-indexes"
        pair = native.pair
        select = dict(original, imagebuilder_release="25.12.6")
        pins = {}
        for arch, (name, _) in pair.OFFICIAL.items():
            del select[arch+"_host"]
            data = native.APKPairCLI().image_tar(arch)
            source = fixture.root/name
            source.write_bytes(data)
            pins[arch] = name, hashlib.sha256(data).hexdigest()
            select[arch+"_imagebuilder"] = source
        project = pair._official_hosts
        seen = []

        def capture(options, scope):
            project(options, scope)
            for arch in pins:
                host = options[arch+"_host"]
                self.assertEqual((host/"bin/.apk.bin").read_bytes(), arch.encode())
                if not apks_only:
                    self.assertEqual(options["ipk_"+arch+"_host"], original["ipk_"+arch+"_host"])
                original[arch+"_host"] = host
                seen.append(host)

        def refuse(options):
            fixture.index_cli(options, mode=mode, reject=True)
            self.assertFalse(select["output"].exists())

        with patch.object(pair, "_zstd_reader", side_effect=io.BytesIO) as decode, \
                patch.object(pair, "_official_hosts", side_effect=capture):
            refuse(select)  # the controlled tar cannot match the published pins
            with patch.dict(pair.OFFICIAL, pins):
                refuse(dict(select, receipt_sha256="a"*64))
                refuse(dict(select, amd64_host=fixture.root))
                refuse(dict(select, index_signing_key=select["amd64_imagebuilder"]))
                for field in ("index_signing_key", "index_public_key_sha256", "arm64_imagebuilder"):
                    refuse({k:v for k,v in select.items() if k != field})
                if not apks_only:
                    refuse(dict(select, ipk_receipt_sha256="b"*64))
                    refuse(dict(select, ipk_arm64_host=select["ipk_amd64_host"]))
                decode.assert_not_called()
                refuse(dict(select, index_public_key_sha256="d"*64))
                self.assertFalse(fixture.signs)
                fixture.reject_index = True
                refuse(select)
                self.assertEqual(len(fixture.index_checks), 2)
                fixture.reject_index = False
                fixture.index_checks.clear()
                fixture.signs.clear()
                output = fixture.index_cli(select, mode=mode)
                self.assertEqual(len(fixture.signs), 2)
                self.assertEqual(set(fixture.index_checks), {str(p/"bin/apk") for p in seen[-2:]})
                self.assertEqual(output.splitlines(), [
                    "openwrt_index_sha256 "+label+" "+pair.native.digest(select["output"]/label/"packages.adb")
                    for label in ("x86_64", "aarch64_generic")])
        self.assertEqual(len(seen), 6)
        self.assertTrue(all(not p.exists() for p in seen))

    def test_exact_receipts_before_projection_and_both_toolchains_required(self):
        fixture = native.NativeAPKs()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        original, tool = fixture.received()
        pair = native.pair
        select = dict(original, imagebuilder_release="25.12.6")
        pins = {}
        for arch, (name, _) in pair.OFFICIAL.items():
            del select[arch+"_host"]
            data = native.APKPairCLI().image_tar(arch)
            source = fixture.root/name
            source.write_bytes(data)
            pins[arch] = name, hashlib.sha256(data).hexdigest()
            select[arch+"_imagebuilder"] = source
        project = pair._official_hosts
        seen = []

        def capture(options, scope):
            project(options, scope)
            for arch in pins:
                host = options[arch+"_host"]
                self.assertEqual((host/"bin/.apk.bin").read_bytes(), arch.encode())
                self.assertEqual(options["ipk_"+arch+"_host"], original["ipk_"+arch+"_host"])
                original[arch+"_host"] = host  # path expected by the synthetic APK verifier
                seen.append(host)

        def read(options, reject=True):
            return fixture.index_cli(options, reject=reject, mode="--verify")

        def snapshot():
            return {p:pair.apk.STAGE.input_stamp(p.lstat()) for p in fixture.output.rglob("*")}

        before = snapshot()
        with patch.object(pair, "_zstd_reader", side_effect=io.BytesIO) as decode, \
                patch.object(pair, "_official_hosts", side_effect=capture):
            read(select)  # synthetic archive bytes must not match real published pins
            with patch.dict(pair.OFFICIAL, pins):
                for field in ("ipk_amd64_host", "ipk_arm64_host", "arm64_imagebuilder",
                              "ipk_public_key_sha256", "ipk_receipt_sha256"):
                    read({k:v for k,v in select.items() if k != field})
                read(dict(select, receipt_sha256="b"*64))
                read(dict(select, ipk_receipt_sha256="c"*64))
                read(dict(select, amd64_host=fixture.root))
                read(dict(select, ipk_arm64_host=select["ipk_amd64_host"]))
                decode.assert_not_called()
                tool.assert_not_called()
                self.assertEqual(read(select, reject=False).split(), [
                    "verified_openwrt_pair_sha256", select["receipt_sha256"],
                    "verified_openwrt_ipk_pair_sha256", select["ipk_receipt_sha256"]])
                self.assertEqual(tool.call_count, 4)
                self.assertEqual([call.args[0][1] for call in tool.call_args_list[:2]], ["-V", "-V"])
                self.assertEqual(decode.call_count, 2)
                tool.reset_mock()
                read(dict(select, ipk_public_key_sha256="d"*64))
                tool.assert_not_called()
        self.assertTrue(seen)
        self.assertTrue(all(not host.exists() for host in seen))
        self.assertEqual(snapshot(), before)
