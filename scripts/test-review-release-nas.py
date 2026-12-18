"""Offline fixtures only. No credentials, network, vendor binary or release."""
import argparse
import base64
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image

tool = runpy.run_path(str(Path(__file__).with_name("review-release-nas.py")))
sha = tool["spk"].pinned
review = tool["review"]
inert_elf = runpy.run_path(str(tool["builder"]["NATIVE"]/"synology/tests/test_source_pair.py"))["product"]
fnos_package = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/fnos/tests/test_stage_project.py"))["Project"].package
source = dict(sourceCommit="1"*40, sourceTree="2"*40, sourceDateEpoch=0)
tag = "v1.2.3"


class TestNASReview(unittest.TestCase):
    def setUp(self):
        self.fixture(False)

    def fixture(self, readback, **fnos_inputs):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.dest = root/"review"
        self.nas, self.desktop, icons = root/"nas", root/"desktop", root/"icons"
        for directory in self.nas, self.desktop, icons:
            directory.mkdir()
        for name, size in tool["icons"].items():
            image = Image.new("RGBA", (size, size))
            image.putpixel((0, 0), (1, 2, 3, 255))
            image.save(icons/name)
        products, archives, reviews = {}, {}, {}
        for arch, target in tool["dsm"].items():
            elf = inert_elf(tool["spk"].MACHINES[arch], 4)
            products[arch] = sha(elf)
            path = self.desktop/f"happy-native-{tag}-linux-{arch}.tar.gz"
            if arch == "amd64":
                # Match the native distribution projected by the real fnOS producer.
                fnos_package(argparse.Namespace(elf=elf, args=[path, None]), **fnos_inputs)
            else:
                with tarfile.open(path, "w:gz") as tar:
                    for name, data in (("manifest.json", json.dumps(dict(**source, os="linux", arch=arch,
                                  format="happy-native-linux-v1", files=[dict(path="happy", sha256=sha(elf))])).encode()),
                                       ("happy", elf)):
                        header = tarfile.TarInfo(name)
                        header.mode = 0o755 if name == "happy" else 0o644
                        header.size = len(data)
                        tar.addfile(header, io.BytesIO(data))
            archives[path.name] = sha(path.read_bytes())
            product = root/(arch+"-fixture")
            product.write_bytes(elf)
            product.chmod(0o755)
            proposal = tool["stage"]["prepare"](argparse.Namespace(
                binary=product, binary_sha256=products[arch], icons=icons, output=root/arch,
                version="1.2.3-9", dsm_arch=target, minimum_dsm="7.0-40314",
                revision=source["sourceCommit"], tree=source["sourceTree"], stage_readback=readback))
            reviews[arch] = dict(proposal=proposal, sha256=sha(tool["stage"]["encode"](proposal)))
        fnos = dict(small=sha((icons/"ICON.PNG").read_bytes()), large=sha((icons/"ICON_256.PNG").read_bytes()),
                    archive=archives[f"happy-native-{tag}-linux-amd64.tar.gz"])
        self.status = dict(format="happy-nas-release-v1", version=tag, dsmBuild=9, source=source["sourceCommit"],
                           tree=source["sourceTree"], binaries=products, reviews=dict(dsm=reviews, fnos=fnos),
                           reviewPNGs=tool["builder"]["review_pngs"](icons))
        if not fnos_inputs:
            staged = root/"fnos-stage"
            tool["builder"]["FNOS"]["project"]["stage"](
                self.desktop/f"happy-native-{tag}-linux-amd64.tar.gz", fnos["archive"],
                source["sourceCommit"], tag[1:], icons, fnos["small"], fnos["large"], staged,
                expected_epoch=source["sourceDateEpoch"])
            self.status["fnosReviewProject"] = tool["builder"]["fnos_review_project"](
                staged/"Happy.lock.json", source, tag[1:], fnos, products["amd64"])
            self.status.update(blocked={"fnos": "review required"}, artifacts={})
        if readback:
            self.status["dsmReadback"] = "staged-media-v2-read-only"
        self.base = dict(**source, version=tag, products=products, files=archives)
        self.args = argparse.Namespace(version=tag, desktop=self.desktop, nas=self.nas, output=self.dest)

    def run_review(self):
        (self.nas/"nas-status.json").write_text(json.dumps(self.status))
        (self.desktop/"desktop.json").write_text(json.dumps(self.base))
        with patch.dict(tool["native"], {"source_identity": lambda: source}):
            return review(self.args)

    def test_fnos_preview_review_feeds_approved_lock_cli_without_rearranging_inputs(self):
        self.run_review()
        raw = (self.dest/"Happy.lock.json").read_bytes()
        build = Path(__file__).resolve().parents[1]/"packaging/native/fnos/build-fpk.py"
        cli = runpy.run_path(str(build))["main"]
        args = ["--native-version", tag, "--fnpack", str(self.dest.parent/"fake-never-run"),
                "--reviewed-preview", str(self.dest), "--lock-sha256", sha(raw),
                "--output", str(self.dest.parent/"package")]
        calls = []
        def verify_build(**kwargs):
            self.assertEqual(kwargs["approved_lock"], raw)
            self.assertEqual(kwargs["icons"], self.dest)
            self.assertEqual(kwargs["reviewed_preview"], self.dest)
            check_output = cli.__globals__["private_parent"]
            check_output(kwargs["output"], kwargs["icons"], kwargs["fnpack"], raw, self.dest)
            with self.assertRaises(ValueError):
                check_output(self.dest/"inside",kwargs["icons"],kwargs["fnpack"],raw,self.dest)
            prepare = cli.__globals__["prepare"]
            rebuilt = self.dest.parent/"rebuilt"
            prepare(source, {"sha256": self.base["products"]["amd64"]},
                    self.desktop/f"happy-native-{tag}-linux-amd64.tar.gz",
                    kwargs["sha256"], kwargs["revision"], kwargs["version"], kwargs["icons"],
                    kwargs["icon_sha256"], kwargs["large_icon_sha256"], rebuilt)
            self.assertEqual((rebuilt/"Happy.lock.json").read_bytes(), raw)
            calls.append(kwargs)
            return {"fixture": "same approved stage, no vendor subprocess"}
        with patch.dict(cli.__globals__, build=verify_build):
            cli(args)
            self.assertEqual(len(calls), 1)
            with self.assertRaises(SystemExit):
                cli(args + ["--reviewed-stage", str(self.dest)])
            for flag, wrong in (("--lock-sha256","d"*64),("--native-version","v9.9.9")):
                altered = args[:]
                altered[altered.index(flag)+1] = wrong
                with self.assertRaises(SystemExit):
                    cli(altered)
            extra = self.dest/"unreviewed"
            extra.write_bytes(b"fixture")
            with self.assertRaises(SystemExit):
                cli(args)
            extra.unlink()
            icon = self.dest/"ICON.PNG"
            replaced = self.dest.parent/"equivalent.png"
            original = icon.read_bytes()
            icon.write_bytes(original+b"changed")
            with self.assertRaises(SystemExit):
                cli(args)
            icon.write_bytes(original)
            icon.rename(replaced)
            icon.symlink_to(replaced)
            with self.assertRaises(SystemExit):
                cli(args)
            self.assertEqual(len(calls), 1)

    def test_readback_requires_exact_rebuilt_payload_and_explicit_intent(self):
        self.fixture(True)
        with self.assertRaises(ValueError):
            self.run_review()
        self.args.stage_readback = True
        result = self.run_review()
        self.assertEqual(result["dsmReadback"], "staged-media-v2-read-only")

    def test_standard_payload_cannot_be_relabelled_for_readback(self):
        self.status["dsmReadback"] = "staged-media-v2-read-only"
        self.args.stage_readback = True
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_readback_payload_cannot_be_relabelled_as_standard(self):
        self.fixture(True)
        del self.status["dsmReadback"]
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_rehashed_nonstock_controls_refused_before_export(self):
        for arch, name in (("amd64", "INFO"), ("arm64", "conf/privilege"),
                           ("arm64", "scripts/postinst"), ("amd64", "scripts/start-stop-status")):
            with self.subTest(arch=arch, name=name):
                self.fixture(False)
                review = self.status["reviews"]["dsm"][arch]
                review["proposal"]["files"][name] = "9"*64
                review["sha256"] = sha(tool["stage"]["encode"](review["proposal"]))
                with self.assertRaises(ValueError):
                    self.run_review()
                self.assertFalse(self.dest.exists())

    def test_rebuild_fnos_lock_including_notices_before_export(self):
        proposal = self.status["reviews"]["fnos"]
        meta = self.status.pop("fnosReviewProject")
        raw = base64.b64decode(meta["lockBase64"])
        self.status["blocked"].pop("fnos")
        with self.assertRaisesRegex(ValueError, "fnOS project"):
            self.run_review()
        self.assertFalse(self.dest.exists())
        lock = json.loads(raw)
        notice = next(k for k in lock["members"] if k.startswith("app/share/"))
        lock["members"][notice]["sha256"] = "a"*64
        corrupt = (json.dumps(lock, sort_keys=True, indent=2)+"\n").encode()
        def evidence(data):
            return dict(status="review_required", lockSHA256=sha(data),
                        lockBase64=base64.b64encode(data).decode("ascii"))
        self.status["blocked"] = {"fnos": "review required"}
        with self.assertRaisesRegex(ValueError, "fnOS project"):
            self.run_review()
        self.assertFalse(self.dest.exists())
        self.status["fnosReviewProject"] = evidence(corrupt)
        with self.assertRaisesRegex(ValueError, "fnOS project"):
            self.run_review()
        self.assertFalse(self.dest.exists())
        self.status["fnosReviewProject"] = evidence(raw)
        self.assertEqual(self.run_review()["fnos"], proposal)
        self.assertEqual((self.dest/"Happy.lock.json").read_bytes(), raw)

    def test_packaged_fnos_requires_exact_detached_lock(self):
        meta = self.status.pop("fnosReviewProject")
        self.status["blocked"].pop("fnos")
        self.status["artifacts"] = {"Happy.lock.json": meta["lockSHA256"],
                                    "fnos.json": "b"*64, "Happy-1.2.3-x86-unsigned.fpk": "c"*64}
        path = self.nas/"Happy.lock.json"
        raw = base64.b64decode(meta["lockBase64"])
        path.write_bytes(raw+b" ")
        with self.assertRaisesRegex(ValueError, "fnOS project"):
            self.run_review()
        self.assertFalse(self.dest.exists())
        path.write_bytes(raw)
        self.run_review()
        self.assertEqual((self.dest/"Happy.lock.json").read_bytes(), raw)

    def test_roundtrip(self):
        result = self.run_review()
        self.assertEqual(result["fnos"], self.status["reviews"]["fnos"])
        self.assertNotIn("allowUnsigned", result["fnos"])
        self.assertNotIn("qnap", result)
        # Test the workflow's real variable parser only; never fetch or approve.
        with self.assertRaises(ValueError):
            tool["builder"]["approvals"](json.dumps(result), tag, source)
        example = dict(result, fnos=dict(result["fnos"], allowUnsigned=True,
                                         fnpackURL="https://developer.fnnas.com/fixture"))
        self.assertEqual(tool["builder"]["approvals"](json.dumps(example), tag, source), example)
        self.assertEqual(set(p.name for p in self.dest.iterdir()), {*tool["icons"], "amd64-review.json", "arm64-review.json", "Happy.lock.json"})
        for arch in tool["dsm"]:
            self.assertEqual(sha((self.dest/(arch+"-review.json")).read_bytes()), result["dsm"][arch])
        with self.assertRaises((OSError, ValueError)):
            self.run_review()


    def test_formal_dsm_target_matches_real_pair_assembler_without_exporting_packages(self):
        target_tag, target_build = "v2.4.6", 31
        self.status.update(state="blocked", signed=False)
        self.args.dsm_release_tag = target_tag
        self.args.dsm_release_build = target_build
        result = self.run_review()
        self.assertEqual((result["version"], result["dsmBuild"], result["preparedFromPreview"]),
                         (target_tag, target_build, tag))
        self.assertNotIn("fnos", result)
        self.assertNotIn("qnap", result)
        self.assertEqual(result["source"], source["sourceCommit"])
        self.assertEqual(set(p.name for p in self.dest.iterdir()),
                         {*tool["icons"], "amd64-review.json", "arm64-review.json"})
        with self.assertRaises(ValueError):  # Never a directly usable approval config.
            tool["builder"]["approvals"](json.dumps(result), target_tag, source)

        for arch, target in tool["dsm"].items():
            with self.subTest(arch=arch):
                prior = self.status["reviews"]["dsm"][arch]
                formal = self.dest/(arch+"-review.json")
                prepared = self.dest.parent/(arch+"-formal-stock")
                expected = tool["stage"]["prepare"](argparse.Namespace(
                    binary=self.dest.parent/(arch+"-fixture"), binary_sha256=self.base["products"][arch],
                    icons=self.dest, output=prepared, version="2.4.6-31", dsm_arch=target,
                    minimum_dsm="7.0-40314", revision=source["sourceCommit"], tree=source["sourceTree"],
                    stage_readback=False))
                self.assertEqual(formal.read_bytes(), (prepared/"review.json").read_bytes())
                self.assertEqual(sha(formal.read_bytes()), result["dsm"][arch])
                self.assertNotEqual(result["dsm"][arch], prior["sha256"])
                content = tool["spk"].read_stage(prepared/"stage", expected)
                name = f"Happy-2.4.6-31-{target}.spk"
                path = prepared/name
                pin = tool["spk"].assemble(path, content)
                self.assertEqual(result["candidateSPKs"][arch], dict(name=name, sha256=pin))
                archive = tool["spk"].read_pinned_archive(path, pin, generated=True)
                self.assertEqual(tool["spk"].META.decode_info(archive["INFO"][1])["version"], "2.4.6-31")
                self.assertEqual(archive["scripts/preupgrade"], content["scripts/preupgrade"])

    def test_formal_readback_target_rebuilds_both_spks_from_a_standard_preview(self):
        self.status.update(state="blocked", signed=False)
        self.assertNotIn("dsmReadback", self.status)
        self.args.dsm_release_tag = "v2.4.6"
        self.args.dsm_release_build = 32
        self.args.dsm_release_stage_readback = True
        result = self.run_review()
        self.assertEqual(result["dsmReadback"], "staged-media-v2-read-only")
        self.assertEqual((result["version"], result["dsmBuild"]), ("v2.4.6", 32))
        self.assertEqual(set(p.name for p in self.dest.iterdir()),
                         {*tool["icons"], "amd64-review.json", "arm64-review.json"})
        with self.assertRaises(ValueError):
            tool["builder"]["approvals"](json.dumps(result), "v2.4.6", source)
        for arch, target in tool["dsm"].items():
            with self.subTest(arch=arch):
                output = self.dest.parent/(arch+"-formal-readback")
                expected = tool["stage"]["prepare"](argparse.Namespace(
                    binary=self.dest.parent/(arch+"-fixture"), binary_sha256=self.base["products"][arch],
                    icons=self.dest, output=output, version="2.4.6-32", dsm_arch=target,
                    minimum_dsm="7.0-40314", revision=source["sourceCommit"], tree=source["sourceTree"],
                    stage_readback=True))
                formal = self.dest/(arch+"-review.json")
                self.assertEqual(formal.read_bytes(), (output/"review.json").read_bytes())
                self.assertEqual(result["dsm"][arch], sha(formal.read_bytes()))
                content = tool["spk"].read_stage(output/"stage", expected)
                name = f"Happy-2.4.6-32-{target}.spk"
                path = output/name
                pin = tool["spk"].assemble(path, content)
                self.assertEqual(result["candidateSPKs"][arch], dict(name=name, sha256=pin))
                archive = tool["spk"].read_pinned_archive(path, pin, generated=True)
                with tarfile.open(fileobj=io.BytesIO(archive["package.tgz"][1]), mode="r:gz") as payload:
                    prefix = "share/happy/readback-v1/"
                    members = {row.name.removeprefix(prefix) for row in payload if row.name.startswith(prefix)}
                    self.assertEqual(members, set(tool["stage"]["READBACK"]))

    def test_formal_readback_is_not_a_preview_relabel_or_implicit_approval(self):
        self.args.dsm_release_stage_readback = True
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())
        self.status.update(state="blocked", signed=False)
        self.args.dsm_release_tag = "v2.4.6"
        self.args.dsm_release_build = 32
        self.args.stage_readback = True
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())
        self.args.stage_readback = False
        item = self.status["reviews"]["dsm"]["arm64"]
        item["proposal"]["files"]["package.tgz"] = "f"*64
        item["sha256"] = sha(tool["stage"]["encode"](item["proposal"]))
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_formal_dsm_target_requires_complete_valid_preview_evidence(self):
        for fault in ("missing-tag", "missing-build", "invalid-tag", "zero-build", "overflow-build",
                      "not-preview", "signed", "tampered-arm"):
            with self.subTest(fault=fault):
                self.fixture(False)
                self.status.update(state="blocked", signed=False)
                self.args.dsm_release_tag = "v2.4.6"
                self.args.dsm_release_build = 31
                if fault == "missing-tag":
                    del self.args.dsm_release_tag
                elif fault == "missing-build":
                    del self.args.dsm_release_build
                elif fault == "invalid-tag":
                    self.args.dsm_release_tag = "v2.04.6"
                elif fault in ("zero-build", "overflow-build"):
                    self.args.dsm_release_build = 0 if fault == "zero-build" else 2**31
                elif fault == "not-preview":
                    self.status["state"] = "ready"
                elif fault == "signed":
                    self.status["signed"] = True
                else:
                    row = self.status["reviews"]["dsm"]["arm64"]
                    row["proposal"]["files"]["scripts/preupgrade"] = "c"*64
                    row["sha256"] = sha(tool["stage"]["encode"](row["proposal"]))
                with self.assertRaises(ValueError):
                    self.run_review()
                self.assertFalse(self.dest.exists())

    def test_rejects_changed_input_during_review(self):
        original = tool["verify_archive"]
        def replace(*args):
            binary = original(*args)
            path = self.nas/"nas-status.json"
            path.rename(self.nas/"old")
            path.write_bytes((self.nas/"old").read_bytes())
            return binary
        with patch.dict(review.__globals__, {"verify_archive": replace}), self.assertRaises((ValueError, OSError)):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_rejects_oversized_png(self):
        self.status["reviewPNGs"]["ICON.PNG"] = "AAAA" * 45000
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_rejects_replacement(self):
        self.status["reviewPNGs"]["ICON.PNG"] = self.status["reviewPNGs"]["ICON_256.PNG"]
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_rejects_extra_path(self):
        self.status["reviewPNGs"]["../untrusted"] = "AAAA"
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_rejects_stale_source(self):
        self.status["source"] = "a"*40
        with self.assertRaises(ValueError):
            self.run_review()

    def test_rejects_changed_review(self):
        self.status["reviews"]["dsm"]["amd64"]["proposal"]["files"]["INFO"] = "9"*64
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_fnos_producer_must_accept_reviewed_native_inputs(self):
        # Each proposal has matching archive hashes, source and executable.
        for change in (dict(profile={"adapterABI": 2}), dict(profile={"adapterABI": True}),
                       dict(profile={"isa": "v3"}), dict(profile={"cgoEnabled": True}),
                       dict(profile={"cliProfile": "restart-v2"}), dict(omit="core.cdx.json"),
                       dict(corrupt="licenses/runtime/module/LICENSE")):
            with self.subTest(change=change):
                self.fixture(False, **change)
                with self.assertRaises(ValueError):
                    self.run_review()
                self.assertFalse(self.dest.exists())

    def test_fnos_source_epoch_must_match_checkout(self):
        with patch.dict(source, sourceDateEpoch=1), self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_rejects_mismatched_fnos_digest(self):
        self.status["reviews"]["fnos"]["small"] = "9"*64
        with self.assertRaises(ValueError):
            self.run_review()
        self.assertFalse(self.dest.exists())

    def test_rejects_archive_swap_even_with_changed_outer_hash(self):
        arm = self.desktop/f"happy-native-{tag}-linux-arm64.tar.gz"
        arm.write_bytes((self.desktop/arm.name.replace("arm64", "amd64")).read_bytes())
        self.base["files"][arm.name] = sha(arm.read_bytes())
        with self.assertRaises(ValueError):
            self.run_review()

    def test_rejects_symlink(self):
        archive = next(self.desktop.glob("*.tar.gz"))
        archive.rename(self.desktop/"moved")
        archive.symlink_to(self.desktop/"moved")
        with self.assertRaises((ValueError, OSError)):
            self.run_review()

    def test_rejects_noncanonical_directory(self):
        link = self.nas.parent/"alias"
        link.symlink_to(self.desktop)
        self.args.desktop = link
        with self.assertRaises((ValueError, OSError)):
            self.run_review()


if __name__ == "__main__":
    unittest.main()
