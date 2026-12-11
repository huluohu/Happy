"""Docker archive preflight regressions; tar fixtures are not engine evidence."""
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import subprocess
import sys
import tarfile
import tempfile
import unittest

HELPER = Path(__file__).with_name("verify-nas-image.py")
REVISION = "a" * 40
TAG = "happy-private:" + REVISION
LAYER = "layer/layer.tar"


class ArchiveContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.archive = Path(self.tmp.name) / "happy-image.tar"

    def make(self, *, modern=False, tags=None, arch="amd64", revision=REVISION,
             layers=None, no_manifest=False, extra_image=False, duplicate=False,
             missing_layer=False, symlink_layer=False, duplicate_json=False, corrupt_layer=False, truncated_gzip=False, wrong_blob_path=False, oci_fault=None):
        layer_tar = io.BytesIO()
        with tarfile.open(fileobj=layer_tar, mode="w") as inner:
            entry = tarfile.TarInfo("happy.txt")
            entry.size = 5
            inner.addfile(entry, io.BytesIO(b"happy"))
        raw = layer_tar.getvalue()
        wire = gzip.compress(raw, mtime=0) if modern else raw
        if corrupt_layer:
            wire = gzip.compress(raw + b"changed", mtime=0) if modern else raw + b"changed"
        if truncated_gzip:
            wire = wire[:-5]
        layer = "blobs/sha256/" + ("e" * 64 if wrong_blob_path else hashlib.sha256(wire).hexdigest()) if modern else LAYER
        config = json.dumps({
            "os": "linux", "architecture": arch,
            "config": {"Labels": {"org.opencontainers.image.revision": revision}},
            "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(raw).hexdigest()]},
        }).encode()
        self.id = "sha256:" + hashlib.sha256(config).hexdigest()
        config_path = ("blobs/sha256/" + self.id[7:]) if modern else (self.id[7:] + ".json")
        row = {"Config": config_path, "Layers": [layer] if layers is None else layers,
               "RepoTags": tags}
        doc = json.dumps([row, row] if extra_image else [row]).encode()
        if duplicate_json:
            doc = doc.replace(b'"Config":', b'"Config":"wrong","Config":', 1)
        with tarfile.open(self.archive, "w") as tar:
            def add(name, data, link=False):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                if link:
                    member.type = tarfile.SYMTYPE
                    member.linkname = name + ".target"
                tar.addfile(member, None if link else io.BytesIO(data))
            if no_manifest or modern:
                add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
                def descriptor(kind, data):
                    return {"mediaType": "application/vnd.oci.image." + kind,
                            "digest": "sha256:" + hashlib.sha256(data).hexdigest(), "size": len(data)}

                def blob(row, data):
                    add("blobs/sha256/" + row["digest"][7:], data)

                oci_config = config + b" " if oci_fault == "config" else config
                oci_wire = wire + b" " if oci_fault == "layers" else wire
                config_row = descriptor("config.v1+json", oci_config)
                layer_row = descriptor("layer.v1.tar+gzip", oci_wire)
                if oci_fault == "config":
                    blob(config_row, oci_config)
                if oci_fault == "layers":
                    blob(layer_row, oci_wire)
                manifest = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "config": config_row, "layers": [layer_row]}
                manifest_data = json.dumps(manifest).encode()
                selected = descriptor("manifest.v1+json", manifest_data)
                blob(selected, manifest_data.replace(b'"schemaVersion": 2', b'"schemaVersion": 3')
                     if oci_fault == "manifest_digest" else manifest_data)
                self.oci_manifest_id = selected["digest"]
                selected["platform"] = {"os": "linux", "architecture": "s390x" if oci_fault == "arch" else arch}
                if tags == [TAG] or oci_fault == "tag":
                    selected["annotations"] = {
                        "io.containerd.image.name": "docker.io/library/" + (TAG if tags else "elsewhere:latest"),
                        "org.opencontainers.image.ref.name": REVISION if tags else "elsewhere:latest",
                    }
                if oci_fault in ("bare_reference", "separate_annotations"):
                    selected["annotations"].pop("io.containerd.image.name")
                index = {"schemaVersion": 2.0 if oci_fault == "float_version" else 2,
                         "mediaType": "application/vnd.oci.image.index.v1+json",
                         "manifests": [selected, selected] if oci_fault == "multiple" else [selected]}
                if oci_fault == "separate_annotations":
                    index["annotations"] = {"io.containerd.image.name": "docker.io/library/" + TAG}
                if oci_fault != "partial":
                    add("index.json", json.dumps(index).encode())
            if not no_manifest:
                add("manifest.json", doc)
            add(config_path, config)
            if not missing_layer:
                add(layer, wire, symlink_layer)
            if duplicate:
                add("manifest.json", doc)

    def check(self, **changes):
        args = dict(archive=self.archive, sha256=hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                    image_id=self.id, revision=REVISION, arch="amd64")
        args.update(changes)
        command = [sys.executable, "-B", str(HELPER)]
        for key, value in args.items():
            command += ["--" + key.replace("_", "-"), str(value)]
        return subprocess.run(command, text=True, capture_output=True, timeout=10)

    def assert_rejected(self, needle, **changes):
        result = self.check(**changes)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(needle, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_accepts_untagged_legacy_archive_and_records_only_preflight(self):
        self.make()
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "status": "archive-preflight-only", "platform": "linux/amd64",
            "image_id": self.id, "revision": REVISION, "repo_tags": [],
            "archive_sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
        })

    def test_accepts_modern_docker_archive_with_oci_metadata_and_expected_tag(self):
        self.make(modern=True, tags=[TAG], arch="arm64")
        result = self.check(arch="arm64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["repo_tags"], [TAG])

    def test_accepts_modern_untagged_archive_but_not_an_oci_manifest_as_expected_id(self):
        self.make(modern=True, tags=[])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["repo_tags"], [])
        self.assert_rejected("image ID", image_id=self.oci_manifest_id)

    def test_refuses_bare_oci_reference_without_the_exact_tag_on_the_same_descriptor(self):
        for fault in ("bare_reference", "separate_annotations"):
            with self.subTest(fault=fault):
                self.make(modern=True, tags=[TAG], oci_fault=fault)
                self.assert_rejected("OCI tag")

    def test_refuses_non_integer_oci_version_and_manifest_bytes_outside_descriptor(self):
        self.make(modern=True, oci_fault="manifest_digest")
        self.assert_rejected("OCI manifest does not match its descriptor digest")
        self.make(modern=True, oci_fault="float_version")
        self.assert_rejected("invalid OCI index")

    def test_refuses_oci_metadata_that_disagrees_with_the_docker_image(self):
        for fault, message in (("config", "OCI config"), ("layers", "OCI layers"),
                               ("arch", "OCI platform"), ("tag", "OCI tag"),
                               ("multiple", "exactly one OCI image"), ("partial", "incomplete OCI layout")):
            with self.subTest(fault=fault):
                self.make(modern=True, oci_fault=fault)
                self.assert_rejected(message)

    def test_refuses_mismatched_layer_even_with_approved_outer_archive(self):
        for modern in (False, True):
            with self.subTest(modern=modern):
                self.make(modern=modern, corrupt_layer=True)
                self.assert_rejected("layer does not match")

    def test_refuses_truncated_gzip_layer(self):
        self.make(modern=True, truncated_gzip=True)
        self.assert_rejected("layer compression")

    def test_refuses_modern_blob_with_the_wrong_address(self):
        self.make(modern=True, wrong_blob_path=True)
        self.assert_rejected("does not match its path digest")

    def test_gzip_expansion_is_bounded_even_with_correct_digest(self):
        self.make(modern=True)
        spec = importlib.util.spec_from_file_location("verify_nas", HELPER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        args = SimpleNamespace(archive=self.archive, sha256=hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                               image_id=self.id, revision=REVISION, arch="amd64")
        with patch.object(module, "MAX_IMAGE_UNPACKED_BYTES", 2048):
            with self.assertRaisesRegex(ValueError, "layer exceeds verification limit"):
                module.verify(args)

    def test_refuses_oci_only_and_guesses_neither_id_nor_platform(self):
        self.make(no_manifest=True)
        self.assert_rejected("manifest.json")

    def test_refuses_digest_and_config_identity_mismatch(self):
        self.make()
        self.assert_rejected("archive SHA-256", sha256="b" * 64)
        self.assert_rejected("image ID", image_id="sha256:" + "b" * 64)

    def test_refuses_revision_or_wrong_arch(self):
        self.make(revision="f" * 40, arch="arm64")
        self.assert_rejected("platform")
        self.assert_rejected("revision", arch="arm64")

    def test_refuses_multi_image_and_unrelated_tags(self):
        self.make(extra_image=True)
        self.assert_rejected("exactly one")
        self.make(tags=["other-project:latest"])
        self.assert_rejected("tag")

    def test_refuses_missing_link_or_traversal_layer(self):
        self.make(missing_layer=True)
        self.assert_rejected("layer")
        self.make(symlink_layer=True)
        self.assert_rejected("regular")
        self.make(layers=["../layer.tar"])
        self.assert_rejected("member path")

    def test_refuses_duplicate_manifest_entry_or_json_key(self):
        self.make(duplicate=True)
        self.assert_rejected("duplicate archive member")
        self.make(duplicate_json=True)
        self.assert_rejected("duplicate JSON key")

    def test_refuses_symlink_input(self):
        self.make()
        link = self.archive.with_name("link.tar")
        link.symlink_to(self.archive.name)
        self.assert_rejected("archive preflight failed", archive=link)


if __name__ == "__main__":
    unittest.main()
