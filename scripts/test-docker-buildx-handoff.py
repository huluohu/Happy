"""Offline handoff tests. Only the positive integration test runs local Skopeo."""
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).with_name("check-docker-buildx-handoff.py")
fixture = runpy.run_path(str(SCRIPT.with_name("test-docker-hub.py")))
hub = fixture["hub"]


class Handoff(unittest.TestCase):
    def setUp(self):
        self.image = fixture["Release"]()
        self.image.setUp()
        self.addCleanup(self.image.doCleanups)
        self.base = self.image.path.parent
        self.kit = json.loads(self.image.raw)
        # This independent synthetic multi-platform builder index is not a
        # public BuildKit pin. Its descriptor and Happy's cannot substitute.
        self.kit["manifests"].append(dict(self.kit["manifests"][0],
            platform={"os": "linux", "architecture": "s390x"}, digest="sha256:"+"9"*64))
        self.raw = json.dumps(self.kit).encode()
        self.pin = "docker.io/moby/buildkit@" + hub["sha"](self.raw)
        self.node = dict(Name="happy-oci0", Status="running", Version="v0.35.1", DriverOpts=dict(image=self.pin))
        self.builder = dict(Name="happy-oci", Driver="docker-container", Nodes=[self.node])
        self.version = "github.com/docker/buildx v0.39.1 334b63fe2bb0f0e89a8fd067704a0d113f57ec25\n"
        self.digest = self.image.env["INDEX_DIGEST"]
        self.desc = json.loads(self.image.outer)["manifests"][0]
        self.meta = {"buildx.build.ref": "happy-oci/happy-oci0/ab12cd34", "containerimage.digest": self.digest,
                     "containerimage.descriptor": dict(self.desc, annotations={"org.opencontainers.image.created":
                                                                            "2026-09-11T09:00:00Z"})}

    def check(self, *, ok=False, metadata=None, builder=None, pin=None, raw=None, digest=None, version=None):
        args = [sys.executable, "-IB", str(SCRIPT), "--archive", str(self.image.path),
                "--verified-digest", digest if digest is not None else self.digest,
                "--trusted-buildkit-image", pin if pin is not None else self.pin]
        inputs = {"metadata": self.meta if metadata is None else metadata,
                  "builder": self.builder if builder is None else builder,
                  "buildx-version": (version if version is not None else self.version).encode(),
                  "buildkit-index": raw if raw is not None else self.raw}
        for key, value in inputs.items():
            path = self.base / key
            path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
            args.extend(["--" + key, str(path)])
        result = subprocess.run(args, capture_output=True, timeout=10, env={})
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        self.assertEqual(result.stdout, b"Handoff evidence matches; no publication authorized.\n" if ok else b"")
        self.assertEqual(result.stderr, b"" if ok else b"Handoff evidence not confirmed.\n")

    @unittest.skipUnless(shutil.which("skopeo"), "stock Skopeo needed for independent OCI verification")
    def test_verified_unnamed_index(self):
        self.digest, _ = hub["verify"](self.image.path, self.image.env)
        self.check(ok=True)
        self.check(ok=True, version="github.com/docker/buildx v0.39.1 334b63f\n")

    def test_inconsistent_metadata(self):
        d = self.meta["containerimage.descriptor"]
        for field in self.meta:
            self.check(metadata={k:v for k,v in self.meta.items() if k != field})
        for bad in (None, [d], "encoded", dict(d, size=True), dict(d, size=d["size"]+1),
                    dict(d, mediaType=hub["MANIFEST"]), dict(d, digest=hub["sha"](self.image.outer)),
                    dict(d, platform={"os":"linux","architecture":"amd64"})):
            self.check(metadata={**self.meta, "containerimage.descriptor":bad})
        self.check(metadata={**self.meta, "buildx.build.ref":"other/happy-oci0/ab123"})
        self.check(metadata={**self.meta, "containerimage.digest":self.digest+"\n"})
        self.check(metadata=json.dumps(self.meta).replace('"size":', '"size":0,"size":').encode())
        self.check(metadata=json.dumps(self.meta).replace('"annotations":', '"extra":NaN,"annotations":').encode())
        self.check(digest=hub["sha"](self.image.outer))
        self.check(digest="")
        self.image.fixture(layer_case="plain")
        self.check()

    def test_bad_tool_or_unreviewed_index(self):
        self.check(version=self.version.replace("0.39.1", "0.39.2"))
        self.check(version=self.version.replace("334b", "f34b"))
        self.check(builder=dict(self.builder, Nodes=[self.node, self.node]))
        self.check(builder=dict(self.builder, Driver="remote"))
        for bad in (dict(self.node, Version="v0.35.2"), dict(self.node, Status="inactive"),
                    dict(self.node, DriverOpts={"image":"moby/buildkit:buildx-stable-1"}),
                    dict(self.node, Files={"unneeded":"ignored?"})):
            self.check(builder=dict(self.builder, Nodes=[bad]))
        self.check(pin="")
        self.check(pin="docker.io/moby/buildkit:v0.35.1")
        self.check(raw=self.raw+b"\n")
        pin = "docker.io/moby/buildkit@" + self.digest
        self.check(raw=self.image.raw, pin=pin,
                   builder=dict(self.builder, Nodes=[dict(self.node, DriverOpts={"image":pin})]))
        for bad in (self.kit["manifests"][:1], self.kit["manifests"]*2):
            raw = json.dumps(dict(self.kit, manifests=bad)).encode()
            pin = "docker.io/moby/buildkit@" + hub["sha"](raw)
            builder = dict(self.builder, Nodes=[dict(self.node, DriverOpts={"image":pin})])
            self.check(raw=raw, pin=pin, builder=builder)

    def test_archive_changed_after_verification(self):
        plat = json.loads(self.image.raw)["manifests"][1]
        child = json.loads(self.image.blobs[plat["digest"]])
        raw = self.image.path.read_bytes()
        for desc in (child["config"], child["layers"][-1], plat):
            data = self.image.blobs[desc["digest"]]
            self.assertEqual(raw.count(data), 1)
            self.image.path.write_bytes(raw.replace(data, data[:-1]+bytes([data[-1] ^ 1])))
            self.check()

    def test_mixed_target_platforms(self):
        self.image.fixture(arches=("amd64", "386"))
        self.digest = self.image.env["INDEX_DIGEST"]
        self.meta["containerimage.digest"] = self.digest
        self.meta["containerimage.descriptor"] = json.loads(self.image.outer)["manifests"][0]
        self.check()


if __name__ == "__main__":
    unittest.main()
