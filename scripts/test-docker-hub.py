"""Exercise the release boundary with small local OCI objects, never a registry."""
from contextlib import redirect_stdout
import gzip
import hashlib
import io
import json
import os
import shutil
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

hub = runpy.run_path(str(Path(__file__).with_name("docker-hub.py")))
sha = hub["sha"]


class Release(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "happy.oci.tar"
        self.env = dict(VERSION="v1.2.3", GITHUB_SHA="a"*40, GITHUB_REF="refs/tags/v1.2.3",
                        GITHUB_REPOSITORY="huluohu/Happy", GITHUB_EVENT_NAME="push",
                        NEW_RELEASE_TAG="true", HAPPY_RELEASE_ENABLED="true", PUBLISH="true", OCI_ARTIFACT_ID="23456", HUB_REPOSITORY="org/happy", PLANNED_HUB="org/happy",
                        DOCKERHUB_USERNAME="robot", DOCKERHUB_TOKEN="dummy-fixture")
        self.calls, self.tags, self.bad = [], [], ""
        self.fixture()

    def fixture(self, arches=("amd64", "arm64"), revision="a"*40, count=1, delta=0, layer_case="gzip", broken="",
                *, selectors=None, configurations=None):
        self.blobs = {}
        self.products = {}
        def blob(obj):
            raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.blobs[sha(raw)] = raw
            return dict(size=len(raw), digest=sha(raw))
        entries = []
        common = None
        for arch in arches:
            labels = {"org.opencontainers.image.source":"https://github.com/huluohu/Happy",
                      "org.opencontainers.image.revision":revision, "org.opencontainers.image.version":"v1.2.3"}
            platform = dict(architecture=arch, os="linux")
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode="w") as layer:
                file = tarfile.TarInfo("platform")
                file.size = len(arch)
                layer.addfile(file, io.BytesIO(arch.encode()))
            raw = payload.getvalue()
            if layer_case.startswith("shared") and common is not None:
                raw = common
            common = raw
            plain = layer_case == "plain"
            data = raw if plain else gzip.compress(raw, mtime=0)
            if layer_case == "truncated" and arch == "arm64":
                data = data[:-1]
            packed = blob(data)
            packed["mediaType"] = "application/vnd.oci.image.layer.v1.tar" + ("" if plain else "+gzip")
            root = dict(type="layers", diff_ids=[sha(raw)])
            if arch == "arm64":
                if layer_case in ("wrong", "shared-wrong"): root["diff_ids"] = [sha(b"wrong")]
                if layer_case == "missing": root["diff_ids"] = []
                if layer_case == "extra": root["diff_ids"].append(sha(b"extra"))
                if layer_case == "unknown": packed["mediaType"] = "application/octet-stream"
                if layer_case == "shared-type": packed["mediaType"] = "application/vnd.oci.image.layer.v1.tar"
            layers = [packed]
            runtime = dict(Entrypoint=["/usr/local/bin/happy"], Labels=labels, User="10001:10001",
                           Cmd=["-data", "/var/lib/happy", "-listen", "127.0.0.1:16666", "-container-bind",
                                "0.0.0.0:16666", "-password-policy", "/var/lib/happy/password-policy.json"],
                           StopSignal="SIGTERM", WorkingDir="/var/lib/happy",
                           Healthcheck={"Test": ["CMD", "/usr/local/bin/happy", "-healthcheck"]})
            fault = broken if arch == "arm64" else ""
            if fault in runtime:
                del runtime[fault]
            if fault == "wrong-command":
                runtime["Cmd"] = ["-data", "/wrong"]
            if fault == "root":
                runtime["User"] = "0:0"

            def add_layer(files):
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode="w") as archive:
                    for name, data, mode in files:
                        member = tarfile.TarInfo(name)
                        member.mode = mode
                        if data is None:
                            member.type = tarfile.DIRTYPE
                            member.uid = member.gid = 10001 if fault != "wrong-directory-owner" else 0
                        else:
                            member.size = len(data)
                        archive.addfile(member, io.BytesIO(data or b""))
                content = buf.getvalue()
                meta = blob(content if plain else gzip.compress(content, mtime=0))
                layers.append(dict(**meta, mediaType=hub["TAR"] + ("" if plain else "+gzip")))
                root["diff_ids"].append(sha(content))

            def elf(role):
                machine = 183 if arch == "arm64" and fault != "arch-" + role else 62
                return b"\x7fELF\x02\x01\x01" + bytes(9) + bytes([2, 0, machine, 0]) + bytes(44) + role.encode()
            helpers = "usr/local/libexec/happy/"
            assets = [("var/lib/happy", None, 0o700), ("var/lib/happy-storage", None, 0o700)]
            for name in ("frpc", "frps"):
                data = elf(name)
                if fault != "missing-" + name:
                    assets.append((helpers + name, data, 0o644 if fault == "mode-" + name else 0o755))
                sidecar = sha(b"other" if fault == "digest-" + name else data)[7:].encode() + b"\n"
                if fault != "missing-hash":
                    assets.append((helpers + name + ".sha256", sidecar, 0o644))
            happy = elf("happy") + (b"changed" if fault == "changed-happy-bytes" else b"")
            self.products[arch] = sha(happy)[7:]
            if fault != "empty":
                add_layer(assets)
                product = [] if fault == "missing-happy" else [
                    ("usr/local/bin/happy", happy, 0o644 if fault == "mode-happy" else 0o755)]
                product.append(("var/lib/happy", None, 0o700))
                if fault == "whiteout":
                    product.append(("usr/local/libexec/.wh.happy", b"", 0o644))
                if fault == "opaque":
                    product.append((helpers + ".wh..wh..opq", b"", 0o644))
                if fault == "replace":
                    product.append((helpers + "frpc", elf("frpc"), 0o755))
                if fault == "parent":
                    product.append(("usr/local/libexec", b"oops", 0o644))
                add_layer(product)
            selected_platform = platform | (selectors or {}).get(arch, {})
            configured_platform = platform | (configurations or {}).get(arch, {})
            cfg = blob(dict(**configured_platform, config=runtime, rootfs=root))
            cfg["mediaType"] = "application/vnd.oci.image.config.v1+json"
            item = blob(dict(schemaVersion=2, mediaType=hub["MANIFEST"], config=cfg, layers=layers))
            entries.append(dict(**item, platform=selected_platform, mediaType=hub["MANIFEST"]))
        self.raw = json.dumps(dict(mediaType=hub["INDEX"], schemaVersion=2, manifests=entries)).encode()
        self.env["INDEX_DIGEST"] = sha(self.raw)
        self.blobs[sha(self.raw)] = self.raw
        entry = dict(mediaType=hub["INDEX"], digest=sha(self.raw), size=len(self.raw)+delta)
        self.outer = json.dumps(dict(schemaVersion=2, manifests=[entry]*count)).encode()
        with tarfile.open(self.path, "w") as tar:
            # Match BuildKit's explicit parent directories. With implicit parents
            # Skopeo may try to chown them to an unmapped root before inspection.
            for dirname in ("blobs/", "blobs/sha256/"):
                directory = tarfile.TarInfo(dirname)
                directory.type, directory.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(directory)
            for name, data in (("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", self.outer)):
                row = tarfile.TarInfo(name)
                row.size = len(data)
                tar.addfile(row, io.BytesIO(data))
            for digest, data in self.blobs.items():
                row = tarfile.TarInfo("blobs/sha256/" + digest[7:])
                row.size = len(data)
                tar.addfile(row, io.BytesIO(data))

    def transport(self, *cmd, stdin=b""):
        self.calls.append(cmd)
        self.assertNotIn("dummy-fixture", " ".join(cmd))
        if cmd[0] == "login":
            self.assertEqual(stdin, b"dummy-fixture")
            self.assertIn("--password-stdin", cmd)
            self.assertEqual(cmd[-1], "docker.io")
        elif cmd[0] == "list-tags":
            self.assertEqual(cmd[-1], "docker://docker.io/org/happy")
            return json.dumps({"Tags": self.tags})
        elif cmd[0] == "copy":
            self.assertIn("--all", cmd)
            self.assertIn("--preserve-digests", cmd)
            if "--src-no-creds" in cmd:
                self.assertNotIn("--authfile", cmd)
                self.assertEqual(stdin, b"")
                self.assertEqual(cmd[-2], "docker://docker.io/org/happy@" + sha(self.raw))
                self.assertTrue(cmd[-1].startswith("oci-archive:"))
                received = Path(cmd[-1].removeprefix("oci-archive:"))
                self.assertFalse(received.exists())
                if self.bad == "blob-access":
                    raise ValueError("fixture: anonymous blob HTTP 403")
                received.write_bytes(self.path.read_bytes() if self.bad != "blob-short" else b"truncated")
            else:
                self.assertEqual(cmd[-1], "docker://docker.io/org/happy:v1.2.3")
        elif cmd[0] == "inspect":
            self.assertIn("--raw", cmd)
            ref = cmd[-1]
            if ref.startswith("oci-archive:"):
                return self.raw
            if "@" in ref:
                kind = "index" if ref.split("@")[1] == sha(self.raw) else "child"
                return b"bad" if self.bad == kind else self.blobs[ref.split("@")[1]]
            return b"bad" if self.bad == "tag" else self.raw
        else:
            self.fail(cmd)

    def publish(self, **checks):
        with redirect_stdout(io.StringIO()):
            return hub["publish"](self.path, self.env, self.transport, **checks)

    def test_output_only_after_readback_and_without_credentials_or_namespace(self):
        out = self.path.parent/"output"
        pins = ":".join(self.products[arch] for arch in ("amd64", "arm64"))
        env = dict(self.env, RUNNER_TEMP=str(self.path.parent), DOCKERHUB_USERNAME="org",
                   GITHUB_OUTPUT=str(out), NATIVE_PRODUCT_PINS=pins)

        publish_real = hub["publish"]

        def publish(path, env, *, expected_products):
            self.assertEqual(expected_products, self.products)
            for key in ("DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN"):
                self.assertNotIn(key, os.environ)
            return publish_real(path, env, self.transport, expected_products=expected_products)

        log = io.StringIO()
        with patch.dict(hub["main"].__globals__, publish=publish), patch("sys.argv", ["cli", "publish"]), redirect_stdout(log):
            self.tags = [env["VERSION"]]
            for bad, error in (("tag", "registry index differs"),
                               ("index", "index is not readable by its planned digest"),
                               ("child", "registry manifest differs")):
                with self.subTest(bad=bad), patch.dict(os.environ, env):
                    self.bad = bad
                    with self.assertRaisesRegex(ValueError, error):
                        hub["main"]()
                    self.assertFalse(out.exists())
            self.bad = ""
            with patch.dict(os.environ, env):
                hub["main"]()
        ref = hashlib.sha256(("docker.io/org/happy@" + sha(self.raw)).encode()).hexdigest()
        self.assertEqual(out.read_text().splitlines(),
                         ["ref_sha256="+ref, "digest="+sha(self.raw), "products_sha256="+pins])
        writes = [c for c in self.calls if c[0] == "copy" and c[-1].startswith("docker://")]
        self.assertEqual(writes, [])
        readback, = [c for c in self.calls if c[0] == "copy"]
        self.assertEqual(readback[:-1], ("copy", "--src-no-creds", "--all", "--preserve-digests",
                                         "docker://docker.io/org/happy@" + sha(self.raw)))
        self.assertTrue(readback[-1].startswith("oci-archive:"))
        for forbidden in ("org", "dummy-fixture"):
            self.assertNotIn(forbidden, log.getvalue())

    def test_protected_tag_only(self):
        for key, value in (("HAPPY_RELEASE_ENABLED", "false"), ("GITHUB_REF", "refs/heads/main"), ("GITHUB_EVENT_NAME", "pull_request"),
                           ("GITHUB_EVENT_NAME", "workflow_dispatch"), ("NEW_RELEASE_TAG", "false"),
                           ("GITHUB_REPOSITORY", "another/Happy"), ("VERSION", "latest"),
                           ("VERSION", "v0.0.0"), ("VERSION", "v1.01.2"), ("VERSION", "v1.2.4"),
                           ("HUB_REPOSITORY", "host.invalid/org/other"), ("HUB_REPOSITORY", "org/name:tag"),
                           ("PLANNED_HUB", "other/happy"), ("HUB_REPOSITORY", ""), ("INDEX_DIGEST", ""), ("DOCKERHUB_USERNAME", ""),
                           ("DOCKERHUB_TOKEN", "")):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                hub["publish"](self.path, {**self.env, key:value}, self.transport)
        self.assertEqual(self.calls, [])

    def test_registry_repository_separators_keep_the_exact_planned_target(self):
        for target in ("org/happy--home", "org/happy__home", "org/happy---home"):
            with self.subTest(target=target):
                self.assertEqual(hub["repository"](target), target)
                self.assertEqual(hub["validate"](dict(self.env, HUB_REPOSITORY=target, PLANNED_HUB=target)),
                                 "docker.io/"+target+":"+self.env["VERSION"])
                with self.assertRaises(ValueError):
                    hub["validate"](dict(self.env, HUB_REPOSITORY=target, PLANNED_HUB="org/happy"))
        for target in ("org/happy___home", "org/happy-__home", "org/happy..home", "org//happy",
                       "docker.io/org/happy", "org/happy:stable", "org/happy@sha256:"+"a"*64, "org/"+"a"*252):
            with self.subTest(target=target), self.assertRaises(ValueError):
                hub["repository"](target)
        self.assertEqual(self.calls, [])

    def test_one_exact_safe_artifact_id_only(self):
        for bad in ("", "0", "01", "5,6", "2.0", "12x", "1\n", "-1", " 7", "９", "9007199254740992"):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                hub["validate"](dict(self.env, OCI_ARTIFACT_ID=bad))
        with self.assertRaises(ValueError):
            hub["validate"](dict(self.env, PUBLISH="false", INDEX_DIGEST=""))

    def test_only_protected_caller_passes_docker_hub_environment_secrets(self):
        import re
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"

        def job(file, name):
            scope = (workflows / file).read_text().split("\njobs:\n", 1)[1]
            return re.split(r"\n  [a-z][a-z0-9-]*:\n", scope.split(f"  {name}:\n", 1)[1], 1)[0]

        called = (workflows / "docker-hub.yml").read_text().split("\njobs:\n", 1)[0]
        declaration = called.split("\n  workflow_call:\n", 1)[1]
        names = ("DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN")
        declared = "".join(f"      {name}:\n        required: false\n" for name in names)
        forwarded = "".join(f"      {name}: ${{{{ secrets.{name} }}}}\n" for name in names)
        self.assertIn("\n    secrets:\n" + declared, declaration)
        publisher = job("release.yml", "docker-publish")
        self.assertIn("\n    uses: ./.github/workflows/docker-hub.yml\n", publisher)
        self.assertIn("\n    secrets:\n" + forwarded, publisher)
        self.assertNotIn("secrets: inherit", publisher)
        self.assertIn("publish: true", publisher)
        formal = job("docker-hub.yml", "publish")
        self.assertIn("github.event.created", formal)
        self.assertIn("environment: happy-release", formal)
        for name in names:
            self.assertIn(f"${{{{ secrets.{name} }}}}", formal)
        for file in ("release.yml", "release-preview.yml"):
            self.assertNotIn("secrets:", job(file, "docker-build"))
            self.assertIn("publish: false", job(file, "docker-build"))
        self.assertNotIn("secrets.", job("docker-hub.yml", "build"))

    def test_publisher_retry_uses_the_original_upload_id(self):
        workflow = Path(__file__).resolve().parents[1] / ".github/workflows/docker-hub.yml"
        build, publish = workflow.read_text().split("\n  publish:\n")
        self.assertIn("value: ${{ jobs.build.outputs.artifact_id }}", build)
        self.assertIn("artifact_id: ${{ steps.keep.outputs.artifact-id }}", build)
        self.assertIn("id: keep\n        uses: actions/upload-artifact@", build)
        self.assertIn("ref_sha256: ${{ steps.readback.outputs.ref_sha256 }}", publish)
        self.assertNotIn("outputs.image", build + publish)
        self.assertIn("digest: ${{ steps.readback.outputs.digest }}", publish)
        self.assertIn("PLANNED_HUB: ${{ inputs.repository }}", publish)
        self.assertIn("OCI_ARTIFACT_ID: ${{ inputs.artifact_id }}", publish)
        self.assertIn("artifact-ids: ${{ inputs.artifact_id }}", publish)
        self.assertNotIn("github.run_attempt", publish)
        self.assertNotIn("happy-docker-oci-", publish)
        self.assertIn("run-id: ${{ github.run_id }}", publish)
        self.assertIn("repository: ${{ github.repository }}", publish)
        self.assertIn("github-token: ${{ github.token }}", publish)
        self.assertNotIn("pattern:", publish)
        self.env.update(GITHUB_RUN_ATTEMPT="2", GITHUB_RUN_ID="111")
        self.publish()
        self.env["INDEX_DIGEST"] = sha(b"different build")
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(sum(c[0] == "copy" and c[-1] == "docker://docker.io/org/happy:v1.2.3"
                             for c in self.calls), 1)

    def test_dry_run_does_not_need_credentials(self):
        env = dict(self.env, PUBLISH="false", INDEX_DIGEST="", OCI_ARTIFACT_ID="", GITHUB_EVENT_NAME="workflow_dispatch")
        for key in ("DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME", "HUB_REPOSITORY"):
            del env[key]
        self.assertEqual(hub["validate"](env), "")
        self.assertEqual(hub["verify"](self.path, env, self.transport)[0], sha(self.raw))
        self.assertEqual([c[0] for c in self.calls], ["inspect"])
        with self.assertRaises(ValueError):
            hub["publish"](self.path, env, self.transport)

    def test_incomplete_or_replaced_input_never_logs_in(self):
        for arches in (("amd64",), ("arm64", "arm64"), ("amd64", "386")):
            self.fixture(arches)
            with self.assertRaises(ValueError):
                self.publish()
        self.fixture(revision="b"*40)
        with self.assertRaises(ValueError):
            self.publish()
        self.fixture()
        self.env["INDEX_DIGEST"] = sha(b"other")
        with self.assertRaises(ValueError):
            self.publish()
        self.assertTrue(all(c[0] == "inspect" for c in self.calls))

    def test_runtime_required_before_transport(self):
        for case in ("empty", "root", "wrong-command", "User", "WorkingDir", "StopSignal", "Cmd", "Healthcheck",
                     "wrong-directory-owner", "missing-happy", "arch-happy", "mode-happy",
                     "missing-frpc", "missing-frps", "mode-frps", "arch-frpc", "digest-frps",
                     "missing-hash", "replace", "parent", "whiteout", "opaque"):
            with self.subTest(case=case):
                self.fixture(broken=case)
                with self.assertRaises(ValueError):
                    hub["verify"](self.path, self.env, self.transport)
                with self.assertRaises(ValueError):
                    hub["publish"](self.path, self.env, self.transport)
                self.assertEqual(self.calls, [])

    def test_independent_native_products_bind_both_runtime_executables(self):
        expected = self.products.copy()
        for layer_case in ("plain", "gzip"):
            with self.subTest(layer_case=layer_case):
                self.fixture(layer_case=layer_case)
                self.assertEqual(hub["verify"](self.path, self.env, self.transport,
                                               expected_products=expected)[0], sha(self.raw))
        self.assertEqual(self.publish(expected_products=expected)[1], sha(self.raw))
        self.fixture(broken="changed-happy-bytes")
        self.assertNotEqual(self.products["arm64"], expected["arm64"])
        self.assertEqual(hub["verify"](self.path, self.env, self.transport)[0], sha(self.raw))
        self.calls.clear()
        with self.assertRaisesRegex(ValueError, "native Happy bytes differ: arm64"):
            self.publish(expected_products=expected)
        self.assertEqual(self.calls, [])
        swapped = {arch: self.products[other] for arch, other in (("amd64", "arm64"), ("arm64", "amd64"))}
        with self.assertRaisesRegex(ValueError, "native Happy bytes differ: amd64"):
            hub["verify"](self.path, self.env, self.transport, expected_products=swapped)
        self.assertEqual(self.calls, [])

    def test_publish_cli_pin_token_cannot_be_empty_or_ambiguous(self):
        check = hub["native_product_pin_map"]
        pairs = self.products
        joined = ":".join(pairs[arch] for arch in ("amd64", "arm64"))
        self.assertEqual(check(joined, required=True), pairs)
        self.assertIsNone(check("", required=False))
        for invalid in (None, "", joined + ":", joined.upper(), "0"*64 + ":" + pairs["arm64"],
                        pairs["amd64"] + ":" + pairs["amd64"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check(invalid, required=True)

    def test_native_product_pin_map_is_closed_and_complete(self):
        pins = self.products.copy()
        for bad in ({}, [], {"amd64": pins["amd64"]}, {**pins, "arm": pins["arm64"]},
                    {**pins, "arm64": pins["amd64"]}, {**pins, "arm64": "F"*64},
                    {**pins, "arm64": "sha256:"+pins["arm64"]}, {**pins, "arm64": None}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "invalid native Happy product pins"):
                self.publish(expected_products=bad)
            self.assertEqual(self.calls, [])

    def test_one_corrupt_layer_stops_both_before_login(self):
        raw = self.path.read_bytes()
        arm = json.loads(self.raw)["manifests"][1]
        layer = self.blobs[json.loads(self.blobs[arm["digest"]])["layers"][0]["digest"]]
        self.assertEqual(raw.count(layer), 1)
        self.path.write_bytes(raw.replace(layer, layer[:-1] + b"!"))
        with self.assertRaisesRegex(ValueError, "layer digest mismatch"):
            self.publish()
        self.assertEqual(self.calls, [])

    def test_exact_native_bytes_do_not_override_baseline_oci_platform_selectors(self):
        cases = (
            ({}, {}),
            ({"amd64":{"variant":"v1"}, "arm64":{"variant":"v8"}},
             {"arm64":{"variant":"v8.0"}}),
            ({"arm64":{"variant":"v8.0"}}, {"amd64":{"variant":"v1"}}),
        )
        for selectors, configs in cases:
            with self.subTest(selectors=selectors, configs=configs):
                self.calls.clear()
                self.fixture(selectors=selectors, configurations=configs)
                self.assertEqual(self.publish(expected_products=self.products)[1], sha(self.raw))

        invalid = (
            ("amd64", {"variant":"v3"}, {}),
            ("arm64", {"variant":"v9"}, {"variant":"v9"}),
            ("arm64", {}, {"variant":"v8.1"}),
            ("amd64", {}, {"variant":"v2"}),
            ("arm64", {"variant":None}, {}),
            ("arm64", {}, {"variant":8}),
            ("amd64", {"os.version":"1.0"}, {}),
            ("arm64", {}, {"os.features":["nonportable"]}),
            ("amd64", {"features":["extra"]}, {}),
        )
        for arch, selector, config in invalid:
            with self.subTest(arch=arch, selector=selector, config=config):
                self.calls.clear()
                self.fixture(selectors={arch:selector}, configurations={arch:config})
                with self.assertRaisesRegex(ValueError, "baseline OCI platform"):
                    self.publish(expected_products=self.products)
                self.assertEqual(self.calls, [])

    def test_both_platforms_require_matching_unpacked_layers_before_transport(self):
        for case in ("wrong", "shared-wrong", "shared-type", "missing", "extra", "truncated", "unknown"):
            with self.subTest(case=case):
                self.fixture(layer_case=case)
                with self.assertRaises(ValueError):
                    hub["verify"](self.path, self.env, self.transport)
                self.assertEqual(self.calls, [])

    def test_plain_and_shared_layers_and_total_limit(self):
        for case in ("plain", "shared", "gzip"):
            with self.subTest(case=case):
                self.fixture(layer_case=case)
                self.assertEqual(hub["verify"](self.path, self.env, self.transport)[0], sha(self.raw))
                # Each synthetic tar is exactly 10 KiB. Both references count
                # against the expansion budget even when sharing a blob.
                with patch.dict(hub["verify"].__globals__, MAX_EXPANDED=6*10240-1), self.assertRaises(ValueError):
                    hub["verify"](self.path, self.env, self.transport)

    def test_outer_descriptor_is_unique_and_matches_transport(self):
        for args in ({"count": 2}, {"count": 0}, {"delta": 1}):
            self.fixture(**args)
            with self.assertRaises(ValueError):
                self.publish()
        self.assertEqual(self.calls, [])
        self.fixture()
        with self.assertRaisesRegex(ValueError, "transport selected"):
            hub["verify"](self.path, self.env, lambda *args: self.outer)

    @unittest.skipUnless(shutil.which("skopeo") or os.environ.get("REQUIRE_SKOPEO"),
                         "real Skopeo is required on the release runner")
    def test_real_oci_archive_transport_selects_inner_index(self):
        for case in ("plain", "gzip"):
            with self.subTest(case=case):
                self.fixture(layer_case=case)
                self.check_offline_copy()

    def check_offline_copy(self):
        digest, pair = hub["verify"](self.path, self.env)
        self.assertEqual(digest, sha(self.raw))
        self.assertNotEqual(digest, sha(self.outer))
        self.assertEqual(set(pair), {"amd64", "arm64"})
        # Trust only this synthetic local input for this one offline copy.
        policy = self.path.parent / "policy.json"
        policy.write_text(json.dumps({"default": [{"type": "reject"}], "transports": {
            "oci-archive": {str(self.path.resolve()): [{"type": "insecureAcceptAnything"}]}}}))
        dest = self.path.parent / sha(self.raw)[7:]
        hub["skopeo"]("--policy", str(policy), "copy", "--all", "--preserve-digests",
                      "oci-archive:" + str(self.path), "oci:" + str(dest))
        self.assertEqual(hub["skopeo"]("inspect", "--raw", "oci:" + str(dest)), self.raw)
        for digest, data in self.blobs.items():
            self.assertEqual((dest / "blobs" / "sha256" / digest[7:]).read_bytes(), data)

    def test_unconfirmed_registry_state_blocks_write(self):
        self.tags = None
        with self.assertRaisesRegex(ValueError, "cannot confirm"):
            self.publish()
        self.assertNotIn("copy", [c[0] for c in self.calls])

    def test_first_authorized_push_treats_only_name_unknown_as_missing(self):
        import subprocess

        # Use the actual skopeo wrapper against controlled CLI results.
        errors = (
            ("name unknown: repository name not known to registry", True),
            ("unauthorized: authentication required", False),
            ("denied: name unknown is not an authorization", False),
            ("invalid status code 404", False),
            ("toomanyrequests: retry later", False),
        )
        for detail, allowed in errors:
            with self.subTest(detail=detail):
                self.calls.clear()

                def transport(*cmd, **kwargs):
                    if cmd[0] == "list-tags":
                        self.calls.append(cmd)
                        line = 'time="2026-12-21T00:00:00Z" level=fatal msg="Error listing repository tags: fetching tags list: ' + detail + '"'
                        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                                ["skopeo"], 1, stdout=b"", stderr=line.encode())):
                            return hub["skopeo"](*cmd, **kwargs)
                    return self.transport(*cmd, **kwargs)

                if allowed:
                    receipt = hub["publish"](self.path, self.env, transport, expected_products=self.products)
                    self.assertEqual(receipt[1], sha(self.raw))
                    self.assertEqual(sum(c[0] == "copy" and "--src-no-creds" not in c for c in self.calls), 1)
                    self.assertEqual(sum(c[0] == "copy" and "--src-no-creds" in c for c in self.calls), 1)
                else:
                    with self.assertRaisesRegex(ValueError, "skopeo list-tags failed"):
                        hub["publish"](self.path, self.env, transport, expected_products=self.products)
                    self.assertFalse(any(c[0] == "copy" for c in self.calls))

    def test_copy_once_then_read_back_tag_and_both_children(self):
        self.assertEqual(self.publish(), (hashlib.sha256(("docker.io/org/happy@" + sha(self.raw)).encode()).hexdigest(), sha(self.raw)))
        self.assertEqual([c[0] for c in self.calls], ["inspect", "login", "list-tags", "copy",
                         "inspect", "inspect", "inspect", "inspect", "copy", "inspect", "inspect"])
        self.assertEqual(self.calls[5][-1], "docker://docker.io/org/happy@"+sha(self.raw))
        self.assertEqual(len({c[-1] for c in self.calls[6:8]}), 2)
        for call in [*self.calls[4:8], self.calls[-1]]:
            self.assertEqual(call[1:-1], ("--no-creds", "--raw"))
        self.assertEqual(self.calls[8][1:4], ("--src-no-creds", "--all", "--preserve-digests"))
        self.assertTrue(self.calls[9][-1].startswith("oci-archive:"))

    def test_latest_names_only_the_published_index(self):
        def transport(*cmd, stdin=b""):
            if cmd[0] == "copy":
                # registry-to-registry: the verified digest becomes the moving tag
                self.calls.append(cmd)
                self.assertEqual(cmd[1:3], ("--authfile", cmd[2]))
                self.assertEqual(cmd[3:7], ("--all", "--preserve-digests", "docker://docker.io/org/happy@" + sha(self.raw), "docker://docker.io/org/happy:latest"))
                self.assertEqual(stdin, b"")
                return b""
            return self.transport(*cmd, stdin=stdin)

        with redirect_stdout(io.StringIO()):
            hub["tag_latest"](self.env, sha(self.raw), transport)
        self.assertEqual([c[0] for c in self.calls], ["login", "copy", "inspect"])
        self.assertEqual(self.calls[-1][1:-1], ("--no-creds", "--raw"))
        self.assertEqual(self.calls[-1][-1], "docker://docker.io/org/happy:latest")
        self.assertTrue(all(c[0] != "inspect" or "--authfile" not in c for c in self.calls))
        # a registry whose latest is not the verified index fails closed
        for digest, bad, error in ((sha(self.raw), "tag", "latest tag differs"), ("v1.2.3", "", "published digest required")):
            with self.subTest(error=error):
                self.calls.clear()
                self.bad = bad
                with self.assertRaisesRegex(ValueError, error):
                    hub["tag_latest"](self.env, digest, transport)
        self.bad = ""
        self.calls.clear()
        with self.assertRaisesRegex(ValueError, "missing DOCKERHUB_USERNAME"):
            hub["tag_latest"](dict(self.env, DOCKERHUB_TOKEN=""), sha(self.raw), transport)
        self.assertEqual(self.calls, [])

    def test_uncertain_single_upload_only_confirms_exact_anonymous_delivery(self):
        import subprocess
        cmdline_error = "fixture-private-diagnostic"
        tag_ref = "docker://docker.io/org/happy:v1.2.3"
        receipt = (hashlib.sha256(("docker.io/org/happy@" + sha(self.raw)).encode()).hexdigest(), sha(self.raw))

        for fault in ("committed", "absent", "conflicting", "amd64", "arm64", "blob-access", "tag-moved", "rejected"):
            with self.subTest(fault=fault):
                self.calls.clear()
                self.bad = fault if fault == "blob-access" else ""
                children = {row["platform"]["architecture"]:row["digest"] for row in json.loads(self.raw)["manifests"]}
                sent = []
                tag_reads = []

                def transport(*cmd, **kwargs):
                    if cmd[0] == "copy" and cmd[-1] == tag_ref:
                        self.transport(*cmd, **kwargs)
                        sent.append(cmd)
                        if fault == "rejected":
                            raise ValueError("fixture: explicit publication denial")
                        raise subprocess.TimeoutExpired(["skopeo", "copy"], 900, stderr=cmdline_error.encode())
                    if cmd[0] == "inspect" and cmd[-1] == tag_ref:
                        self.assertEqual(cmd[1:-1], ("--no-creds", "--raw"))
                        self.assertEqual(len(sent), 1)
                        tag_reads.append(cmd)
                        response = self.transport(*cmd, **kwargs)
                        if fault == "absent":
                            raise ValueError("fixture: registry HTTP 404")
                        if fault == "conflicting" or (fault == "tag-moved" and len(tag_reads) == 2):
                            return b"wrong tag index"
                        return response
                    response = self.transport(*cmd, **kwargs)
                    if fault in children and cmd[0] == "inspect" and cmd[-1].endswith("@"+children[fault]):
                        return b"wrong platform manifest"
                    return response

                args = (self.path, self.env, transport)
                with redirect_stdout(io.StringIO()) as log:
                    if fault == "committed":
                        self.assertEqual(hub["publish"](*args, expected_products=self.products), receipt)
                        self.assertIn("Verified Docker Hub", log.getvalue())
                    else:
                        message = "explicit publication denial" if fault == "rejected" else "upload outcome unconfirmed"
                        with self.assertRaisesRegex(ValueError, message) as result:
                            hub["publish"](*args, expected_products=self.products)
                        self.assertNotIn(cmdline_error, str(result.exception))
                        self.assertNotIn("Verified Docker Hub", log.getvalue())
                self.assertEqual(len(sent), 1)
                self.assertEqual(sum(c[0] == "login" for c in self.calls), 1)
                self.assertEqual(len(tag_reads), {"committed":2, "tag-moved":2, "rejected":0}.get(fault, 1))
                reads = [c for c in self.calls if c[0] == "copy" and "--src-no-creds" in c]
                self.assertEqual(len(reads), int(fault in ("committed", "blob-access", "tag-moved")))
                if reads:
                    self.assertEqual(reads[0][-2], tag_ref.rsplit(":", 1)[0]+"@"+sha(self.raw))

    def test_insufficient_private_staging_refuses_before_registry_login(self):
        with patch.object(shutil, "disk_usage", return_value=type("Space", (), {"free":0})()), \
             self.assertRaisesRegex(ValueError, "Not enough staging space"):
            self.publish()
        self.assertEqual(self.calls, [])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_publication_uses_verified_private_input_after_original_is_replaced(self):
        original = self.path.read_bytes()
        uploads = []
        for mutate in ("rename", "rewrite"):
            with self.subTest(mutate=mutate):
                self.path.write_bytes(original)
                self.calls.clear()
                uploads.clear()

                def transport(*cmd, **kwargs):
                    if cmd[0] == "list-tags":
                        if mutate == "rename":
                            replacement = self.path.with_name("substitute.oci.tar")
                            replacement.write_bytes(b"unverified replacement")
                            replacement.replace(self.path)
                        else:
                            self.path.write_bytes(b"unverified replacement")
                    if cmd[0] == "copy" and cmd[-1].startswith("docker://"):
                        inspected = Path(cmd[-2].removeprefix("oci-archive:"))
                        self.assertEqual(inspected.read_bytes(), original, "upload saw an unverified archive")
                        self.assertNotEqual(inspected, self.path)
                        self.assertEqual(inspected.stat().st_mode & 0o777, 0o400)
                        self.assertEqual(inspected.parent.stat().st_mode & 0o777, 0o700)
                        uploads.append(inspected)
                    elif cmd[0] == "copy" and "--src-no-creds" in cmd:
                        self.path.write_bytes(original)  # Owned mock registry only.
                    return self.transport(*cmd, **kwargs)

                with redirect_stdout(io.StringIO()):
                    self.assertEqual(hub["publish"](self.path, self.env, transport)[1], sha(self.raw))
                upload, = uploads
                self.assertFalse(upload.parent.exists())

    def test_manifests_are_not_evidence_of_anonymous_blob_delivery(self):
        self.tags = ["v1.2.3"]
        for fault in ("blob-access", "blob-short"):
            with self.subTest(fault=fault):
                self.calls.clear()
                self.bad = fault
                with redirect_stdout(io.StringIO()) as log, self.assertRaisesRegex(
                        ValueError, "anonymous OCI pull/readback unconfirmed"):
                    hub["publish"](self.path, self.env, self.transport)
                self.assertEqual([c[0] for c in self.calls], ["inspect", "login", "list-tags",
                                 "inspect", "inspect", "inspect", "inspect", "copy"])
                self.assertEqual(self.calls[-1][1], "--src-no-creds")
                self.assertNotIn("Verified Docker Hub", log.getvalue())

    def test_private_repository_cannot_confirm_public_delivery(self):
        self.tags = ["v1.2.3"]
        anonymous = []

        def private(*cmd, **kwargs):
            if cmd[0] == "inspect" and "--no-creds" in cmd:
                anonymous.append(cmd)
                # The same fixture accepts authenticated reads and blocks
                # the first anonymous manifest read like a private repository.
                raise ValueError("fixture: registry HTTP 401")
            return self.transport(*cmd, **kwargs)

        with redirect_stdout(io.StringIO()) as log, self.assertRaisesRegex(
                ValueError, "anonymous manifest readback unconfirmed"):
            hub["publish"](self.path, self.env, private)
        self.assertEqual(anonymous, [("inspect", "--no-creds", "--raw", "docker://docker.io/org/happy:v1.2.3")])
        self.assertNotIn("copy", [c[0] for c in self.calls])
        self.assertNotIn("Verified Docker Hub", log.getvalue())

    def test_existing_version_never_written_even_if_different(self):
        self.tags = ["v1.2.3"]
        self.publish()
        for self.bad in ("tag", "index", "child"):
            with self.assertRaises(ValueError):
                self.publish()
        copies = [c for c in self.calls if c[0] == "copy"]
        self.assertEqual(len(copies), 1)
        self.assertEqual(copies[0][1], "--src-no-creds")


class NativeRelease(unittest.TestCase):
    def test_native_oci_requests_commit_epoch_for_exported_layers(self):
        # Exercise the actual release preparer. Only the private artifact
        # paths, native intake and Buildx/OCI transport are substituted.
        from contextlib import nullcontext
        from types import SimpleNamespace

        prepare = runpy.run_path(str(Path(__file__).with_name("build-release-native-oci.py")))["prepare"]
        source = dict(sourceCommit="a"*40, sourceDateEpoch=1760000000)
        products = {"amd64":{"sha256":"1"*64}, "arm64":{"sha256":"2"*64}}
        env = dict(PUBLISH="false", GITHUB_SHA=source["sourceCommit"], GITHUB_REPOSITORY="huluohu/Happy")
        runner = Path("/owned-native-test")
        stamp = (1, 2, 0o100600, 100, 456, 789)
        digest = "sha256:" + "b"*64
        commands = []

        def run(argv, *, stdin, cwd, check):
            self.assertTrue(check)
            self.assertEqual(stdin.getvalue(), b"cohort")
            commands.append(argv)

        overrides = dict(
            closed_directory=lambda _path: None,
            verified_inputs=lambda *_args: nullcontext((source, products, lambda: None)),
            tempfile=SimpleNamespace(TemporaryDirectory=lambda **_kw: nullcontext(runner/"work"),
                                     TemporaryFile=lambda **_kw: io.BytesIO()),
            LOCAL=dict(write_cohort_context=lambda _r, _s, _p, sink, **_opts: sink.write(b"cohort")),
            HUB=dict(validate=lambda _env: None,
                     verify=lambda _archive, _env, **_kw: (digest, {})),
            PRODUCER=dict(observed=lambda _path: stamp),
            subprocess=SimpleNamespace(run=run),
            os=SimpleNamespace(environ=env, link=lambda *_args, **_kw: None,
                               path=SimpleNamespace(lexists=lambda _path: False,
                                                    samestat=lambda left, right: left == right)),
        )
        with patch.dict(prepare.__globals__, overrides), patch.object(Path, "mkdir"), \
                patch.object(Path, "lstat", return_value=stamp):
            self.assertEqual(prepare("v1.2.3", runner/"desktop", runner/"evidence", "c"*64, runner),
                             (digest, "1"*64 + ":" + "2"*64))
        self.assertEqual(len(commands), 1)
        argv = commands[0]
        self.assertIn("SOURCE_DATE_EPOCH=1760000000", argv)
        self.assertEqual(argv[argv.index("--output")+1],
                         "type=oci,rewrite-timestamp=true,dest=/owned-native-test/work/happy.oci.tar")


if __name__ == "__main__":
    unittest.main()
