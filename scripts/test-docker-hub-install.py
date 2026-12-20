"""No registry or daemon. Render the production files with a local Compose CLI."""
from contextlib import redirect_stderr, redirect_stdout
import io
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
app = runpy.run_path(str(ROOT / "docker/install-hub.py"))
ID = "sha256:" + "b" * 64
IDS = {"amd64": ID, "arm64": "sha256:" + "e" * 64}
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
CHILDREN = {arch: json.dumps({"schemaVersion": 2, "mediaType": MANIFEST_TYPE, "layers": [],
                             "config": {"mediaType": CONFIG_TYPE, "size": 88, "digest": pin}}).encode()
            for arch, pin in IDS.items()}
INDEX = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
         "manifests": [{"mediaType": MANIFEST_TYPE, "size": len(raw),
                        "platform": {"os": "linux", "architecture": arch},
                        "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}
                       for arch, raw in CHILDREN.items()]}
PAYLOAD = json.dumps(INDEX).encode()
IMAGE = "docker.io/example/happy@sha256:" + hashlib.sha256(PAYLOAD).hexdigest()
CHILD_REFS = {row["platform"]["architecture"]: IMAGE.split("@", 1)[0] + "@" + row["digest"]
              for row in INDEX["manifests"]}
LOCAL = "unix:///var/run/docker.sock"
CID = "a" * 64
LIVE_FAULTS = ("bootstrap", "recovery", "unknown", "restart", "swapped", "new-generation",
               "changed-engine", "changed-root", "wrong-owner-project", "changed-tls")
PROJECT = "happy-fresh"
MEDIA = "/srv/happy-files"


class Hub(unittest.TestCase):
    def test_prepare_is_only_an_explicit_fresh_apply_modifier(self):
        base = ["install-hub.py", "--image", IMAGE, "--arch", "amd64", "--project", PROJECT,
                "--storage-dir", MEDIA, "--version", "v1.2.3", "--private-dir", "/fixture/private"]
        def forbidden(*_a, **_kw):
            self.fail("invalid CLI combination reached the installer")
        for other in ([], ["--resume-first-start"], ["--check-owner-status"]):
            with self.subTest(other=other), patch("sys.argv", base+other+["--prepare-first-start-resume"]), \
                    patch.dict(app["main"].__globals__, install=forbidden), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    app["main"]()
                self.assertEqual(stop.exception.code, 2)

    def test_pinned_reference_only(self):
        for invalid in ("example/happy:latest", "example/happy", IMAGE[:-1], IMAGE + ":v1",
                        IMAGE.replace("docker.io", "example.com"), IMAGE.replace("happy@", "happy:v1@")):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                app["selection"](invalid, "amd64", PROJECT, MEDIA)
        for invalid in ("/", "/dev/null", "files", "/home/../data", "/tmp/data,readonly"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                app["selection"](IMAGE, "amd64", PROJECT, invalid)

    def test_publisher_compatible_names_keep_the_exact_index_reference(self):
        for name in ("happy--home", "happy__home", "happy---home"):
            reference = IMAGE.replace("/happy@", "/"+name+"@")
            with self.subTest(reference=reference):
                _, settings = app["selection"](reference, "arm64", PROJECT, MEDIA)
                self.assertEqual(settings["HAPPY_HUB_REPOSITORY"] + "@sha256:" + settings["HAPPY_HUB_INDEX"], reference)
        for name in ("happy___home", "happy-__home", "happy..home", "extra/happy", "x"*248):
            with self.subTest(name=name), self.assertRaises(ValueError):
                app["selection"](IMAGE.replace("/happy@", "/"+name+"@"), "amd64", PROJECT, MEDIA)

    def test_index_is_approved_raw_bytes_and_both_platforms(self):
        verify = app["verify_index"]
        verify(PAYLOAD, IMAGE.split("@")[1])
        with self.assertRaises(ValueError):
            verify(PAYLOAD + b"\n", IMAGE.split("@")[1])
        rows = INDEX["manifests"]
        for wrong in (dict(INDEX, mediaType=rows[0]["mediaType"]), dict(INDEX, manifests=rows[:1]),
                      dict(INDEX, manifests=rows*2), dict(INDEX, manifests=[rows[1], rows[1]])):
            raw = json.dumps(wrong).encode()
            with self.assertRaises(ValueError):
                verify(raw, "sha256:" + hashlib.sha256(raw).hexdigest())

    def test_digest_pinned_index_still_requires_generic_linux_platforms(self):
        def verify_with(arch, requirements):
            index = json.loads(PAYLOAD)
            selected, = (row for row in index["manifests"] if row["platform"]["architecture"] == arch)
            selected["platform"].update(requirements)
            raw = json.dumps(index).encode()
            return app["verify_index"](raw, "sha256:" + hashlib.sha256(raw).hexdigest())

        for arch, variant in (("amd64", ""), ("amd64", "v1"), ("arm64", ""),
                              ("arm64", "v8"), ("arm64", "v8.0")):
            with self.subTest(baseline=(arch, variant)):
                self.assertEqual(set(verify_with(arch, {"variant": variant})), {"amd64", "arm64"})

        for arch, requirements in (("amd64", {"variant": "v3"}), ("arm64", {"variant": "v9"}),
                                   ("arm64", {"variant": None}), ("amd64", {"os.version": "special"}),
                                   ("arm64", {"os.features": ["special"]}), ("amd64", {"features": ["sse4"]})):
            with self.subTest(requirement=(arch, requirements)), self.assertRaisesRegex(ValueError, "unexpected_platform"):
                verify_with(arch, requirements)

    @patch.dict(os.environ, {}, clear=True)
    def test_apply_checks_selected_manifest_and_image_id_before_any_container(self):
        docker = ["docker", "--host", LOCAL]
        for arch in IDS:
            for fault in ("other-child", "unapproved-config", "wrong-containerd-descriptor", "containerd-approved"):
                with self.subTest(arch=arch, fault=fault):
                    seen = []

                    def execute(argv, env, timeout):
                        self.assertEqual(argv[:3], docker)
                        operation = argv[3:]
                        if operation[:2] in (["network", "ls"], ["volume", "ls"]):
                            return b""
                        if operation[-3:] == ["config", "--format", "json"]:
                            return b"{}"
                        if operation[:1] == ["buildx"]:
                            if operation[-1] == IMAGE:
                                seen.append("index")
                                return PAYLOAD
                            self.assertEqual(operation[-1], CHILD_REFS[arch])
                            seen.append("selected-child")
                            other = "arm64" if arch == "amd64" else "amd64"
                            return CHILDREN[other if fault == "other-child" else arch]
                        if operation[:2] == ["image", "pull"]:
                            self.assertEqual(operation[2:], ["--platform", "linux/" + arch, IMAGE])
                            seen.append("pull")
                            return b""
                        if operation[:2] == ["image", "inspect"]:
                            seen.append("inspect")
                            self.assertEqual(operation[3], app["INSTALL_FIELDS"])
                            index = IMAGE.split("@", 1)[1]
                            modern = fault in ("wrong-containerd-descriptor", "containerd-approved")
                            descriptor = {"digest": index, "mediaType": INDEX["mediaType"],
                                          "size": len(PAYLOAD) + (fault == "wrong-containerd-descriptor")}
                            return json.dumps([index if modern else "sha256:" + "f" * 64, [IMAGE],
                                               "10001:10001", "linux", arch, ["/usr/local/bin/happy"],
                                               "https://github.com/huluohu/Happy", "v1.2.3", "c" * 40,
                                               descriptor if modern else None]).encode()
                        if operation[:1] == ["run"] and fault == "containerd-approved":
                            seen.append("admitted")
                            raise ValueError("test halts at first container boundary")
                        self.fail(("unexpected mutation before image proof", operation))

                    with patch.dict(app["install"].__globals__, {"empty_media": lambda *_: None,
                                                                 "check_management_port": lambda *_: None,
                                                                 "render": lambda *_: None,
                                                                 "private_file": lambda *_: b"fixture"}), \
                            patch.dict(app["storage"], {"docker_connection": lambda _: (docker, {})}), \
                            patch.dict(app["fresh"], {"verify": lambda *_a, **_kw: LOCAL}), \
                            patch.dict(app["ca"], {"inputs": lambda *_: "a" * 64 + " " + "b" * 64}), \
                            patch.object(Path, "read_text", return_value="owned fixture"), \
                            patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True), \
                            patch("subprocess.run") as spawn, self.assertRaisesRegex(
                                ValueError, {"other-child": "platform_manifest_digest_mismatch",
                                             "unapproved-config": "pulled_image_config_not_approved",
                                             "wrong-containerd-descriptor": "pulled_image_target_not_approved",
                                             "containerd-approved": "test halts at first container boundary"}[fault]):
                        app["install"](IMAGE, arch, PROJECT, MEDIA, "v1.2.3", Path("/private"), True, execute)
                    spawn.assert_not_called()
                    expected = ["index", "selected-child"]
                    if fault != "other-child":
                        expected += ["pull", "inspect"]
                    if fault == "containerd-approved":
                        expected.append("admitted")
                    self.assertEqual(seen, expected)

    @patch.dict(os.environ, {}, clear=True)
    def test_bad_policy_never_creates_compose_project_state(self):
        docker = ["docker", "--host", LOCAL]
        policy = b"owned malformed policy fixture"
        for arch, image_id in IDS.items():
            with self.subTest(arch=arch):
                seen = []

                def execute(argv, env, timeout):
                    self.assertEqual(argv[:3], docker)
                    op = argv[3:]
                    if op[:2] in (["network", "ls"], ["volume", "ls"]):
                        return b""
                    if op[-3:] == ["config", "--format", "json"]:
                        return b"{}"
                    if op[:1] == ["buildx"]:
                        return PAYLOAD if op[-1] == IMAGE else CHILDREN[arch]
                    if op[:2] == ["image", "pull"]:
                        return b""
                    if op[:2] == ["image", "inspect"]:
                        return json.dumps([image_id, [IMAGE], "10001:10001", "linux", arch,
                                           ["/usr/local/bin/happy"], "https://github.com/huluohu/Happy",
                                           "v1.2.3", "c"*40, None]).encode()
                    if op[:1] == ["run"]:
                        self.assertIn(app["EMPTY"], op)
                        return b""
                    self.fail(("unexpected Docker command before policy validation", op))

                def launch(argv, **kwargs):
                    self.assertEqual(argv[:4], [*docker, "run"],
                                     "invalid policy got as far as a Compose project write")
                    self.assertEqual(argv[argv.index("--network")+1], "none")
                    self.assertEqual(argv[argv.index("--pull")+1], "never")
                    self.assertEqual(argv[argv.index("--user")+1], "10001:10001")
                    for flag in ("--rm", "--read-only", "--no-healthcheck", "--tmpfs"):
                        self.assertIn(flag, argv)
                    for flag in ("--mount", "--volume", "-v"):
                        self.assertNotIn(flag, argv)
                    self.assertIn(IMAGE, argv)
                    self.assertEqual(argv[argv.index("--platform")+1], "linux/" + arch)
                    self.assertEqual(kwargs["input"], policy)
                    self.assertIn(hashlib.sha256(policy).hexdigest(), argv)
                    seen.append("policy")
                    raise subprocess.CalledProcessError(1, argv, stderr=b"private fixture detail")

                with tempfile.TemporaryDirectory() as tmp, \
                     patch.dict(app["install"].__globals__, {"empty_media": lambda *_: None,
                         "check_management_port": lambda: None, "render": lambda *_: None,
                         "private_file": lambda *_: policy}), \
                     patch.dict(app["storage"], {"docker_connection": lambda _: (docker, {})}), \
                     patch.dict(app["fresh"], {"verify": lambda *_a, **_kw: LOCAL + " engine disk:1:2"}), \
                     patch.dict(app["ca"], {"inputs": lambda *_: hashlib.sha256(policy).hexdigest()+" "+"b"*64}), \
                     patch.object(Path, "read_text", return_value="owned fixture"), \
                     patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True), \
                     patch("subprocess.run", launch):
                    with self.assertRaisesRegex(ValueError, "^initial_password_policy_unavailable$"):
                        app["install"](IMAGE, arch, PROJECT, MEDIA, "v1.2.3", Path(tmp), True, execute)
                    self.assertEqual(list(Path(tmp).iterdir()), [])
                self.assertEqual(seen, ["policy"])

    @patch.dict(os.environ, {}, clear=True)
    def test_bad_tls_pair_leaves_fresh_volume_and_receipt_uncreated(self):
        docker = ["docker", "--host", LOCAL]
        material = {"password-policy.json": b"owned policy fixture", "management-tls.json": b"owned TLS fixture",
                    "management-ca.pem": b"owned mismatched CA fixture"}
        digests = {name: hashlib.sha256(value).hexdigest() for name, value in material.items()}
        seen = []

        def execute(argv, env, timeout):
            op = argv[3:]
            if op[:2] in (["network", "ls"], ["volume", "ls"]):
                return b""
            if op[-3:] == ["config", "--format", "json"]:
                return b"{}"
            if op[:1] == ["buildx"]:
                return PAYLOAD if op[-1] == IMAGE else CHILDREN["amd64"]
            if op[:2] == ["image", "pull"]:
                return b""
            if op[:2] == ["image", "inspect"]:
                return json.dumps([IDS["amd64"], [IMAGE], "10001:10001", "linux", "amd64",
                                   ["/usr/local/bin/happy"], "https://github.com/huluohu/Happy",
                                   "v1.2.3", "c"*40, None]).encode()
            if op[:1] == ["run"]:
                self.assertIn(app["EMPTY"], op)
                return b""
            self.fail(("unexpected Docker operation", op))

        def launch(argv, **kwargs):
            self.assertEqual(argv[:4], [*docker, "run"], "mismatched TLS got as far as a Compose write")
            if not seen:
                seen.append("policy")
                return subprocess.CompletedProcess(argv, 0, b"")
            self.assertIn(app["TLS_CHECK"], argv)
            self.assertEqual(kwargs["input"], material["management-tls.json"] + material["management-ca.pem"])
            self.assertIn(digests["management-tls.json"], argv)
            self.assertIn(digests["management-ca.pem"], argv)
            self.assertNotIn("--mount", argv)
            self.assertIn("--no-healthcheck", argv)
            self.assertEqual(argv[argv.index("--log-driver")+1], "none")
            seen.append("tls")
            raise subprocess.CalledProcessError(1, argv, stderr=b"private fixture details")

        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(app["install"].__globals__, {"empty_media": lambda *_: None,
                        "check_management_port": lambda: None, "render": lambda *_: None,
                        "private_file": lambda path, _: material[path.name]}), \
             patch.dict(app["storage"], {"docker_connection": lambda _: (docker, {})}), \
             patch.dict(app["fresh"], {"verify": lambda *_a, **_kw: LOCAL + " engine disk:1:2"}), \
             patch.dict(app["ca"], {"inputs": lambda *_: digests["management-tls.json"] + " " +
                                    digests["management-ca.pem"]}), \
             patch.object(Path, "read_text", return_value="owned fixture"), \
             patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True), \
             patch("subprocess.run", launch):
            with self.assertRaisesRegex(ValueError, "^initial_management_tls_unavailable$"):
                app["install"](IMAGE, "amd64", PROJECT, MEDIA, "v1.2.3", Path(tmp), True, execute)
            self.assertEqual(list(Path(tmp).iterdir()), [])
        self.assertEqual(seen, ["policy", "tls"])

    def test_empty_directory_checked_without_creating_anything(self):
        with tempfile.TemporaryDirectory() as tmp:
            info = os.stat(tmp)
            with patch.dict(app["storage"], {"host_identity": lambda path: (info.st_dev, info.st_ino)}):
                app["empty_media"](tmp)
                old = Path(tmp) / ".keep"
                old.write_bytes(b"untouched")
                with self.assertRaises(ValueError):
                    app["empty_media"](tmp)
                self.assertEqual(old.read_bytes(), b"untouched")

    @patch.dict(os.environ, {}, clear=True)
    def test_preflight_explains_host_file_access_before_any_docker_write(self):
        docker = ["docker", "--host", LOCAL]

        def no_docker(*args, **kwargs):
            self.fail("unexpected Docker call after the file directory was refused")

        def run_install(*args, **kwargs):
            return app["install"](*args[:7], execute=no_docker, **kwargs)

        argv = ["install-hub.py", "--image", IMAGE, "--arch", "amd64", "--project", PROJECT,
                "--storage-dir", MEDIA, "--version", "v1.2.3"]
        with (
            patch.dict(app["main"].__globals__, {"install": run_install}),
            patch.dict(app["storage"], {"docker_connection": lambda _execute: (docker, {}),
                                        "host_identity": lambda _path: (12, 34)}),
            patch.dict(app["fresh"], {"verify": lambda *_args, **_kwargs: LOCAL}),
            patch.object(sys, "argv", argv),
            patch.object(os, "open", side_effect=PermissionError(MEDIA)),
            self.assertRaisesRegex(SystemExit, "Cannot read the file directory on the host"),
        ):
            app["main"]()

    @patch.dict(os.environ, {}, clear=True)
    def test_unrelated_network_overlap_refused_before_project_initialization(self):
        docker = ["docker", "--host", LOCAL]
        network = "4" * 64
        for subnet, config_only, driver, occupied in (
                ("172.30.92.128/25", False, "default", True), ("172.30.91.0/24", False, "default", False),
                ("fd00:beef::/64", False, "default", False), ("172.30.92.0/24", True, "default", False),
                ("172.30.92.0/24", False, "fixture-external", False)):
            for apply in (False, True) if occupied else (False,):
                with self.subTest(subnet=subnet, config_only=config_only, driver=driver, apply=apply):
                    reads = []

                    def execute(argv, env, timeout):
                        self.assertEqual(argv[:3], docker)
                        op = argv[3:]
                        if op == ["network", "ls", "--quiet", "--no-trunc", "--filter", "scope=local"]:
                            reads.append("list")
                            return (network + "\n").encode()
                        if op[:2] in (["network", "ls"], ["volume", "ls"]):
                            return b""
                        if op == ["network", "inspect", "--format",
                                  "[{{json .ConfigOnly}},{{json .IPAM.Driver}},{{json .IPAM.Config}}]", network]:
                            reads.append("inspect")
                            return json.dumps([config_only, driver, [{"Subnet": subnet}]]).encode()
                        if op[-3:] == ["config", "--format", "json"]:
                            return json.dumps({"networks": {"happy_storage_management": {
                                "ipam": {"config": [{"subnet": "172.30.92.0/24"}]}}}}).encode()
                        self.fail(("unexpected Docker operation in fresh preview", op))

                    with (
                        patch.dict(app["install"].__globals__, {"empty_media": lambda *_: None,
                                   "render": lambda *_: None, "check_management_port": lambda: None}),
                        patch.dict(app["storage"], {"docker_connection": lambda _: (docker, {})}),
                        patch.dict(app["fresh"], {"verify": lambda *_a, **_kw: LOCAL}),
                        redirect_stdout(io.StringIO()),
                    ):
                        args = (IMAGE, "amd64", PROJECT, MEDIA, "v1.2.3", Path("/private"), apply, execute)
                        if occupied:
                            with self.assertRaisesRegex(ValueError, "management subnet"):
                                app["install"](*args)
                        else:
                            app["install"](*args)
                    self.assertEqual(reads, ["list", "inspect"])

    def test_management_port_rejects_occupancy_and_releases_probe(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
            occupied.bind(("127.0.0.1", 0))
            port = occupied.getsockname()[1]
            with self.assertRaisesRegex(ValueError, "management port"):
                app["check_management_port"](port)
        app["check_management_port"](port)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as released:
            released.bind(("127.0.0.1", port))

    @patch.dict(os.environ, {}, clear=True)
    def test_management_port_guard_precedes_pull_and_any_initialization(self):
        for apply, second_check in ((False, False), (True, False), (True, True)):
            seen = []
            probes = 0

            def port():
                nonlocal probes
                probes += 1
                if not second_check or probes == 2:
                    raise ValueError("management port unavailable")

            def execute(argv, env, timeout):
                operation = argv[3:]
                if operation[:2] in (["network", "ls"], ["volume", "ls"]):
                    return b""
                if operation[-3:] == ["config", "--format", "json"]:
                    return b"{}"
                if operation[:1] == ["buildx"]:
                    if operation[-1] == IMAGE:
                        seen.append("read-index")
                        return PAYLOAD
                    self.assertEqual(operation[-1], CHILD_REFS["amd64"])
                    seen.append("read-child")
                    return CHILDREN["amd64"]
                self.fail(("unexpected Docker action before port admission", operation))

            docker = ["docker", "--host", LOCAL]
            with self.subTest(apply=apply, second_check=second_check):
                with patch.dict(app["install"].__globals__, {"empty_media": lambda _path: None,
                                                                "check_management_port": port,
                                                                "render": lambda *_a: None,
                                                                "private_file": lambda *_a: b"fixture"}), \
                        patch.dict(app["storage"], {"docker_connection": lambda _execute: (docker, {})}), \
                        patch.dict(app["fresh"], {"verify": lambda *_a, **_kw: LOCAL}), \
                        patch.dict(app["ca"], {"inputs": lambda *_a: "a"*64 + " " + "b"*64}), \
                        patch.object(Path, "read_text", return_value="owned fixture"), \
                        patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True), \
                        self.assertRaisesRegex(ValueError, "management port unavailable"):
                    app["install"](IMAGE, "amd64", PROJECT, MEDIA, "v1.2.3", Path("/private"), apply, execute)
                self.assertEqual(seen, ["read-index", "read-child"] if second_check else [])
                self.assertEqual(probes, 2 if second_check else 1)

    @patch.dict(os.environ, {}, clear=True)
    def test_readback_does_not_probe_its_own_published_port(self):
        docker = ["docker", "--host", LOCAL]
        calls = []

        def execute(argv, _env, _timeout):
            calls.append(argv)
            self.assertEqual(argv[:5], docker + ["image", "inspect"])
            return json.dumps([ID, [IMAGE], "10001:10001", "linux", "amd64", ["/usr/local/bin/happy"],
                               "https://github.com/huluohu/Happy", "v1.2.3", "c"*40]).encode()

        def port():
            self.fail("a recovery readback must not require a free port")

        with patch.dict(app["install"].__globals__, {"check_management_port": port}), \
                patch.dict(app["storage"], {"docker_connection": lambda _execute: (docker, {})}), \
                patch.dict(app["ca"], {"inputs": lambda *_a: "a"*64 + " " + "b"*64,
                                        "snapshot": lambda *_a: None}), \
                self.assertRaisesRegex(ValueError, "initial_receipt_missing"):
            app["install"](IMAGE, "amd64", PROJECT, MEDIA, "v1.2.3", Path("/private"), False,
                           execute, check_owner_status=True)
        self.assertEqual(len(calls), 1)

    def test_applying_classic_and_containerd_use_their_own_approved_identity(self):
        check = app["loaded_for_install"]
        idx = IMAGE.split("@", 1)[1]
        desc = {"digest": idx, "mediaType": INDEX["mediaType"], "size": len(PAYLOAD)}
        for arch, pin in IDS.items():
            invariant = [[IMAGE], "10001:10001", "linux", arch, ["/usr/local/bin/happy"],
                         "https://github.com/huluohu/Happy", "v1.2.3", "c" * 40]
            for image, descriptor in ((pin, None), (idx, desc)):
                raw = json.dumps([image] + invariant + [descriptor]).encode()
                self.assertEqual(check(raw, IMAGE, arch, "v1.2.3", pin, len(PAYLOAD)), image)
            for image, descriptor in ((idx, None), (idx, dict(desc, digest=pin)), (pin, desc)):
                with self.subTest(arch=arch, image=image, descriptor=descriptor), self.assertRaises(ValueError):
                    raw = json.dumps([image] + invariant + [descriptor]).encode()
                    check(raw, IMAGE, arch, "v1.2.3", pin, len(PAYLOAD))

    def test_image_binding(self):
        row = [ID, [IMAGE[10:]], "10001:10001", "linux", "amd64", ["/usr/local/bin/happy"],
               "https://github.com/huluohu/Happy", "v1.2.3", "f" * 40]
        check = lambda: app["loaded"](json.dumps(row).encode(), IMAGE, "amd64", "v1.2.3")
        self.assertEqual(check(), ID)
        for i, bad in enumerate(["short", [IMAGE[:-1]], "0", "windows", "arm64", [], "other", "v2.0.0", ""]):
            old, row[i] = row[i], bad
            with self.subTest(i=i), self.assertRaises(ValueError):
                check()
            row[i] = old

    @patch.dict(os.environ, {}, clear=True)
    def test_no_remote_or_existing_deployment(self):
        for fault in ("remote", "occupied", "volume", "socket", "context", "config"):
            events = []
            def run(argv, env, timeout):
                events.append(argv)
                if argv[1] == "context":
                    return json.dumps("ssh://other" if fault == "remote" else LOCAL).encode()
                self.assertEqual(argv[:3], ["docker", "--host", LOCAL])
                if argv[3] == "info":
                    return b"local-engine"
                if argv[3] == "ps":
                    return b"container" if fault == "occupied" else b""
                if argv[3:5] == ["volume", "ls"] and fault == "volume":
                    return (PROJECT + "_happy_data").encode()
                self.fail(argv)
            var = {"socket": "DOCKER_HOST", "context": "DOCKER_CONTEXT", "config": "DOCKER_CONFIG"}.get(fault)
            with patch.dict(os.environ, {var: "test"} if var else {}), self.subTest(fault=fault), \
                    patch.dict(app["fresh"]["verify"].__globals__, {"media_selection": lambda *a: ("x", "1:2")}), \
                    self.assertRaises(ValueError):
                app["install"](IMAGE, "amd64", PROJECT, MEDIA, "v1.2.3", Path("/private"), True, run)
            if var:
                self.assertFalse(events)

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_single_hub_model_preserves_legacy_project_and_service_hash(self):
        # Exact former Hub overlay, combined with the relocated, unchanged source template.
        # There is no second managed file; this fixture exists only inside a private temp dir.
        old = """services:
  happy:
    build: !reset null
    image: ${HAPPY_HUB_IMAGE:?Expected a reviewed Docker Hub index digest}
    platform: linux/${HAPPY_HUB_ARCH:?Expected amd64 or arm64}
    pull_policy: never
"""
        with tempfile.TemporaryDirectory() as tmp:
            overlay = Path(tmp) / "old.yml"
            overlay.write_text(old)
            for arch in ("amd64", "arm64"):
                for port in ("16666", "18923"):
                    with self.subTest(arch=arch, port=port):
                        argv, settings = app["selection"](IMAGE, arch, PROJECT, MEDIA)
                        self.assertEqual(argv.count("-f"), 1)
                        env = {k: v for k, v in os.environ.items() if not k.startswith(("HAPPY_", "COMPOSE_"))}
                        env.update(settings, HAPPY_HUB_IMAGE=IMAGE, HAPPY_COMPOSE_MODE="happy-storage-template",
                                   HAPPY_PORT=port, HAPPY_STORAGE_SUBNET="172.30.93.0/24")
                        prefix = [os.environ["HAPPY_COMPOSE_PARSER"], "--project-directory", str(ROOT)]
                        old_args = ["-p", PROJECT, "-f", str(ROOT / "docker/compose/source.yml"), "-f", str(overlay)]
                        for flags in (("--format", "json"), ("--hash", "happy")):
                            before = subprocess.check_output([*prefix, *old_args, "config", *flags], cwd=ROOT, env=env, timeout=10)
                            after = subprocess.check_output([*prefix, *argv[1:], "config", *flags], cwd=ROOT, env=env, timeout=10)
                            self.assertEqual(before, after)
                        for key in ("HAPPY_HUB_REPOSITORY", "HAPPY_HUB_INDEX", "HAPPY_STORAGE_DIR"):
                            absent = {k: v for k, v in env.items() if k != key}
                            refused = subprocess.run([*prefix, *argv[1:], "config", "--quiet"], cwd=ROOT, env=absent,
                                                     timeout=10, capture_output=True)
                            self.assertNotEqual(refused.returncode, 0)
                            self.assertIn(key.encode(), refused.stderr)

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_real_render_and_drift(self):
        for arch in ("amd64", "arm64"):
            argv, env = app["selection"](IMAGE, arch, PROJECT, MEDIA)
            raw = subprocess.check_output([os.environ["HAPPY_COMPOSE_PARSER"], *argv[1:], "config", "--format", "json"],
                                          env={**os.environ, **env}, cwd=ROOT, timeout=10)
            app["render"](raw, PROJECT, MEDIA, IMAGE, arch)
            for drift in ("build", "image", "disk", "volume", "public", "pull_policy"):
                model = json.loads(raw)
                service = model["services"]["happy"]
                if drift == "disk":
                    service["volumes"][1]["source"] += "-replaced"
                elif drift == "volume":
                    service["volumes"][0]["volume"] = {"subpath": "other"}
                elif drift == "public":
                    service["ports"][0]["host_ip"] = "0.0.0.0"
                else:
                    service[drift] = "bad"
                with self.subTest(drift=drift, arch=arch), self.assertRaises(ValueError):
                    app["render"](json.dumps(model).encode(), PROJECT, MEDIA, IMAGE, arch)

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_fresh_sequence_with_real_render(self):
        for arch in ("amd64", "arm64"):
            argv, settings = app["selection"](IMAGE, arch, PROJECT, MEDIA)
            raw = subprocess.check_output([os.environ["HAPPY_COMPOSE_PARSER"], *argv[1:], "config", "--format", "json"],
                                          env={**os.environ, **settings}, cwd=ROOT, timeout=10)
            for fault in ("preview", "host-not-empty", "manifest", "occupied-disk", "wrong-index", "new-engine", "replaced-volume", "health-start-failure", "legacy-normal", "legacy-compose-drift", "legacy-source-drift", "owner-terminal-failed", "invalid-prestart", "unsupported-prestart", "prestart-source-mismatch", "prestart-fsync-failed", "start-intent-fsync-failed", *LIVE_FAULTS, "ok"):
                with self.subTest(arch=arch, fault=fault), tempfile.TemporaryDirectory() as tmp:
                    self.run_flow(arch, raw, settings, fault, Path(tmp))

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_interrupted_owner_status_readback_never_reinstalls(self):
        for arch in ("amd64", "arm64"):
            argv, settings = app["selection"](IMAGE, arch, PROJECT, MEDIA)
            raw = subprocess.check_output([os.environ["HAPPY_COMPOSE_PARSER"], *argv[1:], "config", "--format", "json"],
                                          env={**os.environ, **settings}, cwd=ROOT, timeout=10)
            faults = (*LIVE_FAULTS, "check-library", "check-restarted-library", "missing-library", "wrong-library", "drifting-library",
                      "different-file-root", "missing-file-root", "wrong-running-reference", "missing-receipt", "wrong-receipt", "different-ca", "missing-container", "wrong-index", "ok")
            for fault in faults:
                with self.subTest(arch=arch, fault=fault), tempfile.TemporaryDirectory() as tmp:
                    self.run_flow(arch, raw, settings, "unknown", Path(tmp), recover=fault)

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_late_port_occupancy_preserves_enrollment_and_refuses_compose_start(self, deferred_fault=None, arch="amd64"):
        use_probe = app["check_management_port"]
        argv, settings = app["selection"](IMAGE, arch, PROJECT, MEDIA)
        raw = subprocess.check_output([os.environ["HAPPY_COMPOSE_PARSER"], *argv[1:], "config", "--format", "json"],
                                      env={**os.environ, **settings}, cwd=ROOT, timeout=10)
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as second:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
                reserved.bind(("127.0.0.1", 0))
                port = reserved.getsockname()[1]
            def after_owner():
                occupied.bind(("127.0.0.1", port))
                occupied.listen(1)
            def after_create():
                if deferred_fault == "resume-port-after-create":
                    second.bind(("127.0.0.1", port))
                    second.listen(1)
            self.run_flow(arch, raw, settings, "late-port", Path(tmp),
                          late_probe=lambda: use_probe(port), after_owner=after_owner,
                          resume=occupied.close, deferred_fault=deferred_fault, after_create=after_create)

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_prestart_receipt_fits_maximum_legal_hub_repository(self):
        repo = "docker.io/" + "a"*30 + "/" + "b"*224
        self.assertEqual(len(repo.removeprefix("docker.io/")), 255)
        reference = repo + "@" + IMAGE.split("@", 1)[1]
        with patch.dict(globals(), IMAGE=reference,
                        CHILD_REFS={arch: repo+"@"+child.split("@", 1)[1] for arch, child in CHILD_REFS.items()}):
            self.test_late_port_occupancy_preserves_enrollment_and_refuses_compose_start()

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_prestart_refuses_literal_dollar_if_stock_model_changes_media(self):
        media = "/fixture/literal-$foo-${bar}"
        argv, settings = app["selection"](IMAGE, "amd64", PROJECT, media)
        raw = subprocess.check_output([os.environ["HAPPY_COMPOSE_PARSER"], *argv[1:], "config", "--format", "json"],
                                      env={**os.environ, **settings}, cwd=ROOT, timeout=10)
        with self.assertRaisesRegex(ValueError, "render_changed_mounts"):
            app["render"](raw, PROJECT, media, IMAGE, "amd64")

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_deferred_arm64_uses_same_exact_cid_contract(self):
        self.test_late_port_occupancy_preserves_enrollment_and_refuses_compose_start(arch="arm64")

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_deferred_create_and_start_may_never_be_replayed(self):
        for problem in ("resume-create-reply-lost", "resume-created-missing", "resume-created-multiple",
                        "resume-created-oneoff", "resume-created-wrong-mount", "resume-unhealthy",
                        "resume-start-reply-lost", "resume-port-after-create"):
            with self.subTest(problem=problem):
                self.test_late_port_occupancy_preserves_enrollment_and_refuses_compose_start(problem)

    def run_flow(self, arch, raw, settings, fault, private, *, recover=None, late_probe=None, after_owner=None,
                 resume=None, deferred_fault=None, after_create=None):
        image_id = IDS[arch]
        checking = False
        record_only = False
        record_inspects = 0
        events = []
        run_flags = set()
        stock_hash = None
        def fixture_report():
            marker = hashlib.sha256(b"happy-identity-required-v1\n").hexdigest()
            policy = hashlib.sha256(b"fixture:password-policy.json").hexdigest()
            state = dict(format="enrolled", services=0, enabledServices=0, unresolvedJobs=0)
            observation = dict(mode="read-only", enrolledFence=True, pendingJournal=fault == "invalid-prestart",
                               grantIssued=False, applyAvailable=False, source=state, candidate=state)
            report = dict(profile="happy-native-restart-v2",
                          sourceCommit=("b" if fault == "prestart-source-mismatch" else "c")*40,
                          result={"inspection": observation})
            digest = ("8" if fault == "resume-state-changed" else "a")*64
            return ("\n".join((digest + "  state.json", marker + "  state.json.identity-required",
                                policy + "  password-policy.json", json.dumps(report))) + "\n").encode()

        def running(op):
            nonlocal record_inspects
            def wire(item):
                return json.dumps(item).encode()
            project = "wrong" if fault == "wrong-owner-project" else PROJECT
            labels = {"com.docker.compose.project": project, "com.docker.compose.service": "happy",
                      "com.docker.compose.oneoff": "False"}
            if op[:2] == ["container", "inspect"]:
                self.assertEqual(op[-1], CID)
                if len(op) > 3 and op[3] == '{{json .Config.Image}}':
                    return wire("example/happy:latest" if fault == "wrong-running-reference" else IMAGE)
                svc = json.loads(raw)["services"]["happy"]
                ports = {"16666/tcp": [{"HostIp": "127.0.0.1", "HostPort": "16666"}]}
                cfg = dict(Cmd=svc["command"], Labels=labels, User="10001:10001", Entrypoint=["/usr/local/bin/happy"],
                           Healthcheck={"Test": svc["healthcheck"]["test"]}, Image=IMAGE)
                deferred = "resume-create" in events
                pristine = deferred and "resume-start-id" not in events
                cfg["Labels"]["com.docker.compose.config-hash"] = stock_hash
                if fault == "resume-created-oneoff":
                    cfg["Labels"]["com.docker.compose.oneoff"] = "True"
                mounts = [dict(Type="volume", Driver="local", Name=project+"_happy_data", Source="/fixture/volumes/"+project+"_happy_data/_data",
                               Destination="/var/lib/happy", RW=True),
                          dict(Type="bind", Source=MEDIA, Destination="/var/lib/happy-storage", RW=True, Propagation="rprivate")]
                restarted = fault == "restart" and "status" in events
                if record_only:
                    record_inspects += 1
                    if fault == "readback-running" or (fault == "readback-changing" and record_inspects > 1):
                        pristine = False
                if fault == "resume-created-wrong-mount":
                    mounts[1]["Source"] = "/fixture/incorrect-root"
                state = dict(Status="created" if pristine else "running", Running=not pristine, Restarting=False,
                             StartedAt="0001-01-01T00:00:00Z" if pristine else
                                "2026-01-03T00:00:00Z" if fault == "check-restarted-library" else "2026-01-02T00:00:00Z",
                             FinishedAt="0001-01-01T00:00:00Z", Pid=0 if pristine else 12, ExitCode=0,
                             Health={"Status":"unhealthy" if fault == "resume-unhealthy" else "healthy"},
                             Error="", OOMKilled=False, Paused=False, Dead=False)
                if record_only and fault == "readback-exited":
                    state.update(Status="exited", Running=False, Pid=0, FinishedAt="2026-01-02T01:00:00Z")
                obj = dict(Id="7"*64 if fault == "readback-replacement" else CID,
                    Image=image_id, RestartCount=int(restarted), Config=cfg, Mounts=mounts,
                    State=state, Created="2026-01-01T12:00:00.012345678Z",
                    HostConfig=dict(Privileged=False, ReadonlyRootfs=True, PortBindings=ports,
                        NetworkMode=project+"_happy_storage_management", CapDrop=["ALL"],
                        SecurityOpt=["no-new-privileges:true"], Init=True, Memory=int(svc["mem_limit"]),
                        PidsLimit=svc["pids_limit"]),
                    NetworkSettings=dict(Ports=ports, Networks={project+"_happy_storage_management":{
                        "NetworkID": "" if pristine else "f"*64}}))
                return wire([obj] if "--format" not in op else obj)
            if op == ["container", "ls", "-aq", "--no-trunc"]:
                return CID.encode()
            if op[:3] == ["container", "exec", CID]:
                if op[3] == "/usr/bin/stat":
                    return b"3:5\n1:2\n" if fault == "changed-root" else b"3:4\n1:2\n"
                if op[3] == "/bin/sh" and app["storage"]["REGISTRATION_PROBE"] in op:
                    if fault == "missing-library":
                        raise subprocess.CalledProcessError(1, "fixture")
                    events.append("binding")
                    path = "/var/lib/happy" if fault == "wrong-library" else "/var/lib/happy-storage"
                    epoch = "4" if fault == "drifting-library" and events.count("binding") > 1 else "3"
                    return wire(dict(store="fs-"+"1"*32, owner="2"*64, epoch=epoch*64, mediaRoot=path))
                if op[3] == "/bin/sh":
                    self.assertEqual(op[-5], "verify-next")
                    self.assertEqual(op[-1], "1:2")
                    # The unchanged production checker binds this original app
                    # inode together with the private TLS/CA receipt stamp.
                    return b"unconfirmed" if fault == "changed-tls" or op[-6] != "3:4" else b""
                self.assertEqual(op[3:], ["/usr/local/bin/happy", "owner-enrollment-status", "--listen",
                    "127.0.0.1:16666", "--management-origin", "https://localhost:16666",
                    "--management-ca", "/var/lib/happy/management-ca.pem"])
                events.append("status")
                return {"bootstrap": b"owner_enrollment_required\n", "recovery": b"owner_recovery_required\n",
                        "unknown": b"owner_enrolled_login_not_checked\nextra"}.get(fault, b"owner_enrolled_login_not_checked\n")
            self.fail(op)

        for name in ("management-tls.json", "management-ca.pem", "password-policy.json"):
            path = private / name
            path.write_bytes(b"fixture:" + name.encode())
            path.chmod(0o600)

        def engine(argv, env, timeout, **limits):
            if argv == ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"]:
                return json.dumps(LOCAL).encode()
            self.assertEqual(argv[:3], ["docker", "--host", LOCAL])
            op = argv[3:]
            if record_only:
                self.assertIn(tuple(op[:2]), (("container", "inspect"), ("image", "inspect"),
                    ("volume", "inspect"), ("info", "--format"), ("network", "inspect"),
                    ("network", "ls"), ("ps", "--all"), ("compose", "-p")))
            if checking:
                self.assertIn(tuple(op[:2]), (
                    ("container", "inspect"), ("container", "exec"), ("container", "ls"),
                    ("image", "inspect"), ("volume", "inspect"), ("info", "--format"),
                    ("compose", "-p"),
                ))
            foreign = "9"*64
            if op == ["container", "ls", "-aq", "--no-trunc"] and "resume-create" in events:
                return CID.encode()
            if op == ["container", "ls", "-aq", "--no-trunc"] and "up" not in events and not checking:
                self.assertNotIn(fault, ("legacy-normal", "legacy-compose-drift", "legacy-source-drift"),
                                 "ordinary apply must not enter resume's foreign-consumer checks")
                return foreign.encode() if fault in ("resume-foreign-bind", "resume-foreign-stateless") else b""
            if op == ["container", "ls", "-aq", "--no-trunc"] and fault == "legacy-normal":
                return (CID+"\n"+foreign).encode()
            if (op[:3] == ["container", "inspect", "--format"] and len(op) == 5
                    and op[-1] == foreign and fault == "legacy-normal"):
                return json.dumps([foreign, "another-project", "other-service",
                                   [{"Type":"bind", "Source":"/fixture/disjoint", "Destination":"/payload"}]]).encode()
            if op == ["container", "inspect", "--format", '[{{json .Id}},{{json .Mounts}}]', foreign]:
                mount = dict(Type="bind", Source="/fixture/foreign-alias") if fault == "resume-foreign-bind" else {
                    "Type": "tmpfs", "Source": "",
                }
                return json.dumps([foreign, [mount]]).encode()
            if op == ["container", "start", CID]:
                self.assertIn("resume-create", events)
                self.assertNotIn("resume-start-id", events)
                intent = private / (".happy-hub-starting-" + PROJECT + ".json")
                created = private / (".happy-hub-created-" + PROJECT + ".json")
                self.assertEqual(json.loads(intent.read_bytes())["createdSHA256"],
                                 hashlib.sha256(created.read_bytes()).hexdigest())
                events.append("resume-start-id")
                if fault == "resume-start-reply-lost":
                    raise subprocess.TimeoutExpired("controlled direct start", 60)
                return CID.encode()
            if op[0] == "container":
                return running(op)
            if op[0] == "info":
                if fault == "changed-engine" and (checking or "up" in events):
                    return b"different-engine"
                return b"new-engine" if fault == "new-engine" and events else b"local-engine"
            if op[:2] == ["network", "ls"] and "--format" in op:
                self.assertIn("name="+PROJECT+"_happy_storage_management", op)
                same = json.dumps(["f"*64,PROJECT+"_happy_storage_management"]).encode()
                similar = json.dumps(["a"*64,PROJECT+"_happy_storage_management-other"]).encode()
                return same+b"\n"+similar+b"\n"
            if op[0] == "ps" or op[:2] in (["network", "ls"], ["volume", "ls"]):
                if op[0] == "ps" and (fault == "resume-project-leftover" or "resume-create" in events):
                    return CID.encode()
                return b""
            if op[:2] == ["network", "inspect"]:
                return json.dumps([dict(Name=PROJECT+"_happy_storage_management", Driver="bridge",
                    Scope="local", Id=("7" if fault == "resume-network-changed" else "f")*64,
                    Labels={"com.docker.compose.project":PROJECT,
                            "com.docker.compose.network":"happy_storage_management"},
                    IPAM={"Config":[{"Subnet":"172.30.92.0/24"}]})]).encode()
            if op[:2] == ["volume", "inspect"]:
                if op == ["volume", "inspect", PROJECT+"_happy_data"]:
                    return json.dumps([dict(Name=op[-1], Driver="local", Scope="local", Options=None,
                                            Mountpoint="/fixture/volumes/"+PROJECT+"_happy_data/_data",
                                            Labels={"com.docker.compose.project":PROJECT,
                                                    "com.docker.compose.volume":"happy_data"},
                                            CreatedAt="2026-01-01T00:00:00Z")]).encode()
                changed = (fault == "replaced-volume" and events.count("inspect") > 0
                           or fault == "new-generation" and (checking or "up" in events))
                fields = [PROJECT + "_happy_data", "local", "local", True, PROJECT, "happy_data",
                          "2026-01-01T00:00:01Z" if changed else "2026-01-01T00:00:00Z"]
                return " ".join(map(json.dumps, fields)).encode()
            if op[0] == "buildx":
                self.assertEqual(op[1:-1], ["--builder", "default", "imagetools", "inspect", "--raw"])
                if op[-1] == IMAGE:
                    return b"{}" if fault == "manifest" else PAYLOAD
                self.assertEqual(op[-1], CHILD_REFS[arch])
                return CHILDREN[arch]
            if op[:2] == ["image", "pull"]:
                self.assertEqual(op[2:], ["--platform", "linux/" + arch, IMAGE])
                events.append("pull")
                return b""
            if op[:2] == ["image", "inspect"]:
                base = [image_id, "10001:10001", "linux", arch, ["/usr/local/bin/happy"]]
                if op[-1] == image_id:
                    return json.dumps(base).encode()
                self.assertEqual(op[-1], IMAGE)
                base.insert(1, [] if fault == "wrong-index" else [IMAGE])
                revision = "d"*40 if fault == "legacy-normal" else "c"*40
                record = base + ["https://github.com/huluohu/Happy", "v1.2.3", revision]
                if fault == "legacy-source-drift" and "owner" in events:
                    record[1] = []  # Original inspected immutable reference disappeared.
                if op[3] == app["INSTALL_FIELDS"]:
                    record.append(None)
                return json.dumps(record).encode()
            if op[0] == "run":
                self.assertIn("type=bind,src=" + MEDIA + ",dst=/var/lib/happy-storage,readonly", op)
                self.assertEqual(op[op.index("--pull")+1], "never")
                if app["PRESTART_OBSERVE"] in op[op.index("-c")+1]:
                    self.assertIn("type=bind,src=/fixture/volumes/"+PROJECT+"_happy_data/_data,dst=/var/lib/happy,readonly", op)
                    self.assertIn("--no-healthcheck", op)
                    self.assertEqual(op[op.index("--network")+1], "none")
                    self.assertNotIn("--env", op)
                    events.append("resume-probe")
                    return fixture_report()
                events.append("disk")
                if fault == "occupied-disk":
                    raise ValueError("not empty")
                return b""
            if op[0] == "compose":
                self.assertTrue(settings.items() <= env.items())
                if op[-3:] == ["config", "--format", "json"]:
                    if fault == "legacy-compose-drift" and "owner" in events:
                        changed = json.loads(raw)
                        changed["services"]["happy"]["volumes"][1]["source"] = "/fixture/changed-media"
                        return json.dumps(changed).encode()
                    return raw
                if op[-4:] == ["ps", "--all", "--quiet", "happy"]:
                    if fault == "missing-container":
                        return b""
                    return ("b"*64 if fault == "swapped" and "status" in events else CID).encode()
                self.assertFalse(checking, "status readback must not start containers")
                self.assertEqual(op[-4:], ["--no-build", "--pull", "never", "happy"])
                events.append("up")
                if fault == "health-start-failure":
                    raise subprocess.CalledProcessError(1, "fixture compose up --wait")
                return b""
            self.fail(op)

        held_config = []
        real_run = subprocess.run
        compose_parser = os.environ.get('HAPPY_COMPOSE_PARSER')
        policy_checked = False
        tls_checked = False

        def launch(argv, **kwargs):
            nonlocal stock_hash, policy_checked, tls_checked
            self.assertFalse(checking, "status readback cannot create a one-off container")
            if argv[:4] == ["docker", "--host", LOCAL, "run"]:
                self.assertEqual(events, ["pull", "disk"])
                if policy_checked:
                    self.assertFalse(tls_checked)
                    self.assertIn(app["TLS_CHECK"], argv)
                    self.assertEqual(kwargs["input"], b"fixture:management-tls.jsonfixture:management-ca.pem")
                    tls_checked = True
                    return subprocess.CompletedProcess(argv, 0, b"")
                self.assertIn(app["POLICY_CHECK"], argv)
                self.assertEqual(kwargs["input"], b"fixture:password-policy.json")
                self.assertEqual(argv[-1], hashlib.sha256(kwargs["input"]).hexdigest())
                policy_checked = True
                return subprocess.CompletedProcess(argv, 0, b'{"status":"valid","entryCount":1}\n')
            self.assertEqual(argv[:4], ["docker", "--host", LOCAL, "compose"])
            self.assertTrue(policy_checked and tls_checked, "private materials must pass before any project write")
            if argv[4:10] == ["--project-directory", str(ROOT), "-p", PROJECT, "-f", "-"]:
                payload = kwargs["input"]
                self.assertTrue(kwargs["check"])
                op = argv[10:]
                if record_only:
                    self.assertIn(op, (["config", "--format", "json"], ["config", "--hash", "happy"],
                                       ["ps", "--all", "--no-trunc", "--quiet", "happy"]))
                if op == ["config", "--format", "json"]:
                    actual = real_run([compose_parser, *argv[4:]], input=payload,
                                      env=kwargs["env"], cwd=ROOT, timeout=10,
                                      stdout=subprocess.PIPE, check=True).stdout
                    held_config[:] = [payload]
                    return subprocess.CompletedProcess(argv, 0, actual)
                self.assertEqual(held_config, [payload], "resume must dispatch the exact verified stdin")
                if op == ["config", "--hash", "happy"]:
                    actual = real_run([compose_parser, *argv[4:]], input=payload, env=kwargs["env"], cwd=ROOT,
                                      timeout=10, stdout=subprocess.PIPE, check=True).stdout
                    stock_hash = actual.decode().split()[1]
                    return subprocess.CompletedProcess(argv, 0, actual)
                if op == ["ps", "--all", "--no-trunc", "--quiet", "happy"]:
                    ids = {"readback-replacement": "7"*64, "resume-created-multiple": CID+"\n"+"7"*64,
                           "resume-created-missing": ""}.get(fault, CID)
                    return subprocess.CompletedProcess(argv, 0, ids.encode() if "resume-create" in events else b"")
                self.assertEqual(op, ["create", "--no-build", "--pull", "never", "--no-recreate", "happy"])
                self.assertNotIn("resume-create", events)
                self.assertTrue((private / (".happy-hub-creating-" + PROJECT + ".json")).is_file())
                events.append("resume-create")
                if after_create is not None:
                    after_create()
                if fault == "resume-create-reply-lost":
                    raise subprocess.TimeoutExpired("controlled create", 180)
                return subprocess.CompletedProcess(argv, 0, b"")
            run = argv.index("run")
            run_flags.add(tuple(argv[run+1:argv.index("happy", run)]))
            self.assertNotIn("--build", argv)
            self.assertIn("--rm", argv)
            if "-it" in argv:
                self.assertIn("initialize-interactive", argv)
                self.assertNotIn("input", kwargs)
                events.append("owner")
                if fault == "owner-terminal-failed":
                    raise subprocess.CalledProcessError(1, "owned interactive fixture")
                if after_owner is not None:
                    after_owner()
                return subprocess.CompletedProcess(argv, 0)
            args = argv[argv.index("--")+1:]
            event = "policy" if len(args) == 1 else args[0]
            events.append(event)
            reply = b""
            if event == "1:2":
                self.assertEqual(kwargs["input"], b"fixture:management-tls.json")
                reply = b"3:4"
            if event == "inspect":
                reply = (b"present " if "complete" in events else b"missing ") + b"f"*64
            if event == "complete":
                self.assertEqual(kwargs["input"], b"fixture:management-ca.pem")
            if event == "policy":
                self.assertEqual(kwargs["input"], b"fixture:password-policy.json")
            if event == "verify-next" and app["PRESTART_OBSERVE"] in argv[argv.index("-c")+1]:
                self.assertNotIn(fault, ("legacy-normal", "legacy-compose-drift", "legacy-source-drift"),
                                 "ordinary apply must not invoke the optional offline inspector")
                if fault == "unsupported-prestart":
                    raise subprocess.CalledProcessError(1, "owned fixture native observer unavailable")
                reply = fixture_report()
            return subprocess.CompletedProcess(argv, 0, reply)

        def empty(path):
            self.assertFalse(checking, "a running installation need not have an empty media root")
            if fault == "host-not-empty":
                raise ValueError("occupied")

        def port():
            self.assertFalse(checking, "status readback must accept its already occupied management port")
            if late_probe is not None:
                late_probe()

        def select_media(*args):
            if fault == "missing-file-root":
                raise FileNotFoundError
            return ("replacement", "1:3") if fault == "different-file-root" else ("fixture", "1:2")

        with patch.dict(app["install"].__globals__, {"empty_media": empty, "check_management_port": port}), \
                patch.dict(os.environ, {}, clear=True), patch("sys.stdin.isatty", return_value=True), \
                patch("sys.stdout.isatty", return_value=True), patch("subprocess.run", launch), \
                patch.dict(app["storage"]["check_owner_status"].__globals__, {"host_identity": lambda path: (1, 2)}), \
                patch.dict(app["fresh"]["verify"].__globals__, {"media_selection": select_media}):
            args = (IMAGE, arch, PROJECT, MEDIA, "v1.2.3", private, fault != "preview", engine)
            phase = private / (".happy-hub-prestart-" + PROJECT + ".json")
            initial = private / (".happy-hub-initial-" + PROJECT + ".json")
            starting = private / (".happy-hub-starting-" + PROJECT + ".json")
            if fault in ("legacy-normal", "legacy-compose-drift", "legacy-source-drift"):
                if fault == "legacy-normal":
                    app["install"](*args)
                    self.assertEqual(events[-4:], ["owner", "verify-next", "up", "status"])
                else:
                    with self.assertRaises(ValueError):
                        app["install"](*args)
                    self.assertNotIn("up", events)
                self.assertTrue(initial.is_file())
                self.assertFalse(phase.exists())
                self.assertFalse(starting.exists())
                with self.assertRaisesRegex(ValueError, "closed_prestart_receipt_required"):
                    app["install"](*args[:-2], False, engine, resume_first_start=True)
            elif fault in ("owner-terminal-failed", "invalid-prestart", "unsupported-prestart", "prestart-source-mismatch", "prestart-fsync-failed", "start-intent-fsync-failed"):
                real_fsync = os.fsync
                def reject_unconfirmed_write(fd):
                    expected = {"prestart-fsync-failed": phase, "start-intent-fsync-failed": starting}.get(fault)
                    if os.readlink("/proc/self/fd/" + str(fd)) == str(expected):
                        raise OSError("owned disk persistence fixture")
                    return real_fsync(fd)
                with self.assertRaises((OSError, ValueError, subprocess.CalledProcessError)), \
                        patch.object(os, "fsync", reject_unconfirmed_write):
                    app["install"](*args, prepare_first_start_resume=args[6])
                self.assertTrue(initial.is_file(), "old receipt intentionally precedes enrollment")
                if fault in ("owner-terminal-failed", "invalid-prestart", "unsupported-prestart", "prestart-source-mismatch"):
                    self.assertFalse(phase.exists(), "old receipt is not closed enrollment proof")
                self.assertEqual(starting.exists(), fault == "start-intent-fsync-failed")
                self.assertNotIn("up", events)
            elif fault == "late-port":
                out = io.StringIO()
                with redirect_stdout(out), patch("sys.stdout.isatty", return_value=True), \
                        self.assertRaises(app["EnrolledManagementPortUnavailable"]):
                    app["install"](*args, prepare_first_start_resume=args[6])
                self.assertNotIn("Sign in", out.getvalue())
                self.assertEqual(events, ["pull", "disk", "1:2", "inspect", "complete", "inspect",
                                          "verify-policy", "policy", "verify-owner", "owner", "verify-next"])
                recorded = json.loads(phase.read_bytes())
                self.assertEqual(recorded["initialSHA256"], hashlib.sha256(initial.read_bytes()).hexdigest())
                self.assertEqual(recorded["phase"], "owner_enrolled_before_first_start")
                self.assertEqual((recorded["appIdentity"], recorded["storageIdentity"]), ("3:4", "1:2"))
                self.assertEqual(recorded["sourceCommit"], "c"*40)
                self.assertEqual(recorded["stateSHA256"], "a"*64)
                self.assertEqual(recorded["referenceSHA256"], hashlib.sha256(IMAGE.encode("ascii")).hexdigest())
                max_fields = {**recorded, "project": "x"*59, "release": "v0.1000.100",
                              "appIdentity": "1"*20+":"+"2"*20, "storageIdentity": "3"*20+":"+"4"*20}
                self.assertLessEqual(len(app["storage"]["record_bytes"](max_fields)), 1024)
                self.assertFalse(starting.exists(), "late port was blocked before dispatch")
                if resume is not None:
                    command = ["install-hub.py", "--image", IMAGE, "--arch", arch, "--project", PROJECT,
                               "--storage-dir", MEDIA, "--version", "v1.2.3", "--private-dir", str(private),
                               "--resume-first-start"]
                    install = app["install"]
                    def cli():
                        with patch("sys.argv", command), patch.dict(app["main"].__globals__,
                                install=lambda *a, **kw: install(*a, execute=engine, **kw)):
                            app["main"]()
                    def outcome(message):
                        out = io.StringIO()
                        with redirect_stdout(out), self.assertRaisesRegex(SystemExit, message) as caught:
                            cli()
                        self.assertEqual(out.getvalue(), "")
                        self.assertNotIn(str(private), str(caught.exception))
                        self.assertNotIn(IMAGE, str(caught.exception))
                        self.assertNotIn(CID, str(caught.exception))
                    outcome("The service start was not attempted")
                    self.assertNotIn("resume-create", events)
                    events.remove("resume-probe")
                    resume()
                    args = (IMAGE, arch, PROJECT, MEDIA, "v1.2.3", private, False, engine)
                    stage = phase.read_bytes()
                    phase.unlink()
                    outcome("Enrollment receipts are missing")
                    phase.write_bytes(stage)
                    phase.chmod(0o600)
                    wrong = {**recorded, "image": "sha256:"+"9"*64}
                    phase.write_bytes(app["storage"]["record_bytes"](wrong))
                    self.assertRaises(ValueError, app["install"], *args, resume_first_start=True)
                    phase.write_bytes(stage)
                    another_index = IMAGE.split("@", 1)[0] + "@sha256:" + "a"*64
                    another_repo = "docker.io/other/happy@" + IMAGE.split("@", 1)[1]
                    for wrong_ref in (another_index, another_repo):
                        self.assertNotEqual(IMAGE, wrong_ref)
                        previous = command[2]
                        try:
                            command[2] = wrong_ref
                            outcome("Enrollment receipts are missing or do not match")
                        finally:
                            command[2] = previous
                    self.assertNotIn("resume-probe", events)
                    self.assertNotIn("up", events)
                    for fault in ("resume-project-leftover", "resume-foreign-bind", "resume-network-changed", "resume-state-changed"):
                        if fault == "resume-foreign-bind":
                            outcome("Another container uses a persistent mount")
                        else:
                            self.assertRaises(ValueError, app["install"], *args, resume_first_start=True)
                        self.assertNotIn("up", events)
                        self.assertFalse(starting.exists())
                    creating = private / (".happy-hub-creating-" + PROJECT + ".json")
                    created = private / (".happy-hub-created-" + PROJECT + ".json")
                    if deferred_fault is not None:
                        fault = deferred_fault
                        outcome("Management port became unavailable after container creation"
                                if fault == "resume-port-after-create" else "Do not replay")
                        self.assertEqual(events.count("resume-create"), 1)
                        may_have_started = fault in ("resume-unhealthy", "resume-start-reply-lost")
                        self.assertEqual(events.count("resume-start-id"), int(may_have_started))
                        self.assertTrue(creating.is_file())
                        self.assertEqual(created.is_file(), may_have_started or fault == "resume-port-after-create")
                        self.assertEqual(starting.is_file(), may_have_started)
                        first = {f.name: (f.stat().st_ino, f.stat().st_ctime_ns, f.read_bytes()) for f in private.iterdir()}
                        outcome("A previous first-start operation may have reached Docker")
                        self.assertEqual(events.count("resume-create"), 1)
                        self.assertEqual(events.count("resume-start-id"), int(may_have_started))
                        self.assertEqual(first, {f.name: (f.stat().st_ino, f.stat().st_ctime_ns, f.read_bytes())
                                                 for f in private.iterdir()})
                        self.assertEqual(events.count("owner"), 1)
                        command[-1] = "--check-first-start-record"
                        record_only = True
                        if fault == "resume-port-after-create":
                            outcome("previously recorded container was observed not running")
                            for fault in ("resume-created-missing", "readback-replacement", "readback-running",
                                          "readback-changing", "resume-created-oneoff", "resume-network-changed"):
                                record_inspects = 0
                                outcome("First-start record status is unknown")
                        else:
                            outcome("First-start record status is unknown")
                            if fault == "resume-start-reply-lost":
                                fault = "readback-exited"
                                outcome("previously recorded container was observed not running")
                        self.assertEqual(events.count("resume-create"), 1)
                        self.assertEqual(events.count("resume-start-id"), int(may_have_started))
                        self.assertEqual(first, {f.name: (f.stat().st_ino, f.stat().st_ctime_ns, f.read_bytes())
                                                 for f in private.iterdir()})
                        return
                    fault = "resume-foreign-stateless"
                    out = io.StringIO()
                    with redirect_stdout(out):
                        cli()
                    self.assertIn("Local account mode confirmed", out.getvalue())
                    self.assertEqual(events.count("resume-create"), 1)
                    self.assertEqual(events.count("resume-start-id"), 1)
                    self.assertNotIn("up", events)
                    self.assertEqual(events.count("owner"), 1)
                    self.assertTrue(starting.is_file())
                    created = private / (".happy-hub-created-" + PROJECT + ".json")
                    cid = json.loads(created.read_bytes())
                    self.assertEqual(cid["container"], CID)
                    self.assertEqual(json.loads(starting.read_bytes())["createdSHA256"],
                                     hashlib.sha256(created.read_bytes()).hexdigest())
                    self.assertRaises(ValueError, app["install"], *args, resume_first_start=True)
                    self.assertEqual(events.count("resume-start-id"), 1)
            elif fault == "health-start-failure":
                out = io.StringIO()
                with redirect_stdout(out), patch("sys.stdout.isatty", return_value=True), \
                        self.assertRaises(subprocess.CalledProcessError):
                    app["install"](*args, prepare_first_start_resume=args[6])
                self.assertNotIn("Sign in", out.getvalue())
                self.assertEqual(events[-4:], ["verify-owner", "owner", "verify-next", "up"])
                self.assertTrue(initial.is_file())
                self.assertTrue(phase.is_file(), "bind race preserves the closed pre-start phase")
                receipt = json.loads(starting.read_bytes())
                self.assertEqual(receipt["phase"], "first_start_may_have_dispatched")
                self.assertEqual(receipt["prestartSHA256"], hashlib.sha256(phase.read_bytes()).hexdigest())
            elif fault in LIVE_FAULTS:
                out = io.StringIO()
                with redirect_stdout(out), patch("sys.stdout.isatty", return_value=True), self.assertRaises(ValueError):
                    app["install"](*args, prepare_first_start_resume=args[6])
                self.assertNotIn("Sign in", out.getvalue())
                self.assertEqual(events.count("up"), 1)
                self.assertEqual(events.count("owner"), 1)
                observed = fault in ("bootstrap", "recovery", "unknown", "restart", "swapped")
                self.assertEqual(events.count("status"), int(observed))
            elif fault in ("preview", "ok"):
                out = io.StringIO()
                with redirect_stdout(out), patch("sys.stdout.isatty", return_value=True):
                    app["install"](*args, prepare_first_start_resume=args[6])
                self.assertEqual("Sign in" in out.getvalue(), fault == "ok")
                if fault == "ok":
                    self.assertIn("login not tested", out.getvalue())
                expected = ["pull", "disk", "1:2", "inspect", "complete", "inspect", "verify-policy",
                            "policy", "verify-owner", "owner", "verify-next", "up", "status"]
                self.assertEqual(events, expected if fault == "ok" else [])
            else:
                with self.assertRaises(ValueError):
                    app["install"](*args, prepare_first_start_resume=args[6])
                self.assertNotIn("up", events)
                self.assertNotIn("owner", events)
                if fault in ("host-not-empty", "manifest"):
                    self.assertEqual(events, [])
                if fault != "replaced-volume":
                    self.assertNotIn("1:2", events)
                else:
                    self.assertNotIn("complete", events)

            if recover is not None:
                proof_file = private / (".happy-hub-initial-" + PROJECT + ".json")
                self.assertTrue(proof_file.is_file())
                if recover == "missing-receipt":
                    proof_file.rename(private / "unavailable-receipt")
                if recover == "wrong-receipt":
                    doc = json.loads(proof_file.read_bytes())
                    doc[0] = "0" * 64
                    proof_file.write_text(json.dumps(doc))
                if recover == "different-ca":
                    (private / "management-ca.pem").write_bytes(b"another synthetic CA")
                before = {item.name: item.read_bytes() for item in private.iterdir()}
                fault, checking = recover, True
                events.clear()
                out = io.StringIO()
                args = (IMAGE, arch, PROJECT, MEDIA, "v1.2.3", private, False, engine)
                with redirect_stdout(out):
                    if fault in ("ok", "check-library", "check-restarted-library"):
                        app["install"](*args, check_owner_status=True, check_library=fault.endswith("library"))
                    else:
                        with self.assertRaises((ValueError, FileNotFoundError)):
                            app["install"](*args, check_owner_status=True, check_library=fault.endswith("-library"))
                self.assertEqual({item.name: item.read_bytes() for item in private.iterdir()}, before)
                self.assertTrue(set(events) <= {"status", "binding"})
                self.assertEqual("Sign in" in out.getvalue(), fault in ("ok", "check-library", "check-restarted-library"))
                if fault.startswith("check-"):
                    self.assertEqual(events, ["binding", "status", "binding"])
                    self.assertIn("library registration only", out.getvalue())
                if fault == "ok":
                    self.assertEqual(events, ["status"])
                    self.assertIn("login not tested", out.getvalue())
                    self.assertNotIn("local-engine", out.getvalue())
                    self.assertNotIn(str(private), out.getvalue())

        if recover is None and fault == "ok":
            self.check_run_flags(run_flags)

    def check_run_flags(self, variants):
        # Parse both the TLS/policy import and the interactive enrollment.
        # --help ends parsing before any Engine interaction; pass no service.
        self.assertEqual(len(variants), 2)
        for flags in sorted(variants):
            with self.subTest(flags=flags):
                result = subprocess.run([os.environ["HAPPY_COMPOSE_PARSER"], "run", *flags, "--help"],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "set HAPPY_COMPOSE_PARSER to stock Compose")
    def test_offline_run_flags_and_pull_policy(self):
        guide = (ROOT / "docs/docker-prebuilt.md").read_text()
        lines = [shlex.split(line.split(" happy ", 1)[0]) for line in guide.splitlines()
                 if line.startswith('"${happy_compose[@]}" run ')]
        self.check_run_flags({tuple(line[2:]) for line in lines})
        service = runpy.run_path(str(ROOT / "docker/local-image-pin.py"))["service"]
        with tempfile.TemporaryDirectory() as tmp:
            override = Path(tmp) / "pin.yml"
            for arch in ("amd64", "arm64"):
                override.write_bytes(service(ID, arch))
                raw = subprocess.check_output([os.environ["HAPPY_COMPOSE_PARSER"], "--project-directory", str(ROOT), "-p", PROJECT,
                    "-f", str(ROOT / "docker/compose/source.yml"), "-f", str(override), "config", "--format", "json"],
                    env={"COMPOSE_DISABLE_ENV_FILE": "1"}, timeout=10)
                svc = json.loads(raw)["services"]["happy"]
                self.assertEqual((svc["image"], svc["platform"], svc["pull_policy"]), (ID, "linux/"+arch, "never"))
                self.assertNotIn("build", svc)


if __name__ == "__main__":
    unittest.main()
