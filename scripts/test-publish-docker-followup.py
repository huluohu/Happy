"""Tests for the separate first-release Docker publisher."""
from copy import deepcopy
from pathlib import Path
import json
import os
import runpy
import sys
import tempfile
from unittest.mock import patch
import unittest

MOD = Path(__file__).with_name("publish-docker-followup.py")
SHA = "b"*40
REF = "refs/heads/main"


class Push(unittest.TestCase):
    def setUp(self):
        self.module = runpy.run_path(str(MOD))
        self.event = dict(after=SHA, ref=REF, forced=False, deleted=False, created=False,
                          repository=dict(id=1443073202, full_name="huluohu/Happy", default_branch="main"))
        self.env = dict(GITHUB_SHA=SHA, GITHUB_REF=REF, GITHUB_EVENT_NAME="push",
                        GITHUB_REPOSITORY="huluohu/Happy", GITHUB_RUN_ID="111", OCI_ARTIFACT_ID="234",
                        NATIVE_RUN="50728743425",
                        INDEX_DIGEST="sha256:" + "1"*64, NATIVE_PRODUCT_PINS="2"*64 + ":" + "3"*64,
                        HUB_REPOSITORY="fooololo/happy", HAPPY_RELEASE_ENABLED="true")

    def test_release_image_is_pinned_independently_of_runner_control_commit(self):
        result = self.module["plan"](self.event, self.env)
        self.assertEqual(result["image"], "docker.io/fooololo/happy:v0.1.3")
        self.assertEqual(result["revision"], "479caea8b14fc81d9cd80da6b883cd15f5648c7f")
        self.assertNotEqual(result["revision"], self.env["GITHUB_SHA"])
        self.assertEqual(result["products"], {"amd64":"2"*64, "arm64":"3"*64})

    def test_noncanonical_event_target_and_unpinned_archive_never_pass(self):
        for name, value in (
            ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_REF", "refs/tags/v0.1.3"), ("GITHUB_REPOSITORY", "other/Happy"),
            ("HUB_REPOSITORY", "other/happy"), ("HAPPY_RELEASE_ENABLED", "false"), ("OCI_ARTIFACT_ID", "12,21"),
            ("INDEX_DIGEST", ""), ("NATIVE_RUN", "50728743424"), ("NATIVE_PRODUCT_PINS", "2"*64 + ":" + "2"*64),
        ):
            with self.subTest(name=name, value=value):
                with self.assertRaises(ValueError):
                    self.module["plan"](self.event, self.env | {name:value})
        for name, value in (("after", "c"*40), ("deleted", True), ("forced", True),
                            ("created", True), ("repository", {"id":1})):
            with self.subTest(name=name, value=value):
                with self.assertRaises(ValueError):
                    self.module["plan"](deepcopy(self.event) | {name:value}, self.env)

    def test_first_push_uses_hub_to_distinguish_missing_repo_from_read_failure(self):
        factory = self.module["first_push_transport"]
        hub = self.module["HUB"]
        env = {"DOCKERHUB_USERNAME": "fooololo", "DOCKERHUB_TOKEN": "test-token"}
        error = ValueError("skopeo list-tags failed; check repository access and registry state")
        def broken(*args, **kw):
            raise error
        for status in (200, 401, 403, 404, 429, 500):
            with self.subTest(status=status), patch.dict(hub, {"skopeo": broken}):
                seen = []
                def check(user, token):
                    seen.append((user, token))
                    return status == 404
                call = factory(env, probe=check)
                expected = hub["RegistryRepositoryNotFound"] if status == 404 else ValueError
                with self.assertRaises(expected):
                    call("list-tags", "--authfile", "/synthetic", "docker://docker.io/fooololo/happy")
                self.assertEqual(seen, [("fooololo", "test-token")])
                for args in [("copy", "docker://docker.io/fooololo/happy"),
                             ("list-tags", "docker://docker.io/other/happy")]:
                    with self.assertRaisesRegex(ValueError, "skopeo list-tags failed"):
                        call(*args)
                self.assertEqual(len(seen), 1)
        with patch.dict(hub, {"skopeo": broken}):
            wrong_owner = factory(env | {"DOCKERHUB_USERNAME": "other"}, probe=lambda *_: self.fail("wrong owner"))
            with self.assertRaisesRegex(ValueError, "skopeo list-tags failed"):
                wrong_owner("list-tags", "docker://docker.io/fooololo/happy")

    def test_hub_absence_requires_authenticated_404_without_redirects(self):
        import urllib.error
        import urllib.request
        probe = self.module["hub_repository_absent"]
        calls = []
        class Response:
            def __enter__(self):
                return self
            def __exit__(self, *_):
                pass
            def read(self, *_):
                return b'{"access_token":"unit.test.token"}'
        class Server:
            def __init__(self, status):
                self.status = status
            def open(self, request, *, timeout):
                calls.append(request)
                if request.method == "POST":
                    return Response()
                raise urllib.error.HTTPError(request.full_url, self.status, "not logged", {}, None)
        for status in (301, 401, 403, 404, 429, 500):
            with patch.object(urllib.request, "build_opener", return_value=Server(status)):
                self.assertEqual(probe("fooololo", "unit-test-secret"), status == 404)
                post, head = calls[-2:]
                self.assertEqual(post.full_url, "https://hub.docker.com/v2/auth/token")
                self.assertEqual(json.loads(post.data), dict(identifier="fooololo", secret="unit-test-secret"))
                self.assertEqual(head.full_url, "https://hub.docker.com/v2/namespaces/fooololo/repositories/happy")
                self.assertEqual(head.get_header("Authorization"), "Bearer unit.test.token")
        self.assertIsNone(self.module["HubNoRedirect"]().redirect_request(None, None, 301, "", {}, "https://other.test/"))

    def test_hosted_entrypoint_verifies_and_publishes_the_pinned_build(self):
        entry = self.module["main"]
        namespace = entry.__globals__
        original = namespace["SOURCE"]
        run = 50728743425
        calls = []
        def select(run_id, revision, version, api):
            calls.append((run_id, revision, version))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            event = root/"event.json"
            event.write_text(json.dumps(self.event))
            github_output = root/"output"
            env = self.env | dict(GITHUB_EVENT_PATH=str(event), GITHUB_RUN_ATTEMPT="1",
                                  RUNNER_TEMP=temp, GITHUB_OUTPUT=str(github_output))
            artifact = dict(id=234, expired=False, name=f"happy-docker-followup-{SHA}-1",
                            workflow_run=dict(id=111, head_sha=SHA, head_branch="main",
                                              head_repository_id=1443073202, repository_id=1443073202))
            with patch.dict(namespace, {"api": lambda _: artifact}), patch.dict(original, {"select": select}), \
                 patch.dict(os.environ, env, clear=True), \
                 patch.dict(namespace["HUB"], {"verify": lambda *a, **k: calls.append("verified"), \
                     "publish_verified_plan": lambda *a, **k: (None, "sha256:"+"1"*64)}):
                with patch.object(sys, "argv", ["publisher", "verify"]):
                    entry()
                    artifact["workflow_run"]["head_sha"] = "f"*40
                    with self.assertRaisesRegex(ValueError, "not from this exact run"):
                        entry()
                    artifact["workflow_run"]["head_sha"] = SHA
                with patch.object(sys, "argv", ["publisher", "publish"]):
                    entry()
            self.assertEqual(calls, [(run, namespace["REVISION"], namespace["VERSION"]), "verified",
                                     (run, namespace["REVISION"], namespace["VERSION"]),
                                     (run, namespace["REVISION"], namespace["VERSION"])])
            self.assertEqual(github_output.read_text(), "digest=sha256:"+"1"*64+"\n")


if __name__ == "__main__":
    unittest.main()
