"""Tests for the separate first-release Docker publisher."""
from copy import deepcopy
from pathlib import Path
import runpy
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
            ("INDEX_DIGEST", ""), ("NATIVE_PRODUCT_PINS", "2"*64 + ":" + "2"*64),
        ):
            with self.subTest(name=name, value=value):
                with self.assertRaises(ValueError):
                    self.module["plan"](self.event, self.env | {name:value})
        for name, value in (("after", "c"*40), ("deleted", True), ("forced", True),
                            ("created", True), ("repository", {"id":1})):
            with self.subTest(name=name, value=value):
                with self.assertRaises(ValueError):
                    self.module["plan"](deepcopy(self.event) | {name:value}, self.env)


if __name__ == "__main__":
    unittest.main()
