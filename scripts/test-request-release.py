import runpy
from unittest import TestCase, main

request = runpy.run_path("request-release.py")["request"]
COMMIT = "c"*40
REPO = "repos/huluohu/Happy"


class ReleaseRequest(TestCase):
    def setUp(self):
        self.run = {
            "event": "push", "status": "completed", "conclusion": "success",
            "head_branch": "main", "head_sha": COMMIT, "head_repository": {"id": 1443073202},
            "path": ".github/workflows/ci.yml",
        }
        self.calls = []
        self.refs = []
        self.main = COMMIT

    def api(self, method, endpoint, body=None):
        self.calls.append((method, endpoint, body))
        if endpoint == REPO+"/git/ref/heads/main":
            return {"object": {"type":"commit","sha": self.main, "url":"https://api.github.com/repos/huluohu/Happy/git/commits/"+self.main}}
        if endpoint == REPO+"/git/matching-refs/tags/v0.1.0":
            return list(self.refs)
        if endpoint == REPO+"/git/refs":
            entry = {"ref":body["ref"], "object":{"type":"commit", "sha":body["sha"], "url":"https://api.github.com/repos/huluohu/Happy/git/commits/"+body["sha"]}}
            self.refs.append(entry)
            return entry
        if endpoint == REPO+"/actions/workflows/release.yml/dispatches":
            return None
        self.fail(endpoint)

    def test_verified_version_is_tagged_once_and_dispatched(self):
        self.assertEqual(request(self.run, COMMIT, "v0.1.0", self.api), "dispatched")
        self.assertEqual([x for x in self.calls if x[0] == "POST"], [
            ("POST", REPO+"/git/refs", {"ref":"refs/tags/v0.1.0", "sha":COMMIT}),
            ("POST", REPO+"/actions/workflows/release.yml/dispatches",
             {"ref":"v0.1.0","inputs":{"version":"v0.1.0","automated":"true"}}),
        ])
        self.calls.clear()
        self.assertEqual(request(self.run, COMMIT, "v0.1.0", self.api), "already-tagged")
        self.assertFalse(any(x[0] == "POST" for x in self.calls))

    def test_unrelated_or_failed_ci_never_creates_tag(self):
        for delta in ({"event":"pull_request"}, {"conclusion":"failure"},
                      {"head_repository":{"id":1}}, {"head_branch":"other"}, {"head_sha":"a"*40}):
            with self.subTest(delta=delta):
                self.calls.clear()
                self.assertEqual(request(self.run | delta, COMMIT, "v0.1.0", self.api), "not-eligible")
                self.assertEqual(self.calls, [])

    def test_main_moves_before_tag_creation(self):
        self.main = "b"*40
        self.assertEqual(request(self.run, COMMIT, "v0.1.0", self.api), "not-eligible")
        self.assertFalse(any(x[0] == "POST" for x in self.calls))

    def test_existing_other_commit_is_never_moved(self):
        self.refs = [{"ref":"refs/tags/v0.1.0","object":{"type":"commit","sha":"a"*40}}]
        with self.assertRaises(ValueError):
            request(self.run, COMMIT, "v0.1.0", self.api)
        self.assertFalse(any(x[0] == "POST" for x in self.calls))


if __name__ == "__main__":
    main()
