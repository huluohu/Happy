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
        self.relation = {}
        self.dispatch_receipt = {"workflow_run_id": 690012}

    def api(self, method, endpoint, body=None):
        self.calls.append((method, endpoint, body))
        if endpoint == REPO+"/git/ref/heads/main":
            return {"object": {"type":"commit","sha": self.main, "url":"https://api.github.com/repos/huluohu/Happy/git/commits/"+self.main}}
        if endpoint == REPO+f"/compare/{COMMIT}...{self.main}?per_page=1":
            return self.relation
        if endpoint == REPO+"/git/matching-refs/tags/v0.1.0":
            return list(self.refs)
        if endpoint == REPO+"/git/refs":
            entry = {"ref":body["ref"], "object":{"type":"commit", "sha":body["sha"], "url":"https://api.github.com/repos/huluohu/Happy/git/commits/"+body["sha"]}}
            self.refs.append(entry)
            return entry
        if endpoint == REPO+"/actions/workflows/release.yml/dispatches":
            return self.dispatch_receipt
        self.fail(endpoint)

    def test_verified_version_is_tagged_once_and_dispatched(self):
        self.assertEqual(request(self.run, COMMIT, "v0.1.0", self.api), "dispatched https://github.com/huluohu/Happy/actions/runs/690012")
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

    def test_newer_push_keeps_exact_release_source(self):
        self.main = "b"*40
        self.relation = dict(status="ahead", behind_by=0,
                             base_commit={"sha":COMMIT}, merge_base_commit={"sha":COMMIT})
        self.assertEqual(request(self.run, COMMIT, "v0.1.0", self.api), "dispatched https://github.com/huluohu/Happy/actions/runs/690012")
        tagged = next(row[2] for row in self.calls if row[0] == "POST" and row[1].endswith("/git/refs"))
        self.assertEqual(tagged, {"ref":"refs/tags/v0.1.0", "sha":COMMIT})

    def test_ci_source_no_longer_on_main_is_not_tagged(self):
        self.main = "b"*40
        self.relation = dict(status="diverged", behind_by=1,
                             base_commit={"sha":COMMIT}, merge_base_commit={"sha":"a"*40})
        self.assertEqual(request(self.run, COMMIT, "v0.1.0", self.api), "not-eligible")
        self.assertFalse(any(x[0] == "POST" for x in self.calls))

    def test_missing_dispatch_receipt_does_not_claim_success_or_repeat_writes(self):
        self.dispatch_receipt = None
        with self.assertRaisesRegex(ValueError, "no Actions run receipt"):
            request(self.run, COMMIT, "v0.1.0", self.api)
        self.assertEqual(len(self.refs), 1)
        self.assertEqual([route for method, route, _ in self.calls if method == "POST"],
                         [REPO+"/git/refs", REPO+"/actions/workflows/release.yml/dispatches"])

    def test_existing_other_commit_is_never_moved(self):
        self.refs = [{"ref":"refs/tags/v0.1.0","object":{"type":"commit","sha":"a"*40}}]
        with self.assertRaises(ValueError):
            request(self.run, COMMIT, "v0.1.0", self.api)
        self.assertFalse(any(x[0] == "POST" for x in self.calls))


if __name__ == "__main__":
    main()
