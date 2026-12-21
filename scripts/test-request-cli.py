import json
import os
import runpy
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, main

SCRIPT = Path(__file__).with_name("request-release.py").resolve()
SHA = "c"*40
RUN = {
    "event":"push", "status":"completed", "conclusion":"success", "head_branch":"main",
    "head_sha":SHA, "head_repository":{"id":1443073202}, "path":".github/workflows/ci.yml",
}
MOCK = '''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
a = sys.argv[1:]
version = os.environ["FAKE_VERSION"]
api_version = None
if len(a) >= 3 and a[1] == "--header":
    api_version = a.pop(2)
    a.pop(1)
if len(a) == 2:
    method, route, body = "GET", a[1], None
else:
    assert a[0:2] == ["api", "--method"] and a[4:] == ["--input", "-"]
    method, route, body = a[2], a[3], json.load(sys.stdin)
log = Path(os.environ["FAKE_LOG"])
with log.open("a") as f:
    f.write(json.dumps([method,route,body])+"\\n")
if route.endswith("/git/commits/"+"c"*40):
    out={"sha":"c"*40,"message":os.environ["SUBJECT"]}
elif route.endswith("/git/ref/heads/main"):
    out={"object":{"type":"commit","sha":"c"*40,"url":"https://api.github.com/commit"}}
elif route.endswith("/git/matching-refs/tags/"+version):
    out=[{"ref":"refs/tags/"+version,"object":{"type":"commit","sha":"c"*40,"url":"https://api.github.com/commit"}}] if '"POST", "repos/huluohu/Happy/git/refs"' in log.read_text() else []
elif route.endswith("/git/refs"):
    assert body == {"ref":"refs/tags/"+version,"sha":"c"*40}
    out={}
elif route.endswith("/actions/workflows/release.yml/dispatches"):
    assert body["ref"] == version and body["inputs"]["automated"] == "true"
    assert api_version == "X-GitHub-Api-Version: 2026-03-10"
    if os.environ["NO_RECEIPT"] == "true":
        sys.exit(0)
    out={"workflow_run_id":690012,"html_url":"https://github.com/huluohu/Happy/actions/runs/690012"}
elif route.endswith("/actions/workflows/release.yml/runs?branch="+version+"&head_sha="+"c"*40+"&event=workflow_dispatch&per_page=2"):
    assert method == "GET"
    out={"total_count":1, "workflow_runs":[{"id":690012, "head_branch":version, "head_sha":"c"*40,
        "event":"workflow_dispatch", "path":".github/workflows/release.yml", "actor":{"login":"github-actions[bot]"},
        "repository":{"id":1443073202}, "head_repository":{"id":1443073202}}]}
else:
    raise AssertionError(route)
print(json.dumps(out))
'''


class CLI(TestCase):
    def run_cli(self, subject, run=RUN, hub="owner/happy", expect_failure=False, *, no_receipt=False, version="v0.1.0"):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)
            gh=p/"gh"
            gh.write_text(MOCK)
            gh.chmod(0o700)
            event=p/"event.json"
            event.write_text(json.dumps({"repository":{"id":1443073202},"workflow_run":run}))
            log=p/"calls"
            env=os.environ | {
                "PATH":str(p)+os.pathsep+os.environ["PATH"], "FAKE_LOG":str(log), "SUBJECT":subject,
                "GITHUB_EVENT_PATH":str(event), "GITHUB_REPOSITORY":"huluohu/Happy",
                "GITHUB_EVENT_NAME":"workflow_run", "HUB":hub, "FAKE_VERSION":version, "NO_RECEIPT":str(no_receipt).lower(),
            }
            x=subprocess.run([sys.executable,"-IBS",str(SCRIPT)], env=env, check=not expect_failure, capture_output=True, text=True)
            if expect_failure:
                self.assertNotEqual(x.returncode, 0)
                self.assertIn("DOCKERHUB_REPOSITORY", x.stderr)
            return x.stdout.strip(), [json.loads(l) for l in log.read_text().splitlines()] if log.exists() else []

    def test_explicit_release_subject_creates_and_dispatches(self):
        out, calls = self.run_cli("Release v0.1.0\n\nReviewed source")
        self.assertEqual(out, "Release v0.1.0 dispatched https://github.com/huluohu/Happy/actions/runs/690012")
        self.assertEqual([row[1].rsplit("/",1)[-1] for row in calls if row[0]=="POST"], ["refs","dispatches"])

    def test_accepted_dispatch_without_response_details_reads_back_original_run(self):
        out, calls = self.run_cli("Release v0.1.0", no_receipt=True)
        self.assertEqual(out, "Release v0.1.0 found existing Actions run https://github.com/huluohu/Happy/actions/runs/690012")
        self.assertEqual([row[1].rsplit("/",1)[-1] for row in calls if row[0]=="POST"], ["refs","dispatches"])

    def test_release_without_configured_hub_destination_never_creates_tag(self):
        for hub in ("", "https://hub.docker.com/r/owner/happy"):
            with self.subTest(hub=hub):
                _, calls = self.run_cli("Release v0.1.0", hub=hub, expect_failure=True)
                self.assertFalse(any(row[0] != "GET" for row in calls))

    def test_native_only_commit_dispatches_without_hub(self):
        out, calls = self.run_cli("Release native v0.1.2\n\nPublish verified native downloads.",
                                  hub="", version="v0.1.2")
        self.assertEqual(out, "Release v0.1.2 dispatched https://github.com/huluohu/Happy/actions/runs/690012")
        writes = [row for row in calls if row[0] == "POST"]
        self.assertEqual([row[1].rsplit("/", 1)[-1] for row in writes], ["refs", "dispatches"])
        self.assertEqual(writes[0][2]["ref"], "refs/tags/v0.1.2")

    def test_native_only_subject_is_exact_and_does_not_bypass_other_tags(self):
        intent = runpy.run_path(str(SCRIPT))["release_intent"]
        self.assertEqual(intent("Release native v0.1.2"), ("v0.1.2", True))
        self.assertEqual(intent("Release native v0.1.3"), ("v0.1.3", True))
        self.assertEqual(intent("Release v0.1.2"), ("v0.1.2", False))
        for bad in ("Release native v0.1.4", "Release native v0.1.2 ", "Release native v0.1.2 extra"):
            self.assertIsNone(intent(bad))

    def test_ordinary_commit_does_not_write(self):
        _, calls=self.run_cli("Fix sync", hub="")
        self.assertFalse(any(row[0]!="GET" for row in calls))

    def test_untrusted_pull_request_does_not_even_read_release_intent(self):
        _, calls=self.run_cli("Release v0.1.0", RUN | {"event":"pull_request"})
        self.assertEqual(calls,[])


if __name__ == "__main__":
    main()
