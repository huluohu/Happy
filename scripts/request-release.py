"""Schedule the repository's standard tag-based release after a green push."""
import json
import os
from pathlib import Path
import re
import runpy
import subprocess

REPO = "repos/huluohu/Happy"
WORKFLOW = REPO+"/actions/workflows/release.yml"
DISPATCH = WORKFLOW+"/dispatches"
API_ERRORS = (OSError, subprocess.SubprocessError, json.JSONDecodeError)
ID = 1443073202
VERSION = re.compile(r"v(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})")
SHA = re.compile(r"[a-f0-9]{40}")


def matches_commit(ref, sha):
    obj = ref.get("object") or {}
    return obj.get("type") == "commit" and obj.get("sha") == sha


def eligible_run(run, source):
    repository = run.get("head_repository") or {}
    return (
        run.get("event"), run.get("status"), run.get("conclusion"), run.get("head_branch"),
        run.get("head_sha"), repository.get("id"), run.get("path"),
    ) == ("push", "completed", "success", "main", source, ID, ".github/workflows/ci.yml")


def actions_url(run_id):
    return f"https://github.com/huluohu/Happy/actions/runs/{run_id}"


def existing_dispatch(version, sha, api):
    # The API response to the write can be lost after GitHub accepts it.
    # Reconcile a unique exact run; never turn a readback into another dispatch.
    try:
        page = api("GET", WORKFLOW+f"/runs?branch={version}&head_sha={sha}&event=workflow_dispatch&per_page=2")
    except API_ERRORS:
        return None
    if not isinstance(page, dict) or type(page.get("total_count")) is not int or page["total_count"] != 1:
        return None
    runs = page.get("workflow_runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], dict):
        return None
    run = runs[0]

    def field(parent, key):
        value = run.get(parent)
        return value.get(key) if isinstance(value, dict) else None

    run_id = run.get("id")
    if (type(run_id) is int and run_id > 0
            and run.get("event") == "workflow_dispatch" and run.get("head_sha") == sha
            and run.get("head_branch") == version
            and run.get("path") in (".github/workflows/release.yml",
                                     f".github/workflows/release.yml@refs/tags/{version}")
            and field("actor", "login") == "github-actions[bot]"
            and field("repository", "id") == ID and field("head_repository", "id") == ID):
        return "found existing Actions run " + actions_url(run_id)
    return None


def request(run, request_sha, version, api):
    if not isinstance(version, str) or len(version) > 11 or version == "v0.0.0" or not VERSION.fullmatch(version):
        raise ValueError("Invalid release version")
    if not isinstance(request_sha, str) or not SHA.fullmatch(request_sha) or request_sha == "0"*40:
        raise ValueError("Invalid requested release commit")
    if not eligible_run(run, request_sha):
        return "not-eligible"
    head = api("GET", REPO+"/git/ref/heads/main")
    if not matches_commit(head, request_sha):
        current = head.get("object") or {}
        current_sha = current.get("sha")
        if current.get("type") != "commit" or not isinstance(current_sha, str) or not SHA.fullmatch(current_sha):
            return "not-eligible"
        # Ordinary pushes may advance main while this exact CI run completes.
        # Tag only the reviewed source, never the newer head or a removed commit.
        relation = api("GET", REPO+f"/compare/{request_sha}...{current_sha}?per_page=1")
        if not isinstance(relation, dict) or relation.get("status") != "ahead" or relation.get("behind_by") != 0:
            return "not-eligible"
        for key in ("base_commit", "merge_base_commit"):
            item = relation.get(key)
            if not isinstance(item, dict) or item.get("sha") != request_sha:
                return "not-eligible"
    ref = "refs/tags/"+version
    lookup = REPO+"/git/matching-refs/tags/"+version
    tags = [x for x in api("GET", lookup) if x.get("ref") == ref]
    if tags:
        if len(tags) == 1 and matches_commit(tags[0], request_sha):
            return existing_dispatch(version, request_sha, api) or "already-tagged"
        raise ValueError("Version already points to a different Git object")
    api("POST", REPO+"/git/refs", {"ref":ref, "sha":request_sha})
    created = [x for x in api("GET", lookup) if x.get("ref") == ref]
    if len(created) != 1 or not matches_commit(created[0], request_sha):
        raise ValueError("Tag read-back does not match the requested commit")
    try:
        receipt = api("POST", DISPATCH, {
            "ref":version, "inputs":{"version":version,"automated":"true"},
        })
    except API_ERRORS:
        receipt = None
    run_id = receipt.get("workflow_run_id") if isinstance(receipt, dict) else None
    if type(run_id) is int and run_id > 0:
        return "dispatched " + actions_url(run_id)
    observed = existing_dispatch(version, request_sha, api)
    if observed is not None:
        return observed
    raise ValueError("Tag created but dispatch returned no Actions run receipt; no second dispatch was sent")

def gh(method, endpoint, body=None):
    command = ["gh", "api"]
    data = None
    if method == "POST":
        if endpoint == DISPATCH:
            # This API version returns the created run instead of an empty 204.
            command += ["--header", "X-GitHub-Api-Version: 2026-03-10"]
        command += ["--method", "POST", endpoint, "--input", "-"]
        data = json.dumps(body).encode()
    else:
        command.append(endpoint)
    result = subprocess.run(command, input=data, stdout=subprocess.PIPE, check=True, timeout=30)
    return json.loads(result.stdout) if result.stdout.strip() else None


def release_intent(subject):
    if subject in ("Release native v0.1.2", "Release native v0.1.3"):
        return subject.removeprefix("Release native "), True
    if subject.startswith("Release "):
        version = subject.removeprefix("Release ")
        if VERSION.fullmatch(version):
            return version, False
    return None


def main():
    if os.environ.get("GITHUB_REPOSITORY") != "huluohu/Happy" or os.environ.get("GITHUB_EVENT_NAME") != "workflow_run":
        return
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    run = event.get("workflow_run") or {}
    sha = run.get("head_sha")
    if event.get("repository", {}).get("id") != ID or not isinstance(sha, str) or not SHA.fullmatch(sha):
        return
    if not eligible_run(run, sha):
        return
    commit = gh("GET", REPO+"/git/commits/"+sha)
    if commit.get("sha") != sha or not isinstance(commit.get("message"), str):
        raise ValueError("Unexpected release request commit")
    subject = commit["message"].partition("\n")[0]
    intent = release_intent(subject)
    if intent is None:
        return
    version, native_only = intent
    if not native_only:
        validate_hub = runpy.run_path(str(Path(__file__).with_name("docker-hub.py")))["repository"]
        validate_hub(os.environ.get("HUB", ""))
    print("Release", version, request(run, sha, version, gh))


if __name__ == "__main__":
    main()
