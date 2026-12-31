#!/usr/bin/env python3
"""Offline release flow; synthetic packages, no network, credentials or release writes."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import hashlib
import io
import tarfile
import os
import runpy
import shutil
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

m = runpy.run_path(str(Path(__file__).with_name("release-downloads.py")))
ops = m["publish_assets"].__globals__


def hub_metadata():
    response = Mock(status=200)
    raw = b'{"namespace":"owned","name":"happy","is_private":false}'
    response.read.side_effect = lambda size: raw[:size]
    conn = Mock()
    conn.getresponse.return_value = response
    return Mock(return_value=conn)


class NASPlan(unittest.TestCase):
    identity = dict(version="v1.2.3", sourceCommit="a"*40, sourceTree="b"*40)
    config = dict(version="v1.2.3", source="a"*40, dsmBuild=1,
                  dsm=dict(amd64="1"*64, arm64="2"*64),
                  vendor=dict(repo="owner/hooks", commit="b"*40, minimumQTS="5.1.0"),
                  qnap=dict(x86_64="3"*64, arm_64="4"*64, lifecycleReviewed=True),
                  fnos=dict(archive="5"*64, small="6"*64, large="7"*64, allowUnsigned=True,
                            fnpackURL="https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64"))

    def validate(self, raw, publish, reject=False):
        with TemporaryDirectory() as temp:
            output = Path(temp)/"plan"
            env = dict(RUNNER_TEMP=temp, GITHUB_OUTPUT=str(output), DEFAULT_BRANCH="main",
                       GITHUB_EVENT_NAME="push" if publish else "workflow_dispatch",
                       GITHUB_REF="refs/heads/main", EVENT_CREATED="true", EVENT_DELETED="false",
                       HUB="owner/happy", NAS=raw)
            with patch.dict(os.environ, env, clear=True), patch("sys.argv", ["release", "validate", "v1.2.3"]), \
                    patch.dict(ops, source=lambda tag: self.identity, remote_guard=lambda _: None,
                               require_source_ci=lambda *args: None), \
                    patch("subprocess.run") as git:
                if reject:
                    with self.assertRaises(ValueError):
                        m["main"]()
                    git.assert_not_called()
                    self.assertFalse(output.exists())
                else:
                    m["main"]()
                    self.assertEqual(output.read_text(), "version=v1.2.3\nhttps=off\nstcp=off\nnas=on\nfnos_signed=false\nnative_only=false\n" + ("hub=owner/happy\n" if publish else ""))

    def test_approved_tag_and_partial_or_empty_preview(self):
        self.validate("", False)
        self.validate(json.dumps({k:self.config[k] for k in ("version","source","dsmBuild")}), False)
        self.validate(json.dumps(self.config), True)
        self.validate(json.dumps(dict(self.config, dsmReadback="staged-media-v2-read-only")), True)

    def test_first_delivery_versions_keep_core_scope(self):
        for version in ("v0.1.0", "v0.1.1", "v0.1.2", "v0.1.3", "v0.1.4"):
            with self.subTest(version=version), TemporaryDirectory() as temp:
                out = Path(temp)/"outputs"
                identity = dict(self.identity, version=version)
                env = dict(RUNNER_TEMP=temp, GITHUB_OUTPUT=str(out), DEFAULT_BRANCH="main",
                           GITHUB_EVENT_NAME="push", EVENT_CREATED="true", EVENT_DELETED="false",
                           HUB="owner/happy")
                with patch.dict(os.environ, env, clear=True), patch("sys.argv", ["release", "validate", version]), \
                        patch.dict(ops, source=lambda _:identity, remote_guard=Mock(return_value="repo"),
                                   require_source_ci=Mock(), nas_plan=Mock(side_effect=AssertionError("read NAS"))), \
                        patch("subprocess.check_output", return_value=f"Release {version}\n"), \
                        patch("subprocess.run") as ancestry:
                    m["main"]()
                    ops["remote_guard"].assert_called_once_with(identity)
                    ops["require_source_ci"].assert_called_once_with("repo", "main", identity["sourceCommit"])
                    ancestry.assert_called_once()
                self.assertEqual(out.read_text(), f"version={version}\nhttps=off\nstcp=off\nnas=off\nnative_only=false\nhub=owner/happy\n")
        self.assertFalse(m["core_release"]("v0.1.5"))
        self.assertFalse(m["core_release"]("v1.2.3"))

    def test_native_only_exact_commit_runs_ci_and_preserves_feed_checks(self):
        tag = "v0.1.3"
        identity = dict(self.identity, version=tag)
        with TemporaryDirectory() as temp:
            output = Path(temp)/"plan"
            env = dict(RUNNER_TEMP=temp, GITHUB_OUTPUT=str(output), DEFAULT_BRANCH="main",
                       GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_ACTOR="github-actions[bot]",
                       NEW_RELEASE_TAG="true")
            with patch.dict(os.environ, env, clear=True), patch("sys.argv", ["release", "validate", tag]), \
                    patch.dict(ops, source=lambda _:identity, remote_guard=Mock(return_value="repo"),
                               require_source_ci=Mock()), patch("subprocess.run") as ancestry, \
                    patch("subprocess.check_output", return_value="Release native v0.1.3\n\nRelease notes") as subject:
                m["main"]()
                self.assertEqual(output.read_text(), "version=v0.1.3\nhttps=off\nstcp=off\nnas=off\nnative_only=true\n")
                subject.assert_called_once_with(["git", "show", "-s", "--format=%B", identity["sourceCommit"]], text=True)
                ops["remote_guard"].assert_called_once_with(identity)
                ops["require_source_ci"].assert_called_once_with("repo", "main", identity["sourceCommit"])
                ancestry.assert_called_once()
            env = dict(FEED="b"*64, PLANNED_FEED_COMMIT="c"*40, PUBLISHED_FEED="b"*64,
                       PUBLISHED_FEED_COMMIT="c"*40,
                       PUBLISHED_FEED_URL=f"https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/{tag}")
            with patch.dict(os.environ, env, clear=True):
                draft = m["distribution_links"](identity, False, native_only=True)
                self.assertEqual(draft, m["distribution_links"](identity, True, native_only=True))
                self.assertNotIn("docker pull", draft)
                self.assertIn("Docker Hub image is not part of this publication", draft)
                with patch.dict(os.environ, PUBLISHED_FEED="d"*64), self.assertRaisesRegex(ValueError, "OpenWrt feed readback"):
                    m["distribution_links"](identity, True, native_only=True)

    def test_partial_nas_scope_accepts_dsm_and_fnos_only(self):
        # v0.1.5 ships DSM and fnOS packages while the QNAP vendor lifecycle
        # scripts are still being implemented. The exception is version-bound.
        partial = dict(self.config)
        del partial["vendor"], partial["qnap"]
        partial["version"] = "v0.1.5"
        identity = dict(self.identity, version="v0.1.5")
        plan = m["nas_plan"]
        plan(identity, json.dumps(partial))

    def test_partial_nas_scope_starts_from_the_bare_skeleton(self):
        # A partial release begins with the skeleton only: the NAS job prints
        # the per-target review digests on the first mismatch, and the
        # publication gate refuses to ship until every platform is approved.
        for version in ("v0.1.5", "v0.1.6", "v0.1.7"):
            skeleton = dict(version=version, source="a"*40, dsmBuild=1)
            with self.subTest(version=version):
                m["nas_plan"](dict(self.identity, version=version), json.dumps(skeleton))

    def test_fnos_signature_policy_is_version_bound(self):
        self.assertTrue(m["fnos_signed"]("v0.1.7"))
        for tag in ("v0.1.6", "v0.1.8", "v1.2.3"):
            with self.subTest(tag=tag):
                self.assertFalse(m["fnos_signed"](tag))
        self.assertEqual(m["nas_groups"]("v0.1.7", 2, qnap=False)["fnos"], {"amd64": "Happy-0.1.7-x86.fpk"})
        self.assertEqual(m["nas_groups"]("v0.1.6", 2, qnap=False)["fnos"], {"amd64": "Happy-0.1.6-x86-unsigned.fpk"})
        # The plan holds the approvals to the policy: a signed release's fnOS
        # block carries no unsigned authorization, an older one still needs it.
        fnos = dict(archive="1"*64, small="2"*64, large="3"*64)
        zero = "0"*64
        dsm = dict(amd64=zero, arm64=zero)
        m["nas_plan"](dict(self.identity, version="v0.1.7"), json.dumps(dict(version="v0.1.7", source="a"*40, dsmBuild=2, dsm=dsm, fnos=fnos)))
        with self.assertRaisesRegex(ValueError, "incomplete or malformed independent NAS approvals: fnos"):
            m["nas_plan"](dict(self.identity, version="v0.1.7"), json.dumps(dict(version="v0.1.7", source="a"*40, dsmBuild=2, dsm=dsm, fnos=dict(fnos, allowUnsigned=True))))
        with self.assertRaisesRegex(ValueError, "incomplete or malformed independent NAS approvals: fnos"):
            m["nas_plan"](dict(self.identity, version="v0.1.6"), json.dumps(dict(version="v0.1.6", source="a"*40, dsmBuild=2, dsm=dsm, fnos=fnos)))
        m["nas_plan"](dict(self.identity, version="v0.1.6"), json.dumps(dict(version="v0.1.6", source="a"*40, dsmBuild=2, dsm=dsm, fnos=dict(fnos, allowUnsigned=True))))

    def test_release_body_states_the_fnos_signature_policy(self):
        for tag, build, sentence, name in (
                ("v0.1.7", 3, "The fnOS package carries the fnOS developer signature", "Happy-0.1.7-x86.fpk"),
                ("v0.1.6", 2, "All NAS packages are unsigned.", "Happy-0.1.6-x86-unsigned.fpk")):
            with self.subTest(tag=tag):
                body = m["nas_downloads"](tag, build, set(m["nas_names"](tag, build, qnap=False)))
                self.assertIn(sentence, body)
                self.assertIn(name, body)

    def test_formal_collection_accepts_only_the_declared_blocked_qnap(self):
        identity = dict(self.identity, version="v0.1.6")
        base = dict(format="happy-nas-release-v1", version="v0.1.6", source=identity["sourceCommit"],
                    tree=identity["sourceTree"], binaries={"amd64": "1"*64, "arm64": "2"*64}, signed=False,
                    qnapFreshOnly=True, artifacts={"Happy.spk": "3"*64})
        accepted = m["nas_status_accepted"]
        # The partial scope ships while QNAP alone stays blocked.
        self.assertTrue(accepted(dict(base, state="blocked", blocked={"qnap": "pending"}),
                                 "v0.1.6", identity, base["binaries"], base["artifacts"], True))
        self.assertTrue(accepted(dict(base, state="ready", blocked={}),
                                 "v0.1.6", identity, base["binaries"], base["artifacts"], True))
        self.assertTrue(accepted(dict(base, version="v1.2.3", state="ready", blocked={}),
                                 "v1.2.3", dict(identity, version="v1.2.3"), base["binaries"], base["artifacts"], True))
        # Any other blocked platform, a wrong state, or a full scope still refuses.
        for tag, status in (("v0.1.6", dict(base, state="blocked", blocked={"dsm": "x"})),
                            ("v0.1.6", dict(base, state="ready", blocked={"qnap": "x"})),
                            ("v0.1.6", dict(base, state="blocked", blocked={})),
                            ("v0.1.6", dict(base, state="blocked", blocked={"qnap": "x", "dsm": "y"})),
                            ("v1.2.3", dict(base, version="v1.2.3", state="blocked", blocked={"qnap": "x"})),
                            ("v1.2.3", dict(base, version="v1.2.3", state="blocked", blocked={"qnap": "x"})),
                            ("v0.1.6", dict(base, state="ready", blocked="malformed"))):
            with self.subTest(tag=tag, status=status):
                self.assertFalse(accepted(status, tag, dict(identity, version=tag), base["binaries"], base["artifacts"], True))
        # A preview is collected whatever its state.
        self.assertTrue(accepted(dict(base, state="blocked", blocked={"dsm": "x", "qnap": "y"}),
                                 "v0.1.6", identity, base["binaries"], base["artifacts"], False))

    def test_full_nas_scope_stays_required_outside_the_partial_version(self):
        partial = dict(self.config)
        del partial["vendor"], partial["qnap"]
        with self.assertRaisesRegex(ValueError, "HAPPY_NAS_APPROVALS missing: qnap, vendor"):
            m["nas_plan"](self.identity, json.dumps(partial))

    def test_require_both_producer_tool_pins(self):
        builder = runpy.run_path(str(Path(__file__).with_name("build-release-nas.py")))
        for change in (dict(FNPACK=""), dict(QDK={"QDK_ASSET_SHA256": None})):
            with self.subTest(change=change), patch("runpy.run_path", return_value=builder | change):
                with self.assertRaisesRegex(ValueError, "tool SHA-256"):
                    m["nas_plan"](self.identity, json.dumps(self.config))

    def test_guard_source_drift_is_checked_before_formal_native_builds(self):
        config = json.dumps(self.config)
        plan = m["nas_plan"]
        plan(self.identity, config)
        actual = ops["sha"]
        for member in ("prepare-fresh-qinstall.py", "fresh-install-guard.sh"):
            def drift(path):
                return "0"*64 if path.name == member else actual(path)
            with self.subTest(member=member), patch.dict(ops, sha=drift):
                with self.assertRaisesRegex(ValueError, "QNAP guard inputs changed"):
                    plan(self.identity, config)

    def test_reject_before_tag_builds(self):
        c = self.config
        for key in ("dsm", "vendor", "qnap", "fnos"):
            with self.subTest(missing=key):
                self.validate(json.dumps({k:v for k,v in c.items() if k != key}), True, True)
        for change in (dict(source="f"*40), dict(version="v1.2.4"), dict(dsmBuild=True),
                       dict(dsm={"amd64":"1"*64}), dict(qnap=dict(c["qnap"], lifecycleReviewed=False)),
                       dict(fnos=dict(c["fnos"], allowUnsigned=False)), dict(fnos=dict(c["fnos"], fnpackURL="http://example.org"))):
            with self.subTest(change=change):
                self.validate(json.dumps(c | change), True, True)
        for raw in ("", "{", '{"source":"bad",' + json.dumps(c)[1:]):
            with self.subTest(raw=raw):
                self.validate(raw, True, True)


class SourceCIPlan(unittest.TestCase):
    version = "v1.2.3"
    commit = "a" * 40
    repo = "huluohu/Happy"
    branch = "main"
    run_id = 49713835934
    attempt = 2
    runs = (f"repos/{repo}/actions/workflows/ci.yml/runs"
            f"?event=push&branch={branch}&head_sha={commit}&per_page=2")
    jobs = f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100"

    def test_formal_requires_exact_source_ci_and_preview_reads_none(self):
        metadata = {"full_name": self.repo}
        run = dict(id=self.run_id, run_attempt=self.attempt, path=".github/workflows/ci.yml",
                   head_sha=self.commit, head_branch=self.branch, event="push",
                   repository=metadata, head_repository=metadata, status="completed", conclusion="success")
        job = dict(name="checks", run_id=self.run_id, run_attempt=self.attempt, head_sha=self.commit,
                   head_branch=self.branch, status="completed", conclusion="success")
        good = dict(total_count=1, workflow_runs=[run])
        checked = dict(total_count=1, jobs=[job])
        cases = (
            ("exact completed rerun", good, checked, good, True),
            ("absent", dict(total_count=0, workflow_runs=[]), checked, good, False),
            ("multiple runs", dict(total_count=2, workflow_runs=[run, run]), checked, good, False),
            ("incomplete response", dict(total_count=2, workflow_runs=[run]), checked, good, False),
            ("other workflow", dict(total_count=1, workflow_runs=[dict(run, path=".github/workflows/release.yml")]), checked, good, False),
            ("stale SHA", dict(total_count=1, workflow_runs=[dict(run, head_sha="b" * 40)]), checked, good, False),
            ("fork", dict(total_count=1, workflow_runs=[dict(run, head_repository={"full_name": "fork/Happy"})]), checked, good, False),
            ("tag", dict(total_count=1, workflow_runs=[dict(run, head_branch=self.version)]), checked, good, False),
            ("manual", dict(total_count=1, workflow_runs=[dict(run, event="workflow_dispatch")]), checked, good, False),
            ("running", dict(total_count=1, workflow_runs=[dict(run, status="in_progress", conclusion=None)]), checked, good, False),
            ("red", dict(total_count=1, workflow_runs=[dict(run, conclusion="failure")]), checked, good, False),
            ("malformed attempt", dict(total_count=1, workflow_runs=[dict(run, run_attempt=True)]), checked, good, False),
            ("missing aggregate", good, dict(total_count=0, jobs=[]), good, False),
            ("ambiguous aggregate", good, dict(total_count=2, jobs=[job, job]), good, False),
            ("stale aggregate attempt", good, dict(total_count=1, jobs=[dict(job, run_attempt=1)]), good, False),
            ("skipped aggregate", good, dict(total_count=1, jobs=[dict(job, conclusion="skipped")]), good, False),
            ("attempt changed during check", good, checked,
             dict(total_count=1, workflow_runs=[dict(run, run_attempt=3)]), False),
            ("API read failed", subprocess.CalledProcessError(1, ["gh", "api"]), checked, good, False),
        )
        identity = dict(version=self.version, sourceCommit=self.commit)
        for label, first, jobs, last, allowed in cases + (("preview", None, None, None, True),):
            with self.subTest(case=label), TemporaryDirectory() as temp:
                preview = label == "preview"
                output = Path(temp) / "output"
                env = dict(RUNNER_TEMP=temp, GITHUB_OUTPUT=str(output), DEFAULT_BRANCH=self.branch,
                           GITHUB_EVENT_NAME="workflow_dispatch" if preview else "push",
                           GITHUB_REF=f"refs/heads/{self.branch}" if preview else f"refs/tags/{self.version}",
                           EVENT_CREATED="true", EVENT_DELETED="false", HUB="owned/happy")
                queried = []
                calls = iter(((self.runs, first), (self.jobs, jobs), (self.runs, last)))

                def api(endpoint):
                    expected, value = next(calls)
                    self.assertEqual(endpoint, expected)
                    queried.append(endpoint)
                    if isinstance(value, Exception):
                        raise value
                    return value

                with patch.dict(os.environ, env, clear=True), patch.dict(
                    ops, source=lambda tag: identity, remote_guard=lambda _: f"repos/{self.repo}",
                    nas_plan=lambda *_: None, api=api,
                ), patch("sys.argv", ["release", "validate", self.version]), patch("subprocess.run"):
                    if allowed:
                        m["main"]()
                        self.assertIn(f"version={self.version}", output.read_text())
                        self.assertEqual(queried, [] if preview else [self.runs, self.jobs, self.runs])
                    else:
                        with self.assertRaisesRegex(ValueError, "default-branch push CI"):
                            m["main"]()
                        self.assertFalse(output.exists())
                        self.assertTrue(queried)


    def test_exact_release_plan_rejects_malformed_branch_and_tag_object_ids_before_ci(self):
        tag, commit, head = "v1.2.3", "a"*40, "b"*40
        repo = "repos/huluohu/Happy"
        opts = dict(GITHUB_REPOSITORY="huluohu/Happy", GITHUB_EVENT_NAME="push",
                    NEW_RELEASE_TAG="true", GITHUB_REF="refs/tags/"+tag, DEFAULT_BRANCH="release/main",
                    EVENT_CREATED="true", EVENT_DELETED="false", GITHUB_SHA=commit, RUNNER_TEMP="/owned-test")
        branch = repo+"/branches/release%2Fmain"
        ref = repo+"/git/ref/tags/"+tag
        ahead = repo+"/compare/"+commit+"..."+head+"?per_page=1"
        for case, invalid in (("branch", "c"*8),
                              ("branch", "../outside"), ("branch", "0"*40), ("tag", "d"*8),
                              ("tag", "../outside"), ("tag", "0"*40)):
            with self.subTest(case=case, invalid=invalid):
                replies = {branch: {"protected": False,
                                    "commit": {"sha": invalid if case == "branch" else head}},
                           ahead: {"status": "ahead"},
                           ref: {"ref": "refs/tags/"+tag, "object": {"type": "tag", "sha": invalid}}}
                calls = []

                def read(args, **kwargs):
                    if args[:2] == ["git", "rev-parse"]:
                        return commit+" "+"e"*40
                    self.assertEqual(args[:2], ["gh", "api"])
                    calls.append(args[-1])
                    return json.dumps(replies[args[-1]]).encode()

                wanted = {"branch":"Invalid default branch commit",
                          "tag":"Invalid remote tag object"}
                with patch.dict(os.environ, opts, clear=True), patch("subprocess.check_output", side_effect=read), \
                     patch("sys.argv", ["release", "validate", tag]), \
                     patch.dict(ops, nas_plan=lambda *_:None, require_source_ci=lambda *_:self.fail("CI must not run")), \
                     patch("subprocess.run", side_effect=AssertionError("local merge-base must not run")):
                    with self.assertRaisesRegex(ValueError, wanted[case]):
                        m["main"]()
                self.assertEqual(calls, [branch, ahead, ref] if case == "tag" else [branch])

    def test_formal_nas_rechecks_live_tag_and_actual_default_branch(self):
        tag, commit = "v1.2.3", "a"*40
        repo = "repos/huluohu/Happy"
        branch, other = "release/main", "b"*40
        branch_endpoint = repo+"/branches/release%2Fmain"
        git = ["git", "rev-parse", "HEAD", "HEAD^{tree}"]
        env = dict(GITHUB_REPOSITORY="huluohu/Happy", GITHUB_EVENT_NAME="push",
                   GITHUB_REF_TYPE="tag", NEW_RELEASE_TAG="true", GITHUB_REF="refs/tags/"+tag,
                   EVENT_CREATED="true", EVENT_DELETED="false", DEFAULT_BRANCH=branch, GITHUB_SHA=commit)
        for case in ("exact", "moved-tag", "outside-default", "renamed-default", "unprotected", "truthy-protection",
                     "short-branch-oid", "invalid-branch-oid", "bad-annotated-tag-oid",
                     "changed-checkout", "dry-run", "not-new-tag"):
            with self.subTest(case=case):
                replies = {
                    repo: dict(full_name="huluohu/Happy", default_branch="other" if case == "renamed-default" else branch),
                    branch_endpoint: dict(protected=case != "unprotected", commit=dict(sha=other)),
                    repo+"/compare/"+commit+"..."+other+"?per_page=1":
                        dict(status="diverged" if case == "outside-default" else "ahead"),
                    repo+"/git/ref/tags/"+tag: dict(ref="refs/tags/"+tag, object=dict(type="tag", sha="d"*40)),
                    repo+"/git/tags/"+"d"*40: dict(object=dict(type="commit", sha=other if case == "moved-tag" else commit)),
                }
                if case == "truthy-protection":
                    replies[branch_endpoint]["protected"] = "false"
                if case in ("short-branch-oid", "invalid-branch-oid"):
                    replies[branch_endpoint]["commit"]["sha"] = "a"*8 if case == "short-branch-oid" else "../foreign"
                if case == "bad-annotated-tag-oid":
                    replies[repo+"/git/ref/tags/"+tag]["object"]["sha"] = "../foreign"
                calls = []

                def read(args, **kwargs):
                    calls.append(args)
                    if args == git:
                        head = other if case == "changed-checkout" else commit
                        return head+" "+"c"*40
                    self.assertEqual(args[:2], ["gh","api"])
                    self.assertEqual(len(args), 3)  # never send a body or mutation method
                    return json.dumps(replies[args[2]]).encode()

                selected = dict(env)
                if case == "dry-run":
                    selected["GITHUB_EVENT_NAME"] = "workflow_dispatch"
                if case == "not-new-tag":
                    selected["EVENT_CREATED"] = "false"
                with patch.dict(os.environ, selected, clear=True), patch("subprocess.check_output", side_effect=read), \
                     patch("sys.argv", ["release", "verify-formal-nas-source", tag]), \
                     patch.dict(ops, nas_plan=lambda *_: self.fail("no vendor approvals may be consumed"), \
                                require_source_ci=lambda *_: self.fail("do not reset the existing CI gate")):
                    if case in ("exact", "unprotected", "truthy-protection"):
                        self.assertIsNone(m["main"]())
                        self.assertEqual([row[-1] for row in calls[1:]], list(replies))
                    else:
                        with self.assertRaises(ValueError):
                            m["main"]()
                        if case in ("dry-run", "not-new-tag", "changed-checkout"):
                            self.assertEqual(calls, [git])

class RetryContract(unittest.TestCase):
    def test_protected_nas_checks_live_source_before_vendor_packaging_without_token_reuse(self):
        # The NAS job body lives in the reusable workflow; release.yml only
        # bridges to it and passes the developer key by name.
        nas = (Path(__file__).resolve().parents[1]/".github/workflows/release-nas.yml").read_text().split("\njobs:\n", 1)[1]
        gate = nas.split("Recheck the live new version tag before formal NAS packaging\n", 1)[1]
        gate, vendor = gate.split("      - name: Prepare native NAS packages or offline review material\n", 1)
        self.assertIn("github.actor == 'github-actions[bot]'", gate)
        self.assertIn("GH_TOKEN: ${{ github.token }}", gate)
        self.assertIn('scripts/release-downloads.py verify-formal-nas-source "$VERSION"', gate)
        self.assertNotIn("continue-on-error", nas)
        vendor = vendor.split("\n      - ", 1)[0]
        self.assertIn("HAPPY_NAS_APPROVALS:", vendor)
        self.assertIn("scripts/build-release-nas.py", vendor)
        self.assertNotIn("GH_TOKEN", vendor)
        # A called workflow loses the caller's default NEW_RELEASE_TAG; the
        # automated formal-tag condition arrives as the publish input.
        # (defined in test_producer_preflight's caller as self.workflow's nas bridge)
        for name in ("NEW_RELEASE_TAG: ${{ inputs.publish }}", "DEFAULT_BRANCH: ${{ inputs.default_branch }}"):
            self.assertIn("      " + name, nas.split("\n    steps:\n", 1)[0])
        bridge = self.workflow.split("\n  nas:\n", 1)[1].split("\n  https-review:\n", 1)[0]
        self.assertIn("default_branch: ${{ github.event.repository.default_branch }}", bridge)

    def test_formal_plan_grants_only_actions_and_contents_read(self):
        plan = self.workflow.split("\n  plan:\n", 1)[1].split("\n  native:\n", 1)[0]
        permissions = plan.split("    permissions:\n", 1)[1].split("\n    runs-on:", 1)[0]
        self.assertEqual(permissions.splitlines(), ["      actions: read", "      contents: read"])
        self.assertIn('run: python3 -IBS scripts/release-downloads.py validate "$VERSION"', plan)
        self.assertIn("needs: plan", self.workflow.split("\n  native:\n", 1)[1].split("\n  openwrt:", 1)[0])

    @classmethod
    def setUpClass(cls):
        cls.workflow = (Path(__file__).resolve().parents[1]/".github/workflows/release.yml").read_text()
        cls.candidate = (Path(__file__).resolve().parents[1]/".github/workflows/release-candidate.yml").read_text()

    def test_protected_releases_hold_one_queue_across_planning_draft_and_publish(self):
        queue = self.workflow.split("\nconcurrency:\n",1)[1].split("\n\n",1)[0]
        self.assertEqual(queue.splitlines(), [
            "  group: ${{ (github.ref_type == 'tag' && github.repository == 'huluohu/Happy' && ((github.event_name == 'push' && github.event.created && !github.event.deleted && !github.event.forced) || (github.event_name == 'workflow_dispatch' && github.actor == 'github-actions[bot]' && github.event.inputs.automated == 'true'))) && 'happy-release-tag-pushes' || format('happy-release-{0}', github.ref) }}",
            "  queue: max",
            "  cancel-in-progress: false",
        ])
        collect,draft = self.workflow.split("\n  collect:\n",1)[1].split("\n  draft:\n",1)
        self.assertIn("id: feed_plan",collect)
        self.assertIn("needs.collect.result == 'success'",draft.split("\n  publish:\n",1)[0])

    def test_preview_warns_if_the_exact_commit_may_skip_tag_actions(self):
        import textwrap
        name = "Check whether this commit can skip the tag workflow"
        self.assertIn("- name: " + name, self.workflow)
        gate = self.workflow.split(name+"\n", 1)[1].split("\n      - ", 1)[0]
        self.assertIn("if: github.event_name == 'workflow_dispatch'", gate)
        command = textwrap.dedent(gate.split("run: |\n", 1)[1])
        shell = ('git() { if [[ "$1" == "show" ]]; then '
                 '[[ "${@: -1}" == "$GITHUB_SHA" ]] || return 9; '
                 'printf "%s\\n" "$TEST_COMMIT_MESSAGE"; else command git "$@"; fi; }\n'+command)
        cases = [
            ("Release candidate", False),
            ("Work in progress [skip ci]", True),
            ("Maintenance [ci skip]", True),
            ("Draft [no ci]", True),
            ("Source only [skip actions]", True),
            ("Source only [actions skip]", True),
            ("Title\n\nOther: ok\nskip-checks: true", True),
            ("Title\n\nskip-checks: false", False),
            ("Title\n\nExample skip-checks: true in prose.", False),
        ]
        for message, should_warn in cases:
            with self.subTest(message=message):
                result = subprocess.run(["bash", "-euo", "pipefail", "-c", shell],
                                      env={**os.environ, "GITHUB_SHA": "9"*40, "TEST_COMMIT_MESSAGE": message},
                                      check=True, capture_output=True, text=True)
                self.assertEqual("::warning title=Tag release may be skipped::" in result.stdout, should_warn)
                self.assertNotIn(message, result.stdout)

    def test_native_consumers_share_one_producer_without_waiting_for_nas(self):
        import re
        def jobs(yaml):
            return dict(re.findall(r"^  ([a-z][a-z-]*):\n(.*?)(?=^  [a-z][a-z-]*:\n|\Z)",
                                   yaml.split("\njobs:\n", 1)[1], flags=re.M | re.S))
        top = jobs(self.workflow)
        for name in ("openwrt", "docker-build", "nas"):
            with self.subTest(job=name):
                self.assertIn("needs: [plan, native]", top[name])
                self.assertIn("actions: read", top[name])
                self.assertIn("contents: read", top[name])
                self.assertNotIn("contents: write", top[name])
        for field, output in (("native_artifact_id", "openwrt_input_id"),
                              ("native_pins", "openwrt_input_pins")):
            self.assertIn("      "+field+": ${{ needs.native.outputs."+output+" }}", top["openwrt"])
        self.assertIn("id: openwrt_original", self.candidate)
        self.assertIn("packaging/native/openwrt-procd/release-feed.py export-original", self.candidate)
        self.assertIn("path: ${{ runner.temp }}/openwrt-native/", self.candidate)
        self.assertNotIn("build-release-nas.py", self.candidate)
        self.assertIn("uses: ./.github/workflows/release-nas.yml", top["nas"])
        self.assertIn("native_seal: ${{ needs.native.outputs.docker_native_sha256 }}", top["nas"])
        self.assertNotIn("secrets.FNOS_DEVELOPER_KEY", top["nas"].replace("secrets.FNOS_DEVELOPER_KEY || '' }}", ""))
        nas = jobs((Path(__file__).resolve().parents[1]/".github/workflows/release-nas.yml").read_text())["nas"]
        self.assertEqual(nas.count("actions/download-artifact@"), 2)
        self.assertIn("NATIVE_SEAL: ${{ inputs.native_seal }}", nas)
        self.assertIn("scripts/stage-release-nas-inputs.py", nas)
        self.assertLess(nas.index("scripts/stage-release-nas-inputs.py"),
                        nas.index("scripts/build-release-nas.py"))
        self.assertNotIn("scripts/package.sh", nas)
        self.assertIn("environment: fnos-signing", nas)
        self.assertIn("needs.nas.result == 'success'", top["collect"])
        self.assertIn("needs.nas.outputs.artifact_id", top["collect"])

    def test_draft_destinations_and_final_worker_readbacks(self):
        draft, final = self.workflow.split("\n  draft:\n")[1].split("\n  publish:\n")
        final = final.split("\n  docker-publish:\n")[0]
        for block in (draft, final):
            self.assertIn("HUB: ${{ needs.plan.outputs.hub }}", block)
            self.assertIn("OCI: ${{ needs.docker-build.outputs.digest }}", block)
            self.assertIn("FEED: ${{ needs.openwrt.outputs.feed_sha256 }}", block)
        for name, key in (("REF_SHA256","docker-publish.outputs.ref_sha256"), ("OCI","docker-publish.outputs.digest"),
                          ("FEED","feed.outputs.feed_sha256"), ("FEED_URL","feed.outputs.base_url")):
            self.assertIn("PUBLISHED_"+name+": ${{ needs."+key+" }}", final)
            self.assertNotIn("PUBLISHED_"+name, draft)
        self.assertIn("repository: ${{ needs.plan.outputs.hub }}", self.workflow)

    def test_pass_exact_producer_ids_alongside_digests(self):
        for job, producer, pin, key in (("docker-publish","docker-build","digest","artifact_id"),
                                        ("feed","openwrt","feed_sha256","feed_artifact_id")):
            section = self.workflow.split("\n  "+job+":\n",1)[1].split("\n\n",1)[0]
            self.assertIn("actions: read",section)
            self.assertIn("github.event_name == 'push'",section)
            for name in (key,pin):
                self.assertIn("      "+name+": ${{ needs."+producer+".outputs."+name+" }}",section)
            self.assertNotIn("github.run_attempt", section)

    def test_retry_from_earlier_attempt_has_only_required_authority(self):
        # Re-run the publish jobs in the same run after the build jobs succeeded.
        folder = Path(__file__).resolve().parents[1]/".github/workflows"
        for caller, producer, child, param, access in (
            ("docker-publish","docker-build","docker-hub","artifact_id","read"),
            ("feed","openwrt","openwrt-feed","feed_artifact_id","write"),
        ):
            call = self.workflow.split("\n  "+caller+":\n",1)[1].split("\n\n",1)[0]
            self.assertIn("uses: ./.github/workflows/"+child+".yml",call)
            self.assertIn("      contents: "+access,call)
            self.assertIn("      actions: read",call)
            code = (folder/(child+".yml")).read_text()
            publish = code.split("\n  publish:\n",1)[1]
            scope = publish if child == "docker-hub" else code.split("\njobs:")[0]
            self.assertIn("actions: read", scope)
            self.assertIn("contents: "+access, scope)
            self.assertIn("github.event.created",publish)
            block = publish.split("actions/download-artifact@",1)[1].split("\n      - ",1)[0]
            self.assertIn("github-token: ${{ github.token }}",block)
            self.assertIn("repository: ${{ github.repository }}",block)
            output = "${{ needs."+producer+".outputs."+param+" }}"
            passed = call.split("\n      "+param+": ",1)[1].splitlines()[0].replace(output,"7101")
            for attempt in (1,2):
                rendered = block.replace("${{ inputs."+param+" }}",passed).replace(
                    "${{ github.run_id }}","9000").replace("${{ github.run_attempt }}",str(attempt))
                self.assertIn("run-id: 9000", [x.strip() for x in rendered.splitlines()])
                self.assertIn("artifact-ids: 7101", [x.strip() for x in rendered.splitlines()])
                self.assertNotIn("name:", rendered)

    def test_all_downloads_bind_run_not_attempt(self):
        # Two of the downloads live in the reusable NAS workflow, where the
        # artifact ids arrive as inputs instead of needs.
        reusable = (Path(__file__).resolve().parents[1]/".github/workflows/release-nas.yml").read_text()
        downloads = (self.workflow + reusable).split("- uses: actions/download-artifact@")[1:]
        self.assertEqual(len(downloads),12)
        for text in downloads:
            block = text.split("\n      - ",1)[0]
            self.assertRegex(block, r"artifact-ids: \$\{\{ (?:needs|inputs)\.")
            for binding in ("run-id: ${{ github.run_id }}",
                            "repository: ${{ github.repository }}","github-token: ${{ github.token }}"):
                self.assertIn(binding,block)
            self.assertNotIn("github.run_attempt",block)

    def test_selected_stcp_uses_same_candidate_after_retry(self):
        candidate = (Path(__file__).resolve().parents[1]/".github/workflows/release-candidate.yml").read_text()
        self.assertIn("stcp: ${{ needs.plan.outputs.stcp == 'on' }}",self.workflow)
        self.assertEqual(candidate.count("if: inputs.stcp && inputs.version != ''"),2)
        self.assertLess(candidate.index("release-downloads.py inventory"),candidate.index("release-stcp.py"))
        self.assertIn("stcp_id: ${{ steps.stcp_upload.outputs.artifact-id }}",candidate)
        self.assertIn("stcp_pins: ${{ steps.stcp_build.outputs.pins }}",candidate)
        block = self.workflow.split("path: ${{ runner.temp }}/stcp",1)[0].rsplit("- uses: actions/download-artifact@",1)[1]
        self.assertIn("if: needs.plan.outputs.stcp == 'on'",block)
        self.assertIn("artifact-ids: ${{ needs.native.outputs.stcp_id }}",block)
        self.assertNotIn("name:",block)
        self.assertNotIn("github.run_attempt",block)

    def test_producer_preflight(self):
        import textwrap
        gate = self.workflow.split("Require exact same-run artifact IDs",1)[1].split("\n      - ",1)[0]
        self.assertIn("OCI_ID: ${{ needs.docker-build.outputs.artifact_id }}",gate)
        self.assertIn("FEED_ID: ${{ needs.openwrt.outputs.feed_artifact_id }}",gate)
        command = textwrap.dedent(gate.split("run: |\n",1)[1])
        def accepted(**updates):
            env = dict(GITHUB_EVENT_NAME="push",NEW_RELEASE_TAG="true",NATIVE_ONLY="false",HTTPS_PAIR="off",HTTPS_ID="",STCP="off",STCP_ID="",STCP_PINS="",DESKTOP="71",NAS_MODE="on",NAS="72",ROUTER="73",OCI_ID="74",FEED_ID="75",LINUX_RESTART_ID="",
                       OCI="sha256:"+"a"*64,FEED="b"*64)
            env.update(updates)
            return subprocess.run(["bash","-euo","pipefail","-c",command],env=env).returncode == 0
        self.assertTrue(accepted())
        self.assertTrue(accepted(NAS_MODE="off", NAS="", LINUX_RESTART_ID="76"))
        native = dict(NAS_MODE="off", NAS="", LINUX_RESTART_ID="76", NATIVE_ONLY="true", OCI_ID="", OCI="")
        self.assertTrue(accepted(**native))
        for override in (dict(FEED_ID=""), dict(FEED=""), dict(OCI_ID="74"), dict(NEW_RELEASE_TAG="false")):
            self.assertFalse(accepted(**(native | override)))

        for bad in ("", "0", "71", "73", "74", "75", "bad"):
            self.assertFalse(accepted(NAS_MODE="off", NAS="", LINUX_RESTART_ID=bad))
        self.assertFalse(accepted(LINUX_RESTART_ID="76"))
        self.assertFalse(accepted(NAS_MODE="off"))
        self.assertFalse(accepted(NAS_MODE="on", NAS=""))
        self.assertFalse(accepted(NAS_MODE="other", NAS=""))
        self.assertFalse(accepted(NAS_MODE="off", NAS="", FEED_ID=""))
        self.assertTrue(accepted(HTTPS_PAIR="on", HTTPS_ID="81"))
        self.assertFalse(accepted(HTTPS_ID="81"))
        for bad in ("", "71", "0", "x"):
            self.assertFalse(accepted(HTTPS_PAIR="on", HTTPS_ID=bad))
        self.assertTrue(accepted(GITHUB_EVENT_NAME="workflow_dispatch",NEW_RELEASE_TAG="false",FEED_ID="",FEED=""))
        self.assertFalse(accepted(FEED=""))
        pins = ":".join(c*64 for c in "abcd")
        self.assertTrue(accepted(STCP="on",STCP_ID="76",STCP_PINS=pins))
        for overrides in (dict(STCP="on"),dict(STCP_ID="76"),dict(STCP_PINS=pins),dict(STCP=""),
                          dict(STCP="on",STCP_ID="0",STCP_PINS=pins),
                          dict(STCP="on",STCP_ID="76",STCP_PINS=pins[:-1])):
            self.assertFalse(accepted(**overrides))
        for key in ("OCI_ID","FEED_ID"):
            for bad in ("","0","03","7,8","1234567890123456","*","7\n8","-1"):
                self.assertFalse(accepted(**{key:bad}), (key,bad))


class NasDownloads(unittest.TestCase):
    def test_sealed_nas_cannot_be_relabelled_as_signed(self):
        identity = dict(version="v3.1.0", sourceCommit="1"*40, sourceTree="2"*40)
        tag = identity["version"]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = m["linux_names"](tag) | m["router_names"](tag, signed=True) | m["nas_names"](tag, 41) | {"SHA256SUMS"}
            for name in names:
                (root/name).write_text(name)
            manifest = dict(**identity, files={n:m["sha"](root/n) for n in names}, mode="release",
                            openwrtSigned=True, dsmBuild=41)
            for fields in (dict(qnapFreshOnly=True), dict(nasSigned=True,qnapFreshOnly=True),
                           dict(nasSigned=0,qnapFreshOnly=True), dict(nasSigned=False),
                           dict(nasSigned=False,qnapFreshOnly=False), dict(nasSigned=False,qnapFreshOnly=1),
                           dict(nasSigned="false",qnapFreshOnly=True), dict(nasSigned=False,qnapFreshOnly="true")):
                with self.subTest(fields=fields):
                    (root/"release.json").write_text(json.dumps(manifest | fields))
                    checks = root/"SHA256SUMS.release"
                    checks.write_text(m["checksums"](root,names | {"release.json"}))
                    with self.assertRaises(ValueError):
                        m["sealed"](identity,root,m["sha"](checks))

    def test_public_links_follow_same_asset_and_tag_not_draft_urls(self):
        name, tag = "Happy-3.1.0-41-armv8.spk", "v3.1.0"
        files = {name:"a"*64}
        asset = dict(state="uploaded",name=name,digest="sha256:"+files[name])
        row = dict(id=1,name="Happy "+tag,tag_name=tag,body="content",draft=True,prerelease=False,assets=[asset])
        args = row, 1, tag, "content", files
        m["verify_remote"](*args)
        row["draft"] = False
        expected = f"https://github.com/huluohu/Happy/releases/download/{tag}/{name}"
        for wrong in (None,expected.replace(tag,"v3.1.1"),expected.replace("armv8","x86_64"),
                      expected.replace("huluohu","other"),expected+"?temporary=true"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                asset["browser_download_url"] = wrong
                m["verify_remote"](*args)
        asset["browser_download_url"] = expected
        m["verify_remote"](*args)


class QnapTransport(unittest.TestCase):
    # Tests use only private inert files. No service, installer or payload runs.
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.tag = "v1.2.3"
        self.identity = dict(version=self.tag, sourceCommit="1"*40, sourceTree="b"*40)
        self.products = {}
        self.folder = self.root/"download"
        self.folder.mkdir()
        self.receipt = self.folder/"qnap-pair.json"
        self.files = {}
        self.reviews = {}
        self.directory = Path(__file__).resolve().parents[1]/"packaging/native/qnap"
        self.pair = runpy.run_path(str(self.directory/"build-pair.py"))
        self.qdk = self.pair["qdk"]

    def inputs(self, deb=None):
        fixture = runpy.run_path(str(self.directory/"tests/test_prepare_qdk_project.py"))["ProjectFixture"]
        for target, arch in self.pair["prepare"]["TARGETS"].items():
            f = fixture()
            self.addCleanup(f.doCleanups)
            f.setUp()
            f.elf(self.qdk.MACHINES[target])
            files = {n:m["sha"](f.stage/n) for n in self.qdk.LIMITS}
            self.products[arch] = files["happy"]
            proposal = dict(format=self.qdk.FORMAT, revision=self.identity["sourceCommit"],
                            tree=self.identity["sourceTree"], qdkArch=target, version="1.2.3",
                            minimumQTS="5.1.0", storage=self.qdk.STORAGE, files=files)
            f.review.write_bytes(self.pair["native"].json_bytes(proposal))
            pin = m["sha"](f.review)
            self.reviews[target] = dict(proposal=proposal, sha256=pin)
            path = self.folder/f"Happy_1.2.3_{target}.qpkg"
            if deb is None:
                path.write_bytes(path.name.encode())
            else:
                from types import SimpleNamespace
                self.pair["builder"].build(SimpleNamespace(input=f.stage, review=f.review, review_sha256=pin,
                                         qdk_deb=deb, qdk_arch=target, output=path))
            self.files[arch] = path

    def collect(self):
        rows = [dict(platform="qnap", architecture=arch, qdkFormat="native-fresh-pair-v1",
                     path="/absent/"+path.name, sha256=m["sha"](path)) for arch,path in self.files.items()]
        self.receipt.write_text(json.dumps(dict(source=self.identity["sourceCommit"], tree=self.identity["sourceTree"],
                                               binaries=self.products, artifacts=rows)))
        # nas-status.json recursively sorts keys; original QDK input order is lost.
        status = json.loads(json.dumps(dict(dsmBuild=1, reviews=dict(qnap=self.reviews)), sort_keys=True))
        return m["check_nas"](self.identity, self.folder, self.products, {}, False, status)

    def test_rejects_rehashed_placeholders(self):
        self.inputs()
        with self.assertRaisesRegex(ValueError, "QNAP"):
            self.collect()

    def test_guard_input_drift_stops_collection(self):
        with patch.dict(ops, sha=lambda path: "0"*64), self.assertRaisesRegex(ValueError, "QNAP guard inputs"):
            m["release_guard_pin"](self.pair)

    @unittest.skipUnless(os.environ.get("HAPPY_QDK_TEST_DEB"), "requires local pinned QDK 2.5.4")
    def test_pinned_qbuild_pair_and_drift(self):
        import re
        deb = Path(os.environ["HAPPY_QDK_TEST_DEB"])
        with TemporaryDirectory() as tmp:
            guarded = self.pair["builder"].vendor(deb, Path(tmp))
            self.assertEqual(m["release_guard_pin"](self.pair), self.qdk.digest(guarded))
        self.inputs(deb)
        expected = {p.name:m["sha"](p) for p in self.files.values()}
        result = self.collect()
        self.assertEqual(result, expected | {self.receipt.name:m["sha"](self.receipt)})
        originals = {p:p.read_bytes() for p in self.files.values()}
        archive = runpy.run_path(str(Path(__file__).with_name("test-join-platform-cohort.py")))["archive"]
        for case in ("header", "installer"):
            with self.subTest(case=case):
                for path, raw in originals.items():
                    if case == "header":
                        changed = raw.replace(b"install Happy 1.2.3.", b"install Happy 1.2.4.", 1)
                    else:
                        start = int(re.search(rb"\nscript_len=([0-9]+)", raw)[1])
                        size = int(re.search(rb"\$script_len \+ ([0-9]+)\)", raw)[1])
                        controls = self.pair["builder"].read_controls(raw[start:start+size])
                        controls["qinstall.sh"] = b"# inert replacement\n"
                        inner = archive({".":None,"built_info":b"time = 20261201\n",**controls},
                                        modes={"qinstall.sh":0o755})
                        wrapper = archive({"control.tar.gz":inner}, "w:")
                        self.assertLessEqual(len(wrapper), size)
                        changed = raw[:start]+wrapper.ljust(size,b"\0")+raw[start+size:]
                    self.assertNotEqual(raw,changed)
                    path.write_bytes(changed)
                with self.assertRaisesRegex(ValueError, "QNAP"):
                    self.collect()
        for path, raw in originals.items():
            path.write_bytes(raw)
        self.reviews["arm_64"]["sha256"] = "f"*64
        with self.assertRaisesRegex(ValueError, "QNAP"):
            self.collect()


class Release(unittest.TestCase):
    def setUp(self):
        # This suite has no SDK. Restrict the vendor substitute to its exact
        # filename stubs. QnapTransport exercises the actual reader separately.
        def qnap_fixture(folder, identity, products, status, pins):
            for name in pins:
                if name.endswith(".qpkg"):
                    self.assertEqual((folder/name).read_bytes(), name.encode())
        self.enterContext(patch.dict(ops, check_qnap=qnap_fixture))
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.desktop, self.router, self.nas, self.out = [root/n for n in ("desktop","router","nas","out")]
        for folder in (self.desktop, self.router, self.nas):
            folder.mkdir()
        tag = self.tag = "v1.2.3"
        source = self.identity = dict(version=tag, sourceCommit="1"*40, sourceTree="b"*40)
        # Use the actual FPK layout and readback. Source, native inputs and
        # packing are synthetic, not a vendor invocation or signing proof.
        tests = Path(__file__).resolve().parents[1]/"packaging/native/fnos/tests/test_build_fpk.py"
        support = runpy.run_path(str(tests))
        directory = tests.parents[2]/"synology"
        product = runpy.run_path(str(directory/"tests/test_source_pair.py"))["product"]
        fixture = support["BuildFPK"]()
        fixture.setUp()
        try:
            fixture.source["sourceTree"] = source["sourceTree"]
            fixture.project.package(profile={"sourceTree":source["sourceTree"]})
            fixture.release()
            with patch.dict(fixture.build.__globals__, pack=fixture.pack_fixture):
                fnos = fixture.build(*fixture.args)
            shutil.copytree(fixture.output, self.nas, dirs_exist_ok=True)
            amd64 = fixture.bundle.read_bytes()
            arm64_product = product(183, 4)
            fixture.project.elf, old_elf = arm64_product, fixture.project.elf
            fixture.project.package(arch="arm64", profile={"sourceTree":source["sourceTree"], "isa":"v8.0"})
            arm64 = fixture.project.args[0].read_bytes()
            fixture.project.elf = old_elf
        finally:
            fixture.doCleanups()
        # Use stock DSM envelopes and reviewed content with inert ELF fixtures.
        self.stage = runpy.run_path(str(directory/"prepare-stage.py"))
        spk = self.stage["SPK"]
        binaries = {"amd64":fixture.project.elf, "arm64":arm64_product}
        bundles = {f"happy-native-{tag}-linux-amd64.tar.gz":amd64,
                   f"happy-native-{tag}-linux-arm64.tar.gz":arm64}
        products = self.products = {a:spk.pinned(data) for a,data in binaries.items()}
        reviews = {}
        for name, pixels in spk.ICONS.items():
            (root/name).write_bytes(support["fixture"]["png"](pixels))
        for folder, names, receipt, fields in (
            (self.desktop, m["linux_names"](tag)|{"SHA256SUMS"}, "desktop.json", dict(webDistSHA256="5"*64)),
            (self.router, m["router_names"](tag, signed=True), "openwrt.json", dict(signed=True)),
        ):
            for name in names:
                (folder/name).write_bytes(bundles.get(name, name.encode()))
            if folder == self.desktop:
                (folder/"SHA256SUMS").write_text(m["checksums"](folder, names - {"SHA256SUMS"}), encoding="ascii")
            files = {name:m["sha"](folder/name) for name in names}
            m["write"](folder/receipt, dict(**source, products=products, files=files, **fields))
        rows = []
        for arch in m["ARCHES"]:
            name = f"happy-native-{tag}-linux-{arch}.tar.gz"
            with tarfile.open(fileobj=io.BytesIO(bundles[name]), mode="r:gz") as archive:
                helper = hashlib.sha256(archive.extractfile("happy-native").read()).hexdigest()
            rows.append(dict(arch=arch, bundle=name, bundleSHA256=m["sha"](self.desktop/name), helperSHA256=helper))
        self.helper_review = dict(format="happy-native-review-v1", approved=False,
                                  sourceCommit=source["sourceCommit"], sourceTree=source["sourceTree"], artifacts=rows)
        for platform, builds in m["nas_groups"](tag,22).items():
            if platform == "fnos":
                continue
            rows = []
            for arch,name in builds.items():
                if platform == "dsm":
                    doc = dict(format=spk.FORMAT, package="Happy", version="1.2.3-22", minimumDSM="7.0-40314",
                               dsmArch={"amd64":"x86_64","arm64":"armv8"}[arch], elfArch=arch,
                               revision=source["sourceCommit"], tree=source["sourceTree"], binarySHA256=products[arch])
                    content = self.stage["generated_content"](binaries[arch],doc,root)
                    doc["files"] = {k:spk.pinned(raw) for k, (_,raw) in content.items()}
                    reviews[arch] = dict(proposal=doc, sha256=spk.pinned(self.stage["encode"](doc)))
                    with (self.nas/name).open("xb") as stream:
                        spk.write_envelope(stream, content)
                else:
                    (self.nas/name).write_bytes(name.encode())
                rows.append(dict(platform=platform, architecture=arch, path="/prior/"+name,
                                 sha256=m["sha"](self.nas/name)))
            row = dict(source=source["sourceCommit"], tree=source["sourceTree"],
                       binaries={k:products[k] for k in builds}, artifacts=rows)
            receipt = platform+"-pair.json"
            m["write"](self.nas/receipt, row)

        members = m["record"](self.nas/"Happy.lock.json")["members"]
        proposal = dict(archive=fnos["nativeArchiveSHA256"], small=members["ICON.PNG"]["sha256"],
                        large=members["ICON_256.PNG"]["sha256"])
        m["write"](self.nas/"nas-status.json", dict(dsmBuild=22, format="happy-nas-release-v1",
                 version=tag, source=source["sourceCommit"], tree=source["sourceTree"], binaries=products,
                 qnapFreshOnly=True, signed=False, state="ready", blocked={}, reviews=dict(dsm=reviews, fnos=proposal),
                 artifacts={p.name:m["sha"](p) for p in self.nas.iterdir()}))

    def gather(self, publish=True, **options):
        options.setdefault("linux_handoff", self.helper_review)
        return m["gather"](self.identity, self.desktop, self.router, self.nas, self.out, publish, **options)

    def test_formal_dsm_readback_declaration_must_match_both_packaged_tool_sets(self):
        status = m["record"](self.nas/"nas-status.json")
        profile = "staged-media-v2-read-only"
        status["dsmReadback"] = profile
        (self.nas/"nas-status.json").write_text(json.dumps(status, sort_keys=True))
        with self.assertRaisesRegex(ValueError, "DSM"):
            self.gather()
        self.assertFalse(self.out.exists())

        spk = self.stage["SPK"]
        pair = m["record"](self.nas/"dsm-pair.json")

        def prepare_profile(*, altered=False):
            for item in pair["artifacts"]:
                arch, path = item["architecture"], self.nas/Path(item["path"]).name
                original = spk.read_pinned_archive(path, m["sha"](path), generated=True)
                with tarfile.open(fileobj=io.BytesIO(original["package.tgz"][1]), mode="r:gz") as archive:
                    binary = archive.extractfile("bin/happy").read()
                doc = status["reviews"]["dsm"][arch]["proposal"].copy()
                original_read = spk.regular_at

                def read(directory, name, *args, **kwargs):
                    data = original_read(directory, name, *args, **kwargs)
                    if altered and arch == "arm64" and Path(directory).name == "restore-cold-volume.py":
                        return data + b"\n# owned alternate tool\n"
                    return data

                with patch.object(spk, "regular_at", side_effect=read):
                    content = self.stage["generated_content"](binary, doc, self.nas.parent,
                                                               stage_readback=True)
                doc["files"] = {k:spk.pinned(body) for k, (_,body) in content.items()}
                status["reviews"]["dsm"][arch] = dict(proposal=doc,
                    sha256=spk.pinned(self.stage["encode"](doc)))
                with path.open("wb") as stream:
                    spk.write_envelope(stream, content)
                status["artifacts"][path.name] = item["sha256"] = m["sha"](path)
            (self.nas/"dsm-pair.json").write_text(json.dumps(pair, sort_keys=True))
            status["artifacts"]["dsm-pair.json"] = m["sha"](self.nas/"dsm-pair.json")
            (self.nas/"nas-status.json").write_text(json.dumps(status, sort_keys=True))

        prepare_profile(altered=True)
        with self.assertRaisesRegex(ValueError, "DSM"):
            self.gather()
        self.assertFalse(self.out.exists())

        prepare_profile()
        for value in (None, "another-profile"):
            with self.subTest(profile=value):
                if value is None:
                    del status["dsmReadback"]
                else:
                    status["dsmReadback"] = value
                (self.nas/"nas-status.json").write_text(json.dumps(status, sort_keys=True))
                with self.assertRaisesRegex(ValueError, "DSM"):
                    self.gather()
                self.assertFalse(self.out.exists())

        status["dsmReadback"] = profile
        (self.nas/"nas-status.json").write_text(json.dumps(status, sort_keys=True))
        pin = self.gather()
        files = m["sealed"](self.identity, self.out, pin)
        self.assertEqual(files["dsm-pair.json"], status["artifacts"]["dsm-pair.json"])
        manifest = m["record"](self.out/"release.json")
        self.assertEqual(manifest["dsmReadback"], dict(profile=profile, members={
            name:spk.pinned(body) for name, _, body in self.stage["readback_members"]()}))
        for name in pair["artifacts"]:
            target = {"amd64":"x86_64", "arm64":"armv8"}[name["architecture"]]
            result = subprocess.run([sys.executable, "-IBS", str(Path(__file__).resolve().parents[1]/"packaging/native/synology/verify-release-spk.py"),
                "--release-directory", str(self.out), "--release-tag", self.identity["version"],
                "--release-seal-sha256", pin, "--dsm-arch", target], capture_output=True, text=True, timeout=12)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["dsmReadback"], profile)

        manifest["dsmReadback"]["profile"] = "not-supported"
        (self.out/"release.json").write_text(json.dumps(manifest, sort_keys=True))
        checksum = self.out/"SHA256SUMS.release"
        checksum.write_text(m["checksums"](self.out, set(files)-{"SHA256SUMS.release"}))
        with self.assertRaisesRegex(ValueError, "sealed DSM readback"):
            m["sealed"](self.identity, self.out, m["sha"](checksum))

    def test_download_manifest_keeps_both_verified_helpers_unapproved(self):
        pin = self.gather()
        files = m["sealed"](self.identity, self.out, pin)
        doc = m["record"](self.out/"release.json")
        self.assertNotIn("dsmReadback", doc)
        self.assertEqual(doc["linuxInstallerHelpers"], self.helper_review)
        self.assertIs(doc["linuxInstallerHelpers"]["approved"], False)
        for row in doc["linuxInstallerHelpers"]["artifacts"]:
            self.assertEqual(row["bundleSHA256"], files[row["bundle"]])
        self.assertNotIn("happy-linux-helper-review.json", files)
        self.assertIn(m["sha"](self.out/"release.json") + "  release.json\n",
                      (self.out/"SHA256SUMS.release").read_text())

    def test_unconfirmed_or_cross_arch_helper_cannot_seal_formal_downloads(self):
        for fault in ("missing", "approved", "tree", "duplicate", "mismatched_archive", "helper_swapped"):
            with self.subTest(fault=fault):
                value = json.loads(json.dumps(self.helper_review))
                rows = value["artifacts"]
                if fault == "missing":
                    value = None
                elif fault == "approved":
                    value["approved"] = True
                elif fault == "tree":
                    value["sourceTree"] = "0"*40
                elif fault == "duplicate":
                    rows[1] = rows[0]
                elif fault == "mismatched_archive":
                    rows[0]["bundleSHA256"] = rows[1]["bundleSHA256"]
                else:
                    rows[0]["helperSHA256"], rows[1]["helperSHA256"] = rows[1]["helperSHA256"], rows[0]["helperSHA256"]
                with self.assertRaisesRegex(ValueError, "helper|archive"):
                    self.gather(linux_handoff=value)
                self.assertFalse(self.out.exists())

    def test_rehashed_linux_metadata_cannot_name_another_source_or_product(self):
        # All detached evidence agrees. The embedded native archive is the
        # only witness that disagrees, and no output may be sealed.
        base = m["record"](self.desktop/"desktop.json")
        opened = m["record"](self.router/"openwrt.json")
        mutations = ("sourceTree", "products")
        for field in mutations:
            with self.subTest(field=field):
                b, o, review = (json.loads(json.dumps(x)) for x in (base, opened, self.helper_review))
                identity = dict(self.identity)
                if field == "sourceTree":
                    identity[field] = b[field] = o[field] = review[field] = "d"*40
                else:
                    b[field]["arm64"] = o[field]["arm64"] = "d"*64
                (self.desktop/"desktop.json").write_text(json.dumps(b))
                (self.router/"openwrt.json").write_text(json.dumps(o))
                with self.assertRaisesRegex(ValueError, "release source differs|release product differs"):
                    m["gather"](identity, self.desktop, self.router, self.nas, self.out,
                                True, linux_handoff=review)
                self.assertFalse(self.out.exists())

    def test_opt_in_is_bound_to_one_version_and_commit(self):
        select = m["stcp_plan"]
        key = self.tag + "@" + self.identity["sourceCommit"]
        self.assertEqual(select(self.identity,""),"off")
        self.assertEqual(select(self.identity,key),"on")
        self.assertEqual(select(self.identity,key.replace("1.2.3","2.0.0")),"off")
        for bad in ("true","*",key+" ",key[:-1]+"2",key.upper()):
            with self.assertRaises(ValueError):
                select(self.identity,bad)

    def pair_fixture(self):
        module = runpy.run_path(str(Path(__file__).with_name("test-linux-stcp-companion.py")))
        fixture = module["Companion"]()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.common.update(sourceCommit=self.identity["sourceCommit"])
        fixture.cohort.update(fixture.common, webSHA256="5"*64)
        fixture.receipt.update(fixture.common, webDistSHA256="5"*64,
                               cohortSHA256=module["save"](fixture.service/"cohort.json",fixture.cohort))
        for arch,pin in self.products.items():
            fixture.receipt["products"][arch]["sha256"] = pin
        for arch in m["ARCHES"]:
            native = f"happy-native-{self.tag}-linux-{arch}.tar.gz"
            fixture.receipt["archives"][native] = m["sha"](self.desktop/native)
        fixture.pin = module["save"](fixture.pair/"pairing.json",fixture.receipt)
        return fixture

    def companions(self):
        fixture = self.pair_fixture()
        folder = self.out.parent/"stcp"
        folder.mkdir()
        pins = [fixture.pin,m["sha"](self.desktop/"desktop.json")]
        for arch in m["ARCHES"]:
            path = fixture.call("export",arch,src=self.identity["sourceCommit"])
            pins.append(m["sha"](path))
            path.rename(folder/path.name)
        return folder,":".join(pins)

    def test_producer_export_and_collect(self):
        fixture = self.pair_fixture()
        build = runpy.run_path(str(Path(__file__).with_name("release-stcp.py")))
        root = self.out.parent
        packages = root/"bin/packages"
        shutil.copytree(self.desktop,packages)
        original = subprocess.run
        commands = []

        def execute(argv,**kwargs):
            if argv[2].endswith("/build-linux-stcp-pair.py"):
                self.assertEqual(argv[argv.index("--reuse-desktop-sha256")+1],m["sha"](self.desktop/"desktop.json"))
                shutil.copytree(fixture.pair,Path(argv[argv.index("--output")+1]))
                return
            commands.append(argv[argv.index("--arch")+1])
            return original(argv,capture_output=True,**kwargs)

        def download(work):
            self.assertEqual(os.environ["GOPROXY"],"https://proxy.golang.org")
            self.assertEqual(os.environ["GOSUMDB"],"sum.golang.org")
            self.assertFalse(Path(os.environ["GOMODCACHE"]).exists())
            return work/"example.zip"

        deps = []
        with patch.dict(build["produce"].__globals__,ROOT=root,download=download,
                        dependencies=lambda _dir,role,_target,arch:deps.append((role,arch))), \
             patch.dict(build["pair"],stage=lambda path,work:(work,work)), \
             patch.dict(build["release"],source=lambda tag:self.identity), \
             patch.dict(os.environ),patch("subprocess.run",execute),patch("subprocess.check_output",return_value=b"go1.27.5"):
            pins = build["produce"](self.tag,root)
        self.assertEqual(deps,[(role,a) for a in m["ARCHES"] for role in ("helper","owner")])
        self.assertEqual(commands,list(m["ARCHES"]))
        seal = self.gather(True,
                           stcp=(root/"HappySTCP",pins))
        self.assertEqual(len(m["sealed"](self.identity,self.out,seal,stcp=True)),27)

    def test_stcp_dependencies_require_original_locks(self):
        build = runpy.run_path(str(Path(__file__).with_name("release-stcp.py")))
        module = build["pair"]
        folder = self.out.parent
        archive = folder/"module.zip"
        archive.write_bytes(b"not FRP")
        row = dict(Path=module["MODULE"],Version=module["VERSION"],Zip=str(archive))
        with patch("subprocess.check_output",return_value=json.dumps(row).encode()):
            with self.assertRaisesRegex(ValueError,"FRP module"):
                build["download"](folder)
        for name in ("go.sum","go.mod"):
            (folder/name).write_bytes(b"module v1 h1:test\n")
        for dep,reason in (("golang.org/x/crypto/openpgp/packet","OpenPGP"),
                           ("import module v1 h1:test","helper graph")):
            with patch("subprocess.check_output",return_value=dep):
                with self.assertRaisesRegex(ValueError,reason):
                    build["dependencies"](folder,"helper","./cmd/happy-frp-managed-helper","amd64")

    def test_stcp_both_or_neither(self):
        folder,pins = self.companions()
        def gather(p=pins):
            return self.gather(True,stcp=(folder,p))
        for i in (0,65,130,195):
            with self.assertRaises(ValueError):
                gather(pins[:i]+("0" if pins[i]!="0" else "1")+pins[i+1:])
        archive = next(folder.glob("*arm64.tar"))
        saved = archive.rename(self.out.parent/"saved")
        with self.assertRaises(ValueError):
            gather()
        archive.write_bytes(next(folder.glob("*amd64.tar")).read_bytes())
        with self.assertRaises(ValueError):
            gather(pins.rsplit(":",1)[0]+":"+m["sha"](archive))
        saved.replace(archive)
        seal = gather()
        self.assertEqual(len(m["sealed"](self.identity,self.out,seal,stcp=True)),27)
        note = m["record"](self.out/"release.json")["stcp"]
        self.assertEqual(note,dict(signed=False,pairingSHA256=pins[:64]))
        with self.assertRaises(ValueError):
            m["sealed"](self.identity,self.out,seal)
        (self.out/archive.name).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            m["sealed"](self.identity,self.out,seal,stcp=True)

    def test_inventory_requires_one_frontend(self):
        packages = self.out
        evidence = packages/"native-evidence"/("happy-"+self.tag)
        evidence.mkdir(parents=True)
        for path in self.desktop.iterdir():
            if path.name != "desktop.json":
                (packages/path.name).write_bytes(path.read_bytes())
        for index, arch in enumerate(("amd64","arm64")):
            elf = packages/f"happy-{self.tag}-linux-{arch}/happy"
            elf.parent.mkdir()
            elf.write_bytes(arch.encode())
            path = evidence/f"{arch}-product.json"
            m["write"](path, dict(**self.identity, format="happy-native-build-verification-v2", kind="product",
                                  webDistSHA256=str(index+1)*64, sha256=m["sha"](elf)))
        with self.assertRaises(ValueError):
            m["inventory"](self.identity, packages)
        self.assertFalse((packages/"desktop.json").exists())
        path.write_text(json.dumps(dict(m["record"](path),webDistSHA256="1"*64)))
        m["inventory"](self.identity, packages)
        self.assertEqual(m["record"](packages/"desktop.json")["webDistSHA256"],"1"*64)

    def test_invalid_version(self):
        for tag in ("v0.0.0","main","v1.02.3","v1.2.3\n","v1.2.3-rc1","v1111.2222.3333"):
            with self.assertRaises(ValueError):
                m["numeric"](tag)

    def test_collection_checks_the_downloadable_desktop_manifest_itself(self):
        sums = self.desktop/"SHA256SUMS"
        original = sums.read_bytes()
        receipt = self.desktop/"desktop.json"
        approved = m["record"](receipt)
        for i, invalid in enumerate((b"forged\n", original.splitlines(keepends=True)[0],
                                     original.replace(b"  happy-", b"  happy-v9.0.0-", 1),
                                     b"0"*64 + original[64:])):
            with self.subTest(case=i):
                self.out = self.out.parent/f"invalid-sums-{i}"
                sums.write_bytes(invalid)
                approved["files"]["SHA256SUMS"] = m["sha"](sums)
                receipt.write_text(json.dumps(approved))
                with self.assertRaisesRegex(ValueError, "Desktop archive checksums differ"):
                    self.gather()
                self.assertFalse(self.out.exists())

    def test_seal_rechecks_desktop_manifest_against_actual_archives(self):
        seal = self.gather()
        self.assertIn("SHA256SUMS", m["sealed"](self.identity, self.out, seal))
        sums = self.out/"SHA256SUMS"
        original = sums.read_bytes()
        rows = original.splitlines(keepends=True)
        linux_arm = next(row for row in rows if b"-linux-arm64." in row)
        linux_x86 = next(row for row in rows if b"-linux-amd64." in row)
        manifest = self.out/"release.json"
        record = m["record"](manifest)
        for stale in (original.replace(linux_arm, b"", 1),
                      original.replace(linux_arm, linux_x86[:64]+linux_arm[64:], 1),
                      original.replace(linux_arm, linux_arm.replace(b"v1.2.3", b"v1.2.4"), 1)):
            with self.subTest(stale=stale[:80]):
                sums.write_bytes(stale)
                record["files"]["SHA256SUMS"] = m["sha"](sums)
                manifest.write_text(json.dumps(record))
                envelope = self.out/"SHA256SUMS.release"
                envelope.write_text(m["checksums"](self.out, set(record["files"]) | {"release.json"}))
                with self.assertRaisesRegex(ValueError, "Desktop archive checksums differ"):
                    m["sealed"](self.identity, self.out, m["sha"](envelope))

    def test_all_downloads(self):
        seal = self.gather()
        files = m["sealed"](self.identity, self.out, seal)
        self.assertEqual(len(files),25)
        self.assertNotIn("nas-status.json",files)
        manifest = m["record"](self.out/"release.json")
        self.assertIs(manifest["nasSigned"], False)
        self.assertIs(manifest["qnapFreshOnly"], True)
        self.assertIn("Happy-1.2.3-22-armv8.spk",files)
        self.assertNotIn("desktop.json",files)
        (self.out/"Happy_1.2.3_arm_64.qpkg").write_bytes(b"replacement")
        with self.assertRaises(ValueError):
            m["sealed"](self.identity,self.out,seal)

    def test_core_scope_never_seals_nas_or_macos(self):
        with patch.dict(ops, core_release=lambda tag: tag == self.tag):
            with self.assertRaisesRegex(ValueError, "Unexpected NAS input"):
                self.gather()
            shutil.rmtree(self.nas)
            seal = self.gather()
            files = m["sealed"](self.identity, self.out, seal)
            self.assertIn(f"happy-native-{self.tag}-linux-amd64.tar.gz", files)
            self.assertIn(f"happy-native-{self.tag}-linux-arm64.tar.gz", files)
            self.assertTrue(m["router_names"](self.tag, signed=True) <= set(files))
            self.assertFalse(any("-darwin-" in n or n.endswith((".spk", ".fpk", ".qpkg")) for n in files))
            self.assertNotIn("darwin", (self.out/"SHA256SUMS").read_text())
            self.assertNotIn("macOS portable", m["native_downloads"](self.tag, files))
            self.assertEqual(m["record"](self.out/"release.json")["releaseScope"], "linux-openwrt-docker")
            (self.out/f"happy-{self.tag}-darwin-amd64.tar.gz").write_bytes(b"unapproved")
            with self.assertRaises(ValueError):
                m["sealed"](self.identity, self.out, seal)

    def test_core_fresh_linux_pair_replaces_only_systemd_files_and_seals_new_digests(self):
        restart = self.desktop.parent / "linux-restart"
        restart.mkdir()
        previous = {n: m["sha"](self.desktop / n) for n in m["scoped_linux_names"](self.tag)}
        downstream = self.helper_review.copy()
        downstream["artifacts"] = rows = []
        replacements = {}
        for row in self.helper_review["artifacts"]:
            name = row["bundle"]
            (restart / name).write_bytes(b"reviewed fresh bundle " + name.encode())
            replacements[name] = m["sha"](restart / name)
            rows.append(dict(row, bundleSHA256=replacements[name]))
        compare = Mock(return_value=(replacements, downstream))
        with patch.dict(ops, core_release=lambda tag: tag == self.tag), \
                patch("runpy.run_path", wraps=runpy.run_path) as modules:
            loader = modules._mock_wraps
            modules.side_effect = lambda path: (dict(check_plain_restart_pair=compare)
                     if Path(path).name == "review-linux-https-pair.py" else loader(path))
            shutil.rmtree(self.nas)
            seal = self.gather(restart=restart)
            files = m["sealed"](self.identity, self.out, seal)
            self.assertEqual(compare.call_count, 1)
            self.assertTrue(all(files[name] == sha for name, sha in (previous | replacements).items()
                                if name in m["scoped_linux_names"](self.tag)))
            self.assertEqual({n: m["sha"](self.desktop / n) for n in previous}, previous)
            doc = m["record"](self.out / "release.json")
            self.assertEqual(doc["linuxInstallerHelpers"], downstream)
            self.assertEqual(doc["linuxSystemd"], "fresh-install-and-same-release-restart")
            self.assertIn("fresh installation", m["native_downloads"](self.tag, files))

    def test_dsm_rechecks_after_transport(self):
        # Even a self-consistent outer receipt cannot authorize a different
        # target, payload, or a package absent from the original review.
        receipt = self.nas/"dsm-pair.json"
        status = self.nas/"nas-status.json"
        spk = self.stage["SPK"]
        for arch, case in (("amd64","stub"), ("arm64","padding"), ("amd64","target"),
                           ("arm64","product"), ("amd64","hook"), ("arm64","proposal")):
            with self.subTest(case=case):
                name = m["nas_groups"](self.tag,22)["dsm"][arch]
                path = self.nas/name
                summary, pair = m["record"](status), m["record"](receipt)
                record = summary["reviews"]["dsm"][arch]
                original = {p:p.read_bytes() for p in (receipt, status, path)}
                try:
                    content = spk.read_pinned_archive(path, m["sha"](path), generated=True)
                    if case == "stub":
                        path.write_bytes(name.encode())
                    elif case == "padding":
                        path.write_bytes(original[path]+bytes(512))
                    elif case == "proposal":
                        record["sha256"] = "0"*64
                    else:
                        if case == "target":
                            content["INFO"] = (0o644, content["INFO"][1].replace(b"1.2.3-22", b"1.2.3-21"))
                        elif case == "product":
                            other = self.nas/m["nas_groups"](self.tag,22)["dsm"]["amd64"]
                            content["package.tgz"] = spk.read_pinned_archive(other, m["sha"](other))["package.tgz"]
                        else:
                            content["scripts/postinst"] = (0o755, b"#!/bin/sh\nexit 0\n")
                        with path.open("wb") as stream:
                            spk.write_envelope(stream, content)
                        if case != "hook":
                            doc = record["proposal"]
                            doc["files"] = {k:spk.pinned(raw) for k, (_,raw) in content.items()}
                            record["sha256"] = spk.pinned(self.stage["encode"](doc))
                    row, = (x for x in pair["artifacts"] if x["architecture"] == arch)
                    row["sha256"] = m["sha"](path)
                    receipt.write_text(json.dumps(pair))
                    summary["artifacts"].update({p.name:m["sha"](p) for p in (receipt,path)})
                    status.write_text(json.dumps(summary))
                    self.out = self.out.parent/("rejected-"+case)
                    with self.assertRaisesRegex(ValueError, "DSM"):
                        self.gather()
                    self.assertFalse(self.out.exists())
                finally:
                    for p, data in original.items():
                        p.write_bytes(data)

    def test_dsm_requires_the_current_maintenance_tools_after_transport(self):
        # Rehash the altered inner tar, SPK and approval. The current source
        # still independently determines which maintenance tools may ship.
        import gzip
        import io
        import tarfile

        spk = self.stage["SPK"]
        status = m["record"](self.nas/"nas-status.json")
        helper = "share/happy/maintenance/configure-launch.py"
        backup = "share/happy/maintenance/backup-pair.py"
        for arch in ("amd64", "arm64"):
            name = m["nas_groups"](self.tag,22)["dsm"][arch]
            path = self.nas/name
            original = path.read_bytes()
            approved = status["reviews"]["dsm"][arch]
            m["check_dsm"](path, m["sha"](path), self.identity, arch, self.products[arch], status)
            for fault in ("missing", "missing_backup", "bytes", "mode", "owner"):
                with self.subTest(arch=arch, fault=fault):
                    try:
                        files = spk.read_pinned_archive(path, m["sha"](path), generated=True)
                        inner = io.BytesIO()
                        with tarfile.open(fileobj=io.BytesIO(files["package.tgz"][1]), mode="r:gz") as src, \
                             tarfile.open(fileobj=inner, mode="w", format=tarfile.USTAR_FORMAT) as out:
                            for member in src:
                                payload = src.extractfile(member).read() if member.isreg() else None
                                if fault == "missing_backup" and member.name == backup:
                                    continue
                                if member.name == helper:
                                    if fault == "missing":
                                        continue
                                    if fault == "bytes":
                                        payload += b"\n"
                                        member.size = len(payload)
                                    elif fault == "mode":
                                        member.mode = 0o755
                                    elif fault == "owner":
                                        member.uid = 1234
                                out.addfile(member, io.BytesIO(payload) if payload is not None else None)
                        files["package.tgz"] = (0o644, gzip.compress(inner.getvalue(), mtime=0))
                        doc = dict(approved["proposal"], files={k:spk.pinned(raw) for k, (_,raw) in files.items()})
                        _, lifecycle = spk.predecessor_lifecycle(files, doc)
                        spk.validate_payload(files["package.tgz"][1], doc, generated_lifecycle=lifecycle)
                        status["reviews"]["dsm"][arch] = dict(proposal=doc, sha256=spk.pinned(self.stage["encode"](doc)))
                        with path.open("wb") as output:
                            spk.write_envelope(output, files)
                        with self.assertRaisesRegex(ValueError, "Unverified DSM handoff"):
                            m["check_dsm"](path, m["sha"](path), self.identity, arch, self.products[arch], status)
                    finally:
                        path.write_bytes(original)
                        status["reviews"]["dsm"][arch] = approved

    def ordinary_router_preview(self):
        path = self.router/"openwrt.json"
        router = m["record"](path)
        for name in m["OPENWRT_PUBLIC"]:
            router["files"].pop(name)
            (self.router/name).unlink()
        path.write_text(json.dumps(dict(router, signed=False)))

    def test_dry_run_requires_dsm_proposals_only_when_packaged(self):
        self.ordinary_router_preview()
        status = self.nas/"nas-status.json"
        summary = m["record"](status)
        status.write_text(json.dumps(dict(summary, reviews={})))
        with self.assertRaisesRegex(ValueError, "DSM"):
            self.gather(False)
        self.assertFalse(self.out.exists())
        status.write_text(json.dumps(dict(summary, state="preview")))
        self.gather(False)
        self.assertIn("Happy-1.2.3-22-x86_64.spk", m["record"](self.out/"release.json")["files"])

    def test_fnos_matches_the_actual_native_distribution_and_proposed_icons(self):
        # The same FPK and ELF must not be relabelled for a different native
        # distribution even when all receipt, lock and archive labels agree.
        from types import SimpleNamespace
        fixture = runpy.run_path(str(Path(__file__).resolve().parents[1]/
                                     "packaging/native/fnos/tests/test_stage_project.py"))
        package = fixture["Project"].package
        bundle = self.desktop/f"happy-native-{self.tag}-linux-amd64.tar.gz"
        fp, lp = self.nas/"fnos.json", self.nas/"Happy.lock.json"
        lock, receipt = m["record"](lp), m["record"](fp)
        elf = fixture["elf_fixture"]("good", "x86_64")
        binary = self.products["amd64"]
        self.assertEqual(hashlib.sha256(elf).hexdigest(), binary)
        for case in ("matched", "core.cdx.json", "licenses/Vue-MIT.txt", "small", "large"):
            with self.subTest(case=case):
                files = fixture["DISTRIBUTION"].copy()
                if case in files:
                    files[case] += b" "
                with patch.dict(package.__globals__, DISTRIBUTION=files):
                    package(SimpleNamespace(args=[bundle, None], elf=elf),
                            profile=dict(sourceTree=self.identity["sourceTree"]))
                pin = m["sha"](bundle)
                lock["archiveSHA256"] = receipt["nativeArchiveSHA256"] = pin
                lp.write_text(json.dumps(lock))
                receipt["lockSHA256"] = m["sha"](lp)
                fp.write_text(json.dumps(receipt))
                proposal = dict(archive=pin, small=lock["members"]["ICON.PNG"]["sha256"],
                                large=lock["members"]["ICON_256.PNG"]["sha256"])
                if case in ("small","large"):
                    proposal[case] = "0"*64
                args = (self.nas, next(self.nas.glob("*.fpk")).name, self.identity, binary, pin, bundle, proposal)
                if case == "matched":
                    self.assertEqual(m["check_fnos"](*args)["fnos.json"], m["sha"](fp))
                else:
                    with self.assertRaisesRegex(ValueError, "fnOS"):
                        m["check_fnos"](*args)

    def test_fnos_rechecks_after_transport(self):
        # Keep the outer inventory and receipt hashes consistent, as when
        # repacking or pairing a different kit in a producer job.
        path = self.nas/"fnos.json"
        lock = self.nas/"Happy.lock.json"
        package = next(self.nas.glob("*.fpk"))
        status = self.nas/"nas-status.json"
        saved = {p:p.read_bytes() for p in (path, lock, package, status)}
        for case in ("tool", "lock", "package"):
            with self.subTest(case=case):
                self.out = self.out.parent/("out-"+case)
                for p, original in saved.items():
                    p.write_bytes(original)
                row = m["record"](path)
                if case == "tool":
                    row["fnpackSHA256"] = "f"*64
                elif case == "lock":
                    lock.write_text(json.dumps(dict(m["record"](lock), version="1.2.4")))
                    row["lockSHA256"] = m["sha"](lock)
                else:
                    package.write_bytes(b"not an FPK")
                    row["artifacts"][0]["sha256"] = m["sha"](package)
                path.write_text(json.dumps(row))
                summary = m["record"](status)
                summary["artifacts"].update({p.name:m["sha"](p) for p in (path, lock, package)})
                status.write_text(json.dumps(summary))
                with self.assertRaisesRegex(ValueError, "fnOS"):
                    self.gather()
                self.assertFalse(self.out.exists())

    def test_dry_only(self):
        for file in self.nas.iterdir():
            if file.name != "nas-status.json":
                file.unlink()
        with self.assertRaises(ValueError):
            self.gather()
        self.ordinary_router_preview()
        status = self.nas/"nas-status.json"
        status.write_text(json.dumps(dict(m["record"](status), artifacts={}, state="blocked")))
        seal = self.gather(False)
        manifest = m["record"](self.out/"release.json")
        self.assertIs(manifest["qnapFreshOnly"], True)
        self.assertFalse(m["nas_names"](self.tag,22).intersection(manifest["files"]))
        with self.assertRaises(ValueError):
            m["nas_downloads"](self.tag,22,manifest["files"])
        with self.assertRaises(ValueError):
            m["sealed"](self.identity,self.out,seal)

    def test_invalid_inputs(self):
        for path in [self.router/"openwrt.json",self.nas/"fnos.json",self.nas/"dsm-pair.json",
                     self.desktop/"desktop.json",self.nas/"qnap-pair.json"]:
            data = path.read_bytes()
            path.write_bytes(data.replace(self.products["amd64"].encode(),b"7"*64))
            with self.assertRaises(ValueError):
                self.gather()
            path.write_bytes(data)
        for folder in (self.nas,self.desktop,self.router):
            extra = folder/"docker.tar"
            extra.write_bytes(b"not a release attachment")
            with self.assertRaises(ValueError):
                self.gather()
            extra.unlink()

    def test_altered_apk(self):
        next(self.router.glob("*.apk")).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.gather()

    def test_existing_or_manual_tag_refused(self):
        with patch.dict(os.environ, GITHUB_REPOSITORY="huluohu/Happy", GITHUB_EVENT_NAME="workflow_dispatch",
                        GITHUB_ACTOR="maintainer", NEW_RELEASE_TAG="true", GITHUB_REF="refs/tags/v1.2.3"), \
                patch.dict(ops, api=lambda key: self.fail(f"refused release must not call GitHub: {key}")):
            with self.assertRaises(ValueError):
                m["remote_guard"](self.identity)
            os.environ.update(GITHUB_EVENT_NAME="push", NEW_RELEASE_TAG="false")
            with self.assertRaises(ValueError):
                m["remote_guard"](self.identity)

    def test_annotated_tag_and_default_ancestry_without_rulesets(self):
        tag = self.tag
        commit = self.identity["sourceCommit"]
        with patch.dict(os.environ, GITHUB_REPOSITORY="huluohu/Happy", GITHUB_EVENT_NAME="push",
                        NEW_RELEASE_TAG="true", GITHUB_REF="refs/tags/"+tag, DEFAULT_BRANCH="main"):
            replies = {"branches/main":{"protected":True,"commit":{"sha":"d"*40}},
                       "compare/"+commit+"..."+"d"*40+"?per_page=1":{"status":"ahead"},
                       "git/ref/tags/"+tag:{"ref":"refs/tags/"+tag,"object":{"type":"tag","sha":"e"*40}},
                       "git/tags/"+"e"*40:{"object":{"type":"commit","sha":commit}}}
            with patch.dict(ops, api=lambda key:replies[key.removeprefix("repos/huluohu/Happy/")]):
                self.assertEqual(m["remote_guard"](self.identity),"repos/huluohu/Happy")
                replies["git/tags/"+"e"*40]["object"]["sha"] = "a"*40
                with self.assertRaises(ValueError):
                    m["remote_guard"](self.identity)
                replies["git/tags/"+"e"*40]["object"]["sha"] = commit
                replies["branches/main"]["protected"] = False
                self.assertEqual(m["remote_guard"](self.identity),"repos/huluohu/Happy")
                with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_ACTOR="github-actions[bot]"):
                    self.assertEqual(m["remote_guard"](self.identity),"repos/huluohu/Happy")
                with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_ACTOR="maintainer"):
                    with self.assertRaises(ValueError):
                        m["remote_guard"](self.identity)

    def test_draft_then_publish_retry_and_conflict(self):
        self.check_retry(False)

    def test_retry_pins_selected_artifacts_and_refuses_other_plan(self):
        self.check_retry(True)

    def test_https_only_release_retry(self):
        self.check_retry(False, True)

    def test_https_and_stcp_release_retry(self):
        self.check_retry(True, True)

    def https_receipt(self):
        # Collection and publication fixture only. Real signed readback and
        # synthetic ABI 1/2 tar comparisons run separately before this gate.
        tools = m["https_tools"]()
        pair = tools["pair"]
        folder = self.desktop.parent/"https"
        folder.mkdir()
        rows = {}
        for arch, name in pair["names"](self.tag).items():
            (folder/name).write_bytes(name.encode())
            rows[arch] = dict(name=name, archiveSHA256=m["sha"](folder/name),
                              manifestSHA256="4"*64, helperSHA256="6"*64, happySHA256=self.products[arch])
        doc = pair["receipt"](self.identity, m["sha"](self.desktop/"desktop.json"), "5"*64, rows)
        path = folder / pair["RECEIPT"]
        path.write_bytes(pair["build"].json_bytes(doc))
        raw = tools["statement"]("101", "202", "303", m["sha"](path), doc)
        return "202:303:"+hashlib.sha256(raw).hexdigest()

    def test_changed_https_policy_even_with_new_release_seal(self):
        with patch.dict(os.environ, GITHUB_REPOSITORY="huluohu/Happy", GITHUB_RUN_ID="101"):
            context = self.https_receipt()
            seal = self.gather(True,https=context)
            for changed in (None, context.replace("303:", "305:"), context[:-2]):
                with self.assertRaises(ValueError):
                    m["sealed"](self.identity,self.out,seal,https=changed)
            with patch.dict(os.environ,GITHUB_RUN_ID="102"), self.assertRaises(ValueError):
                m["sealed"](self.identity,self.out,seal,https=context)
            path = self.out/"release.json"
            doc = m["record"](path)
            for flag in ("signed", "freshOnly", "upgradeAuthorized", "rollbackAuthorized", "sameReleaseRestartOnly"):
                doc["httpsRestart"][flag] = not doc["httpsRestart"][flag]
                path.write_text(json.dumps(doc))
                sums = self.out/"SHA256SUMS.release"
                sums.write_text(m["checksums"](self.out,set(doc["files"])|{"release.json"}))
                with self.assertRaises(ValueError):
                    m["sealed"](self.identity,self.out,m["sha"](sums),https=context)
                doc["httpsRestart"][flag] = not doc["httpsRestart"][flag]

    @patch.dict(os.environ, GITHUB_REPOSITORY="huluohu/Happy", GITHUB_RUN_ID="101")
    def check_retry(self, selected, https=False):
        context = self.https_receipt() if https else None
        seal = self.gather(True,
                           stcp=self.companions() if selected else None, https=context)
        state, writes = {}, []
        def api(url, data=None, method=None, *, timeout=None):
            if data is not None:
                writes.append(method or "POST")
                if method is None:
                    state.update(id=77,assets=[])
                state.update(data)
            return state
        def upload(repo, number, path):
            state["assets"].append(dict(state="uploaded",name=path.name,digest="sha256:"+m["sha"](path),
                browser_download_url=f"https://github.com/huluohu/Happy/releases/download/{self.tag}/{path.name}"))
        def call(*args,**kwargs):
            return json.dumps([[state]] if state else []).encode()
        with patch("builtins.print"), patch("http.client.HTTPSConnection", hub_metadata()), \
             patch.dict(ops, api=api, upload=upload, remote_guard=lambda identity:"repos/owned/test",
                        require_source_ci=lambda *args: None), \
             patch.dict(os.environ,HAPPY_RELEASE_ENABLED="true", DEFAULT_BRANCH="main", HUB="owned/happy", OCI="sha256:"+"a"*64,
                        FEED="b"*64, PLANNED_FEED_COMMIT="e"*40, PREPARED_OCI_PRODUCTS=":".join(self.products[arch] for arch in m["ARCHES"])), patch("subprocess.check_output",call):
            args = self.identity,self.out,seal
            def publish(*extra):
                return m["publish_assets"](*args,*extra,stcp=selected,https=context)
            self.assertEqual(publish(),77)
            self.assertEqual("Unsigned, fresh installation" in state["body"], https)
            pair = m["https_tools"]()["pair"]
            for name in (*pair["names"](self.tag).values(), pair["RECEIPT"]):
                self.assertEqual(state["body"].count("]("+m["download_url"](self.tag,name)+")"), int(https))
            base = "https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/"+self.tag
            for name in (m["nas_names"](self.tag,22) | m["linux_names"](self.tag) | m["router_names"](self.tag, signed=True)
                         | {"release.json", "SHA256SUMS.release"}):
                url = f"https://github.com/huluohu/Happy/releases/download/{self.tag}/{name}"
                self.assertEqual(state["body"].count("]("+url+")"), 1, name)
            self.assertIn("All NAS packages are unsigned", state["body"])
            self.assertIn("docker pull docker.io/owned/happy@sha256:"+"a"*64, state["body"])
            for arch in ("x86_64", "aarch64_generic"):
                self.assertIn(base+"/25.12/"+arch+"/packages.adb", state["body"])
                self.assertIn("src/gz happy "+base+"/24.10/"+arch+"`", state["body"])
            immutable = "https://raw.githubusercontent.com/huluohu/Happy/"+"e"*40+"/"+self.tag
            for arch in ("x86_64", "aarch64_generic"):
                self.assertIn(immutable+"/25.12/"+arch+"/packages.adb", state["body"])
                self.assertIn("src/gz happy "+immutable+"/24.10/"+arch+"`", state["body"])
            self.assertNotIn("/stable/", state["body"])
            self.assertIn("b"*64,state["body"])
            self.assertFalse(any(a["name"].endswith(".oci.tar") for a in state["assets"]))
            with self.assertRaises(ValueError):
                publish(77)
            for change in (dict(HUB="other/happy"), dict(HUB="invalid\ntext"), dict(OCI="sha256:"+"c"*64),
                           dict(FEED="d"*64), dict(FEED="")):
                with patch.dict(os.environ, **change), self.assertRaises(ValueError):
                    publish()
            evidence = dict(PUBLISHED_REF_SHA256=hashlib.sha256(("docker.io/owned/happy@"+os.environ["OCI"]).encode()).hexdigest(),
                            PUBLISHED_OCI=os.environ["OCI"],
                            PUBLISHED_FEED=os.environ["FEED"], PUBLISHED_FEED_URL=base, PUBLISHED_FEED_COMMIT="e"*40,
                            PUBLISHED_OCI_PRODUCTS=":".join(self.products[arch] for arch in m["ARCHES"]))
            os.environ.update(evidence)
            for key in evidence:
                for bad in ("", evidence[key]+"x"):
                    with patch.dict(os.environ, **{key:bad}), self.assertRaises(ValueError):
                        publish(77)
            for key, value in (("id",78), ("name","other"), ("body",state["body"]+" ")):
                with patch.dict(state, **{key:value}), self.assertRaises(ValueError):
                    publish(77)
            for invalid in ("", "E"*40, "0"*40, "e"*40+"/tag", "f"*40):
                with patch.dict(os.environ, PLANNED_FEED_COMMIT=invalid), self.assertRaises(ValueError):
                    publish()
            self.assertEqual(writes,["POST"])
            self.assertEqual("unsigned, not enabled by default" in state["body"],selected)
            with self.assertRaises(ValueError):
                m["publish_assets"](*args,77,stcp=not selected,https=context)
            self.assertTrue(state["draft"])
            publish(77)
            self.assertFalse(state["draft"])
            publish()
            publish(77)
            if selected:
                item = next(a for a in state["assets"] if a["name"].endswith("-arm64.tar"))
            else:
                item = state["assets"][0]
            item["digest"] = "sha256:"+"9"*64
            with self.assertRaises(ValueError):
                publish()
            self.assertEqual(writes,["POST","PATCH"])


class DraftResume(unittest.TestCase):
    tag = "v1.2.3"
    identity = dict(sourceCommit="a" * 40, version=tag)
    release = "repos/owned/test/releases"
    route = release + "/77"

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.files = {}
        for name in ("Happy.tar.gz", "SHA256SUMS.release", "release.json"):
            path = self.folder / name
            path.write_text(name + "\n")
            self.files[name] = m["sha"](path)
        self.state = None
        self.events = []
        self.cut = None
        self.created_read = None
        self.remote_now = True
        self.ci_attempt = 2
        self.ci_conclusion = "success"
        self.ci_change_after_jobs = False
        self.ci_cut_after_upload = None
        self.guard_count = 0
        self.change_after_upload = None
        self.products = dict(amd64="a"*64, arm64="b"*64)
        self.env = dict(HAPPY_RELEASE_ENABLED="true", HUB="owned/happy", OCI="sha256:" + "1"*64,
                        FEED="2"*64, PLANNED_FEED_COMMIT="e"*40, GITHUB_RUN_ID="200",
                        PREPARED_OCI_PRODUCTS=":".join(self.products[arch] for arch in m["ARCHES"]),
                        DEFAULT_BRANCH="main")
        self.hub = hub_metadata()
        for operation in (
            patch("http.client.HTTPSConnection", self.hub),
            patch.dict(os.environ, self.env, clear=True),
            patch.dict(ops, api=self.api, remote_guard=self.guard,
                       sealed=lambda *a, **k: (self.files, 1, self.products), nas_downloads=lambda *a: "",
                       native_downloads=lambda *a: "",
                       upload=self.upload),
            patch("subprocess.check_output", self.releases),
            patch("builtins.print"),
        ):
            operation.start()
            self.addCleanup(operation.stop)

    def guard(self, identity, *, timeout=None):
        self.assertEqual(identity, self.identity)
        self.guard_count += 1
        if not self.remote_now and self.guard_count >= 2:
            raise ValueError("tag changed")
        return "repos/owned/test"

    def releases(self, args, **kwargs):
        self.assertEqual(args, ["gh", "api", "--paginate", "--slurp", self.release + "?per_page=100"])
        return json.dumps([[self.state]] if self.state else []).encode()

    def api(self, url, body=None, method=None, *, timeout=None):
        repo = self.release.removesuffix("/releases")
        if url.startswith(repo + "/actions/"):
            self.assertIsNone(body)
            self.assertIsNone(method)
            sha = self.identity["sourceCommit"]
            identity = {"full_name": repo.removeprefix("repos/")}
            if url == f"{repo}/actions/workflows/ci.yml/runs?event=push&branch=main&head_sha={sha}&per_page=2":
                row = dict(id=500, run_attempt=self.ci_attempt, path=".github/workflows/ci.yml",
                           event="push", head_sha=sha, head_branch="main", repository=identity,
                           head_repository=identity, status="completed", conclusion=self.ci_conclusion)
                return dict(total_count=1, workflow_runs=[row])
            self.assertEqual(url, f"{repo}/actions/runs/500/attempts/{self.ci_attempt}/jobs?per_page=100")
            check = dict(name="checks", run_id=500, run_attempt=self.ci_attempt, head_sha=sha,
                         head_branch="main", status="completed", conclusion=self.ci_conclusion)
            if self.ci_change_after_jobs:
                self.ci_attempt += 1
            return dict(total_count=1, jobs=[check])
        if url == self.release:
            self.assertIsNone(self.state)
            self.assertIsNone(method)
            self.events.append(("create", body["tag_name"]))
            self.state = dict(body, id=77, assets=[])
        else:
            self.assertEqual(url, self.route)
            if body is not None:
                self.assertEqual((method, body), ("PATCH", {"draft": False}))
                self.events.append(("publish", 77))
                self.state.update(body)
            elif self.created_read is not None:
                self.state.update(self.created_read)
                self.created_read = None
        # Separate API snapshots from subsequent remote mutations.
        return json.loads(json.dumps(self.state))

    def upload(self, repo, number, path):
        self.assertEqual((repo, number, path.parent), ("repos/owned/test", 77, self.folder))
        self.assertIs(self.state["draft"], True)
        self.assertNotIn(path.name, [x["name"] for x in self.state["assets"]])
        self.events.append(("send", path.name))
        if self.cut == (path.name, "before"):
            raise OSError("test transport cut before remote commit")
        self.state["assets"].append(dict(name=path.name, state="uploaded", digest="sha256:"+m["sha"](path),
                                         browser_download_url=m["download_url"](self.tag, path.name)))
        if self.ci_cut_after_upload == path.name:
            self.ci_attempt += 1
            self.ci_conclusion = "failure"
        if self.change_after_upload:
            self.state["body"] += self.change_after_upload
        if self.cut == (path.name, "after"):
            raise OSError("test transport cut after remote commit")

    def stage(self):
        return m["publish_assets"](self.identity, self.folder, "3"*64)

    def test_draft_gate_only_accepts_exact_public_hub_before_any_write(self):
        exact = {"namespace": "owned", "name": "happy", "is_private": False}
        cases = (
            (200, exact, True),
            (200, dict(exact, tags=[], storage_size=None), True),
            (200, dict(exact, tags=["v9.8.7"]), True),
            (200, dict(exact, is_private=True), False),
            (200, dict(exact, is_private=0), False),
            (200, dict(exact, namespace="other"), False),
            (200, dict(exact, name="other"), False),
            (200, {"namespace": "owned", "name": "happy"}, False),
            (200, dict(exact, full_description="x" * (256 * 1024)), False),
            (302, exact, False),
            (401, exact, False),
            (403, exact, False),
            (404, exact, False),
            (429, exact, False),
        )
        for status, response, allowed in cases:
            with self.subTest(status=status, response={k: v for k, v in response.items() if k != "full_description"}):
                self.state = None
                self.events.clear()
                self.hub.reset_mock()
                self.hub.return_value.getresponse.return_value.status = status
                self.hub.return_value.getresponse.return_value.read.side_effect = (
                    lambda size: json.dumps(response).encode()[:size]
                )
                if allowed:
                    self.assertEqual(self.stage(), 77)
                    self.assertEqual(self.events[0], ("create", self.tag))
                else:
                    with self.assertRaisesRegex(ValueError, "Cannot verify.*Docker Hub"):
                        self.stage()
                    self.assertIsNone(self.state)
                    self.assertEqual(self.events, [])
                self.hub.assert_called_once_with("hub.docker.com", timeout=10)
                self.hub.return_value.request.assert_called_once_with(
                    "GET", "/v2/namespaces/owned/repositories/happy",
                    headers={"Accept": "application/json", "User-Agent": "happy-release"},
                )

    def test_final_publish_does_not_call_the_draft_only_hub_gate(self):
        self.assertEqual(self.stage(), 77)
        self.hub.reset_mock()
        self.assertEqual(self.final(), 77)
        self.hub.assert_not_called()

    def test_ambiguous_hub_identity_never_writes_the_draft(self):
        fixtures = (
            b'{"namespace":"other","namespace":"owned","name":"happy","is_private":false}',
            b'{"namespace":"owned","name":"other","name":"happy","is_private":false}',
            b'{"namespace":"owned","name":"happy","is_private":true,"is_private":false}',
        )
        for raw in fixtures:
            with self.subTest(raw=raw):
                self.state = None
                self.events.clear()
                self.hub.return_value.getresponse.return_value.read.side_effect = None
                self.hub.return_value.getresponse.return_value.read.return_value = raw
                with self.assertRaisesRegex(ValueError, "Cannot verify.*Docker Hub"):
                    self.stage()
                self.assertIsNone(self.state)
                self.assertEqual(self.events, [])

    def test_unknown_hub_transport_or_json_never_writes_the_draft(self):
        for transport in (TimeoutError("fixture timeout"), None):
            with self.subTest(transport=transport):
                self.hub.return_value.getresponse.side_effect = transport
                self.hub.return_value.getresponse.return_value.read.side_effect = None
                self.hub.return_value.getresponse.return_value.read.return_value = b"not JSON"
                with self.assertRaisesRegex(ValueError, "Cannot verify.*Docker Hub"):
                    self.stage()
                self.assertIsNone(self.state)
                self.assertEqual(self.events, [])

    def cut_stage(self, cut):
        self.cut = cut
        with self.assertRaisesRegex(OSError, "test transport cut"):
            self.stage()
        self.cut = None

    def final(self):
        image = "docker.io/" + self.env["HUB"] + "@" + self.env["OCI"]
        with patch.dict(os.environ, PUBLISHED_REF_SHA256=hashlib.sha256(image.encode()).hexdigest(),
                        PUBLISHED_OCI=self.env["OCI"], PUBLISHED_FEED=self.env["FEED"], PUBLISHED_FEED_COMMIT="e"*40,
                        PUBLISHED_OCI_PRODUCTS=":".join(self.products[arch] for arch in m["ARCHES"]),
                        PUBLISHED_FEED_URL="https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/"+self.tag):
            return m["publish_assets"](self.identity, self.folder, "3"*64, 77)

    def test_final_release_cli_api_timeout_applies_only_when_requested(self):
        with patch("subprocess.check_output", return_value=b"{}") as gh:
            m["api"](self.route, {"draft":False}, "PATCH", timeout=45)
            gh.assert_called_once_with(["gh","api",self.route,"--method","PATCH","--input","-"],
                                       input=b'{"draft": false}', timeout=45)
            gh.reset_mock()
            m["api"](self.route, timeout=45)
            gh.assert_called_once_with(["gh","api",self.route], input=None, timeout=45)
            gh.reset_mock()
            m["api"](self.route)
            gh.assert_called_once_with(["gh","api",self.route], input=None)

    def test_timed_out_final_patch_only_recovers_exact_public_release(self):
        from subprocess import CalledProcessError, TimeoutExpired

        for fault in ("committed", "still-draft", "wrong-download", "wrong-digest", "missing-asset",
                      "wrong-id", "wrong-tag", "moved-tag", "read-stalled", "explicit-http-rejection"):
            with self.subTest(fault=fault):
                self.state = None
                self.events.clear()
                self.guard_count = 0
                self.remote_now = True
                self.assertEqual(self.stage(), 77)
                before = list(self.events)
                calls = []

                def api(url, body=None, method=None, *, timeout=None):
                    if url != self.route:
                        return self.api(url, body, method)
                    calls.append((method or "GET", timeout))
                    if body is not None:
                        if fault == "explicit-http-rejection":
                            raise CalledProcessError(1, ["gh", "api"])
                        if fault != "still-draft":
                            self.api(url, body, method)
                        raise TimeoutExpired(["gh", "api"], 45)
                    if len(calls) > 2:
                        if fault == "read-stalled":
                            raise TimeoutExpired(["gh", "api"], 45)
                        row = self.api(url)
                        if fault == "wrong-download":
                            row["assets"][0]["browser_download_url"] += ".unexpected"
                        elif fault == "wrong-digest":
                            row["assets"][0]["digest"] = "sha256:"+"0"*64
                        elif fault == "missing-asset":
                            row["assets"].pop()
                        elif fault == "wrong-id":
                            row["id"] += 1
                        elif fault == "wrong-tag":
                            row["tag_name"] = "v9.9.9"
                        elif fault == "moved-tag":
                            self.remote_now = False
                        return row
                    return self.api(url, body, method)

                with patch.dict(ops, api=api):
                    if fault == "committed":
                        self.assertEqual(self.final(), 77)
                    elif fault == "explicit-http-rejection":
                        with self.assertRaises(CalledProcessError):
                            self.final()
                    else:
                        with self.assertRaisesRegex(ValueError, "publication outcome unconfirmed"):
                            self.final()
                    self.assertEqual(calls[:2], [("GET", None), ("PATCH", 45)])
                    self.assertEqual(calls[2:], [] if fault == "explicit-http-rejection" else [("GET", 45)])
                    self.assertEqual(self.events, before if fault in ("still-draft", "explicit-http-rejection")
                                     else before + [("publish", 77)])
                    self.remote_now = True

    def test_latest_exact_ci_refusal_blocks_release_writes_and_asset_resume(self):
        self.ci_conclusion = "failure"
        with self.assertRaisesRegex(ValueError, "matching run has not passed"):
            self.stage()
        self.assertIsNone(self.state)
        self.assertEqual(self.events, [])

        self.ci_conclusion = "success"
        self.cut_stage(("Happy.tar.gz", "before"))
        self.ci_conclusion = "failure"
        before = list(self.events)
        with self.assertRaisesRegex(ValueError, "matching run has not passed"):
            self.stage()
        self.assertEqual(self.state["assets"], [])
        self.assertEqual(self.events, before)

        self.ci_conclusion = "success"
        self.assertEqual(self.stage(), 77)
        before = list(self.events)
        self.ci_change_after_jobs = True
        with self.assertRaisesRegex(ValueError, "matching attempt changed"):
            self.final()
        self.assertTrue(self.state["draft"])
        self.assertEqual(self.events, before)
        self.ci_change_after_jobs = False
        self.assertEqual(self.final(), 77)
        self.assertEqual(self.events, before + [("publish", 77)])

    def test_ci_rerun_after_first_accepted_asset_blocks_the_next_write(self):
        first, *later = sorted(self.files)
        self.ci_cut_after_upload = first
        with self.assertRaisesRegex(ValueError, "matching run has not passed"):
            self.stage()
        self.assertEqual(self.events, [("create", self.tag), ("send", first)])
        self.assertEqual([row["name"] for row in self.state["assets"]], [first])
        self.assertTrue(self.state["draft"])

        self.ci_cut_after_upload = None
        self.ci_conclusion = "success"
        self.assertEqual(self.stage(), 77)
        self.assertEqual(self.events, [("create", self.tag)] +
                         [("send", name) for name in (first, *later)])
        self.assertEqual([row["name"] for row in self.state["assets"]], [first, *later])

    def test_feed_commit_is_stamped_before_draft_and_cannot_reseal_on_retry(self):
        self.assertEqual(self.stage(),77)
        body = self.state["body"]
        base = "https://raw.githubusercontent.com/huluohu/Happy/"
        for arch in ("x86_64","aarch64_generic"):
            for ref in ("openwrt-feed",self.env["PLANNED_FEED_COMMIT"]):
                self.assertIn(f"{base}{ref}/{self.tag}/25.12/{arch}/packages.adb",body)
                self.assertIn(f"{base}{ref}/{self.tag}/24.10/{arch}`",body)
        count = len(self.events)
        with patch.dict(os.environ, PLANNED_FEED_COMMIT="f"*40), self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(len(self.events),count)
        self.assertEqual(self.final(),77)
        self.assertEqual(self.state["body"],body)
        self.assertEqual(self.final(),77)
        self.assertEqual(self.stage(),77)
        self.assertEqual(self.events[count:],[("publish",77)])

    def test_resume_only_missing_when_server_committed_but_receipt_lost(self):
        self.cut_stage(("SHA256SUMS.release", "after"))
        first = self.state["assets"][:]
        self.assertEqual([r["name"] for r in first], ["Happy.tar.gz", "SHA256SUMS.release"])
        self.assertIs(self.state["draft"], True)
        self.assertEqual(self.stage(), 77)
        self.assertEqual(self.state["assets"][:2], first)
        self.assertEqual(self.stage(), 77)
        self.assertEqual(self.events, [
            ("create", self.tag), ("send", "Happy.tar.gz"), ("send", "SHA256SUMS.release"), ("send", "release.json")
        ])
        self.assertIs(self.state["draft"], True)
        self.assertEqual(self.final(), 77)
        self.assertEqual(self.events[-1], ("publish", 77))
        self.assertEqual(self.final(), 77)
        self.assertEqual(self.events.count(("publish", 77)), 1)

    def test_mismatched_prepared_index_native_programs_never_create_or_publish_a_release(self):
        exact = self.env["PREPARED_OCI_PRODUCTS"]
        for invalid in ("", ":".join(reversed(exact.split(":"))), exact + ":"):
            with patch.dict(os.environ, PREPARED_OCI_PRODUCTS=invalid), self.assertRaises(ValueError):
                self.stage()
            self.assertEqual(self.events, [])
        self.assertEqual(self.stage(), 77)
        old = self.events[:]
        with patch.dict(os.environ, PREPARED_OCI_PRODUCTS="0" * 64 + ":" + exact.split(":")[1]):
            with self.assertRaises(ValueError):
                self.final()
        self.assertIs(self.state["draft"], True)
        self.assertEqual(self.events, old)

    def test_public_install_guides_use_the_same_sealed_version_and_source(self):
        self.assertEqual(self.stage(), 77)
        draft = self.state["body"]
        revision = self.identity["sourceCommit"]
        github = "https://github.com/huluohu/Happy"
        self.assertIn(f"[first-install guide]({github}/blob/{revision}/README.md#docker-快速启动)", draft)
        self.assertIn(f"[source archive for this build]({github}/archive/{revision}.tar.gz)", draft)
        self.assertIn(f"Use version `{self.tag}`", draft)
        self.assertIn(f"[portable and systemd installation]({github}/blob/{revision}/README.md#linux-原生快速启动)", draft)
        self.assertIn(f"[OpenWrt software source setup]({github}/blob/{revision}/packaging/native/openwrt-procd/README.md#为一台设备准备软件源)", draft)
        self.assertIn("Verify the operator keys independently before installing.", draft)
        self.assertIn("docker pull docker.io/"+self.env["HUB"]+"@"+self.env["OCI"], draft)
        self.assertNotIn("/blob/main/", draft)
        self.assertNotIn("/archive/refs/tags/", draft)
        self.assertEqual(self.final(), 77)
        self.assertEqual(self.state["body"], draft)
        self.assertIs(self.state["draft"], False)

    def test_invalid_docker_source_commit_prevents_staging_any_link(self):
        for revision in ("a"*39, "b"*40+"\n", "main", "refs/tags/"+self.tag, None):
            with self.subTest(revision=revision), patch.object(self, "identity", dict(self.identity, sourceCommit=revision)):
                with self.assertRaisesRegex(ValueError, "full release source commit"):
                    self.stage()
                self.assertEqual(self.events, [])

    def test_resume_missing_after_confirmed_draft_creation_and_no_first_asset(self):
        self.cut_stage(("Happy.tar.gz", "before"))
        self.assertEqual(self.state["assets"], [])
        self.assertEqual(self.stage(), 77)
        self.assertEqual([r["name"] for r in self.state["assets"]], sorted(self.files))
        self.assertEqual(self.events.count(("create", self.tag)), 1)

    def test_ambiguity_never_triggers_a_resume_or_promotes_partial_draft(self):
        self.cut_stage(("SHA256SUMS.release", "before"))
        self.assertEqual(len(self.state["assets"]), 1)
        saved = json.loads(json.dumps(self.state))
        trials = (
            dict(assets=[dict(saved["assets"][0], state="starter")]),
            dict(assets=[dict(saved["assets"][0], digest=None)]),
            dict(assets=[dict(saved["assets"][0], digest="sha256:"+"f"*64)]),
            dict(assets=[dict(saved["assets"][0], name="unexpected")]),
            dict(assets=saved["assets"] * 2),
            dict(name="wrong title"),
            dict(body="changed plan"),
            dict(prerelease=True),
            dict(draft=False),
            dict(id="77"),
        )
        for changes in trials:
            with self.subTest(changes=changes):
                self.state = dict(saved, **changes)
                before = list(self.events)
                with self.assertRaises(ValueError):
                    self.stage()
                self.assertEqual(self.events, before)
        self.state = saved
        with self.assertRaises(ValueError):
            self.final()
        self.assertIs(self.state["draft"], True)
        self.assertEqual(len(self.state["assets"]), 1)

    def test_ambiguous_or_changed_post_create_readback_sends_nothing(self):
        self.created_read = dict(body="changed before first upload")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(self.events, [("create", self.tag)])
        self.assertEqual(self.state["assets"], [])

    def test_tag_drift_after_first_read_stops_resume_before_upload(self):
        self.cut_stage(("SHA256SUMS.release", "before"))
        self.guard_count = 0
        self.remote_now = False
        before = list(self.events)
        with self.assertRaisesRegex(ValueError, "tag changed"):
            self.stage()
        self.assertEqual(self.events, before)

    def test_mutation_during_resume_stops_without_sending_other_entries(self):
        self.cut_stage(("SHA256SUMS.release", "before"))
        self.change_after_upload = "changed during upload"
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(self.events[-1], ("send", "SHA256SUMS.release"))
        self.assertNotIn(("send", "release.json"), self.events)
        self.assertIs(self.state["draft"], True)


if __name__ == "__main__":
    unittest.main()
