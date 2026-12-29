#!/usr/bin/env python3
"""Check automatic preview and publication boundaries without Actions."""
from itertools import product
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import patch


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"


def jobs(document):
    return dict(re.findall(r"^  ([a-z][a-z-]*):\n(.*?)(?=^  [a-z][a-z-]*:\n|\Z)",
                           document.split("\njobs:\n", 1)[1], flags=re.M | re.S))


class ReleasePreview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = WORKFLOWS / "release-preview.yml"
        if not path.is_file():
            raise AssertionError("missing automatic main-only release preview")
        cls.workflow = path.read_text()
        cls.candidate = (WORKFLOWS / "release-candidate.yml").read_text()
        cls.formal = (WORKFLOWS / "release.yml").read_text()
        cls.blocks = jobs(cls.workflow)

    def test_standard_ci_reserves_the_release_request_sha_from_ordinary_push_replacement(self):
        document = (WORKFLOWS / "ci.yml").read_text()
        raw = document.split("\nconcurrency:\n", 1)[1].split("\njobs:\n", 1)[0]
        # Fold the YAML block scalars without a third-party YAML dependency.
        statements = re.findall(r"^  ([a-z-]+): >-\n((?:    .+\n)+)", raw + "\n", re.M)
        values = {key: " ".join(line.strip() for line in value.splitlines())
                  for key, value in statements}
        # Push is mandatory; a manual main run, PR, non-default branch or
        # irregular push keeps the former ref/PR group and cancellation rule.
        ordinary = (
            "github.event_name == 'push' && github.repository == 'huluohu/Happy' && "
            "github.ref == 'refs/heads/main' && github.event.repository.default_branch == 'main' && "
            "!github.event.created && !github.event.deleted && !github.event.forced && "
            "github.event.after == github.sha"
        )
        self.assertEqual(values, {
            "group": "${{ (" + ordinary + ") && "
                     "(startsWith(github.event.head_commit.message, 'Release ') && "
                     "format('ci-owned-release-request-{0}', github.sha) || "
                     "'ci-owned-main-push') || "
                     "format('ci-{0}-{1}', github.workflow, "
                     "github.event.pull_request.number || github.ref) }}",
            "cancel-in-progress": "${{ !(" + ordinary + ") }}",
        })
        self.assertNotIn("queue:", raw)  # GitHub's default: one waiting run.
        self.assertIn("  pull_request:\n  push:\n    branches: ['**']\n  workflow_dispatch:", document)

    def test_release_dispatcher_keeps_waiting_completions_while_serializing_tag_writes(self):
        dispatcher = (WORKFLOWS / "release-from-commit.yml").read_text()
        raw = dispatcher.split("\nconcurrency:\n", 1)[1].split("\njobs:\n", 1)[0]
        self.assertEqual(raw.strip().splitlines(), [
            "group: happy-release-from-commit",
            "  queue: max",
            "  cancel-in-progress: false",
        ])

    def test_only_ordinary_owned_main_pushes(self):
        self.assertIn("on:\n  push:\n    branches: [main]\n\n", self.workflow)
        allowed = self.blocks["plan"].split("    runs-on:", 1)[0]
        for condition in (
            "github.event_name == 'push'", "github.repository == 'huluohu/Happy'",
            "github.ref == 'refs/heads/main'", "github.event.repository.default_branch == 'main'",
            "!github.event.created", "!github.event.deleted", "!github.event.forced",
            "github.event.after == github.sha",
        ):
            self.assertIn(condition, allowed)
        self.assertNotIn("workflow_dispatch:", self.workflow)
        self.assertNotIn("pull_request", self.workflow)
        self.assertNotIn("release-preview.yml", self.formal)

    def test_automatic_main_keeps_running_preview_and_only_one_pending(self):
        queue = self.workflow.split("\nconcurrency:\n", 1)[1].split("\njobs:\n", 1)[0]
        self.assertEqual(queue.strip().splitlines(), [
            "group: happy-build-preview-${{ github.ref }}",
            "  cancel-in-progress: false",
        ])

    def test_main_preview_event_matrix(self):
        plan = self.blocks["plan"].split("    if: >-\n", 1)[1].split("\n    runs-on:", 1)[0]
        candidate = jobs(self.candidate)["eligible"].split("    runs-on:", 1)[0]
        caller = candidate.rsplit(" ||\n", 1)[1]
        original = {
            "github.event_name": "push", "github.repository": "huluohu/Happy",
            "github.ref": "refs/heads/main", "github.event.repository.default_branch": "main",
            "github.event.created": False, "github.event.deleted": False,
            "github.event.forced": False, "github.event.after": "a"*40, "github.sha": "a"*40,
            "inputs.main_preview": True, "inputs.publish": False, "inputs.stcp": False,
            "inputs.https_pair": False,
        }

        def allowed(expression, context):
            # Only the primitive operators/literals used in these two
            # workflow guards; never evaluate code from an event payload.
            expression = re.sub(r"\s+", "", expression)
            tokens = re.findall(r"'[^']*'|[a-z_]+(?:\.[a-z_]+)+|&&|\|\||==|[!()]", expression)
            self.assertEqual("".join(tokens), expression)
            operators = {"&&": "and", "||": "or", "!": "not", "==": "==", "(": "(", ")": ")"}
            members = [operators[token] if token in operators else
                       repr(token[1:-1]) if token.startswith("'") else repr(context[token]) for token in tokens]
            return eval(" ".join(members).strip(), {"__builtins__": {}})

        for expression in (plan, caller):
            self.assertTrue(allowed(expression, original))
            for field, value in (
                ("github.event_name", "workflow_dispatch"), ("github.repository", "fork/Happy"),
                ("github.ref", "refs/tags/v0.0.1"), ("github.ref", "refs/heads/feature"),
                ("github.event.repository.default_branch", "different"), ("github.event.after", "b"*40),
                ("github.event.created", True), ("github.event.deleted", True), ("github.event.forced", True),
            ):
                with self.subTest(expression=expression, field=field, value=value):
                    self.assertFalse(allowed(expression, original | {field: value}))
        for field, value in (("inputs.publish", True), ("inputs.main_preview", False),
                             ("inputs.stcp", True), ("inputs.https_pair", True)):
            with self.subTest(field=field):
                self.assertFalse(allowed(caller, original | {field: value}))

    def test_automatic_and_manual_main_never_share_the_candidate_queue(self):
        queue = self.candidate.split("\nconcurrency:\n", 1)[1].split("\njobs:\n", 1)[0]
        lines = queue.strip().splitlines()
        groups = re.fullmatch(
            r"group: \$\{\{ inputs\.main_preview && '([a-z-]+)' \|\| '([a-z-]+)' \}\}-\$\{\{ github\.ref \}\}",
            lines[0],
        )
        self.assertIsNotNone(groups, "the reusable candidate queue must distinguish automatic main")
        automatic, default = groups.groups()
        self.assertEqual(automatic + "-refs/heads/main", "candidate-main-build-preview-refs/heads/main")
        self.assertEqual(default + "-refs/heads/main", "candidate-refs/heads/main")
        self.assertEqual(default + "-refs/tags/v1.2.3", "candidate-refs/tags/v1.2.3")
        self.assertNotEqual(automatic, default)
        self.assertEqual(lines[1].strip(), "cancel-in-progress: false")

    def run_preview_label(self, number, message=b"Ordinary main push\n", *, stale=False):
        # Exercise only the label step's shell scalar, not subsequent steps
        # in this job (such as the dependency-free workflow contract check).
        steps = re.split(r"^ {6}- ", self.blocks["plan"], flags=re.M)
        label = [step for step in steps if re.search(r"^ {8}id: plan$", step, re.M)]
        self.assertEqual(len(label), 1, "expected one preview label step")
        script = re.search(r"^ {8}run: \|\n((?:^ {10}[^\n]*\n|^\n)+)", label[0], re.M)
        self.assertIsNotNone(script, "missing the preview label shell block")
        shell = textwrap.dedent(script[1])
        with tempfile.TemporaryDirectory() as gitdir:
            def git(*args, data=None):
                return subprocess.run(["git", *args], input=data, cwd=gitdir,
                                      capture_output=True, check=True).stdout

            git("init", "--quiet", "--object-format=sha1")
            # An older commit's selector must never affect the new HEAD.
            for raw in (b"Previous push\n\nHappy-Preview-Version: v3.2.1\n", message):
                git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "--quiet", "--allow-empty",
                    "--allow-empty-message", "--cleanup=verbatim", "-F", "-", data=raw)
            head = git("rev-parse", "HEAD").strip().decode("ascii")
            refs = git("show-ref")
            check = subprocess.run(["bash", "-euo", "pipefail", "-c", shell], cwd=gitdir,
                                   env={"GITHUB_RUN_NUMBER": number, "GITHUB_OUTPUT": "/dev/stdout",
                                        "GITHUB_SHA": "0"*40 if stale else head},
                                   capture_output=True, text=True, timeout=8)
            self.assertEqual(git("show-ref"), refs)
            self.assertEqual(git("status", "--porcelain"), b"")
            return check

    def test_numeric_build_label_is_bounded_and_not_a_tag_operation(self):
        identifiers = ("1", "9999", "10000", "9999999")
        expected = ("v0.0.1", "v0.0.9999", "v0.1.0", "v0.999.9999")
        for number, version in zip(identifiers, expected, strict=True):
            result = self.run_preview_label(number)
            self.assertEqual((result.returncode, result.stdout), (0, f"version={version}\n"))
        for number in ("", "0", "01", "-1", "10000000", "7\nversion=v1.2.3"):
            result = self.run_preview_label(number)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)

    def test_explicit_preview_version_reads_only_the_complete_exact_head_message(self):
        marker = b"Happy-Preview-Version: v2.4.6\n"
        for message in (b"Prepare the next fnOS input\n\n"+marker,
                        b"Some text\n\n"+(b"x"*42000)+b"\n\n"+marker):
            result = self.run_preview_label("57", message)
            self.assertEqual((result.returncode, result.stdout), (0, "version=v2.4.6\n"))
        failed = self.run_preview_label("57", marker, stale=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse(failed.stdout)
        plan = self.blocks["plan"]
        self.assertIn("actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803", plan)
        self.assertIn("persist-credentials: false", plan)
        for role in ("native", "openwrt", "docker-build"):
            self.assertIn("version: ${{ needs.plan.outputs.version }}", self.blocks[role])
        self.assertIn("VERSION: ${{ needs.plan.outputs.version }}", self.blocks["nas"])

    def test_explicit_preview_version_cannot_be_ambiguous_or_write_extra_outputs(self):
        marker = b"Happy-Preview-Version: v2.4.6\n"
        for message in (marker+marker, marker+b"happy-preview-version: v2.4.7\n",
                        marker+b"Happy-Preview-Version: v2.4.7\n",
                        b"Happy-Preview-Version: v0.0.0\n", b"Happy-Preview-Version: v02.4.6\n",
                        b"Happy-Preview-Version: v1234.1234.1234\n",
                        b"Happy-Preview-Version: v1.2.3; git tag v1.2.3\n",
                        b"Happy-Preview-Version: v1.2.3\rversion=v1.2.4\n",
                        b"Happy-Preview-Version=v1.2.3\n",
                        b"Happy-Preview-Version: \n", b"x"*65000+b"y"*3000+b"\n"+marker):
            with self.subTest(size=len(message), prefix=message[:60]):
                result = self.run_preview_label("57", message)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)

    def test_never_calls_publisher_or_inherits_secrets(self):
        self.assertEqual(set(self.blocks), {"plan", "native", "openwrt", "docker-build", "nas"})
        self.assertNotRegex(self.workflow, r"(?m)^\s*(?:[^ ]+:\s+write|secrets:|environment:)")
        self.assertNotRegex(self.workflow, r"\bsecrets\.|--publish|git\s+tag|release\.py\s+publish")
        self.assertIn("permissions:\n  actions: read\n  contents: read", self.workflow)
        for name in ("native", "openwrt", "docker-build"):
            with self.subTest(job=name):
                self.assertIn("      publish: false", self.blocks[name])
        self.assertIn("      main_preview: true", self.blocks["native"])
        self.assertNotIn("main_preview: true", self.formal)
        gated = jobs(self.candidate)["eligible"].split("    runs-on:", 1)[0]
        self.assertIn("!inputs.main_preview", gated)
        self.assertIn("inputs.main_preview && !inputs.publish && !inputs.stcp && !inputs.https_pair", gated)
        for key in ("github.event.after == github.sha", "github.ref == 'refs/heads/main'",
                    "!github.event.created", "!github.event.deleted", "!github.event.forced"):
            self.assertIn(key, gated)

    def test_main_push_builds_fresh_linux_pair_without_uploading_it(self):
        self.assertIn("      linux_restart: true", self.blocks["native"])
        candidate = jobs(self.candidate)["candidate"]
        raw = candidate.split("Build the fresh-only Linux installers from the retained native programs\n", 1)[1]
        build, upload = raw.split("      - name: Upload the same-source Linux installer pair\n", 1)
        self.assertIn("if: inputs.linux_restart && inputs.version != ''\n", build)
        self.assertIn("MAIN_PREVIEW: ${{ inputs.main_preview }}", build)
        command = textwrap.dedent(build.split("run: |\n", 1)[1])
        for preview in ("true", "false"):
            trace = 'python3() { printf "%s\\n" "$@"; }\n'
            result = subprocess.run(["sh", "-eu", "-c", trace + command],
                                    env=dict(os.environ, CANDIDATE_REF="v0.1.2", MAIN_PREVIEW=preview,
                                             RUNNER_TEMP="/retained exact source"),
                                    check=True, capture_output=True, text=True)
            args = ["-IBS", "scripts/stage-linux-restart-release.py"]
            if preview == "true":
                args += ["--preview-only"]
            args += ["v0.1.2", "/retained exact source/happy-linux-helper-review.json",
                     "/retained exact source/HappyLinuxRestart"]
            self.assertEqual(result.stdout.splitlines(), args)
        self.assertIn("if: inputs.linux_restart && inputs.version != '' && !inputs.main_preview",
                      upload.split("      - ", 1)[0])

    def test_explicit_release_pause_remains_effective_without_mandatory_enable_switch(self):
        files = {"release.yml": ("draft", "publish"), "docker-hub.yml": ("publish",)}
        for filename, selected in files.items():
            document = (WORKFLOWS / filename).read_text()
            for name, job in jobs(document).items():
                assignments = re.findall(r"^ +HAPPY_RELEASE_ENABLED: (.*)$", job, re.M)
                if name not in selected:
                    self.assertFalse(assignments)
                    continue
                with self.subTest(workflow=filename, job=name):
                    self.assertIn("environment: happy-release", job)
                    self.assertIn("github.ref_type == 'tag'", job)
                    # check, verify, publish and the moving latest tag: every
                    # step of the Docker Hub job honors the explicit pause.
                    self.assertEqual(assignments, ["${{ vars.HAPPY_RELEASE_ENABLED || 'true' }}"] *
                                     (4 if filename == "docker-hub.yml" else 1))
        formal = jobs(self.formal)
        self.assertIn("needs.draft.result == 'success'", formal["feed"])
        self.assertIn("needs.draft.result == 'success'", formal["docker-publish"])

    def test_explicit_pause_stops_before_inspecting_or_writing_release_assets(self):
        tool = WORKFLOWS.parents[1] / "scripts/release-downloads.py"
        publish = runpy.run_path(str(tool))["publish_assets"]
        for setting, release_id in product(("false", "invalid"), (None, 77)):
            with self.subTest(setting=setting, release_id=release_id), \
                 patch.dict(os.environ, HAPPY_RELEASE_ENABLED=setting), \
                 patch.dict(publish.__globals__, sealed=lambda *a, **k: self.fail("release must remain paused")):
                with self.assertRaisesRegex(ValueError, "HAPPY_RELEASE_ENABLED"):
                    publish(dict(version="v0.1.2"), None, "a" * 64, release_id)

    def test_only_formal_openwrt_signer_receives_the_named_environment_secrets(self):
        keys = ("OPENWRT_APK_PRIVATE_B64", "OPENWRT_INDEX_PRIVATE_B64", "OPENWRT_IPK_PRIVATE_B64")
        preview = self.blocks["openwrt"]
        formal = jobs(self.formal)["openwrt"]
        for caller in (preview, formal):
            self.assertIn("uses: ./.github/workflows/openwrt.yml", caller)
            self.assertIn("needs.plan.result == 'success' && needs.native.result == 'success'", caller)
            self.assertNotIn("environment:", caller)
        self.assertNotRegex(preview, r"secrets[:.]")
        marker = "(github.ref_type == 'tag' && github.repository == 'huluohu/Happy' && ((github.event_name == 'push' && github.event.created && !github.event.deleted && !github.event.forced) || (github.event_name == 'workflow_dispatch' && github.actor == 'github-actions[bot]' && github.event.inputs.automated == 'true')))"
        guard = marker + " && github.ref == format('refs/tags/{0}', needs.plan.outputs.version)"
        expected = {name: "${{ " + guard + " && secrets." + name + " || '' }}" for name in keys}
        records = dict(re.findall(r"^      (OPENWRT_[A-Z0-9_]+): >-\n((?:        .+\n)+)", formal, re.M))
        self.assertEqual({key: " ".join(lines.split()) for key, lines in records.items()}, expected)
        self.assertEqual(formal.count("    secrets:\n"), 1)
        callee = (WORKFLOWS / "openwrt.yml").read_text()
        interface = callee.split("    secrets:\n", 1)[1].split("    outputs:\n", 1)[0]
        self.assertEqual(re.findall(r"^      (OPENWRT_[A-Z0-9_]+):\n        required: false$", interface, re.M),
                         list(keys))
        _, packages = callee.split("\n  packages:\n", 1)
        self.assertIn("environment: ${{ inputs.publish && 'openwrt-signing' || 'openwrt-preview' }}", packages)
        sign = packages.split("\n        id: sign\n", 1)[1].split("\n      - id: feed", 1)[0]
        self.assertIn("if: inputs.publish && " + marker +
                      " && github.ref == format('refs/tags/{0}', inputs.version)", sign)
        for key in keys:
            expr = "${{ secrets." + key + " }}"
            self.assertIn(expr, sign)
            self.assertEqual(callee.count(expr), 1)

    def test_automated_release_is_a_typed_input_of_reusable_dual_trigger_workflows(self):
        caller_guard = "github.event_name == 'workflow_dispatch' && github.actor == 'github-actions[bot]' && github.event.inputs.automated == 'true'"
        reusable_guard = "github.event_name == 'workflow_dispatch' && github.actor == 'github-actions[bot]' && inputs.automated_release"
        formal = jobs(self.formal)
        for name in ("native", "docker-build", "docker-publish"):
            self.assertIn("      automated_release: ${{ " + caller_guard + " }}\n", formal[name])
            self.assertNotIn("automated_release:", self.blocks[name] if name in self.blocks else "")
        for filename in ("release-candidate.yml", "docker-hub.yml"):
            with self.subTest(filename=filename):
                workflow = (WORKFLOWS / filename).read_text()
                self.assertRegex(workflow, r"(?s)  workflow_call:\n    inputs:\n.*?      automated_release:\n        type: boolean\n        default: false\n")
                self.assertNotIn("github.event.inputs.automated", workflow)
                self.assertIn("github.ref_type == 'tag' && github.repository == 'huluohu/Happy'", workflow)
                self.assertIn("github.event_name == 'push' && github.event.created && !github.event.deleted && !github.event.forced", workflow)
                self.assertIn(reusable_guard, workflow)

    def test_native_artifacts_wait_for_every_same_run_core_lane(self):
        race = (WORKFLOWS / "core-race.yml").read_text()
        self.assertEqual(set(jobs(race)), {"race"})
        self.assertIn("  workflow_call:\n", race)
        self.assertNotRegex(race, r"\b(workflow_dispatch|secrets|continue-on-error|upload-artifact)\b")
        self.assertIn("runs-on: ubuntu-24.04", race)
        self.assertIn("fail-fast: false", race)
        self.assertIn("max-parallel: 4", race)
        self.assertIn("lane: [0, 1, 2, 3]", race)
        self.assertIn('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', race)
        self.assertIn('python3 -B scripts/core-race.py --lane "$LANE"', race)
        candidate = jobs(self.candidate)
        self.assertEqual(set(candidate), {"eligible", "core-race", "native-quality", "web-quality", "candidate"})
        self.assertIn("needs: eligible", candidate["core-race"])
        self.assertIn("uses: ./.github/workflows/core-race.yml", candidate["core-race"])
        self.assertIn("needs: [eligible, core-race, native-quality, web-quality]", candidate["candidate"])
        self.assertIn("needs.eligible.result == 'success'", candidate["candidate"])
        self.assertIn("needs.core-race.result == 'success'", candidate["candidate"])
        self.assertIn("sh scripts/check.sh --hosted-core-complete", candidate["candidate"])
        self.assertNotIn("upload-artifact", candidate["eligible"])
        for workflow in (self.blocks, jobs(self.formal)):
            self.assertIn("uses: ./.github/workflows/release-candidate.yml", workflow["native"])
            for consumer in ("docker-build", "nas", "openwrt"):
                self.assertIn("needs.native.result == 'success'", workflow[consumer])
        ci = jobs((WORKFLOWS / "ci.yml").read_text())
        self.assertIn("uses: ./.github/workflows/core-race.yml", ci["core-race"])
        self.assertIn("needs: checks", ci["docker-preview"])

    def test_independent_quality_jobs_are_public_preview_gates_not_release_inputs(self):
        candidate = jobs(self.candidate)
        self.assertIn("native-quality", candidate, "missing same-run native checker")
        quality = candidate["native-quality"]
        self.assertIn("needs: eligible", quality)
        self.assertIn("runs-on: ubuntu-24.04", quality)
        self.assertIn("permissions:\n      contents: read", quality)
        self.assertNotRegex(quality, r"continue-on-error|environment:|outputs:|upload-artifact|secrets|write|npm|publish:")
        pinned = (WORKFLOWS / "core-race.yml").read_text()
        for action in ("checkout", "setup-go"):
            name = re.search(rf"uses: actions/{action}@[a-f0-9]{{40}}", pinned)[0]
            self.assertIn(name, quality)
        self.assertIn("persist-credentials: false", quality)
        self.assertIn("go-version-file: .go-version", quality)
        self.assertIn("cache: false", quality)
        exact = 'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"'
        self.assertLess(quality.index(exact), quality.index("sh packaging/native/linux-systemd/check.sh"))
        self.assertEqual(quality.count("sh packaging/native/linux-systemd/check.sh"), 1)

        web = candidate["web-quality"]
        self.assertIn("needs: eligible", web)
        self.assertIn("runs-on: ubuntu-24.04", web)
        self.assertIn("permissions:\n      contents: read", web)
        self.assertIn("ref: ${{ github.sha }}", web)
        self.assertIn("persist-credentials: false", web)
        self.assertIn("node-version-file: .node-version", web)
        self.assertIn("package-manager-cache: false", web)
        npm_setup = ('          test "$(npm --version)" = 11.19.1\n'
                     '          npm ci --ignore-scripts\n'
                     '        working-directory: web')
        self.assertIn(npm_setup, web)
        self.assertIn(npm_setup, candidate["candidate"])
        self.assertEqual(re.findall(r"uses: actions/[^\n]+", web),
                         re.findall(r"uses: actions/(?:checkout|setup-node)[^\n]+", candidate["candidate"]))
        self.assertLess(web.index(exact), web.index("sh scripts/check.sh --hosted-preview-web-only"))
        self.assertNotRegex(web, r"continue-on-error|environment:|outputs:|upload-artifact|secrets|write|publish:")

        def guard(block):
            expression = block.split("    if:", 1)[1].split("\n    runs-on:", 1)[0].strip()
            if expression.startswith(">-"):
                expression = expression[2:].strip()
            if expression.startswith("${{"):
                self.assertTrue(expression.endswith("}}"))
                expression = expression[3:-2].strip()
            return expression

        def allowed(expression, context):
            expression = re.sub(r"\s+", "", expression)
            expression = expression.replace("toJSON(github.event.repository.private)", "repo.private_json")
            tokens = re.findall(
                r"'[^']*'|cancelled\(\)|[a-z_-]+(?:\.[a-z_-]+)+|&&|\|\||==|!=|[!()]", expression)
            self.assertEqual("".join(tokens), expression)
            operators = {"&&": "and", "||": "or", "!": "not", "==": "==", "!=": "!=", "(": "(", ")": ")"}
            values = [operators[token] if token in operators else repr(token[1:-1]) if token.startswith("'")
                      else repr(context[token]) for token in tokens]
            return eval(" ".join(values).strip(), {"__builtins__": {}})

        native_guard, web_guard, candidate_guard = guard(quality), guard(web), guard(candidate["candidate"])
        results = ("success", "failure", "skipped", "cancelled", "")
        scenarios = product((False, True), ("false", "true", "null", '"false"'), (False, True),
                            results, results, results, results)
        for preview, private_json, cancelled, eligible, core, native, frontend in scenarios:
            context = {"inputs.main_preview": preview, "repo.private_json": private_json, "cancelled()": cancelled,
                       "needs.eligible.result": eligible, "needs.core-race.result": core,
                       "needs.native-quality.result": native, "needs.web-quality.result": frontend}
            split = preview and private_json == "false"
            with self.subTest(context=context):
                for expression in (native_guard, web_guard):
                    self.assertEqual(allowed(expression, context), split and not cancelled and eligible == "success")
                self.assertEqual(allowed(candidate_guard, context),
                                 not cancelled and eligible == core == "success"
                                 and native == frontend == ("success" if split else "skipped"))
        check = candidate["candidate"].split("      - name: Security gates", 1)[0]
        self.assertIn("if: needs.native-quality.result == 'skipped' && needs.web-quality.result == 'skipped'\n"
                      "        run: sh scripts/check.sh --hosted-core-complete\n", check)
        self.assertIn("if: needs.native-quality.result == 'success' && needs.web-quality.result == 'success'\n"
                      "        run: |\n"
                      f"          {exact}\n"
                      "          sh scripts/check.sh --hosted-preview-core-native-web-complete\n", check)
        upload = candidate["candidate"].index("upload-artifact")
        for step in ("      - name: Security gates", "      - name: Build unsigned review artifacts",
                     "          sh scripts/check.sh --hosted-preview-core-native-web-complete"):
            self.assertLess(candidate["candidate"].index(step), upload)

    def test_only_the_public_preview_check_mode_omits_the_completed_native_check(self):
        script = (WORKFLOWS.parents[1] / "scripts/check.sh").read_text()
        fixture = r'''
sh() {
  if [ "$*" = 'scripts/go.sh env GOROOT' ]; then
    printf '%s\n' "$FAKE_SDK"
  else
    printf 'sh:%s\n' "$*"
  fi
}
node() { printf 'node:%s\n' "$*"; }
npm() { printf 'npm:%s\n' "$*"; [ "$*" != "${FAIL_NPM:-}" ]; }
python3() { printf 'python:%s\n' "$*"; }
'''
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "sdk/bin").mkdir(parents=True)
            (root / "web").mkdir()
            (root / "console").mkdir()
            gofmt = root / "sdk/bin/gofmt"
            gofmt.write_text("#!/bin/sh\nexit 0\n")
            gofmt.chmod(0o700)

            def command(*args, fail_npm=""):
                return subprocess.run(["sh", "-c", fixture + script, "fixture", *args],
                                      cwd=root, env=dict(os.environ, FAKE_SDK=str(root / "sdk"), FAIL_NPM=fail_npm),
                                      capture_output=True, text=True)

            local = command()
            hosted = command("--hosted-core-complete")
            preview = command("--hosted-preview-core-and-native-complete")
            web = command("--hosted-preview-web-only")
            after_combined_checks = command("--hosted-preview-core-native-web-complete")
            for observed in (local, hosted, preview, web, after_combined_checks):
                self.assertEqual(observed.returncode, 0, observed.stderr)
            native = "sh:packaging/native/linux-systemd/check.sh"
            self.assertIn(native, local.stdout.splitlines())
            self.assertIn("python:-B scripts/core-race.py", local.stdout.splitlines())
            self.assertIn("python:-B scripts/core-race.py --noncore", hosted.stdout.splitlines())
            self.assertEqual(hosted.stdout.splitlines().count(native), 1)
            self.assertEqual(preview.stdout.splitlines(), [l for l in hosted.stdout.splitlines() if l != native])
            self.assertEqual(command("--hosted-preview-core-and-native-complete", "--extra").returncode, 2)
            install = "npm:ci --ignore-scripts"
            # Both frontends run the same four source checks; the old console's come first.
            source_checks = ["npm:run format", "npm:run lint", "npm:run typecheck", "npm:test"]
            self.assertEqual(web.stdout.splitlines(), [install] + source_checks * 2)
            # The combined mode skips the source checks (they ran in the split
            # jobs), installs the console once ahead of its build, and builds
            # both frontends.
            self.assertEqual(
                [line for line in after_combined_checks.stdout.splitlines()
                 if line in source_checks], [])
            self.assertEqual(after_combined_checks.stdout.splitlines().count("npm:run build"), 2)
            self.assertEqual(after_combined_checks.stdout.splitlines().count(install), 1)
            failed = command("--hosted-preview-web-only", fail_npm="run lint")
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(failed.stdout.splitlines(), [install] + source_checks[:2])
            self.assertEqual(command("--hosted-preview-web-only", "--extra").returncode, 2)
            self.assertEqual(command("--unknown").returncode, 2)

    def test_ci_quality_runs_in_parallel_but_required_checks_fail_closed(self):
        ci = jobs((WORKFLOWS / "ci.yml").read_text())
        for lane in ("quality", "native-quality", "web-quality"):
            self.assertIn(lane, ci, f"{lane} must have its own runner")
            self.assertNotRegex(ci[lane], r"(?m)^    (needs|if|continue-on-error):")
        self.assertIn("sh scripts/check.sh --hosted-preview-core-native-web-complete", ci["quality"])
        self.assertIn("sh packaging/native/linux-systemd/check.sh", ci["native-quality"])
        self.assertIn("sh scripts/check.sh --hosted-preview-web-only", ci["web-quality"])
        for lane in ("native-quality", "web-quality"):
            self.assertIn('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', ci[lane])
            self.assertIn("contents: read", ci[lane])
            self.assertNotIn("secrets.", ci[lane])
        checks = ci["checks"]
        self.assertIn("needs: [core-race, quality, native-quality, web-quality]", checks)
        self.assertIn("always() && !cancelled()", checks)
        lanes = {"CORE_RACE_RESULT": "core-race", "QUALITY_RESULT": "quality",
                 "NATIVE_RESULT": "native-quality", "WEB_RESULT": "web-quality"}
        for var, lane in lanes.items():
            self.assertIn(f"{var}: " + "${{ needs." + lane + ".result }}", checks)
        shell = textwrap.dedent(checks.split("        run: |\n", 1)[1])
        results = ("success", "failure", "skipped", "cancelled", "")
        for states in product(results, repeat=len(lanes)):
            with self.subTest(states=states):
                run = subprocess.run(["bash", "-euo", "pipefail", "-c", shell],
                                     env=dict(zip(lanes, states)), capture_output=True, text=True)
                self.assertEqual(run.returncode == 0, all(x == "success" for x in states), run.stderr)

    def test_reuses_the_same_runner_outputs_for_all_three_consumers(self):
        for name in ("openwrt", "docker-build", "nas"):
            block = self.blocks[name]
            self.assertIn("needs: [plan, native]", block)
            self.assertIn("needs.native.result == 'success'", block)
        docker = self.blocks["docker-build"]
        for field, output in (("desktop_id", "desktop_id"), ("native_evidence_id", "docker_native_id"),
                              ("native_evidence_sha256", "docker_native_sha256")):
            self.assertIn(f"      {field}: " + "${{ needs.native.outputs." + output + " }}", docker)
        self.assertIn("      use_native: true", docker)
        for field, output in (("native_artifact_id", "openwrt_input_id"), ("native_pins", "openwrt_input_pins")):
            self.assertIn(f"      {field}: " + "${{ needs.native.outputs." + output + " }}", self.blocks["openwrt"])
        nas = self.blocks["nas"]
        self.assertEqual(nas.count("- uses: actions/download-artifact@"), 2)
        for name in ("desktop_id", "docker_native_id"):
            self.assertIn("artifact-ids: ${{ needs.native.outputs." + name + " }}", nas)
        self.assertEqual(nas.count("run-id: ${{ github.run_id }}"), 2)
        self.assertIn("NATIVE_SEAL: ${{ needs.native.outputs.docker_native_sha256 }}", nas)
        self.assertIn("HAPPY_NAS_APPROVALS: ''", nas)
        self.assertNotIn("scripts/package.sh", nas)
        self.assertLess(nas.index("scripts/stage-release-nas-inputs.py"), nas.index("scripts/build-release-nas.py"))
        self.assertIn("path: ${{ runner.temp }}/HappyNAS/", nas)


    def test_unapproved_linux_helper_pins_use_separate_main_preview_artifact(self):
        build, rest = self.candidate.split("      - name: Build unsigned review artifacts\n", 1)[1].split("      - id: desktop\n", 1)
        marker = "      - name: Upload unapproved Linux installer helper review\n"
        self.assertIn(marker, rest)
        desktop, receipt = rest.split(marker, 1)
        receipt = receipt.split("      - name: Seal the original native programs", 1)[0]
        self.assertIn('if [ "$MAIN_PREVIEW" = "true" ] || [ -n "$RELEASE_VERSION" ]; then', build)
        self.assertIn("linux_handoff: ${{ steps.linux_handoff.outputs.review }}", self.candidate)
        self.assertIn("value: ${{ jobs.candidate.outputs.linux_handoff }}", self.candidate)
        carry = build.split("      - name: Carry same-run Linux installer evidence without approval\n", 1)[1]
        self.assertIn("if: inputs.version != '' && !inputs.main_preview", carry)
        self.assertIn('>> "$GITHUB_OUTPUT"', carry)
        self.assertIn('raw.count(b"\\n") != 1', carry)
        self.assertIn("LINUX_HANDOFF: ${{ needs.native.outputs.linux_handoff }}", self.formal)
        self.assertNotIn("LINUX_HANDOFF", self.workflow)
        self.assertIn('MAIN_PREVIEW: ${{ inputs.main_preview }}', build)
        self.assertIn('scripts/verify-packages.py --native-handoff --desktop', build)
        self.assertIn('> "$RUNNER_TEMP/happy-linux-helper-review.json"', build)
        self.assertIn('else\n            python3 scripts/verify-packages.py "$CANDIDATE_REF"', build)
        self.assertEqual(desktop.split("          path: |\n", 1)[1].split("          if-no-files-found:", 1)[0].split(),
                         ["bin/packages/*.tar.gz", "bin/packages/SHA256SUMS", "bin/packages/desktop.json"])
        self.assertIn("if: inputs.main_preview && !inputs.publish", receipt)
        self.assertIn("name: happy-preview-linux-helper-review-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}", receipt)
        self.assertIn("path: ${{ runner.temp }}/happy-linux-helper-review.json", receipt)
        self.assertNotIn("helper-review", self.formal)
        self.assertNotIn("helper-review", self.workflow)


    def test_linux_helper_download_guidance_requires_independent_approval(self):
        guide = (WORKFLOWS.parents[1] / "docs/native-linux-systemd.md").read_text()
        receipt = guide.split("The sealed `release.json` lists build evidence in", 1)[1]
        receipt, receiver = receipt.split("On the receiving Linux machine", 1)
        for statement in (
            "`linuxInstallerHelpers.artifacts`", "`release.json` against its row",
            "independently checked `SHA256SUMS.release`",
            "same architecture and archive checksum", "compare its `helperSHA256`",
            "independently approved `HELPER_SHA256`",
            "both have `approved: false`", "replaces independent approval",
            "missing or a digest differs, stop rather than extracting or running the helper.",
        ):
            self.assertIn(statement, receipt)
        self.assertIn('scripts/receive-native-helper.py --arch "$ARCH"', receiver)
        self.assertIn('--helper-sha256 "$HELPER_SHA256"', receiver)


if __name__ == "__main__":
    unittest.main()
