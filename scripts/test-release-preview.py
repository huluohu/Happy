#!/usr/bin/env python3
"""Check automatic preview and publication boundaries without Actions."""
from pathlib import Path
import re
import subprocess
import textwrap
import unittest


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

    def test_numeric_build_label_is_bounded_and_not_a_tag_operation(self):
        shell = textwrap.dedent(self.blocks["plan"].split("        run: |\n", 1)[1])
        self.assertNotIn("git ", shell)

        def run(number):
            return subprocess.run(["bash", "-euo", "pipefail", "-c", shell],
                                  env={"GITHUB_RUN_NUMBER": number, "GITHUB_OUTPUT": "/dev/stdout"},
                                  capture_output=True, text=True)
        identifiers = ("1", "9999", "10000", "9999999")
        expected = ("v0.0.1", "v0.0.9999", "v0.1.0", "v0.999.9999")
        for number, version in zip(identifiers, expected, strict=True):
            result = run(number)
            self.assertEqual((result.returncode, result.stdout), (0, f"version={version}\n"))
        for number in ("", "0", "01", "-1", "10000000", "7\nversion=v1.2.3"):
            result = run(number)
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
        self.assertEqual(set(candidate), {"eligible", "core-race", "candidate"})
        self.assertIn("needs: eligible", candidate["core-race"])
        self.assertIn("uses: ./.github/workflows/core-race.yml", candidate["core-race"])
        self.assertIn("needs: [eligible, core-race]", candidate["candidate"])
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

    def test_ci_quality_runs_in_parallel_but_required_checks_fail_closed(self):
        ci = jobs((WORKFLOWS / "ci.yml").read_text())
        self.assertIn("quality", ci, "Non-core CI is still serialized behind the race lanes")
        quality = ci["quality"]
        self.assertNotRegex(quality, r"(?m)^    (needs|if|continue-on-error):")
        self.assertIn("sh scripts/check.sh --hosted-core-complete", quality)
        checks = ci["checks"]
        self.assertIn("needs: [core-race, quality]", checks)
        self.assertIn("always() && !cancelled()", checks)
        self.assertIn("CORE_RACE_RESULT: ${{ needs.core-race.result }}", checks)
        self.assertIn("QUALITY_RESULT: ${{ needs.quality.result }}", checks)
        shell = textwrap.dedent(checks.split("        run: |\n", 1)[1])
        results = ("success", "failure", "skipped", "cancelled", "")
        for core in results:
            for quality in results:
                with self.subTest(core=core, quality=quality):
                    run = subprocess.run(["bash", "-euo", "pipefail", "-c", shell],
                                         env={"CORE_RACE_RESULT": core, "QUALITY_RESULT": quality},
                                         capture_output=True, text=True)
                    self.assertEqual(run.returncode == 0, core == quality == "success", run.stderr)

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
        self.assertIn('if [ "$MAIN_PREVIEW" = "true" ]; then', build)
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


if __name__ == "__main__":
    unittest.main()
