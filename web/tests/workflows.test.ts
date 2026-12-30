import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
const root = new URL("../../.github/workflows/", import.meta.url);
const hubSecrets = ["DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME"];
const openwrtSecrets = [
  "OPENWRT_APK_PRIVATE_B64",
  "OPENWRT_INDEX_PRIVATE_B64",
  "OPENWRT_IPK_PRIVATE_B64",
];
const httpsReviewSecret = "HAPPY_LINUX_HTTPS_REVIEW_SIGNATURE";
const fnosSigningSecret = "FNOS_DEVELOPER_KEY";
const automatedTag =
  "(github.ref_type == 'tag' && github.repository == 'huluohu/Happy' && ((github.event_name == 'push' && github.event.created && !github.event.deleted && !github.event.forced) || (github.event_name == 'workflow_dispatch' && github.actor == 'github-actions[bot]' && github.event.inputs.automated == 'true')))";
const policy = {
  "baidu-browser.yml": [[], []],
  "ci.yml": [[], []],
  "core-race.yml": [[], []],
  "docker-first-release.yml": [[], hubSecrets],
  "docker-hub.yml": [[], hubSecrets],
  "extended.yml": [[], []],
  "linux-first-release.yml": [["publish"], []],
  "openwrt-feed.yml": [["workflow"], []],
  "openwrt-first-append.yml": [["append", "feed"], openwrtSecrets],
  "openwrt.yml": [[], openwrtSecrets],
  "release-candidate.yml": [[], []],
  "release-from-commit.yml": [["request"], []],
  "release-nas.yml": [[], [fnosSigningSecret]],
  "release-preview.yml": [[], []],
  "release.yml": [
    ["draft", "feed", "publish"],
    [...hubSecrets, fnosSigningSecret, httpsReviewSecret, ...openwrtSecrets],
  ],
};

function workflow(name: string) {
  return readFileSync(new URL(name, root), "utf8");
}

function jobs(source: string) {
  const [head, body] = source.split("\njobs:\n");
  assert.ok(body);
  return Object.fromEntries([
    ["workflow", head],
    ...Array.from(
      body.matchAll(
        /^ {2}([a-z][a-z-]*):\n([\s\S]*?)(?=^ {2}[a-z][a-z-]*:\n|(?![\s\S]))/gm,
      ),
      (match) => [match[1], match[2]],
    ),
  ]);
}

// A reusable-workflow caller can resolve environment-only secrets by name.
// Compare just that job's actual named input values, with YAML folding.
function assertNamedBridge(
  job: string,
  callee: string,
  names: string[],
  guard = "",
) {
  assert.ok(job.includes(`    uses: ./.github/workflows/${callee}.yml\n`));
  const sections = job
    .split(/(?=^ {4}[a-z-]+:)/m)
    .filter((part) => part.startsWith("    secrets:"));
  assert.equal(sections.length, 1);
  assert.ok(sections[0].startsWith("    secrets:\n"));
  const entries = sections[0]
    .trimEnd()
    .slice("    secrets:\n".length)
    .split(/(?=^ {6}[A-Z0-9_]+: )/m)
    .map((entry) =>
      entry
        .trim()
        .replace(/: >-\n/, ": ")
        .replace(/\s+/g, " "),
    )
    .sort();
  assert.deepEqual(
    entries,
    names
      .map(
        (name) =>
          name +
          ": ${{ " +
          guard +
          "secrets." +
          name +
          (guard ? " || '' }}" : " }}"),
      )
      .sort(),
  );
  assert.equal(job.match(/\bsecrets\./g)?.length, names.length);
}

function assertReleaseCredentials(release: ReturnType<typeof jobs>) {
  const tagGuard =
    automatedTag +
    " && github.ref == " +
    "format('refs/tags/{0}', needs.plan.outputs.version) && ";
  assertNamedBridge(release.openwrt, "openwrt", openwrtSecrets, tagGuard);
  assert.ok(
    release.openwrt.includes("      publish: ${{ " + automatedTag + " }}"),
  );
  assertNamedBridge(release["docker-publish"], "docker-hub", hubSecrets);
  // The NAS job is reusable so the fnOS developer key stays behind its environment.
  assertNamedBridge(release.nas, "release-nas", [fnosSigningSecret], tagGuard);
  assert.ok(
    release["docker-publish"].includes(
      "!cancelled() && " +
        automatedTag +
        " && needs.plan.result == 'success' && needs.draft.result == 'success'" +
        " && needs.plan.outputs.native_only == 'false' && needs.docker-build.result == 'success'",
    ),
  );
  assert.match(release["docker-publish"], /^ {6}publish: true$/m);
  for (const [name, body] of Object.entries(release)) {
    if (name === "openwrt" || name === "docker-publish" || name === "nas")
      continue;
    assert.doesNotMatch(body, /^ *secrets:/m);
    if (name === "https-review") {
      assert.match(
        body,
        /REVIEW_SIGNATURE:.*secrets\.HAPPY_LINUX_HTTPS_REVIEW_SIGNATURE/,
      );
      assert.equal(body.match(/secrets\./g)?.length, 1);
    } else if (name === "plan" || name === "collect") {
      assert.match(
        body,
        /FALLBACK:.*secrets\.HAPPY_LINUX_HTTPS_REVIEW_SIGNATURE != ''/,
      );
      assert.equal(body.match(/secrets\./g)?.length, 1);
    } else assert.doesNotMatch(body, /secrets\./);
  }
}

// This is an early dependency-free check, not a substitute for web-quality.
function assertPreviewPlanContracts(source: string) {
  const preview = jobs(source);
  const checkout = "      - uses: actions/checkout@";
  const exactSource = "          ref: ${{ github.sha }}";
  const before = preview.plan.indexOf(
    "      - name: Choose a preview-only build label (not a release tag)",
  );
  const gate = preview.plan.indexOf(
    "      - name: Check workflow contracts before starting preview builds",
  );
  const checkedOut = preview.plan.indexOf(checkout);
  const exact = preview.plan.indexOf(exactSource);
  assert.ok(checkedOut >= 0 && checkedOut < exact && exact < before);
  assert.ok(before < gate);
  assert.equal(
    preview.plan.slice(gate).trimEnd(),
    [
      "      - name: Check workflow contracts before starting preview builds",
      "        uses: actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38 # v6",
      "        with:",
      "          node-version-file: .node-version",
      "          package-manager-cache: false",
      "      - run: node --experimental-strip-types --test tests/workflows.test.ts",
      "        working-directory: web",
    ].join("\n"),
  );
  assert.match(preview.native, /^ {4}needs: plan$/m);
  assert.doesNotMatch(preview.native, /^ {4}if:/m);
}

test("every workflow keeps minimum permissions, fixed action commits and no PR-to-release credential path", () => {
  const files = readdirSync(root)
    .filter((v) => v.endsWith(".yml"))
    .sort();
  assert.deepEqual(files, Object.keys(policy).sort());
  for (const [file, [writers, secretNames]] of Object.entries(policy)) {
    const source = workflow(file);
    const sections = jobs(source);
    assert.doesNotMatch(
      source,
      /pull_request_target|id-token:\s*write|secrets:\s*inherit|\bsecrets\s*\[/i,
    );
    for (const permission of source.matchAll(/^\s+([a-z-]+):[ \t]*write\s*$/gm))
      assert.ok(
        permission[1] === "contents" ||
          (permission[1] === "actions" && file === "release-from-commit.yml"),
        file,
      );
    assert.deepEqual(
      Object.entries(sections)
        .filter(([, body]) => /contents:\s*write/.test(body))
        .map(([name]) => name)
        .sort(),
      writers,
      file,
    );
    assert.deepEqual(
      [
        ...new Set(
          Array.from(source.matchAll(/\bsecrets\.([A-Z0-9_]+)/gi), (m) => m[1]),
        ),
      ].sort(),
      secretNames,
      file,
    );
    assert.match(
      sections.workflow,
      file === "release-from-commit.yml"
        ? /permissions: \{\}/
        : file === "openwrt-feed.yml"
          ? /contents: write/
          : /contents: read/,
    );
    if (file !== "release-from-commit.yml")
      assert.doesNotMatch(source, /workflow_run/);
    if (file !== "ci.yml")
      assert.doesNotMatch(sections.workflow, /^ {2}pull_request:/m);
    for (const match of source.matchAll(/uses:\s*(\S+)/g)) {
      if (file === "release.yml" && match[1].startsWith("./")) {
        assert.match(
          match[1],
          /^\.\/\.github\/workflows\/(?:release-candidate|docker-hub|openwrt|openwrt-feed|release-nas)\.yml$/,
        );
      } else if (file === "release-preview.yml" && match[1].startsWith("./")) {
        assert.match(
          match[1],
          /^\.\/\.github\/workflows\/(?:release-candidate|docker-hub|openwrt)\.yml$/,
        );
      } else if (
        (file === "ci.yml" || file === "release-candidate.yml") &&
        match[1].startsWith("./")
      ) {
        assert.equal(match[1], "./.github/workflows/core-race.yml");
      } else assert.match(match[1], /^actions\/[a-z-]+@[a-f0-9]{40}$/);
    }
    const checkouts = source.match(/uses: actions\/checkout@/g)?.length ?? 0;
    const noCredentials =
      source.match(/persist-credentials: false/g)?.length ?? 0;
    // The two feed publishers push a branch from the dispatch checkout.
    assert.equal(
      noCredentials,
      checkouts -
        Number(
          file === "openwrt-feed.yml" || file === "openwrt-first-append.yml",
        ),
      file,
    );
    const node = source.match(/uses: actions\/setup-node@/g)?.length ?? 0;
    assert.equal(
      source.match(/package-manager-cache: false/g)?.length ?? 0,
      node,
      file,
    );
  }
  const dispatch = jobs(workflow("release-from-commit.yml"));
  assert.match(dispatch.workflow, /workflows: \[CI\]/);
  assert.match(dispatch.request, /github.event.workflow_run.event == 'push'/);
  assert.match(
    dispatch.request,
    /github.event.workflow_run.head_repository.id == github.event.repository.id/,
  );
  assert.match(
    dispatch.request,
    /github.event.workflow_run.head_branch == 'main'/,
  );
  assert.match(dispatch.request, /actions: write/);
  assert.match(dispatch.request, /ref: \$\{\{ github.sha \}\}/);
  const previewSource = workflow("release-preview.yml");
  assertPreviewPlanContracts(previewSource);
  const preview = jobs(previewSource);
  assert.match(preview.workflow, /push:\n {4}branches: \[main\]/);
  assert.deepEqual(Object.keys(preview).sort(), [
    "docker-build",
    "nas",
    "native",
    "openwrt",
    "plan",
    "workflow",
  ]);
  for (const name of ["native", "openwrt", "docker-build"]) {
    assert.match(preview[name], /publish: false/);
    assert.doesNotMatch(preview[name], /publish: true|secrets[.:]/);
  }
  const release = jobs(workflow("release.yml"));
  assert.match(release.workflow, /push:\n {4}tags: \['v\*'\]/);
  assert.match(release.plan, /EVENT_CREATED:.*github.event.created/);
  assertReleaseCredentials(release);
  for (const name of [
    "draft",
    "publish",
    "docker-publish",
    "feed",
    "https-review",
  ]) {
    assert.ok(release[name].includes(automatedTag));
    if (name === "draft" || name === "publish")
      assert.match(release[name], /environment: happy-release/);
    else if (name === "https-review")
      assert.match(release[name], /environment: linux-https-review/);
    else if (name === "docker-publish")
      assert.match(release[name], /publish: true/);
    else
      assert.match(
        release[name],
        /uses: \.\/\.github\/workflows\/openwrt-feed\.yml/,
      );
  }
  const hub = jobs(workflow("docker-hub.yml"));
  assert.doesNotMatch(hub.build, /secrets\./);
  const calledAutomatedTag = automatedTag.replace(
    "github.event.inputs.automated == 'true'",
    "inputs.automated_release",
  );
  assert.ok(
    hub.publish.includes("if: inputs.publish && " + calledAutomatedTag),
  );
  assert.match(hub.publish, /environment: happy-release/);
  const signing = jobs(workflow("openwrt.yml")).packages;
  assert.doesNotMatch(jobs(workflow("openwrt.yml")).native, /secrets\./);
  assert.match(signing, /environment: .+inputs\.publish && 'openwrt-signing'/);
  const [beforeSign, signAndAfter] = signing.split("\n        id: sign\n");
  assert.doesNotMatch(beforeSign, /secrets\./);
  const [sign, afterSign] = signAndAfter.split("\n      - ", 2);
  assert.match(sign, /secrets\.OPENWRT_APK_PRIVATE_B64/);
  assert.doesNotMatch(afterSign, /secrets\./);

  assert.ok(
    signing.includes(
      "if: inputs.publish && " +
        automatedTag +
        " && github.ref == format('refs/tags/{0}', inputs.version)",
    ),
  );
  const feed = jobs(workflow("openwrt-feed.yml")).publish;
  assert.ok(
    feed.includes(
      "if: " +
        automatedTag +
        " && github.ref == format('refs/tags/{0}', inputs.version)",
    ),
  );
  assert.match(feed, /environment: openwrt-feed/);
  assert.match(feed, /persist-credentials: true/);
});

test("the first-release append is a manual run: signing alone reads the keys and nothing outward runs by default", () => {
  const source = workflow("openwrt-first-append.yml");
  const [head, body] = source.split("\njobs:\n");
  assert.ok(body);
  assert.match(head, /^on:\n {2}workflow_dispatch:\n/m);
  assert.doesNotMatch(
    head,
    /^ {2}(push|pull_request|pull_request_target|workflow_run|schedule):/m,
  );
  const append = jobs(source);
  // Rebuilding the original commit never holds a key.
  assert.doesNotMatch(append.native, /secrets\.|environment:/);
  assert.match(
    append.native,
    /if: github\.repository == 'huluohu\/Happy' && github\.ref == 'refs\/heads\/main'/,
  );
  // Signing needs the explicit publish input; only its sign step names keys.
  assert.match(
    append.packages,
    /^ {4}if: inputs\.publish && inputs\.resume_from_run == ''$/m,
  );
  assert.match(append.packages, /^ {4}environment: openwrt-signing$/m);
  const [beforeSign, signAndAfter] = append.packages.split(
    "\n        id: sign\n",
  );
  assert.doesNotMatch(beforeSign, /secrets\./);
  const [sign, afterSign] = signAndAfter.split("\n      - ", 2);
  for (const name of openwrtSecrets)
    assert.ok(sign.includes("secrets." + name), name);
  assert.doesNotMatch(afterSign, /secrets\./);
  // Every outward step runs behind its environment with the run token only.
  assert.match(append.append, /^ {4}environment: happy-release$/m);
  assert.match(append.append, /APPEND_UPLOAD: 'true'/);
  assert.match(append.feed, /^ {4}environment: openwrt-feed$/m);
  assert.match(append.feed, /persist-credentials: true/);
  for (const name of ["append", "feed-plan", "feed"])
    assert.doesNotMatch(append[name], /secrets\./);
  // A resumed run never rebuilds, signs or uploads again; it only plans and
  // publishes the signed feed of the earlier run.
  assert.match(
    head,
    /resume_from_run:\n(?: {8}.*\n)*? {8}required: false\n {8}type: string\n {8}default: ''\n/,
  );
  assert.match(
    head,
    /resume_feed_sha256:\n(?: {8}.*\n)*? {8}required: false\n {8}type: string\n {8}default: ''\n/,
  );
  assert.match(append.native, /&& inputs\.resume_from_run == ''$/m);
  for (const name of ["feed-plan", "feed"]) {
    assert.match(append[name], /^ {4}if: always\(\) && inputs\.publish/m);
    assert.match(
      append[name],
      /run-id: \$\{\{ inputs\.resume_from_run \|\| github\.run_id \}\}/,
    );
    // The tool revalidates the original commit's worktree before every command.
    assert.match(append[name], /run: python3 -IB "\$TOOL" append-source\n/);
  }
  // Planning binds the Release downloads to the feed, so it reads both artifacts.
  assert.equal(
    append["feed-plan"].split("actions/download-artifact@").length,
    3,
  );
  assert.match(
    append["feed-plan"],
    /path: \$\{\{ runner\.temp \}\}\/openwrt-release\n/,
  );
});

test("formal secret bridge cannot be repurposed to a dry run, another job or another secret", () => {
  const release = jobs(workflow("release.yml"));
  const docker = "docker-publish";
  const cases = [
    ...[
      "github.event.created",
      "!github.event.deleted",
      "!github.event.forced",
      "github.actor == 'github-actions[bot]'",
      "github.event.inputs.automated == 'true'",
    ].map(
      (guard) => ["openwrt", release.openwrt.replace(guard, "true")] as const,
    ),
    [
      "openwrt",
      release.openwrt.replace(
        "secrets.OPENWRT_APK_PRIVATE_B64",
        "secrets.OPENWRT_IPK_PRIVATE_B64",
      ),
    ],
    [
      docker,
      release[docker].replace(
        "github.event_name == 'push'",
        "github.event_name != 'push'",
      ),
    ],
    [
      docker,
      release[docker].replace(
        / {4}secrets:\n(?: {6}DOCKERHUB_.+\n){2}/,
        "    secrets: inherit\n",
      ),
    ],
    [
      "docker-build",
      release["docker-build"] +
        "    env:\n      TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n",
    ],
  ] as const;
  for (const [job, changed] of cases) {
    assert.notEqual(changed, release[job]);
    assert.throws(
      () => assertReleaseCredentials({ ...release, [job]: changed }),
      { code: "ERR_ASSERTION" },
    );
  }
});

function assertTrialArtifact(source: string) {
  const preview = jobs(source)["docker-preview"];
  assert.ok(preview);
  assert.match(preview, /needs: checks/);
  assert.match(
    preview,
    /if: github.event_name == 'pull_request' \|\| github.event_name == 'workflow_dispatch'/,
  );
  const build = preview.indexOf("docker build --platform linux/amd64");
  const privateFiles = preview.indexOf("scripts/check-docker-private-files.py");
  const websocket = preview.indexOf("scripts/business-network-fixture_test.go");
  const lifecycle = preview.indexOf("scripts/check-docker-deployment.py");
  const exportStep = preview.indexOf(
    "      - name: Export verified image only",
  );
  const uploadStep = preview.indexOf(
    "      - name: Retain short-lived trial files for one day",
  );
  assert.ok(build >= 0 && build < privateFiles && privateFiles < websocket);
  assert.ok(
    websocket < lifecycle && lifecycle < exportStep && exportStep < uploadStep,
  );
  const tail = preview.slice(exportStep);
  const gates = preview.slice(0, exportStep);
  assert.equal((gates.match(/\bif:/g) || []).length, 1);
  const beforeBuild = preview.slice(0, build);
  assert.match(
    beforeBuild,
    /^ {6}- run: docker compose --project-directory "\$PWD" -f docker\/compose\/source\.yml config -q$/m,
  );
  const hubGate = beforeBuild
    .split(/^ {6}- /m)
    .find((step) =>
      step.startsWith(
        "name: Keep the Hub single-file model and existing project equivalent\n",
      ),
    );
  assert.ok(
    hubGate,
    "the public single-Compose contract is required before build",
  );
  for (const command of [
    'parser="$RUNNER_TEMP/happy-compose-parser"',
    `printf '%s\\n' '#!/bin/sh' 'exec docker compose "$@"' > "$parser"`,
    'chmod 700 "$parser"',
    'export HAPPY_COMPOSE_PARSER="$parser"',
    "python3 -IB scripts/test-docker-hub-install.py",
    "python3 -IB scripts/test-docker-hub-review.py",
  ])
    assert.ok(hubGate.split("\n").includes("          " + command), command);
  for (const gate of [
    "python3 scripts/test-ingress-profile.py",
    "python3 scripts/check-ingress-profile.py",
    'python3 scripts/check-docker-private-files.py --image "$(cat "$RUNNER_TEMP/happy-built-image.id")"',
    "sh scripts/go.sh test -race scripts/business-network-fixture.go scripts/business-network-fixture_test.go",
    "CGO_ENABLED=0 GOOS=linux GOARCH=amd64 sh scripts/go.sh build -o bin/network-fixture/network-fixture scripts/business-network-fixture.go",
    'python3 scripts/check-docker-deployment.py --image happy-docker-check:amd64 --network-fixture bin/network-fixture/network-fixture --loopback-ingress --tested-image-id-file "$RUNNER_TEMP/happy-tested-image.id"',
  ])
    assert.ok(gates.includes(gate));
  assert.doesNotMatch(preview, /always\(\)|continue-on-error/);
  assert.equal((tail.match(/if: success\(\)/g) || []).length, 2);
  assert.match(
    gates,
    /docker image inspect --format '\{\{\.Id\}\}' happy-docker-check:amd64 > "\$RUNNER_TEMP\/happy-built-image\.id"/,
  );
  assert.ok(
    tail.includes(
      'test "$(cat "$RUNNER_TEMP/happy-built-image.id")" = "$(cat "$RUNNER_TEMP/happy-tested-image.id")"',
    ),
  );
  assert.ok(
    tail.indexOf('test "$(cat') <
      tail.indexOf("python3 -B scripts/export-docker-trial.py"),
  );
  assert.match(
    preview,
    /--label "org.opencontainers.image.revision=\$\{\{ github.sha \}\}"/,
  );
  assert.match(
    preview,
    /--label "org.opencontainers.image.source=https:\/\/github.com\/\$\{\{ github.repository \}\}"/,
  );
  assert.match(tail, /--image-id-file "\$RUNNER_TEMP\/happy-tested-image.id"/);
  for (const input of ["sha", "repository", "run_id", "run_attempt"])
    assert.ok(tail.includes(`github.${input}`));
  assert.match(
    tail,
    /actions\/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f/,
  );
  assert.match(
    tail,
    /name: happy-docker-trial-\$\{\{ github.sha \}\}-\$\{\{ github.run_id \}\}-\$\{\{ github.run_attempt \}\}/,
  );
  assert.match(tail, /retention-days: 1\n/);
  assert.match(tail, /if-no-files-found: error\n/);
  assert.match(tail, /overwrite: false\n/);
  assert.match(tail, /include-hidden-files: false\n/);
  assert.deepEqual(
    tail.split("          path: |\n")[1]?.trimEnd().split("\n"),
    ["happy-image.tar", "manifest.json", "SHA256SUMS", "LOAD.md"].map(
      (name) => "            ${{ runner.temp }}/happy-docker-trial/" + name,
    ),
  );
  assert.match(
    gates,
    /^ {6}- run: python3 -B scripts\/test-export-docker-trial\.py$/m,
  );
}

test("short-lived trial image artifact follows successful Docker gates with exact bounded files", () => {
  assertTrialArtifact(workflow("ci.yml"));
});

test("Docker trial workflow contract detects lost Compose checks or an expanded artifact", () => {
  const dispatch = jobs(workflow("release-from-commit.yml"));
  assert.match(dispatch.workflow, /workflows: \[CI\]/);
  assert.match(dispatch.request, /github.event.workflow_run.event == 'push'/);
  assert.match(
    dispatch.request,
    /github.event.workflow_run.head_repository.id == github.event.repository.id/,
  );
  assert.match(
    dispatch.request,
    /github.event.workflow_run.head_branch == 'main'/,
  );
  assert.match(dispatch.request, /actions: write/);
  assert.match(dispatch.request, /ref: \$\{\{ github.sha \}\}/);
  const previewSource = workflow("release-preview.yml");
  const testStep =
    "      - run: node --experimental-strip-types --test tests/workflows.test.ts";
  const plan = jobs(previewSource).plan;
  const gate = plan.slice(
    plan.indexOf(
      "      - name: Check workflow contracts before starting preview builds",
    ),
  );
  const label = "      - name: Choose a preview-only build label";
  for (const altered of [
    previewSource.replace(gate, "").replace(label, gate + "\n" + label),
    previewSource.replace(testStep, "      - run: npm test"),
    previewSource.replace(
      testStep,
      testStep + "\n        continue-on-error: true",
    ),
    previewSource.replace("    needs: plan\n", "    needs: []\n"),
  ]) {
    assert.notEqual(altered, previewSource);
    assert.throws(() => assertPreviewPlanContracts(altered), {
      code: "ERR_ASSERTION",
    });
  }
  const source = workflow("ci.yml");
  const trial = jobs(source)["docker-preview"];
  assert.ok(trial);
  for (const [before, after] of [
    ["-f docker/compose/source.yml config -q", "config -q"],
    ["export HAPPY_COMPOSE_PARSER=", "# export HAPPY_COMPOSE_PARSER="],
    [
      "python3 -IB scripts/test-docker-hub-install.py",
      "# python3 -IB scripts/test-docker-hub-install.py",
    ],
    [
      "python3 -IB scripts/test-docker-hub-review.py",
      "# python3 -IB scripts/test-docker-hub-review.py",
    ],
    ["happy-docker-trial/LOAD.md", "happy-docker-trial/**"],
  ]) {
    const changedTrial = trial.replace(before, after);
    assert.notEqual(changedTrial, trial, before);
    const changed = source.replace(trial, () => changedTrial);
    assert.notEqual(changed, source);
    assert.throws(() => assertTrialArtifact(changed), {
      code: "ERR_ASSERTION",
    });
  }
});

function assertPairedRestoreQuality(source: string) {
  const { quality } = jobs(source);
  assert.ok(quality);
  const step = quality
    .split(/^ {6}- /m)
    .find((candidate) =>
      candidate.startsWith(
        "name: Isolated Docker pair recovery (render and owned fixtures only)\n",
      ),
    );
  assert.ok(step);
  assert.doesNotMatch(step, /^\s*(?:if|continue-on-error):/m);
  for (const command of [
    'export HAPPY_COMPOSE_PARSER="$fixture/compose-render"',
    'export HAPPY_PAIR_NATIVE_FIXTURE="$fixture/native-fixture"',
    'cc -Wall -Wextra -Werror -o "$HAPPY_PAIR_NATIVE_FIXTURE" scripts/fixtures/paired-restore-native.c',
    '[ "$7" = config ] || exit 64',
    "--format:json|--hash:happy) ;;",
    '--host "unix://$fixture/no-daemon.sock" compose "$@"',
    "python3 -IBS scripts/test-paired-restore-hub.py -v",
  ])
    assert.ok(step.includes(command), command);
  return step;
}

test("ordinary CI quality requires the isolated, render-only paired restore fixture", () => {
  const source = workflow("ci.yml");
  const fixture = assertPairedRestoreQuality(source);
  for (const command of [
    '[ "$7" = config ] || exit 64',
    "python3 -IBS scripts/test-paired-restore-hub.py -v",
  ]) {
    const damaged = source.replace(fixture, () => fixture.replace(command, ""));
    assert.notEqual(damaged, source, command);
    assert.throws(() => assertPairedRestoreQuality(damaged), {
      code: "ERR_ASSERTION",
    });
    assertTrialArtifact(damaged);
  }
});

test("official grpc interoperability remains an explicit required nested-module gate", () => {
  const { quality, checks } = jobs(workflow("ci.yml"));
  assert.ok(quality);
  assert.ok(checks);
  const steps = quality.split(/^ {6}- /m);
  const index = steps.findIndex((step) =>
    step.includes("working-directory: tests/grpc-interop"),
  );
  const gate = steps[index];
  assert.ok(gate);
  assert.match(
    steps[index - 1] ?? "",
    /sh scripts\/check\.sh --hosted-preview-core-native-web-complete/,
  );
  assert.match(steps[index + 1] ?? "", /Private synthetic browser fixture/);
  assert.doesNotMatch(gate, /\bif:/);
  assert.match(gate, /GOENV: 'off'/);
  assert.match(gate, /GOWORK: 'off'/);
  assert.match(gate, /GOFLAGS: .?-mod=readonly/);
  assert.ok(gate.includes('test "$(go env GOMOD)" = "$PWD/go.mod"'));
  assert.match(gate, /go test -race -count=1 -timeout=90s \.\/\.\.\./);
  assert.doesNotMatch(quality, /^ {4}(?:if|needs|permissions):/m);
  assert.match(
    checks,
    /^ {4}needs: \[core-race, quality, native-quality, web-quality\]$/m,
  );
  assert.match(checks, /^ {4}permissions: \{\}$/m);
  assert.ok(checks.includes("always() && !cancelled()"));
  for (const [envName, jobName] of [
    ["CORE_RACE_RESULT", "core-race"],
    ["QUALITY_RESULT", "quality"],
    ["NATIVE_RESULT", "native-quality"],
    ["WEB_RESULT", "web-quality"],
  ]) {
    assert.ok(
      checks.includes(envName + ": ${{ needs." + jobName + ".result }}"),
    );
    assert.ok(checks.includes('[ "$' + envName + '" != success ]'));
  }
  assert.doesNotMatch(quality + checks, /continue-on-error/);
});

test("ordinary CI rejects invalid workflows before expensive build gates", () => {
  const quality = jobs(workflow("ci.yml")).quality;
  const go = quality.indexOf("uses: actions/setup-go@");
  const lint = quality.indexOf("- name: Workflow syntax");
  const dependencies = quality.indexOf("- run: npm ci --ignore-scripts");
  const matrix = quality.indexOf("- name: Compile matrix only;");
  assert.ok(go >= 0 && go < lint);
  assert.ok(lint < dependencies && dependencies < matrix);
});

test("release candidate binds privileged OpenWrt fixture opt-in to the exact automated tag", () => {
  const candidate = jobs(workflow("release-candidate.yml")).candidate;
  const [start, end] = [
    candidate.indexOf("HAPPY_TEST_OPENWRT_AUTOMATED_TAG:"),
    candidate.indexOf("HAPPY_TEST_OPENWRT_HOSTED_ACTOR:"),
  ];
  assert.ok(start >= 0 && end > start);
  const automated = candidate.slice(start, end);
  for (const check of [
    "runner.environment == 'github-hosted'",
    "github.repository == 'huluohu/Happy'",
    "github.event_name == 'workflow_dispatch'",
    "github.actor == 'github-actions[bot]'",
    "inputs.automated_release && !inputs.main_preview",
    "github.ref == format('refs/tags/{0}', inputs.version)",
  ])
    assert.ok(automated.includes(check), check);
  assert.doesNotMatch(automated, /GITHUB_REF_PROTECTED|secrets[.:]/);
});

test("Docker first release follows only a canonical main push and keeps secrets out of the build", () => {
  const w = jobs(workflow("docker-first-release.yml"));
  assert.match(w.workflow, /push:\n {4}branches: \[main\]/);
  assert.doesNotMatch(
    w.workflow,
    /workflow_dispatch|pull_request|workflow_run/,
  );
  assert.match(w.build, /github\.repository == 'huluohu\/Happy'/);
  assert.match(w.build, /!github\.event\.forced/);
  assert.doesNotMatch(w.build, /\bsecrets\./);
  assert.match(w.publish, /needs: build/);
  assert.match(w.publish, /environment: happy-release/);
  assert.match(w.publish, /run-id: \$\{\{ github\.run_id \}\}/);
  assert.match(
    w.publish,
    /artifact-ids: \$\{\{ needs\.build\.outputs\.id \}\}/,
  );
  const [preflight, commit] = w.publish.split(
    "      - name: Push and read both platforms anonymously",
  );
  assert.match(preflight, /publish-docker-followup\.py verify/);
  assert.doesNotMatch(preflight, /\bsecrets\./);
  assert.match(commit, /publish-docker-followup\.py publish/);
  assert.equal(commit.match(/\bsecrets\./g)?.length, 2);
});

test("Linux first release is a push-only, credential-independent two-job flow", () => {
  const w = jobs(workflow("linux-first-release.yml"));
  assert.match(
    w.workflow,
    /push:\n {4}branches: \[main\]\n {4}paths: \[.github\/workflows\/linux-first-release\.yml\]/,
  );
  assert.doesNotMatch(
    w.workflow,
    /workflow_dispatch|pull_request|workflow_run/,
  );
  assert.match(w.prepare, /github\.repository == 'huluohu\/Happy'/);
  assert.match(w.prepare, /!github\.event\.forced/);
  assert.match(w.prepare, /publish-linux-first\.py assemble/);
  assert.doesNotMatch(w.prepare, /contents:\s*write|\bsecrets\./);
  assert.match(w.publish, /needs: prepare/);
  assert.match(w.publish, /contents: write/);
  assert.match(w.publish, /run-id: \$\{\{ github\.run_id \}\}/);
  assert.match(
    w.publish,
    /artifact-ids: \$\{\{ needs\.prepare\.outputs\.artifact \}\}/,
  );
  assert.doesNotMatch(w.publish, /environment:|\bsecrets\./);
  assert.match(w.publish, /publish-linux-first\.py publish/);
});
