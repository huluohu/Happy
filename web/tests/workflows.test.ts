import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
const root = new URL("../../.github/workflows/", import.meta.url);
const policy = {
  "ci.yml": [[], []],
  "core-race.yml": [[], []],
  "docker-hub.yml": [[], ["DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME"]],
  "extended.yml": [[], []],
  "openwrt-feed.yml": [["workflow"], []],
  "openwrt.yml": [
    [],
    [
      "OPENWRT_APK_PRIVATE_B64",
      "OPENWRT_INDEX_PRIVATE_B64",
      "OPENWRT_IPK_PRIVATE_B64",
    ],
  ],
  "release-candidate.yml": [[], []],
  "release-preview.yml": [[], []],
  "release.yml": [
    ["draft", "feed", "publish"],
    ["HAPPY_LINUX_HTTPS_REVIEW_SIGNATURE"],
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
      /pull_request_target|workflow_run|id-token:\s*write|secrets:\s*inherit/,
    );
    for (const permission of source.matchAll(/^\s+([a-z-]+):[ \t]*write\s*$/gm))
      assert.equal(permission[1], "contents", file);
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
          Array.from(source.matchAll(/secrets\.([A-Z0-9_]+)/g), (m) => m[1]),
        ),
      ].sort(),
      secretNames,
      file,
    );
    assert.match(
      sections.workflow,
      file === "openwrt-feed.yml" ? /contents: write/ : /contents: read/,
    );
    if (file !== "ci.yml")
      assert.doesNotMatch(sections.workflow, /^ {2}pull_request:/m);
    for (const match of source.matchAll(/uses:\s*(\S+)/g)) {
      if (file === "release.yml" && match[1].startsWith("./")) {
        assert.match(
          match[1],
          /^\.\/\.github\/workflows\/(?:release-candidate|docker-hub|openwrt|openwrt-feed)\.yml$/,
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
    assert.equal(
      noCredentials,
      checkouts - Number(file === "openwrt-feed.yml"),
      file,
    );
    const node = source.match(/uses: actions\/setup-node@/g)?.length ?? 0;
    assert.equal(
      source.match(/package-manager-cache: false/g)?.length ?? 0,
      node,
      file,
    );
  }
  const preview = jobs(workflow("release-preview.yml"));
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
    assert.doesNotMatch(preview[name], /publish: true|secrets\./);
  }
  const release = jobs(workflow("release.yml"));
  assert.match(release.workflow, /push:\n {4}tags: \['v\*'\]/);
  assert.match(release.plan, /EVENT_CREATED:.*github.event.created/);
  for (const [name, body] of Object.entries(release)) {
    if (name === "https-review") {
      assert.match(
        body,
        /REVIEW_SIGNATURE:.*secrets\.HAPPY_LINUX_HTTPS_REVIEW_SIGNATURE/,
      );
    } else if (name === "plan" || name === "collect") {
      assert.match(
        body,
        /FALLBACK:.*secrets\.HAPPY_LINUX_HTTPS_REVIEW_SIGNATURE != ''/,
      );
      assert.equal(body.match(/secrets\./g)?.length, 1);
    } else assert.doesNotMatch(body, /secrets\./);
  }
  for (const name of [
    "draft",
    "publish",
    "docker-publish",
    "feed",
    "https-review",
  ]) {
    assert.match(release[name], /github.event_name == 'push'/);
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
  assert.match(
    hub.publish,
    /if: inputs\.publish && github\.event_name == 'push' && github\.ref_type == 'tag' && github\.ref_protected && github\.repository == 'huluohu\/Happy'/,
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

  assert.match(
    signing,
    /id: sign\n {8}if: inputs\.publish && github\.event_name == 'push' && github\.ref_protected && github\.ref == format\('refs\/tags\/\{0\}', inputs\.version\)/,
  );
  const feed = jobs(workflow("openwrt-feed.yml")).publish;
  assert.match(
    feed,
    /if: github\.event_name == 'push' && github\.ref_protected && github\.ref == format\('refs\/tags\/\{0\}', inputs\.version\)/,
  );
  assert.match(feed, /environment: openwrt-feed/);
  assert.match(feed, /persist-credentials: true/);
});

test("short-lived trial image artifact follows successful Docker gates with exact bounded files", () => {
  const source = readFileSync(new URL("ci.yml", root), "utf8");
  const preview = source.slice(source.indexOf("  docker-preview:"));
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
  for (const gate of [
    "docker compose config -q",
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
  assert.match(source, /python3 -B scripts\/test-export-docker-trial.py/);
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
    /sh scripts\/check\.sh --hosted-core-complete/,
  );
  assert.match(steps[index + 1] ?? "", /Private synthetic browser fixture/);
  assert.doesNotMatch(gate, /\bif:/);
  assert.match(gate, /GOENV: 'off'/);
  assert.match(gate, /GOWORK: 'off'/);
  assert.match(gate, /GOFLAGS: .?-mod=readonly/);
  assert.ok(gate.includes('test "$(go env GOMOD)" = "$PWD/go.mod"'));
  assert.match(gate, /go test -race -count=1 -timeout=90s \.\/\.\.\./);
  assert.doesNotMatch(quality, /^ {4}(?:if|needs|permissions):/m);
  assert.match(checks, /^ {4}needs: \[core-race, quality\]$/m);
  assert.match(checks, /^ {4}permissions: \{\}$/m);
  assert.ok(checks.includes("always() && !cancelled()"));
  assert.ok(checks.includes("CORE_RACE_RESULT: ${{ needs.core-race.result }}"));
  assert.ok(checks.includes("QUALITY_RESULT: ${{ needs.quality.result }}"));
  assert.ok(
    checks.includes(
      '$CORE_RACE_RESULT" != success ] || [ "$QUALITY_RESULT" != success',
    ),
  );
  assert.doesNotMatch(quality + checks, /continue-on-error/);
});
