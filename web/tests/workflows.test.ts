import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
const root = new URL("../../.github/workflows/", import.meta.url);
test("every workflow keeps minimum permissions, fixed action commits and no PR-to-release credential path", () => {
  const files = readdirSync(root).filter((v) => v.endsWith(".yml"));
  assert.equal(files.length, 3);
  for (const f of files) {
    const source = readFileSync(new URL(f, root), "utf8");
    assert.match(source, /contents: read/);
    assert.match(source, /persist-credentials: false/);
    assert.match(source, /package-manager-cache: false/);
    assert.doesNotMatch(
      source,
      /pull_request_target|workflow_run|secrets\.|contents: write|id-token: write/,
    );
    for (const match of source.matchAll(/uses:\s*(\S+)/g))
      assert.match(match[1], /^actions\/[a-z-]+@[a-f0-9]{40}$/);
  }
});

test("private image artifact follows successful Docker gates with exact bounded files", () => {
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
    "      - name: Retain private trial files for one day",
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
    "python3 scripts/check-docker-private-files.py --image happy-docker-check:amd64",
    "sh scripts/go.sh test -race scripts/business-network-fixture.go scripts/business-network-fixture_test.go",
    "CGO_ENABLED=0 GOOS=linux GOARCH=amd64 sh scripts/go.sh build -o bin/network-fixture/network-fixture scripts/business-network-fixture.go",
    "python3 scripts/check-docker-deployment.py --image happy-docker-check:amd64 --network-fixture bin/network-fixture/network-fixture --loopback-ingress",
  ])
    assert.ok(gates.includes(gate));
  assert.doesNotMatch(preview, /always\(\)|continue-on-error/);
  assert.equal((tail.match(/if: success\(\)/g) || []).length, 2);
  assert.match(preview, /--iidfile "\$RUNNER_TEMP\/happy-tested-image.id"/);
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
    /actions\/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9/,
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
  const source = readFileSync(new URL("ci.yml", root), "utf8");
  const checks = source.slice(
    source.indexOf("  checks:"),
    source.indexOf("  docker-preview:"),
  );
  assert.match(checks, /working-directory: tests\/grpc-interop/);
  assert.match(checks, /go test -race -count=1 -timeout=90s \.\/\.\.\./);
  assert.doesNotMatch(checks, /continue-on-error/);
});
