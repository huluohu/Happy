// Execute exact complete App functions and watcher declarations with real renderer,
// projection and BlobArtifact. Refs/watch delivery/DOM are modeled, not mounted Vue.
// These checks do not qualify Vue scheduling, browser geometry, AX or native saves.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { runInNewContext } from "node:vm";
import { renderJobPageCSV } from "../src/job-history-export.ts";
import { jobHistoryPage as projectJobHistory } from "../src/job-history-model.ts";
import { BlobArtifact } from "../src/download-artifact.ts";
import { SessionWorkspace } from "../src/login-model.ts";
import { messages, localeKeys } from "../src/locales.ts";
const source = readFileSync(new URL("../src/App.vue", import.meta.url), "utf8");
const script = source
  .split('<script setup lang="ts">')[1]!
  .split("</script>")[0]!;
function extract(name: string) {
  const matches = [
    ...script.matchAll(
      new RegExp(`^(?:async )?function ${name}\\([^]*?^}`, "gm"),
    ),
  ];
  assert.equal(
    matches.length,
    1,
    `ABSENCE RED: expected actual complete App ${name}`,
  );
  return matches[0]![0];
}
const ref = <T>(value: T) => ({ value });
const jobs = (count: number) =>
  Array.from({ length: count }, (_, i) => ({
    id: `job-${String(i).padStart(8, "0")}-hidden-tail`,
    service: "docs",
    status: "succeeded",
    code: "",
    version: i,
    at: i % 2 ? "2026-11-10T12:00:00.123456789+02:00" : "2026-11-10T13:00:00Z",
  }));
function setup(count = 41) {
  const state = ref({
    jobs: jobs(count),
    identityVersion: 7,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canWrite: false,
  });
  const authenticated = ref(true),
    tab = ref("history"),
    historyView = ref("audit");
  const sessionStamp = ref(state.value.sessionStamp),
    sessionViewKey = ref(
      state.value.sessionStamp + "." + state.value.ownerStamp,
    );
  const jobHistoryPage = ref(1),
    jobHistoryCriteria = { service: "", status: "", idPrefix: "" };
  let reads = 0,
    throwsURL = false,
    focused = 0;
  let unmount: () => void = () => {
    throw Error("unmount callback missing");
  };
  const blobs: Blob[] = [],
    revoked: string[] = [],
    watches: {
      get: unknown;
      callback: (...args: unknown[]) => void;
      options: { flush?: string };
    }[] = [];
  const workspace = new SessionWorkspace(
    () => ({}),
    () => {},
    () => ({}),
  );
  workspace.adopt(state.value);
  const jobHistory = {
    get value() {
      reads++;
      return projectJobHistory(
        state.value.jobs,
        jobHistoryCriteria,
        jobHistoryPage.value,
      );
    },
  };
  const auditPageActor = ref("fixture-auditor");
  const auditArtifact = ref({ content: "audit bytes" }),
    auditDownload = { url: "blob:audit" };
  const auditPager = {
    reset() {},
    invalidate() {},
    page: {},
    active: {},
    error: "",
    loading: false,
  };
  const prefs = { locale: "en", theme: "molin" };
  const input = {
    focus() {
      focused++;
    },
  };
  const declarations = script.match(
    /^const jobHistoryDownload =[^]*?^let jobHistoryActive = true;/m,
  )?.[0];
  assert.ok(declarations, "ABSENCE RED: actual job artifact declarations");
  const watchDeclarations = [
    ...script.matchAll(/^watch\([^]*?^(?:\);|\}\);)/gm),
  ]
    .map((m) => m[0])
    .filter(
      (s) =>
        s.includes("clearJobHistoryArtifact") ||
        s.includes("resetJobHistory()") ||
        s.includes("jobHistory.value.page"),
    );
  const unmountDeclaration = script.match(
    /^onUnmounted\(\(\) => \{\n {2}sessionState.invalidate\(\);[^]*?^\}\);/m,
  )?.[0];
  assert.ok(unmountDeclaration, "actual complete App unmount callback");
  const functions = [
    "clearJobHistoryArtifact",
    "generateJobHistoryExport",
    "resetJobHistory",
    "clearJobHistory",
    "clearJobHistoryField",
  ]
    .map(extract)
    .join("\n");
  // Bind only the real owner's public URL dependency. Its default URL belongs
  // to the imported module's realm, not to this VM's global object.
  const urlOwner = {
    createObjectURL(blob: Blob) {
      if (throwsURL) throw Error("synthetic URL failure");
      blobs.push(blob);
      return `blob:job-${blobs.length}`;
    },
    revokeObjectURL(url: string) {
      revoked.push(url);
    },
  };
  const context = {
    ref,
    reactive: <T>(v: T) => v,
    BlobArtifact: BlobArtifact.bind(null, urlOwner),
    Blob,
    Error,
    renderJobPageCSV,
    jobHistory,
    state,
    workspace,
    authenticated,
    tab,
    historyView,
    sessionStamp,
    sessionViewKey,
    jobHistoryPage,
    jobHistoryCriteria,
    prefs,
    auditPageActor,
    auditArtifact,
    auditDownload,
    auditPager,
    auditExportFormat: ref("csv"),
    clearAuditArtifact() {},
    auditNeedsSearch: false,
    searchAudit() {},
    sessionState: { invalidate() {} },
    modeGate: { invalidate() {} },
    authAttempts: { invalidate() {} },
    sessionChannel: null,
    onUnmounted(callback: () => void) {
      unmount = callback;
    },
    hasJobHistoryCriteria: {
      get value() {
        return Object.values(jobHistoryCriteria).some(Boolean);
      },
    },
    jobHistoryServiceInput: ref(input),
    jobHistoryPrefixInput: ref(input),
    document: {
      getElementById() {
        return input;
      },
    },
    watch(
      get: unknown,
      callback: (...args: unknown[]) => void,
      options: { flush?: string },
    ) {
      watches.push({ get, callback, options });
    },
  };
  const h = runInNewContext(
    stripTypeScriptTypes(
      declarations +
        "\n" +
        functions +
        "\n" +
        watchDeclarations.join("\n") +
        "\n" +
        unmountDeclaration +
        `\n({ clearJobHistoryArtifact, generateJobHistoryExport, resetJobHistory, clearJobHistory, clearJobHistoryField, jobHistoryArtifact, jobHistoryDownload, jobHistoryExportError })`,
    ),
    context,
  );
  assert.equal(
    watches.length,
    watchDeclarations.length,
    "one captured callback per complete watcher declaration",
  );
  return {
    ...h,
    unmount: () => unmount(),
    state,
    authenticated,
    tab,
    historyView,
    workspace,
    sessionStamp,
    sessionViewKey,
    jobHistoryPage,
    jobHistoryCriteria,
    prefs,
    auditPageActor,
    auditArtifact,
    auditDownload,
    auditPager,
    blobs,
    revoked,
    watches,
    get reads() {
      return reads;
    },
    get focused() {
      return focused;
    },
    failURL() {
      throwsURL = true;
    },
    changeWatch(needle: string, ...args: unknown[]) {
      const declarations = watchDeclarations.filter((s) => s.includes(needle));
      assert.equal(declarations.length, 1, `one actual watcher for ${needle}`);
      const index = watchDeclarations.indexOf(declarations[0]!);
      assert.equal(
        watches[index]!.options.flush,
        "sync",
        "cleanup must be synchronous",
      );
      watches[index]!.callback(...args);
    },
  };
}
function prepared(h: ReturnType<typeof setup>) {
  h.generateJobHistoryExport();
  assert.ok(
    h.jobHistoryArtifact.value,
    "BEHAVIOR RED: complete artifact published",
  );
  assert.match(h.jobHistoryDownload.url, /^blob:job-/);
}
function cleared(h: ReturnType<typeof setup>) {
  assert.equal(h.jobHistoryArtifact.value, null);
  assert.equal(h.jobHistoryDownload.url, "");
}

test("actual handlers generate only current page in reverse append order and detach selected bytes", async () => {
  const h = setup();
  h.jobHistoryPage.value = 2;
  prepared(h);
  assert.equal(h.reads, 1, "copy current projection exactly once");
  const a = h.jobHistoryArtifact.value;
  assert.equal(a.entryCount, 20);
  assert.equal(a.start, 21);
  assert.equal(a.end, 40);
  assert.equal(a.total, 41);
  assert.ok(
    a.content.indexOf("job-00000020") < a.content.indexOf("job-00000001"),
  );
  assert.ok(
    !a.content.includes("job-00000040") && !a.content.includes("hidden-tail"),
  );
  assert.equal(await h.blobs[0]!.text(), a.content);
  assert.equal(h.blobs[0]!.type, "text/csv; charset=utf-8");
  h.state.value.jobs[20]!.status = "changed";
  assert.ok(!a.content.includes("changed"));
  assert.equal(h.focused, 0);
});
for (const count of [0, 1, 20, 21])
  test(`actual handler exports bounded page including empty ${count}`, () => {
    const h = setup(count);
    prepared(h);
    assert.equal(h.jobHistoryArtifact.value.entryCount, Math.min(count, 20));
  });
test("actual renderer path never reads hidden properties and neutralizes displayed spreadsheet text", () => {
  const h = setup(1),
    job = h.state.value.jobs[0]!;
  for (const key of [
    "planId",
    "digest",
    "operation",
    "restoreVersion",
    "actor",
    "wol",
    "stun",
    "receipt",
    "recovery",
    "extra",
  ])
    Object.defineProperty(job, key, {
      get() {
        throw Error(`must not read ${key}`);
      },
    });
  job.status = "\u200b =formula";
  job.code = '<script>,"@bad';
  prepared(h);
  assert.ok(h.jobHistoryArtifact.value.content.includes("'  =formula"));
  assert.ok(!h.jobHistoryArtifact.value.content.includes("hidden-tail"));
});
test("actual replacement and repeated clear revoke only owned URLs", () => {
  const h = setup();
  prepared(h);
  prepared(h);
  assert.deepEqual(h.revoked, ["blob:job-1"]);
  h.clearJobHistoryArtifact();
  h.clearJobHistoryArtifact();
  cleared(h);
  assert.deepEqual(h.revoked, ["blob:job-1", "blob:job-2"]);
  assert.equal(h.auditDownload.url, "blob:audit");
  assert.equal(h.auditArtifact.value.content, "audit bytes");
});
for (const failure of ["malformed", "raw-limit", "byte-limit", "URL"] as const)
  test(`actual ${failure} failure clears prior bytes/link and reports keyed inline error`, () => {
    const h = setup(1);
    prepared(h);
    if (failure === "malformed")
      h.state.value.jobs[0]!.at = "2026-02-30T00:00:00Z";
    if (failure === "raw-limit")
      h.state.value.jobs[0]!.code = "x".repeat(65537);
    if (failure === "byte-limit")
      h.state.value.jobs[0]!.code = "界".repeat(23000);
    if (failure === "URL") h.failURL();
    h.generateJobHistoryExport();
    cleared(h);
    assert.equal(
      h.jobHistoryExportError.value,
      failure === "malformed"
        ? "job_export_invalid"
        : failure === "URL"
          ? "job_export_failed"
          : "job_export_limit",
    );
    assert.deepEqual(h.revoked, ["blob:job-1"]);
  });
for (const boundary of [
  "anonymous",
  "route",
  "subview",
  "unmounted",
  "unadopted",
  "stale-session",
  "stale-owner",
] as const)
  test(`actual ${boundary} handler is inert before projection or URL work`, () => {
    const h = setup();
    if (boundary === "anonymous") h.authenticated.value = false;
    if (boundary === "route") h.tab.value = "overview";
    if (boundary === "subview") h.historyView.value = "access";
    if (boundary === "unmounted") h.unmount();
    if (boundary === "unadopted") h.workspace.clear();
    if (boundary === "stale-session")
      h.state.value.sessionStamp = "c".repeat(64);
    if (boundary === "stale-owner") h.state.value.ownerStamp = "d".repeat(64);
    h.generateJobHistoryExport();
    cleared(h);
    assert.equal(h.reads, 0);
    assert.equal(h.blobs.length, 0);
  });
test("actual read-only loaded page needs no write capability or read-pending authority", () => {
  const h = setup();
  h.state.value.canWrite = false;
  prepared(h);
  const body = extract("generateJobHistoryExport");
  assert.doesNotMatch(
    body,
    /canWrite|fetch\(|api[<(]|await |Promise|setTimeout|sessionState\.(pending|loading)/,
  );
});
for (const change of [
  "criteria",
  "page",
  "jobs",
  "locale",
  "identity",
  "route",
  "logout",
  "subview",
])
  test(`actual synchronous ${change} watcher clears only job artifact`, () => {
    const h = setup();
    prepared(h);
    if (change === "criteria") {
      h.jobHistoryPage.value = 2;
      h.changeWatch("jobHistoryCriteria.service");
      assert.equal(h.jobHistoryPage.value, 1);
    }
    if (change === "page") h.changeWatch("[jobHistoryPage,");
    if (change === "jobs") h.changeWatch("[jobHistoryPage,");
    if (change === "locale") h.changeWatch("[jobHistoryPage,");
    if (change === "identity") h.changeWatch("[sessionViewKey,");
    if (change === "route")
      h.changeWatch("[tab, authenticated, historyView]", [
        "overview",
        true,
        "audit",
      ]);
    if (change === "logout")
      h.changeWatch("[tab, authenticated, historyView]", [
        "history",
        false,
        "audit",
      ]);
    if (change === "subview")
      h.changeWatch("[tab, authenticated, historyView]", [
        "history",
        true,
        "access",
      ]);
    cleared(h);
    assert.equal(
      h.auditPageActor.value,
      ["route", "logout", "subview"].includes(change) ? "" : "fixture-auditor",
    );
    assert.deepEqual(h.revoked, ["blob:job-1"]);
    assert.equal(h.auditDownload.url, "blob:audit");
  });
test("actual watch selectors bind job-array, locale and page but never theme", () => {
  const h = setup();
  prepared(h);
  const watch = [...script.matchAll(/^watch\([^]*?^(?:\);|\}\);)/gm)]
    .map((m) => m[0])
    .find((s) => s.includes("[jobHistoryPage,"));
  assert.ok(watch);
  assert.match(watch, /\(\) => state.value.jobs/);
  assert.match(watch, /\(\) => prefs.locale/);
  assert.doesNotMatch(watch, /theme/);
  const artifact = h.jobHistoryArtifact.value;
  h.prefs.theme = "jize";
  assert.equal(h.jobHistoryArtifact.value, artifact);
  assert.equal(h.revoked.length, 0);
});
test("actual local clears retain input focus and audit artifact; session resets are focus free", () => {
  const h = setup();
  prepared(h);
  h.jobHistoryCriteria.service = "docs";
  h.clearJobHistory();
  cleared(h);
  assert.equal(h.focused, 1);
  assert.equal(h.jobHistoryPage.value, 1);
  prepared(h);
  h.jobHistoryCriteria.idPrefix = "job";
  h.clearJobHistoryField("idPrefix");
  cleared(h);
  assert.equal(h.focused, 2);
  prepared(h);
  h.resetJobHistory();
  cleared(h);
  assert.equal(h.focused, 2);
});
test("actual refresh and publication clear synchronously before request/adoption, and unmount deactivates", () => {
  const refresh = extract("refresh"),
    publish = extract("publishState"),
    reset = extract("resetSessionViews");
  const refreshClear = refresh.indexOf("clearJobHistoryArtifact()");
  assert.ok(
    refreshClear >= 0 && refreshClear < refresh.indexOf("sessionState.run("),
  );
  const publishClear = publish.indexOf("clearJobHistoryArtifact()");
  assert.ok(
    publishClear >= 0 && publishClear < publish.indexOf("workspace.adopt("),
  );
  assert.match(reset, /resetJobHistory\(\)/);
  const unmount = script.match(
    /^onUnmounted\(\(\) => \{\n {2}sessionState.invalidate\(\);[^]*?^\}\);/m,
  )?.[0];
  assert.ok(unmount);
  assert.match(unmount, /jobHistoryActive = false/);
  assert.match(unmount, /clearJobHistoryArtifact\(\)/);
  assert.doesNotMatch(extract("generateAuditExport"), /jobHistory|JobHistory/);
});
test("localized native generate/status/alert/download and escaped preview use shared surfaces", () => {
  for (const key of [
    "jobHistoryExport",
    "jobHistoryCSVHelp",
    "jobHistoryExportPreview",
    "jobHistoryExportReady",
    "jobHistoryDownload",
    "job_export_invalid",
    "job_export_limit",
    "job_export_failed",
  ] as const)
    for (const locale of localeKeys)
      assert.ok(messages[locale][key], `${locale}: ${key}`);
  assert.match(
    source,
    /id="job-history-export-generate"[^]*?@click="generateJobHistoryExport"/,
  );
  assert.match(source, /id="job-history-export-error"[^]*?role="alert"/);
  assert.match(source, /id="job-history-export-status"[^]*?role="status"/);
  assert.match(
    source,
    /id="job-history-export-download"[^]*?class="download-link"[^]*?:href="jobHistoryDownload.url"[^]*?:download="jobHistoryArtifact.filename"/,
  );
  assert.match(
    source,
    /<pre id="job-history-export-preview">\{\{\s*jobHistoryArtifact.content\s*\}\}<\/pre>/,
  );
  assert.doesNotMatch(source, /v-html|\.click\(\)/);
});

test("actual complete unmount callback clears the live job URL and rejects retained handler calls", () => {
  const h = setup();
  prepared(h);
  const generate = h.generateJobHistoryExport;
  h.unmount();
  cleared(h);
  assert.deepEqual(h.revoked, ["blob:job-1"]);
  // Even forged refs after teardown cannot revive this component's artifact.
  h.workspace.adopt(h.state.value);
  h.authenticated.value = true;
  generate();
  cleared(h);
  assert.equal(h.blobs.length, 1);
});
test("actual criteria cleanup clears inline generation errors without transport", () => {
  const h = setup(1);
  h.state.value.jobs[0]!.at = "bad";
  h.generateJobHistoryExport();
  assert.equal(h.jobHistoryExportError.value, "job_export_invalid");
  h.changeWatch("jobHistoryCriteria.service");
  assert.equal(h.jobHistoryExportError.value, "");
  cleared(h);
});
