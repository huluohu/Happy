import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createSocket } from "node:dgram";
import { readFileSync } from "node:fs";
import { request } from "node:https";
import { APIError } from "../../src/api.ts";
import { harness, click, flush } from "../auth-static-harness.ts";

const env = (key: string): string => {
  const val = process.env["ASSISTANT_FIXTURE_" + key];
  assert.ok(val, "missing fixture input: " + key);
  return val;
};
const origin = new URL(env("ORIGIN"));
assert.equal(origin.protocol, "https:");
assert.equal(origin.hostname, "localhost");
assert.match(env("UDP"), /^127\.0\.0\.1:[1-9][0-9]{0,4}$/);
const port = Number(env("UDP").split(":")[1]);
const ca = readFileSync(env("CA"));
const cookie = env("COOKIE");
const allowed = new Set([
  "auth/mode",
  "state",
  "preview",
  "execute",
  "cancel",
  "audit/query",
]);
const calls: { path: string; status: number; confirm?: boolean }[] = [];
function native(path: string, body?: unknown): Promise<unknown> {
  if (!allowed.has(path)) return Promise.reject(new APIError("not_found"));
  const data = body === undefined ? undefined : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = request(
      new URL("/api/" + path, origin),
      {
        ca,
        family: 4,
        method: data === undefined ? "GET" : "POST",
        timeout: 2500,
        headers: {
          Origin: origin.origin,
          "Sec-Fetch-Site": "same-origin",
          Cookie: cookie,
          "X-Happy-Session": env("SESSION"),
          "X-Happy-Owner": env("OWNER"),
          ...(data ? { "Content-Type": "application/json" } : {}),
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        calls.push({
          path,
          status,
          ...(path === "execute" && typeof body === "object" && body
            ? { confirm: (body as { confirm?: boolean }).confirm }
            : {}),
        });
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          text += chunk;
          if (text.length > 1 << 20) res.destroy(Error("fixture limit"));
        });
        res.on("error", reject);
        res.on("end", () => {
          if (status === 200) {
            try {
              resolve(JSON.parse(text));
            } catch (error) {
              reject(error);
            }
          } else {
            let code = "fixture_http_failure";
            try {
              code = JSON.parse(text).error ?? code;
            } catch {
              // Never print the untrusted response.
            }
            reject(new APIError(code));
          }
        });
      },
    );
    req.on("timeout", () => req.destroy(Error("fixture HTTPS timeout")));
    req.on("error", reject);
    req.end(data);
  });
}
function dataPlane(expectReply: boolean): Promise<void> {
  const payload = randomBytes(20);
  return new Promise((resolve, reject) => {
    const conn = createSocket("udp4");
    const finish = (ok: boolean) => {
      clearTimeout(timer);
      conn.close();
      if (!ok) reject(Error("actual isolated UDP response mismatch"));
      else resolve();
    };
    const timer = setTimeout(
      () => finish(!expectReply),
      expectReply ? 1500 : 250,
    );
    conn.once("message", (value) =>
      finish(
        expectReply &&
          value.equals(Buffer.concat([Buffer.from("echo:"), payload])),
      ),
    );
    conn.once("error", () => finish(false));
    conn.send(payload, port, "127.0.0.1");
  });
}

const view = harness(native, undefined, {
  origin: origin.origin,
  components: ["./ConfigurationReview.vue", "./ApprovalReview.vue"],
  expose: [
    "prefs",
    "query",
    "ask",
    "assistantOpen",
    "authenticated",
    "plan",
    "uncertainPlan",
  ],
  randomUUID,
});
const app = view.mount("App.vue");
const root = () => app.exposed.value.testState;
type ObservedState = {
  version: number;
  appliedVersion: number;
  services: { name: string; enabled: boolean }[];
  jobs: { id: string; planId: string; status: string; digest: string }[];
};
const readState = async () => (await native("state")) as ObservedState;
const initial = await readState();
const service = (state: ObservedState) => {
  const entry = state.services.find((entry) => entry.name === "native-udp");
  assert.ok(entry, "registered UDP forwarding rule is visible");
  return entry;
};
assert.equal(service(initial).enabled, false);
async function until(check: () => boolean, description: string) {
  const stop = Date.now() + 5000;
  while (!check()) {
    assert.ok(Date.now() < stop, description + ": " + JSON.stringify(calls));
    await new Promise((resolve) => setTimeout(resolve, 10));
    await flush();
  }
}
await until(
  () => root().authenticated.value,
  "mounted App administrator ready",
);
root().prefs.locale = "zh-Hans";
const orb = view
  .nodes()
  .find((n) => n.props["aria-controls"] === "assistant-panel");
assert.ok(orb, "the rendered orb is available");
await click(orb);
assert.equal(root().assistantOpen.value, true);
const actions = (path: string) => calls.filter((call) => call.path === path);
async function queryConfiguredService() {
  await until(
    () =>
      view
        .nodes()
        .some((n) => n.props.id === "assistant-service-status-command"),
    "current authorized service snapshot",
  );
  const count = calls.length;
  await click(view.id("assistant-service-status-command"));
  assert.equal(root().query.value, "查询服务状态 native-udp");
  await root().ask();
  await flush();
  const result = view.id("assistant-service-status-result");
  const displayed = view
    .nodes()
    .filter((node) => result.contains(node))
    .map((node) => node.text ?? "")
    .join(" ");
  assert.match(displayed, /native-udp.*已配置：停用.*不代表当前连通/);
  assert.equal(
    calls.length,
    count,
    "status command does not contact a model or perform API work",
  );
}
try {
  await dataPlane(false);
  await queryConfiguredService();
  for (const [index, enabled] of [true, false].entries()) {
    const before = await readState();
    if (enabled) {
      root().query.value = "启用服务 native-udp";
      await flush();
      assert.equal(
        actions("preview").length,
        0,
        "typing must never preview by itself",
      );
      assert.equal(actions("execute").length, 0);
      await root().ask();
    } else {
      assert.equal(actions("preview").length, 1);
      assert.equal(actions("execute").length, 1);
      await until(
        () =>
          view
            .nodes()
            .some((node) => node.props.id === "assistant-service-reverse"),
        "authorized reversal shortcut",
      );
      await click(view.id("assistant-service-reverse"));
    }
    await until(() => !!root().plan.value, "rendered preview");
    assert.equal(actions("preview").length, index + 1, JSON.stringify(calls));
    assert.equal(actions("preview").at(-1)?.status, 200, JSON.stringify(calls));
    const plan = root().plan.value;
    assert.ok(plan, "production wire review matches the rendered command");
    assert.equal(plan.before.enabled, !enabled);
    assert.equal(plan.after.enabled, enabled);
    assert.equal(actions("execute").length, index);
    assert.equal(service(await readState()).enabled, !enabled);
    await dataPlane(!enabled);

    const review = view.id("assistant-service-review");
    const confirm = view
      .nodes()
      .find(
        (node) =>
          node.type === "button" &&
          node.props.class === "primary" &&
          review.contains(node),
      );
    assert.ok(confirm, "human approval button inside the real review");
    await click(confirm);
    await until(
      () =>
        actions("execute").length === index + 1 && !root().uncertainPlan.value,
      "confirmed execution settled",
    );
    assert.equal(actions("execute").length, index + 1);
    assert.deepEqual(actions("execute").at(-1), {
      path: "execute",
      status: 200,
      confirm: true,
    });
    const after = await readState();
    assert.equal(after.version, before.version + 1);
    assert.equal(after.appliedVersion, after.version);
    assert.equal(service(after).enabled, enabled);
    const receipt = after.jobs.find((job) => job.planId === plan.id);
    assert.equal(receipt?.status, "succeeded");
    assert.equal(receipt.digest, plan.digest);
    const audited = (await native("audit/query", {
      service: "native-udp",
      action: "udp.configure",
      status: "succeeded",
    })) as { entries: { jobId: string; status: string }[] };
    assert.equal(
      new Set(audited.entries.map((item) => item.jobId)).size,
      index + 2,
      "one new pseudonymous successful audit entry for each approved change",
    );
    assert.equal(root().uncertainPlan.value, "");
    await dataPlane(enabled);
  }
  await queryConfiguredService();
  console.log(
    "native-vue-service-status-ok: authorized configuration snapshot, no API dispatch",
  );
  console.log(
    "native-vue-https-udp-cycle-ok: two explicit approvals, two bound receipts and audits, actual UDP enable/disable",
  );
} finally {
  app.app.unmount();
}
