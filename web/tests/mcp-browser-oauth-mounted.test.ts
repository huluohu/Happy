import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

test("owner can retire a missing browser OAuth review using only an authoritative status read", async (t) => {
  const issuer = "https://localhost:19433";
  const endpoint = issuer + "/mcp";
  const seen: string[] = [];
  let fault = "network interrupted";
  const host = harness(
    async () => {
      throw Error("no ambient request");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          previewMCPBrowserOAuth: async () => {
            seen.push("preview");
            return {
              id: "a".repeat(48),
              issuer,
              endpoint,
              scope: "tools:read",
            };
          },
          startMCPBrowserOAuth: async () => {
            seen.push("start");
            return issuer + "/authorize";
          },
          checkMCPBrowserOAuth: async () => {
            seen.push("status");
            if (fault) throw Error(fault);
            return "ready";
          },
          endMCPBrowserOAuth: async (action: string) => {
            seen.push(action);
            throw Error("no mutation authorized");
          },
        },
      },
    },
  );
  const panel = host.mount("ExternalMCPOAuthPanel.vue", {
    locale: "en",
    identity: { owner: "b".repeat(64), session: "c".repeat(64) },
    source: { state: "oauth_pending", issuer, endpoint, scope: "tools:read" },
    blocked: false,
    onConnected: () => seen.push("connected"),
  });
  t.after(() => panel.app.unmount());
  const element = (name: string) =>
    host
      .nodes()
      .find(
        (node) => node.props["data-testid"] === "external-mcp-oauth-" + name,
      );
  async function click(name: string) {
    const found = element(name);
    assert.ok(found, name);
    found.props.onClick();
    await flush();
  }
  await click("preview");
  await click("start");
  assert.ok(element("consent"));
  await click("status");
  assert.ok(element("status"), "network ambiguity retains the review");
  assert.equal(element("preview"), undefined);
  assert.equal(element("consent"), undefined);
  fault = "mcp_external_review_required";
  await click("status");
  assert.ok(
    element("preview"),
    "confirmed missing review must not strand owner",
  );
  assert.equal(element("finish"), undefined);
  assert.equal(element("cancel"), undefined);
  assert.equal(element("status"), undefined);
  assert.ok(host.nodes().some((node) => node.props.role === "alert"));
  assert.deepEqual(seen, ["preview", "start", "status", "status"]);
  await click("preview");
  assert.deepEqual(seen, ["preview", "start", "status", "status", "preview"]);
  fault = "";
  await click("start");
  await click("status");
  const oldFinish = element("finish")!;
  await click("finish");
  assert.ok(element("status"), "lost finish must remain uncertain");
  await click("status");
  assert.ok(!element("finish"), "ready is not a save receipt");
  assert.ok(element("status"), "the original outcome is still checkable");
  oldFinish.props.onClick();
  await flush();
  assert.equal(seen.filter((action) => action === "finish").length, 1);
  fault = "mcp_external_review_required";
  await click("status");
  assert.ok(element("preview"));
  assert.equal(element("finish"), undefined);
  assert.deepEqual(seen.slice(5), [
    "start",
    "status",
    "finish",
    "status",
    "status",
  ]);
});
