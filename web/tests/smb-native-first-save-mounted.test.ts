import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { flush, harness } from "./auth-static-harness.ts";

const owner = "b".repeat(64);
const session = "a".repeat(64);
const reviewId = "c".repeat(48);
const ready = { state: "ready", revision: 0, port: 14445 };
const saved = { state: "saved", revision: 1, port: 14445 };

type Call = { route: string; body: unknown };
async function mounted(
  respond: (call: Call) => Response | Promise<Response>,
  exercise: (view: ReturnType<typeof setup>) => Promise<void>,
) {
  const original = globalThis.fetch;
  const view = setup();
  setExpectedSession(session);
  globalThis.fetch = async (url, init) => {
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    assert.equal(headers.get("X-Happy-Owner"), owner);
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    assert.equal(init?.cache, "no-store");
    const path = String(url);
    assert.match(
      path,
      /^\/api\/smb-local\/(status|setup(?:\/(?:review|confirm))?)$/,
    );
    const route = path.slice("/api/smb-local/".length);
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    assert.equal(init?.method, body ? "POST" : "GET");
    const call = { route, body };
    view.calls.push(call);
    return respond(call);
  };
  try {
    await exercise(view);
  } finally {
    view.instance.app.unmount();
    globalThis.fetch = original;
    setExpectedSession("");
  }
}

function setup() {
  const host = harness(
    () => Promise.reject(Error("unexpected generic request")),
    undefined,
    { origin: "https://management.test" },
  );
  const instance = host.mount("SMBNativePanel.vue", {
    active: true,
    owner,
    session,
    locale: "en",
  });
  const node = (key: string) =>
    host
      .nodes()
      .find((entry) => entry.props["data-testid"] === "native-smb-" + key);
  async function click(key: string) {
    const button = node(key);
    assert.ok(button, key + " exists");
    assert.ok(!button.props.disabled, key + " is enabled");
    await button.props.onClick();
    await flush();
  }
  return { host, instance, node, click, calls: [] as Call[] };
}

function json(value: unknown, status = 200) {
  const body = JSON.stringify(value);
  return new Response(body, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(body)),
    },
  });
}
function approved(expires = new Date(Date.now() + 30_000).toISOString()) {
  return json({ revision: 0, reviewId, port: 14445, expires });
}
const exactReview = { route: "setup/review", body: { revision: 0 } };
const exactConfirm = {
  route: "setup/confirm",
  body: { revision: 0, reviewId, confirm: true },
};
const get = { route: "setup", body: undefined };

test("SMB first setup confirms a saved profile only after explicit owner review and exact readback", async () => {
  let didConfirm = false;
  let finish: (response: Response) => void = () => {};
  await mounted(
    ({ route }) => {
      if (route === "setup")
        return didConfirm
          ? new Promise<Response>((done) => {
              finish = done;
            })
          : json(ready);
      if (route === "setup/review") return approved();
      assert.equal(route, "setup/confirm");
      didConfirm = true;
      return json(saved);
    },
    async ({ node, click, calls }) => {
      assert.deepEqual(calls, []);
      await click("first-read");
      assert.match(node("first-port")?.text ?? "", /14445/);
      assert.ok(!node("first-confirm"));
      await click("first-review");
      const pending = click("first-confirm");
      await flush();
      assert.deepEqual(calls, [get, exactReview, exactConfirm, get]);
      assert.ok(!node("first-result"));
      finish(json(saved));
      await pending;
      assert.equal(node("first-result")?.props["data-state"], "confirmed");
      assert.match(node("first-result")?.text ?? "", /not started/i);
    },
  );
});

test("SMB first setup leaves the offline template unchanged when host opt-in is absent", async () => {
  await mounted(
    ({ route }) => {
      if (route === "status")
        return json({
          enabled: false,
          listening: false,
          readOnly: false,
          signingRequired: false,
        });
      assert.equal(route, "setup");
      return json({ code: "smb_setup_unavailable" }, 404);
    },
    async ({ click, calls, node }) => {
      await click("first-read");
      assert.ok(!node("first-review") && !node("first-confirm"));
      await click("read");
      assert.ok(node("setup-new"));
      await click("setup-new");
      assert.ok(node("setup-port"));
      assert.deepEqual(calls, [get, { route: "status", body: undefined }]);
    },
  );
});

test("SMB first setup consumes a refused approval without replaying it", async () => {
  await mounted(
    ({ route }) => {
      if (route === "setup") return json(ready);
      if (route === "setup/review") return approved();
      assert.equal(route, "setup/confirm");
      return json({ code: "smb_setup_conflict" }, 409);
    },
    async ({ click, calls, node }) => {
      await click("first-read");
      await click("first-review");
      const previous = node("first-confirm")?.props.onClick;
      await click("first-confirm");
      assert.equal(node("first-result")?.props["data-state"], "conflict");
      await previous();
      assert.deepEqual(calls, [get, exactReview, exactConfirm]);
      assert.ok(!node("first-confirm") && !node("first-review"));
    },
  );
});

test("SMB first setup never resubmits an unknown save and separates a current saved record from its lost receipt", async () => {
  let wrote = false;
  await mounted(
    ({ route }) => {
      if (route === "setup") return json(wrote ? saved : ready);
      if (route === "setup/review") return approved();
      assert.equal(route, "setup/confirm");
      wrote = true;
      return json({ code: "smb_setup_unknown" }, 503);
    },
    async ({ click, calls, node }) => {
      await click("first-read");
      await click("first-review");
      const previous = node("first-confirm")?.props.onClick;
      await click("first-confirm");
      assert.equal(node("first-result")?.props["data-state"], "unknown");
      await previous();
      assert.deepEqual(calls, [get, exactReview, exactConfirm]);
      await click("first-read");
      assert.equal(node("first-result")?.props["data-state"], "unknown");
      assert.ok(node("first-saved"));
      assert.ok(!node("first-review") && !node("first-confirm"));
      assert.deepEqual(calls, [get, exactReview, exactConfirm, get]);
    },
  );
});

test("SMB first setup discards an approval when the owner changes before confirmation", async () => {
  await mounted(
    ({ route }) => {
      if (route === "setup") return json(ready);
      if (route === "setup/review") return approved();
      assert.fail("confirmation must not be sent for a different owner");
    },
    async ({ click, calls, node, instance }) => {
      await click("first-read");
      await click("first-review");
      const previous = node("first-confirm")?.props.onClick;
      instance.props.owner = "d".repeat(64);
      await flush();
      await previous();
      assert.deepEqual(calls, [get, exactReview]);
      assert.ok(!node("first-confirm") && !node("first-port"));
    },
  );
});

test("SMB first setup does not offer an expired plan or a blocked authority", async () => {
  let blocked = false;
  await mounted(
    ({ route }) => {
      if (route === "setup")
        return json(blocked ? { ...ready, state: "blocked" } : ready);
      if (route === "setup/review")
        return approved(new Date(Date.now() - 500).toISOString());
      assert.fail("confirmation must not be sent for an expired plan");
    },
    async ({ click, calls, node }) => {
      await click("first-read");
      await click("first-review");
      assert.ok(!node("first-confirm"));
      blocked = true;
      await click("first-read");
      assert.ok(!node("first-review"));
      assert.deepEqual(calls, [get, exactReview, get]);
    },
  );
});

test("SMB first setup refuses to claim success when the saved receipt and readback disagree", async () => {
  let wrote = false;
  await mounted(
    ({ route }) => {
      if (route === "setup")
        return json(wrote ? { ...saved, port: 14446 } : ready);
      if (route === "setup/review") return approved();
      assert.equal(route, "setup/confirm");
      wrote = true;
      return json(saved);
    },
    async ({ click, calls, node }) => {
      await click("first-read");
      await click("first-review");
      await click("first-confirm");
      assert.equal(node("first-result")?.props["data-state"], "unknown");
      assert.ok(!node("first-saved"));
      assert.deepEqual(calls, [get, exactReview, exactConfirm, get]);
    },
  );
});

test("SMB first setup drops a late review from a hidden panel without dispatching save", async () => {
  let resolve: (res: Response) => void = () => {};
  await mounted(
    ({ route }) => {
      if (route === "setup") return json(ready);
      if (route === "setup/review")
        return new Promise<Response>((settle) => {
          resolve = settle;
        });
      assert.fail("hidden review cannot authorize saving");
    },
    async ({ click, calls, node, host }) => {
      await click("first-read");
      const pending = click("first-review");
      await flush();
      host.setVisibility("hidden");
      host.setVisibility("visible");
      resolve(approved());
      await pending;
      assert.ok(!node("first-confirm") && !node("first-review"));
      assert.deepEqual(calls, [get, exactReview]);
    },
  );
});

const workspace = {
  name: "project-files",
  directoryId: "d".repeat(64),
  writers: ["fixture-a", "fixture-b"],
};

function workspaceApproval(scope = workspace) {
  return json({
    revision: 0,
    reviewId,
    port: 14445,
    expires: new Date(Date.now() + 30_000).toISOString(),
    workspace: scope,
  });
}

test("SMB first writable setup shows both writers and requires an explicit grant bound to the reviewed directory", async () => {
  let confirmed = false;
  await mounted(
    ({ route, body }) => {
      if (route === "setup")
        return json({ ...(confirmed ? saved : ready), workspace });
      if (route === "setup/review") return workspaceApproval();
      assert.equal(route, "setup/confirm");
      assert.deepEqual(body, {
        ...exactConfirm.body,
        confirmWorkspaceWrites: workspace.directoryId,
      });
      confirmed = true;
      return json({ ...saved, workspace });
    },
    async ({ node, click, calls, host }) => {
      await click("first-read");
      const view = host
        .nodes()
        .map((v) => v.text ?? "")
        .join(" ");
      assert.ok(node("first-workspace"));
      assert.match(view, /project-files/);
      assert.match(view, /fixture-a, fixture-b/);
      assert.deepEqual(calls, [get]);
      await click("first-review");
      assert.match(
        node("first-confirm")?.text ?? "",
        /write to this workspace/,
      );
      assert.deepEqual(calls, [get, exactReview]);
      await click("first-confirm");
      assert.equal(node("first-result")?.props["data-state"], "confirmed");
      assert.deepEqual(calls, [
        get,
        exactReview,
        {
          route: "setup/confirm",
          body: {
            ...exactConfirm.body,
            confirmWorkspaceWrites: workspace.directoryId,
          },
        },
        get,
      ]);
    },
  );
});

test("SMB first writable setup abandons a review if the workspace or write roster changes", async () => {
  for (const changed of [
    { ...workspace, directoryId: "e".repeat(64) },
    { ...workspace, writers: ["fixture-a"] },
  ]) {
    await mounted(
      ({ route }) => {
        if (route === "setup") return json({ ...ready, workspace });
        if (route === "setup/review") return workspaceApproval(changed);
        assert.fail("changed write authority must not be confirmed");
      },
      async ({ node, click, calls }) => {
        await click("first-read");
        await click("first-review");
        assert.ok(!node("first-confirm"));
        assert.equal(node("first-result")?.props["data-state"], "unavailable");
        assert.deepEqual(calls, [get, exactReview]);
      },
    );
  }
});

test("stopped SMB owner can explicitly withdraw a saved workspace without enabling another listener", async () => {
  let revoked = false;
  const stopped = { ...saved, workspace };
  const withdrawn = { ...stopped, revision: 2, state: "revoked" };
  const revokeReview = { route: "setup/review", body: { revision: 1 } };
  const revokeConfirm = {
    route: "setup/confirm",
    body: {
      revision: 1,
      reviewId,
      confirm: true,
      revokeWorkspaceWrites: workspace.directoryId,
    },
  };
  await mounted(
    (call) => {
      if (call.route === "setup") return json(revoked ? withdrawn : stopped);
      if (call.route === "setup/review") {
        assert.deepEqual(call, revokeReview);
        return json({
          revision: 1,
          reviewId,
          port: stopped.port,
          expires: new Date(Date.now() + 30_000).toISOString(),
          workspace,
        });
      }
      assert.deepEqual(call, revokeConfirm);
      revoked = true;
      return json(withdrawn);
    },
    async ({ node, click, calls, host }) => {
      await click("first-read");
      const words = () =>
        host
          .nodes()
          .map((row) => row.text ?? "")
          .join(" ");
      assert.match(words(), /Stop SMB before using these settings/);
      assert.ok(!node("first-confirm"));
      await click("first-review");
      assert.match(node("first-confirm")?.text ?? "", /Confirm revocation/);
      await click("first-confirm");
      assert.equal(node("first-result")?.props["data-state"], "revoked");
      assert.match(
        words(),
        /will not start or fall back to read-only automatically/,
      );
      assert.ok(!node("first-review") && !node("first-confirm"));
      assert.deepEqual(calls, [get, revokeReview, revokeConfirm, get]);
    },
  );
});

test("a saved read-only SMB choice is not a workspace withdrawal target", async () => {
  await mounted(
    (request) => {
      assert.deepEqual(request, get);
      return json(saved);
    },
    async ({ node, click, calls }) => {
      await click("first-read");
      assert.ok(node("first-saved"));
      assert.ok(!node("first-review") && !node("first-confirm"));
      assert.deepEqual(calls, [get]);
    },
  );
});

test("stopped legacy V2 changes to dedicated mode only after explicit owner confirmation", async () => {
  const legacy = { state: "legacy", revision: 1, port: 14445 };
  const migrationReview = { route: "setup/review", body: { revision: 1 } };
  const migrationConfirm = {
    route: "setup/confirm",
    body: {
      revision: 1,
      reviewId,
      confirm: true,
      confirmDedicatedMigration: true,
    },
  };
  let changed = false;
  await mounted(
    (call) => {
      if (call.route === "setup") return json(changed ? saved : legacy);
      if (call.route === "setup/review") {
        assert.deepEqual(call, migrationReview);
        return json({
          revision: 1,
          reviewId,
          port: 14445,
          expires: new Date(Date.now() + 30_000).toISOString(),
          dedicatedMigration: true,
        });
      }
      if (call.route === "setup/confirm") {
        assert.deepEqual(call, migrationConfirm);
        changed = true;
        return json(saved);
      }
      throw Error("unexpected start or SMB request");
    },
    async ({ click, node, calls }) => {
      await click("first-read");
      assert.ok(node("first-review"));
      assert.ok(!node("first-confirm"));
      assert.equal(calls.length, 1);
      await click("first-review");
      assert.ok(node("first-confirm"));
      assert.equal(calls.length, 2);
      await click("first-confirm");
      assert.equal(node("first-result")?.props["data-state"], "migrated");
      assert.deepEqual(calls, [get, migrationReview, migrationConfirm, get]);
      assert.ok(!node("first-confirm"));
    },
  );
});

test("interrupted dedicated migration stays legacy until a fresh explicit confirmation", async () => {
  const legacy = { state: "legacy", revision: 1, port: 14445 };
  const nextReviewId = "d".repeat(48);
  let confirmations = 0,
    reviews = 0;
  await mounted(
    (call) => {
      if (call.route === "setup")
        return json(
          confirmations === 0
            ? legacy
            : confirmations === 1
              ? { ...legacy, migrationInterrupted: true }
              : saved,
        );
      if (call.route === "setup/review") {
        reviews++;
        assert.deepEqual(call.body, { revision: 1 });
        return json({
          revision: 1,
          reviewId: reviews === 1 ? reviewId : nextReviewId,
          port: 14445,
          expires: new Date(Date.now() + 30_000).toISOString(),
          dedicatedMigration: true,
        });
      }
      if (call.route === "setup/confirm") {
        confirmations++;
        assert.deepEqual(call.body, {
          revision: 1,
          reviewId: confirmations === 1 ? reviewId : nextReviewId,
          confirm: true,
          confirmDedicatedMigration: true,
        });
        return confirmations === 1
          ? json({ code: "smb_setup_unknown" }, 503)
          : json(saved);
      }
      throw Error("unexpected operation");
    },
    async ({ click, node, calls }) => {
      await click("first-read");
      await click("first-review");
      await click("first-confirm");
      assert.equal(node("first-result")?.props["data-state"], "unknown");
      assert.ok(!node("first-confirm"));
      await click("first-read");
      assert.ok(node("migration-interrupted"));
      assert.ok(!node("first-confirm"));
      assert.equal(reviews, 1);
      assert.equal(confirmations, 1);
      await click("first-review");
      assert.equal(confirmations, 1);
      await click("first-confirm");
      assert.equal(confirmations, 2);
      assert.equal(node("first-result")?.props["data-state"], "migrated");
      assert.deepEqual(
        calls.map((c) => c.route),
        [
          "setup",
          "setup/review",
          "setup/confirm",
          "setup",
          "setup/review",
          "setup/confirm",
          "setup",
        ],
      );
    },
  );
});

test("SMB first setup can review again only after an exact unchanged read; it never replays the lost save", async () => {
  const newID = "f".repeat(48);
  let reviews = 0;
  let phase = ready;
  await mounted(
    ({ route, body }) => {
      if (route === "setup") return json(phase);
      if (route === "setup/review")
        return ++reviews === 1
          ? approved()
          : json({
              ...ready,
              state: undefined,
              reviewId: newID,
              expires: new Date(Date.now() + 30_000).toISOString(),
            });
      if (reviews === 1) {
        assert.deepEqual(body, exactConfirm.body);
        phase = { ...ready, port: ready.port + 1 };
        return json({ code: "smb_setup_unknown" }, 503);
      }
      assert.deepEqual(body, { ...exactConfirm.body, reviewId: newID });
      phase = saved;
      return json(saved);
    },
    async ({ click, calls, node }) => {
      await click("first-read");
      await click("first-review");
      const old = node("first-confirm")?.props.onClick;
      await click("first-confirm");
      await click("first-read");
      assert.ok(!node("first-review"));
      phase = ready;
      await click("first-read");
      assert.equal(node("first-result")?.props["data-state"], "unknown");
      assert.ok(node("first-review"));
      await old();
      await click("first-review");
      await old();
      assert.deepEqual(calls, [
        get,
        exactReview,
        exactConfirm,
        get,
        get,
        exactReview,
      ]);
      assert.ok(node("first-confirm"));
      await click("first-confirm");
      assert.equal(node("first-result")?.props["data-state"], "confirmed");
      assert.deepEqual(calls.slice(-2), [
        { ...exactConfirm, body: { ...exactConfirm.body, reviewId: newID } },
        get,
      ]);
    },
  );
});
