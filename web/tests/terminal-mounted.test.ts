/* eslint-disable @typescript-eslint/no-explicit-any -- Compiled Vue host with synthetic transport, not browser qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { messages } from "../src/locales.ts";
import { harness, flush, set, click } from "./auth-static-harness.ts";
const profile = {
  name: "upper",
  programSHA256: "a".repeat(64),
  binding: "b".repeat(64),
};
function setup(options: any = {}) {
  const calls: any[] = [];
  const events: any[] = [];
  const settled: any[] = [];
  let review: any;
  const context = {
    sessionStamp: "c".repeat(64),
    ownerStamp: "d".repeat(64),
    identityVersion: 1,
    configVersion: 1,
  };
  const transport = async (
    action: string,
    body: any,
    _context?: any,
    _signal?: AbortSignal,
    onDispatch?: () => void,
  ) => {
    calls.push({ action, body });
    if (action === "status")
      return {
        available: true,
        version: 0,
        profiles: [profile],
        sessions: [],
        remaining: 64,
        isolation: "fixed-profile-service-uid-not-os-sandbox",
      };
    if (action === "preview") {
      review = {
        id: "e".repeat(48),
        operation: body.operation,
        sessionId: "f".repeat(48),
        profile,
        version: 0,
        configVersion: 1,
        identityVersion: 1,
        rows: body.rows,
        cols: body.cols,
        expires: new Date(Date.now() + 60000).toISOString(),
        digest: "1".repeat(64),
      };
      return options.preview ? options.preview(review) : review;
    }
    if (action === "execute") {
      onDispatch?.();
      throw new Error("connection_unknown");
    }
    if (action === "cancel") return { status: "cancelled" };
    if (action === "receipt")
      return {
        operation: review.operation,
        service: review.sessionId,
        planId: review.id,
        id: "2".repeat(48),
        actor: "actor-" + "3".repeat(24),
        digest: review.digest,
        status: "succeeded",
        version: 1,
        at: new Date().toISOString(),
      };
    throw Error(action);
  };
  const host = harness(
    async () => {
      throw Error("ordinary API must not be used");
    },
    undefined,
    {
      randomUUID: () => "12345678-1234-4234-8234-123456789abc",
      components: ["./ApprovalReview.vue"],
      imports: {
        "./terminal-renderer": { Terminal: class {} },
      },
    },
  );
  let view: any = null;
  view = host.mount("TerminalManagement.vue", {
    context,
    currentContext: () =>
      view ? (view.props.active ? view.props.context : null) : context,
    transport,
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    onRecovery: (v: any) => events.push(v),
    onSettled: (...args: any[]) => settled.push(args),
    onUnauthorized: () => events.push("unauthorized"),
  });
  return { host, view, calls, events, settled };
}
function button(x: ReturnType<typeof setup>, label: string) {
  return (
    x.host
      .nodes()
      .find(
        (n: any) =>
          n.type === "button" && n.children.some((c: any) => c.text === label),
      ) ??
    x.host.nodes().find((n: any) => n.type === "button" && n.text === label)
  );
}
test("terminal mounted valid draft creates review without dispatching program", async () => {
  const x = setup();
  try {
    await flush();
    assert.equal(x.host.id("terminal-profile").value, "upper");
    await x.host.id("terminal-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(x.calls.filter((c) => c.action === "preview").length, 1);
    assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
    assert.ok(x.host.id("terminal-review"));
  } finally {
    x.view.app.unmount();
  }
});
test("terminal invalid dimensions focus first invalid field without preview", async () => {
  const x = setup();
  try {
    await flush();
    await set(x.host.id("terminal-rows"), 1);
    await x.host.id("terminal-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(x.calls.filter((c) => c.action === "preview").length, 0);
    assert.equal(x.host.focused, "terminal-rows");
  } finally {
    x.view.app.unmount();
  }
});
test("terminal unknown execute preserves original recovery and only checks receipt", async () => {
  const x = setup();
  try {
    await flush();
    await x.host.id("terminal-form").props.onSubmit({ preventDefault() {} });
    await flush();
    await click(button(x, messages.en.execute)!);
    assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
    assert.ok(x.events.some((v) => v?.receipts?.length === 1));
    await click(button(x, "Check original receipt")!);
    assert.equal(x.calls.filter((c) => c.action === "receipt").length, 1);
    assert.equal(
      JSON.stringify(x.events.at(-1)),
      JSON.stringify({ receipts: [] }),
    );
    assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  } finally {
    x.view.app.unmount();
  }
});
test("terminal late denied preview cannot expire replacement session", async () => {
  let reject!: (e: any) => void;
  const x = setup({
    preview: () =>
      new Promise((_r, j) => {
        reject = j;
      }),
  });
  try {
    await flush();
    const pending = x.host
      .id("terminal-form")
      .props.onSubmit({ preventDefault() {} });
    await flush();
    x.view.props.context = {
      ...x.view.props.context,
      sessionStamp: "9".repeat(64),
    };
    await flush();
    reject({ code: "unauthorized" });
    await pending;
    await flush();
    assert.ok(!x.events.includes("unauthorized"));
    assert.ok(
      !x.host.nodes().some((n: any) => n.props.id === "terminal-review"),
    );
  } finally {
    x.view.app.unmount();
  }
});

test("terminal cancel returns focus only after controls are enabled", async () => {
  const x = setup();
  try {
    await flush();
    await x.host.id("terminal-form").props.onSubmit({ preventDefault() {} });
    await flush();
    await click(button(x, messages.en.cancel)!);
    assert.equal(x.host.focused, "terminal-profile");
    assert.equal(x.host.id("terminal-profile").props.disabled, false);
    assert.equal(x.calls.filter((c) => c.action === "cancel").length, 1);
  } finally {
    x.view.app.unmount();
  }
});

// Independent review probes against frozen 74c6ba6. These deliberately use the
// real compiled Vue workflow; transport is the isolated admission boundary.
test("independent: a local pre-dispatch refusal creates no unknown capsule", async () => {
  const x = setup();
  try {
    await flush();
    await x.host.id("terminal-form").props.onSubmit({ preventDefault() {} });
    await flush();
    const transport = x.view.props.transport;
    let sent = 0;
    x.view.props.transport = async (action: string, ...args: any[]) => {
      if (action === "execute") {
        // Root queue rejected the captured route before any fetch/dispatch.
        throw new Error("stale_context_before_dispatch");
      }
      if (action === "receipt") sent++;
      return transport(action, ...args);
    };
    await flush(); // Apply the replacement transport to the real child props.
    await click(button(x, messages.en.execute)!);
    assert.equal(sent, 0);
    assert.equal(
      x.events.filter((v) => v && typeof v === "object").length,
      0,
      "an execute never sent to the server must not publish recovery/unknown",
    );
  } finally {
    x.view.app.unmount();
  }
});

test("independent: execute succeeded cannot settle without fresh original receipt", async () => {
  let approved: any;
  const x = setup({
    preview: (v: any) => {
      approved = v;
      return v;
    },
  });
  try {
    await flush();
    await x.host.id("terminal-form").props.onSubmit({ preventDefault() {} });
    await flush();
    const transport = x.view.props.transport;
    let receipt = 0;
    x.view.props.transport = async (action: string, ...args: any[]) => {
      if (action === "execute")
        return {
          operation: approved.operation,
          service: approved.sessionId,
          planId: approved.id,
          id: "2".repeat(48),
          actor: "actor-" + "3".repeat(24),
          digest: approved.digest,
          status: "succeeded",
          version: 1,
          at: new Date().toISOString(),
        };
      if (action === "receipt") {
        receipt++;
        throw new Error("connection_unknown");
      }
      return transport(action, ...args);
    };
    await flush(); // Apply the replacement transport to the real child props.
    await click(button(x, messages.en.execute)!);
    assert.equal(receipt, 1, "a fresh dedicated original receipt must be read");
    assert.notEqual(
      x.events.at(-1),
      null,
      "lost receipt must retain original unresolved evidence even after execute success",
    );
  } finally {
    x.view.app.unmount();
  }
});

test("independent: same-owner session recovery is read-only without an execution key or executable review", async () => {
  const x = setup();
  try {
    await flush();
    await x.host.id("terminal-form").props.onSubmit({ preventDefault() {} });
    await flush();
    await click(button(x, messages.en.execute)!);
    const original = x.events.find((v) => v && typeof v === "object");
    assert.ok(original);
    x.view.props.context = {
      ...x.view.props.context,
      sessionStamp: "9".repeat(64),
    };
    x.view.props.recovery = original;
    await flush();
    // Read-only original receipt may survive this boundary; execution authority
    // and its executable review must not be put into the root recovery capsule.
    assert.equal(
      Object.hasOwn(original, "key"),
      false,
      "root-retained recovery across sessions must not carry the execution key",
    );
    assert.equal(
      Object.hasOwn(original, "review"),
      false,
      "read-only evidence must not retain an executable review DTO",
    );
  } finally {
    x.view.app.unmount();
  }
});

test("terminal live root callback rejects action before child context props arrive", async () => {
  const x = setup();
  try {
    await flush();
    const originalForm = x.host.id("terminal-form");
    x.view.props.currentContext = () => null;
    await flush();
    await originalForm.props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(x.calls.filter((c) => c.action === "preview").length, 0);
    assert.equal(x.events.length, 0);
  } finally {
    x.view.app.unmount();
  }
});

test("terminal null and empty recovery cannot clear; fresh receipt settles only original tuple", async () => {
  const x = setup();
  try {
    await flush();
    await x.host.id("terminal-form").props.onSubmit({ preventDefault() {} });
    await flush();
    await click(button(x, messages.en.execute)!);
    const original = JSON.parse(JSON.stringify(x.events.at(-1).receipts[0]));
    const other = {
      ...original,
      planId: "a".repeat(48),
      sessionId: "b".repeat(48),
    };
    x.view.props.recovery = { receipts: [original, other] };
    await flush();
    x.view.props.recovery = { receipts: [] };
    await flush();
    x.view.props.recovery = null;
    await flush();
    assert.ok(button(x, "Check original receipt"));
    await click(button(x, "Check original receipt")!);
    assert.equal(x.settled.length, 1);
    assert.equal(x.settled[0][0].planId, original.planId);
    assert.equal(x.settled[0][1].planId, original.planId);
    assert.equal(x.events.at(-1).receipts.length, 1);
    assert.equal(x.events.at(-1).receipts[0].planId, other.planId);
  } finally {
    x.view.app.unmount();
  }
});
