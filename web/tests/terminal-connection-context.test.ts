/* eslint-disable @typescript-eslint/no-explicit-any -- Compiled component plus real bounded socket class with owned synthetic renderer/socket. */
import test from "node:test";
import assert from "node:assert/strict";
import { ref } from "vue";
import { harness, flush, click } from "./auth-static-harness.ts";
import { TerminalConnection } from "../src/terminal-socket.ts";
function setup(waitForRenderer?: () => Promise<void>) {
  const mode = ref("current"),
    allowed = ref(true),
    active = ref(true),
    context = ref({
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      identityVersion: 1,
      configVersion: 1,
    });
  const fresh = () =>
    active.value && allowed.value && mode.value === "current"
      ? { ...context.value }
      : null;
  const runtime = () =>
    active.value && allowed.value && ["current", "reading"].includes(mode.value)
      ? { ...context.value }
      : null;
  const sockets: any[] = [],
    renderers: any[] = [],
    calls: string[] = [];
  const factory = () => {
    const s: any = {
      binaryType: "blob",
      readyState: 0,
      bufferedAmount: 0,
      onopen: null,
      onmessage: null,
      onclose: null,
      onerror: null,
      sent: [] as number[][],
      closed: 0,
      send(b: Uint8Array) {
        this.sent.push([...b]);
      },
      close() {
        this.closed++;
        this.readyState = 3;
      },
    };
    sockets.push(s);
    return s;
  };
  class Renderer {
    options: any = {};
    parser = { registerOscHandler: () => ({ dispose() {} }) };
    input: any;
    output: number[][] = [];
    disposed = 0;
    constructor() {
      renderers.push(this);
    }
    open() {}
    focus() {}
    resize() {}
    onData(f: any) {
      this.input = f;
    }
    write(b: Uint8Array, done: () => void) {
      this.output.push([...b]);
      done();
    }
    dispose() {
      this.disposed++;
    }
  }
  class Connection {
    constructor(...args: any[]) {
      return new TerminalConnection(
        args[0],
        args[1],
        args[2],
        args[3],
        args[4],
        factory,
        args[6],
      );
    }
  }
  const profile = {
      name: "upper",
      programSHA256: "c".repeat(64),
      binding: "d".repeat(64),
    },
    sessionId = "e".repeat(48);
  let rendererLoads = 0;
  const host = harness(
    async () => {
      throw Error("unexpected ordinary API");
    },
    undefined,
    {
      imports: {
        get "./terminal-renderer"() {
          rendererLoads++;
          return waitForRenderer
            ? waitForRenderer().then(() => ({ Terminal: Renderer }))
            : { Terminal: Renderer };
        },
        "./terminal-socket": { TerminalConnection: Connection },
      },
      globals: {
        location: { origin: "https://management.test" },
        getComputedStyle: () => ({
          getPropertyValue: (k: string) =>
            k === "--surface" ? "#171B1C" : "#A7C4B6",
          backgroundColor: "#171B1C",
          color: "#A7C4B6",
        }),
      },
    },
  );
  const view = host.mount("TerminalManagement.vue", {
    context: context.value,
    currentContext: fresh,
    connectionContext: runtime,
    active: true,
    blocked: false,
    locale: "en",
    recovery: null,
    transport: async (action: string) => {
      calls.push(action);
      if (action === "status")
        return {
          available: true,
          version: 1,
          profiles: [profile],
          sessions: [
            {
              id: sessionId,
              profile: "upper",
              programSHA256: profile.programSHA256,
              binding: profile.binding,
              phase: "ready",
              runtime: "ready",
            },
          ],
          remaining: 63,
          isolation: "fixed-profile-service-uid-not-os-sandbox",
        };
      if (action === "ticket") {
        if (!fresh()) throw Error("stale");
        return {
          token: "f".repeat(64),
          sessionId,
          expires: new Date(Date.now() + 30000).toISOString(),
        };
      }
      throw Error(action);
    },
  });
  const button = (label: string) =>
    host
      .nodes()
      .find(
        (n: any) =>
          n.type === "button" &&
          (n.text === label || n.children.some((c: any) => c.text === label)),
      )!;
  return {
    host,
    view,
    mode,
    allowed,
    active,
    context,
    sockets,
    renderers,
    calls,
    get rendererLoads() {
      return rendererLoads;
    },
    button,
    async connect() {
      await flush();
      await click(button("Connect once"));
      assert.equal(sockets.length, 1);
    },
    open() {
      const s = sockets[0];
      s.readyState = 1;
      s.onopen?.(new Event("open"));
    },
  };
}
test("established stream survives same-authority reading and ready without reconnect", async () => {
  const x = setup();
  try {
    await x.connect();
    x.open();
    await flush();
    assert.equal(x.sockets[0].sent.length, 1);
    x.mode.value = "reading";
    await flush();
    x.renderers[0].input("owned");
    assert.equal(x.sockets[0].closed, 0);
    assert.equal(x.sockets[0].sent.length, 2);
    x.sockets[0].onmessage({ data: new Uint8Array([0, 65, 66]).buffer });
    assert.equal(x.renderers[0].output.length, 1);
    x.mode.value = "current";
    await flush();
    assert.equal(x.sockets[0].closed, 0);
    assert.equal(x.calls.filter((c) => c === "ticket").length, 1);
  } finally {
    x.view.app.unmount();
  }
});
test("reading never authorizes new ticket or first frame on unopened socket", async () => {
  const x = setup();
  try {
    await flush();
    x.mode.value = "reading";
    await flush();
    await click(x.button("Connect once"));
    assert.equal(x.calls.filter((c) => c === "ticket").length, 0);
    x.mode.value = "current";
    await flush();
    await x.connect();
    x.mode.value = "reading";
    x.open();
    await flush();
    assert.equal(x.sockets[0].sent.length, 0);
    assert.ok(x.sockets[0].closed > 0);
  } finally {
    x.view.app.unmount();
  }
});
test("reading to failed or authority loss proactively closes established stream", async () => {
  for (const action of [
    "failed",
    "permission",
    "owner",
    "session",
    "book",
    "config",
    "route",
  ]) {
    const x = setup();
    try {
      await x.connect();
      x.open();
      await flush();
      x.mode.value = "reading";
      await flush();
      if (action === "failed") x.mode.value = "failed";
      if (action === "permission") x.allowed.value = false;
      if (action === "owner")
        x.context.value = { ...x.context.value, ownerStamp: "9".repeat(64) };
      if (action === "session")
        x.context.value = { ...x.context.value, sessionStamp: "8".repeat(64) };
      if (action === "book")
        x.context.value = { ...x.context.value, identityVersion: 2 };
      if (action === "config")
        x.context.value = { ...x.context.value, configVersion: 2 };
      if (action === "route") x.active.value = false;
      assert.ok(
        x.sockets[0].closed > 0,
        action + " must close synchronously without next frame",
      );
      const count = x.sockets[0].sent.length;
      x.renderers[0].input("late");
      assert.equal(x.sockets[0].sent.length, count);
      await flush();
    } finally {
      x.view.app.unmount();
    }
  }
});
test("fresh gate loss releases busy and controls recover when ready without new authority", async () => {
  const x = setup();
  try {
    await flush();
    x.mode.value = "reading";
    await flush();
    assert.equal(x.button("Review start").props.disabled, true);
    x.mode.value = "current";
    await flush();
    assert.equal(x.button("Review start").props.disabled, false);
  } finally {
    x.view.app.unmount();
  }
});

test("loss of fresh gate releases an in-flight read without killing retained runtime", async () => {
  const x = setup();
  try {
    await x.connect();
    x.open();
    await flush();
    const transport = x.view.props.transport;
    let resolve!: (v: any) => void;
    let once = true;
    x.view.props.transport = async (...args: any[]) => {
      if (args[0] === "status" && once) {
        once = false;
        return new Promise((r) => {
          resolve = r;
        });
      }
      return transport(...args);
    };
    await flush();
    const pending = x
      .button("Refresh status")
      .props.onClick({ preventDefault() {} });
    await flush();
    x.mode.value = "reading";
    await flush();
    assert.equal(x.sockets[0].closed, 0);
    x.mode.value = "current";
    await flush();
    assert.equal(x.button("Review start").props.disabled, false);
    resolve(await transport("status", {}));
    await pending;
    await flush();
    assert.equal(x.sockets[0].closed, 0);
    assert.equal(x.calls.filter((c) => c === "ticket").length, 1);
  } finally {
    x.view.app.unmount();
  }
});

test("independent: authority change during reading clears prior-owner private inventory before failed refresh", async () => {
  const x = setup();
  try {
    await flush();
    const oldSession = "e".repeat(12);
    const visibleOld = () =>
      x.host
        .nodes()
        .some(
          (n: any) => typeof n.text === "string" && n.text.includes(oldSession),
        );
    assert.equal(
      visibleOld(),
      true,
      "owned initial status is actually mounted",
    );
    x.mode.value = "reading";
    await flush();
    const oldTransport = x.view.props.transport;
    x.view.props.transport = async (action: string, ...args: any[]) => {
      if (action === "status") throw new Error("connection_unknown");
      return oldTransport(action, ...args);
    };
    x.context.value = {
      ...x.context.value,
      ownerStamp: "9".repeat(64),
      sessionStamp: "8".repeat(64),
    };
    x.view.props.context = x.context.value;
    await flush();
    assert.equal(
      visibleOld(),
      false,
      "old owner session IDs must clear even while fresh gate is already absent",
    );
    x.mode.value = "current";
    await flush();
    assert.equal(
      visibleOld(),
      false,
      "failed new-owner status must not preserve previous private inventory",
    );
  } finally {
    x.view.app.unmount();
  }
});

test("independent: fresh loss inside first-frame send cannot become established via runtime lease", async () => {
  const x = setup();
  try {
    await x.connect();
    const socket = x.sockets[0];
    const send = socket.send.bind(socket);
    socket.send = (b: Uint8Array) => {
      send(b);
      x.mode.value = "reading";
    };
    x.open();
    assert.ok(
      socket.closed > 0,
      "ready callback must still require fresh authority after first frame send",
    );
    const count = socket.sent.length;
    x.renderers[0].input("must not use runtime lease before fresh ready");
    assert.equal(socket.sent.length, count);
    x.mode.value = "current";
    await flush();
    assert.equal(x.calls.filter((c) => c === "ticket").length, 1);
    assert.equal(x.sockets.length, 1, "returning to ready cannot reconnect");
  } finally {
    x.view.app.unmount();
  }
});

test("reading without a connection clears private inventory on every authority boundary", async () => {
  for (const boundary of [
    "owner",
    "session",
    "book",
    "config",
    "route",
    "failed",
    "permission",
  ]) {
    const x = setup();
    try {
      await flush();
      const visible = () =>
        x.host
          .nodes()
          .some(
            (n: any) =>
              typeof n.text === "string" && n.text.includes("e".repeat(12)),
          );
      assert.equal(visible(), true);
      x.mode.value = "reading";
      await flush();
      assert.equal(visible(), true, "same authority reading retains inventory");
      if (boundary === "owner")
        x.context.value = { ...x.context.value, ownerStamp: "9".repeat(64) };
      if (boundary === "session")
        x.context.value = { ...x.context.value, sessionStamp: "8".repeat(64) };
      if (boundary === "book")
        x.context.value = { ...x.context.value, identityVersion: 2 };
      if (boundary === "config")
        x.context.value = { ...x.context.value, configVersion: 2 };
      if (boundary === "route") x.active.value = false;
      if (boundary === "failed") x.mode.value = "failed";
      if (boundary === "permission") x.allowed.value = false;
      await flush();
      assert.equal(
        visible(),
        false,
        boundary + " clears private inventory before prop delivery",
      );
      assert.equal(x.sockets.length, 0);
    } finally {
      x.view.app.unmount();
    }
  }
});

test("optional terminal renderer waits for explicit Connect and loads before ticket", async (t) => {
  let ready!: () => void;
  const deferred = new Promise<void>((resolve) => {
    ready = resolve;
  });
  const x = setup(() => deferred);
  t.after(() => x.view.app.unmount());
  await flush();
  assert.equal(x.rendererLoads, 0);
  assert.deepEqual(x.calls, ["status"]);
  const connecting = click(x.button("Connect once"));
  await flush();
  assert.equal(x.rendererLoads, 1);
  assert.deepEqual(x.calls, ["status"]);
  assert.equal(x.sockets.length, 0);
  ready();
  await connecting;
  assert.deepEqual(x.calls, ["status", "ticket"]);
  assert.equal(x.sockets.length, 1);
});
test("failed optional rendering requests no ticket and keeps manual connect available", async (t) => {
  let attempts = 0;
  const x = setup(async () => {
    if (++attempts === 1) throw Error("owned unavailable renderer");
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await click(x.button("Connect once"));
  assert.deepEqual(x.calls, ["status"]);
  assert.equal(x.sockets.length, 0);
  assert.equal(x.button("Connect once").props.disabled, false);
  await x.connect();
  assert.deepEqual(x.calls, ["status", "ticket"]);
});

test("loss of terminal route during deferred rendering emits no ticket or stale socket", async (t) => {
  let ready!: () => void;
  const deferred = new Promise<void>((resolve) => {
    ready = resolve;
  });
  const x = setup(() => deferred);
  t.after(() => x.view.app.unmount());
  await flush();
  const connecting = click(x.button("Connect once"));
  await flush();
  assert.equal(x.rendererLoads, 1);
  x.view.props.active = false;
  x.active.value = false;
  await flush();
  ready();
  await connecting;
  assert.deepEqual(x.calls, ["status"]);
  assert.equal(x.sockets.length, 0);
  assert.equal(x.renderers.length, 0);
});
