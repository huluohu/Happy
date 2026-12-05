/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled App with real CLI/HTTPS DTO semantics and controlled browser boundary, not browser qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, type N } from "./auth-static-harness.ts";
import {
  APIError,
  setExpectedSession,
  terminalManagementRequest,
} from "../src/api.ts";
import { TerminalConnection } from "../src/terminal-socket.ts";
import { messages } from "../src/locales.ts";
import { terminalMessages } from "../src/terminal-locales.ts";
const wire = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
);
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function until(f: () => boolean) {
  for (let n = 0; n < 80 && !f(); n++) await flush();
  assert.ok(f(), "bounded actual App state reached");
}
function setup(t: test.TestContext, options: any = {}) {
  t.mock.method(Date, "now", () => wire.observedAt);
  const state: any = copy(
      options.initialStarted ? wire.stateAfter : wire.stateBefore,
    ),
    calls: any[] = [];
  if (options.viewer) {
    state.canManageAccounts = false;
    state.canWrite = false;
    state.canEditProfile = true;
  }
  let started = options.initialStarted === true;
  const api = async (path: string, body?: any) => {
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "logout" && options.logout) return options.logout();
    if (path === "state")
      return options.stateRead ? options.stateRead() : copy(state);
    calls.push({ path, body: copy(body ?? null) });
    throw new APIError("not_found");
  };
  const oldFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = String(url).slice(5),
      body = JSON.parse(String(init?.body));
    calls.push({ path, body });
    assert.match(path, /^terminal\//);
    assert.equal(init?.method, "POST");
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      state.sessionStamp,
    );
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Owner"],
      state.ownerStamp,
    );
    const action = path.slice(9);
    const intercepted = await options.intercept?.(action, body, init);
    if (intercepted) return intercepted;
    let value: unknown;
    if (action === "status") {
      if (options.statusFailure)
        return new Response('{"code":"terminal_unavailable"}', {
          status: 503,
          headers: { "Content-Type": "application/json" },
        });
      value = started ? wire.statusAfter : wire.statusBefore;
    } else if (action === "preview")
      value =
        body.operation === "terminal.stop" ? wire.stopReview : wire.review;
    else if (action === "execute") {
      if (options.lost) throw Error("connection_unknown");
      if (options.reject)
        return new Response('{"code":"approval_binding"}', {
          status: 409,
          headers: { "Content-Type": "application/json" },
        });
      started = true;
      value = wire.execute;
    } else if (action === "receipt") {
      if (options.receipt404)
        return new Response('{"code":"plan_missing"}', {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      value = wire.receipt;
    } else if (action === "cancel") value = { status: "cancelled" };
    else if (action === "ticket")
      value = {
        token: "a".repeat(64),
        sessionId: wire.review.sessionId,
        expires: new Date(Date.now() + 10000).toISOString(),
      };
    else throw Error(action);
    return new Response(JSON.stringify(value), {
      headers: { "Content-Type": "application/json" },
    });
  };
  const h = harness(api, options.transaction, {
    components: ["./TerminalManagement.vue"],
    routes: ["terminal", "passkey"],
    origin: "https://management.test",
    api: { APIError, setExpectedSession, terminalManagementRequest },
    imports: {
      "./terminal-renderer": { Terminal: class {} },
      ...(options.imports ?? {}),
    },
    globals: options.globals,
    randomUUID: () => "abababab-abab-abab-abab-abababababab",
    expose: [
      "state",
      "prefs",
      "tab",
      "navigate",
      "mutations",
      "publishState",
      "workspace",
      "stateReadStatus",
      ...(options.expose ?? []),
    ],
  });
  const v = h.mount("App.vue");
  t.after(() => {
    v.app.unmount();
    globalThis.fetch = oldFetch;
    setExpectedSession("");
  });
  return { h, v, state, calls, root: () => v.exposed.value.testState };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-terminal"));
  await until(() => x.h.nodes().some((n) => n.props.id === "terminal-form"));
  await x.h.id("terminal-form").props.onSubmit({ preventDefault() {} });
  await until(() => x.h.nodes().some((n) => n.props.id === "terminal-review"));
}
async function apply(x: ReturnType<typeof setup>) {
  const review = x.h.id("terminal-review");
  const button = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        review.contains(n) &&
        text(n) === messages.en.execute,
    );
  assert.ok(button);
  await click(button);
}
test("actual App terminal consumes original CLI native HTTPS DTOs and settles only fresh original receipt", async (t) => {
  const x = setup(t);
  await prepare(x);
  assert.equal(x.root().mutations.modules.terminal.awaiting, true);
  await apply(x);
  await until(
    () => x.calls.filter((c) => c.path === "terminal/receipt").length === 1,
  );
  assert.equal(x.calls.filter((c) => c.path === "terminal/execute").length, 1);
  assert.equal(x.root().mutations.unknown, false);
});
test("actual App owner terminal authority is not self Passkey viewer authority", async (t) => {
  const x = setup(t, { viewer: true });
  await flush();
  assert.equal(x.root().navigate("terminal"), false);
  assert.equal(x.calls.filter((c) => c.path.startsWith("terminal/")).length, 0);
});
test("actual App terminal dispatched precommit409 and receipt404 remain read-only unknown, never absence proof", async (t) => {
  const x = setup(t, {
    reject: true,
    receipt404: true,
    expose: ["terminalRecovery", "terminalEvents"],
  });
  await prepare(x);
  await apply(x);
  assert.equal(x.root().mutations.unknown, true);
  const original = copy(x.root().terminalRecovery.value.receipts[0]);
  assert.ok(original);
  assert.equal(Object.hasOwn(original, "key"), false);
  assert.equal(Object.hasOwn(original, "review"), false);
  x.root().terminalEvents().recovery({ receipts: [] });
  assert.equal(x.root().terminalRecovery.value.receipts.length, 1);
  const verify = x.h
    .nodes()
    .find((n) => n.type === "button" && text(n) === terminalMessages.en.verify);
  assert.ok(verify);
  await click(verify);
  assert.equal(x.root().mutations.unknown, true);
  assert.equal(x.root().terminalRecovery.value.receipts.length, 1);
  assert.equal(x.calls.filter((c) => c.path === "terminal/execute").length, 1);
});
test("actual App terminal queue cancellation before raw dispatch cannot manufacture unknown evidence", async (t) => {
  let hold = false,
    release: (() => void) | undefined;
  const x = setup(t, {
    transaction: (action: () => Promise<unknown>, current?: () => boolean) =>
      hold
        ? new Promise((resolve) => {
            release = () =>
              resolve(current && !current() ? undefined : action());
          })
        : current && !current()
          ? Promise.resolve(undefined)
          : action(),
    expose: ["terminalRecovery"],
  });
  await prepare(x);
  hold = true;
  const work = apply(x);
  await flush();
  assert.ok(release);
  x.root().navigate("overview");
  release!();
  await work;
  assert.equal(x.calls.filter((c) => c.path === "terminal/execute").length, 0);
  assert.equal(x.root().terminalRecovery.value?.receipts.length ?? 0, 0);
  assert.equal(x.root().mutations.unknown, false);
});
test("actual App terminal lost result preserves immutable old session/book across generic state and exact empty events", async (t) => {
  const x = setup(t, {
    lost: true,
    expose: ["terminalRecovery", "terminalEvents"],
  });
  await prepare(x);
  await apply(x);
  const r = x.root(),
    original = copy(r.terminalRecovery.value.receipts[0]);
  r.terminalEvents().recovery({ receipts: [] });
  r.terminalEvents().recovery(null);
  r.terminalEvents()["mutation-state"](false, false, false);
  assert.equal(r.terminalRecovery.value.receipts.length, 1);
  x.state.identityVersion++;
  x.state.sessionStamp = "d".repeat(64);
  x.state.schema = 31;
  x.state.jobs = [wire.receipt];
  r.publishState(copy(x.state));
  await flush();
  assert.deepEqual(copy(r.terminalRecovery.value.receipts[0]), original);
  assert.equal(r.mutations.unknown, true);
  r.terminalEvents().settled(original, {
    ...wire.receipt,
    service: "f".repeat(48),
  });
  assert.equal(r.mutations.unknown, true);
  r.terminalEvents().settled(original, {
    ...wire.receipt,
    command: "not-public",
  });
  assert.equal(r.mutations.unknown, true);
  const verify = x.h
    .nodes()
    .find((n) => n.type === "button" && text(n) === terminalMessages.en.verify);
  assert.ok(verify);
  await click(verify);
  assert.equal(r.mutations.unknown, false);
  assert.equal(r.terminalRecovery.value.receipts.length, 0);
  assert.equal(x.calls.filter((c) => c.path === "terminal/execute").length, 1);
});
test("actual App terminal retains context through schema 36 but rejects 29/30/37 and private State.terminal", async (t) => {
  const x = setup(t, { expose: ["terminalFreshContext"] });
  await flush();
  x.root().navigate("terminal");
  for (const schema of [29, 30]) {
    x.state.schema = schema;
    x.state.canManageMCPGrants = false;
    x.root().publishState(copy(x.state));
    await flush();
    assert.equal(x.root().terminalFreshContext(), null);
  }
  for (const schema of [28, 31, 32, 33, 34, 35, 36]) {
    x.state.schema = schema;
    x.state.canManageMCPGrants = false;
    x.root().publishState(copy(x.state));
    await flush();
    assert.ok(x.root().terminalFreshContext());
  }
  assert.throws(() =>
    x.root().publishState({
      ...copy(x.state),
      schema: 37,
      canManageMCPGrants: false,
    }),
  );
  assert.throws(() =>
    x.root().publishState({ ...copy(x.state), terminal: { private: true } }),
  );
  assert.equal(Object.hasOwn(x.root().state.value, "terminal"), false);
});
test("actual root distinguishes existing runtime pure reading from admission to fresh terminal ticket", async (t) => {
  const x = setup(t, {
    expose: [
      "terminalFreshContext",
      "terminalConnectionContext",
      "terminalTransport",
      "terminalViewContext",
    ],
  });
  await flush();
  x.root().navigate("terminal");
  await flush();
  const r = x.root(),
    context = copy(r.terminalViewContext.value);
  assert.deepEqual(copy(r.terminalFreshContext()), context);
  r.stateReadStatus.value = "reading";
  assert.equal(r.terminalFreshContext(), null);
  assert.deepEqual(copy(r.terminalConnectionContext()), context);
  await assert.rejects(
    r.terminalTransport.value(
      "ticket",
      { sessionId: wire.review.sessionId },
      context,
    ),
  );
  assert.equal(x.calls.filter((c) => c.path === "terminal/ticket").length, 0);
  r.stateReadStatus.value = "failed";
  assert.equal(r.terminalConnectionContext(), null);
  r.stateReadStatus.value = "current";
  assert.deepEqual(copy(r.terminalFreshContext()), context);
  x.state.canManageAccounts = false;
  r.publishState(copy(x.state));
  assert.equal(r.terminalConnectionContext(), null);
});

function runtimeSetup(t: test.TestContext, options: any = {}) {
  const sockets: any[] = [],
    renderers: any[] = [];
  const factory = (url: string, protocol: string) => {
    assert.equal(url, "wss://management.test/api/terminal/connect");
    assert.equal(protocol, "happy-terminal.v1");
    assert.equal(url.includes("a".repeat(64)), false);
    const socket: any = {
      binaryType: "blob",
      readyState: 0,
      bufferedAmount: 0,
      onopen: null,
      onmessage: null,
      onclose: null,
      onerror: null,
      closed: 0,
      sent: [] as number[][],
      send(data: Uint8Array) {
        this.sent.push([...data]);
      },
      close() {
        this.closed++;
        this.readyState = 3;
      },
    };
    sockets.push(socket);
    return socket;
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
    write(bytes: Uint8Array, done: () => void) {
      this.output.push([...bytes]);
      done();
    }
    dispose() {
      this.disposed++;
      this.output = [];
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
  const x = setup(t, {
    ...options,
    initialStarted: true,
    imports: {
      "./terminal-renderer": { Terminal: Renderer },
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
    expose: [
      "terminalTransport",
      "terminalViewContext",
      "terminalConnectionContext",
      ...(options.expose ?? []),
    ],
  });
  return {
    ...x,
    sockets,
    renderers,
    async connect(open = true) {
      await flush();
      x.root().prefs.locale = "en";
      await click(x.h.id("nav-terminal"));
      await until(() =>
        x.h
          .nodes()
          .some(
            (n) =>
              n.type === "button" && text(n) === terminalMessages.en.connect,
          ),
      );
      const button = x.h
        .nodes()
        .find(
          (n) => n.type === "button" && text(n) === terminalMessages.en.connect,
        )!;
      await click(button);
      assert.equal(sockets.length, 1);
      if (open) {
        sockets[0].readyState = 1;
        sockets[0].onopen?.({});
        await flush();
        assert.equal(sockets[0].sent.length, 1);
        assert.equal(sockets[0].sent[0][0], 2);
      }
      return sockets[0];
    },
  };
}
test("actual App established WS survives pure reading and same ready, but reading cannot mint ticket", async (t) => {
  const x = runtimeSetup(t),
    s = await x.connect(),
    r = x.root();
  const renderer = x.renderers[0];
  r.stateReadStatus.value = "reading";
  await flush();
  assert.equal(s.closed, 0);
  assert.equal(renderer.disposed, 0);
  renderer.input("owned input");
  assert.equal(s.sent.length, 2);
  assert.equal(s.sent[1][0], 0);
  await assert.rejects(
    r.terminalTransport.value(
      "ticket",
      { sessionId: wire.review.sessionId },
      copy(r.terminalViewContext.value),
    ),
  );
  assert.equal(x.calls.filter((c) => c.path === "terminal/ticket").length, 1);
  r.stateReadStatus.value = "current";
  await flush();
  assert.equal(s.closed, 0);
  assert.equal(renderer.disposed, 0);
});
test("actual App reading before WS opens cannot spend first ticket", async (t) => {
  const x = runtimeSetup(t),
    s = await x.connect(false);
  const late = s.onopen;
  x.root().stateReadStatus.value = "reading";
  await flush();
  s.readyState = 1;
  late?.({});
  assert.equal(s.sent.length, 0);
  assert.equal(s.closed, 1);
  assert.equal(x.renderers[0].disposed, 1);
});
test("actual App reading failure closes existing WS immediately and late events cannot revive it", async (t) => {
  const x = runtimeSetup(t),
    s = await x.connect(),
    renderer = x.renderers[0],
    late = s.onmessage;
  x.root().stateReadStatus.value = "reading";
  await flush();
  assert.equal(s.closed, 0);
  x.root().stateReadStatus.value = "failed";
  assert.equal(s.closed, 1);
  assert.equal(renderer.disposed, 1);
  x.root().stateReadStatus.value = "current";
  late?.({ data: new Uint8Array([0, 65]).buffer });
  await flush();
  assert.equal(s.closed, 1);
  assert.equal(renderer.output.length, 0);
  assert.equal(x.sockets.length, 1);
});
test("actual App existing stream is revoked across reading permission or session/version/route changes", async (t) => {
  for (const change of [
    "permission",
    "owner",
    "session",
    "book",
    "version",
    "route",
  ]) {
    await t.test(change, async (child) => {
      const x = runtimeSetup(child),
        s = await x.connect();
      x.root().stateReadStatus.value = "reading";
      if (change === "route") x.root().navigate("overview");
      else if (change === "permission")
        x.root().state.value.canManageAccounts = false;
      else if (change === "owner")
        x.root().state.value.ownerStamp = "f".repeat(64);
      else if (change === "session")
        x.root().publishState({
          ...copy(x.state),
          sessionStamp: "f".repeat(64),
        });
      else if (change === "book") x.root().state.value.identityVersion++;
      else x.root().state.value.version++;
      await flush();
      assert.equal(s.closed, 1);
      assert.equal(x.renderers[0].disposed, 1);
    });
  }
});

test("actual App without a socket clears prior private inventory on authority change during reading, even if next status fails", async (t) => {
  for (const change of ["book", "version"]) {
    await t.test(change, async (child) => {
      const options = { initialStarted: true, statusFailure: false };
      const x = setup(child, options);
      await flush();
      x.root().prefs.locale = "en";
      await click(x.h.id("nav-terminal"));
      const priorSession = wire.review.sessionId.slice(0, 12);
      const visible = () => x.h.nodes().map(text).join("");
      await until(() => visible().includes(priorSession));
      x.root().stateReadStatus.value = "reading";
      await flush();
      assert.ok(
        visible().includes(priorSession),
        "pure reading retains same-authority inventory",
      );
      options.statusFailure = true;
      if (change === "book") x.root().state.value.identityVersion++;
      else x.root().state.value.version++;
      await flush();
      assert.equal(
        visible().includes(priorSession),
        false,
        "prior private inventory cleared independently of fresh/runtime empty keys",
      );
      x.root().stateReadStatus.value = "current";
      await until(
        () => x.calls.filter((c) => c.path === "terminal/status").length >= 2,
      );
      await flush();
      assert.equal(
        visible().includes(priorSession),
        false,
        "failed current-authority status cannot restore prior inventory",
      );
    });
  }
});

// Independent actual App integration review; synthetic socket/browser boundary.
test("independent App review queued ticket loses fresh authority during reading without dispatch", async (t) => {
  let hold = false,
    release: (() => void) | undefined;
  const x = runtimeSetup(t, {
    transaction: (action: () => Promise<unknown>, current?: () => boolean) =>
      hold
        ? new Promise((resolve) => {
            release = () =>
              resolve(current && !current() ? undefined : action());
          })
        : current && !current()
          ? Promise.resolve(undefined)
          : action(),
  });
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-terminal"));
  await until(() =>
    x.h
      .nodes()
      .some(
        (n) => n.type === "button" && text(n) === terminalMessages.en.connect,
      ),
  );
  hold = true;
  const attempt = click(
    x.h
      .nodes()
      .find(
        (n) => n.type === "button" && text(n) === terminalMessages.en.connect,
      )!,
  );
  await flush();
  assert.ok(release);
  x.root().stateReadStatus.value = "reading";
  await flush();
  release!();
  await attempt;
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "terminal/ticket").length, 0);
  assert.equal(x.sockets.length, 0);
  assert.equal(x.renderers.length, 0);
  x.root().stateReadStatus.value = "current";
  await flush();
  assert.equal(x.sockets.length, 0);
});
test("independent App review late old-owner inventory success or401 cannot populate or sign out fresh owner", async (t) => {
  for (const unauthorized of [false, true])
    await t.test(String(unauthorized), async (child) => {
      let held = false,
        switched = false,
        release: ((v: Response) => void) | undefined;
      const x = setup(child, {
        initialStarted: true,
        expose: ["authenticated"],
        intercept: (action: string) => {
          if (action !== "status") return;
          if (!held) {
            held = true;
            return new Promise<Response>((resolve) => {
              release = resolve;
            });
          }
          if (switched)
            return new Response(JSON.stringify(wire.statusBefore), {
              headers: { "Content-Type": "application/json" },
            });
        },
      });
      await flush();
      x.root().prefs.locale = "en";
      await click(x.h.id("nav-terminal"));
      await until(() => !!release);
      switched = true;
      x.state.ownerStamp = "e".repeat(64);
      x.state.sessionStamp = "f".repeat(64);
      x.state.identityVersion++;
      x.root().publishState(copy(x.state));
      await until(
        () => x.calls.filter((c) => c.path === "terminal/status").length >= 2,
      );
      release!(
        new Response(
          unauthorized
            ? '{"code":"unauthorized"}'
            : JSON.stringify(wire.statusAfter),
          {
            status: unauthorized ? 401 : 200,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
      await flush();
      await flush();
      assert.equal(x.root().authenticated.value, true);
      assert.equal(x.root().state.value.ownerStamp, x.state.ownerStamp);
      assert.equal(
        x.h
          .nodes()
          .map(text)
          .join("")
          .includes(wire.review.sessionId.slice(0, 12)),
        false,
      );
    });
});
test("independent App review off-route receipt cannot discharge unknown or buy ticket", async (t) => {
  let hold = false,
    release: ((v: Response) => void) | undefined;
  const x = setup(t, {
    lost: true,
    expose: ["terminalRecovery"],
    intercept: (action: string) => {
      if (hold && action === "receipt")
        return new Promise<Response>((resolve) => {
          release = resolve;
        });
    },
  });
  await prepare(x);
  await apply(x);
  const original = copy(x.root().terminalRecovery.value.receipts[0]);
  hold = true;
  const work = click(
    x.h
      .nodes()
      .find(
        (n) => n.type === "button" && text(n) === terminalMessages.en.verify,
      )!,
  );
  await until(() => !!release);
  x.root().navigate("overview");
  await flush();
  release!(
    new Response(JSON.stringify(wire.receipt), {
      headers: { "Content-Type": "application/json" },
    }),
  );
  await work;
  await flush();
  assert.equal(x.root().mutations.unknown, true);
  assert.deepEqual(copy(x.root().terminalRecovery.value.receipts[0]), original);
  assert.equal(x.calls.filter((c) => c.path === "terminal/ticket").length, 0);
  assert.equal(x.calls.filter((c) => c.path === "terminal/execute").length, 1);
  hold = false;
  x.root().navigate("terminal");
  await flush();
  await click(
    x.h
      .nodes()
      .find(
        (n) => n.type === "button" && text(n) === terminalMessages.en.verify,
      )!,
  );
  await flush();
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.path === "terminal/execute").length, 1);
});
test("independent App review logout revokes established stream before response without automatic reconnect", async (t) => {
  let release: (() => void) | undefined;
  const x = runtimeSetup(t, {
    expose: ["signOut", "authenticated"],
    logout: () =>
      new Promise((resolve) => {
        release = () => resolve({ ok: true });
      }),
  });
  const socket = await x.connect(),
    renderer = x.renderers[0],
    late = socket.onmessage,
    before = socket.sent.length;
  const out = x.root().signOut();
  await until(() => !!release);
  assert.equal(socket.closed, 1);
  assert.ok(renderer.disposed >= 1);
  renderer.input?.("must not send");
  late?.({ data: new Uint8Array([0, 65]).buffer });
  await flush();
  assert.equal(socket.sent.length, before);
  assert.equal(renderer.output.length, 0);
  release!();
  await out;
  await flush();
  assert.equal(x.root().authenticated.value, false);
  assert.equal(x.sockets.length, 1);
  x.state.sessionStamp = "f".repeat(64);
  x.root().publishState(copy(x.state));
  await flush();
  assert.equal(x.sockets.length, 1);
});

test("independent App review historical unknown is readonly even when fresh inventory has connectable session", async (t) => {
  const options: any = { lost: true, expose: ["terminalRecovery"] };
  const x = setup(t, options);
  await prepare(x);
  await apply(x);
  const original = copy(x.root().terminalRecovery.value.receipts[0]);
  options.intercept = (action: string) =>
    action === "status"
      ? new Response(JSON.stringify(wire.statusAfter), {
          headers: { "Content-Type": "application/json" },
        })
      : undefined;
  Object.assign(x.state, copy(wire.stateAfter), {
    sessionStamp: "f".repeat(64),
    identityVersion: x.state.identityVersion + 1,
  });
  x.state.jobs = [wire.receipt];
  x.root().publishState(copy(x.state));
  await until(() =>
    x.h
      .nodes()
      .some(
        (n) => n.type === "button" && text(n) === terminalMessages.en.connect,
      ),
  );
  assert.equal(x.root().mutations.unknown, true);
  assert.deepEqual(copy(x.root().terminalRecovery.value.receipts[0]), original);
  const connect = x.h
    .nodes()
    .find(
      (n) => n.type === "button" && text(n) === terminalMessages.en.connect,
    )!;
  assert.equal(connect.props.disabled, true);
  // Adversarially invoke the mounted handler as well, not only disabled styling.
  await click(connect);
  await x.h.id("terminal-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "terminal/ticket").length, 0);
  assert.equal(x.calls.filter((c) => c.path === "terminal/preview").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "terminal/execute").length, 1);
  assert.equal(x.root().mutations.unknown, true);
});
