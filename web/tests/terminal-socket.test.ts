import test from "node:test";
import assert from "node:assert/strict";
import {
  TerminalConnection,
  type TerminalSocketLike,
} from "../src/terminal-socket.ts";
function fixture() {
  let current = true,
    disposed = 0,
    ended = 0,
    closed = 0,
    url = "",
    protocol = "";
  const sent: Uint8Array[] = [];
  const output: number[][] = [];
  const socket: TerminalSocketLike = {
    binaryType: "blob",
    readyState: 1,
    bufferedAmount: 0,
    onopen: null,
    onmessage: null,
    onclose: null,
    onerror: null,
    send: (v) => sent.push(v.slice()),
    close: () => {
      closed++;
    },
  };
  const renderer = {
    write: (b: Uint8Array, done: () => void) => {
      output.push([...b]);
      done();
    },
    dispose: () => {
      disposed++;
    },
  };
  const c = new TerminalConnection(
    "https://localhost:1234",
    {
      token: "a".repeat(64),
      sessionId: "b".repeat(48),
      expires: new Date(Date.now() + 30000).toISOString(),
    },
    renderer,
    () => current,
    () => {
      ended++;
    },
    (u, p) => {
      url = u;
      protocol = p;
      return socket;
    },
  );
  return {
    c,
    socket,
    sent,
    output,
    get closed() {
      return closed;
    },
    get disposed() {
      return disposed;
    },
    get ended() {
      return ended;
    },
    get url() {
      return url;
    },
    get protocol() {
      return protocol;
    },
    revoke: () => {
      current = false;
    },
  };
}
test("terminal socket ticket is first binary frame and never URL, close clears renderer", () => {
  const f = fixture();
  f.socket.onopen!(new Event("open"));
  assert.equal(f.url, "wss://localhost:1234/api/terminal/connect");
  assert.equal(f.protocol, "happy-terminal.v1");
  assert.equal(f.sent[0][0], 2);
  assert.equal(f.sent[0].length, 65);
  assert.equal(f.c.input("hello"), true);
  f.socket.onmessage!({
    data: new Uint8Array([0, 65, 66]).buffer,
  } as MessageEvent);
  assert.deepEqual(f.output, [[65, 66]]);
  f.c.close();
  f.c.close();
  assert.equal(f.disposed, 1);
  assert.equal(f.closed, 1);
  assert.equal(f.ended, 1);
});
test("terminal late output and input after authority changes fail closed", () => {
  const f = fixture();
  f.socket.onopen!(new Event("open"));
  const late = f.socket.onmessage!;
  f.revoke();
  late({ data: new Uint8Array([0, 65]).buffer } as MessageEvent);
  assert.equal(f.output.length, 0);
  assert.equal(f.c.input("late"), false);
  assert.equal(f.disposed, 1);
});
test("terminal invalid frames and excessive socket backpressure close", () => {
  for (const data of [
    "text",
    new Uint8Array([2, 65]).buffer,
    new ArrayBuffer(5000),
  ]) {
    const f = fixture();
    f.socket.onopen!(new Event("open"));
    f.socket.onmessage!({ data } as MessageEvent);
    assert.equal(f.disposed, 1);
  }
  const f = fixture();
  f.socket.onopen!(new Event("open"));
  f.socket.bufferedAmount = 65537;
  assert.equal(f.c.input("x"), false);
  assert.equal(f.disposed, 1);
});

test("terminal close clears bytes still queued in renderer", () => {
  let retained: Uint8Array | null = null;
  const socket: TerminalSocketLike = {
    binaryType: "blob",
    readyState: 1,
    bufferedAmount: 0,
    onopen: null,
    onmessage: null,
    onclose: null,
    onerror: null,
    send: () => {},
    close: () => {},
  };
  const c = new TerminalConnection(
    "https://localhost:1234",
    {
      token: "a".repeat(64),
      sessionId: "b".repeat(48),
      expires: new Date(Date.now() + 30000).toISOString(),
    },
    {
      write: (bytes) => {
        retained = bytes;
      },
      dispose: () => {},
    },
    () => true,
    () => {},
    () => socket,
  );
  socket.onopen!(new Event("open"));
  socket.onmessage!({
    data: new Uint8Array([0, 65, 66]).buffer,
  } as MessageEvent);
  assert.deepEqual(Array.from(retained!), [65, 66]);
  c.close();
  assert.deepEqual(Array.from(retained!), [0, 0]);
});
