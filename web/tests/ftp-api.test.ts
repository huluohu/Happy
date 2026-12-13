import test from "node:test";
import assert from "node:assert/strict";
import {
  ftpManagementRequest,
  setExpectedSession,
  APIError,
} from "../src/api.ts";
test("FTP named raw transport snapshots synchronous credentials, exact namespace/session and caps", async () => {
  const old = globalThis.fetch;
  setExpectedSession("a".repeat(64));
  let called = 0;
  let response = '{"services":null}';
  let status = 200;
  globalThis.fetch = async (url, options) => {
    called++;
    assert.equal(options?.credentials, "same-origin");
    assert.equal(options?.redirect, "error");
    assert.equal(
      (options?.headers as Record<string, string>)["X-Happy-Session"],
      "a".repeat(64),
    );
    if (url === "/api/ftp/stage-credentials")
      assert.equal(
        options?.body,
        '{"name":"owned","users":[{"username":"alice","password":"synthetic-only"}]}',
      );
    return new Response(response, {
      status,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    assert.deepEqual(await ftpManagementRequest("ftp/status"), {
      services: null,
    });
    const b = {
      name: "owned",
      users: [{ username: "alice", password: "synthetic-only" }],
    };
    const pending = ftpManagementRequest("ftp/stage-credentials", b);
    b.users = [];
    await pending;
    for (const raw of [
      '{"x":1,"x":2}',
      '{"x":"\\ud800"}',
      '{"x":9007199254740992}',
      "{} {}",
      "\ufeff{}",
      '{"x":1.2}',
    ]) {
      response = raw;
      await assert.rejects(ftpManagementRequest("ftp/status"), APIError);
    }
    response = " ".repeat(131073);
    await assert.rejects(ftpManagementRequest("ftp/status"));
    response = " ".repeat(65537);
    await assert.rejects(ftpManagementRequest("ftp/preview", {}));
    const count = called;
    for (const path of [
      "ftp/status?x",
      "ftp/receipt#x",
      "ftp/STATUS",
      "ftp/%73tatus",
      "ftp/status/",
      "ftp/future",
      "http/waf?service=x",
      "https://elsewhere/",
    ])
      await assert.rejects(ftpManagementRequest(path));
    await assert.rejects(ftpManagementRequest("ftp/status", {}));
    await assert.rejects(ftpManagementRequest("ftp/execute"));
    assert.equal(called, count);
    response = "{}";
    status = 201;
    await assert.rejects(ftpManagementRequest("ftp/status"));
    setExpectedSession("");
    await assert.rejects(ftpManagementRequest("ftp/status"));
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("FTP raw errors strictly bind actual HTTP/code and reject malformed UTF8, MIME and range", async () => {
  const old = globalThis.fetch;
  setExpectedSession("a".repeat(64));
  let body: string | Uint8Array = '{"code":"approval_binding"}',
    status = 409,
    headers: Record<string, string> = { "Content-Type": "application/json" };
  globalThis.fetch = async () => new Response(body, { status, headers });
  try {
    await assert.rejects(
      ftpManagementRequest("ftp/execute", {}),
      (e: unknown) => e instanceof APIError && e.code === "approval_binding",
    );
    status = 403;
    await assert.rejects(
      ftpManagementRequest("ftp/execute", {}),
      (e: unknown) => e instanceof APIError && e.code === "connection_unknown",
    );
    status = 200;
    body = new Uint8Array([0x80]);
    await assert.rejects(ftpManagementRequest("ftp/status"));
    body = "{}";
    headers = { "Content-Type": "text/html" };
    await assert.rejects(ftpManagementRequest("ftp/status"));
    headers = {
      "Content-Type": "application/json",
      "Content-Range": "bytes 0-1/2",
    };
    await assert.rejects(ftpManagementRequest("ftp/status"));
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});

test("FTPS account approval uses only four named session-bound POSTs", async (t) => {
  const session = "a".repeat(64);
  setExpectedSession(session);
  t.after(() => setExpectedSession(""));
  const seen: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, opts: RequestInit) => {
    assert.equal(opts.method, "POST");
    assert.equal(
      (opts.headers as Record<string, string>)["X-Happy-Session"],
      session,
    );
    seen.push(url);
    return new Response("{}", {
      headers: { "Content-Type": "application/json" },
    });
  });
  const names = ["state", "preview", "cancel", "suspend"].map(
    (verb) => "ftp/account-" + verb,
  );
  for (const name of names) await ftpManagementRequest(name, {});
  await assert.rejects(ftpManagementRequest("ftp/account-restart", {}));
  await assert.rejects(ftpManagementRequest(names[0]));
  assert.deepEqual(
    seen,
    names.map((n) => "/api/" + n),
  );
});
