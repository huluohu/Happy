import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  downloadFilesDAV,
  downloadDAVSnapshot,
  listFilesDAV,
  quotaFilesDAV,
} from "../src/files-dav-api.ts";

test("DAV transport posts only the chosen name and accepts complete bytes without a digest", async () => {
  const session = "a".repeat(64);
  const name = "审计 Q4.txt";
  const original = globalThis.fetch;
  let calls = 0;
  const contents = new Uint8Array([7, 0, 255]);
  setExpectedSession(session);
  globalThis.fetch = async (input, init) => {
    calls++;
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).get("X-Happy-Session"), session);
    if (input === "/api/files/dav-source") {
      assert.equal(init?.method, "GET");
      const json = JSON.stringify([{ name, directory: false }]);
      return new Response(json, {
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(new TextEncoder().encode(json).length),
        },
      });
    }
    assert.equal(input, "/api/files/dav-source/download");
    assert.equal(init?.method, "POST");
    assert.deepEqual(JSON.parse(String(init?.body)), { name });
    return new Response(contents, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": calls === 2 ? "3" : "4",
      },
    });
  };
  try {
    const signal = new AbortController().signal;
    const entries = await listFilesDAV(session, signal);
    assert.deepEqual(entries, [{ name, directory: false }]);
    const file = await downloadFilesDAV(entries[0]!.name, session, signal);
    assert.deepEqual(new Uint8Array(await file.arrayBuffer()), contents);
    await assert.rejects(
      downloadFilesDAV(name, session, signal),
      /files_invalid/,
    );
    await assert.rejects(
      downloadFilesDAV(name, "b".repeat(64), signal),
      /files_forbidden/,
    );
    await assert.rejects(
      downloadFilesDAV("../other", session, signal),
      /files_invalid/,
    );
    assert.equal(calls, 3);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("upstream denied is distinct from Happy session denial or upstream downtime", async () => {
  const session = "a".repeat(64);
  const original = globalThis.fetch;
  let status = 424;
  setExpectedSession(session);
  globalThis.fetch = async () =>
    new Response("synthetic untrusted upstream text", { status });
  try {
    const signal = new AbortController().signal;
    await assert.rejects(
      listFilesDAV(session, signal),
      /^Error: dav_source_access_denied$/,
    );
    status = 403;
    await assert.rejects(
      listFilesDAV(session, signal),
      /^Error: files_forbidden$/,
    );
    status = 503;
    await assert.rejects(
      listFilesDAV(session, signal),
      /^Error: dav_source_unavailable$/,
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("DAV nested operations send only bounded decoded segments to fixed routes", async () => {
  const session = "c".repeat(64);
  const signal = new AbortController().signal;
  const original = globalThis.fetch;
  const folder = ["2026", "审计 Q4"];
  let calls = 0;
  setExpectedSession(session);
  globalThis.fetch = async (route, init) => {
    calls++;
    assert.equal(init?.method, "POST");
    if (calls === 1) {
      assert.equal(route, "/api/files/dav-source/browse");
      assert.deepEqual(JSON.parse(String(init?.body)), { folder });
      return new Response("[]", {
        headers: {
          "Content-Type": "application/json",
          "Content-Length": "2",
        },
      });
    }
    assert.equal(route, "/api/files/dav-source/download");
    assert.deepEqual(JSON.parse(String(init?.body)), {
      folder,
      name: "摘要.txt",
    });
    return new Response("OK", {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": "2",
      },
    });
  };
  try {
    assert.deepEqual(await listFilesDAV(session, signal, folder), []);
    assert.equal(
      await (
        await downloadFilesDAV("摘要.txt", session, signal, folder)
      ).text(),
      "OK",
    );
    await assert.rejects(
      listFilesDAV(session, signal, [".."]),
      /files_invalid/,
    );
    await assert.rejects(
      listFilesDAV(session, signal, ["%2e%2e"]),
      /files_invalid/,
    );
    await assert.rejects(
      listFilesDAV(session, signal, ["http://example.invalid/"]),
      /files_invalid/,
    );
    await assert.rejects(
      downloadFilesDAV("%252e", session, signal, folder),
      /files_invalid/,
    );
    assert.equal(calls, 2);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("DAV source stamp prevents files from a changed source being mistaken for the reviewed source", async () => {
  const session = "c".repeat(64);
  const a = "dav-" + "a".repeat(32);
  const b = "dav-" + "b".repeat(32);
  const signal = new AbortController().signal;
  const original = globalThis.fetch;
  setExpectedSession(session);
  let requests = 0;
  globalThis.fetch = async (_route, init) => {
    assert.equal(new Headers(init?.headers).get("X-Happy-DAV-Source"), b);
    requests++;
    return new Response("B", {
      headers: {
        "Content-Length": "1",
        "Content-Type": "application/octet-stream",
        "X-Happy-DAV-Source": requests === 1 ? a : b,
      },
    });
  };
  try {
    await assert.rejects(
      downloadFilesDAV("audit.txt", session, signal, ["reports"], b),
      /dav_source_changed/,
    );
    assert.equal(
      await (
        await downloadFilesDAV("audit.txt", session, signal, ["reports"], b)
      ).text(),
      "B",
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("DAV quota is a stamped scoped read and keeps large bytes and special states exact", async () => {
  const session = "b".repeat(64);
  const source = "dav-" + "a".repeat(32);
  const signal = new AbortController().signal;
  const original = globalThis.fetch;
  const folder = ["年度", "Q4"];
  let status = 200;
  let returned = source;
  let payload = '{"usedBytes":"18446744073709551615","availableBytes":"0"}';
  let calls = 0;
  setExpectedSession(session);
  globalThis.fetch = async (route, init) => {
    calls++;
    assert.equal(route, "/api/files/dav-source/quota");
    assert.equal(init?.method, "POST");
    assert.equal(init?.cache, "no-store");
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).get("X-Happy-DAV-Source"), source);
    assert.deepEqual(JSON.parse(String(init?.body)), { folder });
    return new Response(payload, {
      status,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(payload.length),
        "X-Happy-DAV-Source": returned,
      },
    });
  };
  try {
    assert.deepEqual(await quotaFilesDAV(session, signal, folder, source), {
      usedBytes: "18446744073709551615",
      availableBytes: "0",
    });
    payload = '{"usedBytes":"7","availableState":"unlimited"}';
    assert.deepEqual(await quotaFilesDAV(session, signal, folder, source), {
      usedBytes: "7",
      availableState: "unlimited",
    });
    for (const bad of [
      '{"usedBytes":"18446744073709551616","availableBytes":"1"}',
      '{"usedBytes":7,"availableBytes":"0"}',
      '{"usedBytes":"7","availableBytes":"0","availableState":"unknown"}',
      '{"usedBytes":"7","availableState":"invented"}',
    ]) {
      payload = bad;
      await assert.rejects(
        quotaFilesDAV(session, signal, folder, source),
        /files_invalid/,
      );
    }
    returned = "dav-" + "b".repeat(32);
    await assert.rejects(
      quotaFilesDAV(session, signal, folder, source),
      /dav_source_changed/,
    );
    status = 422;
    await assert.rejects(
      quotaFilesDAV(session, signal, folder, source),
      /dav_source_quota_unavailable/,
    );
    await assert.rejects(
      quotaFilesDAV(session, signal, [".."], source),
      /files_invalid/,
    );
    assert.equal(calls, 8);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("DAV versioned list and download preserve exact reviewed tag and refuse a changed response", async () => {
  const session = "a".repeat(64);
  const signal = new AbortController().signal;
  const before = globalThis.fetch;
  const etag = '"q4-v1"';
  const bytes = new Uint8Array([1, 0, 255]);
  let mode = 0;
  let calls = 0;
  setExpectedSession(session);
  globalThis.fetch = async (input, init) => {
    calls++;
    if (input === "/api/files/dav-source") {
      assert.equal(
        new Headers(init?.headers).get("X-Happy-DAV-Validators"),
        "strong-etag",
      );
      const raw = JSON.stringify([
        { name: "report.txt", directory: false, etag },
      ]);
      return new Response(raw, {
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(raw.length),
        },
      });
    }
    assert.deepEqual(JSON.parse(String(init?.body)), {
      name: "report.txt",
      ifMatch: etag,
    });
    if (mode === 1) return new Response(null, { status: 412 });
    return new Response(bytes, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": "3",
        ETag: mode === 2 ? '"other"' : etag,
      },
    });
  };
  try {
    const [entry] = await listFilesDAV(session, signal);
    assert.equal(entry?.etag, etag);
    const get = () =>
      downloadFilesDAV("report.txt", session, signal, [], undefined, etag);
    assert.deepEqual(new Uint8Array(await (await get()).arrayBuffer()), bytes);
    mode = 1;
    await assert.rejects(get, /^Error: dav_source_revision_changed$/);
    mode = 2;
    await assert.rejects(get, /^Error: dav_source_revision_changed$/);
    await assert.rejects(
      downloadFilesDAV(
        "report.txt",
        session,
        signal,
        [],
        undefined,
        etag + "\n",
      ),
      /files_invalid/,
    );
    assert.equal(calls, 4);
  } finally {
    globalThis.fetch = before;
    setExpectedSession("");
  }
});

test("DAV snapshot only accepts the complete ZIP from the source stamped on its listing", async () => {
  const snapshot = downloadDAVSnapshot;
  const session = "a".repeat(64);
  const source = "dav-" + "b".repeat(32);
  const original = globalThis.fetch;
  let seen: string | undefined;
  let calls = 0;
  setExpectedSession(session);
  globalThis.fetch = async (route, init) => {
    calls++;
    const stamp = calls === 3 ? "dav-" + "c".repeat(32) : source;
    if (calls === 1)
      return new Response("[]", {
        headers: {
          "X-Happy-DAV-Source": stamp,
          "Content-Type": "application/json",
          "Content-Length": "2",
        },
      });
    assert.equal(route, "/api/files/dav-source/snapshot");
    assert.equal(init?.method, "POST");
    assert.equal(new Headers(init?.headers).get("X-Happy-DAV-Source"), source);
    assert.deepEqual(JSON.parse(String(init?.body)), {
      folder: ["年度"],
      ...(calls === 5 ? { tree: true } : {}),
    });
    return new Response(
      new Uint8Array([80, 75, 5, 6, ...new Array<number>(18).fill(0)]),
      {
        headers: {
          "X-Happy-DAV-Source": stamp,
          "Content-Type": "application/zip",
          "Content-Length": calls === 4 ? "23" : "22",
        },
      },
    );
  };
  try {
    const signal = new AbortController().signal;
    await listFilesDAV(session, signal, [], undefined, (id) => {
      seen = id;
    });
    assert.equal(seen, source);
    const zip = await snapshot(session, signal, ["年度"], source);
    assert.equal(zip.type, "application/zip");
    assert.equal(zip.size, 22);
    await assert.rejects(
      snapshot(session, signal, ["年度"], source),
      /dav_source_changed/,
    );
    await assert.rejects(
      snapshot(session, signal, ["年度"], source),
      /files_invalid/,
    );
    await assert.rejects(
      snapshot(session, signal, ["年度"], ""),
      /files_invalid/,
    );
    const recursive = await snapshot(session, signal, ["年度"], source, true);
    assert.equal(recursive.size, 22);
    assert.equal(calls, 5);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});
