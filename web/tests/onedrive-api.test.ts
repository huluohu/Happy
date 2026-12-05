import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { setExpectedSession } from "../src/api.ts";
import {
  consentLink,
  exportOneDriveFolder,
  oneDriveRequest,
  safeDownloadName,
} from "../src/onedrive-api.ts";

test("OneDrive only opens Microsoft personal read-only consent", () => {
  const base =
    "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize";
  const query =
    "?scope=Files.Read&response_type=code&code_challenge_method=S256";
  assert.equal(consentLink(base + query), base + query);
  for (const input of [
    base + query + "&scope=Files.ReadWrite",
    base +
      "?scope=Files.ReadWrite&response_type=code&code_challenge_method=S256",
    base.replace("consumers", "common") + query,
    base.replace("login.microsoftonline.com", "login.example.test") + query,
    base + query + "#unexpected",
  ])
    assert.throws(() => consentLink(input));
});

test("OneDrive browser API sends only same-origin actions with the current session stamp", async (t) => {
  const previous = globalThis.fetch;
  setExpectedSession("a".repeat(64));
  t.after(() => {
    globalThis.fetch = previous;
    setExpectedSession("");
  });
  globalThis.fetch = async (target, init) => {
    assert.equal(target, "/api/onedrive/list");
    assert.equal(init?.redirect, "error");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      "a".repeat(64),
    );
    assert.equal(init?.body, '{"itemId":"A!B"}');
    return new Response('{"entries":[]}', {
      headers: { "content-type": "application/json" },
    });
  };
  const response = await oneDriveRequest(
    "list",
    "A!B",
    new AbortController().signal,
  );
  assert.deepEqual(await response.json(), { entries: [] });
});

test("OneDrive downloads preserve Chinese filenames and strip local separators and controls", () => {
  assert.equal(safeDownloadName("目录/中文.txt"), "目录_中文.txt");
  assert.equal(safeDownloadName(".."), "download");
  assert.equal(safeDownloadName("é" + String.fromCharCode(9) + "x"), "é_x");
});

test("OneDrive ZIP same-origin response bytes must match the declared digest", async (t) => {
  const fetch = globalThis.fetch;
  const data = "test archive data";
  const hash = createHash("sha256").update(data).digest("hex");
  const signal = new AbortController().signal;
  const files = [
    {
      id: "A",
      name: "附件.txt",
      folder: false,
      size: 3,
      revision: "a".repeat(64),
    },
  ];
  let tamper = false;
  setExpectedSession("b".repeat(64));
  t.after(() => {
    globalThis.fetch = fetch;
    setExpectedSession("");
  });
  globalThis.fetch = async (target, init) => {
    assert.equal(target, "/api/onedrive/export");
    assert.equal(init?.method, "POST");
    assert.equal(init?.redirect, "error");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      "b".repeat(64),
    );
    assert.deepEqual(JSON.parse(String(init?.body)), {
      itemId: "folder",
      entries: files,
    });
    return new Response(tamper ? "different archive" : data, {
      headers: { "content-type": "application/zip", "X-Happy-SHA256": hash },
    });
  };
  assert.equal(
    await (await exportOneDriveFolder("folder", files, signal)).text(),
    data,
  );
  tamper = true;
  await assert.rejects(
    exportOneDriveFolder("folder", files, signal),
    /export_integrity/,
  );
});
