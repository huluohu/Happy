import { resolveObjectURL } from "node:buffer";
import * as onedriveAPI from "../src/onedrive-api.ts";
import { harness, flush, click } from "./auth-static-harness.ts";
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

for (const mode of [
  "current",
  "changed",
  "different-parent",
  "revoked",
  "bad-bytes",
  "no-review",
  "no-revision",
] as const) {
  test(
    "OneDrive saves only the reviewed row from the exact listing: " + mode,
    async (t) => {
      const file = {
        id: "owned-file",
        name: "合同.txt",
        folder: false,
        size: 5,
        revision: "a".repeat(64),
      };
      const good = "exact",
        newer = "other";
      const proof = { folder: "owned-folder", revision: "b".repeat(42) + "A" };
      const calls: unknown[][] = [];
      const saved: { name: string; file: Blob }[] = [];
      setExpectedSession("a".repeat(64));
      t.after(() => setExpectedSession(""));
      t.mock.method(
        globalThis,
        "fetch",
        async (target: string, init: RequestInit) => {
          const input = init.body ? JSON.parse(String(init.body)) : undefined;
          const headers = new Headers(init.headers);
          assert.equal(headers.get("X-Happy-Session"), "a".repeat(64));
          assert.equal(init.redirect, "error");
          calls.push([target, input]);
          switch (target) {
            case "/api/onedrive/status":
              return Response.json({
                available: true,
                connected: true,
                folder: "Owned",
              });
            case "/api/onedrive/list":
              return Response.json(
                {
                  entries: [
                    mode === "no-revision"
                      ? { ...file, revision: undefined }
                      : file,
                  ],
                },
                mode === "no-review"
                  ? {}
                  : {
                      headers: {
                        "X-Happy-OneDrive-Folder": proof.folder,
                        "X-Happy-OneDrive-Read-Revision": proof.revision,
                      },
                    },
              );
            case "/api/onedrive/download":
              // The owned provider replaced the bytes (or listing), but ID-only
              // download naturally sees its new representation.
              return new Response(mode === "current" ? good : newer, {
                headers: {
                  "Content-Type": "application/octet-stream",
                  "Content-Length": "5",
                },
              });
            case "/api/onedrive/download-reviewed":
              assert.deepEqual(input, { review: proof, entry: file });
              if (["changed", "different-parent", "revoked"].includes(mode))
                return Response.json(
                  {
                    code:
                      mode === "revoked"
                        ? "onedrive_disconnected"
                        : "onedrive_file_changed",
                  },
                  { status: 409 },
                );
              return new Response(mode === "bad-bytes" ? newer : good, {
                headers: {
                  "Content-Type": "application/octet-stream",
                  "Content-Length": "5",
                  "X-Happy-SHA256": createHash("sha256")
                    .update(good)
                    .digest("hex"),
                },
              });
            default:
              return assert.fail("unreviewed provider operation: " + target);
          }
        },
      );
      const host = harness(async () => ({}), undefined, {
        imports: { "./onedrive-api": onedriveAPI },
        globals: {
          window: {
            setTimeout(callback: () => void) {
              callback();
            },
          },
          URL,
          document: {
            body: { appendChild() {} },
            createElement() {
              return {
                href: "",
                download: "",
                click() {
                  const file = resolveObjectURL(this.href);
                  assert.ok(file);
                  saved.push({ name: this.download, file });
                },
                remove() {},
              };
            },
          },
        },
      });
      const pane = host.mount("OneDriveManagement.vue", {
        active: true,
        blocked: false,
        locale: "en",
      });
      t.after(() => pane.app.unmount());
      for (
        let turn = 0;
        turn < 20 && !host.nodes().some((n) => n.text === file.name);
        turn++
      )
        await flush();
      assert.ok(host.nodes().some((n) => n.text === file.name));
      const download = host
        .nodes()
        .find((n) => n.type === "button" && n.text === "Download");
      assert.ok(download);
      if (mode === "no-review" || mode === "no-revision")
        assert.equal(download.props.disabled, true);
      await click(download);
      assert.equal(saved.length, mode === "current" ? 1 : 0);
      assert.deepEqual(
        calls.map(([url]) => url),
        [
          "/api/onedrive/status",
          "/api/onedrive/list",
          ...(["no-review", "no-revision"].includes(mode)
            ? []
            : ["/api/onedrive/download-reviewed"]),
        ],
      );
      if (mode === "current") {
        assert.equal(saved[0]!.name, file.name);
        assert.equal(await saved[0]!.file.text(), good);
      }
    },
  );
}
