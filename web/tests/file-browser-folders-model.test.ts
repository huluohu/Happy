import assert from "node:assert/strict";
import test from "node:test";
import {
  decodeFolderRead,
  reduceFolderRead,
  initialFolderRead,
} from "../src/file-browser-folders-model.ts";

const folder = "d-22222222222222222222222222222222";
const parent = "d-11111111111111111111111111111111";
const dto = {
  protocol: 3,
  generation: 12,
  folder: { id: folder, name: "Moved folder", revision: 2 },
  parent,
  files: [
    {
      id: "f-33333333333333333333333333333333",
      name: "owned.txt",
      revision: 1,
      bytes: 7,
    },
  ],
};
const scope = {
  protocol: 3,
  authorized: true,
  active: true,
  session: "S1",
  owner: "A1",
  identityVersion: 1,
};

test("accepts detached folder detail but rejects unsupported or non-closed data", () => {
  assert.deepEqual(decodeFolderRead(dto), dto);
  assert.notEqual(decodeFolderRead(dto)?.folder, dto.folder);
  assert.deepEqual(
    decodeFolderRead({ ...dto, parent: "root", files: [] })?.files,
    [],
  );
  for (const bad of [
    { ...dto, protocol: 2 },
    { ...dto, generation: 0 },
    { ...dto, generation: Number.MAX_SAFE_INTEGER + 1 },
    { ...dto, receipt: "private" },
    { ...dto, folder: { ...dto.folder, path: "/private" } },
    { ...dto, parent: dto.folder.id },
    { ...dto, parent: dto.files[0]!.id },
    { ...dto, folder: { ...dto.folder, revision: 0 } },
    { ...dto, folder: { ...dto.folder, name: "../private" } },
    { ...dto, files: [...dto.files, ...dto.files] },
    { ...dto, files: [{ ...dto.files[0], revision: 0 }] },
    { ...dto, files: [{ ...dto.files[0], bytes: -0 }] },
    { ...dto, files: [{ ...dto.files[0], bytes: 16_777_217 }] },
    { ...dto, files: [{ ...dto.files[0], digest: "private" }] },
  ])
    assert.equal(decodeFolderRead(bad), null);
});

test("only a live, latest, exact requested folder can become ready", () => {
  const applyScope = (s = scope) =>
    reduceFolderRead(initialFolderRead, { type: "scope", scope: s });
  const request = (state: ReturnType<typeof applyScope>, id = folder) => {
    const result = reduceFolderRead(state, { type: "request", folder: id });
    assert.equal(result.status, "loading");
    if (result.status !== "loading") throw new Error("missing ticket");
    return result;
  };
  assert.equal(applyScope({ ...scope, protocol: 1 }).status, "hidden");
  assert.equal(applyScope({ ...scope, authorized: false }).status, "hidden");
  const first = request(applyScope());
  const latest = request(first);
  const complete = (
    state: ReturnType<typeof applyScope>,
    ticket: symbol,
    value: unknown = dto,
  ) => reduceFolderRead(state, { type: "response", ticket, value });
  assert.equal(complete(latest, first.ticket), latest);
  const exact = complete(latest, latest.ticket);
  assert.equal(exact.status, "ready");
  assert.deepEqual(exact.status === "ready" && exact.view, dto);
  const other = request(exact, parent);
  assert.equal(complete(other, other.ticket).status, "invalid");
  const oldData = request(exact);
  assert.equal(
    complete(oldData, oldData.ticket, { ...dto, generation: 11 }).status,
    "stale",
  );
  for (const replacement of [
    { ...scope, active: false },
    { ...scope, authorized: false },
    { ...scope, session: "S2" },
    { ...scope, owner: "A2" },
    { ...scope, identityVersion: 2 },
  ]) {
    const changed = reduceFolderRead(latest, {
      type: "scope",
      scope: replacement,
    });
    assert.notEqual(changed.status, "ready");
    assert.equal(complete(changed, latest.ticket), changed);
  }
});
