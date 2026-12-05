import assert from "node:assert/strict";
import test from "node:test";
import {
  initialFolderRead,
  reduceFolderRead,
  type FolderReadState,
} from "../src/file-browser-folders-model.ts";
import { locales } from "../src/preferences.ts";
import { folderReadCopy } from "../src/file-browser-folders-locales.ts";
import { flush, harness } from "./auth-static-harness.ts";

const id = "d-22222222222222222222222222222222";
const parent = "d-11111111111111111111111111111111";
const eligible = {
  active: true,
  authorized: true,
  protocol: 3,
  owner: "first-owner",
  session: "first-session",
  identityVersion: 1,
};
const response = (generation: number, revision: number, name: string) => ({
  protocol: 3,
  generation,
  folder: { id, name, revision },
  parent,
  files: [
    {
      id: "f-33333333333333333333333333333333",
      name: name + ".txt",
      revision,
      bytes: 7,
    },
  ],
});
const request = (prior: FolderReadState) => {
  const pending = reduceFolderRead(prior, { type: "request", folder: id });
  if (pending.status !== "loading") throw new Error("expected loading");
  return pending;
};

test("owned read pane is absent when hidden and renders six inert localized views", async () => {
  const host = harness(
    async () => {
      throw new Error("pane must not request");
    },
    undefined,
    {
      imports: { "./file-browser-folders-locales.ts": { folderReadCopy } },
    },
  );
  const mounted = host.mount("FileBrowserFolderReadPane.vue", {
    locale: "en",
    state: initialFolderRead,
  });
  try {
    const nodes = () => host.nodes();
    const written = () =>
      nodes()
        .map((node) => node.text ?? "")
        .join(" ");
    assert.equal(
      nodes().some((node) => node.type === "section"),
      false,
    );
    const idle = reduceFolderRead(initialFolderRead, {
      type: "scope",
      scope: eligible,
    });
    mounted.props.state = idle;
    await flush();
    assert.match(written(), /Select/u);
    const pending = request(idle);
    mounted.props.state = pending;
    await flush();
    assert.equal(
      nodes().find((node) => node.props.role === "status")?.text,
      folderReadCopy.en.loading,
    );
    const ready = reduceFolderRead(pending, {
      type: "response",
      ticket: pending.ticket,
      value: response(12, 2, "First folder"),
    });
    for (const locale of locales) {
      mounted.props.locale = locale;
      mounted.props.state = ready;
      await flush();
      assert.equal(nodes().filter((node) => node.type === "table").length, 1);
      assert.match(written(), new RegExp(folderReadCopy[locale].revision));
      assert.equal(
        nodes().find((node) => node.props.role === "status")?.text,
        folderReadCopy[locale].ready,
      );
      assert.deepEqual(
        nodes()
          .filter((node) => node.type === "bdi")
          .map((node) => node.text),
        ["First folder", "First folder.txt"],
      );
      assert.equal(written().includes(parent), false);
      assert.equal(
        nodes().some((node) => node.type === "button" || node.type === "a"),
        false,
      );
    }
  } finally {
    mounted.app.unmount();
  }
});

test("late, invalid and failed views remove private names; current owned data replaces them", async () => {
  const host = harness(
    async () => {
      throw new Error("pane must not request");
    },
    undefined,
    {
      imports: { "./file-browser-folders-locales.ts": { folderReadCopy } },
    },
  );
  const mount = host.mount("FileBrowserFolderReadPane.vue", {
    locale: "en",
    state: initialFolderRead,
  });
  try {
    const text = () =>
      host
        .nodes()
        .map((n) => n.text ?? "")
        .join(" ");
    const idle = reduceFolderRead(initialFolderRead, {
      type: "scope",
      scope: eligible,
    });
    const first = request(idle);
    const base = reduceFolderRead(first, {
      type: "response",
      ticket: first.ticket,
      value: response(12, 2, "First folder"),
    });
    mount.props.state = base;
    await flush();
    assert.match(text(), /First folder/);
    const pending = request(base);
    for (const [state, label] of [
      [
        reduceFolderRead(pending, {
          type: "response",
          ticket: pending.ticket,
          value: response(11, 1, "Stale folder"),
        }),
        folderReadCopy.en.stale,
      ],
      [
        reduceFolderRead(pending, {
          type: "response",
          ticket: pending.ticket,
          value: { ...response(13, 3, "Invalid folder"), receipt: "private" },
        }),
        folderReadCopy.en.invalid,
      ],
      [
        reduceFolderRead(pending, { type: "failure", ticket: pending.ticket }),
        folderReadCopy.en.error,
      ],
    ] as const) {
      mount.props.state = state;
      await flush();
      assert.equal(
        host.nodes().find((n) => n.props.role === "status")?.text,
        label,
      );
      assert.doesNotMatch(text(), /(First|Stale|Invalid) folder/);
      assert.equal(
        host.nodes().some((n) => n.type === "table"),
        false,
      );
    }
    const nextOwner = reduceFolderRead(base, {
      type: "scope",
      scope: { ...eligible, owner: "next-owner", session: "fresh" },
    });
    const next = request(nextOwner);
    mount.props.state = reduceFolderRead(next, {
      type: "response",
      ticket: next.ticket,
      value: response(13, 3, "Fresh folder"),
    });
    await flush();
    assert.match(text(), /Fresh folder.txt/);
    assert.doesNotMatch(text(), /First folder/);
    assert.equal(
      host.nodes().find((n) => n.props["data-folder-revision"] === "")?.text,
      "3",
    );
    const empty = request(mount.props.state);
    mount.props.state = reduceFolderRead(empty, {
      type: "response",
      ticket: empty.ticket,
      value: { ...response(13, 3, "Fresh folder"), files: [] },
    });
    await flush();
    assert.equal(text().includes(folderReadCopy.en.empty), true);
    assert.doesNotMatch(text(), /Fresh folder.txt/);
    mount.props.state = reduceFolderRead(next, {
      type: "scope",
      scope: { ...eligible, authorized: false },
    });
    await flush();
    assert.equal(
      host.nodes().some((n) => n.type === "section"),
      false,
    );
  } finally {
    mount.app.unmount();
  }
});
