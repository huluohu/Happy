import assert from "node:assert/strict";
import test from "node:test";
import {
  initialFolderMove,
  reduceFolderMove,
  type FolderMoveState,
  type FolderMoveEvent,
} from "../src/file-browser-folder-move-model.ts";
import { validFileName } from "../src/file-browser-model.ts";
import { locales } from "../src/preferences.ts";
import { folderMoveCopy } from "../src/file-browser-folder-move-locales.ts";
import { flush, harness } from "./auth-static-harness.ts";

const proposal = {
  folder: "d-" + "1".repeat(32),
  source: "d-" + "2".repeat(32),
  destination: "root",
  folderRevision: 1,
  sourceRevision: 2,
  destinationRevision: 3,
  generation: 12,
};
const scope = { session: "s", owner: "o", identityVersion: 1 };
const binding = { scope, candidates: [proposal] };
const when = Date.parse("2026-11-22T10:00:00Z");
const reviewed = (letter: string) => ({
  ...proposal,
  planId: "p-" + letter.repeat(32),
  reviewDigest: letter.repeat(64),
  expiresAt: "2026-11-22T10:00:45.000000020Z",
});
const labels = [
  {
    proposal,
    folder: "Folder α",
    source: "Current shelf",
    destination: "Chosen shelf",
  },
];

test("real ApprovalReview remounts and old A or revoked B callbacks dispatch zero commands", async () => {
  const host = harness(
    async () => {
      throw new Error("pane has no transport");
    },
    undefined,
    {
      imports: {
        "./file-browser-folder-move-locales.ts": { folderMoveCopy },
        "./file-browser-model.ts": { validFileName },
      },
    },
  );
  let state: FolderMoveState = reduceFolderMove(initialFolderMove, {
    type: "authority",
    authority: binding,
  });
  const events: FolderMoveEvent[] = [];
  const commands: unknown[] = [];
  const mounted = host.mount("FileBrowserFolderMovePane.vue", {
    state,
    locale: "en",
    choices: labels,
    now: () => when,
    onIntent(event: FolderMoveEvent) {
      events.push(event);
      const old = state;
      apply(event);
      if (state.status === "pending" && state !== old)
        commands.push(state.command);
    },
  });
  function apply(event: FolderMoveEvent) {
    state = reduceFolderMove(state, event);
    mounted.props.state = state;
  }
  const text = () =>
    host
      .nodes()
      .map((node) => node.text ?? "")
      .join(" ");
  function action(label: string) {
    const button = host
      .nodes()
      .find((node) => node.type === "button" && node.text === label);
    assert.ok(button, label);
    return button.props.onClick;
  }
  try {
    assert.deepEqual(commands, []);
    assert.match(text(), /Chosen shelf/);
    const pick = action(folderMoveCopy.en.choose);
    pick();
    await flush();
    if (state.status !== "previewing")
      throw new Error("expected manual preview");
    apply({
      type: "previewReply",
      ticket: state.ticket,
      now: when,
      value: reviewed("a"),
    });
    await flush();
    assert.ok(
      host.nodes().some((n) => n.props.id === "file-folder-move-review"),
    );
    const old = action(folderMoveCopy.en.confirm);
    apply({ type: "preview", proposal });
    if (state.status !== "previewing") throw new Error("expected B preview");
    apply({
      type: "previewReply",
      ticket: state.ticket,
      now: when,
      value: reviewed("b"),
    });
    await flush();
    const current = action(folderMoveCopy.en.confirm);
    assert.notEqual(old, current);
    assert.deepEqual(
      host
        .nodes()
        .filter((n) => n.type === "bdi")
        .map((n) => n.text),
      ["Folder α", "Current shelf", "Chosen shelf"],
    );
    const before = events.length;
    old();
    assert.equal(events.length, before);
    assert.deepEqual(commands, []);
    current();
    current();
    await flush();
    assert.deepEqual(commands, [
      {
        planId: reviewed("b").planId,
        reviewDigest: reviewed("b").reviewDigest,
        acknowledge: true,
      },
    ]);
    apply({ type: "authority", authority: null });
    const after = events.length;
    current();
    await flush();
    assert.equal(events.length, after);
    assert.equal(
      host.nodes().some((n) => n.type === "button"),
      false,
    );
    apply({ type: "authority", authority: binding });
    pick();
    await flush();
    assert.equal(state.status, "unknown");
    assert.equal(commands.length, 1);
    assert.equal(
      host.nodes().some((n) => n.type === "button"),
      false,
    );
  } finally {
    mounted.app.unmount();
  }
});

test("only approved caller labels render, and unknown has narrow six-locale feedback", async () => {
  const host = harness(
    async () => {
      throw new Error("pane has no transport");
    },
    undefined,
    {
      imports: {
        "./file-browser-folder-move-locales.ts": { folderMoveCopy },
        "./file-browser-model.ts": { validFileName },
      },
    },
  );
  const state = reduceFolderMove(initialFolderMove, {
    type: "authority",
    authority: binding,
  });
  const mounted = host.mount("FileBrowserFolderMovePane.vue", {
    state,
    locale: "en",
    choices: [
      {
        ...labels[0],
        proposal: { ...proposal, destinationRevision: 77 },
        destination: "Unapproved",
      },
    ],
    now: () => when,
  });
  try {
    assert.equal(
      host.nodes().some((n) => n.type === "button" || n.type === "bdi"),
      false,
    );
    mounted.props.choices = labels;
    const pending = reduceFolderMove(state, { type: "preview", proposal });
    if (pending.status !== "previewing")
      throw new Error("expected live review fixture");
    mounted.props.state = reduceFolderMove(pending, {
      type: "previewReply",
      ticket: pending.ticket,
      now: when,
      value: reviewed("c"),
    });
    const intents: FolderMoveEvent[] = [];
    mounted.props.onIntent = (event: FolderMoveEvent) => intents.push(event);
    await flush();
    const neverSent = host
      .nodes()
      .find((n) => n.type === "button" && n.text === folderMoveCopy.en.confirm);
    assert.ok(neverSent);
    const revoke = neverSent.props.onClick;
    mounted.props.state = reduceFolderMove(mounted.props.state, {
      type: "authority",
      authority: null,
    });
    await flush();
    revoke();
    assert.deepEqual(intents, []);
    mounted.props.state = { status: "unknown" };
    for (const locale of locales) {
      mounted.props.locale = locale;
      await flush();
      assert.equal(
        host.nodes().find((n) => n.props.role === "alert")?.text,
        folderMoveCopy[locale].unknown,
      );
      assert.equal(
        host.nodes().some((n) => n.type === "button" || n.type === "a"),
        false,
      );
    }
  } finally {
    mounted.app.unmount();
  }
});
