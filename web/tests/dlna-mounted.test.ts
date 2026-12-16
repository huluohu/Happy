/* eslint-disable @typescript-eslint/no-explicit-any -- Real compiled Vue host with a synthetic management transport. */
import test from "node:test";
import { reactive } from "vue";
import { APIError } from "../src/api.ts";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import {
  dlnaForm,
  dlnaPayload,
  dlnaDetachedReceipt,
} from "../src/dlna-model.ts";
import { dlnaMessages } from "../src/dlna-locales.ts";
import { messages } from "../src/locales.ts";
import { FILE_LIMITS } from "../src/file-browser-model.ts";
import { locales, themes } from "../src/preferences.ts";
const source = {
  id: "f-" + "a".repeat(32),
  name: "owned.wav",
  bytes: 1024,
  sha256: "b".repeat(64),
  revision: 1,
  trashed: false,
};
function setup(options: any = {}) {
  const state: any = {
    sessionStamp: options.session ?? "c".repeat(64),
    ownerStamp: "d".repeat(64),
    identityVersion: options.identity ?? 3,
    version: 7,
    canWrite: true,
    writeBlocked: false,
    jobs: [],
  };
  const context: any = {
    session: state.sessionStamp,
    owner: state.ownerStamp,
    identity: options.identity ?? 3,
    version: 7,
    active: true,
    current: true,
    allowed: true,
    blocked: false,
  };
  let module: any = { version: 0, services: [] };
  let review: any;
  const calls: any[] = [];
  const events: any[] = [];
  const host = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      if (path === "dlna/status") {
        if (options.statusUnavailable?.())
          throw Error("owned status unavailable");
        const snapshot = structuredClone(module);
        if (options.beforeStatusReply) await options.beforeStatusReply();
        return snapshot;
      }
      if (path === "dlna/folder" && options.folder)
        return options.folder(body.id);
      if (path === "files" && options.filesUnavailable?.())
        throw Error("owned catalog unavailable");
      if (path === "files")
        return (
          options.fileSnapshot?.() ?? {
            schema: 2,
            storeId: "fs-" + "1".repeat(32),
            version: 1,
            blocked: false,
            observation: "current",
            items: structuredClone(options.items ?? [source]),
            stages: [],
            receipts: [],
            limits: FILE_LIMITS,
          }
        );
      if (path === "dlna/preview") {
        const denial = options.previewDenial?.();
        if (denial) throw new APIError(denial);
        if (options.delayPreview) return options.delayPreview(body);
        const id = options.nextPlanId?.() ?? "e".repeat(48);
        review = {
          id,
          name: body.name,
          operation: "dlna.start",
          version: module.version,
          configVersion: 7,
          digest: "f".repeat(64),
          expires: new Date(Date.now() + 60000).toISOString(),
          selections: body.selections,
          ...(body.folderScope && !options.dropScopeFromPreview?.()
            ? { folderScope: body.folderScope }
            : {}),
          resources: body.selections.map((selection: any) => {
            const file = (
              options.previewItems ??
              options.items ?? [source]
            ).find((item: any) => item.id === selection.fileId);
            assert.ok(
              file,
              "review only contains selected files from the owned picker",
            );
            return {
              ID: file.id,
              Version: file.sha256,
              Title: selection.title,
              MIME: selection.mime,
              Size: file.bytes,
              ETag: file.sha256,
              Modified: "0001-01-01T00:00:00Z",
            };
          }),
          config: {
            ...body.config,
            ApprovedShareID: "dlna-" + id,
            ApprovedDigest: "1".repeat(64),
          },
        };
        await options.beforePreviewReply?.();
        return structuredClone(review);
      }
      if (path === "dlna/stop-preview") {
        review = {
          ...review,
          id: options.nextPlanId?.() ?? "2".repeat(48),
          operation: "dlna.stop",
          version: module.version,
          digest: "3".repeat(64),
          expires: new Date(Date.now() + 60000).toISOString(),
        };
        return structuredClone(review);
      }
      if (path === "dlna/execute") {
        if (options.lost) throw Error("connection_unknown");
        module = {
          version: module.version + 1,
          services: [
            {
              name: review.name,
              revision: module.version + 1,
              enabled: review.operation === "dlna.start",
              runtime:
                review.operation === "dlna.start" ? "listening" : "stopped",
              digest: "4".repeat(64),
              selections: review.selections,
              ...(review.folderScope
                ? { folderScope: review.folderScope }
                : {}),
              config: review.config,
              ...(review.operation === "dlna.start"
                ? { address: "http://" + review.config.HTTPListen }
                : {}),
            },
          ],
        };
        return job(options.executeStatus ?? "succeeded");
      }
      if (path === "dlna/receipt")
        return typeof options.receipt === "function"
          ? options.receipt(body)
          : (options.receipt ?? job("succeeded"));
      if (path === "dlna/cancel" && options.loseCancel)
        throw Error("missing cancellation acknowledgement");
      if (path === "dlna/cancel") return { cancelled: true };
      throw Error(path);
    },
    options.transaction,
    {
      randomUUID: () => "12345678-1234-1234-1234-123456789abc",
      components: ["./ApprovalReview.vue"],
      api: { APIError },
    },
  );
  function job(status: string) {
    return {
      operation: review.operation,
      service: review.name,
      planId: review.id,
      id: "5".repeat(48),
      actor: "owner",
      digest: review.digest,
      status,
      version: 7,
      at: "2026-11-17T12:00:00Z",
    };
  }
  const view = host.mount("DLNAManagement.vue", {
    state,
    locale: "en",
    active: true,
    blocked: false,
    enrolled: true,
    canConfigureLAN: false,
    readStatus: "current",
    recovery: options.recovery ?? null,
    currentContext: () => {
      options.observe?.();
      return context;
    },
    onRecovery: (v: any) => events.push(v),
    onUnauthorized: () => events.push("unauthorized"),
    onSettled: (v: any, job: any) => events.push({ settled: v, job }),
  });
  return {
    host,
    view,
    calls,
    context,
    state,
    events,
    setModule: (v: any) => (module = v),
    review: () => review,
  };
}
async function fill(x: ReturnType<typeof setup>) {
  await flush();
  await set(x.host.id("dlna-name"), "media");
  await click(x.host.id("dlna-select-" + source.id));
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
}
test("mounted DLNA guides manual recovery only after a same-scope root read discards pending review", async () => {
  const id = "d-" + "4".repeat(32);
  const folder = { id, parent: "root", name: "Music", revision: 5 };
  const item = { ...source, bytes: 16 * 1024 * 1024 + 4 };

  for (const transition of [
    "same-publication",
    "same-root-read",
    "changed-identity",
    "session-replaced",
    "owner-replaced",
    "navigation",
    "authorization",
  ] as const) {
    const rootRead = transition !== "same-publication";
    let release!: () => void;
    const response = new Promise<void>((resolve) => {
      release = resolve;
    });
    const x = setup({
      filesUnavailable: () => true,
      previewItems: [item],
      beforePreviewReply: () => response,
      folder: (target: string) => ({
        version: 7,
        generation: 7,
        current:
          target === "root"
            ? { id: "root", parent: "", name: "root", revision: 2 }
            : folder,
        children: target === "root" ? [folder] : [],
        items: target === "root" ? [] : [item],
        excluded: 0,
        overLimit: false,
        ...(target === "root" ? {} : { mountedMedia: "mounted-media-v1" }),
      }),
    });
    const hasReview = () =>
      x.host.nodes().some((node) => node.props.id === "dlna-review");
    try {
      await flush();
      await set(x.host.id("dlna-name"), "media");
      await click(x.host.id("dlna-folder-root"));
      await flush();
      await click(x.host.id("dlna-folder-open-" + id));
      await flush();
      await click(x.host.id("dlna-folder-select"));
      await flush();
      assert.equal(x.host.id("dlna-prepare").props.disabled, false);

      const pending = x.host.id("dlna-form").props.onSubmit({
        preventDefault() {},
      });
      await flush();
      assert.equal(x.review().operation, "dlna.start", "valid reply is queued");
      assert.deepEqual(
        x.review().selections.map((row: { fileId: string }) => row.fileId),
        [item.id],
      );
      assert.equal(hasReview(), false, "the reply is still delayed");

      if (rootRead) {
        // App.refresh() withdraws current during its read, even when it
        // republishes the same owner, versions and values.
        x.context.current = false;
        x.view.props.readStatus = "reading";
        await flush();
      }
      if (transition === "changed-identity") {
        x.context.identity++;
        x.view.props.state = {
          ...structuredClone(x.state),
          identityVersion: x.context.identity,
        };
      } else {
        x.view.props.state = structuredClone(x.state);
      }
      if (transition === "session-replaced") {
        x.context.session = "8".repeat(64);
        x.view.props.state = {
          ...structuredClone(x.state),
          sessionStamp: x.context.session,
        };
      }
      if (transition === "owner-replaced") {
        x.context.owner = "9".repeat(64);
        x.view.props.state = {
          ...structuredClone(x.state),
          ownerStamp: x.context.owner,
        };
      }
      if (transition === "navigation") {
        x.context.active = false;
        x.view.props.active = false;
      }
      if (transition === "authorization") {
        x.context.allowed = false;
        x.view.props.state = {
          ...structuredClone(x.state),
          canWrite: false,
        };
      }
      x.context.current = true;
      x.view.props.readStatus = "current";
      await flush();
      release();
      await pending;
      await flush();

      assert.equal(
        hasReview(),
        !rootRead,
        rootRead
          ? "a response from the earlier read epoch cannot install a review"
          : "a same-valued publication alone preserves the exact review",
      );
      const notice = x.host
        .nodes()
        .find((node) => node.props.id === "dlna-preview-refresh-notice");
      assert.equal(
        !!notice,
        transition === "same-root-read",
        "only a same-owner, same-active-module refresh may invite another review",
      );
      if (notice) {
        assert.equal(notice.props.role, "status");
        assert.match(notice.text ?? "", /review.*again/i);
        assert.equal(x.host.id("dlna-new").props.disabled, false);
      }
      assert.deepEqual(
        x.calls
          .filter((call) =>
            ["dlna/preview", "dlna/execute", "dlna/cancel"].includes(call.path),
          )
          .map((call) => call.path),
        ["dlna/preview"],
        "neither execution nor a replay is authorized",
      );
    } finally {
      release();
      x.view.app.unmount();
    }
  }
});

test("an over-budget mounted directory can review explicit exact members without weakening whole-folder admission", async () => {
  const parentId = "d-" + "4".repeat(32);
  const childId = "d-" + "5".repeat(32);
  const parent = {
    id: parentId,
    parent: "root",
    name: "Owned records",
    revision: 7,
  };
  const child = {
    id: childId,
    parent: parentId,
    name: "Reviewed album",
    revision: 5,
  };
  const large = Array.from({ length: 5 }, (_, i) => ({
    ...source,
    id: "f-" + String(i + 1).repeat(32),
    bytes: 28 * 1024 * 1024,
    name: "track-" + i + ".wav",
  }));
  const nested = { ...source, bytes: 16 * 1024 * 1024 + 4 };
  let dropScope = false;
  const x = setup({
    filesUnavailable: () => true,
    dropScopeFromPreview: () => dropScope,
    previewItems: [nested, ...large],
    folder: (target: string) => {
      const common = { version: 7, generation: 7, excluded: 0 };
      if (target === "root")
        return {
          ...common,
          current: { id: "root", parent: "", name: "root", revision: 2 },
          children: [parent],
          items: [],
          overLimit: false,
        };
      assert.ok(target === parentId || target === childId);
      return {
        ...common,
        mountedMedia: "mounted-media-v1",
        current: target === parentId ? parent : child,
        children: target === parentId ? [child] : [],
        items: target === parentId ? large : [nested],
        overLimit: target === parentId,
      };
    },
  });
  const submitted = () =>
    x.calls.filter((c) => c.path === "dlna/preview").map((c) => c.body);
  const submit = async () => {
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
  };
  try {
    await flush();
    await set(x.host.id("dlna-name"), "media");
    await click(x.host.id("dlna-folder-root"));
    await flush();
    await click(x.host.id("dlna-folder-open-" + parentId));
    await flush();
    assert.equal(x.host.id("dlna-folder-select").props.disabled, true);
    await click(x.host.id("dlna-folder-select"));
    await submit();
    assert.deepEqual(
      submitted(),
      [],
      "over-budget parent did not dispatch a truncated roster",
    );

    const member = x.host.id("dlna-folder-member-" + large[0].id);
    await click(member);
    assert.deepEqual(submitted(), [], "member selection does not approve");
    dropScope = true;
    await submit();
    assert.equal(submitted().length, 1);
    assert.equal(
      x.host.nodes().some((n) => n.props?.id === "dlna-review"),
      false,
    );
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
    dropScope = false;
    await submit();
    assert.equal(submitted().length, 2);
    const chosen = submitted()[1];
    assert.deepEqual(chosen.folderScope, {
      mode: "exact-members",
      folderId: parentId,
      folderRevision: parent.revision,
    });
    assert.deepEqual(chosen.selections, [
      {
        folderId: parentId,
        fileId: large[0].id,
        revision: large[0].revision,
        sha256: large[0].sha256,
        title: large[0].name,
        mime: "audio/wav",
      },
    ]);
    assert.ok(x.host.id("dlna-review"));
    const cancel = x.host
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.cancel);
    assert.ok(cancel);
    await click(cancel);
    await click(x.host.id("dlna-folder-open-" + childId));
    await flush();
    assert.equal(x.host.id("dlna-folder-select").props.disabled, false);
    await click(x.host.id("dlna-folder-select"));
    await flush();
    await submit();
    assert.equal(submitted().length, 3);
    assert.equal(submitted()[2].folderScope, undefined);
    assert.deepEqual(
      submitted()[2].selections.map(
        (row: { fileId: string; folderId: string }) => [
          row.fileId,
          row.folderId,
        ],
      ),
      [[nested.id, childId]],
    );
    assert.ok(x.host.id("dlna-review"));
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
  } finally {
    x.view.app.unmount();
  }
});

test("refresh preserves an exact DLNA selection while an unrelated folder browse is pending", async () => {
  const a = {
    id: "d-" + "4".repeat(32),
    parent: "root",
    name: "A",
    revision: 5,
  };
  const b = {
    id: "d-" + "6".repeat(32),
    parent: "root",
    name: "B",
    revision: 6,
  };
  const other = { ...source, id: "f-" + "e".repeat(32), name: "other.wav" };
  const response = (
    current: typeof a,
    items: (typeof source)[],
    children: (typeof a)[] = [],
  ) => ({
    version: 7,
    generation: 7,
    current,
    children,
    items,
    excluded: 0,
    overLimit: false,
    ...(current.id === "root" ? {} : { mountedMedia: "mounted-media-v1" }),
  });
  let release = () => {};
  const x = setup({
    items: [source, other],
    previewItems: [source],
    folder: (target: string) => {
      if (target === "root")
        return response(
          { id: "root", parent: "", name: "root", revision: 3 },
          [],
          [a, b],
        );
      if (target === a.id) return response(a, [source]);
      assert.equal(target, b.id);
      return new Promise((resolve) => {
        release = () => resolve(response(b, [other]));
      });
    },
  });
  try {
    const member = (id: string) => "dlna-folder-member-" + id;
    const paths = () =>
      x.calls.filter(
        (row) => row.path === "dlna/preview" || row.path === "dlna/execute",
      );
    await flush();
    await set(x.host.id("dlna-name"), "media");
    await click(x.host.id("dlna-folder-root"));
    await click(x.host.id("dlna-folder-open-" + a.id));
    await click(x.host.id(member(source.id)));
    await click(x.host.id("dlna-folder-root"));
    const late = click(x.host.id("dlna-folder-open-" + b.id));
    await flush();
    await click(x.host.id("dlna-refresh"));
    release();
    await late;
    assert.ok(!x.host.nodes().some((row) => row.props.id === member(other.id)));
    assert.deepEqual(
      paths(),
      [],
      "browse and refresh do not send a preview or start request",
    );
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(paths().length, 1);
    assert.deepEqual(x.review().folderScope, {
      mode: "exact-members",
      folderId: a.id,
      folderRevision: a.revision,
    });
    assert.deepEqual(
      x.review().selections.map((row: any) => [row.fileId, row.folderId]),
      [[source.id, a.id]],
    );
    assert.equal(
      x.calls.filter((row) => row.path === "dlna/execute").length,
      0,
    );
  } finally {
    release();
    x.view.app.unmount();
  }
});

test("mounted DLNA refresh binds review to the refreshed whole selected folder", async () => {
  const id = "d-" + "4".repeat(32);
  const folder = { id, parent: "root", name: "Music", revision: 5 };
  const a = { ...source, bytes: 16 * 1024 * 1024 + 4 };
  const b = { ...a, id: "f-" + "b".repeat(32), name: "second.wav" };
  const c = { ...a, id: "f-" + "c".repeat(32), name: "late.wav" };
  let direct = [a, b];
  let available = true;
  const x = setup({
    items: [source, { ...b, bytes: 1024 }, { ...c, bytes: 1024 }],
    previewItems: [a, b, c],
    filesUnavailable: () => true,
    folder: (target: string) => {
      if (target === "root")
        return {
          version: 7,
          generation: 7,
          current: { id: "root", parent: "", name: "root", revision: 2 },
          children: [folder],
          items: [],
          excluded: 0,
          overLimit: false,
        };
      assert.equal(target, id);
      if (!available) throw Error("owned mounted folder unavailable");
      return {
        version: 7,
        generation: 7,
        current: folder,
        children: [],
        items: direct,
        excluded: 0,
        overLimit: false,
        mountedMedia: "mounted-media-v1",
      };
    },
  });
  try {
    await flush();
    await set(x.host.id("dlna-name"), "media");
    assert.equal(
      x.host.id("dlna-prepare").props.disabled,
      true,
      "without a selected owned folder the unavailable flat catalog still blocks review",
    );
    await click(x.host.id("dlna-folder-root"));
    await flush();
    await click(x.host.id("dlna-folder-open-" + id));
    await flush();
    await click(x.host.id("dlna-folder-select"));
    await flush();
    const submit = async () => {
      await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
      await flush();
    };
    const refresh = async () => {
      await click(x.host.id("dlna-refresh"));
      await flush();
    };
    const previewCount = () =>
      x.calls.filter((call) => call.path === "dlna/preview").length;
    direct = [a];
    await refresh();
    await submit();
    assert.equal(
      previewCount(),
      0,
      "moving media out invalidates the selected list",
    );
    assert.equal(x.host.id("dlna-prepare").props.disabled, true);
    assert.ok(
      x.host.id("dlna-title-" + b.id),
      "refresh does not remove the frozen selection",
    );
    await click(x.host.id("dlna-folder-select"));
    await flush();
    direct = [a, c];
    await refresh();
    await submit();
    assert.equal(
      previewCount(),
      0,
      "an added file invalidates the complete-folder scope",
    );
    available = false;
    await refresh();
    await submit();
    assert.equal(previewCount(), 0, "unavailable exact folder prevents review");
    assert.ok(
      !x.host.nodes().some((n) => n.props?.id === "dlna-folder-select"),
      "unavailable stale browser view cannot be chosen",
    );
    available = true;
    await click(x.host.id("dlna-folder-root"));
    await flush();
    await click(x.host.id("dlna-folder-open-" + id));
    await flush();
    await click(x.host.id("dlna-folder-select"));
    await flush();
    assert.equal(
      x.host.id("dlna-prepare").props.disabled,
      false,
      "a freshly selected owned folder does not require the unavailable flat catalog",
    );
    await submit();
    assert.equal(
      previewCount(),
      1,
      "explicit renewed selection permits a real preview",
    );
    assert.ok(x.host.id("dlna-review"));
    const preview = x.calls.find((call) => call.path === "dlna/preview");
    assert.deepEqual(
      preview.body.selections.map((row: any) => row.fileId),
      [a.id, c.id],
    );
    assert.equal(
      x.calls.filter((call) => call.path === "dlna/execute").length,
      0,
    );
  } finally {
    x.view.app.unmount();
  }
});

test("mounted DLNA selects owned media, reviews exact sharing and separately approves stop", async () => {
  const x = setup();
  try {
    await fill(x);
    assert.ok(x.host.id("dlna-review"));
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
    const apply = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(apply);
    await click(apply);
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 1);
    assert.equal(
      x.calls.find((c) => c.path === "dlna/execute").body.confirm,
      true,
    );
    assert.ok(
      x.host.nodes().some((n) => n.text?.includes(dlnaMessages.en.success)),
    );
    await click(x.host.id("dlna-stop-media"));
    assert.ok(x.host.id("dlna-review"));
    const stop = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(stop);
    await click(stop);
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 2);
  } finally {
    x.view.app.unmount();
  }
});
test("DLNA low state space keeps the exact draft and does not approve or retry", async () => {
  let denial = "dlna_state_space_low";
  const x = setup({ previewDenial: () => denial });
  try {
    await fill(x);
    assert.ok(
      x.host
        .nodes()
        .some((n) => n.text?.includes("application-data disk is low on space")),
    );
    const preview = () => x.calls.filter((c) => c.path === "dlna/preview");
    assert.equal(preview().length, 1);
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
    denial = "";
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(preview().length, 2);
    assert.deepEqual(preview()[1].body, preview()[0].body);
    assert.ok(x.host.id("dlna-review"));
  } finally {
    x.view.app.unmount();
  }
});
test("DLNA distinguishes user-files disk refusal and preserves the exact selection", async () => {
  for (const [denial, expected] of [
    ["dlna_media_space_low", dlnaMessages.en.mediaLow],
    ["dlna_media_space_unavailable", dlnaMessages.en.mediaUnavailable],
  ]) {
    let failure = denial;
    const x = setup({ previewDenial: () => failure });
    try {
      await fill(x);
      assert.ok(x.host.nodes().some((n) => n.text?.includes(expected)));
      assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
      failure = "";
      await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
      await flush();
      const calls = x.calls.filter((c) => c.path === "dlna/preview");
      assert.equal(calls.length, 2);
      assert.deepEqual(calls[1].body, calls[0].body);
      assert.ok(x.host.id("dlna-review"));
    } finally {
      x.view.app.unmount();
    }
  }
});
test("mounted DLNA keeps checking its exact pending receipt after the apply advances root version", async () => {
  const x = setup({ executeStatus: "running" });
  try {
    await fill(x);
    const apply = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(apply);
    await click(apply);
    assert.ok(x.host.id("dlna-check"));
    x.context.version = 8;
    x.view.props.state = { ...x.state, version: 8 };
    await flush();
    await new Promise((resolve) => setTimeout(resolve, 1300));
    await flush();
    const checks = x.calls.filter((c) => c.path === "dlna/receipt");
    assert.deepEqual(
      checks.map((c) => c.body),
      [{ planId: x.review().id, digest: x.review().digest }],
    );
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 1);
    assert.ok(!x.host.id("dlna-stop-media").props.disabled);
  } finally {
    x.view.app.unmount();
  }
});
test("mounted DLNA unknown execution retains original check-only evidence without replay", async () => {
  const x = setup({ lost: true });
  try {
    await fill(x);
    const apply = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(apply);
    await click(apply);
    assert.ok(x.host.id("dlna-check"));
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 1);
    assert.ok(x.host.id("dlna-prepare").props.disabled);
    assert.ok(
      x.events.some((e) =>
        e?.receipts?.some((r: any) => r.planId === x.review().id),
      ),
    );
    await click(x.host.id("dlna-check"));
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 1);
  } finally {
    x.view.app.unmount();
  }
});
test("mounted DLNA stale queued preview and inactive execution cannot cross owner context", async () => {
  let dispatch: () => Promise<any> = async () => null;
  const x = setup({
    transaction: (f: () => Promise<any>, current: () => boolean) =>
      new Promise((resolve) => {
        dispatch = async () => resolve(current() ? await f() : undefined);
      }),
  });
  try {
    await flush();
    x.context.active = false;
    x.view.props.active = false;
    await dispatch();
    await flush();
    assert.equal(
      x.calls.filter(
        (c) => c.path === "dlna/preview" || c.path === "dlna/execute",
      ).length,
      0,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("mounted six locales and four theme props preserve draft and issue no extra writes", async () => {
  const x = setup();
  try {
    await flush();
    await set(x.host.id("dlna-name"), "preserved");
    const before = x.calls.length;
    for (const locale of locales) {
      for (const theme of themes) {
        x.view.props.locale = locale;
        x.view.props["data-theme"] = theme;
        await flush();
        assert.equal(x.host.id("dlna-name").value, "preserved");
        assert.ok(
          x.host
            .nodes()
            .some((n) => n.text?.includes(dlnaMessages[locale].title)),
        );
      }
    }
    assert.equal(x.calls.length, before);
  } finally {
    x.view.app.unmount();
  }
});

test("mounted multiple DLNA unknowns retain a full array and settle only the exact original tuple", async () => {
  const form = dlnaForm();
  form.name = "first";
  form.deviceId = "12345678-1234-1234-1234-123456789abc";
  form.selected = [
    {
      id: source.id,
      revision: source.revision,
      sha256: source.sha256,
      title: source.name,
      mime: "audio/wav",
    },
  ];
  const request = dlnaPayload(form, [source], 0, false);
  const original: any = {
    id: "a".repeat(48),
    name: "first",
    operation: "dlna.start",
    version: 0,
    configVersion: 7,
    digest: "b".repeat(64),
    expires: "2026-11-17T12:00:00Z",
    selections: request.selections,
    resources: [
      {
        ID: source.id,
        Version: source.sha256,
        Title: source.name,
        MIME: "audio/wav",
        Size: source.bytes,
        ETag: source.sha256,
        Modified: "0001-01-01T00:00:00Z",
      },
    ],
    config: {
      ...request.config,
      ApprovedShareID: "dlna-" + "a".repeat(48),
      ApprovedDigest: "c".repeat(64),
    },
  };
  const one = dlnaDetachedReceipt(original, {
    session: "c".repeat(64),
    owner: "d".repeat(64),
    identity: 3,
    version: 7,
    active: true,
    current: true,
    allowed: true,
    blocked: false,
  });
  const two = structuredClone(one);
  two.planId = "d".repeat(48);
  two.name = "second";
  two.digest = "e".repeat(64);
  const x = setup({
    recovery: { receipts: [one, two] },
    identity: 4,
    receipt: (body: any) => ({
      operation: one.operation,
      service: one.name,
      planId: one.planId,
      id: "5".repeat(48),
      actor: "owner",
      digest: one.digest,
      status: body.planId === one.planId ? "succeeded" : "unknown",
      version: 7,
      at: "2026-11-17T12:00:00Z",
      ...(body.planId === one.planId ? {} : { code: "interrupted" }),
    }),
  });
  try {
    await flush();
    assert.ok(x.host.id("dlna-evidence-" + two.planId));
    assert.equal(
      x.host
        .nodes()
        .some(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        ),
      false,
    );
    x.view.props.state = {
      ...x.state,
      jobs: [
        {
          operation: one.operation,
          service: one.name,
          planId: one.planId,
          id: "5".repeat(48),
          actor: "actor-" + "0".repeat(24),
          digest: one.digest,
          status: "succeeded",
          version: 7,
          at: "2026-11-17T12:00:00Z",
        },
      ],
    };
    await flush();
    assert.equal(
      x.events.filter((e) => e?.settled).length,
      0,
      "generic publicstate cannot settle original detached receipt",
    );

    await click(x.host.id("dlna-check"));
    assert.equal(x.events.filter((e) => e?.settled).length, 1);
    assert.equal(x.events.find((e) => e?.settled).settled.planId, one.planId);
    const last = x.events.filter((e) => e?.receipts).at(-1);
    assert.equal(last.receipts.length, 1);
    assert.equal(last.receipts[0].planId, two.planId);
    assert.equal(last.receipts[0].identityVersion, 3);
    assert.equal(x.events.find((e) => e?.settled).job.planId, one.planId);
    assert.ok(x.host.id("dlna-prepare").props.disabled);
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
    const checked = x.calls.find((c) => c.path === "dlna/receipt");
    assert.deepEqual(Object.keys(checked.body).sort(), ["digest", "planId"]);
    for (const payload of x.events.filter((e) => e?.receipts)) {
      const raw = JSON.stringify(payload);
      assert.ok(!raw.includes('"key"'));
      assert.ok(!raw.includes('"review"'));
      assert.ok(!raw.includes('"config"'));
    }
  } finally {
    x.view.app.unmount();
  }
});

test("queued DLNA execute invalidated before dispatch produces no unknown receipt or write", async () => {
  let hold = false,
    release: (() => void) | undefined;
  const x = setup({
    transaction: async (
      action: () => Promise<unknown>,
      current: () => boolean,
    ) => {
      if (hold) {
        hold = false;
        await new Promise<void>((resolve) => {
          release = resolve;
        });
      }
      if (current && !current()) throw Error("cancelled");
      return action();
    },
  });
  try {
    await fill(x);
    hold = true;
    const apply = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(apply);
    const pending = click(apply);
    await flush();
    assert.ok(release);
    x.context.active = false;
    x.view.props.active = false;
    await flush();
    release();
    await pending;
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
    assert.ok(
      x.events
        .filter((e) => Array.isArray(e.receipts))
        .every((e) => e.receipts.length === 0),
    );
  } finally {
    x.view.app.unmount();
  }
});

test("shared root unrelated busy dependency preserves same-owner DLNA review and original receipt", async () => {
  for (const lost of [false, true]) {
    const registry = reactive({ busy: false });
    const x = setup({ lost, observe: () => registry.busy });
    try {
      await fill(x);
      const original = x.review().id;
      x.view.props.state = structuredClone(x.state);
      await flush();
      assert.ok(
        x.host.nodes().some((n) => n.props.id === "dlna-review"),
        "same-valued root state publication preserves exact review",
      );
      if (lost) {
        const apply = x.host
          .nodes()
          .find((n) => n.type === "button" && n.text === messages.en.execute);
        assert.ok(apply);
        await click(apply);
        assert.ok(x.host.id("dlna-check"));
      }
      const calls = x.calls.filter((c) => c.path === "dlna/preview").length;
      registry.busy = true;
      x.view.props.blocked = true;
      await flush();
      assert.ok(
        x.host
          .nodes()
          .some((n) => n.props.id === (lost ? "dlna-check" : "dlna-review")),
        "unrelated root busy must not erase original review or receipt",
      );
      registry.busy = false;
      x.view.props.blocked = false;
      await flush();
      assert.ok(
        x.host
          .nodes()
          .some((n) => n.props.id === (lost ? "dlna-check" : "dlna-review")),
      );
      assert.equal(
        x.calls.filter((c) => c.path === "dlna/preview").length,
        calls,
      );
      if (lost)
        assert.ok(
          x.events
            .filter((e) => e?.receipts)
            .at(-1)
            .receipts.some((r: any) => r.planId === original),
        );
      // A genuine owner/session replacement still drops private local views;
      // the root, not this old component, retains its detached old-owner capsule.
      x.context.owner = "a".repeat(64);
      x.context.session = "b".repeat(64);
      x.view.props.state = {
        ...structuredClone(x.state),
        ownerStamp: x.context.owner,
        sessionStamp: x.context.session,
      };
      registry.busy = true;
      await flush();
      assert.equal(
        x.host.nodes().some((n) => n.props.id === "dlna-check"),
        false,
      );
      assert.equal(
        x.host
          .nodes()
          .some(
            (n) =>
              n.props.id === "dlna-review" &&
              n.children.some((c) => c.type === "button"),
          ),
        false,
      );
    } finally {
      x.view.app.unmount();
    }
  }
});

test("local media categories filter the current picker without changing an exact owned selection", async () => {
  const video = { ...source, id: "f-" + "2".repeat(32), name: "owned.mp4" };
  const other = { ...source, id: "f-" + "3".repeat(32), name: "notes.txt" };
  const x = setup({ items: [source, video, other] });
  try {
    await flush();
    await click(x.host.id("dlna-select-" + source.id));
    const n = x.calls.length;
    await set(x.host.id("dlna-media-category"), "video");
    assert.ok(x.host.id("dlna-select-" + video.id));
    assert.ok(
      !x.host
        .nodes()
        .some((row) => row.props.id === "dlna-select-" + source.id),
    );
    assert.ok(x.host.id("dlna-title-" + source.id));
    await set(x.host.id("dlna-media-category"), "image");
    assert.ok(
      x.host
        .nodes()
        .some((row) =>
          row.text?.includes("No files match this media category"),
        ),
    );
    await set(x.host.id("dlna-media-category"), "other");
    assert.ok(x.host.id("dlna-select-" + other.id));
    await set(x.host.id("dlna-media-category"), "all");
    assert.equal(x.host.id("dlna-select-" + source.id).props.checked, true);
    assert.equal(x.calls.length, n);
  } finally {
    x.view.app.unmount();
  }
});

test("saved DLNA sources report matching and changed exact revisions, never live playback", async () => {
  const initial = setup();
  await fill(initial);
  const approved = structuredClone(initial.review());
  initial.view.app.unmount();
  const changedFile = {
    ...source,
    id: "f-" + "2".repeat(32),
    name: "changed.wav",
    revision: 2,
  };
  const absentID = "f-" + "3".repeat(32);
  let unavailable = false;
  const x = setup({
    items: [source, changedFile],
    filesUnavailable: () => unavailable,
  });
  try {
    x.setModule({
      version: 1,
      services: [
        {
          name: approved.name,
          revision: 1,
          enabled: false,
          runtime: "stopped",
          digest: "4".repeat(64),
          config: approved.config,
          selections: [
            approved.selections[0],
            {
              ...approved.selections[0],
              fileId: changedFile.id,
              title: "Approved old title",
            },
            {
              ...approved.selections[0],
              fileId: absentID,
              title: "Already approved absent source",
            },
          ],
        },
      ],
    });
    await flush();
    await click(x.host.id("dlna-refresh"));
    const section = x.host.id("dlna-saved-sources-media");
    const shown = () =>
      x.host
        .nodes()
        .filter((n) => section.contains(n))
        .map((n) => n.text ?? "")
        .join(" ");
    assert.ok(shown().includes("Matches approved revision"));
    assert.ok(shown().includes("Current metadata differs"));
    assert.ok(shown().includes("Not in the active catalog"));
    assert.ok(!shown().includes("has been deleted"));
    const requests = x.calls.length;
    section.props.open = true;
    await flush();
    assert.equal(x.calls.length, requests);
    unavailable = true;
    await click(x.host.id("dlna-refresh"));
    assert.ok(shown().includes("Current catalog unavailable"));
    assert.ok(!shown().includes("Not in the active catalog"));
    assert.ok(!x.calls.some((c) => c.path === "dlna/execute"));
  } finally {
    x.view.app.unmount();
  }
});

test("mounted DLNA explicitly rebinds an unchanged source revision without discarding draft title or MIME", async (t) => {
  const items = [{ ...source }];
  const x = setup({ items });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "media");
  await click(x.host.id("dlna-select-" + source.id));
  await set(x.host.id("dlna-title-" + source.id), "My custom title");
  await set(x.host.id("dlna-mime-" + source.id), "audio/mpeg");
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "dlna-rebind-" + source.id),
    false,
  );
  items[0] = { ...source, name: "renamed.wav", revision: 2 };
  await click(x.host.id("dlna-refresh"));
  const before = x.calls.length;
  const rebind = x.host.id("dlna-rebind-" + source.id);
  rebind.focus();
  await click(rebind);
  assert.equal(x.host.focused, "dlna-title-" + source.id);
  assert.equal(x.host.id("dlna-title-" + source.id).value, "My custom title");
  assert.equal(x.host.id("dlna-mime-" + source.id).value, "audio/mpeg");
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "dlna-rebind-" + source.id),
    false,
  );
  assert.ok(
    x.host
      .nodes()
      .some((n) => n.text?.includes("2 · SHA-256 " + source.sha256)),
  );
  assert.equal(x.calls.length, before);
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "dlna-review"),
    false,
  );

  items[0] = { ...source, revision: 3, sha256: "0".repeat(64) };
  await click(x.host.id("dlna-refresh"));
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "dlna-rebind-" + source.id),
    false,
  );
  await click(rebind);
  assert.ok(
    x.host
      .nodes()
      .some((n) => n.text?.includes("2 · SHA-256 " + source.sha256)),
  );
});

test("mounted DLNA publishes approved grouped audio/video and reflects manual stop", async () => {
  const video = {
    ...source,
    id: "f-" + "b".repeat(32),
    name: "owned.mp4",
    sha256: "a".repeat(64),
    bytes: 2048,
  };
  const x = setup({ items: [source, video] });
  const visible = (text: string) =>
    x.host.nodes().some((n) => n.text?.includes(text));
  const executions = () => x.calls.filter((c) => c.path === "dlna/execute");
  const apply = () =>
    x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
  try {
    await flush();
    await set(x.host.id("dlna-name"), "media");
    await click(x.host.id("dlna-select-" + source.id));
    await click(x.host.id("dlna-select-" + video.id));
    const toggle = x.host.id("dlna-group-media");
    assert.ok(toggle);
    toggle.props["onUpdate:modelValue"](true);
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "dlna/preview").length, 0);
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(x.host.id("dlna-review"));
    assert.equal(x.review().config.GroupByMediaType, true);
    assert.deepEqual(
      x.review().resources.map((r: any) => [r.ID, r.MIME]),
      [
        [source.id, "audio/wav"],
        [video.id, "video/mp4"],
      ],
    );
    assert.equal(executions().length, 0);
    assert.ok(!visible(dlnaMessages.en.runtime_listening));
    assert.ok(apply());
    await click(apply()!);
    await flush();
    assert.equal(executions().length, 1);
    assert.ok(visible(dlnaMessages.en.runtime_listening));
    assert.ok(visible("http://" + x.review().config.HTTPListen));

    await click(x.host.id("dlna-stop-media"));
    await flush();
    assert.equal(x.review().operation, "dlna.stop");
    assert.equal(executions().length, 1);
    assert.ok(visible(dlnaMessages.en.runtime_listening));
    assert.ok(apply());
    await click(apply()!);
    await flush();
    assert.equal(executions().length, 2);
    assert.ok(executions().every((c) => c.body.confirm));
    assert.ok(visible(dlnaMessages.en.runtime_stopped));
    assert.ok(!visible(dlnaMessages.en.runtime_listening));
    assert.ok(!visible("http://" + x.review().config.HTTPListen));
  } finally {
    x.view.app.unmount();
  }
});

test("fresh DLNA session shows approved grouped media without reopening it on restart", async () => {
  const video = {
    ...source,
    id: "f-" + "7".repeat(32),
    name: "owned-restart.mp4",
    sha256: "9".repeat(64),
    bytes: 2048,
  };
  const items = [source, video];
  const original = setup({ items });
  let reviewed;
  try {
    await flush();
    await set(original.host.id("dlna-name"), "media");
    await click(original.host.id("dlna-select-" + source.id));
    await click(original.host.id("dlna-select-" + video.id));
    original.host.id("dlna-group-media").props["onUpdate:modelValue"](true);
    await original.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    reviewed = structuredClone(original.review());
  } finally {
    original.view.app.unmount();
  }
  const x = setup({ items, session: "8".repeat(64) });
  const text = () =>
    x.host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  const dispatched = () => x.calls.filter((c) => c.path === "dlna/execute");
  try {
    x.setModule({
      version: 1,
      services: [
        {
          name: reviewed.name,
          revision: 1,
          enabled: true,
          runtime: "restart_locked",
          digest: "4".repeat(64),
          config: reviewed.config,
          selections: reviewed.selections,
        },
      ],
    });
    await flush();
    await click(x.host.id("dlna-refresh"));
    const saved = x.host.id("dlna-saved-sources-media");
    const labels = x.host
      .nodes()
      .filter((n) => saved.contains(n))
      .map((n) => n.text ?? "")
      .join(" ");
    assert.match(labels, /owned\.wav.*audio\/wav/);
    assert.match(labels, /owned-restart\.mp4.*video\/mp4/);
    assert.ok(text().includes(dlnaMessages.en.runtime_restart_locked));
    assert.ok(!text().includes("http://" + reviewed.config.HTTPListen));
    assert.ok(x.host.id("dlna-restart-help-media"));
    assert.match(text(), /Load the saved configuration.*review sharing again/);
    assert.equal(x.calls.filter((c) => c.path.endsWith("preview")).length, 0);
    assert.equal(dispatched().length, 0);

    const load = x.host.id("dlna-load-media");
    assert.equal(load.props["aria-describedby"], "dlna-restart-help-media");
    await click(load);
    await flush();
    assert.equal(x.calls.filter((c) => c.path.endsWith("preview")).length, 0);
    assert.equal(dispatched().length, 0);
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(x.host.id("dlna-review"));
    assert.deepEqual(x.review().selections, reviewed.selections);
    assert.equal(x.review().config.GroupByMediaType, true);
    assert.equal(dispatched().length, 0);
    const approve = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(approve);
    await click(approve);
    await flush();
    assert.equal(dispatched().length, 1);
    assert.equal(dispatched()[0].body.confirm, true);
    assert.ok(text().includes(dlnaMessages.en.runtime_listening));
    assert.ok(text().includes("http://" + reviewed.config.HTTPListen));
    assert.ok(
      !x.host.nodes().some((n) => n.props.id === "dlna-restart-help-media"),
    );
  } finally {
    x.view.app.unmount();
  }
});

test("DLNA filename search finds the intended owned media without changing existing exact selections", async () => {
  const video = {
    ...source,
    id: "f-" + "7".repeat(32),
    name: "Résumé final.mp4",
    sha256: "9".repeat(64),
  };
  const unrelated = {
    ...source,
    id: "f-" + "8".repeat(32),
    name: "Other clip.mp4",
  };
  const x = setup({ items: [source, video, unrelated] });
  const visible = (id: string) => x.host.nodes().some((n) => n.props.id === id);
  try {
    await flush();
    await set(x.host.id("dlna-name"), "media");
    await click(x.host.id("dlna-select-" + source.id));
    const before = x.calls.length;
    await set(x.host.id("dlna-media-category"), "video");
    await set(x.host.id("dlna-media-search"), "  RE\u0301SUME\u0301  ");
    assert.ok(visible("dlna-select-" + video.id));
    assert.ok(!visible("dlna-select-" + unrelated.id));
    assert.ok(!visible("dlna-select-" + source.id));
    assert.ok(visible("dlna-title-" + source.id));
    await click(x.host.id("dlna-select-" + video.id));
    await set(x.host.id("dlna-media-search"), "does not match");
    assert.ok(
      x.host
        .nodes()
        .some((n) => n.text?.includes("No owned filenames match this filter")),
    );
    assert.ok(visible("dlna-title-" + video.id));
    await click(x.host.id("dlna-media-search-clear"));
    assert.ok(visible("dlna-select-" + unrelated.id));
    assert.equal(x.host.id("dlna-select-" + video.id).props.checked, true);
    assert.equal(x.calls.length, before);
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.deepEqual(
      x
        .review()
        .selections.map((item: any) => [
          item.fileId,
          item.revision,
          item.sha256,
        ]),
      [
        [source.id, source.revision, source.sha256],
        [video.id, video.revision, video.sha256],
      ],
    );
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
  } finally {
    x.view.app.unmount();
  }
});

test("DLNA adds visible supported media as a bounded batch for explicit publication and stop", async () => {
  const items = Array.from({ length: 8 }, (_, index) => ({
    ...source,
    id: "f-" + String(index + 1).repeat(32),
    name: index < 2 ? `Shortlist ${index + 1}.mp4` : `Archive ${index + 1}.mp4`,
    sha256: String(index + 1).repeat(64),
  }));
  const unrecognized = {
    ...source,
    id: "f-" + "9".repeat(32),
    name: "Shortlist notes.txt",
  };
  const x = setup({ items: [source, ...items, unrecognized] });
  const find = (id: string) => x.host.nodes().find((n) => n.props.id === id);
  const executions = () => x.calls.filter((c) => c.path === "dlna/execute");
  const approve = async () => {
    const button = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(button);
    await click(button);
    await flush();
  };
  try {
    await flush();
    await set(x.host.id("dlna-name"), "media");
    await click(x.host.id("dlna-select-" + source.id));
    const before = x.calls.length;
    const tooMany = x.host.id("dlna-select-visible");
    assert.equal(tooMany.props.disabled, true);
    await click(tooMany);
    assert.ok(!find("dlna-title-" + items[0].id));
    await set(x.host.id("dlna-media-search"), "shortlist");
    assert.ok(find("dlna-select-" + unrecognized.id));
    await click(x.host.id("dlna-select-visible"));
    assert.equal(x.calls.length, before);
    assert.ok(find("dlna-title-" + source.id));
    assert.ok(find("dlna-title-" + items[0].id));
    assert.ok(find("dlna-title-" + items[1].id));
    assert.ok(!find("dlna-title-" + items[2].id));
    assert.ok(!find("dlna-title-" + unrecognized.id));
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(x.review());
    assert.deepEqual(
      x
        .review()
        .selections.map((row: any) => [row.fileId, row.revision, row.sha256]),
      [source, ...items.slice(0, 2)].map((row) => [
        row.id,
        row.revision,
        row.sha256,
      ]),
    );
    assert.equal(executions().length, 0);
    await approve();
    assert.equal(executions().length, 1);
    assert.ok(
      x.host
        .nodes()
        .some((n) => n.text?.includes(dlnaMessages.en.runtime_listening)),
    );
    await click(x.host.id("dlna-stop-media"));
    await flush();
    assert.equal(executions().length, 1);
    assert.equal(x.review().operation, "dlna.stop");
    await approve();
    assert.equal(executions().length, 2);
    assert.ok(
      x.host
        .nodes()
        .some((n) => n.text?.includes(dlnaMessages.en.runtime_stopped)),
    );
  } finally {
    x.view.app.unmount();
  }
});

test("DLNA lets the owner adopt updated content in the draft before a fresh approval", async () => {
  const items = [{ ...source }];
  const x = setup({ items });
  try {
    await flush();
    await set(x.host.id("dlna-name"), "media");
    await click(x.host.id("dlna-select-" + source.id));
    await set(x.host.id("dlna-title-" + source.id), "Custom listening title");
    await set(x.host.id("dlna-mime-" + source.id), "audio/mpeg");
    const updated = { ...source, revision: 2, sha256: "8".repeat(64) };
    items[0] = updated;
    await click(x.host.id("dlna-refresh"));
    const before = x.calls.length;
    const adopt = x.host.id("dlna-replace-content-" + source.id);
    const note = x.host.id("dlna-rebind-note-" + source.id);
    const noteText = x.host
      .nodes()
      .filter((node) => note.contains(node))
      .map((node) => node.text ?? "")
      .join(" ");
    assert.match(noteText, new RegExp("2 ·\\s*SHA-256 " + updated.sha256));
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(x.calls.length, before);
    adopt.focus();
    await click(adopt);
    assert.equal(x.host.focused, "dlna-title-" + source.id);
    assert.equal(
      x.host.id("dlna-title-" + source.id).value,
      "Custom listening title",
    );
    assert.equal(x.host.id("dlna-mime-" + source.id).value, "audio/mpeg");
    assert.equal(x.calls.length, before);
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.deepEqual(x.review().selections, [
      {
        fileId: source.id,
        revision: updated.revision,
        sha256: updated.sha256,
        title: "Custom listening title",
        mime: "audio/mpeg",
      },
    ]);
    assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 0);
    const approve = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(approve);
    await click(approve);
    await flush();
    const executions = x.calls.filter((c) => c.path === "dlna/execute");
    assert.equal(executions.length, 1);
    assert.equal(executions[0].body.confirm, true);
  } finally {
    x.view.app.unmount();
  }
});

test("file publication makes the exact owned WAV available for separate DLNA approval", async () => {
  const { filePlanDigest } = await import("../src/file-browser-model.ts");
  const { default: contracts } = await import(
    "./fixtures/file-browser-contracts.json",
    { with: { type: "json" } }
  );
  const wav = Buffer.alloc(48);
  wav.write("RIFF", 0);
  wav.writeUInt32LE(40, 4);
  wav.write("WAVEfmt ", 8);
  wav.writeUInt32LE(16, 16);
  wav.writeUInt16LE(1, 20);
  wav.writeUInt16LE(1, 22);
  wav.writeUInt32LE(8000, 24);
  wav.writeUInt32LE(16000, 28);
  wav.writeUInt16LE(2, 32);
  wav.writeUInt16LE(16, 34);
  wav.write("data", 36);
  wav.writeUInt32LE(4, 40);
  wav.writeInt16LE(-2222, 44);
  wav.writeInt16LE(3333, 46);
  const input = new File([wav], "approved-test.wav", { type: "audio/wav" });
  const sha256 = Buffer.from(
    await crypto.subtle.digest("SHA-256", wav),
  ).toString("hex");
  const original = structuredClone(contracts.digests[0]!.plan);
  const item = {
    ...original.after,
    name: input.name,
    bytes: input.size,
    sha256,
  };
  const committed: (typeof item)[] = [];
  const expires = new Date(Date.now() + 60000).toISOString();
  const reserved = {
    id: original.stageId,
    name: item.name,
    bytes: item.bytes,
    sha256: null,
    status: "reserved",
    expiresAt: expires,
  };
  const ready = { ...reserved, sha256, status: "ready" };
  let stage: typeof reserved | typeof ready | null = null;
  let version = 0;
  const snapshot = () => ({
    schema: 1,
    storeId: original.storeId,
    version,
    blocked: false,
    observation: "current",
    items: structuredClone(committed),
    stages: stage ? [structuredClone(stage)] : [],
    receipts: [],
    limits: FILE_LIMITS,
  });
  const filePlan = {
    ...original,
    identityVersion: 3,
    version,
    before: null,
    after: item,
    expiresAt: expires,
  };
  filePlan.digest = await filePlanDigest(filePlan);
  const fileCalls: string[] = [];
  const fileHost = harness(async () => {
    throw Error("unexpected bypass of the file transport");
  });
  const files = fileHost.mount("FileBrowserView.vue", {
    active: true,
    mainVersion: 7,
    locale: "en",
    canManage: true,
    initialized: true,
    externallyBlocked: false,
    sessionStamp: "c".repeat(64),
    identityVersion: 3,
    recovery: null,
    transport: {
      async json(path: string, body: Record<string, unknown>) {
        fileCalls.push(path);
        if (path === "/api/files") return snapshot();
        if (path === "/api/files/stages") {
          stage = reserved;
          return stage;
        }
        if (path === "/api/files/preview") {
          assert.equal(body.stageId, ready.id);
          assert.equal(stage?.status, "ready");
          return filePlan;
        }
        if (path === "/api/files/execute") {
          assert.equal(body.planId, filePlan.id);
          assert.equal(version, 0);
          version = 1;
          committed.push(item);
          stage = null;
          return {
            id: "r-" + "8".repeat(32),
            planId: filePlan.id,
            operation: "publish",
            storeId: filePlan.storeId,
            identityVersion: 3,
            stageId: filePlan.stageId,
            planDigest: filePlan.digest,
            fileId: item.id,
            baseVersion: 0,
            resultVersion: 1,
            before: null,
            after: item,
            status: "committed",
            recordedAt: "2026-11-17T12:00:00Z",
          };
        }
        throw Error(path);
      },
      async upload(id: string, value: File) {
        assert.equal(id, ready.id);
        assert.ok(Buffer.from(await value.arrayBuffer()).equals(wav));
        stage = ready;
        return ready;
      },
    },
  });
  const x = setup({ items: committed, fileSnapshot: snapshot });
  const mediaVisible = () =>
    x.host.nodes().some((n) => n.props.id === "dlna-select-" + item.id);
  const approve = async (host: typeof fileHost) => {
    const button = host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(button);
    await click(button);
    await flush();
  };
  try {
    await flush();
    await fileHost
      .id("file-picker")
      .props.onChange({ target: { files: [input] } });
    await set(fileHost.id("file-name"), input.name);
    await fileHost
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(fileHost.nodes().some((n) => n.props.id === "file-publish"));
    await click(fileHost.id("file-publish"));
    await flush();
    await click(x.host.id("dlna-refresh"));
    assert.equal(committed.length, 0);
    assert.ok(!mediaVisible());
    assert.ok(!fileCalls.includes("/api/files/execute"));
    await approve(fileHost);
    const until = Date.now() + 1500;
    while (
      (committed.length !== 1 || files.exposed.value.c.pending) &&
      Date.now() < until
    ) {
      await new Promise((resolve) => setTimeout(resolve, 5));
      await flush();
    }
    assert.equal(files.exposed.value.c.snapshot.version, 1);
    assert.ok(!files.exposed.value.c.unknown);
    await click(x.host.id("dlna-refresh"));
    assert.ok(mediaVisible());
    await set(x.host.id("dlna-name"), "media");
    await click(x.host.id("dlna-select-" + item.id));
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.deepEqual(x.review().selections, [
      {
        fileId: item.id,
        revision: item.revision,
        sha256: item.sha256,
        title: item.name,
        mime: "audio/wav",
      },
    ]);
    assert.equal(
      fileCalls.filter((path) => path === "/api/files/execute").length,
      1,
    );
    assert.equal(
      x.calls.filter((call) => call.path === "dlna/execute").length,
      0,
    );
    await approve(x.host);
    assert.equal(
      x.calls.filter((call) => call.path === "dlna/execute").length,
      1,
    );
    assert.ok(
      x.host
        .nodes()
        .some((n) => n.text?.includes(dlnaMessages.en.runtime_listening)),
    );
  } finally {
    x.view.app.unmount();
    files.app.unmount();
  }
});

test("refresh replaces an unfinished unselected DLNA folder browse before a member can be approved", async () => {
  const id = "d-" + "4".repeat(32);
  const folder = { id, parent: "root", name: "Music", revision: 5 };
  const removed = { ...source, name: "removed.wav" };
  const fresh = {
    ...source,
    id: "f-" + "e".repeat(32),
    name: "current.wav",
    revision: 2,
  };
  const reply = (item: typeof source, revision: number) => ({
    version: 7,
    generation: 7,
    current: { ...folder, revision },
    children: [],
    items: [item],
    excluded: 0,
    overLimit: false,
    mountedMedia: "mounted-media-v1",
  });
  let count = 0;
  let releaseOld = () => {};
  const x = setup({
    items: [fresh],
    previewItems: [fresh],
    folder: (target: string) => {
      if (target === "root")
        return {
          version: 7,
          generation: 7,
          current: { id: "root", parent: "", name: "root", revision: 2 },
          children: [folder],
          items: [],
          excluded: 0,
          overLimit: false,
        };
      assert.equal(target, id);
      if (++count === 1)
        return new Promise((resolve) => {
          releaseOld = () => resolve(reply(removed, 5));
        });
      return reply(fresh, 6);
    },
  });
  try {
    await flush();
    await set(x.host.id("dlna-name"), "media");
    await click(x.host.id("dlna-folder-root"));
    const oldBrowse = click(x.host.id("dlna-folder-open-" + id));
    await flush();
    assert.equal(count, 1);
    await click(x.host.id("dlna-refresh"));
    releaseOld();
    await oldBrowse;
    assert.equal(
      count,
      2,
      "refresh must re-read the browsed folder even before its first selection",
    );
    assert.ok(
      !x.host
        .nodes()
        .some((row) => row.props.id === "dlna-folder-member-" + removed.id),
    );
    await click(x.host.id("dlna-folder-select"));
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.deepEqual(
      x
        .review()
        .selections.map((member: any) => [member.fileId, member.revision]),
      [[fresh.id, 2]],
    );
    assert.equal(
      x.calls.filter((row) => row.path === "dlna/execute").length,
      0,
    );
  } finally {
    releaseOld();
    x.view.app.unmount();
  }
});

test("DLNA refresh clears a recovered status error without changing the owned draft", async (t) => {
  let unavailable = false;
  const x = setup({ statusUnavailable: () => unavailable });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "media");
  await click(x.host.id("dlna-select-" + source.id));
  const shows = (message: string) =>
    x.host
      .nodes()
      .some((node) => node.props.role === "alert" && node.text === message);

  unavailable = true;
  await click(x.host.id("dlna-refresh"));
  assert.ok(shows(dlnaMessages.en.statusReadError));
  assert.ok(!shows(dlnaMessages.en.error));
  unavailable = false;
  await click(x.host.id("dlna-refresh"));

  assert.ok(!shows(dlnaMessages.en.statusReadError));
  assert.ok(!shows(dlnaMessages.en.error));
  assert.equal(x.host.id("dlna-name").value, "media");
  assert.equal(x.host.id("dlna-select-" + source.id).props.checked, true);
  assert.deepEqual(
    x.calls.filter((call) =>
      ["dlna/preview", "dlna/execute"].includes(call.path),
    ),
    [],
  );
});

test("DLNA transient status errors do not erase the last review's user-files disk guidance", async (t) => {
  let unavailable = false;
  const x = setup({
    statusUnavailable: () => unavailable,
    previewDenial: () => "dlna_media_space_low",
  });
  t.after(() => x.view.app.unmount());
  await fill(x);
  const shows = (message: string) =>
    x.host.nodes().some((node) => node.text === message);
  assert.ok(shows(dlnaMessages.en.mediaLow));

  unavailable = true;
  await click(x.host.id("dlna-refresh"));
  assert.ok(shows(dlnaMessages.en.mediaLow));
  assert.ok(shows(dlnaMessages.en.statusReadError));
  assert.ok(!shows(dlnaMessages.en.error));
  unavailable = false;
  await click(x.host.id("dlna-refresh"));

  assert.ok(shows(dlnaMessages.en.mediaLow));
  assert.ok(!shows(dlnaMessages.en.statusReadError));
  assert.ok(!shows(dlnaMessages.en.error));
  assert.equal(x.host.id("dlna-select-" + source.id).props.checked, true);
  assert.equal(
    x.calls.filter((call) => call.path === "dlna/preview").length,
    1,
  );
  assert.equal(
    x.calls.filter((call) => call.path === "dlna/execute").length,
    0,
  );
});

test("DLNA status outage is visible beside a pending original receipt", async (t) => {
  let unavailable = false;
  const x = setup({
    statusUnavailable: () => unavailable,
    executeStatus: "running",
  });
  t.after(() => x.view.app.unmount());
  await fill(x);
  const apply = x.host
    .nodes()
    .find(
      (node) =>
        node.type === "button" && node.text?.trim() === messages.en.execute,
    );
  assert.ok(apply);
  await click(apply);
  await flush();
  const shows = (message: string) =>
    x.host.nodes().some((node) => node.text === message);
  assert.ok(shows(dlnaMessages.en.pending));

  unavailable = true;
  await click(x.host.id("dlna-refresh"));
  assert.ok(shows(dlnaMessages.en.pending));
  assert.ok(shows(dlnaMessages.en.statusReadError));
  assert.ok(
    !x.host
      .nodes()
      .some(
        (node) =>
          node.props.role === "alert" &&
          node.text === dlnaMessages.en.receiptUnverified,
      ),
  );

  unavailable = false;
  await click(x.host.id("dlna-refresh"));
  assert.ok(shows(dlnaMessages.en.pending));
  assert.ok(!shows(dlnaMessages.en.statusReadError));
  assert.equal(
    x.calls.filter((call) => call.path === "dlna/execute").length,
    1,
  );
});

test("reopening a selected DLNA folder invalidates stale media without replacing its draft", async (t) => {
  const id = "d-" + "4".repeat(32);
  const folder = { id, parent: "root", name: "Music", revision: 5 };
  const newer = { ...source, revision: 2, sha256: "c".repeat(64) };
  let directReads = 0;
  let release: (value: unknown) => void = () => {};
  const snapshot = (item: typeof source, revision: number) => ({
    version: 7,
    generation: revision + 2,
    current: { ...folder, revision },
    children: [],
    items: [item],
    excluded: 0,
    overLimit: false,
    mountedMedia: "mounted-media-v1",
  });
  const x = setup({
    previewItems: [source, newer],
    folder: (target: string) => {
      if (target === "root")
        return {
          version: 7,
          generation: 7,
          current: { id: "root", parent: "", name: "root", revision: 2 },
          children: [folder],
          items: [],
          excluded: 0,
          overLimit: false,
        };
      assert.equal(target, id);
      return ++directReads === 1
        ? snapshot(source, 5)
        : new Promise((resolve) => {
            release = resolve;
          });
    },
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "media");
  await click(x.host.id("dlna-folder-root"));
  await flush();
  await click(x.host.id("dlna-folder-open-" + id));
  await flush();
  await click(x.host.id("dlna-folder-select"));
  assert.equal(x.host.id("dlna-prepare").props.disabled, false);

  await click(x.host.id("dlna-folder-up"));
  await flush();
  const recheck = click(x.host.id("dlna-folder-open-" + id));
  await flush();
  const disabledWhileReading = x.host.id("dlna-prepare").props.disabled;
  release(snapshot(newer, 6));
  await recheck;
  assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  assert.equal(disabledWhileReading, true);
  assert.ok(
    x.host.id("dlna-title-" + source.id),
    "keep the operator's existing draft",
  );
  assert.equal(x.host.id("dlna-name").value, "media");
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(x.calls.filter((r) => r.path === "dlna/preview").length, 0);
  await click(x.host.id("dlna-folder-select"));
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(
    x.review().selections.map((item: any) => item.revision),
    [2],
  );
  assert.equal(x.calls.filter((r) => r.path === "dlna/execute").length, 0);
});

test("a lost DLNA cancel reply cannot leave a cancelled review actionable", async (t) => {
  const x = setup({ loseCancel: true });
  t.after(() => x.view.app.unmount());
  await fill(x);
  const old = x.host.id("dlna-review");
  const cancel = x.host
    .nodes()
    .find(
      (n) =>
        old.contains(n) && n.type === "button" && n.text === messages.en.cancel,
    );
  assert.ok(cancel);
  await click(cancel);
  await flush();
  const sent = (path: string) => x.calls.filter((c) => c.path === path);
  assert.equal(sent("dlna/cancel").length, 1);
  assert.equal(sent("dlna/execute").length, 0);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "dlna-review"));
  assert.equal(x.host.id("dlna-name").value, "media");
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(sent("dlna/preview").length, 2);
  assert.equal(sent("dlna/cancel").length, 1);
  assert.equal(sent("dlna/execute").length, 0);
  assert.ok(x.host.id("dlna-review"));
});

test("withdrawing the flat DLNA media catalog retires a prepared start", async (t) => {
  let unavailable = false;
  const x = setup({ filesUnavailable: () => unavailable });
  t.after(() => x.view.app.unmount());
  await fill(x);
  assert.ok(x.host.id("dlna-review"));
  const reviewId = x.review().id;
  const calls = (path: string) =>
    x.calls.filter((entry) => entry.path === path);
  unavailable = true;
  await click(x.host.id("dlna-refresh"));
  await flush();
  assert.equal(
    x.host.nodes().some((node) => node.props.id === "dlna-review"),
    false,
  );
  assert.deepEqual(
    calls("dlna/cancel").map((entry) => entry.body),
    [{ planId: reviewId }],
  );
  assert.equal(calls("dlna/execute").length, 0);
  assert.equal(calls("dlna/stop-preview").length, 0);
  assert.equal(x.host.id("dlna-name").value, "media");
  assert.ok(x.host.id("dlna-title-" + source.id));
  unavailable = false;
  await click(x.host.id("dlna-refresh"));
  await flush();
  assert.equal(
    x.host.nodes().some((node) => node.props.id === "dlna-review"),
    false,
  );
  assert.equal(
    calls("dlna/preview").length,
    1,
    "manual refresh is never a fresh preview",
  );
  assert.equal(calls("dlna/execute").length, 0);
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(calls("dlna/preview").length, 2);
  assert.ok(x.host.id("dlna-review"));
  await click(x.host.id("dlna-refresh"));
  await flush();
  assert.ok(
    x.host.id("dlna-review"),
    "a successful read keeps a current fresh review",
  );
  assert.deepEqual(
    calls("dlna/cancel").map((entry) => entry.body),
    [{ planId: reviewId }],
  );
  assert.equal(calls("dlna/stop-preview").length, 0);
  assert.equal(calls("dlna/execute").length, 0);
});

test("DLNA refresh retires a start review on a changed flat file without adopting the revision", async (t) => {
  const items = [{ ...source }];
  const x = setup({ items });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "media");
  await click(x.host.id("dlna-select-" + source.id));
  await set(x.host.id("dlna-title-" + source.id), "My reviewed title");
  const submit = async () => {
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
  };
  const refresh = async () => {
    await click(x.host.id("dlna-refresh"));
    await flush();
  };
  const byId = (id: string) => x.host.nodes().find((n) => n.props.id === id);
  const sent = (path: string) => x.calls.filter((entry) => entry.path === path);
  await submit();
  const oldId = x.review().id;
  assert.ok(byId("dlna-review"));
  assert.equal(x.review().selections[0].revision, source.revision);
  await refresh();
  assert.ok(byId("dlna-review"), "unchanged read keeps the original review");
  assert.equal(sent("dlna/cancel").length, 0);
  const updated = {
    ...source,
    revision: source.revision + 1,
    sha256: "8".repeat(64),
  };
  items[0] = updated;
  await refresh();
  assert.equal(!!byId("dlna-review"), false);
  assert.deepEqual(
    sent("dlna/cancel").map((entry) => entry.body),
    [{ planId: oldId }],
  );
  assert.equal(
    sent("dlna/preview").length,
    1,
    "the old review cannot be replaced automatically",
  );
  assert.equal(sent("dlna/execute").length, 0);
  assert.equal(sent("dlna/stop-preview").length, 0);
  assert.equal(x.host.id("dlna-title-" + source.id).value, "My reviewed title");
  await submit();
  assert.equal(
    sent("dlna/preview").length,
    1,
    "stale draft cannot dispatch review",
  );
  await click(x.host.id("dlna-replace-content-" + source.id));
  assert.equal(sent("dlna/preview").length, 1, "adoption is not approval");
  await submit();
  assert.ok(byId("dlna-review"));
  assert.equal(sent("dlna/preview").length, 2);
  assert.equal(x.review().selections[0].revision, updated.revision);
  assert.equal(x.review().selections[0].sha256, updated.sha256);
  assert.equal(x.review().selections[0].title, "My reviewed title");
  assert.equal(sent("dlna/cancel").length, 1);
  assert.equal(sent("dlna/execute").length, 0);
});

test("mounted DLNA folder filters add only the visible exact members within both budgets", async (t) => {
  const folder = {
    id: "d-" + "9".repeat(32),
    parent: "root",
    name: "Concert",
    revision: 18,
  };
  const media = Array.from({ length: 17 }, (_, i) => ({
    ...source,
    id: "f-" + (i + 1).toString(16).padStart(32, "0"),
    name:
      i === 0
        ? "Finale.jpg"
        : i < 4
          ? "Finale-" + i + ".wav"
          : "Prelude-" + i + ".wav",
    bytes: i > 0 && i < 6 ? 28 * 1024 * 1024 : 1024,
  }));
  const x = setup({
    filesUnavailable: () => true,
    previewItems: media,
    folder: (id: string) => ({
      version: 21,
      generation: 21,
      excluded: 0,
      current:
        id === "root"
          ? { id, parent: "", name: "root", revision: 2 }
          : { ...folder },
      children: id === "root" ? [folder] : [],
      items: id === "root" ? [] : media,
      overLimit: id !== "root",
      ...(id === "root" ? {} : { mountedMedia: "mounted-media-v1" }),
    }),
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "concert");
  await click(x.host.id("dlna-folder-root"));
  await click(x.host.id("dlna-folder-open-" + folder.id));
  const start = x.calls.length;
  const add = () => x.host.id("dlna-folder-add-visible");
  const member = (i: number) => x.host.id("dlna-folder-member-" + media[i].id);
  const search = (value: string) => set(x.host.id("dlna-folder-search"), value);
  assert.equal(add().props.disabled, true);
  await click(add());
  assert.equal(member(0).props.checked, false);
  await set(x.host.id("dlna-folder-category"), "audio");
  assert.equal(add().props.disabled, true, "16 tracks exceed the byte budget");
  await search("finalE");
  assert.equal(add().props.disabled, false);
  assert.ok(
    !x.host
      .nodes()
      .some((n) => n.props.id === "dlna-folder-member-" + media[0].id),
  );
  await click(add());
  assert.equal(member(1).props.checked, true);
  await search("prelude");
  assert.equal(
    add().props.disabled,
    true,
    "includes already chosen hidden bytes",
  );
  await search("prelude-6");
  await click(add());
  await search("");
  assert.equal(member(6).props.checked, true);
  assert.equal(member(4).props.checked, false);
  assert.equal(
    x.calls.length,
    start,
    "filtering and selecting only edit the draft",
  );
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(x.review().folderScope, {
    mode: "exact-members",
    folderId: folder.id,
    folderRevision: folder.revision,
  });
  assert.deepEqual(
    x.review().selections.map((s: any) => s.fileId),
    [1, 2, 3, 6].map((i) => media[i].id),
  );
  assert.ok(x.host.id("dlna-review"));
  assert.ok(!x.calls.some((c) => c.path === "dlna/execute"));
});

test("mounted DLNA batch does not widen a filter to the whole folder or reuse another revision", async (t) => {
  const folder = {
    id: "d-" + "8".repeat(32),
    parent: "root",
    name: "Album",
    revision: 3,
  };
  const media = [
    source,
    { ...source, id: "f-" + "7".repeat(32), name: "Other.wav" },
  ];
  const x = setup({
    items: [],
    previewItems: media,
    folder: (id: string) => ({
      version: 21,
      generation: 21,
      excluded: 0,
      overLimit: false,
      current:
        id === "root"
          ? { id, parent: "", name: "root", revision: 2 }
          : { ...folder },
      children: id === "root" ? [folder] : [],
      items: id === "root" ? [] : media,
      ...(id === "root" ? {} : { mountedMedia: "mounted-media-v1" }),
    }),
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "album");
  await click(x.host.id("dlna-folder-root"));
  await click(x.host.id("dlna-folder-open-" + folder.id));
  const all = () => x.host.id("dlna-folder-select");
  const add = () => x.host.id("dlna-folder-add-visible");
  assert.equal(all().props.disabled, false);
  const staleAdd = add().props.onClick;
  await set(x.host.id("dlna-folder-search"), "owned");
  await staleAdd();
  await flush();
  assert.equal(
    x.host.id("dlna-folder-member-" + source.id).props.checked,
    false,
  );

  assert.equal(all().props.disabled, true);
  await click(all());
  await click(add());
  assert.equal(
    x.host.id("dlna-folder-member-" + source.id).props.checked,
    true,
  );
  folder.revision++;
  await click(x.host.id("dlna-refresh"));
  await set(x.host.id("dlna-folder-search"), "other");
  assert.equal(add().props.disabled, true);
  await click(add());
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(
    !x.calls.some(
      (c) => c.path === "dlna/preview" || c.path === "dlna/execute",
    ),
  );
});

test("DLNA preserves a hidden item instead of silently clipping a 17-file group", async (t) => {
  const folder = {
    id: "d-" + "7".repeat(32),
    parent: "root",
    name: "Music",
    revision: 18,
  };
  const media = Array.from({ length: 17 }, (_, i) => ({
    ...source,
    id: "f-" + (i + 1).toString(16).padStart(32, "0"),
    name: i ? "part-" + i + ".wav" : "intro.wav",
  }));
  const x = setup({
    previewItems: media,
    folder: (id: string) => ({
      version: 19,
      generation: 19,
      excluded: 0,
      overLimit: id !== "root",
      current:
        id === "root" ? { id, parent: "", name: "root", revision: 2 } : folder,
      children: id === "root" ? [folder] : [],
      items: id === "root" ? [] : media,
      ...(id === "root" ? {} : { mountedMedia: "mounted-media-v1" }),
    }),
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "music");
  await click(x.host.id("dlna-folder-root"));
  await click(x.host.id("dlna-folder-open-" + folder.id));
  await click(x.host.id("dlna-folder-member-" + media[0].id));
  await set(x.host.id("dlna-folder-search"), "part-");
  const add = () => x.host.id("dlna-folder-add-visible");
  assert.equal(add().props.disabled, true);
  await click(add());
  assert.equal(
    x.host.id("dlna-folder-member-" + media[1].id).props.checked,
    false,
  );
  await click(x.host.id("dlna-folder-clear"));
  assert.equal(add().props.disabled, false);
  await click(add());
  await click(x.host.id("dlna-folder-clear-filter"));
  assert.equal(
    x.host.id("dlna-folder-member-" + media[0].id).props.checked,
    false,
  );
  assert.equal(
    x.host.id("dlna-folder-member-" + media[1].id).props.checked,
    true,
  );
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(x.host.id("dlna-review"));
  assert.deepEqual(
    x.review().selections.map((s: any) => s.fileId),
    media.slice(1).map((item) => item.id),
  );
  assert.ok(!x.calls.some((c) => c.path === "dlna/execute"));
});

test("DLNA lets the owner advance only the folder revision while keeping exact saved members", async (t) => {
  const other = { ...source, id: "f-" + "2".repeat(32), name: "second.wav" };
  const extra = { ...source, id: "f-" + "3".repeat(32), name: "new.wav" };
  const folder = {
    id: "d-" + "7".repeat(32),
    name: "Album",
    parent: "root",
    revision: 5,
  };
  let rows = [source, other];
  let mounted = true;
  const options = {
    filesUnavailable: () => true,
    previewItems: [source, other, extra],
    folder: (id: string) => ({
      version: 18,
      generation: 18,
      overLimit: false,
      excluded: 0,
      current:
        id === "root"
          ? { id, parent: "", name: "root", revision: 2 }
          : { ...folder },
      items: id === "root" ? [] : rows,
      children: id === "root" ? [folder] : [],
      ...(id !== "root" && mounted ? { mountedMedia: "mounted-media-v1" } : {}),
    }),
  };
  const original = setup(options);
  t.after(() => original.view.app.unmount());
  await flush();
  await set(original.host.id("dlna-name"), "album");
  await click(original.host.id("dlna-folder-root"));
  await click(original.host.id("dlna-folder-open-" + folder.id));
  for (const item of [other, source])
    await click(original.host.id("dlna-folder-member-" + item.id));
  await original.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  const review = original.review();
  const saved = {
    name: "album",
    revision: 1,
    enabled: false,
    runtime: "stopped",
    digest: "4".repeat(64),
    config: review.config,
    selections: review.selections,
    folderScope: review.folderScope,
  };
  const x = setup(options);
  t.after(() => x.view.app.unmount());
  const refresh = () => click(x.host.id("dlna-refresh"));
  const offer = () =>
    x.host.nodes().find((n) => n.props.id === "dlna-folder-keep-members");
  const submit = async () => {
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
  };
  x.setModule({ version: 1, services: [saved] });
  await flush();
  await refresh();
  await click(x.host.id("dlna-load-album"));
  await refresh();
  assert.equal(offer(), undefined);
  rows = [extra, source, other];
  folder.revision++;
  await refresh();
  const first = x.host.id("dlna-folder-keep-members").props.onClick;
  assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  await submit();
  assert.equal(x.review(), undefined);
  for (const changed of [
    [extra, other],
    [extra, other, { ...source, revision: 2 }],
    [extra, other, { ...source, sha256: "6".repeat(64) }],
    [extra, other, { ...source, name: "renamed.wav" }],
  ]) {
    rows = changed;
    await refresh();
    assert.equal(offer(), undefined);
  }
  rows = [extra, source, other];
  mounted = false;
  await refresh();
  assert.equal(offer(), undefined);
  mounted = true;
  folder.revision++;
  await refresh();
  await first();
  await flush();
  assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  const count = x.calls.length;
  await click(x.host.id("dlna-folder-keep-members"));
  assert.equal(x.calls.length, count, "only the local draft changed");
  assert.equal(offer(), undefined);
  assert.equal(x.host.id("dlna-prepare").props.disabled, false);
  await submit();
  assert.deepEqual(x.review().selections, saved.selections);
  assert.deepEqual(x.review().folderScope, {
    ...saved.folderScope,
    folderRevision: folder.revision,
  });
  assert.ok(x.host.id("dlna-review"));
  assert.ok(!x.calls.some((c) => c.path === "dlna/execute"));
  x.setModule({
    version: 2,
    services: [{ ...saved, revision: 2, digest: "6".repeat(64) }],
  });
  await refresh();
  assert.ok(!x.host.nodes().some((n) => n.props.id === "dlna-review"));
  assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  folder.revision++;
  await refresh();
  assert.equal(offer(), undefined);
  const locked = setup(options);
  t.after(() => locked.view.app.unmount());
  locked.setModule({
    version: 2,
    services: [{ ...saved, enabled: true, runtime: "restart_locked" }],
  });
  await flush();
  await click(locked.host.id("dlna-refresh"));
  await click(locked.host.id("dlna-load-album"));
  await click(locked.host.id("dlna-refresh"));
  assert.ok(
    !locked.host.nodes().some((n) => n.props.id === "dlna-folder-keep-members"),
  );
  assert.equal(locked.host.id("dlna-prepare").props.disabled, true);
});

test("DLNA refreshed saved members require the approved mount and title outside explicit checks", async (t) => {
  const seed = setup();
  await fill(seed);
  const review = structuredClone(seed.review());
  seed.view.app.unmount();
  const id = "d-" + "6".repeat(32);
  const saved = {
    name: review.name,
    revision: 1,
    enabled: false,
    runtime: "stopped",
    digest: "2".repeat(64),
    config: review.config,
    selections: [{ ...review.selections[0], folderId: id }],
  };
  let mounted = true;
  let title = source.name;
  const x = setup({
    folder: (requested: string) => {
      assert.equal(requested, id);
      return {
        version: 7,
        generation: 7,
        excluded: 0,
        overLimit: false,
        current: { id, name: "Album", parent: "root", revision: 4 },
        children: [],
        items: [{ ...source, name: title }],
        ...(mounted ? { mountedMedia: "mounted-media-v1" } : {}),
      };
    },
  });
  t.after(() => x.view.app.unmount());
  const refresh = () => click(x.host.id("dlna-refresh"));
  const labels = () =>
    x.host
      .nodes()
      .filter((n) => x.host.id("dlna-saved-sources-media").contains(n))
      .map((n) => n.text)
      .join(" ");
  const exact = {
    ...saved,
    folderScope: { mode: "exact-members", folderId: id, folderRevision: 4 },
  };
  x.setModule({ version: 1, services: [exact] });
  await flush();
  await refresh();
  await click(x.host.id("dlna-load-media"));
  await refresh();
  assert.ok(labels().includes(dlnaMessages.en.savedSourceMatches));
  mounted = false;
  await refresh();
  assert.ok(labels().includes(dlnaMessages.en.savedSourceUnavailable));
  assert.ok(!labels().includes(dlnaMessages.en.savedSourceMatches));
  mounted = true;
  title = "renamed.wav";
  await refresh();
  assert.ok(labels().includes(dlnaMessages.en.savedSourceChanged));
  assert.ok(!labels().includes(title));
  title = source.name;
  await refresh();
  assert.ok(labels().includes(dlnaMessages.en.savedSourceMatches));

  mounted = false;
  x.setModule({ version: 2, services: [{ ...saved, revision: 2 }] });
  await refresh();
  await click(x.host.id("dlna-load-media"));
  await refresh();
  assert.ok(labels().includes(dlnaMessages.en.savedSourceMatches));
  assert.ok(!x.calls.some((c) => /preview|execute|cancel/.test(c.path)));
});

test("DLNA checks a running share's folder without loading its policy or changing the draft", async (t) => {
  const initial = setup();
  await fill(initial);
  const reviewed = structuredClone(initial.review());
  initial.view.app.unmount();
  const id = "d-" + "6".repeat(32);
  const saved = {
    name: reviewed.name,
    revision: 1,
    enabled: true,
    runtime: "listening",
    digest: "2".repeat(64),
    config: reviewed.config,
    selections: [{ ...reviewed.selections[0], folderId: id }],
    folderScope: { mode: "exact-members", folderId: id, folderRevision: 4 },
  };
  const extra = {
    ...source,
    id: "f-" + "8".repeat(32),
    name: "private-extra.wav",
  };
  let rows = [source],
    revision = 4,
    mounted = true;
  let pending = false,
    release!: () => void;
  const x = setup({
    filesUnavailable: () => true,
    folder: async (target: string) => {
      assert.equal(target, id);
      if (pending)
        await new Promise<void>((r) => {
          release = r;
        });
      return {
        version: 7,
        generation: 7,
        excluded: 0,
        overLimit: false,
        current: { id, name: "Private album", parent: "root", revision },
        children: [],
        items: rows,
        ...(mounted ? { mountedMedia: "mounted-media-v1" } : {}),
      };
    },
  });
  t.after(() => x.view.app.unmount());
  x.setModule({ version: 1, services: [saved] });
  await flush();
  await click(x.host.id("dlna-refresh"));
  await set(x.host.id("dlna-name"), "unsaved");
  assert.equal(x.host.id("dlna-load-media").props.disabled, true);
  const check = () => click(x.host.id("dlna-folder-check-media"));
  const summary = () =>
    x.host.nodes().find((n) => n.props.id === "dlna-folder-result-media")?.text;
  const labels = () =>
    x.host
      .nodes()
      .filter((n) => x.host.id("dlna-saved-sources-media").contains(n))
      .map((n) => n.text)
      .join(" ");
  const n = x.calls.length;
  await check();
  assert.deepEqual(
    x.calls.slice(n).map((c) => c.path),
    ["dlna/status", "dlna/folder"],
  );
  assert.equal(summary(), dlnaMessages.en.savedFolderMatches);
  assert.ok(labels().includes(dlnaMessages.en.savedSourceMatches));
  rows = [extra, source];
  revision++;
  await check();
  assert.equal(summary(), dlnaMessages.en.savedFolderChanged);
  assert.ok(labels().includes(dlnaMessages.en.savedSourceMatches));
  assert.ok(!labels().includes(extra.name));
  rows = [{ ...source, name: "now-renamed.wav" }];
  await check();
  assert.ok(labels().includes(dlnaMessages.en.savedSourceChanged));
  rows = [extra];
  await check();
  assert.ok(labels().includes(dlnaMessages.en.savedSourceAbsent));
  rows = [source];
  mounted = false;
  await check();
  assert.equal(summary(), dlnaMessages.en.savedSourceUnavailable);
  assert.ok(!labels().includes(dlnaMessages.en.savedSourceMatches));
  pending = true;
  mounted = true;
  const late = check();
  await flush();
  x.view.props.blocked = true;
  await flush();
  x.view.props.blocked = false;
  await flush();
  release();
  await late;
  await flush();
  assert.equal(summary(), undefined);
  pending = false;
  x.setModule({
    version: 2,
    services: [{ ...saved, revision: 2, digest: "3".repeat(64) }],
  });
  const before = x.calls.length;
  await check();
  assert.deepEqual(
    x.calls.slice(before).map((c) => c.path),
    ["dlna/status"],
  );
  assert.equal(summary(), dlnaMessages.en.savedSourceUnavailable);
  const whole = { ...saved } as Partial<typeof saved>;
  delete whole.folderScope;
  x.setModule({ version: 2, services: [{ ...whole, revision: 2 }] });
  rows = [source, extra];
  await click(x.host.id("dlna-refresh"));
  assert.equal(summary(), undefined);
  await check();
  assert.equal(summary(), dlnaMessages.en.savedFolderChanged);
  assert.equal(x.host.id("dlna-name").value, "unsaved");
  assert.ok(!x.calls.some((c) => /preview|execute|cancel/.test(c.path)));
});

test("DLNA can repair a stale exact-member draft without adopting replacements or clearing unchanged files", async (t) => {
  const folder = {
    id: "d-" + "7".repeat(32),
    name: "Album",
    parent: "root",
    revision: 6,
  };
  const gone = { ...source, id: "f-" + "2".repeat(32), name: "gone.wav" };
  const changed = { ...source, id: "f-" + "3".repeat(32), name: "changed.wav" };
  const extra = { ...source, id: "f-" + "4".repeat(32), name: "gone.wav" };
  let rows = [source, gone, changed];
  let mounted = true;
  const x = setup({
    filesUnavailable: () => true,
    previewItems: rows,
    folder: (id: string) => ({
      version: 18,
      generation: 18,
      overLimit: false,
      excluded: 0,
      current:
        id === "root"
          ? { id, parent: "", name: "root", revision: 2 }
          : { ...folder },
      items: id === "root" ? [] : rows,
      children: id === "root" ? [folder] : [],
      ...(id !== "root" && mounted ? { mountedMedia: "mounted-media-v1" } : {}),
    }),
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "album");
  await click(x.host.id("dlna-folder-root"));
  await click(x.host.id("dlna-folder-open-" + folder.id));
  for (const item of rows)
    await click(x.host.id("dlna-folder-member-" + item.id));
  const refresh = () => click(x.host.id("dlna-refresh"));
  const drop = () =>
    x.host.nodes().find((n) => n.props.id === "dlna-folder-drop-stale");
  const keep = () =>
    x.host.nodes().find((n) => n.props.id === "dlna-folder-keep-members");
  rows = [extra, source, { ...changed, revision: 2, sha256: "9".repeat(64) }];
  folder.revision++;
  await refresh();
  const stale = x.host.id("dlna-folder-drop-stale").props.onClick;
  assert.ok(!keep());
  assert.ok(x.host.id("dlna-folder-stale-" + gone.id));
  assert.ok(x.host.id("dlna-folder-stale-" + changed.id));
  mounted = false;
  await refresh();
  assert.ok(!drop());
  mounted = true;
  rows = [extra];
  await refresh();
  assert.ok(!drop(), "no unchanged selection");
  rows = [extra, source, { ...changed, revision: 2, sha256: "9".repeat(64) }];
  folder.revision++;
  await refresh();
  await stale();
  await flush();
  assert.ok(drop());
  const count = x.calls.length;
  await click(x.host.id("dlna-folder-drop-stale"));
  assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  await click(x.host.id("dlna-folder-keep-members"));
  assert.equal(x.calls.length, count);
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(
    x.review().selections.map((s: any) => s.fileId),
    [source.id],
  );
  assert.equal(x.review().folderScope.folderRevision, folder.revision);
  assert.ok(!x.calls.some((c) => c.path === "dlna/execute"));
});

for (const kind of ["stop", "start"] as const) {
  test(
    "DLNA can review " + kind + " again after an interrupted preview",
    async (t) => {
      let hold = false;
      const gate = Promise.withResolvers<void>();
      const x = setup({
        transaction: async (
          action: () => Promise<unknown>,
          current: () => boolean,
        ) => {
          if (!current()) throw Error("superseded");
          const answer = await action();
          if (hold) {
            hold = false;
            await gate.promise;
          }
          return answer;
        },
      });
      t.after(() => x.view.app.unmount());
      const begin = () =>
        kind === "start"
          ? x.host.id("dlna-form").props.onSubmit({ preventDefault() {} })
          : click(x.host.id("dlna-stop-media"));
      if (kind === "stop") {
        await fill(x);
        const apply = x.host
          .nodes()
          .find(
            (n) =>
              n.type === "button" && n.text?.trim() === messages.en.execute,
          );
        assert.ok(apply);
        await click(apply);
        await flush();
      } else {
        await flush();
        await set(x.host.id("dlna-name"), "media");
        await click(x.host.id("dlna-select-" + source.id));
      }
      const start = x.calls.length;
      const preview = kind === "start" ? "dlna/preview" : "dlna/stop-preview";
      hold = true;
      const pending = begin();
      await flush();
      assert.equal(x.calls.at(-1).path, preview);
      if (kind === "start") {
        x.context.active = false;
        x.view.props.active = false;
      } else {
        x.context.current = false;
        x.view.props.readStatus = "reading";
      }
      await flush();
      x.context.active = true;
      x.view.props.active = true;
      x.context.current = true;
      x.view.props.readStatus = "current";
      await flush();
      gate.resolve();
      await pending;
      await flush();
      assert.ok(!x.host.nodes().some((n) => n.props.id === "dlna-review"));
      assert.equal(x.host.id("dlna-refresh").props.disabled, false);
      assert.equal(
        x.host.id(kind === "start" ? "dlna-prepare" : "dlna-stop-media").props
          .disabled,
        false,
      );
      await begin();
      await flush();
      assert.ok(x.host.id("dlna-review"));
      assert.deepEqual(
        x.calls
          .slice(start)
          .map((c) => c.path)
          .filter((p) => /preview|execute|receipt|cancel/.test(p)),
        [preview, preview],
      );
    },
  );
}

test("DLNA a late review cannot unlock the new preview or migrate to another owner", async (t) => {
  const old = Promise.withResolvers<void>();
  const fresh = Promise.withResolvers<void>();
  let sequence = 0;
  const x = setup({
    beforePreviewReply: () => (++sequence === 1 ? old.promise : fresh.promise),
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "media");
  await click(x.host.id("dlna-select-" + source.id));
  const begin = () =>
    x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  const first = begin();
  await flush();
  x.context.active = false;
  x.view.props.active = false;
  await flush();
  x.context.active = true;
  x.view.props.active = true;
  await flush();
  assert.equal(x.host.id("dlna-prepare").props.disabled, false);
  const second = begin();
  await flush();
  assert.equal(sequence, 2);
  old.resolve();
  await first;
  await flush();
  assert.equal(x.host.id("dlna-refresh").props.disabled, true);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "dlna-review"));
  x.context.owner = "9".repeat(64);
  x.view.props.state = { ...x.state, ownerStamp: x.context.owner };
  await flush();
  fresh.resolve();
  await second;
  await flush();
  assert.ok(!x.host.nodes().some((n) => n.props.id === "dlna-review"));
  assert.ok(!x.events.some((e) => e.receipts?.length || e.settled));
  assert.ok(!x.calls.some((c) => /execute|receipt|cancel/.test(c.path)));
});

test("DLNA refresh retires a loaded side folder without replacing the selected media", async (t) => {
  const a = {
    id: "d-" + "4".repeat(32),
    parent: "root",
    name: "A",
    revision: 5,
  };
  const b = {
    id: "d-" + "6".repeat(32),
    parent: "root",
    name: "B",
    revision: 6,
  };
  const removed = { ...source, id: "f-" + "e".repeat(32), name: "removed.wav" };
  let withdrawn = false;
  const x = setup({
    folder: (id: string) => {
      const root = id === "root";
      const main = id === a.id;
      return {
        version: 7,
        generation: 7,
        current: root
          ? { id: "root", parent: "", name: "root", revision: 3 }
          : main
            ? a
            : { ...b, revision: withdrawn ? 7 : 6 },
        children: root ? [a, b] : [],
        items: root ? [] : main ? [source] : withdrawn ? [] : [removed],
        excluded: 0,
        overLimit: false,
        ...(root ? {} : { mountedMedia: "mounted-media-v1" }),
      };
    },
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "media");
  await click(x.host.id("dlna-folder-root"));
  await click(x.host.id("dlna-folder-open-" + a.id));
  await click(x.host.id("dlna-folder-member-" + source.id));
  await click(x.host.id("dlna-folder-root"));
  await click(x.host.id("dlna-folder-open-" + b.id));
  const side = () =>
    x.host
      .nodes()
      .find((n) => n.props.id === "dlna-folder-member-" + removed.id);
  assert.ok(side());
  const oldSelect = x.host.id("dlna-folder-select").props.onClick;
  withdrawn = true;
  const before = x.calls.length;
  await click(x.host.id("dlna-refresh"));
  assert.ok(!side(), "an unrefreshed side folder must no longer be selectable");
  assert.deepEqual(
    x.calls
      .slice(before)
      .filter((call) => call.path === "dlna/folder")
      .map((call) => call.body.id),
    [a.id],
  );
  await oldSelect();
  await flush();
  assert.ok(!x.calls.some((call) => /preview|execute|cancel/.test(call.path)));
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(
    x.review().selections.map((s: any) => s.fileId),
    [source.id],
  );
  assert.equal(x.review().folderScope.folderId, a.id);
  assert.ok(!x.calls.some((call) => call.path === "dlna/execute"));
});

test("a DLNA stop retires the pending load of a locked policy before editing and restarting", async (t) => {
  const x = setup();
  t.after(() => x.view.app.unmount());
  const approve = async () => {
    const button = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(button);
    await click(button);
    await flush();
  };
  const writes = () => x.calls.filter((c) => c.path === "dlna/execute");
  await fill(x);
  await approve();
  const saved = structuredClone(x.review());
  x.setModule({
    version: 1,
    services: [
      {
        name: saved.name,
        revision: 1,
        enabled: true,
        runtime: "restart_locked",
        digest: "4".repeat(64),
        config: saved.config,
        selections: saved.selections,
      },
    ],
  });
  await click(x.host.id("dlna-refresh"));
  await set(x.host.id("dlna-name"), "draft");
  await click(x.host.id("dlna-load-media"));
  assert.ok(x.host.id("dlna-replace"));
  await click(x.host.id("dlna-refresh"));
  const replace = x.host.id("dlna-replace").props.onClick;
  await click(x.host.id("dlna-stop-media"));
  assert.equal(x.review().operation, "dlna.stop");
  await approve();
  assert.equal(writes().length, 2);
  assert.ok(
    x.host
      .nodes()
      .some((n) => n.text?.includes(dlnaMessages.en.runtime_stopped)),
  );
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "dlna-replace"),
    false,
  );
  await replace();
  await flush();
  assert.ok(!x.host.id("dlna-name").props.readonly);
  await click(x.host.id("dlna-load-media"));
  await click(x.host.id("dlna-replace"));
  assert.ok(x.host.id("dlna-name").props.readonly);
  const group = x.host.id("dlna-group-media");
  assert.ok(
    !x.host
      .nodes()
      .some(
        (n) => n.type === "fieldset" && n.contains(group) && n.props.disabled,
      ),
  );
  group.props["onUpdate:modelValue"](true);
  await flush();
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(x.review().operation, "dlna.start");
  assert.equal(x.review().name, "media");
  assert.equal(x.review().config.GroupByMediaType, true);
  assert.equal(writes().length, 2);
  await approve();
  assert.equal(writes().length, 3);
  assert.ok(
    x.host
      .nodes()
      .some((n) => n.text?.includes(dlnaMessages.en.runtime_listening)),
  );
});

test("DLNA rechecks the loaded restart-locked folder before a new approval, never adding neighbors", async (t) => {
  const first = setup();
  await fill(first);
  const reviewed = structuredClone(first.review());
  first.view.app.unmount();
  const id = "d-" + "6".repeat(32);
  const service = {
    name: reviewed.name,
    revision: 1,
    enabled: true,
    runtime: "restart_locked",
    digest: "2".repeat(64),
    config: reviewed.config,
    selections: [{ ...reviewed.selections[0], folderId: id }],
    folderScope: { mode: "exact-members", folderId: id, folderRevision: 4 },
  };
  let revision = 4;
  const extra = {
    ...source,
    id: "f-" + "8".repeat(32),
    name: "not-in-share.wav",
  };
  let unavailable = false,
    delayed = false,
    release!: () => void;
  const x = setup({
    filesUnavailable: () => true,
    folder: async (target: string) => {
      assert.equal(target, id);
      if (unavailable) throw Error("offline");
      if (delayed)
        await new Promise<void>((r) => {
          release = r;
        });
      return {
        version: 7,
        generation: 7,
        current: { id, name: "Album", parent: "root", revision },
        children: [],
        items: [source, extra],
        excluded: 0,
        overLimit: false,
        mountedMedia: "mounted-media-v1",
      };
    },
  });
  t.after(() => x.view.app.unmount());
  x.setModule({ version: 1, services: [service] });
  await flush();
  await click(x.host.id("dlna-refresh"));
  await click(x.host.id("dlna-load-media"));
  const check = () => click(x.host.id("dlna-folder-check-media"));
  const prepare = () => x.host.id("dlna-prepare");
  const writes = () => x.calls.filter((c) => /preview|execute/.test(c.path));
  const text = () =>
    x.host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  assert.equal(prepare().props.disabled, true);
  await check();
  assert.ok(text().includes(dlnaMessages.en.savedFolderMatches));
  assert.equal(prepare().props.disabled, false);
  assert.ok(!text().includes(extra.name));
  unavailable = true;
  await check();
  assert.equal(prepare().props.disabled, true);
  assert.ok(text().includes(dlnaMessages.en.savedSourceUnavailable));
  unavailable = false;
  revision = 5;
  await check();
  assert.ok(text().includes(dlnaMessages.en.savedFolderChanged));
  assert.equal(prepare().props.disabled, true);
  revision = 4;
  await check();
  assert.equal(prepare().props.disabled, false);
  delayed = true;
  const late = check();
  await flush();
  assert.equal(prepare().props.disabled, true);
  await click(x.host.id("dlna-new"));
  await click(x.host.id("dlna-load-media"));
  release();
  await late;
  await flush();
  assert.equal(prepare().props.disabled, true);
  delayed = false;
  await check();
  assert.equal(prepare().props.disabled, false);
  assert.deepEqual(writes(), []);
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(x.host.id("dlna-review"));
  assert.deepEqual(x.review().selections, service.selections);
  assert.deepEqual(x.review().folderScope, service.folderScope);
  assert.deepEqual(
    writes().map((c) => c.path),
    ["dlna/preview"],
  );
  const approve = x.host
    .nodes()
    .find((n) => n.type === "button" && n.text?.trim() === messages.en.execute);
  assert.ok(approve);
  await click(approve);
  await flush();
  assert.deepEqual(
    writes().map((c) => c.path),
    ["dlna/preview", "dlna/execute"],
  );
  assert.ok(text().includes(dlnaMessages.en.runtime_listening));
  assert.ok(!text().includes(extra.name));
});

test("DLNA re-reads after a write hold without resuming an old review or losing dispatched evidence", async (t) => {
  let pause = false,
    release: (() => void) | undefined;
  const x = setup({
    lost: true,
    transaction: async (
      action: () => Promise<unknown>,
      current: () => boolean,
    ) => {
      if (pause) {
        pause = false;
        await new Promise<void>((r) => {
          release = r;
        });
      }
      if (current && !current()) throw Error("superseded");
      return action();
    },
  });
  t.after(() => x.view.app.unmount());
  const access = async (allowed: boolean) => {
    x.context.allowed = allowed;
    x.view.props.state = { ...x.state, writeBlocked: !allowed };
    await flush();
  };
  const count = (p: string) => x.calls.filter((c) => c.path === p).length;
  const confirm = () =>
    click(
      x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!,
    );
  await fill(x);
  assert.ok(x.host.id("dlna-review"));
  pause = true;
  const queued = confirm();
  await flush();
  assert.ok(release);
  await access(false);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "dlna-review"));
  const n = count("dlna/status");
  await access(true);
  release();
  await queued;
  await flush();
  assert.equal(count("dlna/status"), n + 1);
  assert.equal(count("dlna/preview"), 1);
  assert.equal(count("dlna/execute"), 0);
  assert.equal(count("dlna/cancel"), 0);
  assert.ok(!x.host.id("dlna-prepare").props.disabled);
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(count("dlna/preview"), 2);
  await confirm();
  await flush();
  assert.ok(x.host.id("dlna-check"));
  await access(false);
  assert.ok(x.host.id("dlna-check").props.disabled);
  await access(true);
  assert.equal(count("dlna/receipt"), 0);
  await click(x.host.id("dlna-check"));
  await flush();
  assert.deepEqual(
    x.calls.filter((c) => c.path === "dlna/receipt").map((c) => c.body),
    [{ planId: x.review().id, digest: x.review().digest }],
  );
  assert.equal(count("dlna/execute"), 1);
  assert.equal(count("dlna/cancel"), 0);
});
test("DLNA cannot dispatch a queued preview after a same-version permission round trip", async (t) => {
  let pause = false,
    release: (() => void) | undefined;
  const x = setup({
    transaction: async (
      action: () => Promise<unknown>,
      current: () => boolean,
    ) => {
      if (pause) {
        pause = false;
        await new Promise<void>((r) => {
          release = r;
        });
      }
      if (current && !current()) throw Error("superseded");
      return action();
    },
  });
  t.after(() => x.view.app.unmount());
  await flush();
  await set(x.host.id("dlna-name"), "media");
  await click(x.host.id("dlna-select-" + source.id));
  pause = true;
  const queued = x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(release);
  for (const canWrite of [false, true]) {
    x.context.allowed = canWrite;
    x.view.props.state = { ...x.state, canWrite };
    await flush();
  }
  release();
  await queued;
  await flush();
  assert.ok(!x.calls.some((c) => c.path === "dlna/preview"));
  assert.ok(!x.host.id("dlna-prepare").props.disabled);
  await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "dlna/preview").length, 1);
  assert.ok(x.host.id("dlna-review"));
});

test("a stopped whole-folder DLNA share can explicitly keep its original files instead of sharing new neighbors", async (t) => {
  const album = {
    id: "d-" + "6".repeat(32),
    parent: "root",
    name: "Album",
    revision: 3,
  };
  const second = { ...source, id: "f-" + "2".repeat(32), name: "second.wav" };
  const extra = { ...source, id: "f-" + "3".repeat(32), name: "private.wav" };
  let rows = [source, second],
    mounted = true;
  const x = setup({
    filesUnavailable: () => true,
    previewItems: [source, second, extra],
    folder: (id: string) => ({
      version: 22,
      generation: 22,
      excluded: 0,
      overLimit: false,
      current:
        id === "root"
          ? { id, parent: "", name: "root", revision: 2 }
          : { ...album },
      children: id === "root" ? [album] : [],
      items: id === "root" ? [] : rows,
      ...(mounted && id !== "root" ? { mountedMedia: "mounted-media-v1" } : {}),
    }),
  });
  t.after(() => x.view.app.unmount());
  const press = (id: string) => click(x.host.id("dlna-" + id));
  const submit = async () => {
    await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
  };
  const offer = () =>
    x.host.nodes().find((n) => n.props.id === "dlna-pin-original-members");
  const apply = async () => {
    const button = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(button);
    await click(button);
    await flush();
  };
  await flush();
  await set(x.host.id("dlna-name"), "album");
  await press("folder-root");
  await press("folder-open-" + album.id);
  await press("folder-select");
  await submit();
  assert.equal(x.review().folderScope, undefined);
  const original = structuredClone(x.review().selections);
  await apply();
  await press("refresh");
  await press("stop-album");
  await apply();
  await press("refresh");
  await press("load-album");
  if (x.host.nodes().some((n) => n.props.id === "dlna-replace"))
    await press("replace");
  await press("refresh");
  assert.ok(!offer());
  album.revision++;
  rows = [extra, second, source];
  await press("refresh");
  assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  const offered = offer();
  assert.ok(offered);
  const stale = offered.props.onClick;
  for (const next of [
    [extra, source],
    [extra, source, { ...second, sha256: "7".repeat(64) }],
    [extra, { ...source, revision: 2 }, second],
    [extra, { ...source, name: "renamed.wav" }, second],
  ]) {
    rows = next;
    album.revision++;
    await press("refresh");
    assert.ok(!offer());
    assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  }
  rows = [extra, second, source];
  mounted = false;
  await press("refresh");
  assert.ok(!offer());
  mounted = true;
  album.revision++;
  await press("refresh");
  assert.ok(offer());
  stale();
  await flush();
  assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  const priorHold = offer()!.props.onClick;
  x.view.props.blocked = true;
  await flush();
  assert.ok(!offer());
  x.view.props.blocked = false;
  await flush();
  assert.ok(offer());
  priorHold();
  await flush();
  assert.ok(offer());
  assert.equal(x.host.id("dlna-prepare").props.disabled, true);
  for (const locale of locales) {
    x.view.props.locale = locale;
    await flush();
    assert.equal(offer()?.text?.trim(), dlnaMessages[locale].folderPinOriginal);
  }
  x.view.props.locale = "en";
  await flush();
  const count = x.calls.length;
  await press("pin-original-members");
  assert.equal(x.calls.length, count);
  assert.ok(!offer());
  assert.ok(!x.host.id("dlna-prepare").props.disabled);
  await submit();
  assert.deepEqual(x.review().selections, original);
  assert.deepEqual(x.review().folderScope, {
    mode: "exact-members",
    folderId: album.id,
    folderRevision: album.revision,
  });
  assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 2);
  await apply();
  await press("refresh");
  assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 3);
  assert.ok(x.host.id("dlna-stop-album"));
  assert.ok(!offer());
});

test("DLNA lost stop hides the old address until its receipt and a newer status agree", async (t) => {
  const options: any = {};
  const x = setup(options);
  t.after(() => x.view.app.unmount());
  const visible = (text: string) =>
    x.host.nodes().some((n) => n.text?.includes(text));
  const approve = async () => {
    const button = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      );
    assert.ok(button);
    await click(button);
    await flush();
  };
  await fill(x);
  await approve();
  const url = "http://" + x.review().config.HTTPListen;
  await click(x.host.id("dlna-stop-media"));
  assert.ok(visible(url));
  assert.ok(visible(dlnaMessages.en.runtime_listening));
  options.lost = true;
  await approve();
  assert.ok(visible(dlnaMessages.en.unknown));
  assert.ok(visible(dlnaMessages.en.stopUnconfirmed));
  assert.ok(!visible(url));
  assert.ok(!visible(dlnaMessages.en.runtime_listening));
  assert.ok(!visible(dlnaMessages.en.runtime_stopped));
  const review = x.review();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let parked = false;
  options.beforeStatusReply = () => {
    if (parked) return;
    parked = true;
    return gate;
  };
  const refresh = x.host.id("dlna-refresh").props.onClick();
  await flush();
  assert.ok(parked);
  x.setModule({
    version: 2,
    services: [
      {
        name: review.name,
        revision: 2,
        enabled: false,
        runtime: "stopped",
        digest: "4".repeat(64),
        selections: review.selections,
        config: review.config,
      },
    ],
  });
  await click(x.host.id("dlna-check"));
  await flush();
  release();
  await refresh;
  await flush();
  assert.ok(!visible(url));
  assert.ok(!visible(dlnaMessages.en.runtime_listening));
  assert.ok(visible(dlnaMessages.en.runtime_stopped));
  assert.ok(!visible(dlnaMessages.en.unknown));
  assert.ok(!visible(dlnaMessages.en.stopUnconfirmed));
  assert.equal(x.calls.filter((c) => c.path === "dlna/execute").length, 2);
  assert.deepEqual(
    x.calls.filter((c) => c.path === "dlna/receipt").map((c) => c.body),
    [{ planId: review.id, digest: review.digest }],
  );
});

for (const stop of [false, true]) {
  test(`queued DLNA ${stop ? "stop" : "share"} cannot dispatch after its approval expires`, async (t) => {
    let hold = false,
      release!: () => void;
    let sequence = 0;
    const x = setup({
      nextPlanId: () => String(++sequence).repeat(48),
      transaction: async (
        action: () => Promise<unknown>,
        current: () => boolean,
      ) => {
        if (hold) {
          hold = false;
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        }
        if (current && !current()) throw Error("cancelled");
        return action();
      },
    });
    t.after(() => x.view.app.unmount());
    const execute = () =>
      click(
        x.host
          .nodes()
          .find(
            (n) =>
              n.type === "button" && n.text?.trim() === messages.en.execute,
          )!,
      );
    await fill(x);
    if (stop) {
      await execute();
      await click(x.host.id("dlna-stop-media"));
    }
    const original = x.review();
    const before = x.calls.length;
    const events = x.events.length;
    hold = true;
    const pending = execute();
    await flush();
    assert.ok(release);
    // Simulate a throttled tab: the timestamp has passed but the expiry
    // callback has not run. Unblock only the queued transaction.
    const now = Date.now;
    try {
      Date.now = () => Date.parse(original.expires);
      release();
      await pending;
      await flush();
    } finally {
      Date.now = now;
    }
    assert.deepEqual(x.calls.slice(before), []);
    assert.ok(!x.host.nodes().some((n) => n.props.id === "dlna-review"));
    assert.ok(
      x.events.slice(events).every((event) => !event?.receipts?.length),
    );
    if (stop) await click(x.host.id("dlna-stop-media"));
    else await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(x.host.id("dlna-review"));
    assert.notEqual(x.review().id, original.id);
    await execute();
    assert.deepEqual(
      x.calls
        .slice(before)
        .filter((c) => c.path === "dlna/execute")
        .map((c) => c.body.planId),
      [x.review().id],
    );
  });
}

for (const initial of ["loaded", "refreshed"]) {
  test(
    "manual DLNA stop requires a current exact directory check before resharing: " +
      initial,
    async (t) => {
      const album = {
        id: "d-" + "6".repeat(32),
        parent: "root",
        name: "Album",
        revision: 3,
      };
      const neighbor = {
        ...source,
        id: "f-" + "7".repeat(32),
        name: "private.wav",
      };
      let mounted = true,
        current = source;
      const x = setup({
        filesUnavailable: () => true,
        folder: (id: string) => ({
          version: 4,
          generation: 4,
          excluded: 0,
          overLimit: false,
          current:
            id === "root"
              ? { id, parent: "", name: "root", revision: 2 }
              : { ...album },
          children: id === "root" ? [album] : [],
          items: id === "root" ? [] : [current, neighbor],
          ...(mounted && id !== "root"
            ? { mountedMedia: "mounted-media-v1" }
            : {}),
        }),
      });
      t.after(() => x.view.app.unmount());
      const press = (id: string) => click(x.host.id("dlna-" + id));
      const submit = async () => {
        await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
        await flush();
      };
      const approve = async () => {
        const button = x.host
          .nodes()
          .find(
            (n) =>
              n.type === "button" && n.text?.trim() === messages.en.execute,
          );
        assert.ok(button);
        await click(button);
        await flush();
      };
      const writes = () =>
        x.calls.map((c) => c.path).filter((p) => /preview|execute/.test(p));
      const controls = () => x.host.id("dlna-prepare").props.disabled;
      await flush();
      await set(x.host.id("dlna-name"), "album");
      await press("folder-root");
      await press("folder-open-" + album.id);
      await press("folder-member-" + source.id);
      await submit();
      const original = structuredClone(x.review());
      await approve();
      await press("refresh");
      await press("stop-album");
      await approve();
      await press("refresh");
      await press("load-album");
      if (x.host.nodes().some((n) => n.props.id === "dlna-replace"))
        await press("replace");
      const stopped = [
        "dlna/preview",
        "dlna/execute",
        "dlna/stop-preview",
        "dlna/execute",
      ];
      assert.deepEqual(writes(), stopped);
      assert.equal(controls(), true);
      if (initial === "refreshed") {
        await press("folder-root");
        await press("folder-open-" + album.id);
        await press("refresh");
        assert.ok(x.host.id("dlna-folder-member-" + neighbor.id));
        assert.equal(controls(), false);
        mounted = false;
        await press("folder-check-album");
        assert.equal(
          controls(),
          true,
          "a newly missing mount retires the old read",
        );
        assert.ok(
          !x.host
            .nodes()
            .some((n) => n.props.id === "dlna-folder-member-" + neighbor.id),
        );
        await submit();
        mounted = true;
      }
      await press("folder-check-album");
      assert.equal(
        controls(),
        false,
        "the original saved roster is independently verified",
      );
      current = { ...source, revision: 2, sha256: "c".repeat(64) };
      await press("folder-check-album");
      assert.equal(controls(), true);
      await submit();
      current = source;
      album.revision++;
      await press("folder-check-album");
      assert.equal(controls(), true);
      await submit();
      album.revision--;
      await press("folder-check-album");
      assert.equal(controls(), false);
      assert.deepEqual(writes(), stopped);
      assert.ok(!x.host.nodes().some((n) => n.text?.includes(neighbor.name)));
      await submit();
      assert.deepEqual(writes(), [...stopped, "dlna/preview"]);
      assert.deepEqual(x.review().selections, original.selections);
      assert.deepEqual(x.review().folderScope, original.folderScope);
      await approve();
      assert.deepEqual(writes(), [...stopped, "dlna/preview", "dlna/execute"]);
      assert.ok(
        x.host
          .nodes()
          .some((n) => n.text?.includes(dlnaMessages.en.runtime_listening)),
      );
    },
  );
}

for (const folder of [false, true]) {
  test(`DLNA ${folder ? "whole-folder" : "flat"} edits cannot silently adopt a newer share`, async (t) => {
    const album = {
      id: "d-" + "6".repeat(32),
      parent: "root",
      name: "Album",
      revision: 3,
    };
    const options = {
      folder: (id: string) => ({
        version: 22,
        generation: 22,
        excluded: 0,
        overLimit: false,
        current:
          id === "root" ? { id, parent: "", name: "root", revision: 2 } : album,
        children: id === "root" ? [album] : [],
        items: id === "root" ? [] : [source],
      }),
    };
    const initial = setup(options);
    t.after(() => initial.view.app.unmount());
    await flush();
    await set(initial.host.id("dlna-name"), "media");
    if (folder) {
      await click(initial.host.id("dlna-folder-root"));
      await click(initial.host.id("dlna-folder-open-" + album.id));
      await click(initial.host.id("dlna-folder-select"));
    } else await click(initial.host.id("dlna-select-" + source.id));
    await initial.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
    await flush();
    const { config, selections } = initial.review();
    const saved = {
      name: "media",
      revision: 1,
      enabled: false,
      runtime: "stopped",
      digest: "4".repeat(64),
      config,
      selections,
    };

    const x = setup(options);
    t.after(() => x.view.app.unmount());
    const press = (id: string) => click(x.host.id("dlna-" + id));
    const submit = async () => {
      await x.host.id("dlna-form").props.onSubmit({ preventDefault() {} });
      await flush();
    };
    x.setModule({ version: 1, services: [saved] });
    await flush();
    await press("refresh");
    await press("load-media");
    await set(x.host.id("dlna-friendlyName"), "My draft");
    const other = { ...saved, name: "other", revision: 2 };
    x.setModule({ version: 2, services: [saved, other] });
    await press("refresh");
    assert.ok(!x.host.id("dlna-prepare").props.disabled);
    const changed = {
      ...saved,
      revision: 3,
      digest: "5".repeat(64),
      config: { ...config, FriendlyName: "Second editor" },
    };
    x.setModule({ version: 3, services: [changed, other] });
    await press("refresh");
    await submit();
    assert.equal(x.calls.filter((c) => c.path === "dlna/preview").length, 0);
    assert.equal(x.host.id("dlna-prepare").props.disabled, true);
    assert.equal(x.host.id("dlna-friendlyName").value, "My draft");
    assert.ok(
      x.host
        .nodes()
        .some((n) => n.text?.includes(dlnaMessages.en.folderReloadShare)),
    );
    await press("load-media");
    await press("replace");
    await press("refresh");
    await submit();
    assert.equal(x.review().config.FriendlyName, "Second editor");
    assert.equal(x.review().version, 3);
    assert.deepEqual(x.review().selections, selections);
    assert.ok(!x.calls.some((c) => c.path === "dlna/execute"));
  });
}

test("opening a DLNA folder ends only the current explicitly unauthorized owner session", async (t) => {
  let failure: "unavailable" | "unauthorized" = "unavailable";
  let delay = false;
  let started!: () => void;
  const sent = new Promise<void>((resolve) => {
    started = resolve;
  });
  let release!: () => void;
  const x = setup({
    folder: async () => {
      if (delay) {
        delay = false;
        const held = new Promise<void>((resolve) => {
          release = resolve;
        });
        started();
        await held;
        throw new APIError("unauthorized");
      }
      if (failure === "unavailable") throw new APIError("files_not_found");
      throw new APIError("unauthorized");
    },
  });
  t.after(() => x.view.app.unmount());
  const notices = () => x.events.filter((e) => e === "unauthorized").length;
  const open = () => click(x.host.id("dlna-folder-root"));
  await flush();

  await open();
  assert.equal(notices(), 0);
  assert.ok(
    x.host.nodes().some((n) => n.text === dlnaMessages.en.folderUnavailable),
  );

  delay = true;
  const old = open();
  await sent;
  await click(x.host.id("dlna-refresh"));
  release();
  await old;
  assert.equal(
    notices(),
    0,
    "a superseded folder request cannot end the session",
  );

  failure = "unauthorized";
  const before = x.calls.length;
  await open();
  assert.deepEqual(x.calls.slice(before), [
    { path: "dlna/folder", body: { id: "root" } },
  ]);
  assert.equal(
    notices(),
    1,
    "the current explicit denial must reach the sign-in boundary",
  );
});
