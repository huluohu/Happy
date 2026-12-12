import test from "node:test";
import assert from "node:assert/strict";
import { harness, click, flush } from "./auth-static-harness.ts";

const file = { name: "source.wav", size: 17 * 1024 * 1024 };
const folder = { id: "d-" + "1".repeat(32), parent: "root", name: "Audio", revision: 2 };
const id = "c".repeat(32);

test("a placement hold cannot revive a mounted media upload approval", async (t) => {
  for (const phase of ["selected", "hashing", "review", "expiry", "scope", "writing", "failed"]) {
    await t.test(phase, async (t) => {
      const calls: string[] = [];
      const wait = Promise.withResolvers<void>();
      let signal: AbortSignal | undefined;
      let expire: (() => void) | undefined;
      const h = harness(async () => assert.fail("unexpected network call"), undefined, {
        globals: {
          setTimeout: (f: () => void) => { expire = f; return 1; },
          clearTimeout: () => { expire = undefined; },
        },
      });
      const view = h.mount("OwnedMountedMediaIntake.vue", {
        locale: "en", scope: "owner-a", disabled: false,
        view: { current: folder, version: 4, generation: 6, mountedMedia: "mounted-media-v1" },
        preview: async (upload: unknown, _file: unknown, scope: string, abort: AbortSignal) => {
          calls.push("preview:" + scope);
          signal = abort;
          if (phase === "hashing") await wait.promise;
          return {
            id, destination: folder, expires: new Date(Date.now() + 60000).toISOString(),
            proposal: { upload, bytes: file.size, sha256: "e".repeat(64) },
          };
        },
        write: async (plan: { id: string }, _file: unknown, scope: string, abort: AbortSignal) => {
          calls.push("write:" + scope + ":" + plan.id);
          signal = abort;
          await wait.promise;
          if (phase === "failed") throw Error("lost receipt");
          return { name: file.name };
        },
        cancel: async (token: string, scope: string) => calls.push("cancel:" + scope + ":" + token),
        onUploaded: () => calls.push("uploaded"),
        onUncertain: () => calls.push("uncertain"),
      });
      t.after(() => view.app.unmount());
      const has = (key: string) => h.nodes().some((n) => n.props.id === "owned-media-" + key);
      const button = (key: string) => h.id("owned-media-" + key);
      button("file").props.onChange({ target: { files: [file], value: "" } });
      await flush();
      if (phase !== "selected") {
        button("preview").props.onClick();
        await flush();
      }
      const writing = phase === "writing" || phase === "failed";
      const oldClick = has("confirm") ? button("confirm").props.onClick : undefined;
      if (writing) {
        oldClick!();
        await flush();
      }
      view.props.disabled = true;
      await flush();
      if (phase === "review") {
        assert.equal(button("cancel").props.disabled, true);
        await button("cancel").props.onClick();
        assert.deepEqual(calls, ["preview:owner-a"]);
      }
      if (phase === "scope") view.props.scope = "owner-b";
      view.props.disabled = false;
      await flush();
      wait.resolve();
      await flush();
      if (writing) {
        assert.deepEqual(calls, ["preview:owner-a", "write:owner-a:" + id,
          phase === "failed" ? "uncertain" : "uploaded"]);
        return;
      }
      if (phase === "hashing") assert.equal(signal?.aborted, true);
      if (oldClick) await oldClick();
      await flush();
      assert.deepEqual(calls, phase === "selected" ? [] : ["preview:owner-a"]);
      assert.equal(has("confirm"), false);
      assert.equal(h.nodes().some((n) => n.text === file.name), false);
      if (phase === "review") {
        assert.equal(has("cancel"), true);
        await click(button("cancel"));
        assert.deepEqual(calls, ["preview:owner-a", "cancel:owner-a:" + id]);
      }
      if (phase === "expiry") {
        assert.equal(has("cancel"), true);
        expire!();
        await flush();
        assert.deepEqual(calls, ["preview:owner-a"]);
      }
      assert.equal(has("cancel"), false);
      assert.equal(button("preview").props.disabled, true);
    });
  }
});
