import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush } from "./auth-static-harness.ts";
import { setExpectedSession } from "../src/api.ts";

const stamp = "1".repeat(64),
  id = "2".repeat(48),
  hash = "3".repeat(64);
for (const step of [
  "success",
  "cancel",
  "lost",
  "stale",
  "changed",
  "invalid",
]) {
  test("DSM review: " + step, async (t) => {
    setExpectedSession(stamp);
    t.after(() => setExpectedSession(""));
    const calls: string[] = [];
    const h = harness(
      async () => assert.fail("unexpected request"),
      undefined,
      {
        globals: {
          AbortSignal,
          fetch: async (path: string, init: RequestInit) => {
            const action = path.split("/").pop()!;
            calls.push(action);
            assert.equal(path, "/api/files/folders/dsm-readback/" + action);
            assert.equal(init.body, undefined);
            assert.equal(init.method, "POST");
            const head = new Headers(init.headers);
            assert.equal(head.get("X-Happy-Session"), stamp);
            assert.equal(
              head.get("X-Happy-DSM-Review"),
              action === "preview" ? null : id,
            );
            if (step === "lost" && action === "confirm") throw Error("offline");
            const body = JSON.stringify(
              action === "preview"
                ? {
                    id,
                    receipt: hash,
                    target: hash,
                    directory: hash,
                    files: step === "invalid" ? -1 : 1,
                    bytes: 111,
                    expires: new Date(Date.now() + 60000).toISOString(),
                  }
                : action === "cancel"
                  ? { cancelled: true }
                  : { checked: true, authorized: step === "changed" },
            );
            return new Response(body, {
              headers: {
                "Content-Type": "application/json",
                "Content-Length": String(body.length),
              },
            });
          },
        },
      },
    );
    const view = h.mount("DSMReadback.vue", {
      session: stamp,
      locale: "en",
      disabled: false,
    });
    t.after(() => view.app.unmount());
    h.id("dsm-preview").props.onClick();
    await flush();
    if (step !== "invalid") {
      const click = h.id(step === "cancel" ? "dsm-cancel" : "dsm-confirm").props
        .onClick;
      if (step === "stale") {
        view.props.session = "4".repeat(64);
        await flush();
      }
      click();
      click();
      await flush();
    }
    assert.deepEqual(
      calls,
      step === "invalid" || step === "stale"
        ? ["preview"]
        : ["preview", step === "cancel" ? "cancel" : "confirm"],
    );
    assert.equal(
      h.nodes().some((n) => n.props.id === "dsm-checked"),
      step === "success",
    );
    assert.equal(
      h.nodes().some((n) => n.props.id === "dsm-confirm"),
      false,
    );
  });
}
