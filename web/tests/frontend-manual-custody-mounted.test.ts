import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";

for (const scenario of [
  "install",
  "remove",
  "expiry timer",
  "expires in queue",
  "expires during read",
  "clock turns back",
  "preview already expired",
  "mismatched listener",
  "mismatched scope",
  "wrong decision",
  "new chain",
  "brief lock",
  "blocked in queue",
  "approval replaced",
  "cancel unconfirmed",
  "lost response",
  "expiry after dispatch",
] as const) {
  test("manual TLS custody: " + scenario, async (t) => {
    let wall = Date.UTC(2032, 0, 1),
      mono = 0,
      renewed = false,
      wait = false,
      changed = 0;
    let wake: (() => void) | undefined;
    const expire = () => {
      wall += 120000;
      mono += 120000;
    };
    const calls: { action: string; review?: string }[] = [];
    const remove = scenario === "remove";
    const item = {
      listen: "127.0.0.1:8443",
      certificate: "manual",
      fingerprint: "a".repeat(64),
      hosts: ["site.test"],
      revision: 7,
      manualEligible: true,
      manualRetained: remove,
      status: "active",
    };
    const h = harness(
      async (route, body) => {
        assert.equal(route, "http/tls/manual-custody");
        calls.push({ action: body.action, review: body.review });
        if (body.action.startsWith("preview")) {
          assert.equal(body.keyPEM, undefined);
          return {
            review: {
              token: (renewed ? "2" : "1").repeat(48),
              listen:
                !renewed && scenario === "mismatched listener"
                  ? "127.0.0.1:8444"
                  : item.listen,
              leaf: "b".repeat(64),
              hosts:
                !renewed && scenario === "mismatched scope"
                  ? ["other.test"]
                  : item.hosts,
              remove:
                !renewed && scenario === "wrong decision" ? !remove : remove,
              expires: new Date(
                wall +
                  (!renewed && scenario === "preview already expired"
                    ? 0
                    : 120000),
              ).toISOString(),
            },
          };
        }
        if (!renewed && scenario === "approval replaced")
          throw new APIError("approval_binding");
        if (
          !renewed &&
          (scenario === "cancel unconfirmed" || scenario === "lost response")
        )
          throw Error("no reply");
        assert.equal(body.confirm, true);
        assert.equal(body.keyPEM, remove ? undefined : "ABC");
        if (scenario === "expiry after dispatch") expire();
        return {};
      },
      async (action, current) => {
        if (wait && scenario === "expires in queue") expire();
        if (wait && scenario === "blocked in queue")
          mounted.props.blocked = true;
        return current?.() === false ? undefined : action();
      },
      {
        globals: {
          isSecureContext: true,
          setTimeout(cb: () => void, ms: number) {
            if (ms === 120000) wake = cb;
            return 1;
          },
          clearTimeout() {
            wake = undefined;
          },
          TextDecoder,
          Date: class extends Date {
            static now() {
              return wall;
            }
          },
          performance: { now: () => mono },
        },
        api: { APIError },
      },
    );
    const mounted = h.mount("FrontendManualCustody.vue", {
      item: { ...item },
      version: 7,
      active: true,
      blocked: false,
      locale: "en",
      onChanged: () => changed++,
    });
    t.after(() => mounted.app.unmount());
    const has = (id: string) =>
      h.nodes().some((n) => n.props.id === "frontend-manual-" + id);
    const preview = () => click(h.id("frontend-manual-preview"));
    const attach = () => {
      const bytes = new Uint8Array([65, 66, 67]);
      Object.assign(h.id("frontend-manual-key"), {
        files: [
          {
            size: 3,
            arrayBuffer: async () => {
              if (!renewed && scenario === "expires during read") expire();
              return bytes.buffer;
            },
          },
        ],
      });
      return bytes;
    };
    const submit = async (form: ReturnType<typeof h.id>) => {
      await form.props.onSubmit({ preventDefault() {} });
      await flush();
    };
    await preview();
    if (
      ![
        "wrong decision",
        "mismatched listener",
        "mismatched scope",
        "preview already expired",
      ].includes(scenario)
    ) {
      const old = h.id("frontend-manual-review");
      const bytes = remove ? undefined : attach();
      if (scenario === "expiry timer") {
        assert.ok(wake);
        expire();
        wake();
        await flush();
        assert.ok(!has("review"));
        assert.ok(h.id("frontend-manual-error").text?.includes("expired"));
      }
      if (scenario === "clock turns back") {
        mono += 120000;
        wall -= 5000;
      }
      if (scenario === "brief lock") {
        mounted.props.blocked = true;
        await flush();
        mounted.props.blocked = false;
        await flush();
      }
      if (scenario === "new chain") {
        mounted.props.item = { ...item, fingerprint: "c".repeat(64) };
        await flush();
      }
      wait = true;
      if (scenario === "cancel unconfirmed") {
        const cancel = h
          .nodes()
          .find((n) => n.type === "button" && n.text === "Cancel");
        assert.ok(cancel);
        await click(cancel);
      } else await submit(old);
      wait = false;
      mounted.props.blocked = false;
      await flush();
      if (["install", "remove", "expiry after dispatch"].includes(scenario)) {
        assert.equal(changed, 1);
        assert.deepEqual(
          calls.map((c) => c.action),
          remove ? ["preview-remove", "remove"] : ["preview", "install"],
        );
        assert.equal(calls[1].review, "1".repeat(48));
        if (bytes) assert.deepEqual([...bytes], [0, 0, 0]);
        assert.ok(!has("review"));
        return;
      }
      if (
        ["approval replaced", "cancel unconfirmed", "lost response"].includes(
          scenario,
        )
      ) {
        assert.ok(has("error"));
        assert.equal(
          calls[1].action,
          scenario === "cancel unconfirmed" ? "cancel" : "install",
        );
      } else assert.equal(calls.length, 1);
      assert.equal(changed, 0);
      assert.ok(!has("review"));
      renewed = true;
      await preview();
      attach();
      const before = calls.length;
      await submit(old);
      assert.equal(calls.length, before);
      await submit(h.id("frontend-manual-review"));
      assert.equal(calls.at(-1)?.review, "2".repeat(48));
      assert.equal(changed, 1);
    } else {
      assert.ok(!has("review"));
      assert.ok(has("error"));
      assert.equal(calls.length, 1);
    }
  });
}
