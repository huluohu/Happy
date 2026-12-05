import test from "node:test";
import assert from "node:assert/strict";
import { flush, harness, type N } from "./auth-static-harness.ts";

const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
const tcp = {
  name: "synthetic-forward",
  listen: "127.0.0.1:18080",
  target: "[::1]:18081",
  enabled: true,
};
const udp = {
  ...tcp,
  kind: "udp",
  listen: "127.0.0.1:18180",
  target: "127.0.0.1:18181",
  enabled: false,
};

for (const [name, before, after] of [
  ["legacy TCP", tcp, { ...tcp, kind: "tcp", target: "[::1]:18082" }],
  ["new UDP", null, udp],
  ["HTTP excluded", null, { ...udp, kind: "http" }],
] as const) {
  test(`forwarding approval shows exact configured endpoints: ${name}`, async (t) => {
    const h = harness(async () => {
      assert.fail("displaying an existing plan must not call any API");
    });
    const v = h.mount("ConfigurationReview.vue", {
      locale: "en",
      busy: false,
      uncertain: false,
      plan: {
        id: "fixture",
        operation: "upsert",
        version: 4,
        expires: "2030-01-01T00:00:00Z",
        before,
        after,
      },
    });
    t.after(() => v.app.unmount());
    await flush();
    if (name === "HTTP excluded") {
      assert.ok(
        !h.nodes().some((n) => n.props.id === "review-forwarding-after"),
      );
      return;
    }
    const prior = text(h.id("review-forwarding-before"));
    const planned = text(h.id("review-forwarding-after"));
    if (name === "legacy TCP") {
      assert.match(
        prior,
        /TCP.*127\.0\.0\.1:18080.*\[::1\]:18081.*Configured enabled/,
      );
      assert.match(
        planned,
        /TCP.*127\.0\.0\.1:18080.*\[::1\]:18082.*Configured enabled/,
      );
    } else {
      assert.equal(prior.trim(), "None");
      assert.match(
        planned,
        /UDP.*127\.0\.0\.1:18180.*127\.0\.0\.1:18181.*Configured disabled/,
      );
    }
  });
}
