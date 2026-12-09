import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { receiverCopy } from "../src/managed-tls-receiver-copy.ts";

for (const change of ["hold", "renewal revision"] as const) {
  test(`certificate sender replaces only the freshly reviewed receiver after ${change}`, async (t) => {
    const writes: Record<string, unknown>[] = [];
    let reads = 0;
    let pauseNext = false;
    let release: (() => void) | undefined;
    let paired = 0;
    const h = harness(
      async (path, body) => {
        assert.equal(path, "http/tls/managed-sender");
        if (!body) return { phase: "replace", revision: ++reads };
        writes.push(body);
        if (body.action === "preview") {
          return {
            status: {
              phase: "review",
              revision: reads,
              endpoint: `https://receiver-${reads}.test:18443`,
            },
            review: `receiver-review-${reads}`,
          };
        }
        assert.equal(body.action, "pair");
        return { status: { phase: "paired", revision: reads + 1 } };
      },
      async (action, current) => {
        if (pauseNext) {
          pauseNext = false;
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        }
        return current?.() === false ? undefined : action();
      },
      { imports: { "./managed-tls-receiver-copy": { receiverCopy } } },
    );
    const view = h.mount("ManagedTLSSender.vue", {
      locale: "en",
      active: true,
      blocked: false,
      decisionRevision: 8,
      onPaired: () => paired++,
    });
    t.after(() => view.app.unmount());
    const id = (value: string) => h.nodes().find((n) => n.props.id === value);
    const review = async (invitation: string) => {
      await set(id("tls-sender-invitation")!, invitation);
      h.nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      assert.ok(id("tls-sender-review"));
    };
    await flush();
    await review("first-owned-receiver-invitation");
    pauseNext = true;
    const waiting = click(id("tls-sender-pair")!);
    await flush();
    assert.ok(release, "confirmation is queued");
    if (change === "hold") view.props.blocked = true;
    else view.props.decisionRevision = 9;
    await flush();
    release();
    await waiting;
    assert.deepEqual(
      writes.map((body) => body.action),
      ["preview"],
      "original receiver pairing crossed the authority boundary",
    );
    assert.equal(paired, 0);

    if (change === "hold") view.props.blocked = false;
    await flush();
    assert.equal(id("tls-sender-review"), undefined);
    assert.equal(reads, 2, "new decision did not refresh sender status");
    await review("replacement-owned-receiver-invitation");
    await click(id("tls-sender-pair")!);
    assert.deepEqual(
      writes.map(({ action, revision, invitation, review, confirm }) => [
        action,
        revision,
        invitation,
        review,
        confirm,
      ]),
      [
        ["preview", 1, "first-owned-receiver-invitation", undefined, undefined],
        [
          "preview",
          2,
          "replacement-owned-receiver-invitation",
          undefined,
          undefined,
        ],
        ["pair", 2, undefined, "receiver-review-2", true],
      ],
    );
    assert.equal(paired, 1);
  });
}
