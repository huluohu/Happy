import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  terminalManagementRequest,
  setExpectedSession,
  type TerminalAPIContext,
} from "../src/api.ts";
import {
  decodeTerminalStatus,
  decodeTerminalReview,
} from "../src/terminal-model.ts";
const f = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
) as {
  qualification: string;
  observedAt: number;
  stateBefore: {
    sessionStamp: string;
    ownerStamp: string;
    identityVersion: number;
    version: number;
  };
  stateAfter: { schema: number; terminal?: unknown };
  review: unknown;
  receipt: unknown;
  stopReview: unknown;
  stopReceipt: unknown;
  statusBefore: unknown;
  statusAfter: unknown;
  statusStopped: unknown;
};
test("original controllingTTY CLI account trusted HTTPS terminal DTOs cross exact stamped canonical transport", async (t) => {
  t.mock.method(Date, "now", () => f.observedAt);
  assert.match(f.qualification, /No seed/);
  assert.equal(f.stateAfter.schema, 31);
  assert.equal(Object.hasOwn(f.stateAfter, "terminal"), false);
  const context: TerminalAPIContext = {
    sessionStamp: f.stateBefore.sessionStamp,
    ownerStamp: f.stateBefore.ownerStamp,
    identityVersion: f.stateBefore.identityVersion,
    configVersion: f.stateBefore.version,
  };
  const before = decodeTerminalStatus(f.statusBefore),
    review = decodeTerminalReview(f.review),
    stop = decodeTerminalReview(f.stopReview);
  assert.equal(before.profiles[0]?.name, "upper");
  assert.equal(review.operation, "terminal.start");
  assert.equal(stop.operation, "terminal.stop");
  assert.equal(stop.sessionId, review.sessionId);
  assert.deepEqual(stop.profile, review.profile);
  assert.equal(
    decodeTerminalStatus(f.statusStopped).sessions[0]?.phase,
    "closed",
  );
  const old = globalThis.fetch;
  setExpectedSession(context.sessionStamp);
  const replies = [
    f.statusBefore,
    f.review,
    f.receipt,
    f.stopReview,
    f.stopReceipt,
  ];
  let count = 0;
  globalThis.fetch = async (_url, init) => {
    assert.equal(init?.method, "POST");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Owner"],
      context.ownerStamp,
    );
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      context.sessionStamp,
    );
    return new Response(JSON.stringify(replies[count++]), {
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    assert.deepEqual(
      decodeTerminalStatus(
        await terminalManagementRequest("terminal/status", {}, context),
      ),
      before,
    );
    assert.deepEqual(
      decodeTerminalReview(
        await terminalManagementRequest(
          "terminal/preview",
          {
            operation: "terminal.start",
            profile: review.profile.name,
            sessionId: "",
            version: review.version,
            rows: review.rows,
            cols: review.cols,
          },
          context,
        ),
      ),
      review,
    );
    assert.deepEqual(
      await terminalManagementRequest(
        "terminal/receipt",
        { planId: review.id, digest: review.digest },
        context,
      ),
      f.receipt,
    );
    assert.deepEqual(
      decodeTerminalReview(
        await terminalManagementRequest(
          "terminal/preview",
          {
            operation: "terminal.stop",
            profile: "",
            sessionId: stop.sessionId,
            version: stop.version,
            rows: 0,
            cols: 0,
          },
          context,
        ),
      ),
      stop,
    );
    assert.deepEqual(
      await terminalManagementRequest(
        "terminal/receipt",
        { planId: stop.id, digest: stop.digest },
        context,
      ),
      f.stopReceipt,
    );
    assert.equal(count, 5);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
