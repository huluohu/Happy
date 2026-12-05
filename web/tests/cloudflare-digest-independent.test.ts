import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { CloudflareController } from "../src/cloudflare-operation-controller.ts";
const f = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const c = {
  session: "a".repeat(64),
  owner: "b".repeat(64),
  identityVersion: f.review.identityVersion,
  configVersion: f.review.version,
};
const spec = f.state.services.find(
  (s: { name: string }) => s.name === f.review.service,
);
for (const first of [true, false])
  test(`independent configDigest must bind ${first ? "first receipt" : "running-to-terminal receipt"}`, async () => {
    const running = { ...f.receipt, status: "running" };
    delete running.code;
    const forged = {
      ...f.receipt,
      cloudflareDNS: {
        ...f.receipt.cloudflareDNS,
        configDigest: "0".repeat(64),
      },
    };
    const ctl = new CloudflareController(
      () => c,
      () => true,
      async (action, _body, _ctx, _signal, dispatch) => {
        if (action === "preview") return f.review;
        if (action === "execute") {
          dispatch?.();
          return { job: first ? forged : running };
        }
        if (action === "receipt") return { job: forged };
        throw Error("unexpected");
      },
      () => {},
      () => Date.parse(f.review.observedAt),
    );
    await ctl.prepare(spec, true);
    await ctl.execute();
    if (!first) await ctl.recover();
    assert.notEqual(
      ctl.flow?.job?.status,
      "succeeded",
      "same tuple cannot authenticate changed configDigest under unchanged intent digest",
    );
    assert.notEqual(ctl.flow?.job?.cloudflareDNS.configDigest, "0".repeat(64));
  });
