import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import type { FrontendPairRenewal } from "../src/frontend-tls-model.ts";

test("output-folder review cannot survive a management hold or dispatch from its queue", async (t) => {
  const pair: FrontendPairRenewal = {
    binding: "a".repeat(64),
    revision: 3,
    activeLeafSHA256: "b".repeat(64),
    listen: "127.0.0.1:18443",
    hosts: ["owned.test", "edge.owned.test"],
    enabled: false,
    phase: "paused",
    mappingEditable: true,
  };
  const calls: Record<string, unknown>[] = [];
  let queued: (() => void) | undefined;
  let hold = true;
  const h = harness(
    async (path, body) => {
      assert.equal(path, "http/tls/compose-pair-mapping");
      calls.push(body);
      if (body.action === "preview") {
        return {
          renewal: pair,
          review: {
            token: String(calls.length),
            directory: "/data/paired-certificate-exports/consumer",
            remove: false,
            leafSHA256: pair.activeLeafSHA256,
          },
        };
      }
      assert.equal(body.action, "install");
      return { renewal: { ...pair, revision: 4 } };
    },
    async (action, current) => {
      if (hold)
        await new Promise<void>((resolve) => {
          queued = resolve;
        });
      return current?.() === false ? undefined : action();
    },
  );
  let changes = 0;
  const view = h.mount("ComposePairMapping.vue", {
    pair,
    active: true,
    blocked: false,
    locale: "en",
    onChanged: () => changes++,
  });
  t.after(() => view.app.unmount());
  const id = (value: string) => h.nodes().find((n) => n.props.id === value);
  const form = () => h.nodes().find((n) => n.type === "form");
  const submit = async () => {
    form()!.props.onSubmit({ preventDefault() {} });
    await flush();
  };

  await set(id("compose-mapping-name")!, "consumer");
  await submit();
  assert.ok(queued, "preview should be queued at the authentication boundary");
  view.props.blocked = true;
  await flush();
  queued();
  await flush();
  assert.equal(calls.length, 0, "queued request dispatched after the hold");

  hold = false;
  view.props.blocked = false;
  await flush();
  await set(id("compose-mapping-name")!, "consumer");
  await submit();
  assert.ok(id("compose-mapping-review"), "fresh review did not appear");
  hold = true;
  queued = undefined;
  const pendingInstall = click(id("compose-mapping-install")!);
  await flush();
  assert.ok(queued, "installation should be waiting at the same boundary");
  view.props.blocked = true;
  await flush();
  queued!();
  await pendingInstall;
  assert.equal(calls.length, 1, "queued install reached the network");
  hold = false;
  view.props.blocked = false;
  await flush();
  assert.equal(
    id("compose-mapping-install"),
    undefined,
    "old approval survived",
  );
  assert.equal(changes, 0);

  await set(id("compose-mapping-name")!, "consumer");
  await submit();
  await click(id("compose-mapping-install")!);
  assert.equal(changes, 1);
  assert.deepEqual(
    calls.map(({ action, revision, binding, name, review, confirm }) => ({
      action,
      revision,
      binding,
      name,
      review,
      confirm,
    })),
    [
      {
        action: "preview",
        revision: 3,
        binding: pair.binding,
        name: "consumer",
        review: undefined,
        confirm: undefined,
      },
      {
        action: "preview",
        revision: 3,
        binding: pair.binding,
        name: "consumer",
        review: undefined,
        confirm: undefined,
      },
      {
        action: "install",
        revision: 3,
        binding: pair.binding,
        name: undefined,
        review: "2",
        confirm: true,
      },
    ],
  );
});
