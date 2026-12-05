/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled DDNS component with controlled HTTP calls, no provider execution. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click } from "./auth-static-harness.ts";
const cf = {
  kind: "ddns",
  name: "cf-a",
  enabled: true,
  listen: "",
  target: "",
  cloudflareDNS: {
    provider: "cloudflare-v1",
    credentialRef: "dns-primary",
    zoneId: "a".repeat(32),
    recordId: "b".repeat(32),
    recordName: "home.example.com",
    recordType: "A",
    content: "203.0.113.9",
  },
};
test("actual DDNS view does not expose legacy fixture action controls for a Cloudflare configuration", async (t) => {
  const calls: any[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    throw Error("no provider request expected");
  });
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state: {
      version: 4,
      identityVersion: 2,
      services: [cf],
      jobs: [],
      writeBlocked: false,
      canWrite: true,
    },
  });
  t.after(() => m.app.unmount());
  await flush();
  const row = h
    .nodes()
    .find(
      (n) =>
        n.props.class === "service-row" &&
        n.children.some((c) => c.children.some((x) => x.text === "cf-a")),
    );
  assert.equal(
    row?.children.some((c) => c.props.class === "actions"),
    false,
  );
  assert.ok(h.nodes().some((n) => n.text?.includes("Cloudflare")));
  assert.equal(calls.length, 0);
});
test("legacy fixture controls remain available and issue only fixture preview", async (t) => {
  const calls: any[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    throw Error("controlled refusal");
  });
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state: {
      version: 4,
      identityVersion: 2,
      services: [
        {
          kind: "ddns",
          name: "fixture",
          enabled: true,
          listen: "",
          target: "",
          ddns: {
            provider: "fixture-v1",
            endpoint: "127.0.0.1:16674",
            domain: "example.com",
            ipv4: "203.0.113.1",
            ipv6: "",
            ttl: 300,
          },
        },
      ],
      jobs: [],
      writeBlocked: false,
      canWrite: true,
    },
  });
  t.after(() => m.app.unmount());
  await flush();
  const button = h
    .nodes()
    .find(
      (n) => n.type === "button" && n.text === "Preview one simulated update",
    );
  assert.ok(button);
  await click(button);
  assert.equal(calls[0].path, "ddns/fixture-preview");
  assert.equal(calls[0].body.name, "fixture");
});
test("cached old fixture review cannot execute after its current name becomes typed Cloudflare", async (t) => {
  const calls: any[] = [];
  const fixture = {
    kind: "ddns",
    name: cf.name,
    enabled: true,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: "127.0.0.1:16674",
      domain: "example.com",
      ipv4: "203.0.113.1",
      ipv6: "",
      ttl: 300,
    },
  };
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    if (path === "ddns/fixture-preview")
      return {
        id: "a".repeat(48),
        actor: "owner",
        digest: "b".repeat(64),
        version: 4,
        identityVersion: 2,
        operation: "ddns.fixture_sync",
        before: fixture,
        after: fixture,
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      };
    throw Error("no execute permitted");
  });
  const state = {
    version: 4,
    identityVersion: 2,
    services: [fixture],
    jobs: [],
    writeBlocked: false,
    canWrite: true,
  };
  const m = h.mount("DDNSView.vue", {
    locale: "en",
    blocked: false,
    state,
    currentState: () => m.props.state,
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(
    h
      .nodes()
      .find(
        (n) => n.type === "button" && n.text === "Preview one simulated update",
      )!,
  );
  await flush();
  const review = h.id("ddns-review");
  const execute = h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props.class === "primary" &&
        review.contains(n),
    );
  assert.ok(execute);
  m.props.state = { ...state, services: [cf] };
  await click(execute);
  await flush();
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
});
