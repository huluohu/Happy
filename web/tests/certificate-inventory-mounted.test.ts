import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set, click } from "./auth-static-harness.ts";
import { localeKeys, messages } from "../src/locales.ts";

test("certificate inventory narrows existing rows by alias or fingerprint and configured state", async (t) => {
  const services = [
    {
      name: "old-edge",
      kind: "certificate",
      enabled: false,
      certificateSHA256: "ab".repeat(32),
      listen: "",
      target: "",
    },
    {
      name: "edge",
      kind: "certificate",
      enabled: true,
      certificateSHA256: "cd".repeat(32),
      listen: "",
      target: "",
    },
    { name: "proxy", kind: "http", enabled: true, listen: "", target: "" },
  ];
  const paths: string[] = [];
  const h = harness(async (path) => {
    paths.push(path);
    throw Error("unexpected network");
  });
  const view = h.mount("CertificateView.vue", {
    state: {
      services,
      snapshots: [],
      version: 2,
      identityVersion: 1,
      sessionStamp: "first",
      ownerStamp: "owner",
    },
    locale: "en",
    active: true,
    blocked: false,
  });
  t.after(() => view.app.unmount());
  await flush();
  const rows = () =>
    h.id("certificate-inventory").children.flatMap(function walk(n): string[] {
      return n.type === "tr" && n.children[0]?.type === "td"
        ? [n.children[0].text ?? ""]
        : n.children.flatMap(walk);
    });
  assert.deepEqual(rows(), ["old-edge", "edge"]);
  const query = h.id("certificate-inventory-search"),
    status = h.id("certificate-inventory-configured");
  await set(query, "ABAB");
  assert.deepEqual(rows(), ["old-edge"]);
  await set(status, "enabled");
  assert.deepEqual(rows(), []);
  assert.ok(h.nodes().some((n) => n.text === messages.en.layoutNoResults));
  await set(query, "EDGE");
  assert.deepEqual(rows(), ["edge"]);
  for (const locale of localeKeys) {
    view.props.locale = locale;
    await flush();
    assert.equal(status.props.id, "certificate-inventory-configured");
    assert.deepEqual(rows(), ["edge"]);
  }
  assert.deepEqual(paths, []);
  view.props.state = { ...view.props.state, sessionStamp: "second" };
  await flush();
  assert.deepEqual(rows(), ["old-edge", "edge"]);
});

test("switching certificate aliases cannot reuse a historical restore selection from the old alias", async (t) => {
  const cert = (name: string, character: string) => ({
    name, kind: "certificate", enabled: true,
    certificateSHA256: character.repeat(64), certificatePEM: "owned fixture",
  });
  const a = cert("owned-a", "a"), b = cert("owned-b", "b");
  const calls: [string, unknown][] = [];
  const h = harness(async (path, body) => {
    calls.push([path, JSON.parse(JSON.stringify(body))]);
    throw Error("owned fixture only records the review request");
  });
  const view = h.mount("CertificateView.vue", {
    state: { services: [a, b], snapshots: [{ version: 3, services: [a, b] }],
      version: 4, identityVersion: 1, sessionStamp: "same", ownerStamp: "owner",
      canWrite: true, writeBlocked: false, jobs: [] },
    locale: "en", active: true, blocked: false,
  });
  t.after(() => view.app.unmount());
  await flush();
  const alias = h.id("certificate-selection"), revision = h.id("certificate-revision");
  const preview = () => {
    const button = revision.parent?.parent?.children.find((n) => n.type === "button");
    assert.ok(button);
    return button;
  };
  await set(alias, a.name);
  await set(revision, "3");
  assert.equal(preview().props.disabled, false, "explicit A revision was selected");
  await set(alias, b.name);
  assert.equal(preview().props.disabled, true, "B must not inherit A's shared global revision");
  await preview().props.onClick();
  await flush();
  assert.deepEqual(calls, []);
  await set(revision, "3");
  await click(preview());
  assert.deepEqual(calls, [["certificates/restore-preview", { name: b.name, version: 3 }]]);
});
