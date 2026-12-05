import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set } from "./auth-static-harness.ts";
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
