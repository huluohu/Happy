import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";

test("switching native TLS listeners reads each listener's saved certificate into its own draft", async (t) => {
  const names = ["public-one", "public-two", "spare"];
  const listeners = ["127.0.0.1:18080", "127.0.0.1:18081"];
  const version = 7;
  const items = listeners.map((listen, index) => ({
    listen,
    certificate: names[index],
    fingerprint: String(index + 1).repeat(64),
    hosts: ["business.test"],
    certificates: [
      {
        certificate: names[index],
        fingerprint: String(index + 1).repeat(64),
        hosts: ["business.test"],
      },
    ],
    materialAvailable: true,
    enabled: true,
    status: "active",
    revision: version,
  }));
  const reads: string[] = [];
  const h = harness(async (route, body) => {
    reads.push(route);
    assert.equal(route, "http/tls");
    assert.equal(body, undefined);
    return {
      mode: "short-term-sealed-memory",
      version,
      canManage: true,
      privateKeyMaxBytes: 4096,
      items,
    };
  });
  const props = {
    active: true,
    locale: "en",
    blocked: false,
    recovery: null,
    state: {
      version,
      identityVersion: 1,
      ownerStamp: "owner",
      sessionStamp: "session",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [
        ...listeners.map((listen, index) => ({
          kind: "http",
          name: "web" + index,
          listen,
          httpHost: "business.test:" + listen.split(":")[1],
          enabled: true,
        })),
        ...names.map((name, index) => ({
          kind: "certificate",
          name,
          certificateSHA256: String(index + 1).repeat(64),
          enabled: true,
        })),
      ],
    },
  };
  const mounted = h.mount("FrontendTLSView.vue", props);
  t.after(() => mounted.app.unmount());
  await flush();
  const listen = () => h.id("frontend-tls-listen");
  const certificate = () => h.id("frontend-tls-certificate");
  assert.equal(listen().value, listeners[0]);
  assert.equal(certificate().value, names[0]);
  await set(certificate(), names[2]);
  await click(h.id("frontend-tls-refresh"));
  assert.equal(
    certificate().value,
    names[2],
    "same-listener read keeps an unsaved choice",
  );
  await set(listen(), listeners[1]);
  assert.equal(certificate().value, names[1]);
  await set(listen(), listeners[0]);
  assert.equal(certificate().value, names[0]);
  assert.deepEqual(reads, ["http/tls", "http/tls"]);
});

test("a newer read after reopening HTTPS shows the newly saved binding without overwriting an edited choice", async (t) => {
  const listen = "127.0.0.1:18080";
  const readVersions: number[] = [];
  let version = 7;
  let savedCertificate = "first";
  const h = harness(async (route, body) => {
    assert.equal(route, "http/tls");
    assert.equal(body, undefined);
    readVersions.push(version);
    return {
      mode: "short-term-sealed-memory",
      version,
      canManage: true,
      privateKeyMaxBytes: 4096,
      items: [
        {
          listen,
          certificate: savedCertificate,
          fingerprint: (savedCertificate === "first" ? "1" : "2").repeat(64),
          hosts: ["business.test"],
          materialAvailable: version === 7,
          enabled: true,
          status: version === 7 ? "active" : "locked",
          revision: version,
        },
      ],
    };
  });
  const mounted = h.mount("FrontendTLSView.vue", {
    active: true,
    locale: "en",
    blocked: false,
    recovery: null,
    state: {
      version,
      identityVersion: 1,
      ownerStamp: "owner",
      sessionStamp: "session",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [
        {
          kind: "http",
          name: "local-site",
          listen,
          httpHost: "business.test:18080",
          enabled: true,
        },
        ...["first", "second", "spare"].map((name, index) => ({
          kind: "certificate",
          name,
          certificateSHA256: String(index + 1).repeat(64),
          enabled: true,
        })),
      ],
    },
  });
  t.after(() => mounted.app.unmount());
  await flush();
  const selection = () => h.id("frontend-tls-certificate");
  assert.equal(selection().value, "first");
  async function reopen(alias: string) {
    mounted.props.active = false;
    await flush();
    savedCertificate = alias;
    mounted.props.state.version = ++version;
    await flush();
    mounted.props.active = true;
    await flush();
  }
  await reopen("second");
  assert.equal(selection().value, "second");
  await set(selection(), "spare");
  await reopen("first");
  assert.equal(selection().value, "spare");
  assert.deepEqual(readVersions, [7, 8, 9]);
});
