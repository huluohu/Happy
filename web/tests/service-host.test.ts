import test from "node:test";
import assert from "node:assert/strict";
import { httpHostValid, diagnosticMessage } from "../src/service-http-model.ts";
import {
  servicePayload,
  serviceDraft,
  replaceServiceDraft,
} from "../src/service-payload.ts";
import { networkDraft, networkValid } from "../src/service-network-model.ts";
test("business Host validation uses exact canonical domain and listener port", () => {
  for (const host of [
    "",
    "photos.example.test:18080",
    "xn--fiqs8s.example:18080",
    "photos.local:18080",
    "Photos.test:18080",
    "a.test.:18080",
    "照片.test:18080",
  ])
    assert.equal(httpHostValid(host, "127.0.0.1:18080"), true, host);
  for (const host of [
    "photos.test",
    "photos.test:80",
    "photos.test:018080",
    "127.0.0.1:18080",
    "photos.localhost:18080",
    "*.test:18080",
    "a..test:18080",
    "http://photos.test:18080",
    "user@a.test:18080",
    "a.test:18080\r\nX-Real-IP: x",
  ])
    assert.equal(httpHostValid(host, "127.0.0.1:18080"), false, host);
  assert.equal(diagnosticMessage("host_not_matched"), "proxyHostRejected");
});
test("Host approval omits conflicting detached literal draft and hidden protocol fields", () => {
  const draft = {
    kind: "http" as const,
    name: "web",
    listen: "10.77.0.2:18080",
    target: "10.77.0.3:80",
    enabled: false,
    httpHost: "photos.test:18080",
    httpPreserveHost: true,
    httpForwardHeaders: "socket-v1" as const,
  };
  const n = networkDraft();
  n.enabled = true;
  n.sources = "10.77.0.4/32";
  n.target = "10.77.0.3/32";
  n.authority = "old-invalid-draft";
  assert.equal(
    networkValid(n, "http", draft.listen, draft.target, draft.httpHost),
    true,
  );
  const body = servicePayload(draft, n);
  assert.equal(body.network?.httpAuthority, undefined);
  assert.equal(n.authority, "old-invalid-draft");
  assert.equal(body.httpHost, draft.httpHost);
  assert.equal(body.httpPreserveHost, true);
  assert.equal(body.httpForwardHeaders, "socket-v1");
  const tcp = servicePayload({ ...draft, kind: "tcp" }, n);
  assert.equal(tcp.httpHost, undefined);
  assert.equal(tcp.httpPreserveHost, undefined);
  assert.equal(tcp.httpForwardHeaders, undefined);
  assert.equal(
    servicePayload({ ...draft, httpForwardHeaders: undefined })
      .httpForwardHeaders,
    "strip",
  );
});

test("loading another legacy service clears omitted authority/path fields without replacing reactive identity", () => {
  const source = {
    kind: "http" as const,
    name: "domain",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
    httpHost: "photos.test:18080",
    httpPreserveHost: true,
    httpForwardHeaders: "socket-v1" as const,
    httpPathPrefix: "/app",
    httpStripPrefix: true,
    siteDigest: "previous",
  };
  const draft = serviceDraft(source),
    identity = draft;
  const legacy = {
    kind: "http" as const,
    name: "legacy",
    listen: "127.0.0.1:18088",
    target: "127.0.0.1:19090",
    enabled: false,
  };
  replaceServiceDraft(draft, legacy);
  assert.equal(draft, identity);
  assert.equal(draft.name, "legacy");
  assert.equal(draft.httpHost, "");
  assert.equal(draft.httpPreserveHost, false);
  assert.equal(draft.httpForwardHeaders, "strip");
  assert.equal(draft.httpPathPrefix, "");
  assert.equal(draft.httpStripPrefix, false);
  assert.equal(draft.siteDigest, undefined);
  assert.equal(source.httpHost, "photos.test:18080");
  const body = servicePayload(draft);
  assert.equal(body.httpHost, "");
  assert.equal(body.httpStripPrefix, false);
});

test("copy as new keeps the full HTTP draft but requires a new stopped identity and approval", () => {
  const source = {
    name: "original",
    kind: "http" as const,
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
    httpHost: "a.example.test:18080",
    httpPathPrefix: "/app",
    httpStripPrefix: true,
    upstreamScheme: "https" as const,
    tlsRootPEM: "public fixture",
    tlsServerName: "fixture.test",
    webSocket: true,
    webSocketMaxSeconds: 30,
  };
  const copy = serviceDraft(source, "copy");
  assert.equal(copy.name, "");
  assert.equal(copy.enabled, false);
  assert.equal(copy.httpHost, source.httpHost);
  assert.equal(copy.tlsRootPEM, source.tlsRootPEM);
  assert.equal(copy.httpStripPrefix, true);
  copy.target = "127.0.0.1:19091";
  assert.equal(source.target, "127.0.0.1:19090");
  assert.equal(source.enabled, true);
  const fresh = serviceDraft();
  assert.equal(fresh.httpHost, "");
  assert.equal(fresh.kind, "tcp");
});
