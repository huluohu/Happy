import test from "node:test";
import assert from "node:assert/strict";
import type { Spec } from "../src/api.ts";
import {
  serviceDraft,
  replaceServiceDraft,
  servicePayload,
} from "../src/service-payload.ts";
test("protocol switching preserves drafts but does not submit hidden TLS/WS policy", () => {
  const draft = {
    kind: "tcp" as const,
    name: "x",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
    upstreamScheme: "https" as const,
    tlsRootPEM: "public certificate",
    tlsServerName: "test.invalid",
    webSocket: true,
    webSocketMaxSeconds: 10,
  };
  const body = JSON.parse(JSON.stringify(servicePayload(draft)));
  assert.equal(body.tlsRootPEM, undefined);
  assert.equal(body.upstreamScheme, undefined);
  assert.equal(body.webSocket, false);
  assert.equal(draft.tlsRootPEM, "public certificate");
  assert.equal(draft.webSocket, true);
});
test("HTTP TLS and websocket parameters are included exactly for server validation and approval", () => {
  const draft = {
    kind: "http" as const,
    name: "x",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
    upstreamScheme: "https" as const,
    tlsRootPEM: "public certificate",
    tlsServerName: "test.invalid",
    webSocket: true,
    webSocketMaxSeconds: 1,
  };
  const body = servicePayload(draft);
  assert.equal(body.tlsRootPEM, draft.tlsRootPEM);
  assert.equal(body.webSocketMaxSeconds, 1);
  assert.equal(body.tlsServerName, "test.invalid");
  const plain = servicePayload({ ...draft, upstreamScheme: "http" });
  assert.equal(plain.tlsRootPEM, undefined);
  assert.equal(plain.tlsServerName, undefined);
});

test("static site submits only its managed identifier and discards hidden network drafts", () => {
  const draft = {
    kind: "static" as const,
    name: "site",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
    site: "demo",
    siteDigest: "old",
    upstreamScheme: "https" as const,
    tlsRootPEM: "public certificate",
    webSocket: true,
  };
  const body = servicePayload(draft);
  assert.equal(body.target, "");
  assert.equal(body.site, "demo");
  assert.equal(body.siteDigest, undefined);
  assert.equal(body.upstreamScheme, undefined);
  assert.equal(body.webSocket, false);
  assert.equal(draft.target, "127.0.0.1:19090");
  const tcp = servicePayload({ ...draft, kind: "tcp" });
  assert.equal(tcp.site, undefined);
});

test("UDP policy is approval-bound only for UDP and hidden drafts stay unchanged", () => {
  const draft = {
    kind: "udp" as const,
    name: "udp",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
    udpIdleSeconds: 2,
    udpMaxSessions: 3,
    upstreamScheme: "https" as const,
    tlsRootPEM: "public certificate",
    site: "hidden",
  };
  const body = servicePayload(draft);
  assert.equal(body.udpIdleSeconds, 2);
  assert.equal(body.udpMaxSessions, 3);
  assert.equal(body.upstreamScheme, undefined);
  assert.equal(body.tlsRootPEM, undefined);
  assert.equal(body.site, undefined);
  const tcp = servicePayload({ ...draft, kind: "tcp" });
  assert.equal(tcp.udpIdleSeconds, undefined);
  assert.equal(tcp.udpMaxSessions, undefined);
  assert.equal(draft.udpIdleSeconds, 2);
});

test("typed plaintext route policy is detached and omitted for other protocols", () => {
  const source = {
    kind: "http" as const,
    name: "private",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: false,
    frontendProtocol: "https" as const,
    httpPlaintext: { mode: "redirect" as const, query: "drop" as const },
  };
  const body = servicePayload(source);
  body.httpPlaintext!.mode = "deny";
  assert.equal(source.httpPlaintext.mode, "redirect");
  assert.equal(
    servicePayload({ ...source, kind: "tcp" }).httpPlaintext,
    undefined,
  );
  const plain = servicePayload({ ...source, frontendProtocol: undefined });
  assert.deepEqual(plain.httpPlaintext, { mode: "redirect", query: "drop" });
  const deny = servicePayload({
    ...source,
    httpPlaintext: { mode: "deny", query: "drop" },
  });
  assert.deepEqual(deny.httpPlaintext, { mode: "deny", query: "" });
});

test("ordinary payload and replacement reject dedicated gRPC without deleting draft", () => {
  const rpc = {
    name: "rpc",
    kind: "grpc",
    listen: "127.0.0.1:23001",
    target: "127.0.0.1:23002",
    enabled: false,
    grpc: {
      version: "loopback-h2-v1",
      maxRPCSeconds: 60,
      maxConcurrentRPCs: 8,
      serverName: "localhost",
    },
  } as Spec;
  assert.throws(() => serviceDraft(rpc));
  assert.throws(() => servicePayload(rpc));
  const draft = serviceDraft();
  const before = structuredClone(draft);
  assert.throws(() => replaceServiceDraft(draft, rpc));
  assert.deepEqual(draft, before);
});
