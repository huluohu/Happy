import assert from "node:assert/strict";
import test from "node:test";
import type { Spec } from "../src/api.ts";
import type { FrontendTLSState } from "../src/frontend-tls-model.ts";
import {
  assistantHTTPSProof,
  assistantServiceReviewMatches,
  assistantServiceSelectable,
  resolveAssistantService,
} from "../src/assistant-operation-model.ts";

const route: Spec = {
  name: "web-one",
  kind: "http",
  enabled: true,
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19080",
  httpHost: "owner.example.test:18080",
  httpPathPrefix: "/files",
  httpStripPrefix: true,
};
const sibling: Spec = {
  ...route,
  name: "web-two",
  httpHost: "other.example.test:18080",
  target: "127.0.0.1:19081",
};
const intent = {
  kind: "service.set-enabled",
  name: route.name,
  enabled: false,
} as const;
const stopped = { ...route, enabled: false };
const restore = { ...intent, enabled: true };

test("assist only an unscoped local owner with one exact non-overlapping loopback HTTP proxy", () => {
  assert(assistantServiceSelectable(route, [route, sibling], true));
  assert(!assistantServiceSelectable(route, [route, sibling], false));
  assert(!assistantServiceSelectable(stopped, [stopped, sibling], true));
  assert.deepEqual(resolveAssistantService(intent, [route, sibling]), {
    kind: "unavailable",
  });
  assert.deepEqual(
    resolveAssistantService(intent, [route, sibling], { owner: true }),
    {
      kind: "change",
      before: route,
      after: stopped,
      enabled: false,
    },
  );
  for (const potentialFallback of [
    { ...sibling, httpHost: undefined },
    { ...sibling, httpHost: "*.example.test:18080" },
    { ...sibling, httpHost: route.httpHost, httpPathPrefix: "/" },
    { ...sibling, httpHost: "OWNER.example.test:18080" },
    { ...sibling, listen: "0.0.0.0:18080" },
  ]) {
    assert(
      !assistantServiceSelectable(route, [route, potentialFallback], true),
    );
    assert.equal(
      resolveAssistantService(restore, [stopped, potentialFallback], {
        owner: true,
        restore: true,
      }).kind,
      "unavailable",
    );
  }
  for (const bad of [
    { ...route, httpHost: undefined },
    { ...route, listen: "192.168.0.5:18080" },
    { ...route, target: "localhost:19080" },
    { ...route, target: "127.0.0.1:66000" },
    { ...route, target: "192.168.0.5:19080" },
    { ...route, httpAction: "redirect" as const },
    { ...route, webSocket: true },
  ])
    assert(!assistantServiceSelectable(bad, [bad], true));
});

test("HTTP restoration requires the reversal path; an unrelated disabled rule cannot be enabled by chat", () => {
  assert.equal(
    resolveAssistantService(restore, [stopped, sibling], { owner: true }).kind,
    "unavailable",
  );
  assert.equal(
    resolveAssistantService(restore, [stopped, sibling], {
      owner: false,
      restore: true,
    }).kind,
    "unavailable",
  );
  assert.deepEqual(
    resolveAssistantService(restore, [stopped, sibling], {
      owner: true,
      restore: true,
    }),
    {
      kind: "change",
      before: stopped,
      after: route,
      enabled: true,
    },
  );
});

test("HTTP preview requires canonical matching rule, unchanged settings, owner identity and current version", () => {
  const preview = {
    id: "a".repeat(48),
    digest: "b".repeat(64),
    actor: "owner",
    expires: "2026-12-06T00:00:00Z",
    before: route,
    after: stopped,
    cancelled: false,
    identityVersion: 5,
    version: 23,
    httpDomainMode: "canonical",
  };
  const owner = { owner: true };
  const matches = (v: unknown) =>
    assistantServiceReviewMatches(v, intent, route, 23, 5, owner);
  assert(matches(preview));
  assert(
    matches({
      ...preview,
      after: {
        ...stopped,
        httpAction: "proxy",
        httpForwardHeaders: "strip",
        upstreamScheme: "http",
      },
    }),
  );
  for (const bad of [
    { ...preview, httpDomainMode: "legacy-retained" },
    { ...preview, httpDomainMode: undefined },
    { ...preview, version: 22 },
    { ...preview, identityVersion: 4 },
    { ...preview, after: route },
    { ...preview, after: { ...stopped, httpPathPrefix: "/different" } },
    { ...preview, after: { ...stopped, target: "127.0.0.1:19081" } },
    { ...preview, after: { ...stopped, httpHost: sibling.httpHost } },
    { ...preview, after: { ...stopped, listen: "0.0.0.0:18080" } },
  ])
    assert(!matches(bad));
  assert(!assistantServiceReviewMatches(preview, intent, route, 23, 5));
  assert(
    !assistantServiceReviewMatches(
      {
        ...preview,
        before: stopped,
        after: route,
      },
      restore,
      stopped,
      23,
      5,
      owner,
    ),
  );
});

test("HTTPS assistant scope requires an active strict listener, an enabled sibling and unique exact SNI with pinned certificates", () => {
  const secure = { ...route, frontendProtocol: "https" as const };
  const other = { ...sibling, frontendProtocol: "https" as const };
  const row = {
    listen: route.listen,
    certificate: "owner-cert",
    fingerprint: "a".repeat(64),
    revision: 20,
    status: "active",
    enabled: true,
    materialAvailable: true,
    httpHosts: [],
    redirectHosts: [],
    hosts: ["owner.example.test", "other.example.test"],
    certificates: [
      {
        certificate: "owner-cert",
        fingerprint: "a".repeat(64),
        hosts: ["owner.example.test"],
      },
      {
        certificate: "other-cert",
        fingerprint: "b".repeat(64),
        hosts: ["other.example.test"],
      },
    ],
  };
  const state: FrontendTLSState = {
    canManage: true,
    privateKeyMaxBytes: 4096,
    version: 23,
    mode: "short-term-sealed-memory",
    items: [row],
  };
  const proof = assistantHTTPSProof(state, secure, [secure, other], 23);
  assert(proof);
  assert.equal(
    assistantHTTPSProof({ ...state, version: 22 }, secure, [secure, other], 23),
    null,
  );
  assert.equal(
    assistantHTTPSProof(
      state,
      secure,
      [secure, { ...other, enabled: false }],
      23,
    ),
    null,
  );
  assert.equal(assistantHTTPSProof(state, secure, [secure, sibling], 23), null);
  assert.equal(assistantHTTPSProof(state, secure, [secure], 23), null);
  for (const unsafe of [
    { ...row, materialAvailable: false },
    { ...row, enabled: false },
    { ...row, status: "locked" },
    { ...row, httpHosts: ["owner.example.test"] },
    { ...row, redirectHosts: ["other.example.test"] },
    { ...row, hosts: ["*.example.test"] },
    {
      ...row,
      certificates: [{ ...row.certificates[0]!, hosts: ["*.example.test"] }],
    },
    {
      ...row,
      certificates: [
        ...row.certificates,
        { ...row.certificates[0]!, fingerprint: "c".repeat(64) },
      ],
    },
  ])
    assert.equal(
      assistantHTTPSProof(
        { ...state, items: [unsafe] },
        secure,
        [secure, other],
        23,
      ),
      null,
    );
  const changed = {
    ...row,
    certificates: [
      { ...row.certificates[0]!, fingerprint: "c".repeat(64) },
      row.certificates[1]!,
    ],
  };
  const newProof = assistantHTTPSProof(
    { ...state, items: [changed] },
    secure,
    [secure, other],
    23,
  );
  assert(newProof);
  assert.notEqual(newProof, proof);
});

test("the protected operator admits only fully protected HTTPS routes with supported login modes", () => {
  const secured: Spec = {
    ...route,
    frontendProtocol: "https",
    httpAuth: { version: "rebuild-v1", mode: "session" },
  };
  const tlsSibling: Spec = { ...sibling, frontendProtocol: "https" };
  assert(assistantServiceSelectable(secured, [secured, tlsSibling], true));
  const basic: Spec = {
    ...secured,
    httpAuth: { version: "rebuild-v1", mode: "basic" },
  };
  assert(assistantServiceSelectable(basic, [basic, tlsSibling], true));
  assert(!assistantServiceSelectable(secured, [secured, tlsSibling], false));
  assert.equal(
    resolveAssistantService(intent, [secured, tlsSibling], { owner: true })
      .kind,
    "change",
  );
  const disabled = { ...secured, enabled: false };
  assert.equal(
    resolveAssistantService(restore, [disabled, tlsSibling], { owner: true })
      .kind,
    "unavailable",
  );
  for (const outside of [
    { ...secured, frontendProtocol: undefined },
    {
      ...secured,
      httpAuth: {
        version: "rebuild-v1",
        mode: "session",
        excludedPaths: ["/public"],
      } as const,
    },
  ])
    assert(!assistantServiceSelectable(outside, [outside, tlsSibling], true));
});

test("a reviewed WebSocket rule must be a bounded strict TLS route", () => {
  const socket: Spec = {
    ...route,
    frontendProtocol: "https",
    webSocket: true,
    webSocketMaxSeconds: 90,
  };
  const peer: Spec = { ...sibling, frontendProtocol: "https" };
  assert(assistantServiceSelectable(socket, [socket, peer], true));
  assert.deepEqual(
    resolveAssistantService(intent, [socket, peer], { owner: true }),
    {
      kind: "change",
      before: socket,
      after: { ...socket, enabled: false },
      enabled: false,
    },
  );
  const privateSocket: Spec = {
    ...socket,
    httpAuth: { version: "rebuild-v1", mode: "session" },
  };
  assert(
    assistantServiceSelectable(privateSocket, [privateSocket, peer], true),
  );
  for (const outside of [
    { ...socket, frontendProtocol: undefined },
    { ...socket, webSocketMaxSeconds: undefined },
    { ...socket, webSocketMaxSeconds: 3601 },
    {
      ...socket,
      httpAuth: {
        version: "rebuild-v1",
        mode: "session",
        excludedPaths: ["/public"],
      } as const,
    },
  ])
    assert(!assistantServiceSelectable(outside, [outside, peer], true));
});
