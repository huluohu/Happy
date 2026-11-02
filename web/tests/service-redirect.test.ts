import test from "node:test";
import assert from "node:assert/strict";
import {
  serviceDraft,
  replaceServiceDraft,
  servicePayload,
} from "../src/service-payload.ts";
import { diagnosticMessage } from "../src/service-http-model.ts";

test("redirect approval drops hidden proxy fields without destroying its editable draft", () => {
  const draft = serviceDraft({
    kind: "http",
    name: "redirect",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: false,
    httpAction: "redirect",
    httpRedirectURL: "https://127.0.0.1:19090/fixed",
    httpRedirectStatus: 307,
    httpRedirectQuery: "drop",
    httpPathPrefix: "/app",
    httpStripPrefix: true,
    httpPreserveHost: true,
    httpForwardHeaders: "socket-v1",
    upstreamScheme: "https",
    tlsRootPEM: "public fixture",
    webSocket: true,
    webSocketMaxSeconds: 30,
  });
  const payload = servicePayload(draft);
  assert.equal(payload.httpAction, "redirect");
  assert.equal(payload.httpRedirectStatus, 307);
  assert.equal(payload.httpStripPrefix, false);
  assert.equal(payload.httpPreserveHost, false);
  assert.equal(payload.httpForwardHeaders, "strip");
  assert.equal(payload.upstreamScheme, undefined);
  assert.equal(payload.tlsRootPEM, undefined);
  assert.equal(payload.webSocket, false);
  assert.equal(payload.webSocketMaxSeconds, 0);
  assert.equal(draft.tlsRootPEM, "public fixture");
  assert.equal(draft.webSocket, true);
  const proxy = servicePayload({ ...draft, httpAction: "proxy" });
  assert.equal(proxy.httpRedirectURL, undefined);
  assert.equal(proxy.httpRedirectStatus, undefined);
  assert.equal(proxy.httpRedirectQuery, undefined);
  assert.equal(proxy.httpStripPrefix, true);
  const tcp = servicePayload({ ...draft, kind: "tcp" });
  assert.equal(tcp.httpAction, undefined);
  assert.equal(tcp.httpRedirectURL, undefined);
});
test("redirect defaults and cross-service replacement cannot inherit another rule's destination", () => {
  const draft = serviceDraft();
  assert.equal(draft.httpAction, "proxy");
  assert.equal(draft.httpRedirectURL, "");
  assert.equal(draft.httpRedirectStatus, 302);
  assert.equal(draft.httpRedirectQuery, "drop");
  Object.assign(draft, {
    httpAction: "redirect",
    httpRedirectURL: "http://127.0.0.1:19090/private",
    httpRedirectStatus: 308,
    httpRedirectQuery: "preserve",
  });
  replaceServiceDraft(draft, {
    kind: "http",
    name: "legacy",
    listen: "127.0.0.1:18081",
    target: "127.0.0.1:19091",
    enabled: false,
  });
  assert.equal(draft.httpAction, "proxy");
  assert.equal(draft.httpRedirectURL, "");
  assert.equal(draft.httpRedirectQuery, "drop");
  assert.equal(diagnosticMessage("redirect_response"), "redirectResponse");
});
