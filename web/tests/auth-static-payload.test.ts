import test from "node:test";
import assert from "node:assert/strict";
import { serviceDraft, servicePayload } from "../src/service-payload.ts";
import {
  networkDraft,
  networkPolicy,
  networkValidation,
} from "../src/service-network-model.ts";
import {
  listenerGroups,
  frontendListenerHosts,
} from "../src/frontend-tls-model.ts";
import type { Spec } from "../src/api.ts";
const site = {
  kind: "static",
  name: "docs",
  site: "docs",
  listen: "10.0.0.2:8443",
  target: "",
  enabled: true,
  httpHost: "docs.test:8443",
  httpPathPrefix: "/docs",
  httpStripPrefix: true,
  frontendProtocol: "https",
  httpPlaintext: { mode: "deny", query: "" },
  httpAuth: {
    version: "rebuild-v1",
    mode: "session",
    excludedPaths: ["/docs/public"],
  },
  staticPolicy: {
    version: "rebuild-v1",
    indexFiles: ["index.html"],
    cacheMode: "revalidate",
  },
} as unknown as Spec;
test("static payload retains frontend policies while omitting every hidden upstream field", () => {
  const draft = serviceDraft({
    ...site,
    httpAction: "proxy",
    httpForwardHeaders: "strip",
    httpPreserveHost: true,
    target: "10.0.0.3:80",
    backendDNS: { resolver: "127.0.0.1:53", addresses: [] },
    backendPool: { mode: "primary", targets: [] },
    upstreamScheme: "https",
    tlsRootPEM: "hidden",
    webSocket: true,
  } as Spec);
  const wire = JSON.parse(JSON.stringify(servicePayload(draft)));
  for (const key of [
    "httpHost",
    "httpPathPrefix",
    "httpStripPrefix",
    "frontendProtocol",
    "httpPlaintext",
    "httpAuth",
    "staticPolicy",
  ])
    assert.deepEqual(
      wire[key],
      (site as unknown as Record<string, unknown>)[key],
      key,
    );
  for (const key of [
    "httpAction",
    "httpForwardHeaders",
    "httpPreserveHost",
    "backendDNS",
    "backendPool",
    "upstreamScheme",
    "tlsRootPEM",
    "httpCORS",
    "httpResponseHeaders",
  ])
    assert.equal(wire[key], undefined, key);
  assert.equal(wire.target, "");
  assert.equal(wire.webSocket, false);
});
test("copy detaches public policy arrays and starts disabled without altering the source", () => {
  const copy = serviceDraft(site, "copy") as Spec & {
    httpAuth: { excludedPaths: string[] };
    staticPolicy: { indexFiles: string[] };
  };
  copy.httpAuth.excludedPaths.push("/new");
  copy.staticPolicy.indexFiles.push("other.html");
  assert.equal(copy.enabled, false);
  assert.equal(copy.name, "");
  assert.deepEqual(
    (site as unknown as { httpAuth: { excludedPaths: string[] } }).httpAuth
      .excludedPaths,
    ["/docs/public"],
  );
  assert.deepEqual(
    (site as unknown as { staticPolicy: { indexFiles: string[] } }).staticPolicy
      .indexFiles,
    ["index.html"],
  );
});
test("static private network ignores hidden target drafts but preserves source and host gates", () => {
  const d = {
    ...networkDraft(),
    enabled: true,
    sources: "10.0.0.0/24",
    target: "bad-hidden",
    target6: "bad-hidden6",
    authority: "10.0.0.2:8443",
  };
  assert.deepEqual(networkPolicy(d, "static"), {
    mode: "private-v1",
    sourceCIDRs: ["10.0.0.0/24"],
    targetCIDR: "",
    httpAuthority: "10.0.0.2:8443",
  });
  assert.equal(
    networkValidation(d, "static", site.listen, "", site.httpHost),
    null,
  );
  assert.equal(
    networkValidation(
      { ...d, sources: "0.0.0.0/0" },
      "static",
      site.listen,
      "",
    ),
    "network-sources",
  );
  assert.equal(networkValidation(d, "static", "0.0.0.0:8443", ""), "listen");
});
test("static routes join the canonical TLS listener and host sets", () => {
  assert.deepEqual(listenerGroups([site]), [
    { listen: site.listen, services: [site.name] },
  ]);
  assert.deepEqual(frontendListenerHosts([site], site.listen), ["docs.test"]);
});
