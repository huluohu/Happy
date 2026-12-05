import { isHTTPProxy } from "../src/service-http-model.ts";
// Execute real policy functions and exact complete App computed declarations.
// Only computed delivery/refs are modeled: this is not mounted Vue, browser,
// preview/apply integration, DNS resolution, or backend execution evidence.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { runInNewContext } from "node:vm";
import type { Spec } from "../src/api.ts";
import { servicePayload } from "../src/service-payload.ts";
import {
  networkValidation,
  type NetworkDraft,
} from "../src/service-network-model.ts";
import {
  backendDNSError,
  backendDNSValidationTarget,
} from "../src/backend-dns-model.ts";
import { redirectPolicyError } from "../src/service-redirect-model.ts";

const appSource = readFileSync(
  new URL("../src/App.vue", import.meta.url),
  "utf8",
);
const script = appSource
  .split('<script setup lang="ts">')[1]!
  .split("</script>")[0]!;
function declaration(name: string) {
  const matches = [
    ...script.matchAll(
      new RegExp(`^const ${name} = computed\\([^]*?^(?:\\);|\\}\\);)`, "gm"),
    ),
  ];
  assert.equal(
    matches.length,
    1,
    `one complete actual App ${name} declaration`,
  );
  return matches[0]![0];
}
// Never replace the getter bodies with a test-side equivalent controller.
const actualDeclarations = [
  "redirecting",
  "proxying",
  "backendDNSActive",
  "validationTarget",
  "networkErrorField",
]
  .map(declaration)
  .join("\n");
type ComputedDefinition =
  | (() => unknown)
  | { get: () => unknown; set?: (value: unknown) => void };
function appGetters(form: Spec, network: NetworkDraft) {
  const computed = (definition: ComputedDefinition) => ({
    get value() {
      return typeof definition === "function" ? definition() : definition.get();
    },
  });
  return runInNewContext(
    stripTypeScriptTypes(
      actualDeclarations +
        "\n({ redirecting, backendDNSActive, validationTarget, networkErrorField })",
    ),
    {
      computed,
      form,
      network,
      networkValidation,
      backendDNSValidationTarget,
      isHTTPProxy,
    },
  );
}
function fixture(target6 = "fd42:77::/64") {
  const form: Spec = {
    kind: "http",
    name: "redirect-dns",
    enabled: true,
    listen: "10.77.0.2:18080",
    target: "10.77.0.3:19090",
    httpHost: "",
    httpAction: "redirect",
    httpRedirectURL: "http://10.77.0.3:19090/",
    httpRedirectStatus: 302,
    httpRedirectQuery: "drop",
    backendDNS: {
      resolver: "10.77.0.4:53",
      family: "dual",
      preferIPv6: true,
      addresses: ["10.77.0.3", "fd42:77::3"],
      cnameChain: ["origin.example"],
    },
  };
  const network: NetworkDraft = {
    enabled: true,
    sources: "10.77.0.4/32",
    target: "10.77.0.0/24",
    target6,
    authority: "",
  };
  return { form, network };
}
function frozenJSON<T>(value: T): T {
  const copy = JSON.parse(JSON.stringify(value));
  function freeze(v: unknown) {
    if (v && typeof v === "object") {
      Object.values(v).forEach(freeze);
      Object.freeze(v);
    }
  }
  freeze(copy);
  return copy;
}
const wire = (form: Spec, network: NetworkDraft) =>
  JSON.parse(JSON.stringify(servicePayload(form, network)));
const ipv4Policy = {
  mode: "private-v1",
  sourceCIDRs: ["10.77.0.4/32"],
  targetCIDR: "10.77.0.0/24",
};
const dualDNS = {
  resolver: "10.77.0.4:53",
  addresses: [],
  family: "dual",
  preferIPv6: true,
};

// Catches passing retained dual DNS to networkPolicy after omitting backendDNS.
for (const target6 of ["fd42:77::/64", "", "not-an-ipv6-cidr"]) {
  test(`redirect wire payload ignores hidden dual range ${JSON.stringify(target6)} without mutating drafts`, () => {
    const { form, network } = frozenJSON(fixture(target6));
    const before = frozenJSON({ form, network });
    assert.equal(redirectPolicyError(form, "management.example"), null);
    const payload = wire(form, network);
    assert.deepEqual(payload.network, ipv4Policy);
    assert.equal(Object.hasOwn(payload, "backendDNS"), false);
    assert.equal(Object.hasOwn(payload.network, "targetIPv6CIDR"), false);
    assert.deepEqual({ form, network }, before);
  });
  // Catches the actual App getter passing hidden dual DNS into validation.
  test(`actual App redirect getter ignores hidden dual range ${JSON.stringify(target6)}`, () => {
    const { form, network } = frozenJSON(fixture(target6));
    const before = frozenJSON({ form, network });
    const app = appGetters(form, network);
    assert.equal(app.redirecting.value, true);
    assert.equal(app.backendDNSActive.value, false);
    assert.equal(app.validationTarget.value, "10.77.0.3:19090");
    assert.equal(app.networkErrorField.value, null);
    assert.deepEqual({ form, network }, before);
  });
}

test("real network validator retains dual policy requirements when DNS is active", () => {
  for (const [target6, expected] of [
    ["fd42:77::/64", null],
    ["", "network-target6"],
    ["not-an-ipv6-cidr", "network-target6"],
  ] as const) {
    const { form, network } = frozenJSON(fixture(target6));
    assert.equal(
      networkValidation(
        network,
        form.kind,
        form.listen,
        form.target,
        "",
        form.backendDNS,
      ),
      expected,
    );
    assert.equal(
      networkValidation(
        network,
        form.kind,
        form.listen,
        form.target,
        "",
        undefined,
      ),
      null,
    );
  }
});

// Catches accidentally omitting active DNS for explicit and legacy proxy modes.
for (const action of ["proxy", undefined] as const) {
  test(`actual App and payload retain active dual DNS for ${action ?? "legacy default"} proxy`, () => {
    const f = fixture();
    f.form.httpAction = action;
    f.form.target = "origin.example:19090";
    const { form, network } = frozenJSON(f);
    const before = frozenJSON({ form, network });
    const app = appGetters(form, network);
    assert.equal(backendDNSError(form, network), null);
    assert.equal(app.redirecting.value, false);
    assert.equal(app.backendDNSActive.value, true);
    assert.equal(app.validationTarget.value, "[fd42:77::]:19090");
    assert.equal(app.networkErrorField.value, null);
    const payload = wire(form, network);
    assert.equal(payload.httpAction, "proxy");
    assert.deepEqual(payload.backendDNS, dualDNS);
    assert.deepEqual(payload.network, {
      ...ipv4Policy,
      targetIPv6CIDR: "fd42:77::/64",
    });
    assert.deepEqual({ form, network }, before);
  });
}

test("proxy redirect proxy roundtrip restores active dual payload and keeps arrays and preference", () => {
  const { form, network } = fixture();
  form.httpAction = "proxy";
  const before = frozenJSON({ form, network });
  const dns = form.backendDNS!,
    addresses = dns.addresses,
    names = dns.cnameChain;
  const app = appGetters(form, network);
  assert.equal(app.backendDNSActive.value, true);
  assert.equal(app.networkErrorField.value, null);
  const initial = wire(form, network);
  assert.deepEqual(initial.backendDNS, dualDNS);
  form.httpAction = "redirect";
  assert.equal(app.backendDNSActive.value, false);
  assert.equal(app.networkErrorField.value, null);
  const redirect = wire(form, network);
  assert.deepEqual(redirect.network, ipv4Policy);
  assert.equal(Object.hasOwn(redirect, "backendDNS"), false);
  form.httpAction = "proxy";
  assert.equal(app.backendDNSActive.value, true);
  assert.equal(app.networkErrorField.value, null);
  assert.deepEqual(wire(form, network), initial);
  assert.equal(form.backendDNS, dns);
  assert.equal(dns.addresses, addresses);
  assert.equal(dns.cnameChain, names);
  assert.deepEqual({ form, network }, before);
});
for (const target6 of ["", "not-an-ipv6-cidr"]) {
  test(`proxy redirect proxy restores active range error ${JSON.stringify(target6)} from the same drafts`, () => {
    const { form, network } = fixture(target6);
    form.httpAction = "proxy";
    const before = frozenJSON({ form, network });
    const app = appGetters(form, network);
    assert.equal(app.networkErrorField.value, "network-target6");
    form.httpAction = "redirect";
    assert.equal(app.networkErrorField.value, null);
    assert.deepEqual(wire(form, network).network, ipv4Policy);
    form.httpAction = "proxy";
    assert.equal(app.networkErrorField.value, "network-target6");
    assert.deepEqual(wire(form, network).backendDNS, dualDNS);
    assert.deepEqual({ form, network }, before);
  });
}

// Catches any broad change to single-family targets or disabled-network gates.
for (const family of ["ipv4", "ipv6"] as const) {
  test(`active ${family} proxy keeps its single-family network policy`, () => {
    const f = fixture("not-an-ipv6-cidr");
    f.form.httpAction = "proxy";
    f.form.target = "origin.example:19090";
    f.form.backendDNS = {
      resolver: "10.77.0.4:53",
      family,
      addresses: ["10.77.0.3"],
    };
    if (family === "ipv6") f.network.target = "fd42:77::/64";
    const { form, network } = frozenJSON(f),
      app = appGetters(form, network);
    const before = frozenJSON({ form, network });
    assert.equal(backendDNSError(form, network), null);
    assert.equal(app.networkErrorField.value, null);
    const payload = wire(form, network);
    assert.deepEqual(payload.network, {
      ...ipv4Policy,
      targetCIDR: family === "ipv6" ? "fd42:77::/64" : "10.77.0.0/24",
    });
    assert.deepEqual(payload.backendDNS, {
      resolver: "10.77.0.4:53",
      addresses: [],
      ...(family === "ipv6" ? { family: "ipv6" } : {}),
    });
    assert.deepEqual({ form, network }, before);
  });
}
test("IPv6 redirect network projection does not broaden the existing redirect URL gate", () => {
  const f = fixture("not-an-ipv6-cidr");
  f.form.target = "[fd42:77::3]:19090";
  f.form.httpRedirectURL = "http://[fd42:77::3]:19090/";
  f.network.target = "fd42:77::/64";
  const { form, network } = frozenJSON(f),
    app = appGetters(form, network);
  const before = frozenJSON({ form, network });
  // The redirect model still rejects IPv6 URLs. This checks only the network
  // getter boundary and payload projection, never complete redirect admission.
  assert.equal(
    redirectPolicyError(form, "management.example"),
    "http-redirect-url",
  );
  assert.equal(app.validationTarget.value, "[fd42:77::3]:19090");
  assert.equal(app.networkErrorField.value, null);
  assert.deepEqual(wire(form, network).network, {
    ...ipv4Policy,
    targetCIDR: "fd42:77::/64",
  });
  assert.deepEqual({ form, network }, before);
});
for (const action of ["proxy", "redirect"] as const) {
  test(`${action} disabled network omits the policy while retaining drafts`, () => {
    const f = fixture("not-an-ipv6-cidr");
    f.form.httpAction = action;
    f.network.enabled = false;
    const { form, network } = frozenJSON(f),
      before = frozenJSON({ form, network });
    assert.equal(appGetters(form, network).networkErrorField.value, null);
    const payload = wire(form, network);
    assert.equal(Object.hasOwn(payload, "network"), false);
    assert.equal(Object.hasOwn(payload, "backendDNS"), action === "proxy");
    assert.deepEqual({ form, network }, before);
  });
}
for (const kind of ["tcp", "udp", "static"] as const) {
  test(`${kind} never activates retained HTTP DNS or its extra network range`, () => {
    const f = fixture("not-an-ipv6-cidr");
    f.form.kind = kind;
    const { form, network } = frozenJSON(f),
      before = frozenJSON({ form, network });
    const app = appGetters(form, network);
    assert.equal(app.backendDNSActive.value, false);
    assert.equal(app.networkErrorField.value, null);
    const payload = wire(form, network);
    assert.equal(Object.hasOwn(payload, "backendDNS"), false);
    assert.deepEqual(payload.network, {
      ...ipv4Policy,
      targetCIDR: kind === "static" ? "" : "10.77.0.0/24",
    });
    assert.deepEqual({ form, network }, before);
  });
}

type InvalidControl = {
  name: string;
  form?: Partial<Spec>;
  network?: Partial<NetworkDraft>;
  expected: string;
};
const invalidControls: InvalidControl[] = [
  {
    name: "non-private listen",
    form: { listen: "0.0.0.0:18080" },
    expected: "listen",
  },
  {
    name: "low listen port",
    form: { listen: "10.77.0.2:80" },
    expected: "listen",
  },
  {
    name: "non-literal target",
    form: { target: "origin.example:19090" },
    expected: "target",
  },
  {
    name: "low target port",
    form: { target: "10.77.0.3:81" },
    expected: "target",
  },
  {
    name: "same listen and target",
    form: { target: "10.77.0.2:18080" },
    expected: "target",
  },
  {
    name: "source before target range",
    network: { sources: "bad", target: "bad" },
    expected: "network-sources",
  },
  {
    name: "source before authority",
    network: { sources: "bad", authority: "10.77.0.2:19091" },
    expected: "network-sources",
  },
  {
    name: "target CIDR containment",
    network: { target: "10.78.0.0/24" },
    expected: "network-target",
  },
  {
    name: "malformed target CIDR",
    network: { target: "10.77.0.1/24" },
    expected: "network-target",
  },
  {
    name: "authority listener-port mismatch",
    network: { authority: "10.77.0.2:19091" },
    expected: "network-authority",
  },
];
for (const control of invalidControls) {
  test(`actual redirect getter preserves unrelated error ownership: ${control.name}`, () => {
    const f = fixture("not-an-ipv6-cidr");
    Object.assign(f.form, control.form);
    Object.assign(f.network, control.network);
    const { form, network } = frozenJSON(f),
      before = frozenJSON({ form, network });
    assert.equal(
      appGetters(form, network).networkErrorField.value,
      control.expected,
    );
    assert.deepEqual({ form, network }, before);
  });
}
test("business Host still suppresses the detached legacy authority draft", () => {
  const f = fixture("not-an-ipv6-cidr");
  f.form.httpHost = "service.example:18080";
  f.network.authority = "10.77.0.2:19091";
  const { form, network } = frozenJSON(f),
    before = frozenJSON({ form, network });
  assert.equal(appGetters(form, network).networkErrorField.value, null);
  assert.deepEqual(wire(form, network).network, ipv4Policy);
  assert.deepEqual({ form, network }, before);
});
test("redirect URL validation remains owned by the existing redirect model", () => {
  const { form } = fixture();
  form.httpRedirectURL = "http://10.77.0.3:19091/";
  assert.equal(
    redirectPolicyError(form, "management.example"),
    "http-redirect-url",
  );
});
