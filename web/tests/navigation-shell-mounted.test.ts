import test from "node:test";
import assert from "node:assert/strict";
import { flush, harness } from "./auth-static-harness.ts";
import { localeKeys, messages } from "../src/locales.ts";

test("active authorized navigation group cannot hide the current route; other groups still toggle", async (t) => {
  const media = {
    matches: false,
    addEventListener() {},
    removeEventListener() {},
  };
  const h = harness(
    async () => {
      throw Error("navigation must not request");
    },
    undefined,
    {
      components: ["./NavigationIcon.vue"],
      globals: { window: { matchMedia: () => media } },
    },
  );
  const navigated: string[] = [];
  const x = h.mount("NavigationShell.vue", {
    route: "ddns",
    locale: "en",
    logo: "fixture",
    canManageAccounts: false,
    canManageMCPGrants: false,
    onNavigate: (route: string) => navigated.push(route),
  });
  t.after(() => x.app.unmount());
  await flush();
  const group = (id: string) =>
    h.nodes().find((n) => n.props["aria-controls"] === "nav-group-" + id)!;
  const active = () =>
    h.nodes().find((n) => n.props["aria-current"] === "page");
  const press = async (id: string) => {
    group(id).props.onClick();
    await flush();
  };
  assert.ok(active());
  assert.equal(group("network").props["aria-expanded"], true);
  await press("network");
  assert.equal(group("network").props["aria-expanded"], true);
  assert.notEqual(h.id("nav-group-network").style.display, "none");
  assert.equal(group("network").props["aria-disabled"], "true");
  for (const locale of localeKeys) {
    x.props.locale = locale;
    await flush();
    assert.equal(
      group("network").props["aria-description"],
      messages[locale].navCurrentGroup,
    );
  }
  const railControl = h
    .nodes()
    .find((n) => n.type === "button" && n.props.class === "navigation-toggle")!;
  railControl.props.onClick();
  await flush();
  assert.equal(group("network").props["aria-disabled"], undefined);
  assert.equal(group("network").props["aria-expanded"], false);
  await press("network");
  assert.equal(group("network").props["aria-expanded"], true);
  assert.equal(group("network").props["aria-disabled"], "true");
  const securityWas = group("security").props["aria-expanded"];
  await press("security");
  assert.notEqual(group("security").props["aria-expanded"], securityWas);
  await press("security");
  assert.equal(group("security").props["aria-expanded"], securityWas);
  x.props.route = "certificates";
  await flush();
  assert.equal(group("security").props["aria-disabled"], "true");
  assert.equal(group("network").props["aria-disabled"], undefined);
  await press("network");
  assert.equal(group("network").props["aria-expanded"], false);
  x.props.route = "mcp";
  await flush();
  assert.equal(active(), undefined);
  assert.equal(group("system").props["aria-disabled"], undefined);
  assert.deepEqual(navigated, []);
});
