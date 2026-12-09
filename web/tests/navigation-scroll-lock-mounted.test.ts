import test from "node:test";
import assert from "node:assert/strict";
import { flush, harness } from "./auth-static-harness.ts";
test("unmount during narrow drawer opening restores body scrolling", async () => {
  const media = {
    matches: true,
    addEventListener() {},
    removeEventListener() {},
  };
  const style = { overflow: "auto" };
  const h = harness(
    async () => {
      throw Error("navigation must not request");
    },
    undefined,
    {
      components: ["./NavigationIcon.vue"],
      globals: {
        window: { matchMedia: () => media },
        document: { body: { style } },
      },
    },
  );
  const x = h.mount("NavigationShell.vue", {
    route: "ddns",
    locale: "en",
    logo: "fixture",
    canManageAccounts: false,
    canManageMCPGrants: false,
  });
  await flush();
  const trigger = h
    .nodes()
    .find(
      (n) =>
        n.type === "button" && n.props["aria-controls"] === "main-navigation",
    )!;
  const opened = trigger.props.onClick();
  assert.equal(style.overflow, "hidden");
  x.app.unmount();
  await opened;
  assert.equal(style.overflow, "auto");
});
