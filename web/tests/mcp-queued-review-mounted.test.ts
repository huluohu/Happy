import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

test("a queued resource selection from an old list cannot target a replacement MCP endpoint", async () => {
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  let endpoint = "https://localhost:19433/mcp";
  const name = "owned shared name";
  const selected: string[] = [];
  let serial = 0;
  const host = harness(
    async () => {
      throw Error("no network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => ({
            state: "connected",
            endpoint,
            resourceNames: true,
          }),
          previewExternalMCP: async (
            action: string,
            target: string,
            _ctx: unknown,
            _signal: unknown,
            _tool: unknown,
            _ip: unknown,
            resource: string,
          ) => {
            if (action === "resource-preview")
              selected.push(target + ":" + resource);
            return {
              id: (++serial).toString(16).padStart(48, "0"),
              action,
              target,
              resource,
              expires: "2030-01-01T00:00:00Z",
            };
          },
          executeExternalMCP: async () => ({
            state: "resources_listed",
            names: [name],
            limited: false,
          }),
        },
      },
    },
  );
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    locale: "en",
    context,
    current: () => context,
  });
  const button = (i: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "external-mcp-" + i);
  const list = async () => {
    await button("check")!.props.onClick();
    await flush();
    await button("resources")!.props.onClick();
    await flush();
    const panel = host
      .nodes()
      .find((n) => n.props.id === "mcp-external-review");
    const approve = panel?.children
      .find((n) => n.props.class === "actions")
      ?.children.find((n) => n.props.class === "primary");
    assert.ok(approve);
    await approve.props.onClick();
    await flush();
    return button("resource-select")!.props.onClick;
  };
  try {
    const old = await list();
    endpoint = "https://localhost:19435/mcp";
    const fresh = await list();
    await old({ currentTarget: {} });
    await flush();
    assert.deepEqual(selected, []);
    await fresh({ currentTarget: {} });
    await flush();
    assert.deepEqual(selected, [endpoint + ":" + name]);
  } finally {
    mounted.app.unmount();
  }
});
