import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { flush, harness } from "./auth-static-harness.ts";

test("external MCP has no ambient requests, binds review to exact session and does not repeat a revocation", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const revocationEndpoint = "https://localhost:19433/revoke";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const seen: string[] = [];
  const host = harness(
    async () => {
      throw Error("no ambient requests");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => {
            seen.push("status");
            return seen.includes("revoke")
              ? { state: "disconnected" }
              : { state: "connected", endpoint, revocationEndpoint };
          },
          previewExternalMCP: async (action: string, target: string) => {
            seen.push("preview " + action);
            assert.equal(
              target,
              action === "revoke" ? revocationEndpoint : endpoint,
            );
            return {
              id: "c".repeat(48),
              action,
              target,
              expires: "2030-01-01T00:00:00Z",
            };
          },
          executeExternalMCP: async (plan: { action: string }) => {
            seen.push(plan.action);
            throw Error("mcp_external_provider_unconfirmed_local_disconnected");
          },
        },
      },
    },
  );
  let currentContext = context;
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    locale: "en",
    context,
    current: () => currentContext,
  });
  const button = (value: string) =>
    host
      .nodes()
      .find((n) => n.props["data-testid"] === "external-mcp-" + value);
  const review = () =>
    host.nodes().find((n) => n.props.id === "mcp-external-review");
  try {
    assert.deepEqual(seen, []);
    await button("check")?.props.onClick();
    await flush();
    await button("revoke")?.props.onClick();
    await flush();
    assert.deepEqual(seen, ["status", "preview revoke"]);
    assert.ok(review());
    // A live owner can be republished as a new object with the same scope.
    currentContext = { ...context };
    mounted.props.context = currentContext;
    await flush();
    assert.ok(review());
    assert.deepEqual(seen, ["status", "preview revoke"]);
    assert.ok(host.nodes().some((n) => n.text?.includes(revocationEndpoint)));
    const approval = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "danger" &&
          n.text?.includes("Request token revocation"),
      );
    assert.ok(approval);
    await approval.props.onClick();
    await flush();
    assert.deepEqual(seen, ["status", "preview revoke", "revoke"]);
    assert.equal(button("revoke"), undefined);
    assert.ok(
      host
        .nodes()
        .some(
          (n) => n.props.role === "alert" && n.text?.includes("unconfirmed"),
        ),
    );
    await button("check")?.props.onClick();
    await flush();
    assert.deepEqual(seen, ["status", "preview revoke", "revoke", "status"]);
    assert.equal(button("revoke"), undefined);
    assert.equal(review(), undefined);
    currentContext = { ...context, session: "d".repeat(64) };
    mounted.props.context = currentContext;
    await flush();
    assert.equal(
      host.nodes().some((n) => n.text?.includes("Locally disconnected")),
      false,
    );
  } finally {
    mounted.app.unmount();
  }
});

test("external MCP discloses its single configured tool and never interprets returned text", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const calls: string[] = [];
  const result = "<script>not markup</script>";
  const host = harness(
    async () => {
      throw Error("no ambient network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => ({
            state: "connected",
            endpoint,
            tool: "version_info",
          }),
          previewExternalMCP: async (
            action: string,
            target: string,
            _owner: unknown,
            _signal: AbortSignal,
            tool: string,
          ) => {
            assert.equal(target, endpoint);
            assert.equal(tool, "version_info");
            calls.push(action);
            return {
              id: "d".repeat(48),
              action,
              target,
              tool,
              expires: "2030-01-01T00:00:00Z",
            };
          },
          executeExternalMCP: async () => {
            calls.push("executed");
            return { state: "called", tool: "version_info", text: result };
          },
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
  const button = (value: string) =>
    host
      .nodes()
      .find((n) => n.props["data-testid"] === "external-mcp-" + value);
  try {
    assert.equal(button("call"), undefined);
    await button("check")?.props.onClick();
    await flush();
    assert.ok(button("call"));
    await button("call")?.props.onClick();
    await flush();
    assert.deepEqual(calls, ["call"]);
    assert.ok(host.nodes().some((n) => n.text?.includes("version_info")));
    const confirm = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "danger" &&
          n.text?.includes("Run configured tool"),
      );
    assert.ok(confirm);
    await confirm.props.onClick();
    await flush();
    assert.deepEqual(calls, ["call", "executed"]);
    assert.ok(
      host.nodes().some((n) => n.type === "pre" && n.text?.includes(result)),
    );
    assert.equal(
      host.nodes().some((n) => n.type === "script" || n.props.innerHTML),
      false,
    );
  } finally {
    mounted.app.unmount();
  }
});

test("fixed MCP IPv4 is visible in status and in the exact action review", async () => {
  const endpoint = "https://mcp.site.test:443/mcp";
  const privateIP = "192.168.12.36";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const host = harness(
    async () => {
      throw Error("no ambient requests");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => ({
            state: "connected",
            endpoint,
            privateIP,
          }),
          previewExternalMCP: async (
            action: string,
            target: string,
            _identity: unknown,
            _signal: AbortSignal,
            _tool: unknown,
            expectedIP: string,
          ) => {
            assert.equal(target, endpoint);
            assert.equal(expectedIP, privateIP);
            return {
              id: "c".repeat(48),
              action,
              target,
              privateIP,
              expires: "2030-01-01T00:00:00Z",
            };
          },
        },
      },
    },
  );
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    locale: "zh-Hans",
    context,
    current: () => context,
  });
  const button = (kind: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "external-mcp-" + kind);
  const printedRoutes = () =>
    host.nodes().filter((n) => n.type === "bdi" && n.text === privateIP).length;
  try {
    assert.equal(printedRoutes(), 0);
    await button("check")?.props.onClick();
    await flush();
    assert.equal(printedRoutes(), 1);
    assert.ok(host.nodes().some((n) => n.text?.includes("内网 IPv4")));
    await button("list")?.props.onClick();
    await flush();
    assert.equal(printedRoutes(), 2);
  } finally {
    mounted.app.unmount();
  }
});

test("expired MCP access keeps disconnect and revocation controls but hides calls", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const seen: string[] = [];
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => ({
            state: "connected",
            endpoint,
            tool: "version_info",
            revocationEndpoint: "https://localhost:19433/revoke",
            accessExpired: true,
          }),
          previewExternalMCP: async (action: string, target: string) => {
            seen.push(action);
            return {
              action,
              target,
              id: "e".repeat(48),
              expires: "2030-01-01T00:00:00Z",
            };
          },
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
  const button = (kind: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "external-mcp-" + kind);
  try {
    await button("check")?.props.onClick();
    await flush();
    assert.ok(
      host
        .nodes()
        .some((n) => n.props.role === "status" && n.text?.includes("expired")),
    );
    assert.equal(button("list"), undefined);
    assert.equal(button("call"), undefined);
    assert.ok(button("disconnect"));
    assert.ok(button("revoke"));
    await button("revoke")?.props.onClick();
    await flush();
    assert.deepEqual(seen, ["revoke"]);
    assert.ok(host.nodes().some((n) => n.props.id === "mcp-external-review"));
  } finally {
    mounted.app.unmount();
  }
});

test("external MCP confirms listing resource metadata and renders names without links", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const seen: string[] = [];
  const host = harness(
    async () => {
      throw Error("no ambient calls");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => {
            seen.push("status");
            return { state: "connected", endpoint, resourceNames: true };
          },
          previewExternalMCP: async (action: string, target: string) => {
            seen.push("preview " + action);
            assert.equal(target, endpoint);
            return {
              id: "e".repeat(48),
              action,
              target,
              expires: "2030-01-01T00:00:00Z",
            };
          },
          executeExternalMCP: async (review: { action: string }) => {
            seen.push("confirm " + review.action);
            return {
              state: "resources_listed",
              names: ["运行说明 Q4"],
              limited: true,
            };
          },
        },
      },
    },
  );
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    locale: "zh-Hans",
    context,
    current: () => context,
  });
  const button = (name: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "external-mcp-" + name);
  try {
    assert.equal(button("resources"), undefined);
    assert.deepEqual(seen, []);
    await button("check")?.props.onClick();
    await flush();
    assert.ok(button("resources"));
    await button("resources")?.props.onClick();
    await flush();
    assert.deepEqual(seen, ["status", "preview resources"]);
    assert.ok(host.nodes().some((n) => n.text?.includes("不打开资源")));
    const confirm = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "primary" &&
          n.text?.includes("查看资源名称"),
      );
    assert.ok(confirm);
    await confirm.props.onClick();
    await flush();
    assert.deepEqual(seen, [
      "status",
      "preview resources",
      "confirm resources",
    ]);
    assert.ok(
      host.nodes().some((n) => n.type === "bdi" && n.text === "运行说明 Q4"),
    );
    assert.ok(
      host
        .nodes()
        .some(
          (n) => n.props.role === "status" && n.text?.includes("结果不完整"),
        ),
    );
    assert.equal(
      host
        .nodes()
        .some((n) => n.type === "a" && n.text?.includes("运行说明 Q4")),
      false,
    );
  } finally {
    mounted.app.unmount();
  }
});

test("external MCP reads a selected resource only after two explicit approvals and clears the literal text with the identity", () =>
  exerciseApprovedMCPResourceRead(false));
test("an MCP management hold fences an approved resource body even after release", () =>
  exerciseApprovedMCPResourceRead("late"));
test("an MCP management hold clears an already displayed approved body", () =>
  exerciseApprovedMCPResourceRead("shown"));
test("explicit MCP expiry during a fresh preview clears the resource list and retires its controls", () =>
  exerciseApprovedMCPResourceRead(false, "listing"));
test("explicit MCP expiry after a two-step assistant read clears the displayed resource body", () =>
  exerciseApprovedMCPResourceRead(false, "body"));
test("a late MCP expiry from the previous session cannot clear a freshly approved list", () =>
  exerciseApprovedMCPResourceRead(false, "previous"));
async function exerciseApprovedMCPResourceRead(
  interruptWithHold: false | "late" | "shown",
  expireOn?: "listing" | "body" | "previous",
) {
  let expired = false;
  let releaseExpiry: (() => void) | undefined;
  const endpoint = "https://localhost:19433/mcp";
  const resource = "项目指南";
  const resourceURI = "fixture://owned/text";
  const literal = "<strong>not markup</strong>";
  let readExpires = "2000-01-01T00:00:00Z";
  let now = Date.parse("2027-01-01T00:00:00Z");
  let finishRead: (() => void) | undefined;
  class FixtureDate extends Date {
    static now() {
      return now;
    }
  }
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const seen: string[] = [];
  const host = harness(
    async () => {
      throw Error("no ambient fetch");
    },
    undefined,
    {
      globals: { Date: FixtureDate },
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => ({
            state: "connected",
            endpoint,
            resourceNames: true,
            revocationEndpoint: "https://localhost:19433/revoke",
          }),
          previewExternalMCP: async (
            action: string,
            target: string,
            _ctx: unknown,
            _sig: unknown,
            _tool: unknown,
            _ip: unknown,
            name?: string,
          ) => {
            seen.push("preview " + action);
            if (expired) {
              if (expireOn === "previous")
                await new Promise<void>((resolve) => {
                  releaseExpiry = resolve;
                });
              throw Error("mcp_external_access_expired");
            }
            if (action === "resource-preview") assert.equal(name, resource);
            return {
              id: "a".repeat(48),
              action,
              target,
              expires: "2030-01-01T00:00:00Z",
              ...(name ? { resource: name } : {}),
            };
          },
          executeExternalMCP: async (plan: { action: string }) => {
            seen.push("execute " + plan.action);
            if (plan.action === "resources")
              return {
                state: "resources_listed",
                names: [resource],
                limited: false,
              };
            if (plan.action === "resource-preview")
              return {
                state: "resource_review",
                review: {
                  id: "d".repeat(48),
                  action: "resource-read",
                  target: endpoint,
                  resource,
                  resourceURI,
                  expires: readExpires,
                },
              };
            assert.equal(plan.action, "resource-read");
            await new Promise<void>((resolve) => {
              finishRead = resolve;
            });
            return { state: "resource_read", resource, text: literal };
          },
        },
      },
    },
  );
  let identity = context;
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    assistantMode: expireOn === "body" ? "resource" : null,
    blocked: false,
    locale: "en",
    context,
    current: () => identity,
  });
  const button = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  const approval = (label: string) => {
    const target = host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text === label && !n.props.disabled,
      );
    assert.ok(target, label);
    return target.props.onClick as () => Promise<void>;
  };
  const approve = async (label: string) => {
    await approval(label)();
    await flush();
  };
  const expireAccess = async () => {
    expired = true;
    const count = seen.length;
    const list = button("external-mcp-resources");
    assert.ok(list);
    const select = button("external-mcp-resource-select");
    const pending = list.props.onClick();
    if (expireOn === "previous") {
      await flush();
      assert.ok(releaseExpiry);
      expired = false;
      identity = { ...context, session: "c".repeat(64) };
      mounted.props.context = identity;
      await flush();
      assert.ok(!button("external-mcp-resource-select"));
      await button("external-mcp-check")?.props.onClick();
      await flush();
      await button("external-mcp-resources")?.props.onClick();
      await flush();
      await approve("List resource names");
      assert.ok(button("external-mcp-resource-select"));
      releaseExpiry();
      await pending;
      await flush();
      assert.ok(button("external-mcp-resource-select"));
      assert.ok(button("external-mcp-resources"));
      assert.deepEqual(seen.slice(count), [
        "preview resources",
        "preview resources",
        "execute resources",
      ]);
      return;
    }
    await pending;
    await flush();
    assert.ok(
      host
        .nodes()
        .some((n) => n.props.role === "status" && n.text?.includes("expired")),
    );
    assert.ok(
      !host.nodes().some((n) => n.text === literal || n.text === resource),
    );
    assert.ok(!button("external-mcp-clear-output"));
    assert.ok(!button("external-mcp-resources"));
    assert.ok(!button("external-mcp-resource-select"));
    if (expireOn === "listing") {
      assert.ok(select);
      assert.ok(button("external-mcp-disconnect"));
      assert.ok(button("external-mcp-revoke"));
      await select.props.onClick();
    }
    await list.props.onClick();
    await flush();
    assert.deepEqual(seen.slice(count), ["preview resources"]);
  };
  try {
    assert.deepEqual(seen, []);
    await button("external-mcp-check")?.props.onClick();
    await flush();
    await button("external-mcp-resources")?.props.onClick();
    await flush();
    await approve("List resource names");
    const entry = button("external-mcp-resource-select");
    assert.ok(entry);
    if (expireOn === "listing" || expireOn === "previous")
      return await expireAccess();
    await entry.props.onClick();
    await flush();
    assert.deepEqual(seen, [
      "preview resources",
      "execute resources",
      "preview resource-preview",
    ]);
    await approve("Identify resource");
    assert.equal(seen.at(-1), "execute resource-preview");
    assert.ok(host.nodes().some((n) => n.text === resourceURI));
    assert.equal(
      host.nodes().some((n) => n.type === "a"),
      false,
    );
    assert.equal(
      host.nodes().some((n) => n.text === literal),
      false,
    );
    await approve("Read this resource");
    assert.equal(seen.at(-1), "execute resource-preview");
    assert.ok(
      host.nodes().some((n) => n.text?.includes("Resource approval expired")),
    );
    assert.equal(
      host.nodes().some((n) => n.props.id === "mcp-external-review"),
      false,
    );
    assert.equal(
      host.nodes().some((n) => n.text === literal),
      false,
    );

    readExpires = "2030-01-01T00:00:00Z";
    await button("external-mcp-resources")?.props.onClick();
    await flush();
    await approve("List resource names");
    await button("external-mcp-resource-select")?.props.onClick();
    await flush();
    await approve("Identify resource");
    const read = approval("Read this resource");
    const inFlight = read();
    await flush();
    assert.ok(finishRead, "approved read reached the transport");
    try {
      now = Date.parse(readExpires);
      await read(); // a queued handler from before the button became disabled
      await flush();
      assert.equal(
        seen.filter((step) => step === "execute resource-read").length,
        1,
      );
      assert.equal(
        host.nodes().some((n) => n.text?.includes("No read was sent")),
        false,
      );
      if (interruptWithHold === "late") {
        mounted.props.blocked = true;
        await flush();
        mounted.props.blocked = false;
        await flush();
      }
    } finally {
      finishRead();
      await inFlight;
    }
    await flush();
    assert.equal(seen.at(-1), "execute resource-read");
    assert.equal(
      seen.filter((step) => step === "execute resource-read").length,
      1,
    );
    assert.equal(
      host.nodes().some((n) => n.type === "pre" && n.text === literal),
      interruptWithHold !== "late",
      "a reply must belong to the same uninterrupted owner review view",
    );
    if (expireOn === "body") return await expireAccess();
    if (interruptWithHold === "shown") {
      mounted.props.blocked = true;
      await flush();
      mounted.props.blocked = false;
      await flush();
      assert.equal(
        host.nodes().some((n) => n.text === literal),
        false,
      );
    }
    assert.equal(
      host.nodes().some((n) => n.type === "strong" && n.text === "not markup"),
      false,
    );
    identity = { ...context, session: "c".repeat(64) };
    mounted.props.context = identity;
    await flush();
    assert.equal(
      host.nodes().some((n) => n.text === literal),
      false,
    );
  } finally {
    mounted.app.unmount();
  }
}

test("a protected provider rejection stays distinct, renders safely and never retries", async () => {
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const endpoint = "https://mcp.sdk.test:18571/mcp";
  const observed: string[] = [];
  const host = harness(
    async () => {
      throw Error("no ambient network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => {
            observed.push("read");
            return { state: "connected", endpoint, tool: "version_info" };
          },
          previewExternalMCP: async (action: string, target: string) => {
            observed.push("preview");
            return {
              id: "d".repeat(48),
              action,
              target,
              tool: "version_info",
              expires: "2030-01-01T00:00:00Z",
            };
          },
          executeExternalMCP: async () => {
            observed.push("execute");
            throw Error("mcp_external_provider_credentials_rejected");
          },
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
  const button = (name: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "external-mcp-" + name);
  try {
    assert.deepEqual(observed, []);
    await button("check")?.props.onClick();
    await flush();
    assert.ok(button("call"));
    await button("call")?.props.onClick();
    await flush();
    const approve = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "danger" &&
          n.text?.includes("Run configured tool"),
      );
    assert.ok(approve);
    await approve.props.onClick();
    await flush();
    assert.deepEqual(observed, ["read", "preview", "execute"]);
    assert.equal(button("call"), undefined);
    assert.ok(
      host
        .nodes()
        .some(
          (n) =>
            n.props.role === "alert" &&
            n.text?.includes("provider rejected the current credentials") &&
            n.text?.includes("did not retry"),
        ),
    );
    assert.ok(!host.nodes().some((n) => n.type === "pre"));
  } finally {
    mounted.app.unmount();
  }
});

test("a dispatched tool with a lost response is uncertain, never a retry or confirmed failure", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const observed: string[] = [];
  const host = harness(
    async () => {
      throw Error("no ambient network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => {
            observed.push("status");
            return { state: "connected", endpoint, tool: "version_info" };
          },
          previewExternalMCP: async () => {
            observed.push("preview");
            return {
              id: "c".repeat(48),
              action: "call",
              target: endpoint,
              tool: "version_info",
              expires: "2030-01-01T00:00:00Z",
            };
          },
          executeExternalMCP: async () => {
            observed.push("call");
            throw Error("mcp_external_call_unconfirmed");
          },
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
  const button = (value: string) =>
    host
      .nodes()
      .find((n) => n.props["data-testid"] === "external-mcp-" + value);
  try {
    await button("check")?.props.onClick();
    await flush();
    await button("call")?.props.onClick();
    await flush();
    const approve = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "danger" &&
          n.text?.includes("Run configured tool"),
      );
    assert.ok(approve);
    await approve.props.onClick();
    await flush();
    assert.ok(
      host
        .nodes()
        .some(
          (n) => n.props.role === "alert" && n.text?.includes("unconfirmed"),
        ),
    );
    assert.ok(!host.nodes().some((n) => n.props.id === "mcp-external-review"));
    assert.equal(button("call"), undefined);
    await approve.props.onClick();
    await button("check")?.props.onClick();
    await flush();
    assert.deepEqual(observed, ["status", "preview", "call", "status"]);
    assert.ok(
      host
        .nodes()
        .some(
          (n) => n.props.role === "alert" && n.text?.includes("unconfirmed"),
        ),
    );
    assert.ok(button("disconnect"));
    assert.ok(!host.nodes().some((n) => n.props.id === "mcp-external-review"));
  } finally {
    mounted.app.unmount();
  }
});

test("assistant presentation limits the existing panel to one read and retires an abandoned review", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const observed: string[] = [];
  const host = harness(
    async () => {
      throw Error("no ambient network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => {
            observed.push("status");
            return {
              state: "connected",
              endpoint,
              tool: "version_info",
              resourceNames: true,
              revocationEndpoint: "https://localhost:19433/revoke",
            };
          },
          previewExternalMCP: async (action: string) => {
            observed.push("preview:" + action);
            return {
              id: "c".repeat(48),
              action,
              target: endpoint,
              tool: "version_info",
              expires: "2030-01-01T00:00:00Z",
            };
          },
          cancelExternalMCP: async (id: string) => {
            assert.equal(id, "c".repeat(48));
            observed.push("cancel");
          },
        },
      },
    },
  );
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    assistantMode: "tool",
    locale: "en",
    context,
    current: () => context,
  });
  const button = (name: string) =>
    host
      .nodes()
      .find((node) => node.props["data-testid"] === "external-mcp-" + name);
  try {
    assert.deepEqual(observed, []);
    await button("check")?.props.onClick();
    await flush();
    for (const action of ["revoke", "disconnect", "resources", "list"])
      assert.equal(button(action), undefined);
    await button("call")?.props.onClick();
    await flush();
    assert.deepEqual(observed, ["status", "preview:call"]);
    assert.equal(mounted.exposed.value.prepareAssistantRead(), false);
    mounted.props.assistantMode = null;
    await flush();
    assert.deepEqual(observed, ["status", "preview:call", "cancel"]);
    assert.equal(
      host.nodes().some((n) => n.props.id === "mcp-external-review"),
      false,
    );
    assert.ok(button("revoke"));
    assert.equal(mounted.exposed.value.prepareAssistantRead(), true);
    assert.deepEqual(observed, ["status", "preview:call", "cancel"]);
  } finally {
    mounted.app.unmount();
  }
});

test("late external text cannot be inherited by a new assistant visit", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const literalResult = "owned approved result arrived after closing";
  let complete!: (value: unknown) => void;
  let calls = 0;
  const reply = new Promise((resolve) => {
    complete = resolve;
  });
  const host = harness(
    async () => {
      throw Error("no ambient network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => ({
            state: "connected",
            endpoint,
            tool: "version_info",
          }),
          previewExternalMCP: async () => ({
            id: "d".repeat(48),
            action: "call",
            target: endpoint,
            tool: "version_info",
            expires: "2030-01-01T00:00:00Z",
          }),
          executeExternalMCP: async () => {
            calls++;
            return reply;
          },
        },
      },
    },
  );
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    assistantMode: "tool",
    locale: "en",
    context,
    current: () => context,
  });
  try {
    const button = (name: string) =>
      host
        .nodes()
        .find((n) => n.props["data-testid"] === "external-mcp-" + name);
    await button("check")?.props.onClick();
    await flush();
    await button("call")?.props.onClick();
    await flush();
    const approve = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "danger" &&
          n.text?.includes("Run configured tool"),
      );
    assert.ok(approve);
    const operation = approve.props.onClick();
    mounted.props.assistantMode = null;
    await flush();
    assert.equal(mounted.exposed.value.prepareAssistantRead(), false);
    assert.equal(calls, 1);
    complete({ state: "called", tool: "version_info", text: literalResult });
    await operation;
    await flush();
    assert.equal(
      host
        .nodes()
        .some((n) => n.type === "pre" && n.text?.includes(literalResult)),
      false,
    );
    assert.equal(mounted.exposed.value.prepareAssistantRead(), true);
    mounted.props.assistantMode = "tool";
    await flush();
    assert.equal(
      host.nodes().some((n) => n.text?.includes(literalResult)),
      false,
    );
    assert.equal(calls, 1);
  } finally {
    mounted.app.unmount();
  }
});

test("retire an unused second resource approval after the assistant closes or a management block intervenes", async (t) => {
  for (const interruption of ["close", "blocked", "released"] as const) {
    await t.test(interruption, async () => {
      const endpoint = "https://localhost:19433/mcp";
      const ctx = {
        owner: "a".repeat(64),
        session: "b".repeat(64),
        configVersion: 11,
        identityVersion: 12,
      };
      const resource = "项目指南";
      const bodyReview = {
        id: "d".repeat(48),
        action: "resource-read",
        target: endpoint,
        expires: "2030-01-01T00:00:00Z",
        resource,
        resourceURI: "fixture://owned/text",
      };
      const activity: string[] = [];
      let finishMetadata!: (result: unknown) => void;
      const delayed = new Promise((resolve) => {
        finishMetadata = resolve;
      });
      const host = harness(
        async () => {
          throw Error("no ambient network");
        },
        undefined,
        {
          imports: {
            "./mcp-external-api": {
              readExternalMCP: async () => ({
                state: "connected",
                endpoint,
                resourceNames: true,
                tool: "version_info",
              }),
              previewExternalMCP: async (action: string) => ({
                id: "c".repeat(48),
                action,
                target: endpoint,
                resource,
                expires: bodyReview.expires,
              }),
              executeExternalMCP: async (review: { action: string }) => {
                activity.push(review.action);
                if (review.action === "resources")
                  return {
                    state: "resources_listed",
                    names: [resource],
                    limited: false,
                  };
                assert.equal(review.action, "resource-preview");
                return delayed;
              },
              cancelExternalMCP: async (id: string) => {
                assert.equal(id, bodyReview.id);
                activity.push("cancel-resource-read");
              },
            },
          },
        },
      );
      const mounted = host.mount("ExternalMCPPanel.vue", {
        active: true,
        blocked: false,
        assistantMode: "resource",
        locale: "en",
        context: ctx,
        current: () => ctx,
      });
      try {
        const control = (name: string) =>
          host
            .nodes()
            .find((n) => n.props["data-testid"] === "external-mcp-" + name);
        function approve(label: string) {
          const button = host
            .nodes()
            .find(
              (n) =>
                n.type === "button" &&
                n.props.class === "primary" &&
                n.text?.includes(label),
            );
          assert.ok(button);
          return button.props.onClick();
        }
        await control("check")?.props.onClick();
        await flush();
        assert.equal(control("call"), undefined);
        await control("resources")?.props.onClick();
        await flush();
        await approve("List resource names");
        await flush();
        await control("resource-select")?.props.onClick();
        await flush();
        const reviewing = approve("Identify resource");
        if (interruption === "close") mounted.props.assistantMode = null;
        else mounted.props.blocked = true;
        await flush();
        if (interruption === "released") {
          mounted.props.blocked = false;
          await flush();
        }
        assert.equal(mounted.exposed.value.prepareAssistantRead(), false);
        finishMetadata({ state: "resource_review", review: bodyReview });
        await reviewing;
        await flush();
        mounted.props.blocked = false;
        await flush();
        assert.ok(
          !host.nodes().some((n) => n.props.id === "mcp-external-review"),
        );
        assert.deepEqual(activity, [
          "resources",
          "resource-preview",
          "cancel-resource-read",
        ]);
        assert.equal(
          host.nodes().some((n) => n.text?.includes(bodyReview.resourceURI)),
          false,
        );
        assert.equal(mounted.exposed.value.prepareAssistantRead(), true);
      } finally {
        mounted.app.unmount();
      }
    });
  }
});

test("assistant local disconnect stays local and a late receipt clears the prior connection", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 18,
    identityVersion: 19,
  };
  const seen: string[] = [];
  let finish!: (r: unknown) => void;
  const pending = new Promise((resolve) => (finish = resolve));
  const host = harness(
    async () => {
      throw Error("no ambient network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => ({
            state: "connected",
            endpoint,
            resourceNames: true,
            tool: "version_info",
            revocationEndpoint: "https://localhost:19433/revoke",
          }),
          previewExternalMCP: async (action: string) => {
            seen.push("preview:" + action);
            return {
              id: "d".repeat(48),
              action,
              target: endpoint,
              expires: "2030-01-01T00:00:00Z",
            };
          },
          executeExternalMCP: async (review: { action: string }) => {
            seen.push("execute:" + review.action);
            return pending;
          },
        },
      },
    },
  );
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    assistantMode: "disconnect",
    locale: "en",
    context,
    current: () => context,
  });
  const button = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "external-mcp-" + id);
  try {
    await button("check")?.props.onClick();
    await flush();
    for (const action of [
      "list",
      "call",
      "resources",
      "revoke",
      "oauth-preview",
    ])
      assert.equal(button(action), undefined);
    await button("disconnect")?.props.onClick();
    await flush();
    assert.deepEqual(seen, ["preview:disconnect"]);
    const confirm = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "danger" &&
          n.text?.includes("Disconnect locally"),
      );
    assert.ok(confirm);
    const inFlight = confirm.props.onClick();
    mounted.props.assistantMode = null;
    await flush();
    assert.equal(mounted.exposed.value.prepareAssistantRead(), false);
    finish({ state: "disconnected" });
    await inFlight;
    await flush();
    assert.deepEqual(seen, ["preview:disconnect", "execute:disconnect"]);
    assert.equal(button("revoke"), undefined);
    assert.equal(button("call"), undefined);
    assert.equal(button("disconnect"), undefined);
    assert.equal(
      host.nodes().some((n) => n.text === endpoint),
      false,
    );
  } finally {
    mounted.app.unmount();
  }
});

test("local status is not a receipt for an unconfirmed external tool execution", async () => {
  const endpoint = "https://localhost:19433/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const seen: string[] = [];
  let failStatus = false;
  const host = harness(
    async () => {
      throw Error("no ambient network");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => {
            seen.push("read");
            if (failStatus) throw Error("connection_unknown");
            return { state: "connected", endpoint, tool: "version_info" };
          },
          previewExternalMCP: async (action: string) => {
            seen.push("preview " + action);
            return {
              id: "c".repeat(48),
              action,
              target: endpoint,
              tool: "version_info",
              expires: "2030-01-01T00:00:00Z",
            };
          },
          executeExternalMCP: async () => {
            seen.push("execute");
            throw Error("mcp_external_unconfirmed");
          },
        },
      },
    },
  );
  let current = context;
  const mounted = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    locale: "en",
    context,
    current: () => current,
  });
  const button = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "external-mcp-" + id);
  const click = async (id: string) => {
    const b = button(id);
    assert.ok(b);
    await b.props.onClick();
    await flush();
  };
  try {
    await click("check");
    await click("call");
    const approve = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "danger" &&
          n.text?.includes("Run configured tool"),
      );
    assert.ok(approve);
    await approve.props.onClick();
    await flush();
    assert.deepEqual(seen, ["read", "preview call", "execute"]);
    assert.equal(button("acknowledge-unconfirmed"), undefined);

    // A local dashboard refresh temporarily has no current authority.
    // No review or tool result survives. The unresolved outcome still does.
    mounted.props.current = () => null;
    await flush();
    assert.equal(button("check"), undefined);
    current = { ...context };
    mounted.props.context = current;
    mounted.props.current = () => current;
    await flush();
    assert.deepEqual(seen, ["read", "preview call", "execute"]);
    assert.equal(mounted.exposed.value.prepareAssistantRead(), false);
    assert.equal(button("call"), undefined);

    failStatus = true;
    await click("check");
    assert.equal(button("acknowledge-unconfirmed"), undefined);
    failStatus = false;
    await click("check");
    assert.equal(button("call")?.props.disabled, true);
    await click("call");
    assert.deepEqual(seen, ["read", "preview call", "execute", "read", "read"]);
    assert.ok(
      host
        .nodes()
        .some(
          (n) =>
            n.props.role === "alert" &&
            n.text?.includes("does not verify the previous operation"),
        ),
    );

    await click("acknowledge-unconfirmed");
    assert.equal(button("call")?.props.disabled, false);
    assert.deepEqual(seen, ["read", "preview call", "execute", "read", "read"]);
    await click("call");
    assert.equal(seen.at(-1), "preview call");
    assert.equal(seen.filter((item) => item === "execute").length, 1);
    current = { ...context, session: "d".repeat(64) };
    mounted.props.context = current;
    await flush();
    assert.equal(button("acknowledge-unconfirmed"), undefined);
  } finally {
    mounted.app.unmount();
  }
});

test("an external review arriving across a management block is retired, not reused or orphaned", async (t) => {
  for (const stillBlocked of [true, false]) {
    await t.test(stillBlocked ? "blocked" : "released", async (t) => {
      const endpoint = "https://localhost:19433/mcp";
      const context = {
        owner: "a".repeat(64),
        session: "b".repeat(64),
        configVersion: 11,
        identityVersion: 12,
      };
      const id = "a".repeat(48);
      const seen: string[] = [];
      let grantReview!: (value: unknown) => void;
      const reply = new Promise((resolve) => {
        grantReview = resolve;
      });
      const host = harness(
        async () => {
          throw Error("no ambient requests");
        },
        undefined,
        {
          imports: {
            "./mcp-external-api": {
              readExternalMCP: async () => ({
                state: "connected",
                endpoint,
                tool: "version_info",
              }),
              previewExternalMCP: async () => {
                seen.push("preview");
                return reply;
              },
              cancelExternalMCP: async (review: string) => {
                seen.push("cancel:" + review);
              },
              executeExternalMCP: async () => {
                seen.push("execute");
                throw Error("no execution authorized");
              },
            },
          },
        },
      );
      const panel = host.mount("ExternalMCPPanel.vue", {
        active: true,
        blocked: false,
        locale: "en",
        context,
        current: () => context,
      });
      t.after(() => panel.app.unmount());
      const button = (name: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "external-mcp-" + name);
      await button("check")?.props.onClick();
      await flush();
      const call = button("call");
      assert.ok(call);
      const flight = call.props.onClick();
      panel.props.blocked = true;
      await flush();
      if (!stillBlocked) {
        panel.props.blocked = false;
        await flush();
      }
      grantReview({
        id,
        action: "call",
        target: endpoint,
        tool: "version_info",
        expires: "2030-01-01T00:00:00Z",
      });
      await flight;
      await flush();
      panel.props.blocked = false;
      await flush();
      assert.deepEqual(seen, ["preview", "cancel:" + id]);
      assert.ok(
        !host.nodes().some((n) => n.props.id === "mcp-external-review"),
      );
      assert.equal(button("call")?.props.disabled, false);
    });
  }
});

test("a management hold retires the displayed, unused MCP disconnect review", async (t) => {
  const endpoint = "https://owned.example.invalid/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const id = "f".repeat(48);
  const seen: string[] = [];
  let finishCancel: () => void = () => {};
  const stopped = new Promise<void>((resolve) => {
    finishCancel = resolve;
  });
  const host = harness(
    async () => assert.fail("no ambient network"),
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => {
            seen.push("status");
            return { state: "connected", endpoint };
          },
          previewExternalMCP: async (action: string) => {
            seen.push("preview:" + action);
            return {
              id,
              action,
              target: endpoint,
              expires: "2030-01-01T00:00:00Z",
            };
          },
          cancelExternalMCP: async (plan: string, who: typeof context) => {
            assert.deepEqual(who, context);
            seen.push("cancel:" + plan);
            await stopped;
          },
          executeExternalMCP: async () => {
            seen.push("execute");
            return { state: "disconnected" };
          },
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
  t.after(() => mounted.app.unmount());
  const button = (testid: string) =>
    host
      .nodes()
      .find((row) => row.props["data-testid"] === "external-mcp-" + testid);
  await button("check")!.props.onClick();
  await flush();
  await button("disconnect")!.props.onClick();
  await flush();
  const approve = host
    .nodes()
    .find(
      (row) =>
        row.type === "button" &&
        row.props.class === "danger" &&
        row.text === "Disconnect locally",
    );
  assert.ok(approve);
  const staleConfirm = approve.props.onClick;
  mounted.props.blocked = true;
  await flush();
  mounted.props.blocked = false;
  await flush();
  finishCancel();
  await flush();
  assert.equal(
    host.nodes().some((row) => row.props.id === "mcp-external-review"),
    false,
  );
  await staleConfirm();
  assert.deepEqual(seen, ["status", "preview:disconnect", "cancel:" + id]);
  assert.equal(
    button("disconnect")?.props.disabled,
    false,
    "a fresh review remains available",
  );
});

test("external MCP owner can clear provider output locally and a hold retires displayed and in-flight output", async (t) => {
  for (const action of [
    "call",
    "list",
    "resources",
    "resource-pages",
  ] as const) {
    await t.test(action, async (t) => {
      const ctx = {
        owner: "a".repeat(64),
        session: "b".repeat(64),
        configVersion: 2,
        identityVersion: 2,
      };
      const endpoint = "https://owned.example.invalid:8443/mcp";
      const literal = "approved_payload";
      const calls: string[] = [];
      let resume!: () => void;
      const host = harness(
        async () => assert.fail("no ambient requests"),
        undefined,
        {
          imports: {
            "./mcp-external-api": {
              readExternalMCP: async () => {
                calls.push("status");
                return {
                  state: "connected",
                  endpoint,
                  resourceNames: true,
                  tool: "read_version",
                };
              },
              previewExternalMCP: async (request: string) => {
                calls.push("preview");
                assert.equal(request, action);
                return {
                  id: "c".repeat(48),
                  action,
                  target: endpoint,
                  expires: "2030-01-01T00:00:00Z",
                };
              },
              executeExternalMCP: async () => {
                calls.push("execute");
                await new Promise<void>((resolve) => {
                  resume = resolve;
                });
                return action === "call"
                  ? { state: "called", text: literal, tool: "read_version" }
                  : {
                      state:
                        action === "list"
                          ? "listed"
                          : action === "resource-pages"
                            ? "resource_pages_listed"
                            : "resources_listed",
                      names: [literal],
                      limited: false,
                    };
              },
            },
          },
        },
      );
      const view = host.mount("ExternalMCPPanel.vue", {
        active: true,
        blocked: false,
        locale: "en",
        context: ctx,
        current: () => ctx,
      });
      t.after(() => view.app.unmount());
      const button = (id: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "external-mcp-" + id);
      const shown = () => host.nodes().some((n) => n.text === literal);
      await button("check")!.props.onClick();
      await flush();
      for (const effect of ["show", "late", "clear"]) {
        await button(action)!.props.onClick();
        await flush();
        const section = host
          .nodes()
          .find((n) => n.props.id === "mcp-external-review")!;
        const approve = host
          .nodes()
          .find(
            (n) =>
              section.contains(n) &&
              n.type === "button" &&
              ["danger", "primary"].includes(n.props.class),
          )!;
        const pending = approve.props.onClick();
        await flush();
        const hold = async () => {
          view.props.blocked = true;
          await flush();
          view.props.blocked = false;
          await flush();
        };
        if (effect === "late") await hold();
        resume();
        await pending;
        await flush();
        assert.equal(shown(), effect !== "late");
        if (action === "resource-pages") assert.ok(!button("resource-select"));
        if (effect === "show") await hold();
        if (effect === "clear") {
          const staleSelect = button("resource-select")?.props.onClick;
          await button("clear-output")!.props.onClick();
          await flush();
          if (action === "resources") {
            assert.ok(staleSelect);
            await staleSelect();
            await flush();
          }
        }
        assert.equal(shown(), false);
        assert.ok(!button("clear-output"));
      }
      assert.deepEqual(calls, [
        "status",
        "preview",
        "execute",
        "preview",
        "execute",
        "preview",
        "execute",
      ]);
    });
  }
});
test("a local MCP status read cannot cross a management hold", async (t) => {
  const ctx = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 2,
    identityVersion: 2,
  };
  let reads = 0,
    release!: () => void;
  const host = harness(
    async () => assert.fail("no ambient requests"),
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          readExternalMCP: async () => {
            if (++reads === 1)
              await new Promise<void>((r) => {
                release = r;
              });
            return {
              state: "connected",
              endpoint: "https://owned.example.invalid:8443/mcp",
            };
          },
        },
      },
    },
  );
  const view = host.mount("ExternalMCPPanel.vue", {
    active: true,
    blocked: false,
    locale: "en",
    context: ctx,
    current: () => ctx,
  });
  t.after(() => view.app.unmount());
  const button = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "external-mcp-" + id);
  const check = button("check")!.props.onClick;
  const pending = check();
  await flush();
  view.props.blocked = true;
  await flush();
  view.props.blocked = false;
  await flush();
  release();
  await pending;
  await flush();
  assert.ok(!button("list"));
  view.props.blocked = true;
  await flush();
  await check();
  assert.equal(reads, 1);
  view.props.blocked = false;
  await flush();
  await check();
  await flush();
  assert.ok(button("list"));
  assert.equal(reads, 2);
});

test("only manual MCP status refresh can restore resource actions after interruption", async (t) => {
  for (const phase of [
    "refresh",
    "authorization",
    "readback",
    "error",
    "readback-error",
    "close-authorization",
    "close-readback",
    "close-refresh",
    "close-refresh-error",
    "close-readback-error",
    "uninterrupted",
  ] as const) {
    await t.test(phase, async (t) => {
      const ctx = {
        owner: "a".repeat(64),
        session: "b".repeat(64),
        configVersion: 2,
        identityVersion: 2,
      };
      const endpoint = "https://owned.example.invalid:8443/mcp";
      const connected = { state: "connected", endpoint, resourceNames: true };
      const calls: string[] = [];
      const closes = phase.startsWith("close-");
      const approving = !phase.includes("refresh") && phase !== "error";
      const awaitingAuthorization = phase.endsWith("authorization");
      let resume!: () => void;
      let inFlight!: AbortSignal;
      const wait = async (signal: AbortSignal) => {
        inFlight = signal;
        await new Promise<void>((resolve) => {
          resume = resolve;
        });
      };
      const host = harness(
        async () => assert.fail("no ambient requests"),
        undefined,
        {
          imports: {
            "./mcp-external-api": {
              readExternalMCP: async (_: unknown, signal: AbortSignal) => {
                calls.push("status");
                if (calls.length === 1)
                  return approving
                    ? { state: "approval_required", endpoint }
                    : connected;
                if (!awaitingAuthorization && !inFlight) {
                  await wait(signal);
                  if (phase.endsWith("error"))
                    throw Error("mcp_external_review_required");
                  if (phase === "refresh") return { state: "disconnected" };
                }
                return connected;
              },
              previewExternalMCP: async (action: string) => {
                calls.push("preview " + action);
                return {
                  id: "f".repeat(32),
                  action,
                  target: endpoint,
                  expires: "2030-01-01T00:00:00Z",
                };
              },
              executeExternalMCP: async (
                review: { action: string },
                _: unknown,
                signal: AbortSignal,
              ) => {
                calls.push("execute " + review.action);
                if (awaitingAuthorization) await wait(signal);
                return { state: "authorized" };
              },
            },
          },
        },
      );
      const view = host.mount("ExternalMCPPanel.vue", {
        assistantMode: closes ? "resource" : null,
        active: true,
        blocked: false,
        locale: "en",
        context: ctx,
        current: () => ctx,
      });
      t.after(() => view.app.unmount());
      const button = (id: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "external-mcp-" + id);
      const check = button("check")!.props.onClick;
      await check();
      await flush();
      let flight;
      if (approving) {
        await button("authorize")!.props.onClick();
        await flush();
        const approve = host
          .nodes()
          .find(
            (n) =>
              n.type === "button" &&
              n.props.class === "danger" &&
              n.text === "Authorize this provider",
          );
        assert.ok(approve);
        flight = approve.props.onClick();
      } else {
        assert.ok(button("resources"));
        flight = check();
      }
      await flush();
      assert.ok(resume);
      const expected = ["status"];
      if (approving) expected.push("preview authorize", "execute authorize");
      if (!awaitingAuthorization) expected.push("status");
      assert.deepEqual(calls, expected);
      if (closes) {
        // Closing the orb does not leave the MCP tab or replace the owner.
        view.props.assistantMode = null;
        await flush();
      } else if (phase !== "uninterrupted") {
        view.props.blocked = true;
        await flush();
        view.props.blocked = false;
        await flush();
      }
      resume();
      await flight;
      await flush();
      assert.equal(inFlight.aborted, false);
      assert.deepEqual(calls, expected);
      if (phase === "uninterrupted") {
        assert.equal(button("resources")!.props.disabled, false);
        return;
      }
      assert.ok(!button("resources") && !button("authorize"));
      assert.ok(
        !host
          .nodes()
          .some((n) => n.props.role === "alert" || n.text === endpoint),
      );
      assert.equal(button("check")!.props.disabled, false);
      await check();
      await flush();
      assert.deepEqual(calls, [...expected, "status"]);
      assert.equal(button("resources")!.props.disabled, false);
    });
  }
});

test("a second owner tab revokes access: a refused preview retires the old list until fresh explicit approval", async (t) => {
  const endpoint = "https://localhost:19433/mcp";
  const revocationEndpoint = "https://localhost:19433/revoke";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  const connected = {
    state: "connected",
    endpoint,
    resourceNames: true,
    revocationEndpoint,
  };
  let status: Record<string, unknown> = connected;
  const calls: string[] = [];
  const api = {
    readExternalMCP: async () => {
      calls.push("status");
      return { ...status };
    },
    previewExternalMCP: async (action: string, target: string) => {
      calls.push("preview " + action);
      if (status.state === "disconnected")
        throw Error("mcp_external_not_available");
      assert.equal(target, action === "revoke" ? revocationEndpoint : endpoint);
      return {
        id: calls.length.toString(16).padStart(48, "0"),
        action,
        target,
        expires: "2030-01-01T00:00:00Z",
      };
    },
    executeExternalMCP: async ({ action }: { action: string }) => {
      calls.push("confirm " + action);
      if (action === "revoke") {
        status = { state: "disconnected" };
        return { state: "provider_request_accepted" };
      }
      if (action === "authorize") {
        assert.equal(status.state, "approval_required");
        status = connected;
        return { state: "authorized" };
      }
      assert.equal(action, "resources");
      assert.equal(status.state, "connected");
      return {
        state: "resources_listed",
        limited: false,
        names: ["Project guide"],
      };
    },
  };
  function tab() {
    const host = harness(
      async () => {
        throw Error("no ambient calls");
      },
      undefined,
      { imports: { "./mcp-external-api": api } },
    );
    const m = host.mount("ExternalMCPPanel.vue", {
      active: true,
      blocked: false,
      locale: "en",
      context,
      current: () => context,
    });
    t.after(() => m.app.unmount());
    const button = (name: string) =>
      host
        .nodes()
        .find((n) => n.props["data-testid"] === "external-mcp-" + name);
    const click = async (id: string) => {
      const b =
        button(id) ??
        host
          .nodes()
          .find(
            (n) => n.type === "button" && n.text === id && !n.props.disabled,
          );
      assert.ok(b, id);
      assert.ok(!b.props.disabled);
      await b.props.onClick();
      await flush();
    };
    return { button, click, host };
  }
  const reader = tab(),
    owner = tab();
  await reader.click("check");
  await reader.click("resources");
  await reader.click("List resource names");
  const old = reader.button("resource-select");
  assert.ok(old);
  await owner.click("check");
  await owner.click("revoke");
  await owner.click("Request token revocation");
  assert.ok(
    owner.host.nodes().some((n) => n.text?.includes("provider accepted")),
  );
  assert.ok(!owner.button("resources"));
  const before = calls.length;
  await reader.click("resources");
  assert.ok(!reader.button("resource-select"));
  assert.ok(!reader.button("resources"));
  assert.ok(
    !reader.host.nodes().some((n) => n.text?.includes("Locally disconnected")),
  );
  await old.props.onClick();
  await flush();
  assert.deepEqual(calls.slice(before), ["preview resources"]);
  await reader.click("check");
  assert.ok(
    reader.host.nodes().some((n) => n.text?.includes("Locally disconnected")),
  );
  status = { state: "approval_required", endpoint };
  await reader.click("check");
  assert.ok(!reader.button("resources"));
  await reader.click("authorize");
  assert.ok(!reader.button("resources"));
  await reader.click("Authorize this provider");
  assert.ok(!reader.button("resource-select"));
  await reader.click("resources");
  assert.ok(!reader.button("resource-select"));
  await reader.click("List resource names");
  assert.ok(reader.button("resource-select"));
  assert.deepEqual(calls.slice(before), [
    "preview resources",
    "status",
    "status",
    "preview authorize",
    "confirm authorize",
    "status",
    "preview resources",
    "confirm resources",
  ]);
});

test("external MCP refresh cannot replay a confirmation or lose an in-flight unknown", async (t) => {
  const endpoint = "https://owned.example.invalid/mcp";
  const context = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    configVersion: 11,
    identityVersion: 12,
  };
  for (const change of [
    "interrupted-review",
    "interrupted-execute",
    "inactive",
    "live-version-change",
    "live-mismatch",
    "owner",
    "session",
    "identityVersion",
    "configVersion",
  ]) {
    await t.test(change, async (t) => {
      const seen: string[] = [];
      let finish = () => {};
      const delayed = new Promise<void>((resolve) => {
        finish = resolve;
      });
      const host = harness(
        async () => assert.fail("no ambient network"),
        undefined,
        {
          imports: {
            "./mcp-external-api": {
              readExternalMCP: async () => {
                seen.push("status");
                return { state: "connected", endpoint, tool: "version_info" };
              },
              previewExternalMCP: async () => {
                seen.push("preview");
                return {
                  id: "c".repeat(48),
                  action: "call",
                  target: endpoint,
                  tool: "version_info",
                  expires: "2030-01-01T00:00:00Z",
                };
              },
              executeExternalMCP: async () => {
                seen.push("execute");
                await delayed;
                return { state: "called", text: "OLD PAYLOAD" };
              },
            },
          },
        },
      );
      const panel = host.mount("ExternalMCPPanel.vue", {
        active: true,
        blocked: false,
        locale: "en",
        context,
        current: () => context,
      });
      t.after(() => panel.app.unmount());
      const button = (id: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "external-mcp-" + id);
      await button("check")!.props.onClick();
      await flush();
      await button("call")!.props.onClick();
      await flush();
      const confirm = host
        .nodes()
        .find((n) => n.type === "button" && n.props.class === "danger")!.props
        .onClick;
      const dispatched =
        !change.startsWith("live-") && change !== "interrupted-review";
      const done = dispatched ? confirm() : undefined;
      await flush();
      const next = { ...context };
      if (change === "live-version-change") {
        next.configVersion++;
        panel.props.current = () => next;
        panel.props.context = next;
      } else if (change === "live-mismatch") {
        panel.props.current = () => ({ ...context, session: "e".repeat(64) });
      } else {
        panel.props.current = () => null;
      }
      await flush();
      if (change === "inactive") panel.props.active = false;
      if (change === "owner" || change === "session")
        next[change] = "d".repeat(64);
      if (change === "identityVersion" || change === "configVersion")
        next[change]++;
      panel.props.context = next;
      await flush();
      panel.props.active = true;
      panel.props.current = () => next;
      await flush();
      finish();
      await done;
      await flush();
      assert.ok(!host.nodes().some((n) => n.text?.includes("OLD PAYLOAD")));
      assert.ok(
        !host.nodes().some((n) => n.props.id === "mcp-external-review"),
      );
      await confirm();
      assert.deepEqual(
        seen,
        dispatched ? ["status", "preview", "execute"] : ["status", "preview"],
      );
      await button("check")!.props.onClick();
      await flush();
      const unknown = change === "interrupted-execute";
      assert.equal(button("call")?.props.disabled, unknown);
      assert.equal(!!button("acknowledge-unconfirmed"), unknown);
      assert.deepEqual(
        seen,
        dispatched
          ? ["status", "preview", "execute", "status"]
          : ["status", "preview", "status"],
      );
    });
  }
});

test("a changed MCP tool or refused grant retires prior text and queued calls", async (t) => {
  for (const change of [
    "changed-tool",
    "mcp_external_forbidden",
    "mcp_external_not_enabled",
    "mcp_external_review_required",
    "removed-tool",
    "replaced-tool",
  ]) {
    await t.test(change, async (t) => {
      const context = {
        owner: "a".repeat(64),
        session: "b".repeat(64),
        configVersion: 2,
        identityVersion: 3,
      };
      const endpoint = "https://localhost:19433/mcp";
      const calls: string[] = [];
      const original = globalThis.fetch;
      setExpectedSession(context.session);
      t.after(() => {
        globalThis.fetch = original;
        setExpectedSession("");
      });
      const reply = (body: object, status = 200) => {
        const bytes = new TextEncoder().encode(JSON.stringify(body));
        return new Response(bytes, {
          status,
          headers: {
            "Content-Length": String(bytes.length),
            "Content-Type": "application/json",
          },
        });
      };
      let changed = false;
      globalThis.fetch = async (url, init) => {
        const route = String(url).replace("/api/mcp/external", "");
        calls.push(route || "status");
        if (!route)
          return reply({
            state: "connected",
            endpoint,
            tool: !changed
              ? "version_info"
              : change === "replaced-tool"
                ? "other_info"
                : undefined,
          });
        if (route === "/preview") {
          assert.deepEqual(JSON.parse(String(init?.body)), { action: "call" });
          if (changed && change.startsWith("mcp_external_"))
            return reply({ code: change }, 403);
          return reply({
            action: "call",
            target: endpoint,
            tool: changed ? "other_info" : "version_info",
            id: (changed ? "e" : "d").repeat(48),
            expires: "2030-01-01T00:00:00Z",
          });
        }
        assert.equal(route, "/execute");
        return reply({
          state: "called",
          tool: "version_info",
          text: "OLD BODY",
        });
      };
      const host = harness(async () => assert.fail("no ambient requests"));
      const panel = host.mount("ExternalMCPPanel.vue", {
        active: true,
        blocked: false,
        locale: "en",
        context,
        current: () => context,
      });
      t.after(() => panel.app.unmount());
      const button = (id: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "external-mcp-" + id);
      const body = () => host.nodes().some((n) => n.text?.includes("OLD BODY"));
      const check = button("check")!.props.onClick;
      await check();
      await flush();
      const call = button("call")!.props.onClick;
      await call();
      await flush();
      await host
        .nodes()
        .find((n) => n.type === "button" && n.props.class === "danger")!
        .props.onClick();
      await flush();
      assert.ok(body());
      changed = true;
      const refreshOnly =
        change === "removed-tool" || change === "replaced-tool";
      if (!refreshOnly) {
        await call();
        await flush();
        assert.ok(!body());
        assert.ok(!button("call") && !button("list"));
        await call();
      }
      await check();
      await flush();
      assert.ok(button("list") && !body());
      assert.equal(!!button("call"), change === "replaced-tool");
      await call();
      await flush();
      assert.deepEqual(calls, [
        "status",
        "/preview",
        "/execute",
        ...(refreshOnly ? [] : ["/preview"]),
        "status",
      ]);
    });
  }
});
