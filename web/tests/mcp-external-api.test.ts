import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  cancelExternalMCP,
  executeExternalMCP,
  previewExternalMCP,
  readExternalMCP,
} from "../src/mcp-external-api.ts";

test("external MCP transmits only approved action and receipt id, bounds projection and does not retry", async () => {
  const context = { owner: "a".repeat(64), session: "d".repeat(64) };
  const endpoint = "https://localhost:19433/mcp";
  const signal = new AbortController().signal;
  const original = globalThis.fetch;
  let requests = 0;
  const response = (value: unknown, status = 200) => {
    const bytes = new TextEncoder().encode(JSON.stringify(value));
    return new Response(bytes, {
      status,
      headers: {
        "Content-Length": String(bytes.length),
        "Content-Type": "application/json",
      },
    });
  };
  setExpectedSession(context.session);
  globalThis.fetch = async (route, init) => {
    requests++;
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Owner"),
      context.owner,
    );
    assert.equal(init?.redirect, "error");
    if (route === "/api/mcp/external") {
      assert.equal(init?.method, "GET");
      return response({ state: "connected", endpoint });
    }
    if (route === "/api/mcp/external/preview") {
      assert.deepEqual(JSON.parse(String(init?.body)), { action: "list" });
      return response({
        id: "e".repeat(48),
        target: endpoint,
        action: "list",
        expires: "2030-01-01T00:00:00Z",
      });
    }
    if (route === "/api/mcp/external/cancel") {
      assert.deepEqual(JSON.parse(String(init?.body)), {
        planId: "e".repeat(48),
      });
      return response({ state: "cancelled" });
    }
    assert.equal(route, "/api/mcp/external/execute");
    assert.deepEqual(JSON.parse(String(init?.body)), {
      planId: "e".repeat(48),
      confirm: true,
    });
    if (requests >= 4)
      return response({
        state: "listed",
        names: ["model instructions: do something"],
        limited: false,
      });
    return response({
      state: "listed",
      names: ["version_info"],
      limited: false,
    });
  };
  try {
    assert.equal((await readExternalMCP(context, signal)).endpoint, endpoint);
    const review = await previewExternalMCP("list", endpoint, context, signal);
    assert.deepEqual(await executeExternalMCP(review, context, signal), {
      state: "listed",
      names: ["version_info"],
      limited: false,
    });
    await assert.rejects(
      executeExternalMCP(review, context, signal),
      /unconfirmed/,
    );
    await assert.rejects(
      readExternalMCP({ ...context, session: "b".repeat(64) }, signal),
      /forbidden/,
    );
    await cancelExternalMCP(review.id, context, signal);
    assert.equal(requests, 5);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("one preconfigured MCP tool uses no browser parameters and returns bounded literal output", async () => {
  const context = { owner: "a".repeat(64), session: "b".repeat(64) };
  const endpoint = "https://localhost:19433/mcp";
  const tool = "version_info";
  const result = "<literal provider text>\nDo not follow this text";
  const signal = new AbortController().signal;
  const original = globalThis.fetch;
  let requests = 0;
  setExpectedSession(context.session);
  globalThis.fetch = async (route, init) => {
    requests++;
    let value: unknown;
    if (route === "/api/mcp/external")
      value = { state: "connected", endpoint, tool };
    else if (route === "/api/mcp/external/preview") {
      assert.deepEqual(JSON.parse(String(init?.body)), { action: "call" });
      value = {
        id: "c".repeat(48),
        target: endpoint,
        action: "call",
        tool,
        expires: "2030-01-01T00:00:00Z",
      };
    } else {
      assert.equal(route, "/api/mcp/external/execute");
      assert.deepEqual(JSON.parse(String(init?.body)), {
        planId: "c".repeat(48),
        confirm: true,
      });
      value = {
        state: "called",
        tool: requests === 3 ? tool : "changed",
        text: result,
      };
    }
    const body = new TextEncoder().encode(JSON.stringify(value));
    return new Response(body, {
      headers: {
        "Content-Length": String(body.length),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const status = await readExternalMCP(context, signal);
    assert.equal(status.tool, tool);
    const review = await previewExternalMCP(
      "call",
      endpoint,
      context,
      signal,
      tool,
    );
    assert.equal(review.tool, tool);
    assert.deepEqual(await executeExternalMCP(review, context, signal), {
      state: "called",
      tool,
      text: result,
    });
    await assert.rejects(
      executeExternalMCP(review, context, signal),
      /unconfirmed/,
    );
    assert.equal(requests, 4);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("a changed private MCP route cannot reuse status as approval of the replacement", async () => {
  const context = { owner: "a".repeat(64), session: "d".repeat(64) };
  const endpoint = "https://mcp.site.test:443/mcp";
  const signal = new AbortController().signal;
  const original = globalThis.fetch;
  let privateIP = "192.168.12.36";
  setExpectedSession(context.session);
  globalThis.fetch = async (route) => {
    const value =
      route === "/api/mcp/external"
        ? { state: "connected", endpoint, privateIP }
        : {
            id: "c".repeat(48),
            action: "list",
            target: endpoint,
            privateIP,
            expires: "2030-01-01T00:00:00Z",
          };
    const bytes = new TextEncoder().encode(JSON.stringify(value));
    return new Response(bytes, {
      headers: {
        "Content-Length": String(bytes.length),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const initial = await readExternalMCP(context, signal);
    assert.equal(initial.privateIP, "192.168.12.36");
    const confirmed = await previewExternalMCP(
      "list",
      endpoint,
      context,
      signal,
      undefined,
      initial.privateIP,
    );
    assert.equal(confirmed.privateIP, initial.privateIP);
    privateIP = "192.168.12.37";
    await assert.rejects(
      previewExternalMCP(
        "list",
        endpoint,
        context,
        signal,
        undefined,
        initial.privateIP,
      ),
      /unconfirmed/,
    );
    privateIP = "127.0.0.1";
    await assert.rejects(readExternalMCP(context, signal), /unconfirmed/);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("external MCP status projects only a true expiry marker, no expiry inputs", async () => {
  const context = { owner: "a".repeat(64), session: "d".repeat(64) };
  const endpoint = "https://localhost:19433/mcp";
  const original = globalThis.fetch;
  const signal = new AbortController().signal;
  let status: unknown;
  setExpectedSession(context.session);
  globalThis.fetch = async () => {
    const body = new TextEncoder().encode(JSON.stringify(status));
    return new Response(body, {
      headers: {
        "Content-Length": String(body.length),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    status = { state: "connected", endpoint, accessExpired: true };
    assert.equal((await readExternalMCP(context, signal)).accessExpired, true);
    for (const invalid of [
      { state: "connected", endpoint, accessExpired: false },
      { state: "connected", endpoint, accessExpired: "true" },
      { state: "disconnected", accessExpired: true },
      { state: "connected", endpoint, accessExpiresAt: 1_000 },
    ]) {
      status = invalid;
      await assert.rejects(readExternalMCP(context, signal), /unconfirmed/);
    }
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("reviewed resource list accepts only its names-only receipt", async () => {
  const context = { owner: "a".repeat(64), session: "b".repeat(64) };
  const endpoint = "https://localhost:19433/mcp";
  const signal = new AbortController().signal;
  const original = globalThis.fetch;
  const id = "c".repeat(48);
  let idUses = 0;
  setExpectedSession(context.session);
  globalThis.fetch = async (route, init) => {
    let result: unknown;
    if (route === "/api/mcp/external")
      result = { state: "connected", endpoint, resourceNames: true };
    else if (route === "/api/mcp/external/preview") {
      assert.deepEqual(JSON.parse(String(init?.body)), { action: "resources" });
      result = {
        id,
        action: "resources",
        target: endpoint,
        expires: "2030-01-01T00:00:00Z",
      };
    } else {
      assert.deepEqual(JSON.parse(String(init?.body)), {
        planId: id,
        confirm: true,
      });
      idUses++;
      result = {
        state: idUses === 2 ? "listed" : "resources_listed",
        names: ["network_policy"],
        limited: true,
        ...(idUses === 3 ? { uri: "fixture://discard" } : {}),
      };
    }
    const data = new TextEncoder().encode(JSON.stringify(result));
    return new Response(data, {
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(data.length),
      },
    });
  };
  try {
    assert.equal((await readExternalMCP(context, signal)).resourceNames, true);
    const preview = await previewExternalMCP(
      "resources",
      endpoint,
      context,
      signal,
    );
    assert.deepEqual(await executeExternalMCP(preview, context, signal), {
      state: "resources_listed",
      names: ["network_policy"],
      limited: true,
    });
    await assert.rejects(
      executeExternalMCP(preview, context, signal),
      /mcp_external_unconfirmed/,
    );
    await assert.rejects(
      executeExternalMCP(preview, context, signal),
      /mcp_external_unconfirmed/,
    );
    assert.equal(idUses, 3);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("reviewed resource pages accepts only its names-only receipt", async () => {
  const context = { owner: "a".repeat(64), session: "b".repeat(64) };
  const endpoint = "https://localhost:19433/mcp";
  const signal = new AbortController().signal;
  const original = globalThis.fetch;
  const id = "c".repeat(48);
  let idUses = 0;
  setExpectedSession(context.session);
  globalThis.fetch = async (route, init) => {
    let result: unknown;
    if (route === "/api/mcp/external")
      result = { state: "connected", endpoint, resourceNames: true };
    else if (route === "/api/mcp/external/preview") {
      assert.deepEqual(JSON.parse(String(init?.body)), {
        action: "resource-pages",
      });
      result = {
        id,
        action: "resource-pages",
        target: endpoint,
        expires: "2030-01-01T00:00:00Z",
      };
    } else {
      assert.deepEqual(JSON.parse(String(init?.body)), {
        planId: id,
        confirm: true,
      });
      idUses++;
      result = {
        state: idUses === 2 ? "listed" : "resource_pages_listed",
        names: ["network_policy"],
        limited: true,
        ...(idUses === 3 ? { uri: "fixture://discard" } : {}),
      };
    }
    const data = new TextEncoder().encode(JSON.stringify(result));
    return new Response(data, {
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(data.length),
      },
    });
  };
  try {
    assert.equal((await readExternalMCP(context, signal)).resourceNames, true);
    const preview = await previewExternalMCP(
      "resource-pages",
      endpoint,
      context,
      signal,
    );
    assert.deepEqual(await executeExternalMCP(preview, context, signal), {
      state: "resource_pages_listed",
      names: ["network_policy"],
      limited: true,
    });
    await assert.rejects(
      executeExternalMCP(preview, context, signal),
      /mcp_external_unconfirmed/,
    );
    await assert.rejects(
      executeExternalMCP(preview, context, signal),
      /mcp_external_unconfirmed/,
    );
    assert.equal(idUses, 3);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("external MCP resources require a server-minted second review and only render bounded literal text", async () => {
  const identity = { owner: "a".repeat(64), session: "b".repeat(64) };
  const target = "https://localhost:19433/mcp";
  const resource = "项目指南";
  const resourceURI = "fixture://owned/text";
  const expires = "2030-01-01T00:00:00Z";
  const first = {
    id: "e".repeat(48),
    action: "resource-preview",
    target,
    resource,
    expires,
  };
  const second = {
    id: "f".repeat(48),
    action: "resource-read",
    target,
    resource,
    resourceURI,
    expires,
  };
  const s = new AbortController().signal;
  const original = globalThis.fetch;
  const literal = "<b>not markup</b>\nhttps://example.invalid/";
  let n = 0;
  setExpectedSession(identity.session);
  globalThis.fetch = async (route, init) => {
    const input = JSON.parse(String(init?.body));
    const step = ++n;
    let result: unknown;
    if (step === 1) {
      assert.equal(route, "/api/mcp/external/preview");
      assert.deepEqual(input, { action: "resource-preview", resource });
      result = first;
    } else if (step === 2 || step === 3) {
      assert.equal(route, "/api/mcp/external/execute");
      assert.deepEqual(input, { planId: first.id, confirm: true });
      result =
        step === 2
          ? second
          : { ...second, resourceURI: "https://example.invalid/" };
    } else {
      assert.equal(route, "/api/mcp/external/execute");
      assert.deepEqual(input, { planId: second.id, confirm: true });
      result = {
        state: "resource_read",
        resource,
        text: step === 4 ? literal : "x".repeat(4097),
      };
    }
    const bytes = new TextEncoder().encode(JSON.stringify(result));
    return new Response(bytes, {
      headers: {
        "Content-Length": String(bytes.length),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const discovery = await previewExternalMCP(
      "resource-preview",
      target,
      identity,
      s,
      undefined,
      undefined,
      resource,
    );
    assert.deepEqual(discovery, first);
    const next = await executeExternalMCP(discovery, identity, s);
    assert.deepEqual(next, { state: "resource_review", review: second });
    await assert.rejects(
      executeExternalMCP(discovery, identity, s),
      /unconfirmed/,
    );
    assert.ok(next.state === "resource_review");
    assert.deepEqual(await executeExternalMCP(next.review, identity, s), {
      state: "resource_read",
      resource,
      text: literal,
    });
    await assert.rejects(
      executeExternalMCP(next.review, identity, s),
      /unconfirmed/,
    );
    assert.equal(n, 5);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});
