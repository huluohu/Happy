import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createPinia, setActivePinia } from "pinia";
import { createMemoryHistory } from "vue-router";
import { flushPromises } from "@vue/test-utils";
import { request } from "../../src/app/api";
import { afterSignIn, createAppRouter } from "../../src/app/router";
import { useSession } from "../../src/app/session";
import {
  profile,
  publicSettings,
  serveRoutes,
  type Server,
  type ServerMock,
} from "../support/harness";

// An instance in the given mode; the mock it returns can be told to change.
function instance(mode: string, signedIn: boolean): ServerMock {
  const table: Server = {
    "/api/auth/mode": { kind: mode },
    "/api/settings/public": publicSettings,
    "/api/account/me": signedIn ? profile : { status: 401 },
  };
  return serveRoutes(table);
}

const modeRequests = (server: ServerMock) =>
  server.mock.calls.filter(([url]) => String(url).includes("/api/auth/mode"))
    .length;

async function arrive(mode: string, signedIn: boolean, path: string) {
  setActivePinia(createPinia());
  instance(mode, signedIn);
  const router = createAppRouter(createMemoryHistory());
  await router.push(path);
  await router.isReady();
  return router.currentRoute.value;
}

describe("the route guard", () => {
  beforeEach(() => setActivePinia(createPinia()));
  afterEach(() => vi.unstubAllGlobals());

  it("leads everything to setup until an owner exists", async () => {
    for (const path of ["/", "/login", "/overview", "/nope"]) {
      expect((await arrive("setup", false, path)).fullPath).toBe("/setup");
    }
    expect((await arrive("setup", false, "/setup")).name).toBe("setup");
  });

  it("leads everything to the recovery guide while identity needs recovery", async () => {
    for (const path of ["/", "/setup", "/login", "/overview"]) {
      expect((await arrive("recovery", false, path)).fullPath).toBe(
        "/recovery",
      );
    }
    expect((await arrive("recovery", false, "/recovery")).name).toBe(
      "recovery",
    );
  });

  it("leads a signed-out reader to sign-in and remembers where they were going", async () => {
    expect((await arrive("local-account", false, "/")).fullPath).toBe("/login");
    expect((await arrive("local-account", false, "/setup")).fullPath).toBe(
      "/login",
    );
    expect((await arrive("local-account", false, "/login")).name).toBe("login");
    expect(
      (await arrive("local-account", false, "/system/members")).fullPath,
    ).toBe("/login?redirect=/system/members");
  });

  it("shows the overview to a signed-in reader, and keeps sign-in and setup away", async () => {
    expect((await arrive("local-account", true, "/")).name).toBe("overview");
    for (const path of ["/login", "/setup"]) {
      expect((await arrive("local-account", true, path)).name).toBe("overview");
    }
    expect((await arrive("local-account", true, "/nowhere")).name).toBe(
      "not-found",
    );
  });

  it("keeps the device set-up page for a browser that is not signed in", async () => {
    expect((await arrive("local-account", false, "/authorize")).name).toBe(
      "authorize",
    );
    // A browser that is signed in already acts as the account.
    expect((await arrive("local-account", true, "/authorize")).name).toBe(
      "overview",
    );
    expect((await arrive("setup", false, "/authorize")).fullPath).toBe(
      "/setup",
    );
  });

  it("stops when the instance cannot be asked what it is", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }),
    );
    const router = createAppRouter(createMemoryHistory());
    await expect(router.push("/")).rejects.toMatchObject({
      code: "network_error",
    });
  });

  it("sends back to sign-in, with a way back, when a request finds the session gone", async () => {
    setActivePinia(createPinia());
    const server = instance("local-account", true);
    const router = createAppRouter(createMemoryHistory());
    await router.push("/overview");
    await router.isReady();
    expect(router.currentRoute.value.name).toBe("overview");
    server.table["/api/account/me"] = { status: 401 };
    await request("/api/account/me").catch(() => undefined);
    await flushPromises();
    expect(router.currentRoute.value.fullPath).toBe(
      "/login?redirect=/overview&reason=session-ended",
    );
  });

  it("hands a fresh login intent to whoever arrives at sign-in, so a reader who just signed out can sign back in", async () => {
    setActivePinia(createPinia());
    const server = instance("local-account", true);
    server.table["/api/logout"] = { ok: true };
    const router = createAppRouter(createMemoryHistory());
    await router.push("/overview");
    await router.isReady();
    await useSession().signOut();
    // The server no longer knows a session; signing out took the intent too.
    delete server.table["/api/account/me"];
    await router.push("/login");
    await router.isReady();
    expect(router.currentRoute.value.name).toBe("login");
    // Signing in again is what the page would do next.
    server.table["/api/login"] = { ok: true };
    await expect(
      request("/api/login", {
        method: "POST",
        body: { username: "admin", password: "synthetic password" },
      }),
    ).resolves.toEqual({ ok: true });
  });

  it("settles on sign-in without going round in circles when a session ends under a page", async () => {
    setActivePinia(createPinia());
    const server = instance("local-account", true);
    const router = createAppRouter(createMemoryHistory());
    await router.push("/overview");
    await router.isReady();
    delete server.table["/api/account/me"];
    await request("/api/account/me").catch(() => undefined);
    await flushPromises();
    await flushPromises();
    expect(router.currentRoute.value.name).toBe("login");
    expect(modeRequests(server)).toBeLessThanOrEqual(2);
  });
});

describe("where a sign-in leads", () => {
  it("goes back to the page that asked, or to the overview", () => {
    expect(afterSignIn("/system/members")).toBe("/system/members");
    for (const other of [
      "//evil.example",
      "https://evil.example",
      "overview",
      undefined,
      42,
    ]) {
      expect(afterSignIn(other)).toEqual({ name: "overview" });
    }
  });
});
