import type { Component, Plugin } from "vue";
import { vi } from "vitest";
import { createPinia, setActivePinia, type Pinia } from "pinia";
import { createMemoryHistory, createRouter, type Router } from "vue-router";
import { mount, type VueWrapper } from "@vue/test-utils";
import { i18n, setLanguage, baseLanguage } from "../../src/app/i18n";

// What a page needs around it: messages, a store and routes. Tests then find
// elements by role and text, as a reader does.

const stub = { render: () => null };

export async function routesAt(path: string): Promise<Router> {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: "/", name: "root", component: stub },
      { path: "/overview", name: "overview", component: stub },
      { path: "/login", name: "login", component: stub },
      { path: "/setup", name: "setup", component: stub },
      { path: "/recovery", name: "recovery", component: stub },
      { path: "/services", name: "services", component: stub },
      { path: "/network/ddns", name: "ddns", component: stub },
      {
        path: "/network/cloudflare-tunnel",
        name: "cloudflare-tunnel",
        component: stub,
      },
      { path: "/network/frp", name: "frp", component: stub },
      {
        path: "/sites/certificates",
        name: "certificates",
        component: stub,
      },
      { path: "/sites/web", name: "web", component: stub },
      { path: "/sites/waf", name: "waf", component: stub },
      { path: "/sites/grpc", name: "grpc", component: stub },
      { path: "/sites/tls", name: "tls", component: stub },
      { path: "/system/history", name: "history", component: stub },
      { path: "/system/ipdb", name: "ipdb", component: stub },
      { path: "/system/icons", name: "icons", component: stub },
      { path: "/system/passkey", name: "passkey", component: stub },
      { path: "/system/third-party", name: "thirdParty", component: stub },
      {
        path: "/system/device-identity",
        name: "deviceIdentity",
        component: stub,
      },
      { path: "/authorize", name: "authorize", component: stub },
      { path: "/files/storage", name: "storage", component: stub },
      { path: "/files/files", name: "files", component: stub },
      { path: "/files/webdav", name: "webdav", component: stub },
      { path: "/files/smb", name: "smb", component: stub },
      { path: "/files/ftp", name: "ftp", component: stub },
      { path: "/files/onedrive", name: "onedrive", component: stub },
      { path: "/files/rclone", name: "rclone", component: stub },
      { path: "/devices/docker", name: "docker", component: stub },
      { path: "/devices/wol", name: "wol", component: stub },
      { path: "/devices/dlna", name: "dlna", component: stub },
      { path: "/devices/terminal", name: "terminal", component: stub },
      { path: "/automation/schedules", name: "schedules", component: stub },
      { path: "/automation/mcp", name: "mcp", component: stub },
      { path: "/automation/ai", name: "ai", component: stub },
      { path: "/network/stun", name: "stun", component: stub },
      { path: "/network/forwarding", name: "forwarding", component: stub },
      { path: "/system/members", name: "members", component: stub },
      {
        path: "/system/sessions/:memberId?",
        name: "member-sessions",
        component: stub,
      },
      { path: "/profile", name: "profile", component: stub },
      { path: "/system/settings", name: "settings", component: stub },
    ],
  });
  await router.push(path);
  await router.isReady();
  return router;
}

export async function render(
  component: Component,
  path = "/overview",
  plugins: Plugin[] = [],
): Promise<{ wrapper: VueWrapper; pinia: Pinia; router: Router }> {
  const pinia = createPinia();
  setActivePinia(pinia);
  await setLanguage(baseLanguage);
  const router = await routesAt(path);
  const wrapper = mount(component, {
    global: { plugins: [pinia, router, i18n, ...plugins] },
    attachTo: document.body,
  });
  return { wrapper, pinia, router };
}

/** What the stubbed server answers: a body with status 200, or a status with a body. */
export type Reply =
  | { status: number; body?: unknown }
  | object
  | string
  | number
  | boolean
  | null;
export type Server = Record<string, Reply>;

const refused = () =>
  new Response(JSON.stringify({ code: "unauthorized" }), {
    status: 401,
    headers: { "Content-Type": "application/json" },
  });

/**
 * A fetch that answers each path from a table; anything else is a 404.
 *
 * It also keeps to the rules the real server ties to cookies, since a page
 * depends on them: who is signed in is asked with the session cookie, a
 * sign-in or setup post needs the login intent the browser was handed with
 * the mode, and signing out takes both away.
 */
export function serveRoutes(table: Server): ServerMock {
  const jar = new Map<string, { value: string; path: string }>();
  let issued = 0;
  const carried = (path: string, name: string) => {
    const cookie = jar.get(name);
    return !!cookie && (cookie.path === "/" || path.startsWith(cookie.path));
  };
  const fetchMock = vi.fn(
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      const path = new URL(String(input), "http://127.0.0.1:16666").pathname;
      const signingIn =
        method === "POST" && (path === "/api/login" || path === "/api/setup");
      if (signingIn && !carried(path, "happy-login-intent")) return refused();
      const reply = table[`${method} ${path}`] ?? table[path];
      // A table entry for the profile stands in for whatever the cookie would say.
      if (
        reply === undefined &&
        method === "GET" &&
        path === "/api/account/me" &&
        !carried(path, "happy_session")
      ) {
        return refused();
      }
      if (reply === undefined)
        return new Response("404 page not found\n", { status: 404 });
      const response =
        reply && typeof reply === "object" && "status" in reply
          ? new Response(
              JSON.stringify(
                "body" in reply ? reply.body : { code: "unauthorized" },
              ),
              {
                status: reply.status,
                headers: { "Content-Type": "application/json" },
              },
            )
          : new Response(JSON.stringify(reply ?? {}), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
      if (response.ok && path === "/api/auth/mode") {
        jar.set("happy-login-intent", {
          value: `intent-${++issued}`,
          path: "/api",
        });
      }
      if (response.ok && signingIn)
        jar.set("happy_session", { value: `session-${++issued}`, path: "/" });
      if (path === "/api/logout") jar.clear();
      return response;
    },
  );
  // The table stays reachable, so a test can change what the server says later.
  Object.assign(fetchMock, { table });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock as ServerMock;
}

export type ServerMock = ReturnType<typeof vi.fn> & { table: Server };

/** The body a page sent to a path, or undefined when it sent nothing there. */
export function sentTo(
  server: ServerMock,
  path: string,
  method?: string,
): unknown {
  const call = server.mock.calls.find(([url, init]) => {
    if (!String(url).includes(path)) return false;
    if (method === undefined) return true;
    return ((init as RequestInit | undefined)?.method ?? "GET") === method;
  });
  return call
    ? JSON.parse((call[1] as RequestInit | undefined)?.body as string)
    : undefined;
}

export const profile = {
  identity: {
    label: "管理员",
    username: "admin",
    role: "owner",
    kind: "local-account",
    scoped: false,
  },
  session: {
    expiresAt: "2026-12-23T11:00:00Z",
    stamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
  },
  capabilities: {
    profileEdit: true,
    accountsManage: true,
    sessionsManage: true,
  },
};

export const publicSettings = {
  instanceName: "Happy",
  appearance: { theme: "system", brand: "jize" },
  language: "zh-Hans",
  passwordMinLength: 12,
};

export function signedInFetch(): ServerMock {
  return serveRoutes({
    "/api/auth/mode": { kind: "local-account" },
    "/api/settings/public": publicSettings,
    "/api/account/me": profile,
  });
}
