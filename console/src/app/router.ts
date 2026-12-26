import {
  createRouter,
  createWebHistory,
  type RouteLocationRaw,
  type RouteRecordRaw,
  type Router,
  type RouterHistory,
} from "vue-router";
import { whenSessionEnded } from "./api";
import { applyInstancePreferences } from "./boot";
import { useSession } from "./session";

declare module "vue-router" {
  interface RouteMeta {
    /** The one authentication page a route is, when it is one. */
    auth?: "setup" | "login" | "recovery" | "device";
    /** Message key of the page title. */
    title?: string;
  }
}

const routes: RouteRecordRaw[] = [
  {
    path: "/setup",
    name: "setup",
    component: () => import("../features/auth/SetupPage.vue"),
    meta: { auth: "setup", title: "auth.setup.title" },
  },
  {
    path: "/login",
    name: "login",
    component: () => import("../features/auth/LoginPage.vue"),
    meta: { auth: "login", title: "auth.login.title" },
  },
  {
    path: "/recovery",
    name: "recovery",
    component: () => import("../features/auth/RecoveryPage.vue"),
    meta: { auth: "recovery", title: "auth.recovery.title" },
  },
  {
    // A device that is not signed in asks to act as an account; the owner
    // approves it from where they are signed in.
    path: "/authorize",
    name: "authorize",
    component: () => import("../features/auth/DeviceAuthorizationPage.vue"),
    meta: { auth: "device", title: "auth.device.title" },
  },
  {
    path: "/",
    component: () => import("../components/layout/AppShell.vue"),
    children: [
      { path: "", redirect: { name: "overview" } },
      {
        path: "overview",
        name: "overview",
        component: () => import("../features/overview/OverviewPage.vue"),
        meta: { title: "shell.nav.overview" },
      },
      {
        path: "network/ddns",
        name: "ddns",
        component: () => import("../features/network/DdnsPage.vue"),
        meta: { title: "network.ddns.title" },
      },
      {
        path: "network/cloudflare-tunnel",
        name: "cloudflare-tunnel",
        component: () => import("../features/network/CloudflareTunnelPage.vue"),
        meta: { title: "network.cloudflaretunnel.title" },
      },
      {
        path: "network/frp",
        name: "frp",
        component: () => import("../features/network/FrpPage.vue"),
        meta: { title: "network.frp.title" },
      },
      {
        path: "network/stun",
        name: "stun",
        component: () => import("../features/network/StunPage.vue"),
        meta: { title: "network.stun.title" },
      },
      {
        path: "network/forwarding",
        name: "forwarding",
        component: () => import("../features/network/ForwardingPage.vue"),
        meta: { title: "network.forwarding.title" },
      },
      {
        path: "sites/certificates",
        name: "certificates",
        component: () => import("../features/sites/CertificatesPage.vue"),
        meta: { title: "sites.certificates.title" },
      },
      {
        path: "sites/web",
        name: "web",
        component: () => import("../features/sites/WebServicesPage.vue"),
        meta: { title: "sites.web.title" },
      },
      {
        path: "sites/waf",
        name: "waf",
        component: () => import("../features/sites/WafPage.vue"),
        meta: { title: "sites.waf.title" },
      },
      {
        path: "sites/grpc",
        name: "grpc",
        component: () => import("../features/sites/GrpcPage.vue"),
        meta: { title: "sites.grpc.title" },
      },
      {
        path: "sites/tls",
        name: "tls",
        component: () => import("../features/sites/TlsPage.vue"),
        meta: { title: "sites.tls.title" },
      },
      {
        path: "services",
        name: "services",
        component: () => import("../features/services/ServicesPage.vue"),
        meta: { title: "services.page.title" },
      },
      {
        path: "system/history",
        name: "history",
        component: () => import("../features/system/HistoryPage.vue"),
        meta: { title: "system.history.title" },
      },
      {
        path: "system/ipdb",
        name: "ipdb",
        component: () => import("../features/system/IpdbPage.vue"),
        meta: { title: "system.ipdb.title" },
      },
      {
        path: "system/icons",
        name: "icons",
        component: () => import("../features/system/IconsPage.vue"),
        meta: { title: "system.icons.title" },
      },
      {
        path: "system/passkey",
        name: "passkey",
        component: () => import("../features/system/PasskeyPage.vue"),
        meta: { title: "system.passkey.title" },
      },
      {
        path: "system/third-party",
        name: "thirdParty",
        component: () => import("../features/system/ThirdPartyPage.vue"),
        meta: { title: "system.thirdParty.title" },
      },
      {
        path: "system/device-identity",
        name: "deviceIdentity",
        component: () => import("../features/system/DeviceIdentityPage.vue"),
        meta: { title: "system.deviceIdentity.title" },
      },
      {
        path: "files/storage",
        name: "storage",
        component: () => import("../features/files/StoragePage.vue"),
        meta: { title: "files.storage.title" },
      },
      {
        path: "files/files",
        name: "files",
        component: () => import("../features/files/VaultPage.vue"),
        meta: { title: "files.vault.title" },
      },
      {
        path: "files/webdav",
        name: "webdav",
        component: () => import("../features/files/WebdavPage.vue"),
        meta: { title: "files.webdav.title" },
      },
      {
        path: "files/smb",
        name: "smb",
        component: () => import("../features/files/SmbPage.vue"),
        meta: { title: "files.smb.title" },
      },
      {
        path: "files/ftp",
        name: "ftp",
        component: () => import("../features/files/FtpPage.vue"),
        meta: { title: "files.ftp.title" },
      },
      {
        path: "files/onedrive",
        name: "onedrive",
        component: () => import("../features/files/OneDrivePage.vue"),
        meta: { title: "files.onedrive.title" },
      },
      {
        path: "files/rclone",
        name: "rclone",
        component: () => import("../features/files/RclonePage.vue"),
        meta: { title: "files.rclone.title" },
      },
      {
        path: "devices/docker",
        name: "docker",
        component: () => import("../features/devices/DockerPage.vue"),
        meta: { title: "devices.docker.title" },
      },
      {
        path: "devices/wol",
        name: "wol",
        component: () => import("../features/devices/WolPage.vue"),
        meta: { title: "devices.wol.title" },
      },
      {
        path: "devices/dlna",
        name: "dlna",
        component: () => import("../features/devices/DlnaPage.vue"),
        meta: { title: "devices.dlna.title" },
      },
      {
        path: "devices/terminal",
        name: "terminal",
        component: () => import("../features/devices/TerminalPage.vue"),
        meta: { title: "devices.terminal.title" },
      },
      {
        path: "automation/schedules",
        name: "schedules",
        component: () => import("../features/automation/SchedulesPage.vue"),
        meta: { title: "automation.schedules.title" },
      },
      {
        path: "automation/mcp",
        name: "mcp",
        component: () => import("../features/automation/McpPage.vue"),
        meta: { title: "automation.mcp.title" },
      },
      {
        path: "automation/ai",
        name: "ai",
        component: () => import("../features/automation/AiPage.vue"),
        meta: { title: "automation.ai.title" },
      },
      {
        path: "system/members",
        name: "members",
        component: () => import("../features/accounts/MembersPage.vue"),
        meta: { title: "accounts.title" },
      },
      {
        path: "profile",
        name: "profile",
        component: () => import("../features/accounts/ProfilePage.vue"),
        meta: { title: "accounts.profile.title" },
      },
      {
        path: "system/sessions/:memberId",
        name: "member-sessions",
        component: () => import("../features/accounts/SessionsPage.vue"),
        meta: { title: "accounts.sessions.title" },
      },
      {
        path: "profile/sessions",
        name: "own-sessions",
        component: () => import("../features/accounts/SessionsPage.vue"),
        meta: { title: "accounts.sessions.title" },
      },
      {
        path: "system/settings",
        name: "settings",
        component: () => import("../features/settings/SettingsPage.vue"),
        meta: { title: "settings.title" },
      },
      {
        path: ":pathMatch(.*)*",
        name: "not-found",
        component: () => import("../features/shared/NotFoundPage.vue"),
        meta: { title: "shell.notFound.title" },
      },
    ],
  },
];

/** Where a sign-in leads: back to the page that asked for it, or the overview. */
export function afterSignIn(redirect: unknown): RouteLocationRaw {
  if (
    typeof redirect === "string" &&
    redirect.startsWith("/") &&
    !redirect.startsWith("//")
  )
    return redirect;
  return { name: "overview" };
}

export function createAppRouter(history: RouterHistory): Router {
  const router = createRouter({
    history,
    routes,
    scrollBehavior: () => ({ top: 0 }),
  });

  // Called once a Pinia exists: it reads the store, so it cannot be set up at import.
  const session = () => useSession();
  // True while navigation is on its way to setup, sign-in or recovery.
  let headingToAuth = false;

  router.beforeEach(async (to) => {
    const store = session();
    headingToAuth = to.meta.auth !== undefined;
    // Without the mode nothing can be decided, so a failure here stops navigation.
    // On the way to an authentication page the instance is asked afresh: that
    // is where the browser is handed the login intent a sign-in is posted with.
    await (headingToAuth ? store.refresh() : store.load());
    await applyInstancePreferences(store);
    const mode = store.mode;
    if (mode === null) throw new Error("auth_mode_unknown");

    if (to.meta.auth === "device") {
      // Until an owner exists, setup is the only page; in recovery, the guide is.
      // A browser that is signed in already acts as the account.
      if (mode !== "local-account") return { name: mode };
      return store.signedIn ? { name: "overview" } : true;
    }
    if (to.meta.auth) {
      // Until an owner exists, setup is the only page; in recovery, the guide is.
      if (mode !== "local-account")
        return to.name === mode ? true : { name: mode };
      if (store.signedIn) return { name: "overview" };
      return to.name === "login" ? true : { name: "login" };
    }
    if (mode !== "local-account") return { name: mode };
    if (!store.signedIn) {
      return {
        name: "login",
        query: to.name === "overview" ? {} : { redirect: to.fullPath },
      };
    }
    return true;
  });

  whenSessionEnded(() => {
    session().profile = null;
    const current = router.currentRoute.value;
    // A session that ends while a page is open sends back to sign-in, with a
    // way back. Not when that is where the reader is already heading: asking
    // the instance on the way there finds the same session gone.
    if (current.name && !current.meta.auth && !headingToAuth) {
      void router.replace({
        name: "login",
        query: { redirect: current.fullPath, reason: "session-ended" },
      });
    }
  });

  router.afterEach(() => void (headingToAuth = false));
  router.onError(() => void (headingToAuth = false));

  return router;
}

export const router = createAppRouter(createWebHistory());
