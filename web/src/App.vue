<script setup lang="ts">
import {
  computed,
  nextTick,
  onMounted,
  onUnmounted,
  reactive,
  ref,
  watch,
} from "vue";
import {
  api,
  authenticationTransaction,
  APIError,
  exportAudit,
  type AuditPage,
  type AuditArtifact,
  type State,
  setExpectedSession,
  type Plan,
  type Spec,
} from "./api";
import { corsDraft, corsError } from "./service-cors";
import { responseHeaderError } from "./service-response-headers";
import { ReadEpoch, PreviewGate } from "./request-gate";
import {
  parseAuthMode,
  loginPayload,
  SessionWorkspace,
  type AuthMode,
} from "./login-model";
import { SessionReadGate } from "./session-read-gate";
import ProfileView from "./ProfileView.vue";
import AccountAccessView from "./AccountAccessView.vue";
import AccountSessionsView from "./AccountSessionsView.vue";
import LocalIdentityGuide from "./LocalIdentityGuide.vue";
import { accountRoute } from "./account-access-model";
import AccountMenu from "./AccountMenu.vue";
import NavigationShell from "./NavigationShell.vue";
import NavigationIcon from "./NavigationIcon.vue";
import { destinations } from "./navigation-model";
import IPDatabaseView from "./IPDatabaseView.vue";
import DDNSView from "./DDNSView.vue";
import StunView from "./StunView.vue";
import FrontendTLSView from "./FrontendTLSView.vue";
import type { FrontendTLSRecovery } from "./frontend-tls-model";
import type { StunRecovery } from "./stun-model";
import CertificateView from "./CertificateView.vue";
import AccessLogView from "./AccessLogView.vue";
import ScheduleView from "./ScheduleView.vue";
import type { ScheduleRecovery } from "./schedule-model";
import type { AccessRecovery } from "./access-log-model";
import { MutationRegistry } from "./mutation-registry";
import { BlobArtifact } from "./download-artifact";
import ConfigurationReview from "./ConfigurationReview.vue";
import { AuditPager, type AuditRequest } from "./audit-model";
import {
  servicePayload,
  serviceDraft as freshService,
  replaceServiceDraft,
} from "./service-payload";
import { domainAuthorityASCII } from "./domain-name";
import {
  backendDNSError,
  backendDNSValidationTarget,
  backendDNSMessage,
} from "./backend-dns-model";
import {
  httpPathValid,
  httpHostValid,
  diagnosticMessage,
} from "./service-http-model";
import {
  networkDraft,
  networkValidation,
  loopbackEndpointsValid,
} from "./service-network-model";
import {
  redirectPolicyError,
  redirectPathMode,
  withRedirectPathMode,
} from "./service-redirect-model";
import { assets } from "./assets";
import {
  readPreferences,
  themes,
  locales,
  formatLocale,
  moveOrb,
  safeName,
} from "./preferences";
import { messages, type MessageKey } from "./locales";
import { useOrbAvoidance } from "./use-orb-avoidance";
import { orbPresentation } from "./orb-layout";
import themeData from "./themes.json";
import themeNameData from "./theme-names.json";
import { resolveOutcome } from "./outcome";

let saved: string | null = null;
try {
  saved = localStorage.getItem("happy.preferences");
} catch {
  /* Browser may disable preferences. */
}
const prefs = reactive(readPreferences(saved));
const t = (key: MessageKey) => messages[prefs.locale][key];
const languageNames = {
  "zh-Hans": "简体中文",
  "zh-Hant": "繁體中文",
  "lzh-Hant": "繁體文言",
  en: "English",
  fr: "Français",
  eo: "Esperanto",
};
const themeNames = computed(() => themeNameData.locales[prefs.locale]);
const dark = computed(
  () => prefs.theme === "molin" || prefs.theme === "cangqiu",
);
const currentLogo = computed(() =>
  dark.value
    ? assets.logos[
        prefs.candidate === "qilin" ? "qilinReverse" : "baizeReverse"
      ]
    : assets.logos[prefs.candidate],
);
const currentWordmark = computed(() =>
  dark.value
    ? assets.wordmarks[
        prefs.candidate === "qilin" ? "qilinReverse" : "baizeReverse"
      ]
    : assets.wordmarks[prefs.candidate],
);

watch(
  prefs,
  () => {
    try {
      localStorage.setItem("happy.preferences", JSON.stringify(prefs));
    } catch {
      /* Optional local preferences. */
    }
    document.documentElement.lang =
      prefs.locale === "lzh-Hant" ? "zh-Hant" : prefs.locale;
    for (const [k, v] of Object.entries(themeData.themes[prefs.theme])) {
      if (k !== "name" && k !== "subtitle")
        document.documentElement.style.setProperty("--" + k, v);
    }
    const icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    if (icon) icon.href = assets.icons[prefs.candidate];
  },
  { deep: true, immediate: true },
);
const authenticationSupported =
  typeof navigator !== "undefined" && !!navigator.locks;
const authMode = ref<AuthMode | "unknown">("unknown"),
  modeReading = ref(false),
  modeError = ref(false),
  username = ref(""),
  password = ref(""),
  showPassword = ref(false),
  sessionStamp = ref(""),
  sessionViewKey = ref(""),
  executingReceipt = ref("");
const modeGate = new ReadEpoch(),
  authAttempts = new ReadEpoch(),
  rootPreviewGate = new PreviewGate();
const authenticated = ref(false),
  token = ref(""),
  tab = ref<
    | "overview"
    | "history"
    | "settings"
    | "ipdb"
    | "certificates"
    | "ddns"
    | "stun"
    | "profile"
    | "accounts"
    | "sessions"
    | "schedule"
  >("overview"),
  busy = ref(false),
  errorCode = ref(""),
  notice = ref("");
const navCollapsed = ref(false),
  placeholder = ref("");
const placeholderDestination = computed(() =>
  destinations.find((d) => d.id === placeholder.value),
);
function navigate(id: string) {
  const implemented = [
    "overview",
    "ipdb",
    "certificates",
    "ddns",
    "stun",
    "schedule",
    "history",
    "settings",
    "accounts",
  ];
  if (implemented.includes(id)) {
    tab.value = id as typeof tab.value;
    placeholder.value = "";
  } else {
    tab.value = "overview";
    placeholder.value = id;
  }
}
watch(
  tab,
  () => {
    placeholder.value = "";
  },
  { flush: "sync" },
);
const pageTitle = computed(() =>
  placeholderDestination.value
    ? t(placeholderDestination.value.label)
    : t(tab.value),
);
watch(pageTitle, (value) => {
  document.title = value + " · Happy";
});
const freshState = (): State => ({
  writeBlocked: false,
  canWrite: false,
  identityVersion: 0,
  canEditProfile: false,
  canManageAccounts: false,
  snapshots: [],
  schema: 2,
  version: 0,
  appliedVersion: 0,
  services: [],
  jobs: [],
  audit: [],
  runtime: {},
});
const state = ref<State>(freshState());
const form = reactive<Spec>(freshService());
const canonicalDomainDraft = computed(() => {
  try {
    return form.httpHost ? domainAuthorityASCII(form.httpHost) : "";
  } catch {
    return "";
  }
});
const plaintextRouteMode = computed({
  get: () => form.httpPlaintext?.mode ?? "inherit",
  set: (mode: NonNullable<Spec["httpPlaintext"]>["mode"]) => {
    form.httpPlaintext = {
      mode,
      query: mode === "deny" ? "" : form.httpPlaintext?.query || "preserve",
    };
  },
});
const plaintextRouteQuery = computed({
  get: () => form.httpPlaintext?.query || "preserve",
  set: (query: "preserve" | "drop") => {
    form.httpPlaintext = { mode: form.httpPlaintext?.mode ?? "inherit", query };
  },
});

const redirecting = computed(
  () => form.kind === "http" && form.httpAction === "redirect",
);
const redirectField = computed(() =>
  redirectPolicyError(form, window.location.hostname),
);
const responseHeaderField = computed(() => responseHeaderError(form));
async function addResponseHeader() {
  if (mutationHeld.value || (form.httpResponseHeaders?.length ?? 0) >= 8)
    return;
  form.httpResponseHeaders ??= [];
  form.httpResponseHeaders.push({ name: "", value: "" });
  await nextTick();
  document
    .getElementById(
      `response-header-name-${form.httpResponseHeaders.length - 1}`,
    )
    ?.focus();
}
async function removeResponseHeader(index: number) {
  if (mutationHeld.value) return;
  form.httpResponseHeaders?.splice(index, 1);
  await nextTick();
  document
    .getElementById(
      `response-header-name-${Math.min(index, (form.httpResponseHeaders?.length ?? 0) - 1)}`,
    )
    ?.focus();
  if (!form.httpResponseHeaders?.length)
    document.getElementById("response-header-add")?.focus();
}
const rootPreviewButton = ref<HTMLButtonElement>();
const network = reactive(networkDraft());
const backendDNSActive = computed({
  get: () => form.kind === "http" && !redirecting.value && !!form.backendDNS,
  set: (value: boolean) => {
    form.backendDNS = value
      ? { resolver: "127.0.0.1:53", addresses: [] }
      : undefined;
  },
});
const backendDNSFamily = computed({
  get: () => form.backendDNS?.family ?? "ipv4",
  set: (value: "ipv4" | "ipv6" | "dual") => {
    if (form.backendDNS) {
      form.backendDNS.family = value === "ipv4" ? undefined : value;
      if (value !== "dual") form.backendDNS.preferIPv6 = undefined;
    }
  },
});
const backendIPv6Active = computed(
  () =>
    form.kind === "http" &&
    !redirecting.value &&
    (form.target.startsWith("[") ||
      (!!form.backendDNS &&
        (backendDNSFamily.value !== "ipv4" ||
          form.backendDNS.resolver.startsWith("[")))),
);
const backendDNSField = computed(() => backendDNSError(form, network));
const validationTarget = computed(() =>
  backendDNSValidationTarget(form, network),
);
const backendDNSLocked = computed(
  () =>
    (backendDNSActive.value || backendIPv6Active.value) &&
    !state.value.canConfigureBackendDNS,
);

const cors = reactive(corsDraft());
const corsField = computed(() => corsError(cors, form.kind, form.httpAction));
const serviceNameValid = computed(() =>
  /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(form.name),
);
const networkErrorField = computed(() =>
  network.enabled && form.kind !== "static"
    ? networkValidation(
        network,
        form.kind,
        form.listen,
        validationTarget.value,
        form.httpHost,
        form.backendDNS,
      )
    : null,
);
const networkFieldInvalid = (id: string) =>
  tried.value && networkErrorField.value === id;
const networkFieldDescription = (id: string) =>
  networkFieldInvalid(id) ? "network-validation" : undefined;
const networkErrorKey = computed<MessageKey>(
  () =>
    (
      ({
        listen: "networkListenInvalid",
        target: "networkTargetInvalid",
        "network-sources": "networkSourcesInvalid",
        "network-target": "networkRangeInvalid",
        "network-target6": "networkRangeInvalid",
        "network-authority": "networkAuthorityInvalid",
      }) as Record<string, MessageKey>
    )[networkErrorField.value ?? ""] ?? "network_invalid",
);
const networkLocked = computed(
  () =>
    !state.value.canConfigurePrivateNetwork &&
    (network.enabled || !!form.network),
);
const plan = ref<Plan | null>(null),
  key = ref(""),
  assistantOpen = ref(false),
  query = ref(""),
  answer = ref<unknown>(null),
  orbButton = ref<HTMLButtonElement>(),
  panel = ref<HTMLElement>(),
  nameInput = ref<HTMLInputElement>();
const mutations = reactive(new MutationRegistry());
const sessionState = new SessionReadGate();
const modulePending = computed(() => mutations.pending),
  moduleUnknown = computed(() => mutations.unknown),
  moduleAwaiting = computed(() => mutations.awaiting);
const mutationHeld = computed(
  () =>
    busy.value ||
    modulePending.value ||
    moduleUnknown.value ||
    !!uncertainPlan.value ||
    state.value.writeBlocked ||
    state.value.canWrite !== true,
);
const editingName = ref("");
const tried = ref(false),
  uncertainPlan = ref("");
const accessRecovery = ref<AccessRecovery | null>(null);
const scheduleRecovery = ref<ScheduleRecovery | null>(null);
const stunRecovery = ref<StunRecovery | null>(null);
const frontendTLSRecovery = ref<FrontendTLSRecovery | null>(null);
type ReceiptContext = {
  frontendTLSRecovery: FrontendTLSRecovery | null;
  stunRecovery: StunRecovery | null;
  scheduleRecovery: ScheduleRecovery | null;
  accessRecovery: AccessRecovery | null;
  modules: MutationRegistry["modules"];
  uncertain: string;
};
const workspace = new SessionWorkspace<ReceiptContext>(
  () => {
    mutations.signedOut();
    return {
      frontendTLSRecovery: frontendTLSRecovery.value,
      accessRecovery: accessRecovery.value,
      scheduleRecovery: scheduleRecovery.value,
      stunRecovery: stunRecovery.value,
      modules: mutations.modules,
      uncertain: uncertainPlan.value || executingReceipt.value,
    };
  },
  resetSessionViews,
  () => ({
    modules: {},
    uncertain: "",
    frontendTLSRecovery: null,
    accessRecovery: null,
    scheduleRecovery: null,
    stunRecovery: null,
  }),
);
const logoutHeld = computed(
  () =>
    busy.value ||
    modulePending.value ||
    moduleUnknown.value ||
    !!uncertainPlan.value,
);
const canSignIn = computed(() => {
  if (busy.value || modeReading.value) return false;
  try {
    loginPayload(authMode.value, {
      username: username.value,
      password: password.value,
      token: token.value,
    });
    return true;
  } catch {
    return false;
  }
});
const loginErrorText = computed(() =>
  t(
    errorCode.value === "rate_limited"
      ? "loginRateLimited"
      : errorCode.value === "auth_mode_changed"
        ? "authModeChanged"
        : errorCode.value === "session_ended"
          ? "authSessionEnded"
          : errorCode.value === "unauthorized" ||
              errorCode.value === "invalid_input"
            ? "loginRejected"
            : "loginNetworkFailed",
  ),
);
let sessionChannel: BroadcastChannel | undefined;
function broadcastSession() {
  sessionChannel?.postMessage("session-changed");
}

watch(
  [form, network, cors],
  () => {
    rootPreviewGate.invalidate();
    plan.value = null;
  },
  { deep: true },
);
const errorText = computed(() => {
  const c = errorCode.value;
  if (c === "connection_unknown" || c === "outcome_unknown")
    return t("unknown");
  return c in messages.en ? t(c as MessageKey) : t("error");
});
function onError(e: unknown) {
  const code = e instanceof APIError ? e.code : "request_failed";
  const wasSignedIn = authenticated.value;
  if (code === "unauthorized") {
    authenticated.value = false;
    plan.value = null;
  }
  errorCode.value =
    code === "unauthorized" && wasSignedIn ? "session_ended" : code;
}

watch(
  authenticated,
  (signedIn) => {
    if (!signedIn) {
      authAttempts.invalidate();
      workspace.clear();
    }
  },
  { flush: "sync" },
);
function moduleMutationState(
  source: string,
  pending: boolean,
  unknown: boolean,
  awaiting: boolean,
) {
  if (authenticated.value) mutations.state(source, pending, unknown, awaiting);
}
const historyView = ref("audit");
const auditPager = reactive(new AuditPager());
const auditDraft = reactive({
  service: "",
  action: "",
  status: "",
  from: "",
  until: "",
  limit: 25,
});
const auditDownload = reactive(new BlobArtifact());
const auditArtifact = ref<AuditArtifact | null>(null),
  auditExportBusy = ref(false);
let auditExportGeneration = 0;
const auditErrorText = computed(() =>
  auditPager.error in messages.en
    ? t(auditPager.error as MessageKey)
    : t("audit_request_failed"),
);
function clearAuditArtifact() {
  auditExportGeneration++;
  auditExportBusy.value = false;
  auditArtifact.value = null;
  auditDownload.clear();
}
function resetSessionViews(context: ReceiptContext) {
  sessionState.invalidate();
  setExpectedSession("");
  sessionStamp.value = "";
  sessionViewKey.value = "";
  state.value = freshState();
  plan.value = null;
  key.value = "";
  tried.value = false;
  for (const name of Object.keys(form))
    delete (form as unknown as Record<string, unknown>)[name];
  replaceServiceDraft(form);
  editingName.value = "";
  Object.assign(network, networkDraft());
  Object.assign(cors, corsDraft());
  query.value = "";
  answer.value = null;
  assistantOpen.value = false;
  auditPager.reset();
  clearAuditArtifact();
  Object.assign(auditDraft, {
    service: "",
    action: "",
    status: "",
    from: "",
    until: "",
    limit: 25,
  });
  frontendTLSRecovery.value = context.frontendTLSRecovery;
  accessRecovery.value = context.accessRecovery;
  scheduleRecovery.value = context.scheduleRecovery;
  stunRecovery.value = context.stunRecovery;
  mutations.modules = context.modules;
  uncertainPlan.value = context.uncertain;
  executingReceipt.value = "";
  token.value = username.value = password.value = "";
  showPassword.value = false;
  errorCode.value = notice.value = "";
  busy.value = false;
}
function publishState(loaded: State) {
  workspace.adopt(loaded);
  sessionStamp.value = workspace.stamp;
  sessionViewKey.value = workspace.stamp + "." + workspace.owner;
  setExpectedSession(workspace.stamp);
  state.value = loaded;
  tab.value = accountRoute(tab.value, loaded);
  authenticated.value = true;
}
function moduleEvents(source: string) {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState(source, pending, unknown, awaiting),
    ),
    receipt: workspace.bind((id: string) => mutations.receipt(source, id)),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind(() => onError(new APIError("unauthorized"))),
  };
}
function frontendTLSEvents() {
  return {
    ...moduleEvents("frontend-tls"),
    recovery: workspace.bind((evidence: FrontendTLSRecovery | null) => {
      frontendTLSRecovery.value = evidence;
    }),
  };
}
function stunEvents() {
  return {
    ...moduleEvents("stun"),
    recovery: workspace.bind((evidence: StunRecovery | null) => {
      stunRecovery.value = evidence;
    }),
  };
}
function scheduleEvents() {
  return {
    ...moduleEvents("schedule"),
    recovery: workspace.bind((evidence: ScheduleRecovery | null) => {
      scheduleRecovery.value = evidence;
    }),
  };
}
function accessLogEvents() {
  return {
    ...moduleEvents("access-log"),
    recovery: workspace.bind((evidence: AccessRecovery | null) => {
      accessRecovery.value = evidence;
    }),
  };
}
function accountEvents() {
  return {
    preferences: workspace.bind(() => void openAccountPreferences()),
    profile: workspace.bind(() => void openPersonalProfile()),
    accounts: workspace.bind(async () => {
      tab.value = "accounts";
      await nextTick();
      document.getElementById("access-heading")?.focus();
    }),
    sessions: workspace.bind(async () => {
      tab.value = "sessions";
      await nextTick();
      document.getElementById("sessions-heading")?.focus();
    }),
    signout: workspace.bind(() => void signOut()),
    unauthorized: workspace.bind(() => onError(new APIError("unauthorized"))),
  };
}
async function sendAudit(request: AuditRequest) {
  clearAuditArtifact();
  try {
    const page = await api<AuditPage>("audit/query", request.query);
    if (!authenticated.value || tab.value !== "history") return;
    auditPager.accept(request, page);
  } catch (e) {
    const code = e instanceof APIError ? e.code : "audit_request_failed";
    const accepted = auditPager.reject(
      request,
      code === "connection_unknown" ? "audit_request_failed" : code,
    );
    if (
      accepted &&
      code === "unauthorized" &&
      authenticated.value &&
      tab.value === "history"
    )
      onError(e);
  }
}
async function searchAudit() {
  try {
    const from = auditDraft.from ? new Date(auditDraft.from).toISOString() : "";
    const until = auditDraft.until
      ? new Date(auditDraft.until).toISOString()
      : "";
    if (from && until && from >= until) throw new Error("range");
    await sendAudit(auditPager.begin({ ...auditDraft, from, until }));
  } catch {
    auditPager.invalidate();
    auditPager.error = "invalid_audit_query";
  }
}
async function nextAudit() {
  if (!auditPager.loading && auditPager.page?.nextCursor)
    await sendAudit(auditPager.next());
}
async function previousAudit() {
  if (!auditPager.loading && auditPager.history.length)
    await sendAudit(auditPager.previous());
}
async function generateAuditExport() {
  if (!auditPager.active || auditPager.loading || auditExportBusy.value) return;
  clearAuditArtifact();
  auditExportBusy.value = true;
  const generation = auditExportGeneration;
  const page = auditPager.page;
  const query = { ...auditPager.active };
  try {
    const artifact = await exportAudit(query, prefs.locale);
    if (
      generation !== auditExportGeneration ||
      !authenticated.value ||
      tab.value !== "history" ||
      auditPager.page !== page
    )
      return;
    auditArtifact.value = artifact;
    auditDownload.replace(
      new Blob([artifact.content], { type: "text/markdown;charset=utf-8" }),
    );
  } catch (e) {
    if (generation === auditExportGeneration) {
      auditPager.error =
        e instanceof APIError ? e.code : "audit_request_failed";
      if (e instanceof APIError && e.code === "unauthorized") onError(e);
    }
  } finally {
    if (generation === auditExportGeneration) auditExportBusy.value = false;
  }
}
watch([tab, authenticated], ([current, signedIn]) => {
  if (!signedIn) {
    auditPager.reset();
    clearAuditArtifact();
    return;
  }
  if (current !== "history") {
    auditPager.invalidate();
    clearAuditArtifact();
    return;
  }
  if (!auditPager.page) void searchAudit();
});
onUnmounted(() => {
  sessionState.invalidate();
  modeGate.invalidate();
  authAttempts.invalidate();
  workspace.clear();
  sessionChannel?.close();
  auditPager.invalidate();
  clearAuditArtifact();
});
async function refresh() {
  try {
    const loaded = await sessionState.read(() => api<State>("state"));
    if (!loaded) return;
    publishState(loaded);
    reconcileReceipts();
  } catch (e) {
    onError(e);
  }
}
function reconcileReceipts() {
  // TLS receipts require exact digest/service/version readback in their typed owner.
  const moduleOutcome = mutations.reconcile(
    state.value.jobs.filter((j) => j.operation !== "http.frontend_tls"),
  );
  if (moduleOutcome) {
    notice.value = moduleOutcome;
    if (
      ["request_failed", "connection_unknown", "outcome_unknown"].includes(
        errorCode.value,
      )
    )
      errorCode.value = "";
  }
  if (uncertainPlan.value) {
    const result = resolveOutcome(uncertainPlan.value, state.value.jobs);
    if (result !== "unknown") {
      if (
        result === "succeeded" &&
        plan.value?.id === uncertainPlan.value &&
        plan.value.after.name === form.name
      )
        editingName.value = plan.value.after.name;
      notice.value = result;
      uncertainPlan.value = "";
      plan.value = null;
      errorCode.value = "";
    }
  }
}
async function restoreBrowserSession() {
  try {
    const loaded = await sessionState.read(() => api<State>("state"));
    if (loaded) {
      publishState(loaded);
      reconcileReceipts();
    }
  } catch (e) {
    if (!(e instanceof APIError && e.code === "unauthorized")) onError(e);
  }
}
async function loadAuthenticationMode(locked = false) {
  const epoch = modeGate.begin();
  modeReading.value = true;
  modeError.value = false;
  const read = async () => {
    if (!modeGate.accepts(epoch)) return false;
    const mode = parseAuthMode(await api<unknown>("auth/mode"));
    if (!modeGate.accepts(epoch)) return false;
    authMode.value = mode;
    return true;
  };
  try {
    return await (locked
      ? read()
      : authenticationTransaction(read, () => modeGate.accepts(epoch)));
  } catch {
    if (modeGate.accepts(epoch)) {
      authMode.value = "unknown";
      modeError.value = true;
    }
    return false;
  } finally {
    if (modeGate.accepts(epoch)) modeReading.value = false;
  }
}
async function retryAuthentication() {
  if (await loadAuthenticationMode()) await restoreBrowserSession();
}
async function signIn() {
  if (busy.value || modeReading.value) return;
  const attempt = authAttempts.begin();
  sessionState.invalidate();
  busy.value = true;
  errorCode.value = "";
  showPassword.value = false;
  try {
    const kind = authMode.value;
    const payload = loginPayload(kind, {
      username: username.value,
      password: password.value,
      token: token.value,
    });
    await authenticationTransaction(
      async () => {
        if (!authAttempts.accepts(attempt)) return;
        if (!(await loadAuthenticationMode(true)))
          throw new APIError("login_unavailable");
        if (!authAttempts.accepts(attempt)) return;
        if (authMode.value !== kind) throw new APIError("auth_mode_changed");
        await api("login", payload);
        if (!authAttempts.accepts(attempt)) return;
        broadcastSession();
        await refresh();
      },
      () => authAttempts.accepts(attempt),
    );
  } catch (e) {
    if (authAttempts.accepts(attempt))
      onError(
        e instanceof Error && e.message === "invalid_input"
          ? new APIError("invalid_input")
          : e,
      );
  } finally {
    if (authAttempts.accepts(attempt)) {
      password.value = "";
      token.value = "";
      showPassword.value = false;
      busy.value = false;
    }
  }
}
function profileEvents() {
  return {
    ...moduleEvents("profile"),
    history: workspace.bind(() => {
      auditPager.reset();
      clearAuditArtifact();
      Object.assign(auditDraft, {
        service: "",
        action: "identity.profile",
        status: "",
        from: "",
        until: "",
        limit: 25,
      });
      tab.value = "history";
    }),
  };
}
async function openPersonalProfile() {
  tab.value = "profile";
  await nextTick();
  document.getElementById("profile-heading")?.focus();
}
watch([() => state.value.version, () => state.value.identityVersion], () => {
  rootPreviewGate.invalidate();
  if (!uncertainPlan.value) plan.value = null;
});
async function openAccountPreferences() {
  tab.value = "settings";
  await nextTick();
  document.getElementById("theme")?.focus();
}
async function signOut() {
  if (logoutHeld.value) return;
  const ticket = workspace.ticket();
  sessionState.invalidate();
  busy.value = true;
  try {
    await authenticationTransaction(
      async () => {
        if (!workspace.accepts(ticket)) return;
        await api("logout", {});
        if (!workspace.accepts(ticket)) return;
        broadcastSession();
        authenticated.value = false;
      },
      () => workspace.accepts(ticket),
    );
  } catch (e) {
    if (workspace.accepts(ticket)) onError(e);
  } finally {
    if (workspace.accepts(ticket)) busy.value = false;
  }
}
function valid() {
  return (
    serviceNameValid.value &&
    (form.kind !== "static" ||
      /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(form.site ?? "")) &&
    (network.enabled && form.kind !== "static"
      ? networkErrorField.value === null
      : loopbackEndpointsValid(
          form.kind,
          form.listen,
          validationTarget.value,
        )) &&
    (form.kind === "static" || form.listen !== form.target)
  );
}
async function preview() {
  if (mutationHeld.value || networkLocked.value || backendDNSLocked.value)
    return;
  tried.value = true;
  errorCode.value = "";
  notice.value = "";
  if (!serviceNameValid.value) {
    errorCode.value = "invalid_spec";
    await nextTick();
    nameInput.value?.focus();
    return;
  }
  if (backendDNSField.value) {
    errorCode.value = "backend_dns_invalid";
    await nextTick();
    document.getElementById(backendDNSField.value)?.focus();
    return;
  }
  if (
    network.enabled &&
    form.kind !== "static" &&
    networkErrorField.value !== null
  ) {
    errorCode.value = "network_invalid";
    await nextTick();
    document.getElementById(networkErrorField.value ?? "network-mode")?.focus();
    return;
  }
  if (
    form.kind === "http" &&
    !httpHostValid(form.httpHost ?? "", form.listen)
  ) {
    errorCode.value = "invalid_http_host_policy";
    await nextTick();
    document.getElementById("http-host")?.focus();
    return;
  }
  if (corsField.value) {
    errorCode.value = "invalid_http_cors_policy";
    await nextTick();
    document.getElementById(corsField.value)?.focus();
    return;
  }
  if (responseHeaderField.value) {
    errorCode.value = "invalid_response_header_policy";
    await nextTick();
    document.getElementById(responseHeaderField.value)?.focus();
    return;
  }
  if (
    form.kind === "http" &&
    form.httpPlaintext?.mode === "redirect" &&
    redirecting.value
  ) {
    errorCode.value = "invalid_http_plaintext_policy";
    await nextTick();
    document.getElementById("http-plaintext-mode")?.focus();
    return;
  }
  if (redirecting.value && redirectField.value) {
    errorCode.value = "invalid_http_redirect_policy";
    await nextTick();
    document.getElementById(redirectField.value)?.focus();
    return;
  }
  if (
    form.kind === "http" &&
    !httpPathValid(
      form.httpPathPrefix ?? "",
      !redirecting.value && !!form.httpStripPrefix,
    )
  ) {
    errorCode.value = "invalid_http_path_policy";
    await nextTick();
    document.getElementById("http-path")?.focus();
    return;
  }
  if (
    form.kind === "http" &&
    form.webSocket &&
    (!Number.isInteger(form.webSocketMaxSeconds) ||
      (form.webSocketMaxSeconds ?? 0) < 1 ||
      (form.webSocketMaxSeconds ?? 0) > 3600)
  ) {
    errorCode.value = "invalid_websocket_policy";
    return;
  }
  if (
    form.kind === "udp" &&
    (!Number.isInteger(form.udpIdleSeconds) ||
      (form.udpIdleSeconds ?? 0) < 1 ||
      (form.udpIdleSeconds ?? 0) > 300 ||
      !Number.isInteger(form.udpMaxSessions) ||
      (form.udpMaxSessions ?? 0) < 1 ||
      (form.udpMaxSessions ?? 0) > 32)
  ) {
    errorCode.value = "invalid_udp_policy";
    return;
  }
  if (
    form.kind === "static" &&
    !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(form.site ?? "")
  ) {
    errorCode.value = "invalid_site";
    await nextTick();
    document.getElementById("site-id")?.focus();
    return;
  }
  if (!valid()) {
    errorCode.value = "invalid_spec";
    await nextTick();
    nameInput.value?.focus();
    return;
  }
  const ticket = workspace.ticket();
  const context = rootPreviewGate.begin(
    state.value.version,
    state.value.identityVersion ?? 0,
  );
  busy.value = true;
  try {
    const loaded = await api<Plan>(
      "preview",
      servicePayload(form, network, cors),
    );
    if (
      !workspace.accepts(ticket) ||
      !rootPreviewGate.accepts(
        context,
        state.value.version,
        state.value.identityVersion ?? 0,
      )
    )
      return;
    plan.value = loaded;
    key.value = crypto.randomUUID();
    await nextTick();
    document.getElementById("review")?.focus();
  } catch (e) {
    if (
      !workspace.accepts(ticket) ||
      !rootPreviewGate.accepts(
        context,
        state.value.version,
        state.value.identityVersion ?? 0,
      )
    )
      return;
    onError(e);
    if (
      !workspace.accepts(ticket) ||
      !rootPreviewGate.accepts(
        context,
        state.value.version,
        state.value.identityVersion ?? 0,
      )
    )
      return;
  } finally {
    if (workspace.accepts(ticket)) busy.value = false;
  }
}
async function execute() {
  if (mutationHeld.value || !plan.value) return;
  const ticket = workspace.ticket();
  busy.value = true;
  const executingPlan = plan.value.id;
  const executingName = plan.value.after.name;
  executingReceipt.value = executingPlan;
  errorCode.value = "";
  try {
    const job = await api<{ status: string; code?: string }>("execute", {
      planId: executingPlan,
      key: key.value,
      confirm: true,
    });
    if (!workspace.accepts(ticket)) return;
    executingReceipt.value = "";
    if (job.status === "succeeded") editingName.value = executingName;
    notice.value = job.status;
    errorCode.value = job.code ?? "";
    plan.value = null;
    await refresh();
  } catch (e) {
    if (!workspace.accepts(ticket)) return;
    onError(e);
    if (!workspace.accepts(ticket)) return;
    if (
      errorCode.value === "connection_unknown" ||
      errorCode.value === "outcome_unknown"
    ) {
      uncertainPlan.value = executingPlan;
    } else {
      plan.value = null;
    }
    executingReceipt.value = "";
    await refresh();
  } finally {
    if (workspace.accepts(ticket)) busy.value = false;
  }
}
async function cancel() {
  if (mutationHeld.value || !plan.value) return;
  const ticket = workspace.ticket();
  busy.value = true;
  let canceled = false;
  try {
    await api("cancel", { planId: plan.value.id });
    if (!workspace.accepts(ticket)) return;
    plan.value = null;
    canceled = true;
  } catch (e) {
    if (!workspace.accepts(ticket)) return;
    onError(e);
    if (!workspace.accepts(ticket)) return;
  } finally {
    if (workspace.accepts(ticket)) {
      busy.value = false;
      if (canceled) {
        await nextTick();
        if (workspace.accepts(ticket)) rootPreviewButton.value?.focus();
      }
    }
  }
}
function load(s: Spec) {
  if (s.kind === "ddns" || s.kind === "stun") {
    tab.value = s.kind;
    return;
  }
  if (s.kind === "ipdb" || s.kind === "certificate") {
    tab.value = s.kind === "certificate" ? "certificates" : "ipdb";
    return;
  }
  if (mutationHeld.value) return;
  replaceServiceDraft(form, s);
  editingName.value = s.name;
  Object.assign(network, networkDraft(s.network));
  Object.assign(cors, corsDraft(s.httpCORS));
  tried.value = false;
  tab.value = "overview";
  nextTick(() => nameInput.value?.focus());
}
function changeRedirectPathMode(event: Event) {
  const select = event.target as HTMLSelectElement;
  if (!mutationHeld.value)
    form.httpRedirectURL = withRedirectPathMode(
      form.httpRedirectURL ?? "",
      select.value as "fixed" | "PATH" | "path",
    );
  select.value = redirectPathMode(form.httpRedirectURL ?? "");
}
function newService(source?: Spec) {
  if (source?.kind === "stun" || source?.kind === "ddns") {
    tab.value = source.kind;
    return;
  }
  if (mutationHeld.value) return;
  replaceServiceDraft(form, source ? freshService(source, "copy") : undefined);
  Object.assign(network, networkDraft(source?.network));
  Object.assign(cors, corsDraft(source?.httpCORS));
  editingName.value = "";
  tried.value = false;
  errorCode.value = "";
  notice.value = "";
  tab.value = "overview";
  nextTick(() => nameInput.value?.focus());
}
async function ask() {
  if (
    busy.value ||
    modulePending.value ||
    moduleUnknown.value ||
    uncertainPlan.value
  )
    return;
  const ticket = workspace.ticket();
  busy.value = true;
  errorCode.value = "";
  try {
    const loaded = await api("assistant", { message: query.value });
    if (workspace.accepts(ticket)) answer.value = loaded;
  } catch (e) {
    if (!workspace.accepts(ticket)) return;
    onError(e);
    if (!workspace.accepts(ticket)) return;
  } finally {
    if (workspace.accepts(ticket)) busy.value = false;
  }
}
function closePanel() {
  assistantOpen.value = false;
  nextTick(() => orbButton.value?.focus());
}
function togglePanel() {
  if (suppressClick) {
    suppressClick = false;
    return;
  }
  assistantOpen.value = !assistantOpen.value;
  if (assistantOpen.value) nextTick(() => panel.value?.focus());
}
function outside(e: PointerEvent) {
  if (
    assistantOpen.value &&
    !panel.value?.contains(e.target as Node) &&
    !orbButton.value?.contains(e.target as Node)
  )
    closePanel();
}
function escape(e: KeyboardEvent) {
  if (e.key === "Escape" && assistantOpen.value) closePanel();
}
const orbState = computed<keyof typeof assets.orbs>(() =>
  !authenticated.value || errorCode.value === "connection_unknown"
    ? "offline"
    : busy.value || modulePending.value
      ? "running"
      : moduleUnknown.value
        ? "alert"
        : errorCode.value
          ? "failed"
          : plan.value || moduleAwaiting.value
            ? "confirm"
            : Object.values(state.value.runtime).includes("failed")
              ? "alert"
              : notice.value === "succeeded"
                ? "success"
                : "normal",
);
const orbLabel = computed(() =>
  orbState.value === "normal"
    ? t("ready")
    : orbState.value === "alert"
      ? t("attention")
      : orbState.value === "confirm"
        ? t("awaiting")
        : orbState.value === "success"
          ? t("succeeded")
          : orbState.value === "offline"
            ? t("offline")
            : orbState.value === "running"
              ? t("running")
              : t("failed"),
);
const drag = ref<{
  x: number;
  y: number;
  startX: number;
  startY: number;
} | null>(null);
let suppressClick = false;
function pointerDown(e: PointerEvent) {
  if (e.button !== 0) return;
  suppressClick = false;
  orbButton.value?.setPointerCapture(e.pointerId);
  const r = orbButton.value!.getBoundingClientRect();
  drag.value = { x: r.left, y: r.top, startX: e.clientX, startY: e.clientY };
}
function pointerMove(e: PointerEvent) {
  if (!drag.value) return;
  const dx = e.clientX - drag.value.startX,
    dy = e.clientY - drag.value.startY;
  if (Math.abs(dx) + Math.abs(dy) > 6) {
    suppressClick = true;
    drag.value.x = Math.max(
      24,
      Math.min(e.clientX - 28, window.innerWidth - 80),
    );
    drag.value.y = Math.max(
      24,
      Math.min(e.clientY - 28, window.innerHeight - 80),
    );
  }
}
function pointerUp() {
  if (drag.value && suppressClick)
    Object.assign(
      prefs,
      moveOrb(
        drag.value.x + 28,
        drag.value.y,
        window.innerWidth,
        window.innerHeight,
      ),
    );
  drag.value = null;
  requestOrbLayout(true, 0);
}
function cancelPointer() {
  drag.value = null;
  suppressClick = false;
  requestOrbLayout(true, 0);
}
const capturedOrb = computed(() =>
  drag.value && suppressClick ? { x: drag.value.x, y: drag.value.y } : null,
);
const { placement: orbPlacement, requestLayout: requestOrbLayout } =
  useOrbAvoidance(
    () => ({ edge: prefs.edge, y: prefs.y }),
    () => prefs.orb,
    () => [
      prefs.theme,
      prefs.locale,
      authenticated.value,
      tab.value,
      placeholder.value,
      navCollapsed.value,
    ],
    orbButton,
    () => capturedOrb.value !== null,
  );
function moveKey(e: KeyboardEvent) {
  if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key))
    return;
  e.preventDefault();
  if (e.key === "ArrowLeft") prefs.edge = "left";
  if (e.key === "ArrowRight") prefs.edge = "right";
  const currentY =
    orbPlacement.value?.mode === "float" ? orbPlacement.value.y : prefs.y;
  if (e.key === "ArrowUp") prefs.y = currentY - 40;
  if (e.key === "ArrowDown") prefs.y = currentY + 40;
  requestOrbLayout(
    true,
    e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0,
  );
}
const orbStyle = computed(() =>
  orbPresentation(orbPlacement.value, capturedOrb.value),
);

function date(s: string) {
  return new Intl.DateTimeFormat(formatLocale(prefs.locale), {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(new Date(s));
}
function status(s: string) {
  return s in messages.en ? t(s as MessageKey) : s;
}
onMounted(async () => {
  if (typeof BroadcastChannel !== "undefined") {
    sessionChannel = new BroadcastChannel("happy-session");
    sessionChannel.onmessage = (event) => {
      if (event.data !== "session-changed") return;
      authAttempts.invalidate();
      modeGate.invalidate();
      if (authenticated.value) authenticated.value = false;
      else workspace.clear();
      void retryAuthentication();
    };
  }
  document.addEventListener("pointerdown", outside);
  document.addEventListener("keydown", escape);
  await loadAuthenticationMode();
  await restoreBrowserSession();
});
onUnmounted(() => {
  document.removeEventListener("pointerdown", outside);
  document.removeEventListener("keydown", escape);
});
</script>

<template>
  <div
    class="shell reference-shell"
    :class="{ 'reference-rail': navCollapsed }"
  >
    <NavigationShell
      :route="placeholder || tab"
      :locale="prefs.locale"
      :logo="currentLogo"
      :can-manage-accounts="authenticated && state.canManageAccounts === true"
      @navigate="navigate"
      @collapsed="navCollapsed = $event"
    >
      <AccountMenu
        v-if="authenticated"
        :locale="prefs.locale"
        :route-key="tab"
        :key="sessionViewKey + String(state.identityVersion ?? 0)"
        :session-stamp="sessionStamp"
        :sign-out-disabled="logoutHeld"
        v-on="accountEvents()"
      />
    </NavigationShell>
    <main>
      <div class="console-topbar">
        <span class="console-connection" :class="{ connected: authenticated }"
          ><span aria-hidden="true">●</span
          >{{ t(authenticated ? "layoutSignedIn" : "layoutSignedOut") }}</span
        >
        <span class="console-scope">{{ t("scope") }}</span>
        <div class="console-preferences">
          <label for="top-theme" class="sr-only">{{ t("theme") }}</label
          ><NavigationIcon name="image" /><select
            id="top-theme"
            v-model="prefs.theme"
          >
            <option v-for="name in themes" :key="name" :value="name">
              {{ themeNames[name] }}
            </option>
          </select>
          <label for="top-locale" class="sr-only">{{ t("language") }}</label
          ><NavigationIcon name="web" /><select
            id="top-locale"
            v-model="prefs.locale"
          >
            <option v-for="name in locales" :key="name" :value="name">
              {{ languageNames[name] }}
            </option>
          </select>
        </div>
      </div>
      <div class="console-content">
        <header class="console-heading">
          <div>
            <p class="console-eyebrow">Happy · {{ t("layoutConsole") }}</p>
            <h1>{{ pageTitle }}</h1>
          </div>
          <button v-if="authenticated" :disabled="busy" @click="refresh">
            <NavigationIcon name="clock" />{{ t("refresh") }}
          </button>
        </header>
        <section v-if="placeholder" class="surface navigation-placeholder">
          <p class="caption">{{ placeholderDestination?.module }}</p>
          <h2>
            {{
              t(
                placeholderDestination?.status === "partial"
                  ? "navPartial"
                  : "navNotImplemented",
              )
            }}
          </h2>
          <p>{{ t("navBoundary") }}</p>
          <button @click="navigate('overview')">{{ t("overview") }}</button>
        </section>
        <div v-show="!placeholder">
          <div
            v-if="authenticated && errorCode"
            id="error"
            role="alert"
            class="feedback danger"
          >
            <strong>{{ errorText }}</strong
            ><code>{{ errorCode }}</code
            ><button v-if="authenticated" :disabled="busy" @click="refresh">
              {{ t("refresh") }}
            </button>
          </div>
          <p v-if="moduleUnknown" class="feedback danger" role="alert">
            {{ t("unknown") }}
            <button @click="refresh">{{ t("refresh") }}</button>
          </p>
          <p class="live" role="status" aria-live="polite">
            {{ busy ? t("pending") : notice ? status(notice) : "" }}
          </p>
          <section
            v-if="!authenticated && tab !== 'settings'"
            class="surface login"
          >
            <img
              :src="currentWordmark"
              alt="Happy / 大喜"
              width="180"
              height="64"
            />
            <h2>{{ t("authTitle") }}</h2>
            <p v-if="modeReading" role="status">{{ t("authLoading") }}</p>
            <template v-else-if="modeError || authMode === 'unknown'">
              <p role="alert">
                {{
                  t(
                    authenticationSupported
                      ? "authUnavailable"
                      : "authUnsupported",
                  )
                }}
              </p>
              <button @click="retryAuthentication">{{ t("authRetry") }}</button>
            </template>
            <p v-else-if="authMode === 'recovery'" role="alert">
              {{ t("authRecovery") }}
            </p>
            <form v-else novalidate @submit.prevent="signIn">
              <p class="muted">
                {{
                  authMode === "local-account" ? t("authLead") : t("tokenHelp")
                }}
              </p>
              <fieldset :disabled="busy">
                <template v-if="authMode === 'local-account'">
                  <label for="login-username">{{ t("authUsername") }}</label>
                  <input
                    id="login-username"
                    v-model="username"
                    autocomplete="username"
                    autocapitalize="none"
                    :spellcheck="false"
                    maxlength="48"
                    required
                  />
                  <label for="login-password">{{ t("authPassword") }}</label>
                  <input
                    id="login-password"
                    v-model="password"
                    :type="showPassword ? 'text' : 'password'"
                    autocomplete="current-password"
                    required
                  />
                  <button
                    type="button"
                    :aria-pressed="showPassword"
                    @click="showPassword = !showPassword"
                  >
                    {{
                      showPassword
                        ? t("authHidePassword")
                        : t("authShowPassword")
                    }}
                  </button>
                </template>
                <template v-else>
                  <label for="token">{{ t("token") }}</label>
                  <input
                    id="token"
                    v-model="token"
                    type="password"
                    autocomplete="current-password"
                    maxlength="256"
                    required
                  />
                </template>
                <p v-if="errorCode" role="alert" class="feedback danger">
                  {{ loginErrorText }}
                </p>
                <button class="primary" :disabled="!canSignIn">
                  {{ busy ? t("pending") : t("signIn") }}
                </button>
              </fieldset>
              <button
                v-if="errorCode"
                type="button"
                :disabled="busy"
                @click="retryAuthentication"
              >
                {{ t("authRetry") }}
              </button>
            </form>
            <LocalIdentityGuide
              v-if="!modeReading && !modeError && authMode !== 'unknown'"
              :mode="authMode"
              :locale="prefs.locale"
            />
          </section>
          <p v-if="authenticated && state.canWrite !== true" class="feedback">
            {{ t("authReadOnly") }}
          </p>
          <template v-if="authenticated && tab === 'overview'">
            <p v-if="state.writeBlocked" class="feedback danger" role="alert">
              {{ t("recovery_required") }}
            </p>
            <section class="summary">
              <div>
                <span>{{ t("version") }}</span
                ><strong>{{ state.version }}</strong>
              </div>
              <div>
                <span>{{ t("applied") }}</span
                ><strong>{{ state.appliedVersion }}</strong>
              </div>
              <button :disabled="busy" @click="refresh">
                {{ t("refresh") }}
              </button>
            </section>
            <section class="surface">
              <h2>{{ t("services") }}</h2>
              <p
                v-if="
                  !state.services.filter(
                    (s) =>
                      s.kind !== 'ipdb' &&
                      s.kind !== 'certificate' &&
                      s.kind !== 'ddns' &&
                      s.kind !== 'stun',
                  ).length
                "
                class="muted"
              >
                {{ t("empty") }}
              </p>
              <ul v-else class="services">
                <li
                  v-for="s in state.services.filter(
                    (s) =>
                      s.kind !== 'ipdb' &&
                      s.kind !== 'certificate' &&
                      s.kind !== 'ddns' &&
                      s.kind !== 'stun',
                  )"
                  :key="s.name"
                  :class="{ 'http-service': s.kind === 'http' }"
                >
                  <div>
                    <strong>{{ s.name }}</strong
                    ><code
                      >{{ (s.kind ?? "tcp").toUpperCase() }} · {{ s.listen }} →
                      {{ s.kind === "static" ? s.site : s.target }}</code
                    >
                    <p v-if="s.httpAction === 'redirect'" class="caption">
                      {{ t("redirectFixed") }} · {{ s.httpRedirectStatus }} ·
                      <code>{{ s.httpRedirectURL?.split("?")[0] }}</code>
                    </p>
                    <p v-if="s.httpPlaintext" class="caption">
                      {{ t("plaintextRoute") }}:
                      {{
                        t(
                          s.httpPlaintext.mode === "redirect"
                            ? "plaintextRedirect"
                            : s.httpPlaintext.mode === "deny"
                              ? "plaintextDeny"
                              : "plaintextInherit",
                        )
                      }}
                    </p>
                    <p v-if="s.frontendProtocol === 'https'" class="caption">
                      {{ t("frontendTLSTitle") }}
                    </p>
                    <p v-if="s.httpHost" class="caption">
                      {{ t("proxyHostRule") }}
                      <code>{{ s.httpHost }}{{ s.httpPathPrefix || "/" }}</code>
                    </p>
                    <details v-if="s.kind === 'http'" class="caption">
                      <summary>{{ t("proxyDiagnostics") }}</summary>
                      <p>
                        {{
                          t(
                            s.httpAction === "redirect"
                              ? "redirectObservationHelp"
                              : "proxyObservationHelp",
                          )
                        }}
                      </p>
                      <p v-if="state.httpDiagnostics?.[s.name]">
                        {{
                          t(
                            diagnosticMessage(
                              state.httpDiagnostics[s.name]!.code,
                            ),
                          )
                        }}
                        <code v-if="state.httpDiagnostics[s.name]!.status"
                          >HTTP
                          {{ state.httpDiagnostics[s.name]!.status }}</code
                        >
                      </p>
                      <p v-else>{{ t("proxyNotObserved") }}</p>

                      <dl
                        v-if="state.httpDiagnostics?.[s.name]"
                        class="proxy-observations"
                        data-orb-avoid
                      >
                        <div>
                          <dt>{{ t("proxyRequests") }}</dt>
                          <dd>{{ state.httpDiagnostics[s.name]!.requests }}</dd>
                        </div>
                        <div>
                          <dt>
                            {{
                              t(
                                s.httpAction === "redirect"
                                  ? "redirectResponses"
                                  : "proxyResponses",
                              )
                            }}
                          </dt>
                          <dd>
                            {{ state.httpDiagnostics[s.name]!.responses }}
                          </dd>
                        </div>
                        <div>
                          <dt>{{ t("proxyRejected") }}</dt>
                          <dd>{{ state.httpDiagnostics[s.name]!.rejected }}</dd>
                        </div>
                        <div>
                          <dt>
                            {{
                              t(
                                s.httpAction === "redirect"
                                  ? "redirectFailures"
                                  : "proxyFailures",
                              )
                            }}
                          </dt>
                          <dd>{{ state.httpDiagnostics[s.name]!.failures }}</dd>
                        </div>
                      </dl>
                      <p
                        v-if="
                          state.httpDiagnostics?.[s.name]?.at &&
                          state.httpDiagnostics[s.name]!.code !== 'no_traffic'
                        "
                      >
                        {{ t("proxyLastObserved") }}
                        <time>{{ state.httpDiagnostics[s.name]!.at }}</time>
                      </p>
                    </details>
                    <div
                      v-if="state.httpDiagnostics?.[s.name]?.backendDNS"
                      class="backend-dns-observation"
                      :data-backend-dns-service="s.name"
                      data-orb-avoid
                    >
                      <p>
                        {{ t("backendDNSStatus") }} ·
                        {{
                          t(
                            backendDNSMessage(
                              state.httpDiagnostics[s.name]!.backendDNS!.code,
                            ),
                          )
                        }}
                      </p>
                      <p
                        v-if="
                          state.httpDiagnostics[s.name]!.backendDNS!.observation
                            ?.selectedAddress
                        "
                        class="technical-wrap"
                      >
                        {{ t("backendDNSSelected") }}
                        <code>{{
                          state.httpDiagnostics[s.name]!.backendDNS!
                            .observation!.selectedAddress
                        }}</code>
                      </p>
                      <p
                        v-if="
                          state.httpDiagnostics[s.name]!.backendDNS!.observation
                        "
                        class="technical-wrap"
                      >
                        {{ t("backendDNSPins") }}
                        <code>{{
                          state.httpDiagnostics[
                            s.name
                          ]!.backendDNS!.observation!.addresses.join(", ")
                        }}</code>
                        · {{ t("backendDNSTTL") }}
                        {{
                          state.httpDiagnostics[s.name]!.backendDNS!
                            .observation!.ttlSeconds
                        }}
                        s
                      </p>
                      <p
                        v-if="
                          state.httpDiagnostics[s.name]!.backendDNS!.observation
                            ?.cnameChain?.length
                        "
                        class="technical-wrap"
                      >
                        {{ t("backendDNSChain") }}
                        <code>{{
                          state.httpDiagnostics[
                            s.name
                          ]!.backendDNS!.observation!.cnameChain!.join(" → ")
                        }}</code>
                      </p>
                      <p
                        v-if="
                          ![
                            'backend_dns_checked',
                            'backend_dns_pending',
                          ].includes(
                            state.httpDiagnostics[s.name]!.backendDNS!.code,
                          )
                        "
                        class="caption danger"
                      >
                        {{ t("backendDNSRecovery") }}
                      </p>
                    </div>
                  </div>
                  <span
                    :class="
                      state.runtime[s.name] === 'failed' ? 'danger' : 'muted'
                    "
                    >{{ status(state.runtime[s.name] ?? "unknown") }}</span
                  ><button :disabled="mutationHeld" @click="load(s)">
                    {{ t("edit") }}
                  </button>
                  <button :disabled="mutationHeld" @click="newService(s)">
                    {{ t("serviceCopy") }}
                  </button>
                </li>
              </ul>
            </section>
            <section class="surface">
              <div class="service-editor-heading">
                <h2>
                  {{ t("configure")
                  }}<span v-if="editingName"> · {{ editingName }}</span>
                </h2>
                <button
                  type="button"
                  :disabled="mutationHeld"
                  @click="newService()"
                >
                  {{ t("serviceNew") }}
                </button>
              </div>
              <p
                v-if="
                  form.kind !== 'static' &&
                  form.kind !== 'udp' &&
                  !network.enabled
                "
                class="muted"
              >
                {{ t("localHelp") }}
              </p>
              <p v-if="form.kind === 'http'" class="caption">
                {{ t("httpLimit") }}
              </p>
              <p
                v-if="form.kind === 'http'"
                class="caption"
                id="shared-http-help"
              >
                {{ t("sharedHTTPHelp") }}
              </p>
              <form novalidate @submit.prevent="preview">
                <fieldset
                  :disabled="mutationHeld || networkLocked || backendDNSLocked"
                >
                  <div class="fields">
                    <div>
                      <label for="protocol">{{ t("protocol") }}</label
                      ><select id="protocol" v-model="form.kind">
                        <option value="tcp">TCP</option>
                        <option value="udp">UDP</option>
                        <option value="http">HTTP</option>
                        <option value="static">{{ t("staticSite") }}</option>
                      </select>
                    </div>
                    <div>
                      <label for="name">{{ t("name") }}</label
                      ><input
                        id="name"
                        ref="nameInput"
                        v-model="form.name"
                        :readonly="!!editingName"
                        maxlength="48"
                        autocomplete="off"
                        :aria-invalid="tried && !serviceNameValid"
                        :aria-describedby="
                          tried && !serviceNameValid ? 'spec-help' : undefined
                        "
                        required
                      />
                    </div>
                    <div>
                      <label for="listen">{{ t("listen") }}</label
                      ><input
                        id="listen"
                        v-model="form.listen"
                        :aria-invalid="networkFieldInvalid('listen')"
                        :aria-describedby="networkFieldDescription('listen')"
                        inputmode="url"
                        spellcheck="false"
                        required
                      />
                    </div>
                    <div v-if="form.kind !== 'static'">
                      <label for="target">{{ t("target") }}</label
                      ><input
                        id="target"
                        v-model="form.target"
                        :aria-invalid="
                          networkFieldInvalid('target') ||
                          (tried && backendDNSField === 'target')
                        "
                        :aria-describedby="networkFieldDescription('target')"
                        inputmode="url"
                        spellcheck="false"
                        required
                      />
                    </div>
                  </div>

                  <div
                    v-if="form.kind === 'http' && !redirecting"
                    class="backend-dns-fields"
                  >
                    <label class="check"
                      ><input
                        id="backend-dns-enabled"
                        type="checkbox"
                        v-model="backendDNSActive"
                        :disabled="!state.canConfigureBackendDNS"
                      />{{ t("backendDNSEnable") }}</label
                    >
                    <template v-if="backendDNSActive && form.backendDNS">
                      <label for="backend-dns-family">{{
                        t("backendDNSFamily")
                      }}</label>
                      <select
                        id="backend-dns-family"
                        v-model="backendDNSFamily"
                        :aria-invalid="
                          tried && backendDNSField === 'backend-dns-family'
                        "
                        aria-describedby="backend-dns-help"
                      >
                        <option value="ipv4">{{ t("backendDNSIPv4") }}</option>
                        <option value="ipv6">{{ t("backendDNSIPv6") }}</option>
                        <option value="dual">{{ t("backendDNSDual") }}</option>
                      </select>
                      <label v-if="backendDNSFamily === 'dual'" class="check"
                        ><input
                          id="backend-dns-prefer6"
                          type="checkbox"
                          v-model="form.backendDNS.preferIPv6"
                          aria-describedby="backend-ipv6-help"
                        />{{ t("backendDNSPrefer6") }}</label
                      >
                      <label for="backend-dns-resolver">{{
                        t("backendDNSResolver")
                      }}</label>
                      <input
                        id="backend-dns-resolver"
                        v-model="form.backendDNS.resolver"
                        spellcheck="false"
                        maxlength="64"
                        :aria-invalid="
                          tried && backendDNSField === 'backend-dns-resolver'
                        "
                        aria-describedby="backend-dns-help"
                      />
                      <p id="backend-dns-help" class="caption" data-orb-avoid>
                        {{ t("backendDNSHelp") }}
                      </p>
                    </template>
                  </div>
                  <p
                    v-if="backendIPv6Active"
                    id="backend-ipv6-help"
                    class="caption"
                    data-orb-avoid
                  >
                    {{ t("backendDNSIPv6Help") }}
                  </p>
                  <fieldset
                    v-if="form.kind !== 'static'"
                    class="network-fields"
                  >
                    <legend id="network-title">{{ t("networkMode") }}</legend>
                    <select
                      id="network-mode"
                      v-model="network.enabled"
                      :disabled="!state.canConfigurePrivateNetwork"
                      aria-describedby="network-help"
                      aria-labelledby="network-title"
                    >
                      <option :value="false">{{ t("networkLoopback") }}</option>
                      <option :value="true">{{ t("networkPrivate") }}</option>
                    </select>
                    <p id="network-help" class="caption">
                      {{
                        t(
                          network.enabled
                            ? "networkHelp"
                            : "networkDefaultHelp",
                        )
                      }}
                    </p>
                    <p v-if="!state.canConfigurePrivateNetwork" class="caption">
                      {{
                        t(
                          state.privateNetworkBlocked
                            ? "network_management_policy_required"
                            : "network_owner_required",
                        )
                      }}
                    </p>
                    <template v-if="network.enabled">
                      <label for="network-sources">{{
                        t("networkSources")
                      }}</label>
                      <input
                        id="network-sources"
                        v-model="network.sources"
                        spellcheck="false"
                        :aria-invalid="networkFieldInvalid('network-sources')"
                        :aria-describedby="
                          networkFieldDescription('network-sources') ??
                          'network-help'
                        "
                      />
                      <label for="network-target">{{
                        t("networkTarget")
                      }}</label>
                      <input
                        id="network-target"
                        v-model="network.target"
                        :aria-invalid="networkFieldInvalid('network-target')"
                        :aria-describedby="
                          networkFieldDescription('network-target')
                        "
                        spellcheck="false"
                      />
                      <template
                        v-if="
                          form.kind === 'http' &&
                          backendDNSActive &&
                          backendDNSFamily === 'dual'
                        "
                      >
                        <label for="network-target6">{{
                          t("networkTarget6")
                        }}</label
                        ><input
                          id="network-target6"
                          v-model="network.target6"
                          spellcheck="false"
                          :aria-invalid="networkFieldInvalid('network-target6')"
                          :aria-describedby="
                            networkFieldDescription('network-target6') ??
                            'backend-ipv6-help'
                          "
                        />
                      </template>
                      <template v-if="form.kind === 'http'">
                        <label for="network-authority">{{
                          t("networkAuthority")
                        }}</label>
                        <input
                          id="network-authority"
                          v-model="network.authority"
                          :disabled="!!form.httpHost"
                          :aria-invalid="
                            networkFieldInvalid('network-authority')
                          "
                          :aria-describedby="
                            networkFieldDescription('network-authority')
                          "
                          spellcheck="false"
                        />
                      </template>
                      <p class="caption">{{ t("networkRisk") }}</p>
                      <p
                        v-if="tried && networkErrorField"
                        id="network-validation"
                        class="danger"
                      >
                        {{ t(networkErrorKey) }}
                      </p>
                    </template>
                  </fieldset>
                  <template v-if="form.kind === 'udp'">
                    <p class="caption">{{ t("udpHelp") }}</p>
                    <label for="udp-idle">{{ t("udpIdleSeconds") }}</label>
                    <input
                      id="udp-idle"
                      v-model.number="form.udpIdleSeconds"
                      type="number"
                      min="1"
                      max="300"
                    />
                    <label for="udp-sessions">{{ t("udpMaxSessions") }}</label>
                    <input
                      id="udp-sessions"
                      v-model.number="form.udpMaxSessions"
                      type="number"
                      min="1"
                      max="32"
                    />
                  </template>
                  <template v-if="form.kind === 'static'">
                    <label for="site-id">{{ t("siteId") }}</label>
                    <input
                      id="site-id"
                      v-model="form.site"
                      maxlength="48"
                      spellcheck="false"
                      aria-describedby="site-help"
                    />
                    <p id="site-help" class="caption">{{ t("siteHelp") }}</p>
                  </template>
                  <template v-if="form.kind === 'http'">
                    <label for="http-action">{{ t("redirectAction") }}</label>
                    <select id="http-action" v-model="form.httpAction">
                      <option value="proxy">
                        {{ t("redirectProxy") }}
                      </option>
                      <option value="redirect">
                        {{ t("redirectFixed") }}
                      </option>
                    </select>
                    <template v-if="redirecting">
                      <label for="http-redirect-url">{{
                        t("redirectURL")
                      }}</label>
                      <input
                        id="http-redirect-url"
                        v-model="form.httpRedirectURL"
                        maxlength="2048"
                        spellcheck="false"
                        autocomplete="off"
                        :aria-invalid="
                          tried && redirectField === 'http-redirect-url'
                        "
                        :aria-describedby="
                          tried && redirectField === 'http-redirect-url'
                            ? 'redirect-help redirect-validation'
                            : 'redirect-help'
                        "
                      />
                      <label for="http-redirect-path-mode">{{
                        t("redirectPathMode")
                      }}</label>
                      <select
                        id="http-redirect-path-mode"
                        :value="redirectPathMode(form.httpRedirectURL ?? '')"
                        @change="changeRedirectPathMode"
                        aria-describedby="redirect-path-help"
                      >
                        <option value="fixed">
                          {{ t("redirectPathFixed") }}
                        </option>
                        <option value="PATH">
                          {{ t("redirectPathUpper") }}
                        </option>
                        <option value="path">
                          {{ t("redirectPathLower") }}
                        </option>
                      </select>
                      <p id="redirect-path-help" class="caption" data-orb-avoid>
                        {{ t("redirectPathHelp") }}
                      </p>
                      <div class="fields">
                        <div>
                          <label for="http-redirect-status">{{
                            t("redirectStatus")
                          }}</label
                          ><select
                            id="http-redirect-status"
                            v-model="form.httpRedirectStatus"
                            :aria-invalid="
                              tried && redirectField === 'http-redirect-status'
                            "
                            aria-describedby="redirect-help"
                          >
                            <option
                              v-for="code in [301, 302, 303, 307, 308]"
                              :key="code"
                              :value="code"
                            >
                              {{ code }}
                            </option>
                          </select>
                        </div>
                        <div>
                          <label for="http-redirect-query">{{
                            t("redirectQuery")
                          }}</label
                          ><select
                            id="http-redirect-query"
                            v-model="form.httpRedirectQuery"
                            :aria-invalid="
                              tried && redirectField === 'http-redirect-query'
                            "
                            :aria-describedby="
                              tried && redirectField === 'http-redirect-query'
                                ? 'redirect-help redirect-validation'
                                : 'redirect-help'
                            "
                          >
                            <option value="drop">
                              {{ t("redirectDrop") }}
                            </option>
                            <option value="preserve">
                              {{ t("redirectPreserve") }}
                            </option>
                          </select>
                        </div>
                      </div>
                      <p id="redirect-help" class="caption" data-orb-avoid>
                        {{ t("redirectHelp") }}
                      </p>
                      <p
                        v-if="tried && redirectField"
                        id="redirect-validation"
                        class="danger"
                      >
                        {{ t("invalid_http_redirect_policy") }}
                      </p>
                      <p class="caption" data-orb-avoid>
                        {{ t("redirectRisk") }}
                      </p>
                    </template>
                    <label for="http-host">{{ t("proxyHTTPHost") }}</label>
                    <input
                      id="http-host"
                      v-model="form.httpHost"
                      maxlength="1024"
                      spellcheck="false"
                      autocomplete="off"
                      aria-describedby="http-host-help http-domain-preview"
                      :aria-invalid="
                        tried &&
                        !httpHostValid(form.httpHost ?? '', form.listen)
                      "
                    />
                    <p id="http-host-help" class="caption" data-orb-avoid>
                      {{ t("domainInputHelp") }}
                      {{ t("domainSafetyHelp") }}
                    </p>
                    <p
                      v-if="form.httpHost?.includes('*')"
                      id="http-wildcard-help"
                      class="caption"
                      data-orb-avoid
                    >
                      {{ t("wildcardHelp") }}
                    </p>
                    <p
                      v-if="form.httpHost"
                      id="http-domain-preview"
                      class="caption technical-wrap"
                      data-orb-avoid
                    >
                      {{
                        canonicalDomainDraft
                          ? t("domainCanonicalDraft")
                          : t("domainCanonicalUnavailable")
                      }}
                      <code v-if="canonicalDomainDraft">{{
                        canonicalDomainDraft
                      }}</code>
                    </p>
                    <template v-if="!redirecting">
                      <fieldset
                        class="response-headers"
                        aria-describedby="cors-help"
                      >
                        <legend>{{ t("corsTitle") }}</legend>
                        <label class="check"
                          ><input
                            id="cors-enabled"
                            type="checkbox"
                            v-model="cors.enabled"
                          />{{ t("corsEnable") }}</label
                        >
                        <p id="cors-help" class="caption" data-orb-avoid>
                          {{ t("corsHint") }}
                        </p>
                        <template v-if="cors.enabled">
                          <label for="cors-origins">{{
                            t("corsOrigins")
                          }}</label>
                          <textarea
                            id="cors-origins"
                            class="resize-none"
                            v-model="cors.origins"
                            rows="3"
                            maxlength="2407"
                            spellcheck="false"
                            autocomplete="off"
                            :aria-invalid="
                              tried && corsField === 'cors-origins'
                            "
                            :aria-describedby="
                              tried && corsField === 'cors-origins'
                                ? 'cors-error'
                                : 'cors-help'
                            "
                          />
                          <label for="cors-methods">{{
                            t("corsMethods")
                          }}</label>
                          <input
                            id="cors-methods"
                            v-model="cors.methods"
                            maxlength="64"
                            spellcheck="false"
                            autocomplete="off"
                            :aria-invalid="
                              tried && corsField === 'cors-methods'
                            "
                            :aria-describedby="
                              tried && corsField === 'cors-methods'
                                ? 'cors-error'
                                : 'cors-help'
                            "
                          />
                          <label for="cors-request-headers">{{
                            t("corsHeaders")
                          }}</label>
                          <input
                            id="cors-request-headers"
                            v-model="cors.requestHeaders"
                            maxlength="600"
                            spellcheck="false"
                            autocomplete="off"
                            :aria-invalid="
                              tried && corsField === 'cors-request-headers'
                            "
                            :aria-describedby="
                              tried && corsField === 'cors-request-headers'
                                ? 'cors-error'
                                : 'cors-help'
                            "
                          />
                          <label for="cors-expose-headers">{{
                            t("corsExposeHeaders")
                          }}</label>
                          <input
                            id="cors-expose-headers"
                            v-model="cors.exposeHeaders"
                            maxlength="600"
                            spellcheck="false"
                            autocomplete="off"
                            :aria-invalid="
                              tried && corsField === 'cors-expose-headers'
                            "
                            :aria-describedby="
                              tried && corsField === 'cors-expose-headers'
                                ? 'cors-error'
                                : 'cors-expose-help'
                            "
                          />
                          <p
                            id="cors-expose-help"
                            class="caption"
                            data-orb-avoid
                          >
                            {{ t("corsExposeHint") }}
                          </p>
                          <p
                            v-if="tried && corsField"
                            id="cors-error"
                            role="alert"
                          >
                            {{ t("invalid_http_cors_policy") }}
                          </p>
                        </template>
                        <details>
                          <summary>{{ t("corsRules") }}</summary>
                          <p class="caption">{{ t("corsHelp") }}</p>
                          <p class="caption">{{ t("corsExposeRules") }}</p>
                        </details>
                      </fieldset>
                      <fieldset
                        class="response-headers"
                        aria-describedby="response-headers-help"
                      >
                        <legend>{{ t("responseHeaders") }}</legend>
                        <p
                          id="response-headers-help"
                          class="caption"
                          data-orb-avoid
                        >
                          {{ t("responseHeadersHint") }}
                        </p>
                        <details class="response-header-rules">
                          <summary>{{ t("responseHeadersRules") }}</summary>
                          <p class="caption">{{ t("responseHeadersHelp") }}</p>
                        </details>
                        <p
                          v-if="tried && responseHeaderField"
                          id="response-header-error"
                          role="alert"
                        >
                          {{ t("invalid_response_header_policy") }}
                        </p>
                        <div
                          v-for="(row, index) in form.httpResponseHeaders"
                          :key="index"
                          class="response-header-row"
                        >
                          <div>
                            <label :for="`response-header-name-${index}`"
                              >{{ t("responseHeaderName") }}
                              {{ index + 1 }}</label
                            >
                            <input
                              :id="`response-header-name-${index}`"
                              v-model="row.name"
                              maxlength="64"
                              spellcheck="false"
                              autocomplete="off"
                              :aria-invalid="
                                tried &&
                                responseHeaderField ===
                                  `response-header-name-${index}`
                              "
                              :aria-describedby="
                                tried &&
                                responseHeaderField ===
                                  `response-header-name-${index}`
                                  ? 'response-header-error'
                                  : 'response-headers-help'
                              "
                            />
                          </div>
                          <div>
                            <label :for="`response-header-value-${index}`"
                              >{{ t("responseHeaderValue") }}
                              {{ index + 1 }}</label
                            >
                            <input
                              :id="`response-header-value-${index}`"
                              v-model="row.value"
                              maxlength="1024"
                              spellcheck="false"
                              autocomplete="off"
                              :aria-invalid="
                                tried &&
                                responseHeaderField ===
                                  `response-header-value-${index}`
                              "
                              :aria-describedby="
                                tried &&
                                responseHeaderField ===
                                  `response-header-value-${index}`
                                  ? 'response-header-error'
                                  : 'response-headers-help'
                              "
                            />
                          </div>
                          <button
                            type="button"
                            :aria-label="
                              t('responseHeaderRemove') + ' ' + (index + 1)
                            "
                            @click="removeResponseHeader(index)"
                          >
                            {{ t("responseHeaderRemove") }}
                          </button>
                        </div>
                        <button
                          id="response-header-add"
                          type="button"
                          :disabled="
                            (form.httpResponseHeaders?.length ?? 0) >= 8
                          "
                          @click="addResponseHeader"
                        >
                          {{ t("responseHeaderAdd") }}
                        </button>
                      </fieldset>
                      <label class="check"
                        ><input
                          id="http-preserve-host"
                          v-model="form.httpPreserveHost"
                          type="checkbox"
                        />{{ t("proxyPreserveHost") }}</label
                      >
                      <p class="caption" data-orb-avoid>
                        {{ t("proxyPreserveHostHelp") }}
                      </p>
                      <label for="http-forward-headers">{{
                        t("proxyForwardHeaders")
                      }}</label>
                      <select
                        id="http-forward-headers"
                        v-model="form.httpForwardHeaders"
                        aria-describedby="http-headers-help"
                      >
                        <option value="strip">
                          {{ t("proxyHeadersStrip") }}
                        </option>
                        <option value="socket-v1">
                          {{ t("proxyHeadersSocket") }}
                        </option>
                      </select>
                      <p id="http-headers-help" class="caption" data-orb-avoid>
                        {{ t("proxyHeadersHelp") }}
                      </p>
                    </template>
                    <label for="http-path">{{ t("proxyPathPrefix") }}</label>
                    <input
                      id="http-path"
                      v-model="form.httpPathPrefix"
                      spellcheck="false"
                      autocomplete="off"
                      aria-describedby="http-path-help"
                      :aria-invalid="
                        tried &&
                        !httpPathValid(
                          form.httpPathPrefix ?? '',
                          !redirecting && !!form.httpStripPrefix,
                        )
                      "
                    />
                    <label v-if="!redirecting" class="check"
                      ><input
                        v-model="form.httpStripPrefix"
                        type="checkbox"
                      />{{ t("proxyStripPrefix") }}</label
                    >
                    <p id="http-path-help" class="caption" data-orb-avoid>
                      {{ t("proxyPathHelp") }}
                    </p>
                    <label for="http-plaintext-mode">{{
                      t("plaintextRoute")
                    }}</label>
                    <select
                      id="http-plaintext-mode"
                      v-model="plaintextRouteMode"
                      aria-describedby="http-plaintext-help"
                    >
                      <option value="inherit">
                        {{ t("plaintextInherit") }}
                      </option>
                      <option value="deny">{{ t("plaintextDeny") }}</option>
                      <option value="redirect" :disabled="redirecting">
                        {{ t("plaintextRedirect") }}
                      </option>
                    </select>
                    <p id="http-plaintext-help" class="caption" data-orb-avoid>
                      {{ t("plaintextRouteHelp") }}
                    </p>
                    <template v-if="plaintextRouteMode !== 'deny'"
                      ><label for="http-upgrade-query">{{
                        t("redirectQuery")
                      }}</label
                      ><select
                        id="http-upgrade-query"
                        v-model="plaintextRouteQuery"
                      >
                        <option value="preserve">
                          {{ t("redirectPreserve") }}
                        </option>
                        <option value="drop">{{ t("redirectDrop") }}</option>
                      </select></template
                    >
                    <template v-if="!redirecting">
                      <label for="upstream-scheme">{{
                        t("upstreamScheme")
                      }}</label>
                      <select
                        id="upstream-scheme"
                        v-model="form.upstreamScheme"
                      >
                        <option value="http">HTTP</option>
                        <option value="https">HTTPS</option>
                      </select>
                      <template v-if="form.upstreamScheme === 'https'">
                        <label for="tls-name">{{ t("tlsServerName") }}</label>
                        <input
                          id="tls-name"
                          v-model="form.tlsServerName"
                          maxlength="253"
                          spellcheck="false"
                        />
                        <label for="tls-roots">{{ t("tlsRootPEM") }}</label>
                        <textarea
                          id="tls-roots"
                          class="resize-none"
                          v-model="form.tlsRootPEM"
                          maxlength="16384"
                          rows="5"
                          spellcheck="false"
                          aria-describedby="tls-help"
                        />
                        <p id="tls-help" class="caption">
                          {{ t("tlsRootHelp") }}
                        </p>
                      </template>
                      <label class="check"
                        ><input
                          id="ws"
                          v-model="form.webSocket"
                          type="checkbox"
                        />{{ t("webSocket") }}</label
                      >
                      <template v-if="form.webSocket">
                        <label for="ws-seconds">{{ t("wsMaxSeconds") }}</label>
                        <input
                          id="ws-seconds"
                          v-model.number="form.webSocketMaxSeconds"
                          type="number"
                          min="1"
                          max="3600"
                          aria-describedby="ws-help"
                        />
                        <p id="ws-help" class="caption">{{ t("wsHelp") }}</p>
                      </template>
                    </template>
                  </template>
                  <label class="check"
                    ><input v-model="form.enabled" type="checkbox" />{{
                      t("enabled")
                    }}</label
                  >
                  <p
                    v-if="
                      tried &&
                      (!serviceNameValid || (!valid() && !networkErrorField))
                    "
                    id="spec-help"
                    class="danger"
                  >
                    {{ t("invalid_spec") }}
                  </p>
                  <button
                    ref="rootPreviewButton"
                    class="primary"
                    :disabled="busy || !!uncertainPlan || state.writeBlocked"
                  >
                    {{ busy ? t("pending") : t("preview") }}
                  </button>
                </fieldset>
              </form>
            </section>
            <ConfigurationReview
              v-if="plan"
              :plan="plan"
              :locale="prefs.locale"
              :busy="busy || modulePending || moduleUnknown"
              :uncertain="!!uncertainPlan"
              @execute="execute"
              @cancel="cancel"
            />
          </template>
          <template v-else-if="authenticated && tab === 'history'">
            <section class="surface">
              <label for="history-view">{{ t("history") }}</label
              ><select id="history-view" v-model="historyView">
                <option value="audit">{{ t("auditLog") }}</option>
                <option value="access">{{ t("accessLog") }}</option>
              </select>
            </section>
            <section v-show="historyView === 'audit'" class="surface">
              <h2>{{ t("history") }}</h2>
              <p v-if="!state.jobs.length" class="muted">{{ t("noJobs") }}</p>
              <div v-else class="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>{{ t("jobId") }}</th>
                      <th>{{ t("status") }}</th>
                      <th>{{ t("version") }}</th>
                      <th>{{ t("time") }}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="job in state.jobs.slice(-100).reverse()"
                      :key="job.id"
                    >
                      <td>
                        <code>{{ job.id.slice(0, 12) }}</code>
                      </td>
                      <td>
                        {{ status(job.status) }} <code>{{ job.code }}</code>
                      </td>
                      <td>{{ job.version }}</td>
                      <td>{{ date(job.at) }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <p
                v-if="state.jobs.some((job) => job.status === 'unknown')"
                class="caption"
              >
                {{ t("unknown") }}
              </p>
              <h3>{{ t("auditLog") }}</h3>
              <p class="caption">{{ t("auditHelp") }}</p>
              <form novalidate @submit.prevent="searchAudit">
                <div class="fields">
                  <div>
                    <label for="audit-service">{{ t("auditService") }}</label
                    ><input
                      id="audit-service"
                      v-model="auditDraft.service"
                      maxlength="48"
                      autocomplete="off"
                    />
                  </div>
                  <div>
                    <label for="audit-action">{{ t("action") }}</label
                    ><select id="audit-action" v-model="auditDraft.action">
                      <option value="">{{ t("auditAll") }}</option>
                      <option
                        v-for="action in [
                          'tcp.configure',
                          'udp.configure',
                          'http.configure',
                          'static.configure',
                          'ipdb.configure',
                          'ipdb.restore',
                          'certificate.configure',
                          'certificate.restore',
                          'service.configure',
                          'identity.profile',
                          'identity.access',
                          'identity.scope',
                          'identity.sessions.self',
                          'identity.sessions.admin',
                          'identity.create',
                          'identity.password',
                          'identity.local_initialize',
                          'identity.local_recover',
                          'identity.local_resume',
                          'recovery',
                        ]"
                        :key="action"
                        :value="action"
                      >
                        {{ action }}
                      </option>
                    </select>
                  </div>
                  <div>
                    <label for="audit-status">{{ t("status") }}</label
                    ><select id="audit-status" v-model="auditDraft.status">
                      <option value="">{{ t("auditAll") }}</option>
                      <option
                        v-for="value in [
                          'running',
                          'succeeded',
                          'failed',
                          'unknown',
                        ]"
                        :key="value"
                        :value="value"
                      >
                        {{ status(value) }}
                      </option>
                    </select>
                  </div>
                  <div>
                    <label for="audit-from">{{ t("auditFrom") }}</label
                    ><input
                      id="audit-from"
                      v-model="auditDraft.from"
                      type="datetime-local"
                    />
                  </div>
                  <div>
                    <label for="audit-until">{{ t("auditUntil") }}</label
                    ><input
                      id="audit-until"
                      v-model="auditDraft.until"
                      type="datetime-local"
                    />
                  </div>
                  <div>
                    <label for="audit-limit">{{ t("auditPageSize") }}</label
                    ><select id="audit-limit" v-model.number="auditDraft.limit">
                      <option :value="25">25</option>
                      <option :value="50">50</option>
                      <option :value="100">100</option>
                    </select>
                  </div>
                </div>
                <button :disabled="auditPager.loading">
                  {{ t("auditSearch") }}
                </button>
              </form>
              <p v-if="auditPager.error" role="alert" class="danger">
                {{ auditErrorText }}
              </p>
              <p v-if="auditPager.loading" role="status">{{ t("pending") }}</p>
              <p
                v-else-if="auditPager.page && !auditPager.page.entries.length"
                role="status"
                class="muted"
              >
                {{ t("auditEmpty") }}
              </p>
              <p v-if="auditPager.page" class="caption">
                {{ t("auditSnapshot") }}:
                {{ date(auditPager.page.snapshotAt) }} ·
                {{ t("auditActiveHint") }}
              </p>
              <div
                v-if="auditPager.page?.entries.length"
                class="table-scroll"
                :aria-busy="auditPager.loading"
              >
                <table>
                  <thead>
                    <tr>
                      <th>{{ t("time") }}</th>
                      <th>{{ t("services") }}</th>
                      <th>{{ t("action") }}</th>
                      <th>{{ t("status") }}</th>
                      <th>{{ t("actor") }}</th>
                      <th>{{ t("jobId") }}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="entry in auditPager.page.entries"
                      :key="entry.id"
                    >
                      <td>{{ date(entry.at) }}</td>
                      <td>
                        {{
                          entry.service ||
                          t(
                            entry.action.startsWith("identity.sessions.")
                              ? "sessions"
                              : entry.action === "identity.profile" ||
                                  [
                                    "identity.access",
                                    "identity.scope",
                                    "identity.create",
                                    "identity.password",
                                    "identity.local_initialize",
                                    "identity.local_recover",
                                    "identity.local_resume",
                                  ].includes(entry.action)
                                ? entry.action !== "identity.profile"
                                  ? "accounts"
                                  : "profile"
                                : "auditLegacy",
                          )
                        }}
                      </td>
                      <td>
                        <code>{{ entry.action }}</code>
                      </td>
                      <td>{{ status(entry.status) }}</td>
                      <td>
                        <code>{{ entry.actor }}</code>
                      </td>
                      <td>
                        <code>{{ entry.jobId }}</code>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <div class="actions">
                <button
                  type="button"
                  :disabled="auditPager.loading || !auditPager.history.length"
                  @click="previousAudit"
                >
                  {{ t("auditPrevious") }}
                </button>
                <button
                  type="button"
                  :disabled="auditPager.loading || !auditPager.page?.nextCursor"
                  @click="nextAudit"
                >
                  {{ t("auditNext") }}
                </button>
                <button
                  type="button"
                  :disabled="
                    auditPager.loading || !auditPager.active || auditExportBusy
                  "
                  @click="generateAuditExport"
                >
                  {{ auditExportBusy ? t("pending") : t("auditExport") }}
                </button>
              </div>
              <section
                v-if="auditArtifact"
                :aria-label="t('auditExportPreview')"
              >
                <h4>{{ t("auditExportPreview") }}</h4>
                <p role="status">{{ t("auditExportReady") }}</p>
                <a
                  class="download-link"
                  :href="auditDownload.url"
                  :download="auditArtifact.filename"
                  >{{ t("auditDownload") }}</a
                >
                <pre>{{ auditArtifact.content }}</pre>
              </section>
              <h3>{{ t("snapshots") }}</h3>
              <div
                v-for="snapshot in state.snapshots.slice(-10).reverse()"
                :key="snapshot.version"
              >
                <p>{{ t("version") }} {{ snapshot.version }}</p>
                <button
                  v-for="s in snapshot.services"
                  :key="s.name"
                  @click="load(s)"
                >
                  {{
                    t(
                      s.kind === "certificate"
                        ? "certificates"
                        : s.kind === "ipdb"
                          ? "ipdbHistory"
                          : "edit",
                    )
                  }}
                  · {{ s.name }}
                </button>
              </div>
            </section>
          </template>
          <section v-else-if="tab === 'settings'" class="surface settings">
            <h2>{{ t("settings") }}</h2>
            <div class="fields">
              <div>
                <label for="theme">{{ t("theme") }}</label
                ><select id="theme" v-model="prefs.theme">
                  <option v-for="name in themes" :key="name" :value="name">
                    {{ themeNames[name] }}
                  </option>
                </select>
              </div>
              <div>
                <label for="language">{{ t("language") }}</label
                ><select id="language" v-model="prefs.locale">
                  <option
                    v-for="locale in locales"
                    :key="locale"
                    :value="locale"
                  >
                    {{ languageNames[locale] }}
                  </option>
                </select>
              </div>
              <div>
                <label for="candidate">{{ t("candidate") }}</label
                ><select id="candidate" v-model="prefs.candidate">
                  <option value="qilin">{{ t("qilin") }}</option>
                  <option value="baize">{{ t("baize") }}</option>
                </select>
              </div>
              <div>
                <label for="assistant-name">{{ t("assistantName") }}</label
                ><input
                  id="assistant-name"
                  :value="prefs.name"
                  maxlength="64"
                  :placeholder="t('assistant')"
                  @input="
                    prefs.name = safeName(
                      ($event.target as HTMLInputElement).value,
                    )
                  "
                />
              </div>
              <div>
                <label for="position">{{ t("position") }}</label
                ><select id="position" v-model="prefs.edge">
                  <option value="left">{{ t("left") }}</option>
                  <option value="right">{{ t("right") }}</option>
                </select>
              </div>
            </div>
            <label class="check"
              ><input v-model="prefs.orb" type="checkbox" />{{
                t("orb")
              }}</label
            >
            <p class="muted">{{ t("hideHelp") }}</p>
            <button v-if="!prefs.orb" @click="prefs.orb = true">
              <img :src="assets.orbs.restore" alt="" width="24" height="24" />{{
                t("restore")
              }}
            </button>
            <p class="caption">{{ t("candidate") }} · {{ t("testAdapter") }}</p>
          </section>
          <ScheduleView
            v-if="authenticated"
            :key="sessionViewKey + '-schedule'"
            v-show="tab === 'schedule'"
            :active="tab === 'schedule'"
            :state="state"
            :locale="prefs.locale"
            :blocked="busy || !!uncertainPlan || moduleUnknown || modulePending"
            :recovery="scheduleRecovery"
            v-on="scheduleEvents()"
          />
          <AccessLogView
            v-if="authenticated"
            :key="sessionViewKey + '-access-log'"
            v-show="tab === 'history' && historyView === 'access'"
            :active="tab === 'history' && historyView === 'access'"
            :state="state"
            :locale="prefs.locale"
            :blocked="busy || !!uncertainPlan || moduleUnknown || modulePending"
            :recovery="accessRecovery"
            v-on="accessLogEvents()"
          />
          <IPDatabaseView
            v-if="authenticated"
            :key="sessionViewKey + '-ipdb'"
            v-show="tab === 'ipdb'"
            :state="state"
            :locale="prefs.locale"
            :blocked="busy || !!uncertainPlan || moduleUnknown || modulePending"
            v-on="moduleEvents('ipdb')"
          />
          <FrontendTLSView
            v-if="authenticated && state.canManageAccounts"
            :key="sessionViewKey + '-frontend-tls'"
            v-show="tab === 'overview'"
            :active="tab === 'overview'"
            :state="state"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              !!plan ||
              Object.entries(mutations.modules).some(
                ([id, m]) =>
                  id !== 'frontend-tls' &&
                  (m.pending || m.unknown || m.awaiting),
              )
            "
            :recovery="frontendTLSRecovery"
            v-on="frontendTLSEvents()"
          />
          <StunView
            v-if="authenticated"
            :key="sessionViewKey + '-stun'"
            v-show="tab === 'stun'"
            :active="tab === 'stun'"
            :state="state"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              Object.entries(mutations.modules).some(
                ([id, m]) => id !== 'stun' && (m.pending || m.unknown),
              )
            "
            :recovery="stunRecovery"
            v-on="stunEvents()"
          />
          <DDNSView
            v-if="authenticated"
            :key="sessionViewKey + '-ddns'"
            v-show="tab === 'ddns'"
            :state="state"
            :locale="prefs.locale"
            :blocked="busy || !!uncertainPlan || moduleUnknown || modulePending"
            v-on="moduleEvents('ddns')"
          />
          <CertificateView
            :active="tab === 'certificates'"
            v-if="authenticated"
            :key="sessionViewKey + '-certificate'"
            v-show="tab === 'certificates'"
            :state="state"
            :locale="prefs.locale"
            :blocked="busy || !!uncertainPlan || moduleUnknown || modulePending"
            v-on="moduleEvents('certificate')"
          />
          <AccountAccessView
            v-if="authenticated"
            :key="sessionViewKey + '-accounts'"
            v-show="tab === 'accounts'"
            :active="tab === 'accounts'"
            :state="state"
            :locale="prefs.locale"
            :blocked="busy || !!uncertainPlan || moduleUnknown || modulePending"
            v-on="moduleEvents('accounts')"
          />
          <AccountSessionsView
            v-if="authenticated"
            :key="sessionViewKey + '-sessions'"
            v-show="tab === 'sessions'"
            :active="tab === 'sessions'"
            :state="state"
            :locale="prefs.locale"
            :blocked="busy || !!uncertainPlan || moduleUnknown || modulePending"
            v-on="moduleEvents('sessions')"
          />
          <ProfileView
            v-if="authenticated"
            :key="sessionViewKey + '-profile'"
            v-show="tab === 'profile'"
            :active="tab === 'profile'"
            :state="state"
            :locale="prefs.locale"
            :blocked="busy || !!uncertainPlan || moduleUnknown || modulePending"
            v-on="profileEvents()"
          />
          <footer>{{ t("scope") }} · {{ t("incomplete") }}</footer>
        </div>
      </div>
    </main>
    <div
      v-if="prefs.orb && orbPlacement?.mode === 'docked' && capturedOrb"
      class="orb-dock-placeholder"
      aria-hidden="true"
    ></div>
    <button
      v-if="prefs.orb"
      ref="orbButton"
      class="orb"
      :class="{ 'orb-docked': orbPlacement?.mode === 'docked' }"
      :style="orbStyle"
      :aria-label="
        (prefs.name || t('assistant')) +
        ' · ' +
        orbLabel +
        ' · ' +
        (assistantOpen ? t('close') : t('openPanel'))
      "
      :aria-expanded="assistantOpen"
      aria-controls="assistant-panel"
      @click="togglePanel"
      @pointerdown="pointerDown"
      @pointermove="pointerMove"
      @pointerup="pointerUp"
      @pointercancel="cancelPointer"
      @keydown="moveKey"
    >
      <img :src="assets.orbs[orbState]" alt="" width="56" height="56" />
    </button>
    <aside
      v-if="assistantOpen && prefs.orb"
      id="assistant-panel"
      ref="panel"
      class="assistant-panel"
      :class="prefs.edge"
      tabindex="-1"
      :aria-label="prefs.name || t('assistant')"
    >
      <header>
        <div class="assistant-title">
          <img :src="currentLogo" alt="" width="32" height="32" />
          <h2>{{ prefs.name || t("assistant") }}</h2>
        </div>
        <button @click="closePanel">{{ t("close") }}</button>
      </header>
      <div class="assistant-body">
        <p class="badge">{{ t("testAdapter") }}</p>
        <p>{{ t("assistant_readonly") }}</p>
        <form novalidate @submit.prevent="ask">
          <label for="query">{{ t("message") }}</label
          ><textarea
            id="query"
            v-model="query"
            maxlength="4000"
            rows="3"
            style="resize: none"
          ></textarea
          ><button class="primary" :disabled="busy || !authenticated">
            {{ busy ? t("pending") : t("query") }}
          </button>
        </form>
        <pre v-if="answer" class="evidence">{{
          JSON.stringify(answer, null, 2)
        }}</pre>
        <p>{{ t("hideHelp") }}</p>
        <button
          @click="
            prefs.orb = false;
            assistantOpen = false;
          "
        >
          <img :src="assets.orbs.closed" alt="" width="24" height="24" />{{
            t("hide")
          }}
        </button>
      </div>
    </aside>
  </div>
</template>
