<script setup lang="ts">
import CloudflareOperation from "./CloudflareOperation.vue";
import type { CloudflareFlow } from "./cloudflare-operation-controller";
import {
  cloudflareRequest as sendCloudflareRequest,
  type CloudflareContext,
} from "./cloudflare-operation-api";
import LocalAIConversation from "./LocalAIConversation.vue";
import CloudAIConsent from "./CloudAIConsent.vue";
import { cloudAIRequest } from "./cloud-ai-api";
import type { CloudRequest } from "./cloud-ai-model";
import AssistantEvents from "./AssistantEvents.vue";
import { localAIRequest as sendLocalAIRequest } from "./local-ai-api";
import { decodeLocalAIContext, type LocalAIContext } from "./local-ai-model";
import {
  assistantCommandText,
  assistantHTTPSProof,
  assistantServiceReviewMatches,
  assistantServiceSelectable,
  resolveAssistantService,
  resolveAssistantServiceStatus,
  type AssistantServiceMutation,
  assistantServiceInverse,
  assistantSameApprovedTCPIdle,
  assistantTCPIdleAllowed,
  parseAssistantCommand,
  previewAssistantPreference,
  preferencePreviewCurrent,
  assistantPreferenceInverse,
  type AssistantReversiblePreferenceChange,
  type PreferencePreview,
} from "./assistant-operation-model.ts";
import { assistantEventText } from "./assistant-event-locales.ts";
import { assistantServiceEvidence } from "./assistant-service-evidence.ts";
import { assistantOperationText } from "./assistant-operation-locales.ts";
import { mcpMessages } from "./mcp-locales";
import MCPManagement from "./MCPManagement.vue";
import {
  mcpAssistantCopy,
  mcpAssistantDisconnectCopy,
  mcpAssistantResourceCopy,
} from "./mcp-external-locales";
import type { AssistantExternalMode } from "./mcp-external-api";
import { mcpRequest as sendMCPRequest } from "./mcp-api";
import {
  decodeMCPRecoveryState,
  decodeMCPContext,
  sameMCPContext,
  assertMCPStateBoundary,
  assertMCPAuditEntries,
  type MCPContext,
  type MCPRequest,
  type MCPRecoveryState,
} from "./mcp-model";

import ServiceBulkStop from "./ServiceBulkStop.vue";
import ServiceConfigExport from "./ServiceConfigExport.vue";
import { bulkStopText } from "./service-bulk-stop-locales";
import { exportAllAudit, type AuditFullArtifact } from "./audit-full-export.ts";
import {
  auditFullFilter,
  auditFullDraftMatches,
} from "./audit-full-export-ui.ts";
import {
  ordinaryTCP,
  tcpResourceField,
  tcpResourceRequiresStop,
  tcpResourceEffective,
} from "./tcp-resource-model.ts";
import ForwardingDiagnostics from "./ForwardingDiagnostics.vue";
import StorageCapacityView from "./StorageCapacityView.vue";
import RunningBuildView from "./RunningBuildView.vue";
import {
  runningBuildCommands,
  runningBuildMessages,
} from "./running-build-locales";
import type { StateReadStatus } from "./forwarding-diagnostics";
import BusinessAuthEditor from "./BusinessAuthEditor.vue";
import StaticSitePolicyEditor from "./StaticSitePolicyEditor.vue";
import { businessAuthError } from "./business-auth-model";
import { staticPolicyError } from "./static-site-policy";
import {
  serviceReceipt,
  serviceReceiptJob,
  serviceReceiptOutcome,
  type ServiceReceipt,
} from "./service-receipt";
import BackendPoolForm from "./BackendPoolForm.vue";
import BackendPoolStatus from "./BackendPoolStatus.vue";
import { backendPoolError } from "./backend-pool-model";
import {
  computed,
  nextTick,
  onMounted,
  onUnmounted,
  reactive,
  ref,
  shallowRef,
  toRaw,
  watch,
} from "vue";
import {
  api,
  readRunningBuild,
  fileManagementRequest,
  ownedFoldersList,
  ownedFoldersCreate,
  ownedFoldersMove,
  ownedFoldersMoveFile,
  ownedFoldersRename,
  ownedFoldersRenameFile,
  ownedFoldersSetTrashed,
  ownedFoldersUpload,
  ownedFoldersDownload,
  previewMountedMedia,
  writeMountedMedia,
  cancelMountedMedia,
  type MountedMediaReview,
  wafManagementRequest,
  ftpManagementRequest,
  terminalManagementRequest,
  dockerManagementRequest,
  cloudflaredManagementRequest,
  deviceIdentityRequest,
  managementHeaders,
  authenticationTransaction,
  APIError,
  exportAudit,
  type AuditPage,
  type AuditArtifact,
  type AuditExportFormat,
  type State,
  setExpectedSession,
  type Plan,
  type Spec,
  type Job,
} from "./api";
import HTTPTextEditor from "./HTTPTextEditor.vue";
import {
  textDraft,
  replaceTextDraft,
  textErrorField,
  textBodyBytes,
} from "./http-text-model";
import { isHTTPProxy, isHTTPTextAction } from "./service-http-model";
import HTTPTransferEditor from "./HTTPTransferEditor.vue";
import {
  transferDraft,
  replaceTransferDraft,
  transferErrorField,
} from "./http-transfer-model";
import { corsDraft, corsError } from "./service-cors";
import { responseHeaderError } from "./service-response-headers";
import { ReadEpoch, PreviewGate } from "./request-gate";
import {
  parseAuthMode,
  loginPayload,
  SessionWorkspace,
  fileBrowserCapability,
  type AuthMode,
} from "./login-model";
import { SessionReadGate } from "./session-read-gate";
import ProfileView from "./ProfileView.vue";
import AccountAccessView from "./AccountAccessView.vue";
import WebDAVManagement from "./WebDAVManagement.vue";
import {
  parseWebDAVRecovery,
  webdavReceiptJob,
  sameWebDAVReceipt,
  type WebDAVReceipt,
  type WebDAVContext,
} from "./webdav-model";
import RcloneManagement from "./RcloneManagement.vue";
import OneDriveManagement from "./OneDriveManagement.vue";
import {
  rcloneRequest,
  consumeRcloneSourceRefusal,
  loadRcloneFiles,
  downloadRcloneResult,
} from "./rclone-api";
import {
  decodeRcloneRecovery,
  rcloneRecoveryKey,
  rcloneReceiptDecoder,
  type RcloneRecovery,
  type RcloneTransport,
} from "./rclone-model";
import CloudflaredManagement from "./CloudflaredManagement.vue";
import { parsePasskeyJSON } from "./passkey-json";
import {
  sameCloudflaredContext,
  decodeCloudflaredStatus,
  decodeCloudflaredReview,
  cloudflaredSourceOptions,
  cloudflaredEvidence,
  cloudflaredEvidenceKey,
  decodeCloudflaredEvidence,
  mergeCloudflaredRecovery,
  cloudflaredReceiptJob,
  validateCloudflaredRequest,
  decodeCloudflaredCancelled,
  type CloudflaredContext,
  type CloudflaredTransport,
  type CloudflaredEvidence,
  type CloudflaredStatus,
  type CloudflaredReviewExpected,
  type CloudflaredJob,
} from "./cloudflared-model";
import DockerManagement from "./DockerManagement.vue";
import {
  sameDockerContext,
  decodeDockerEvidence,
  mergeDockerRecovery,
  dockerEvidenceKey,
  decodeDockerReceipt,
  currentDockerSettlement,
  decodeDockerJob,
  type DockerContext,
  type DockerRequest,
  type DockerEvidence,
} from "./docker-model";
import DeviceIdentityManagement from "./DeviceIdentityManagement.vue";
import DeviceAuthorizationRequest from "./DeviceAuthorizationRequest.vue";
import {
  sameDeviceContext,
  decodeDeviceEvidence,
  mergeDeviceRecovery,
  deviceEvidenceKey,
  deviceReceiptJob,
  type DeviceContext,
  type DeviceEvidence,
  type DeviceTransport,
} from "./device-identity-model";
import TerminalManagement from "./TerminalManagement.vue";
import {
  sameTerminalContext,
  mergeTerminalRecovery,
  terminalEvidenceSame,
  decodeTerminalEvidence,
  terminalReceiptJob,
  type TerminalContext,
  type TerminalTransport,
  type TerminalRecovery,
  type TerminalEvidence,
} from "./terminal-model";
import PasskeyManagement from "./PasskeyManagement.vue";
import PasskeyLogin from "./PasskeyLogin.vue";
import {
  passkeyRequest,
  verifyPasskeyNotAcceptedProof,
  type PasskeyNotAcceptedProof,
} from "./passkey-api";
import {
  decodePasskeyRecovery,
  passkeyRecoveryKey,
  passkeyReceiptDecoder,
  type PasskeyRecovery,
  type PasskeyTransport,
} from "./passkey-model";
import { passkeyMessages } from "./passkey-locales";
import FTPManagement from "./FTPManagement.vue";
import {
  ftpCopy,
  ftpEvidenceKey,
  ftpEvidenceSame,
  ftpReceiptJob,
  restoreFTPRecovery,
  type FTPContext,
  type FTPEvidenceKey,
  type FTPRecovery,
  type FTPReceipt,
} from "./ftp-model";
import WAFManagement from "./WAFManagement.vue";
import {
  wafCopy,
  wafSame,
  wafContextSame,
  wafReceiptKey,
  wafReceiptJob,
  restoreWAFRecovery,
  canPrepareRestartRecovery,
  wafDefiniteRejection,
  type WAFContext,
  type WAFEvidenceKey,
  type WAFRecovery,
  type WAFRequest,
  type WAFRestartRecoveryIntent,
} from "./waf-model";
import DLNAManagement from "./DLNAManagement.vue";
import {
  dlnaCopy,
  dlnaEvidenceKey,
  dlnaEvidenceSame,
  dlnaReceiptJob,
  restoreDLNARecovery,
  type DLNARecovery,
  type DLNAContext,
  type DLNAEvidenceKey,
} from "./dlna-model";
import OIDCManagement from "./OIDCManagement.vue";
import OIDCLogin from "./OIDCLogin.vue";
import { parseAccountsState, type AccountsState } from "./account-access-model";
import {
  oidcReceiptJob,
  oidcDefiniteRejection,
  sameOIDCContext,
  type OIDCSessionContext,
} from "./oidc-model";
import AccountSessionsView from "./AccountSessionsView.vue";
import LocalIdentityGuide from "./LocalIdentityGuide.vue";
import FirstRunSetup from "./FirstRunSetup.vue";
import { accountRoute } from "./account-access-model";
import AccountMenu from "./AccountMenu.vue";
import NavigationShell from "./NavigationShell.vue";
import NavigationIcon from "./NavigationIcon.vue";
import { destinations } from "./navigation-model";
import {
  jobHistoryPage as projectJobHistory,
  jobHistoryStatuses,
  type JobHistoryCriteria,
} from "./job-history-model";
import { renderJobPageCSV, type JobPageCSV } from "./job-history-export";
import IPDatabaseView from "./IPDatabaseView.vue";
import GrpcView from "./GrpcView.vue";
import {
  assertGrpcStateBoundary,
  type GrpcRecovery,
  type GrpcContext,
} from "./grpc-model";
import { grpcMessages } from "./grpc-locales";
import WOLView from "./WOLView.vue";
import OwnedFoldersPane from "./OwnedFoldersPane.vue";
import DSMReadback from "./DSMReadback.vue";
import type {
  FolderCreate,
  FolderMove,
  FolderMoveFile,
  FolderRename,
  FolderRenameFile,
  FolderTrashFile,
} from "./owned-folders-model.ts";
import FileBrowserView from "./FileBrowserView.vue";
import SMBNativePanel from "./SMBNativePanel.vue";
import FRPDashboard from "./FRPDashboard.vue";
import { createFileTransport } from "./file-browser-api";
import type {
  FileRecovery,
  FileState,
  FileTransport,
} from "./file-browser-model";
import type { WOLRecovery } from "./wol-model";
import DDNSView from "./DDNSView.vue";
import CloudflareConfigForm from "./CloudflareConfigForm.vue";
import {
  cloudflareProposal,
  cloudflarePlanMatches,
  type CloudflareProposal,
} from "./cloudflare-config-model";
import { cloudflareConfigText } from "./cloudflare-config-locales";
import StunView from "./StunView.vue";
import FrontendTLSView from "./FrontendTLSView.vue";
import type {
  FrontendTLSRecovery,
  FrontendTLSState,
} from "./frontend-tls-model";
import type { StunRecovery } from "./stun-model";
import CertificateView from "./CertificateView.vue";
import AccessLogView from "./AccessLogView.vue";
import ScheduleView from "./ScheduleView.vue";
import IconLibraryView from "./IconLibraryView.vue";
import { verifiedIconPNG } from "./icon-png-download";
import type { IconRecovery, IconState } from "./icon-library-model";
import type { ScheduleRecovery } from "./schedule-model";
import type { AccessRecovery } from "./access-log-model";
import { receiptEvidence, type ReceiptEvidence } from "./receipt-proof";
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
  readPreferenceStorage,
  type Locale,
  themes,
  locales,
  formatLocale,
  moveOrb,
  safeName,
} from "./preferences";
import { messages, prepareCentralLocale, type MessageKey } from "./locales";
import { createLatestLocaleChoice } from "./central-locale-runtime";
import { iconMessages } from "./icon-library-locales";
import {
  isServiceWorkspaceRoute,
  serviceWorkspaceRoute,
  workspaceServices,
  workspaceDefaultKind,
  configurationResult,
  type ServiceWorkspaceRoute,
  type ServiceConfigurationResult,
} from "./service-workspace";
import {
  serviceInventory,
  matchingServices,
  serviceConfiguration,
  historyComparisonFields,
  type ServiceInventoryFilter,
} from "./service-inventory";
import { useOrbAvoidance } from "./use-orb-avoidance";
import { orbPresentation } from "./orb-layout";
import themeData from "./themes.json";
import themeNameData from "./theme-names.json";

const props = defineProps<{ initialPreferences?: { raw: string | null } }>();
const saved = props.initialPreferences
  ? props.initialPreferences.raw
  : readPreferenceStorage();
const prefs = reactive(readPreferences(saved));
const selectedLocale = computed({
  get: () => prefs.locale,
  set: (locale: Locale) => void chooseLocale(locale),
});
const localeLoading = ref<Locale | null>(null);
const localeFailure = ref<Locale | null>(null);
const localeChoice = createLatestLocaleChoice(
  prepareCentralLocale,
  () => prefs.locale,
  (locale) => {
    prefs.locale = locale;
  },
);
async function chooseLocale(locale: Locale) {
  if (!locales.includes(locale)) return;
  localeLoading.value = locale;
  localeFailure.value = null;
  const outcome = await localeChoice.select(locale);
  if (outcome === "superseded") return;
  localeLoading.value = null;
  localeFailure.value = outcome === "failed" ? locale : null;
}
onUnmounted(() => localeChoice.dispose());
const preferenceRevision = ref(0);
const preferencesStored = ref(true);
let preferencePersistedRaw = saved;
let lastOrb = prefs.orb;
const orbStorageConflict = ref(false);
const orbRetry = shallowRef<{
  expected: string;
  baseline: string | null;
  ticket: ReturnType<typeof workspace.ticket>;
  identity: number | undefined;
} | null>(null);
// Apply appearance changes locally even if saving fails. Reject an already
// changed snapshot before writing; localStorage has no atomic compare-and-set.
function savePreferencesSnapshot(
  expected: string,
  baseline: string | null,
  isVisibilityChange = false,
) {
  const current = localStorage.getItem("happy.preferences");
  if (current !== expected) {
    if (current !== baseline) {
      if (isVisibilityChange) orbStorageConflict.value = true;
      throw Error("preference_storage_changed");
    }
    localStorage.setItem("happy.preferences", expected);
    if (localStorage.getItem("happy.preferences") !== expected)
      throw Error("preference_readback_mismatch");
  }
  preferencePersistedRaw = expected;
}
function retryOrbSave() {
  const pending = orbRetry.value;
  if (
    !pending ||
    !authenticated.value ||
    !workspace.accepts(pending.ticket) ||
    pending.identity !== state.value.identityVersion ||
    pending.expected !== JSON.stringify(prefs) ||
    pending.baseline !== preferencePersistedRaw
  )
    return;
  try {
    savePreferencesSnapshot(pending.expected, pending.baseline, true);
    orbRetry.value = null;
    preferencesStored.value = true;
  } catch {
    if (orbStorageConflict.value) orbRetry.value = null;
  }
}

let assistantAlreadyPersistedSnapshot: string | null = null;
let preferenceWriteGuard: { raw: string | null } | null =
  props.initialPreferences ? { raw: saved } : null;
const preferenceStorageBaseline = new WeakMap<
  PreferencePreview,
  string | null
>();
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
    const verifyVisibility = lastOrb !== prefs.orb || !!orbRetry.value;
    lastOrb = prefs.orb;
    const guard = preferenceWriteGuard;
    preferenceWriteGuard = null;
    const alreadyPersisted = assistantAlreadyPersistedSnapshot;
    assistantAlreadyPersistedSnapshot = null;
    try {
      if (guard && localStorage.getItem("happy.preferences") !== guard.raw)
        throw Error("preference_storage_changed");
      const serialized = JSON.stringify(prefs);
      if (verifyVisibility && serialized !== alreadyPersisted) {
        orbRetry.value = null;
        orbStorageConflict.value = false;
        savePreferencesSnapshot(serialized, preferencePersistedRaw, true);
      } else if (serialized !== alreadyPersisted) {
        if (orbStorageConflict.value) throw Error("preference_storage_changed");
        savePreferencesSnapshot(serialized, preferencePersistedRaw);
      }
      preferencesStored.value = true;
      orbRetry.value = null;
      orbStorageConflict.value = false;
    } catch {
      preferencesStored.value = false;
      if (verifyVisibility && authenticated.value && !orbStorageConflict.value)
        orbRetry.value = {
          expected: JSON.stringify(prefs),
          baseline: preferencePersistedRaw,
          ticket: workspace.ticket(),
          identity: state.value.identityVersion,
        };
    }
    preferenceRevision.value++;
    document.documentElement.lang = prefs.locale;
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
const oidcIntentEpoch = ref(0),
  oidcAccounts = ref<AccountsState | null>(null);
const authMode = ref<AuthMode | "unknown">("unknown"),
  modeReading = ref(false),
  modeError = ref(false),
  firstRunFinished = ref(false),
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
    | "web"
    | "forwarding"
    | "history"
    | "settings"
    | "ipdb"
    | "certificates"
    | "grpc"
    | "wol"
    | "ddns"
    | "stun"
    | "profile"
    | "accounts"
    | "sessions"
    | "files"
    | "icons"
    | "mcp"
    | "schedule"
    | "storage"
    | "auth"
    | "dlna"
    | "webdav"
    | "rclone"
    | "cloudflare"
    | "docker"
    | "identity"
    | "terminal"
    | "passkey"
    | "ftp"
    | "waf"
  >("overview"),
  busy = ref(false),
  errorCode = ref(""),
  notice = ref("");
const navCollapsed = ref(false),
  placeholder = ref("");
const placeholderDestination = computed(() =>
  destinations.find((d) => d.id === placeholder.value),
);
const serviceEditorRoute = ref<ServiceWorkspaceRoute>("forwarding");
const serviceDraftSnapshot = ref<number | null>(null);
const serviceWorkspaceActive = computed(
  () => isServiceWorkspaceRoute(tab.value) && !placeholder.value,
);
const serviceEditorVisible = computed(
  () => serviceWorkspaceActive.value && tab.value === serviceEditorRoute.value,
);
let fileNavigationGeneration = 0;
let fileNavigation: {
  id: number;
  destination: string;
  ticket: number;
  identity: number | undefined;
  focusTarget?: string;
} | null = null;
function protectFileNavigation(destination: string) {
  fileNavigation = null;
  const id = ++fileNavigationGeneration;
  if (!fileView.value?.requestDiscard(id)) return false;
  fileNavigation = {
    id,
    destination,
    ticket: workspace.ticket(),
    identity: state.value.identityVersion,
  };
  return true;
}
function fileDiscardResult(result: "discard" | "keep", id: number) {
  const intent = fileNavigation;
  if (
    !intent ||
    intent.id !== id ||
    !workspace.accepts(intent.ticket) ||
    intent.identity !== state.value.identityVersion
  )
    return;
  fileNavigation = null;
  if (result !== "discard") return;
  if (intent.destination === "signout") void signOut();
  else if (intent.focusTarget)
    void openAccountDestination(intent.destination, intent.focusTarget);
  else navigate(intent.destination);
}
function navigate(id: string) {
  if (
    id === "mcp" &&
    (!authenticated.value || state.value.canManageMCPGrants !== true)
  )
    return false;
  if (
    id === "passkey" &&
    (!authenticated.value || state.value.canEditProfile !== true)
  )
    return false;
  if (
    [
      "auth",
      "dlna",
      "webdav",
      "rclone",
      "ftp",
      "terminal",
      "identity",
      "cloudflare",
      "docker",
    ].includes(id) &&
    (!authenticated.value || state.value.canManageAccounts !== true)
  )
    return false;
  if (id === tab.value) {
    fileNavigation = null;
    fileNavigationGeneration++;
    fileView.value?.requestDiscard(null);
  } else if (protectFileNavigation(id)) return false;
  const implemented = [
    "mcp",
    "overview",
    "web",
    "forwarding",
    "ipdb",
    "certificates",
    "grpc",
    "wol",
    "ddns",
    "stun",
    "schedule",
    "icons",
    "files",
    "profile",
    "sessions",
    "history",
    "settings",
    "accounts",
    "storage",
    "auth",
    "dlna",
    "webdav",
    "rclone",
    "waf",
    "ftp",
    "passkey",
    "terminal",
    "identity",
    "cloudflare",
    "docker",
  ];
  if (implemented.includes(id)) {
    if (isServiceWorkspaceRoute(id)) {
      if (
        id !== serviceEditorRoute.value &&
        !serviceDraftDirty.value &&
        !busy.value &&
        !modulePending.value &&
        !moduleUnknown.value &&
        !uncertainPlan.value &&
        !executingReceipt.value
      )
        resetCleanServiceDraft(id);
      if (id !== tab.value) {
        Object.assign(serviceFilters, {
          query: "",
          kind: "all",
          enabled: "all",
        });
        servicePage.value = 1;
      }
    }
    tab.value = id as typeof tab.value;
    placeholder.value = "";
  } else {
    tab.value = "overview";
    placeholder.value = id;
  }
  return true;
}
watch(
  tab,
  (next, previous) => {
    placeholder.value = "";
    if (next !== previous) serviceReplacement.value = null;
    if (isServiceWorkspaceRoute(previous) && !isServiceWorkspaceRoute(next)) {
      invalidateAuthReview();
      businessAuthEditor.value?.reset();
      businessAuthGeneration.value++;
    }
  },
  { flush: "sync" },
);
const pageTitle = computed(() =>
  placeholderDestination.value
    ? t(placeholderDestination.value.label)
    : t(
        tab.value === "mcp"
          ? "navMcp"
          : tab.value === "cloudflare"
            ? "navCloudflare"
            : tab.value === "web"
              ? "navWeb"
              : tab.value === "forwarding"
                ? "navForwarding"
                : tab.value === "files"
                  ? "navFiles"
                  : tab.value === "icons"
                    ? "navIcons"
                    : tab.value === "grpc"
                      ? "navGrpc"
                      : tab.value === "webdav"
                        ? "navWebdav"
                        : tab.value === "docker"
                          ? "navDocker"
                          : tab.value === "identity"
                            ? "navIdentity"
                            : tab.value === "terminal"
                              ? "navTerminal"
                              : tab.value === "passkey"
                                ? "navPasskey"
                                : tab.value === "ftp"
                                  ? "navFtp"
                                  : tab.value === "waf"
                                    ? "navWaf"
                                    : tab.value === "rclone"
                                      ? "navRclone"
                                      : tab.value === "dlna"
                                        ? "navDlna"
                                        : tab.value === "auth"
                                          ? "navAuth"
                                          : tab.value === "storage"
                                            ? "navStorageManagement"
                                            : tab.value === "wol"
                                              ? "navWol"
                                              : tab.value,
      ),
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
  canReadStorageCapacity: false,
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
const httpService = computed(
  () => form.kind === "http" || form.kind === "static",
);
const businessAuthEditor = ref<InstanceType<typeof BusinessAuthEditor>>();
const businessAuthGeneration = ref(0);
const serviceComposing = ref(false);
function businessAuthOwnerCurrent() {
  const ticket = workspace.ticket();
  return () => workspace.accepts(ticket);
}
function invalidateAuthReview() {
  rootPreviewGate.invalidate();
  if (!uncertainPlan.value && !executingReceipt.value) {
    plan.value = null;
    key.value = "";
  }
}
let rootPreviewOwner: object | null = null;
async function cancelBusinessAuthStaging() {
  const owner = rootPreviewOwner;
  if (
    !owner ||
    !busy.value ||
    uncertainPlan.value ||
    executingReceipt.value ||
    modulePending.value ||
    moduleUnknown.value ||
    !businessAuthEditor.value?.staging
  )
    return;
  const ticket = workspace.ticket();
  const focused = document.activeElement;
  const ownedFocus =
    focused === document.getElementById("business-auth-cancel-staging");
  if (!businessAuthEditor.value.cancelStaging() || rootPreviewOwner !== owner)
    return;
  rootPreviewOwner = null;
  rootPreviewGate.invalidate();
  busy.value = false;
  await nextTick();
  if (
    workspace.accepts(ticket) &&
    serviceEditorVisible.value &&
    !busy.value &&
    !rootPreviewOwner &&
    ownedFocus &&
    (document.activeElement === focused ||
      document.activeElement === document.body)
  )
    rootPreviewButton.value?.focus();
}
const rootReceipt = ref<ServiceReceipt | null>(null);
const lastServiceResult = ref<ServiceConfigurationResult | null>(null);
const serviceResult = computed(() =>
  rootReceipt.value
    ? configurationResult(rootReceipt.value, state.value.jobs)
    : lastServiceResult.value,
);
const serviceResultCode = computed(() => {
  const code = serviceResult.value?.code ?? "";
  return /^[a-z][a-z0-9_]{0,95}$/.test(code) ? code : "";
});
const serviceResultReason = computed(() =>
  serviceResultCode.value && Object.hasOwn(messages.en, serviceResultCode.value)
    ? t(serviceResultCode.value as MessageKey)
    : t("servicesReasonMissing"),
);
const canonicalDomainDraft = computed(() => {
  try {
    return form.httpHost ? domainAuthorityASCII(form.httpHost) : "";
  } catch {
    return "";
  }
});
// Explicit "inherit" still requests HTTPS. Only a choice created here from
// absence can be undone. Loaded, copied and historical policies are not ours.
const localPlaintext = shallowRef<Spec["httpPlaintext"]>();
function choosePlaintext(policy: NonNullable<Spec["httpPlaintext"]>) {
  const local =
    !form.httpPlaintext || form.httpPlaintext === localPlaintext.value;
  form.httpPlaintext = policy;
  localPlaintext.value = local ? form.httpPlaintext : undefined;
}
const plaintextRouteMode = computed({
  get: () => form.httpPlaintext?.mode ?? "inherit",
  set: (mode: NonNullable<Spec["httpPlaintext"]>["mode"]) => {
    choosePlaintext({
      mode,
      query: mode === "deny" ? "" : form.httpPlaintext?.query || "preserve",
    });
  },
});
const plaintextRouteQuery = computed({
  get: () => form.httpPlaintext?.query || "preserve",
  set: (query: "preserve" | "drop") => {
    choosePlaintext({ mode: form.httpPlaintext?.mode ?? "inherit", query });
  },
});

const redirecting = computed(
  () => form.kind === "http" && form.httpAction === "redirect",
);
const proxying = computed(() => isHTTPProxy(form));
const texting = computed(() => isHTTPTextAction(form));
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
  get: () => proxying.value && !!form.backendDNS,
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
    proxying.value &&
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
    proxying.value &&
    (backendDNSActive.value || backendIPv6Active.value || !!form.backendPool) &&
    !state.value.canConfigureBackendDNS,
);

const text = reactive(textDraft());
const textField = computed(() => (texting.value ? textErrorField(text) : null));
const transfer = reactive(transferDraft());
const transferField = computed(() =>
  proxying.value ? transferErrorField(transfer) : null,
);
const cors = reactive(corsDraft());
const corsField = computed(() => corsError(cors, form.kind, form.httpAction));
const serviceFilters = reactive<ServiceInventoryFilter>({
  query: "",
  kind: "all",
  enabled: "all",
});
// Expanding a report filter is explicit and lasts only for this web search.
watch(
  [
    tab,
    () => serviceFilters.query.trim(),
    () => serviceFilters.kind,
    sessionViewKey,
  ],
  ([route, query, kind, session], [, , , previousSession]) => {
    if (
      route !== "web" ||
      !query ||
      kind === "static" ||
      session !== previousSession
    )
      serviceFilters.includeSecondary = false;
  },
  { flush: "sync" },
);
const servicePage = ref(1);
const serviceSearchInput = ref<HTMLInputElement>();
const inventory = computed(() =>
  serviceInventory(
    workspaceServices(
      state.value.services,
      isServiceWorkspaceRoute(tab.value) ? tab.value : "forwarding",
    ),
    serviceFilters,
    servicePage.value,
  ),
);
const serviceExportNames = computed(() =>
  matchingServices(
    workspaceServices(
      state.value.services,
      isServiceWorkspaceRoute(tab.value) ? tab.value : "forwarding",
    ),
    serviceFilters,
  )
    .map((service) => service.name)
    .sort(),
);
// Read-only owner, deliberately excludes page, draft and mutation registry.
function currentServiceExportContext() {
  return JSON.stringify([
    authenticated.value,
    serviceWorkspaceActive.value,
    stateReadStatus.value,
    tab.value,
    serviceFilters,
    state.value.version,
    sessionStamp.value,
    workspace.owner,
    state.value.ownerStamp,
    state.value.identityVersion,
    prefs.locale,
    serviceExportNames.value,
  ]);
}
const serviceExportContext = computed(currentServiceExportContext);
const serviceSelection = reactive<Record<ServiceWorkspaceRoute, string>>({
  web: "",
  forwarding: "",
});
const bulkStopView = ref<InstanceType<typeof ServiceBulkStop>>();
const bulkStopIndividualOnly = ref(false);

const selectedService = computed(() => {
  const route = isServiceWorkspaceRoute(tab.value) ? tab.value : "forwarding";
  return (
    inventory.value.rows.find(
      (service) => service.name === serviceSelection[route],
    ) ??
    inventory.value.rows[0] ??
    null
  );
});
async function inspectService(service: Spec) {
  const route = serviceWorkspaceRoute(service);
  if (!route || tab.value !== route || !serviceWorkspaceActive.value) return;
  const ticket = workspace.ticket();
  const focused = document.activeElement;
  const version = state.value.version,
    identity = state.value.identityVersion;
  serviceSelection[route] = service.name;
  await nextTick();
  if (
    workspace.accepts(ticket) &&
    tab.value === route &&
    state.value.version === version &&
    state.value.identityVersion === identity &&
    selectedService.value?.name === service.name &&
    (document.activeElement === focused ||
      document.activeElement === document.body)
  )
    document.getElementById(`service-details-${service.name}`)?.focus();
}
function resetCleanServiceDraft(route: ServiceWorkspaceRoute) {
  businessAuthEditor.value?.reset();
  replaceServiceDraft(form);
  form.kind = workspaceDefaultKind(route);
  Object.assign(network, networkDraft());
  Object.assign(cors, corsDraft());
  replaceTransferDraft(transfer);
  replaceTextDraft(text);
  editingName.value = "";
  staticDraftConflict = false;
  proxyDraftConflict = false;
  serviceEditorRoute.value = route;
  serviceDraftSnapshot.value = null;
  cleanServiceDraft.value = serviceDraftFingerprint();
  tried.value = false;
}
function openServiceResult() {
  const name = serviceResult.value?.receipt.service;
  const service = state.value.services.find((row) => row.name === name);
  const route = service && serviceWorkspaceRoute(service);
  if (!service || !route || !navigate(route)) return;
  Object.assign(serviceFilters, { query: "", kind: "all", enabled: "all" });
  const rows = workspaceServices(state.value.services, route);
  servicePage.value =
    Math.floor(rows.findIndex((row) => row.name === name) / 10) + 1;
  void inspectService(service);
}
function openServiceResultHistory() {
  const receipt = serviceResult.value?.receipt;
  if (!receipt || !navigate("history")) return;
  historyView.value = "audit";
  Object.assign(jobHistoryCriteria, {
    service: receipt.service,
    status: "",
    idPrefix: receipt.jobId.slice(0, 12),
  });
  jobHistoryPage.value = 1;
}
watch(
  serviceFilters,
  () => {
    servicePage.value = 1;
  },
  { deep: true, flush: "sync" },
);
async function clearServiceSearch() {
  serviceFilters.query = "";
  await nextTick();
  serviceSearchInput.value?.focus();
}
function serviceDraftFingerprint() {
  // Configuration drafts only, never BusinessAuthEditor credential refs.
  return JSON.stringify([form, network, cors, transfer, text]);
}
const initialServiceDraft = serviceDraftFingerprint();
const cleanServiceDraft = ref(initialServiceDraft);
const serviceDraftDirty = computed(
  () =>
    serviceDraftFingerprint() !== cleanServiceDraft.value ||
    !!businessAuthEditor.value?.dirty ||
    !!plan.value,
);
type ServiceEditorIntent = {
  mode: "new" | "edit" | "copy" | "enabled" | "historical";
  name?: string;
  enabled?: boolean;
  ticket: number;
  version: number;
  identity: number | undefined;
  launcher: string;
  route: ServiceWorkspaceRoute;
  snapshotVersion?: number;
};
const serviceReplacement = shallowRef<ServiceEditorIntent | null>(null);
const serviceNameValid = computed(() =>
  /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(form.name),
);
const serviceNameTaken = computed(
  () =>
    !editingName.value &&
    state.value.services.some((service) => service.name === form.name),
);
// Happy reserves an enabled forwarding address across TCP and UDP. Match
// the complete configured endpoint, not just a port or an OS socket guess.
const forwardingConflict = computed(() => {
  if (
    !form.enabled ||
    (form.kind !== "tcp" && form.kind !== "udp" && form.kind !== undefined) ||
    !form.listen ||
    stateReadStatus.value !== "current"
  )
    return;
  return state.value.services.find(
    (row) =>
      row.enabled &&
      row.name !== editingName.value &&
      row.listen === form.listen &&
      !["wol", "ipdb", "certificate", "ddns", "stun"].includes(
        row.kind ?? "tcp",
      ),
  );
});
const canKeepForwardDisabled = computed(
  () =>
    !!forwardingConflict.value &&
    !serviceNameTaken.value &&
    (!editingName.value ||
      (state.value.version === state.value.appliedVersion &&
        serviceIntentSource(editingName.value)?.enabled === false &&
        state.value.runtime[editingName.value] === "stopped")),
);
function keepForwardDisabled() {
  if (
    !canKeepForwardDisabled.value ||
    !serviceEditorVisible.value ||
    mutationHeld.value ||
    networkLocked.value ||
    backendDNSLocked.value
  )
    return;
  form.enabled = false;
  document.getElementById("service-enabled")?.focus();
}
const networkErrorField = computed(() =>
  network.enabled
    ? networkValidation(
        network,
        form.kind,
        form.listen,
        validationTarget.value,
        form.httpHost,
        backendDNSActive.value ? form.backendDNS : undefined,
        form.httpAction,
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
  orbButton = ref<HTMLButtonElement>(),
  panel = ref<HTMLElement>(),
  nameInput = ref<HTMLInputElement>();
const consoleHeading = ref<HTMLHeadingElement>();
const orbPreferenceToggle = ref<HTMLInputElement>();
let assistantServiceGrant = Symbol();
type AssistantServiceContext = {
  grant: symbol;
  intent: AssistantServiceMutation;
  before: Spec;
  version: number;
  identity: number;
  ticket: ReturnType<typeof workspace.ticket>;
  planId: string;
  proxyRestore?: boolean;
  tlsProof?: string;
  retired?: boolean;
};
const assistantServiceName = ref("");
const assistantServiceOptions = computed(() =>
  authenticated.value && state.value.canWrite === true
    ? state.value.services
        .filter((s) =>
          assistantServiceSelectable(
            s,
            state.value.services,
            assistantLocalProxyOwner(),
          ),
        )
        .slice(0, 128)
    : [],
);
watch(
  assistantServiceOptions,
  (options) => {
    if (!options.some((s) => s.name === assistantServiceName.value))
      assistantServiceName.value = options[0]?.name ?? "";
  },
  { immediate: true, flush: "sync" },
);
const assistantServicePending = shallowRef<AssistantServiceContext | null>(
  null,
);
const assistantService = shallowRef<AssistantServiceContext | null>(null);
const assistantServiceNotice = ref<
  | "serviceUnavailable"
  | "serviceUnchanged"
  | "tcpIdleUnchanged"
  | "serviceDraft"
  | "serviceRejected"
  | ""
>("");
const assistantPreference = shallowRef<PreferencePreview | null>(null);
const assistantReversibleChange =
  shallowRef<AssistantReversiblePreferenceChange | null>(null);
const assistantPreferenceReversals = new WeakSet<PreferencePreview>();
const assistantReversibleCurrent = computed(() => {
  const change = assistantReversibleChange.value;
  return change &&
    change.revision === preferenceRevision.value &&
    change.persisted === JSON.stringify(prefs)
    ? change
    : null;
});
const assistantPreferenceNotice = ref<
  | "applied"
  | "unsaved"
  | "storageUnverified"
  | "storageCurrentUnverified"
  | "stale"
  | "storageChanged"
  | "storageUnreadable"
  | ""
>("");
const operationText = computed(() => assistantOperationText[prefs.locale]);
watch(
  [
    assistantOpen,
    authenticated,
    sessionStamp,
    sessionViewKey,
    tab,
    () => state.value.identityVersion,
    () => prefs.orb,
  ],
  () => {
    assistantPreference.value = null;
    assistantPreferenceNotice.value = "";
    assistantReversibleChange.value = null;
  },
  { flush: "sync" },
);
const mutations = reactive(new MutationRegistry());
const sessionState = new SessionReadGate();
const stateReadStatus = ref<StateReadStatus>("idle");
// HTTP observations are evidence from the last successful authoritative read,
// not cached configuration. Never display that evidence as current mid-refresh.
const currentHTTPDiagnostics = computed(() =>
  stateReadStatus.value === "current" ? state.value.httpDiagnostics : undefined,
);
const assistantStatusAnswer = shallowRef<
  ReturnType<typeof resolveAssistantServiceStatus> | "unavailable"
>(null);
const assistantStatusStateCurrent = computed(
  () =>
    authenticated.value &&
    sessionStamp.value !== "" &&
    state.value.sessionStamp === sessionStamp.value &&
    /^[a-f0-9]{64}$/.test(workspace.owner) &&
    state.value.ownerStamp === workspace.owner &&
    stateReadStatus.value === "current",
);
const assistantReadableServices = computed(() =>
  assistantStatusStateCurrent.value
    ? state.value.services
        .filter(
          (row) =>
            /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(row.name) &&
            typeof row.enabled === "boolean",
        )
        .slice(0, 128)
    : [],
);
const assistantStatusServiceName = ref("");
let pickerStatusQuery = "";
function fillAssistantStatusCommand() {
  const name = assistantStatusServiceName.value;
  if (!assistantReadableServices.value.some((row) => row.name === name)) return;
  const text = assistantCommandText(prefs.locale, {
    kind: "service.status",
    name,
  });
  query.value = text;
  pickerStatusQuery = text;
}
watch(
  query,
  (text) => {
    if (text !== pickerStatusQuery) pickerStatusQuery = "";
  },
  { flush: "sync" },
);
watch(
  [
    assistantReadableServices,
    sessionViewKey,
    () => state.value.identityVersion,
  ],
  ([rows, session, identity], [, oldSession, oldIdentity]) => {
    if (session !== oldSession || identity !== oldIdentity) {
      assistantStatusServiceName.value = "";
      if (pickerStatusQuery && query.value === pickerStatusQuery)
        query.value = "";
      pickerStatusQuery = "";
    }
    // An unavailable read hides the picker and its evidence without
    // turning the operator's same-session target choice into the first row.
    if (
      assistantStatusStateCurrent.value &&
      !rows.some((row) => row.name === assistantStatusServiceName.value)
    )
      assistantStatusServiceName.value = rows[0]?.name ?? "";
  },
  { immediate: true, flush: "sync" },
);
watch(
  [
    query,
    assistantOpen,
    assistantStatusStateCurrent,
    sessionStamp,
    () => state.value.identityVersion,
    () => state.value.version,
    () => state.value.canManageMCPGrants,
    () => state.value,
    () => prefs.locale,
    () => prefs.orb,
  ],
  () => {
    assistantStatusAnswer.value = null;
  },
  { flush: "sync" },
);
const modulePending = computed(() => mutations.pending),
  moduleUnknown = computed(() => mutations.unknown),
  moduleAwaiting = computed(() => mutations.awaiting);
const ownedFolderPending = ref<symbol | null>(null);
const otherMutationBlocked = computed(
  () =>
    busy.value ||
    modulePending.value ||
    moduleUnknown.value ||
    !!mutations.modules.grpc?.awaiting ||
    !!mutations.modules.oidc?.awaiting ||
    !!mutations.modules.dlna?.awaiting ||
    !!mutations.modules.rclone?.awaiting ||
    !!mutations.modules.webdav?.awaiting ||
    !!mutations.modules.waf?.awaiting ||
    !!mutations.modules.ftp?.awaiting ||
    !!mutations.modules.passkey?.awaiting ||
    !!mutations.modules.terminal?.awaiting ||
    !!mutations.modules.deviceIdentity?.awaiting ||
    !!mutations.modules.cloudflared?.awaiting ||
    !!mutations.modules.docker?.awaiting ||
    wafDirty.value ||
    ftpDirty.value ||
    !!mutations.modules.files?.awaiting ||
    !!mutations.modules.bulkStop?.awaiting ||
    !!uncertainPlan.value ||
    state.value.writeBlocked ||
    state.value.canWrite !== true,
);
const mutationBlocked = computed(
  () => !!ownedFolderPending.value || otherMutationBlocked.value,
);
const mutationHeld = computed(
  () => mutationBlocked.value || !!serviceReplacement.value,
);
const editingName = ref("");
// A state refresh does not rebase an open site editor. The operator must
// explicitly load the saved service again after a conflicting preview.
let staticDraftConflict = false;
let proxyDraftConflict = false;
function proxyRouteKey(row?: Spec) {
  if (!row || !isHTTPProxy(row)) return null;
  const dns = (d?: Spec["backendDNS"]) =>
    d && [
      d.resolver,
      d.family ?? "ipv4",
      !!d.preferIPv6,
      d.cnameChain ?? [],
      d.addresses,
    ];
  const pool = row.backendPool;
  const policy = row.network;
  return JSON.stringify([
    row.listen,
    policy && [
      policy.mode,
      policy.sourceCIDRs,
      policy.targetCIDR,
      policy.targetIPv6CIDR ?? "",
      policy.httpAuthority ?? "",
    ],
    row.target,
    row.upstreamScheme ?? "http",
    row.tlsServerName ?? "",
    row.tlsRootPEM ?? "",
    dns(row.backendDNS),
    pool && [
      pool.mode,
      pool.healthPath,
      pool.intervalSeconds,
      pool.timeoutMillis,
      !Array.isArray(pool.targets)
        ? null
        : pool.targets.map((r) => [
            r.target,
            r.tlsServerName ?? "",
            dns(r.backendDNS),
          ]),
    ],
  ]);
}
const tried = ref(false),
  uncertainPlan = ref("");
const accessRecovery = ref<AccessRecovery | null>(null);
const iconDirty = ref(false);
const fileDirty = ref(false);
const fileRecovery = ref<FileRecovery | null>(null);
const regionalStorageHTTPS = window.location.protocol === "https:";
const fileView = ref<InstanceType<typeof FileBrowserView>>();
const fileCapability = computed(() =>
  fileBrowserCapability(state.value.fileBrowser, state.value.schema),
);
const iconRecovery = ref<IconRecovery | null>(null);
const mcpRecovery = ref<MCPRecoveryState | null>(null);
const scheduleRecovery = ref<ScheduleRecovery | null>(null);
const grpcRecovery = ref<GrpcRecovery | null>(null);
const wolRecovery = ref<WOLRecovery | null>(null);
const stunRecovery = ref<StunRecovery | null>(null);
const frontendTLSRecovery = ref<FrontendTLSRecovery | null>(null);
const frontendPairDecision = ref<{ binding: string; revision: number }>();
let frontendPairEpoch = 0;
// Local to this authenticated session, not restored from an owner's old login.
watch(
  [
    () => state.value.sessionStamp,
    () => state.value.ownerStamp,
    () => state.value.identityVersion,
  ],
  () => {
    frontendPairEpoch++;
    frontendPairDecision.value = undefined;
  },
  { flush: "sync" },
);
const dlnaRecovery = ref<DLNARecovery | null>(null);
const dlnaDirty = ref(false);
const wafDirty = ref(false);
const ftpDirty = ref(false);
const passkeyRecoveries = ref<PasskeyRecovery[]>([]);
const oidcLoginGeneration = ref(0);
const passkeySessionCheckRequired = ref(false),
  passkeyLoginPending = ref(false);
const ftpRecovery = ref<FTPRecovery | null>(null);
const terminalRecovery = ref<TerminalRecovery | null>(null);
const cloudflaredRecoveries = ref<CloudflaredEvidence[]>([]);
const dockerRecoveries = ref<DockerEvidence[]>([]);
const deviceIdentityRecoveries = ref<DeviceEvidence[]>([]),
  deviceCandidatePending = ref(false);
const wafRecovery = ref<WAFRecovery | null>(null);
const webdavRecovery = ref<WebDAVReceipt[]>([]);
const rcloneRecoveries = ref<RcloneRecovery[]>([]);
type ReceiptContext = {
  webdavRecovery: WebDAVReceipt[];
  rcloneRecoveries: RcloneRecovery[];
  dlnaRecovery: DLNARecovery | null;
  wafRecovery: WAFRecovery | null;
  ftpRecovery: FTPRecovery | null;
  terminalRecovery: TerminalRecovery | null;
  deviceIdentityRecoveries: DeviceEvidence[];
  cloudflaredRecoveries: CloudflaredEvidence[];
  dockerRecoveries: DockerEvidence[];
  passkeyRecoveries: PasskeyRecovery[];
  fileRecovery: FileRecovery | null;
  grpcRecovery: GrpcRecovery | null;
  wolRecovery: WOLRecovery | null;
  iconRecovery: IconRecovery | null;
  frontendTLSRecovery: FrontendTLSRecovery | null;
  stunRecovery: StunRecovery | null;
  mcpRecovery: MCPRecoveryState | null;
  scheduleRecovery: ScheduleRecovery | null;
  accessRecovery: AccessRecovery | null;
  modules: MutationRegistry["modules"];
  uncertain: string;
  rootReceipt: ServiceReceipt | null;
};
const workspace = new SessionWorkspace<ReceiptContext>(
  () => {
    mutations.signedOut();
    return {
      webdavRecovery: structuredCopy(webdavRecovery.value),
      rcloneRecoveries: structuredCopy(rcloneRecoveries.value),
      dlnaRecovery: dlnaRecovery.value ? dlnaCopy(dlnaRecovery.value) : null,
      wafRecovery: wafRecovery.value ? wafCopy(wafRecovery.value) : null,
      ftpRecovery: ftpRecovery.value ? ftpCopy(ftpRecovery.value) : null,
      terminalRecovery: terminalRecovery.value
        ? structuredCopy(terminalRecovery.value)
        : null,
      deviceIdentityRecoveries: structuredCopy(deviceIdentityRecoveries.value),
      cloudflaredRecoveries: structuredCopy(cloudflaredRecoveries.value),
      dockerRecoveries: structuredCopy(dockerRecoveries.value),
      passkeyRecoveries: structuredCopy(passkeyRecoveries.value),
      fileRecovery: fileRecovery.value ? { ...fileRecovery.value } : null,
      grpcRecovery: grpcRecovery.value,
      wolRecovery: wolRecovery.value,
      iconRecovery: iconRecovery.value,
      frontendTLSRecovery: frontendTLSRecovery.value,
      accessRecovery: accessRecovery.value,
      mcpRecovery: mcpRecovery.value
        ? decodeMCPRecoveryState(mcpRecovery.value)
        : null,
      scheduleRecovery: scheduleRecovery.value,
      stunRecovery: stunRecovery.value,
      modules: JSON.parse(JSON.stringify(mutations.modules)),
      uncertain: uncertainPlan.value || executingReceipt.value,
      rootReceipt: rootReceipt.value ? { ...rootReceipt.value } : null,
    };
  },
  resetSessionViews,
  () => ({
    dlnaRecovery: null,
    wafRecovery: null,
    ftpRecovery: null,
    terminalRecovery: null,
    deviceIdentityRecoveries: [],
    cloudflaredRecoveries: [],
    dockerRecoveries: [],
    passkeyRecoveries: [],
    webdavRecovery: [],
    rcloneRecoveries: [],
    modules: {},
    uncertain: "",
    rootReceipt: null,
    fileRecovery: null,
    grpcRecovery: null,
    wolRecovery: null,
    iconRecovery: null,
    frontendTLSRecovery: null,
    accessRecovery: null,
    mcpRecovery: null,
    scheduleRecovery: null,
    stunRecovery: null,
  }),
);
const logoutHeld = computed(
  () =>
    busy.value ||
    modulePending.value ||
    Object.entries(mutations.modules).some(
      ([id, m]) => id !== "icons" && m.unknown && id !== "files",
    ) ||
    !!uncertainPlan.value,
);
const canSignIn = computed(() => {
  if (busy.value || modeReading.value || deviceCandidatePending.value)
    return false;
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
  [form, network, cors, transfer, text],
  () => {
    rootPreviewGate.invalidate();
    businessAuthGeneration.value++;
    if (!uncertainPlan.value && !executingReceipt.value) plan.value = null;
  },
  { deep: true, flush: "sync" },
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
const historyComparisonSelection = shallowRef<{
  scope: string;
  name: string;
  version: number;
} | null>(null);
function historyComparisonScope() {
  const s = state.value;
  return authenticated.value &&
    tab.value === "history" &&
    historyView.value === "audit" &&
    stateReadStatus.value === "current" &&
    authMode.value === "local-account" &&
    s.canManageAccounts === true &&
    s.sessionStamp === workspace.stamp &&
    s.ownerStamp === workspace.owner &&
    /^[a-f0-9]{64}$/.test(workspace.stamp) &&
    (s.identityVersion ?? 0) > 0
    ? JSON.stringify([
        workspace.stamp,
        workspace.owner,
        s.identityVersion,
        s.version,
      ])
    : "";
}
watch(
  historyComparisonScope,
  () => {
    historyComparisonSelection.value = null;
  },
  { flush: "sync" },
);
const historyComparison = computed(() => {
  const selection = historyComparisonSelection.value;
  if (!selection || selection.scope !== historyComparisonScope()) return null;
  const oldSpec = state.value.snapshots
    .slice(-10)
    .find((snapshot) => snapshot.version === selection.version)
    ?.services.find((item) => item.name === selection.name);
  const prior = oldSpec && historyComparisonFields(oldSpec);
  if (!prior) return null;
  const currentSpec = state.value.services.find(
    (item) => item.name === selection.name,
  );
  return {
    name: selection.name,
    version: selection.version,
    prior,
    current: currentSpec ? historyComparisonFields(currentSpec) : null,
    currentVisible: !!currentSpec,
  };
});
function chooseHistoryComparison(version: number, name: string) {
  const scope = historyComparisonScope();
  if (!scope) return;
  const historical = state.value.snapshots
    .slice(-10)
    .find((snapshot) => snapshot.version === version)
    ?.services.find((item) => item.name === name);
  if (!historical || !historyComparisonFields(historical)) return;
  const choice = { name, version, scope };
  historyComparisonSelection.value = choice;
  const focused = document.activeElement;
  void nextTick(() => {
    if (
      choice === historyComparisonSelection.value &&
      historyComparison.value &&
      (document.activeElement === focused ||
        document.activeElement === document.body)
    )
      document.getElementById("history-comparison-heading")?.focus();
  });
}

const jobHistoryPage = ref(1);
const jobHistoryCriteria = reactive<JobHistoryCriteria>({
  service: "",
  status: "",
  idPrefix: "",
});
const jobHistoryServiceInput = ref<HTMLInputElement | null>(null);
const jobHistoryPrefixInput = ref<HTMLInputElement | null>(null);
const jobHistory = computed(() =>
  projectJobHistory(state.value.jobs, jobHistoryCriteria, jobHistoryPage.value),
);
const jobHistoryStatusOptions = computed(() =>
  jobHistoryStatuses(state.value.jobs, jobHistoryCriteria.status),
);
const hasJobHistoryCriteria = computed(() =>
  Boolean(
    jobHistoryCriteria.service ||
      jobHistoryCriteria.status ||
      jobHistoryCriteria.idPrefix,
  ),
);
const jobHistoryDownload = reactive(new BlobArtifact());
const jobHistoryArtifact = ref<JobPageCSV | null>(null);
const jobHistoryExportError = ref<
  "" | "job_export_invalid" | "job_export_limit" | "job_export_failed"
>("");
let jobHistoryActive = true;
function clearJobHistoryArtifact() {
  jobHistoryArtifact.value = null;
  jobHistoryExportError.value = "";
  jobHistoryDownload.clear();
}
function generateJobHistoryExport() {
  if (
    !jobHistoryActive ||
    !authenticated.value ||
    tab.value !== "history" ||
    historyView.value !== "audit" ||
    !workspace.accepts(workspace.ticket()) ||
    state.value.sessionStamp !== workspace.stamp ||
    state.value.ownerStamp !== workspace.owner
  )
    return;
  clearJobHistoryArtifact();
  try {
    const artifact = renderJobPageCSV(jobHistory.value);
    jobHistoryDownload.replace(
      new Blob([artifact.content], { type: artifact.contentType }),
    );
    jobHistoryArtifact.value = artifact;
  } catch (e) {
    clearJobHistoryArtifact();
    const code = e instanceof Error ? e.message : "";
    jobHistoryExportError.value =
      code === "job_export_invalid" || code === "job_export_limit"
        ? code
        : "job_export_failed";
  }
}
function resetJobHistory() {
  clearJobHistoryArtifact();
  Object.assign(jobHistoryCriteria, { service: "", status: "", idPrefix: "" });
  jobHistoryPage.value = 1;
}
function clearJobHistory() {
  const input = jobHistoryServiceInput.value;
  if (
    !authenticated.value ||
    tab.value !== "history" ||
    historyView.value !== "audit" ||
    !hasJobHistoryCriteria.value ||
    !input ||
    document.getElementById("job-history-service") !== input
  )
    return;
  resetJobHistory();
  input.focus();
}
function clearJobHistoryField(field: "service" | "idPrefix") {
  const input =
    field === "service"
      ? jobHistoryServiceInput.value
      : jobHistoryPrefixInput.value;
  if (
    !authenticated.value ||
    tab.value !== "history" ||
    historyView.value !== "audit" ||
    !input ||
    document.getElementById(
      field === "service" ? "job-history-service" : "job-history-prefix",
    ) !== input
  )
    return;
  clearJobHistoryArtifact();
  jobHistoryCriteria[field] = "";
  input.focus();
}
watch(
  () => [
    jobHistoryCriteria.service,
    jobHistoryCriteria.status,
    jobHistoryCriteria.idPrefix,
  ],
  () => {
    clearJobHistoryArtifact();
    jobHistoryPage.value = 1;
  },
  { flush: "sync" },
);
watch(
  () => jobHistory.value.page,
  (page) => (jobHistoryPage.value = page),
  { flush: "sync" },
);
watch(
  [jobHistoryPage, () => state.value.jobs, () => prefs.locale],
  clearJobHistoryArtifact,
  { flush: "sync" },
);
const auditPager = reactive(new AuditPager());
const auditPageActor = ref("");
const auditPageEntries = computed(() => auditPager.page?.entries ?? []);
const auditPageActors = computed(() => [
  ...new Set(auditPageEntries.value.map((entry) => entry.actor)),
]);
const auditVisibleEntries = computed(() =>
  auditPageActor.value
    ? auditPageEntries.value.filter(
        (entry) => entry.actor === auditPageActor.value,
      )
    : auditPageEntries.value,
);
const auditPageActorCount = computed(() => {
  const format = new Intl.NumberFormat(formatLocale(prefs.locale));
  return t("auditPageActorCount")
    .replace("{visible}", format.format(auditVisibleEntries.value.length))
    .replace("{total}", format.format(auditPageEntries.value.length));
});
watch(
  () => auditPager.page,
  () => (auditPageActor.value = ""),
  { flush: "sync" },
);
const auditDraft = reactive({
  service: "",
  action: "",
  status: "",
  from: "",
  until: "",
  limit: 25,
});
const auditDownload = reactive(new BlobArtifact());
const auditExportFormat = ref<AuditExportFormat>("markdown");
const auditArtifact = ref<AuditArtifact | null>(null),
  auditExportBusy = ref(false);
const auditFullDownload = reactive(new BlobArtifact());
const auditFullArtifact = shallowRef<AuditFullArtifact | null>(null);
const auditFullBusy = ref(false),
  auditFullCancelled = ref(false),
  auditFullError = ref("");
let auditFullGeneration = 0;
let auditFullController: AbortController | null = null;
const auditFullMatches = computed(() =>
  auditFullDraftMatches(auditDraft, auditPager.active),
);
function clearAuditFullArtifact() {
  auditFullGeneration++;
  auditFullController?.abort();
  auditFullController = null;
  auditFullBusy.value = false;
  auditFullCancelled.value = false;
  auditFullError.value = "";
  auditFullArtifact.value = null;
  auditFullDownload.clear();
}
function cancelAuditFullExport() {
  if (!auditFullBusy.value) return;
  clearAuditFullArtifact();
  auditFullCancelled.value = true;
}
let auditExportGeneration = 0;
let auditNeedsSearch = false;
const auditErrorText = computed(() =>
  auditPager.error in messages.en
    ? t(auditPager.error as MessageKey)
    : t("audit_request_failed"),
);
function clearAuditArtifact() {
  clearAuditFullArtifact();
  auditExportGeneration++;
  auditExportBusy.value = false;
  auditArtifact.value = null;
  auditDownload.clear();
}
function resetSessionViews(context: ReceiptContext) {
  orbRetry.value = null;
  orbStorageConflict.value = false;
  oidcIntentEpoch.value++;
  oidcAccounts.value = null;
  sessionState.invalidate();
  setExpectedSession("");
  sessionStamp.value = "";
  sessionViewKey.value = "";
  resetJobHistory();
  state.value = freshState();
  stateReadStatus.value = "idle";
  plan.value = null;
  key.value = "";
  tried.value = false;
  for (const name of Object.keys(form))
    delete (form as unknown as Record<string, unknown>)[name];
  replaceServiceDraft(form);
  serviceEditorRoute.value = isServiceWorkspaceRoute(tab.value)
    ? tab.value
    : "forwarding";
  form.kind = workspaceDefaultKind(serviceEditorRoute.value);
  editingName.value = "";
  staticDraftConflict = false;
  proxyDraftConflict = false;
  lastServiceResult.value = null;
  serviceDraftSnapshot.value = null;
  serviceSelection.web = serviceSelection.forwarding = "";
  serviceReplacement.value = null;
  Object.assign(serviceFilters, { query: "", kind: "all", enabled: "all" });
  servicePage.value = 1;
  Object.assign(network, networkDraft());
  Object.assign(cors, corsDraft());
  replaceTransferDraft(transfer);
  replaceTextDraft(text);
  cleanServiceDraft.value = serviceDraftFingerprint();
  query.value = "";
  assistantOpen.value = false;
  auditPager.reset();
  clearAuditArtifact();
  auditNeedsSearch = false;
  Object.assign(auditDraft, {
    service: "",
    action: "",
    status: "",
    from: "",
    until: "",
    limit: 25,
  });
  fileNavigation = null;
  fileNavigationGeneration++;
  fileDirty.value = false;
  fileRecovery.value = context.fileRecovery
    ? { ...context.fileRecovery }
    : null;
  iconDirty.value = false;
  grpcRecovery.value = context.grpcRecovery;
  wolRecovery.value = context.wolRecovery;
  iconRecovery.value = context.iconRecovery;
  frontendTLSRecovery.value = context.frontendTLSRecovery;
  accessRecovery.value = context.accessRecovery;
  mcpRecovery.value = context.mcpRecovery
    ? decodeMCPRecoveryState(context.mcpRecovery)
    : null;
  scheduleRecovery.value = context.scheduleRecovery;
  stunRecovery.value = context.stunRecovery;
  dlnaRecovery.value = context.dlnaRecovery
    ? dlnaCopy(context.dlnaRecovery)
    : null;
  dlnaDirty.value = false;
  wafDirty.value = false;
  ftpDirty.value = false;
  terminalRecovery.value = context.terminalRecovery
    ? structuredCopy(context.terminalRecovery)
    : null;
  deviceIdentityRecoveries.value = structuredCopy(
    context.deviceIdentityRecoveries ?? [],
  );
  deviceCandidatePending.value = false;
  cloudflaredRecoveries.value = structuredCopy(
    context.cloudflaredRecoveries ?? [],
  );
  dockerRecoveries.value = structuredCopy(context.dockerRecoveries ?? []);
  passkeyRecoveries.value = structuredCopy(context.passkeyRecoveries ?? []);
  passkeySessionCheckRequired.value = false;
  passkeyLoginPending.value = false;
  ftpRecovery.value = context.ftpRecovery ? ftpCopy(context.ftpRecovery) : null;
  wafRecovery.value = context.wafRecovery ? wafCopy(context.wafRecovery) : null;
  webdavRecovery.value = structuredCopy(context.webdavRecovery ?? []);
  rcloneRecoveries.value = structuredCopy(context.rcloneRecoveries ?? []);
  mutations.modules = { ...context.modules };
  // Batch manifests are current-session RAM only, never restored as execution authority.
  delete mutations.modules.bulkStop;
  uncertainPlan.value = context.uncertain;
  rootReceipt.value = context.rootReceipt ? { ...context.rootReceipt } : null;
  businessAuthGeneration.value++;
  serviceComposing.value = false;
  executingReceipt.value = "";
  token.value = username.value = password.value = "";
  showPassword.value = false;
  errorCode.value = notice.value = "";
  busy.value = false;
}
function publishState(loaded: State) {
  if (
    loaded &&
    typeof loaded === "object" &&
    [
      "terminal",
      "cloudflare",
      "docker",
      "Docker",
      "cloudflared",
      "Cloudflared",
      "deviceAuthorizations",
      "DeviceAuthorizations",
      "deviceIdentity",
      "autoDNS",
      "AutoDNS",
      "privateAuto",
      "privateAutoDNS",
      "PrivateAutoDNS",
    ].some((k) => Object.hasOwn(loaded, k))
  )
    throw Error("terminal_response_invalid");
  assertGrpcStateBoundary(loaded);
  assertMCPStateBoundary(loaded);
  clearJobHistoryArtifact();
  workspace.adopt(loaded);
  sessionStamp.value = workspace.stamp;
  sessionViewKey.value = workspace.stamp + "." + workspace.owner;
  setExpectedSession(workspace.stamp);
  if (
    editingName.value &&
    !assistantService.value &&
    serviceDraftSnapshot.value === null &&
    loaded.version !== state.value.version
  ) {
    // A later refresh must not silently rebase an old stop/edit onto a
    // different upstream or access policy. Keep the draft until explicit reload.
    const name = editingName.value;
    const previous = proxyRouteKey(serviceIntentSource(name));
    const result = lastServiceResult.value;
    if (
      previous !== null &&
      !(
        result?.outcome === "succeeded" &&
        result.receipt.service === name &&
        result.receipt.version === loaded.version
      ) &&
      previous !== proxyRouteKey(loaded.services.find((s) => s.name === name))
    )
      proxyDraftConflict = true;
  }
  if (form.kind === "static" && editingName.value) {
    const name = editingName.value;
    const result = lastServiceResult.value;
    const ownCommit =
      result?.outcome === "succeeded" &&
      result.receipt.service === name &&
      result.receipt.version === loaded.version;
    if (
      loaded.identityVersion !== state.value.identityVersion ||
      (!ownCommit &&
        loaded.version !== state.value.version &&
        JSON.stringify(loaded.services.find((s) => s.name === name)) !==
          JSON.stringify(serviceIntentSource(name)))
    )
      staticDraftConflict = true;
  }
  state.value = loaded;
  stateReadStatus.value = "current";
  tab.value = accountRoute(tab.value, loaded);
  if (tab.value === "mcp" && loaded.canManageMCPGrants !== true)
    tab.value = "overview";
  authenticated.value = true;
}
// OIDC uses the same live root/session fence, including pre-render route changes.
const oidcAccountReads = new SessionReadGate();
function oidcContext(): OIDCSessionContext {
  const eligible =
    authenticated.value &&
    tab.value === "auth" &&
    installedManagementSchema() &&
    state.value.canManageAccounts === true;
  return {
    sessionStamp: eligible ? sessionStamp.value : "",
    ownerStamp: eligible ? (state.value.ownerStamp ?? "") : "",
    identityVersion: state.value.identityVersion ?? 0,
  };
}
function oidcAuthFailure(c: OIDCSessionContext) {
  if (sameOIDCContext(c, oidcContext()) && c.sessionStamp)
    onError(new APIError("unauthorized"));
}
function oidcEvents() {
  return {
    ...moduleEvents("oidc"),
    // This owner reports complete detached metadata before the execute request.
    receipt: () => {},
    evidence: workspace.bind((value: ReceiptEvidence) => {
      const c = oidcContext(),
        e = receiptEvidence(value);
      if (
        c.sessionStamp &&
        e.module === "oidc" &&
        e.ownerStamp === c.ownerStamp &&
        e.identityVersion === c.identityVersion &&
        ["identity.oidc.provider", "identity.oidc.mapping"].includes(
          e.operation,
        )
      )
        mutations.retain(e);
    }),
    result: workspace.bind((e: ReceiptEvidence, job: unknown) => {
      const c = oidcContext();
      if (
        c.sessionStamp &&
        e.module === "oidc" &&
        e.ownerStamp === c.ownerStamp &&
        e.identityVersion === c.identityVersion
      )
        mutations.reconcileEvidence(e, [job], c, oidcReceiptJob);
    }),
    rejected: workspace.bind((value: ReceiptEvidence, code: string) => {
      // Only the current component's definite pre-commit API rejection path calls this.
      const c = oidcContext();
      if (
        oidcDefiniteRejection(code) &&
        c.sessionStamp &&
        value.module === "oidc" &&
        value.ownerStamp === c.ownerStamp &&
        value.identityVersion === c.identityVersion
      )
        mutations.rejectEvidence(value);
    }),
    unauthorized: workspace.bind(oidcAuthFailure),
  };
}
watch(
  [
    authenticated,
    () => state.value.jobs,
    () => state.value.ownerStamp,
    () => state.value.identityVersion,
  ],
  () => {
    if (!authenticated.value || !workspace.stamp || !state.value.ownerStamp)
      return;
    const scope = {
      ownerStamp: state.value.ownerStamp,
      identityVersion: state.value.identityVersion ?? 0,
    };
    for (const e of [...(mutations.modules.oidc?.evidence ?? [])])
      mutations.reconcileEvidence(e, state.value.jobs, scope, (j) =>
        oidcReceiptJob(j, true),
      );
  },
);
watch(
  [
    tab,
    authenticated,
    sessionStamp,
    () => state.value.ownerStamp,
    () => state.value.identityVersion,
    () => state.value.canManageAccounts,
  ],
  () => {
    oidcAccountReads.invalidate();
    oidcAccounts.value = null;
    const c = oidcContext();
    if (!c.sessionStamp) return;
    const current = () => sameOIDCContext(c, oidcContext()) && !!c.sessionStamp;
    void oidcAccountReads.run(
      () =>
        authenticationTransaction(() => api<unknown>("account/list"), current),
      (value) => {
        if (current()) {
          const accounts = parseAccountsState(value);
          if (accounts.identityVersion === c.identityVersion)
            oidcAccounts.value = accounts;
        }
      },
      (e) => {
        if (current() && e instanceof APIError && e.code === "unauthorized")
          oidcAuthFailure(c);
      },
    );
  },
  { flush: "sync" },
);
onUnmounted(() => oidcAccountReads.invalidate());
function continueOIDC(url: string) {
  if (
    authenticated.value ||
    busy.value ||
    modeReading.value ||
    modeError.value ||
    passkeyLoginPending.value ||
    deviceCandidatePending.value ||
    authMode.value !== "local-account"
  )
    return;
  let target: URL;
  try {
    target = new URL(url);
  } catch {
    return;
  }
  if (
    target.protocol !== "https:" ||
    target.username ||
    target.password ||
    target.hash
  )
    return;
  authAttempts.invalidate();
  sessionState.invalidate();
  password.value = token.value = "";
  showPassword.value = false;
  busy.value = true;
  window.location.assign(target.href);
}

// The live App context also fences the render-to-child-prop delivery window.
const storageCapacityReads = new ReadEpoch();
// Publication lifetime must also change when an authority/route ABA is batched
// before rendering: a request epoch alone cannot revoke an already shown report.
const storageCapacityPublication = ref(0);
watch(
  [
    tab,
    authenticated,
    sessionStamp,
    () => state.value.ownerStamp,
    () => state.value.identityVersion,
    () => state.value.canReadStorageCapacity,
  ],
  () => {
    storageCapacityReads.invalidate();
    storageCapacityPublication.value++;
  },
  { flush: "sync" },
);
onUnmounted(() => storageCapacityReads.invalidate());
function runningBuildOwnerScope(): string {
  const s = state.value,
    identity = s.identityVersion ?? 0;
  return authenticated.value &&
    authMode.value === "local-account" &&
    stateReadStatus.value === "current" &&
    s.canManageAccounts === true &&
    identity > 0 &&
    s.sessionStamp === workspace.stamp &&
    s.ownerStamp === workspace.owner &&
    /^[a-f0-9]{64}$/.test(workspace.stamp)
    ? workspace.stamp + ":" + identity
    : "";
}
function runningBuildScope(): string {
  return tab.value === "settings" ? runningBuildOwnerScope() : "";
}
function requestScopedRunningBuild(
  currentScope: () => string,
  scope: string,
  signal: AbortSignal,
) {
  if (!scope || scope !== currentScope() || signal.aborted)
    return Promise.reject(Error("cancelled"));
  const ticket = workspace.ticket();
  const current = () =>
    !signal.aborted && workspace.accepts(ticket) && scope === currentScope();
  return authenticationTransaction(() => {
    if (!current()) throw Error("cancelled");
    return readRunningBuild(workspace.stamp, signal);
  }, current);
}
function requestRunningBuild(scope: string, signal: AbortSignal) {
  return requestScopedRunningBuild(runningBuildScope, scope, signal);
}
const assistantBulkStopCommand = computed(() =>
  bulkStopText(prefs.locale, "assistantCommand"),
);
const assistantBulkStopUnavailable = ref(false);
const mcpManagementView = ref<InstanceType<typeof MCPManagement>>();
const assistantExternalMCP = ref<AssistantExternalMode | null>(null);
const assistantExternalMCPTarget = ref<HTMLElement | null>(null);
const assistantExternalMCPUnavailable = ref(false);
const assistantExternalMCPText = computed(() => mcpAssistantCopy[prefs.locale]);
const assistantExternalResourceText = computed(
  () => mcpAssistantResourceCopy[prefs.locale],
);
const assistantExternalDisconnectText = computed(
  () => mcpAssistantDisconnectCopy[prefs.locale],
);
watch(
  [assistantOpen, tab, () => prefs.orb],
  () => {
    if (!assistantOpen.value || tab.value !== "mcp" || !prefs.orb)
      assistantExternalMCP.value = null;
  },
  { flush: "sync" },
);
watch(
  [sessionViewKey, () => state.value.identityVersion],
  () => {
    assistantExternalMCP.value = null;
  },
  { flush: "sync" },
);
watch(
  [query, assistantOpen, sessionViewKey],
  () => {
    assistantExternalMCPUnavailable.value = false;
  },
  { flush: "sync" },
);

watch(
  [tab, sessionViewKey, () => state.value.identityVersion],
  () => {
    bulkStopIndividualOnly.value = false;
  },
  { flush: "sync" },
);
watch(
  [query, assistantOpen, sessionViewKey],
  () => {
    assistantBulkStopUnavailable.value = false;
  },
  { flush: "sync" },
);
const assistantBuildText = computed(() => runningBuildCommands[prefs.locale]);
const assistantBuildReview = ref("");
const assistantBuildUnavailable = ref(false);
function assistantBuildScope(): string {
  const ownerScope = runningBuildOwnerScope();
  return ownerScope &&
    assistantOpen.value &&
    prefs.orb &&
    query.value === assistantBuildText.value
    ? JSON.stringify([
        ownerScope,
        workspace.ticket(),
        state.value.version,
        tab.value,
        prefs.locale,
      ])
    : "";
}
function assistantReviewedBuildScope(): string {
  const scope = assistantBuildScope();
  return scope === assistantBuildReview.value ? scope : "";
}
function requestAssistantRunningBuild(scope: string, signal: AbortSignal) {
  return requestScopedRunningBuild(assistantReviewedBuildScope, scope, signal);
}
watch(
  [assistantBuildScope, query, assistantOpen, () => prefs.orb],
  () => {
    assistantBuildReview.value = "";
    assistantBuildUnavailable.value = false;
  },
  { flush: "sync" },
);
function storageCapacityContext() {
  return {
    session: sessionStamp.value,
    owner: state.value.ownerStamp ?? "",
    identity: state.value.identityVersion ?? 0,
  };
}
function storageCapacityCurrent(
  context: ReturnType<typeof storageCapacityContext>,
) {
  const now = storageCapacityContext();
  return (
    authenticated.value &&
    tab.value === "storage" &&
    state.value.canReadStorageCapacity === true &&
    context.session === now.session &&
    context.owner === now.owner &&
    context.identity === now.identity
  );
}
async function readStorageCapacity(): Promise<unknown> {
  const context = storageCapacityContext();
  if (!storageCapacityCurrent(context)) throw new Error("stale_storage_read");
  const epoch = storageCapacityReads.begin();
  const current = () =>
    storageCapacityReads.accepts(epoch) && storageCapacityCurrent(context);
  try {
    const result = await api<unknown>("storage/capacity");
    if (!current()) throw new Error("stale_storage_read");
    return result;
  } catch (error) {
    if (!current()) throw new Error("stale_storage_read", { cause: error });
    throw error;
  }
}
function storageCapacityAuthFailure(
  context: ReturnType<typeof storageCapacityContext>,
) {
  if (storageCapacityCurrent(context)) onError(new APIError("unauthorized"));
}
function bulkStopState(value: {
  session: string;
  owner: string;
  identity?: number;
  pending: boolean;
  unknown: boolean;
  awaiting: boolean;
}) {
  if (
    value.session !== sessionStamp.value ||
    value.owner !== workspace.owner ||
    value.identity !== state.value.identityVersion
  )
    return;
  mutations.state("bulkStop", value.pending, value.unknown, value.awaiting);
}
function moduleEvents(source: string) {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState(source, pending, unknown, awaiting),
    ),
    receipt: workspace.bind((id: string) =>
      mutations.receipt(source, id, source === "oidc" ? "typed" : "core-job"),
    ),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind(() => onError(new APIError("unauthorized"))),
  };
}
function ownedFoldersScope(): string {
  return ownedFolderScopeFor(ownedFolderVisit.value);
}
// A synchronous leave/return can be coalesced into one render. Keep the
// visit in the pane key and local checks, never in the server identity.
const ownedFolderVisit = ref(0);
// Only the fact that this authority has seen a library survives a tab
// change. Never retain the listing or a first-use selection across visits.
const librarySeen = ref(false);
watch(
  [
    authenticated,
    sessionViewKey,
    sessionStamp,
    () => state.value.ownerStamp,
    () => state.value.identityVersion,
  ],
  () => {
    librarySeen.value = false;
  },
  { flush: "sync" },
);
function rememberLibrary(scope: string) {
  if (scope && scope === ownedFoldersScope()) librarySeen.value = true;
}
function ownedFolderScopeFor(visit: number): string {
  return authenticated.value &&
    tab.value === "files" &&
    authMode.value === "local-account" &&
    state.value.canManageAccounts === true &&
    state.value.canWrite === true &&
    !state.value.writeBlocked &&
    sessionViewKey.value &&
    sessionStamp.value
    ? JSON.stringify([
        sessionViewKey.value,
        sessionStamp.value,
        state.value.ownerStamp,
        state.value.identityVersion,
        visit,
      ])
    : "";
}
watch(
  () => ownedFolderScopeFor(0),
  () => {
    ownedFolderVisit.value++;
    ownedFolderPending.value = null;
  },
  { flush: "sync" },
);
async function ownedFolderOperation<T>(
  scope: string,
  signal: AbortSignal,
  action: (stamp: string, current: () => boolean) => Promise<T>,
  flight?: symbol,
) {
  const ticket = workspace.ticket();
  const stamp = sessionStamp.value;
  const current = () =>
    !!scope &&
    scope === ownedFoldersScope() &&
    (flight === undefined || ownedFolderPending.value === flight) &&
    !signal.aborted &&
    workspace.accepts(ticket);
  if (!current()) throw Error("cancelled");
  try {
    const result = await authenticationTransaction(() => {
      if (!current()) throw Error("cancelled");
      return action(stamp, current);
    }, current);
    if (!current()) throw Error("cancelled");
    return result;
  } catch (error) {
    if (!current()) throw Error("cancelled", { cause: error });
    if (error instanceof APIError && error.code === "unauthorized")
      onError(error);
    throw error;
  }
}
function listOwnedFolders(id: string, scope: string, signal: AbortSignal) {
  return ownedFolderOperation(scope, signal, (stamp) =>
    ownedFoldersList(id, stamp, signal),
  );
}
function createOwnedFolder(
  input: FolderCreate,
  scope: string,
  signal: AbortSignal,
) {
  return mutateOwnedFolder(scope, signal, (stamp) =>
    ownedFoldersCreate(input, stamp, signal),
  );
}
function moveOwnedFolder(
  input: FolderMove,
  name: string,
  scope: string,
  signal: AbortSignal,
) {
  return mutateOwnedFolder(scope, signal, (stamp) =>
    ownedFoldersMove(input, name, stamp, signal),
  );
}
function moveOwnedFile(
  input: FolderMoveFile,
  current: import("./file-browser-model.ts").FileItem,
  scope: string,
  signal: AbortSignal,
  mounted?: {
    from: import("./owned-folders-model.ts").FolderView;
    to: import("./owned-folders-model.ts").FolderView;
    beforeDispatch: () => void;
  },
) {
  return mutateOwnedFolder(scope, signal, (stamp) => {
    // The authentication queue may outlive the mounted-file review.
    mounted?.beforeDispatch();
    return ownedFoldersMoveFile(input, current, stamp, signal, mounted);
  });
}
function renameOwnedFolder(
  input: FolderRename,
  scope: string,
  signal: AbortSignal,
) {
  return mutateOwnedFolder(scope, signal, (stamp) =>
    ownedFoldersRename(input, stamp, signal),
  );
}
function renameOwnedFile(
  input: FolderRenameFile,
  current: import("./file-browser-model.ts").FileItem,
  scope: string,
  signal: AbortSignal,
  mountedView?: import("./owned-folders-model.ts").FolderView,
  reviewLive?: () => boolean,
) {
  return mutateOwnedFolder(scope, signal, (stamp, live) =>
    ownedFoldersRenameFile(
      input,
      current,
      stamp,
      signal,
      mountedView,
      () =>
        live() &&
        !otherMutationBlocked.value &&
        !serviceReplacement.value &&
        reviewLive?.() === true,
    ),
  );
}
function setOwnedFileTrashed(
  input: FolderTrashFile,
  current: import("./file-browser-model.ts").FileItem,
  toTrash: boolean,
  scope: string,
  signal: AbortSignal,
  mountedView?: import("./owned-folders-model.ts").FolderView,
  onDispatch?: () => void,
  reviewLive?: () => boolean,
) {
  return mutateOwnedFolder(scope, signal, (stamp, live) =>
    ownedFoldersSetTrashed(
      input,
      current,
      toTrash,
      stamp,
      signal,
      mountedView,
      onDispatch,
      () =>
        live() &&
        !otherMutationBlocked.value &&
        !serviceReplacement.value &&
        reviewLive?.() === true,
    ),
  );
}
function uploadOwnedFolder(
  input: FolderCreate,
  file: File,
  scope: string,
  signal: AbortSignal,
  controls: import("./api.ts").FolderUploadControls,
) {
  return mutateOwnedFolder(scope, signal, (stamp, current) =>
    ownedFoldersUpload(input, file, stamp, signal, {
      ...controls,
      active: current,
    }),
  );
}
const ownedMediaIntake = {
  preview(input: FolderCreate, file: File, scope: string, signal: AbortSignal) {
    return ownedFolderOperation(scope, signal, (stamp) =>
      previewMountedMedia(input, file, stamp, signal),
    );
  },
  write(
    review: MountedMediaReview,
    file: File,
    scope: string,
    signal: AbortSignal,
    controls: { current: () => boolean; dispatched: () => void },
  ) {
    return mutateOwnedFolder(scope, signal, (stamp) => {
      if (
        otherMutationBlocked.value ||
        serviceReplacement.value ||
        !controls.current()
      )
        throw Error("cancelled");
      return writeMountedMedia(
        review,
        file,
        stamp,
        signal,
        controls.dispatched,
      );
    });
  },
  cancel(id: string, scope: string, signal: AbortSignal) {
    return ownedFolderOperation(scope, signal, (stamp) =>
      cancelMountedMedia(id, stamp, signal),
    );
  },
};
function downloadOwnedFolder(
  parent: string,
  item: import("./file-browser-model.ts").FileItem,
  scope: string,
  signal: AbortSignal,
  mountedView?: import("./owned-folders-model.ts").FolderView,
) {
  return ownedFolderOperation(scope, signal, (stamp) =>
    ownedFoldersDownload(parent, item, stamp, signal, mountedView),
  );
}
async function mutateOwnedFolder<T>(
  scope: string,
  signal: AbortSignal,
  send: (stamp: string, current: () => boolean) => Promise<T>,
) {
  if (mutationHeld.value || scope !== ownedFoldersScope())
    throw Error("files_busy");
  const flight = Symbol();
  ownedFolderPending.value = flight;
  try {
    const result = await ownedFolderOperation(scope, signal, send, flight);
    if (ownedFolderPending.value !== flight || signal.aborted)
      throw Error("cancelled");
    return result;
  } catch (error) {
    if (ownedFolderPending.value !== flight || signal.aborted)
      throw Error("cancelled", { cause: error });
    throw error;
  } finally {
    if (ownedFolderPending.value === flight) ownedFolderPending.value = null;
  }
}
function fileEvents() {
  return {
    state: workspace.bind((value: FileState) => {
      const previous = fileRecovery.value;
      fileRecovery.value = value.recovery ? { ...value.recovery } : null;
      mutations.receipt("files", value.recovery?.planId ?? "", "file");
      mutations.state("files", value.pending, value.unknown, value.awaiting);
      fileDirty.value = value.dirty;
      // A validated initializer result still needs a fresh authoritative capability.
      if (previous?.kind === "initialize" && !value.recovery && !value.unknown)
        void refresh();
    }),
    dirty: workspace.bind((value: boolean) => {
      fileDirty.value = value;
    }),
    "discard-result": workspace.bind(fileDiscardResult),
  };
}
const fileTransport = computed<FileTransport>(() => {
  // Key the adapter to the workspace, not preferences or changing display labels.
  const viewKey = sessionViewKey.value;
  const ticket = workspace.ticket();
  const current = () =>
    viewKey === sessionViewKey.value &&
    workspace.accepts(ticket) &&
    authenticated.value;
  const checked = async <T,>(operation: () => Promise<T>): Promise<T> => {
    if (!current()) throw Error("cancelled");
    try {
      return await operation();
    } catch (e) {
      if (
        current() &&
        e &&
        typeof e === "object" &&
        "code" in e &&
        e.code === "unauthorized"
      )
        onError(new APIError("unauthorized"));
      throw e;
    }
  };
  const adapter = createFileTransport(
    <T,>(path: string, body?: unknown, signal?: AbortSignal) =>
      checked(() => fileManagementRequest<T>(path, body, signal)),
    () => {
      if (!current()) throw Error("cancelled");
      return managementHeaders();
    },
  );
  return {
    json: adapter.json,
    upload: (...args) => checked(() => adapter.upload(...args)),
    download: (...args) => checked(() => adapter.download(...args)),
  };
});
function iconEvents() {
  return {
    state: workspace.bind(
      (value: { ownerKey: string; identityKey: string; state: IconState }) => {
        if (
          value.ownerKey !== workspace.owner ||
          value.identityKey !== workspace.stamp
        )
          return;
        iconRecovery.value = value.state.recovery;
        mutations.state(
          "icons",
          value.state.pending,
          value.state.unknown,
          value.state.awaiting,
        );
      },
    ),
    dirty: workspace.bind((value: boolean) => {
      iconDirty.value = value;
    }),
  };
}
async function iconTransport<T>(path: string, body?: unknown): Promise<T> {
  const ticket = workspace.ticket();
  try {
    return await authenticationTransaction(
      () => api<T>(path, body),
      () =>
        workspace.accepts(ticket) &&
        authenticated.value &&
        tab.value === "icons",
    );
  } catch (e) {
    if (
      workspace.accepts(ticket) &&
      e instanceof APIError &&
      e.code === "unauthorized"
    )
      onError(e);
    throw e;
  }
}
function protectIconDraft(event: BeforeUnloadEvent) {
  if (
    !iconDirty.value &&
    !fileDirty.value &&
    !dlnaDirty.value &&
    !wafDirty.value &&
    !ftpDirty.value
  )
    return;
  event.preventDefault();
  event.returnValue = "";
}
function installedManagementSchema(): boolean {
  return [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    25, 26, 27, 28, 31, 32, 33, 34, 35, 36,
  ].includes(state.value.schema);
}
function centralModuleContext(source: string) {
  return {
    session: sessionStamp.value,
    owner: workspace.owner,
    identity: state.value.identityVersion ?? 0,
    version: state.value.version,
    active: tab.value === source,
    current: stateReadStatus.value === "current",
    allowed:
      authenticated.value &&
      authMode.value === "local-account" &&
      installedManagementSchema() &&
      state.value.canManageAccounts === true &&
      state.value.canWrite === true &&
      !state.value.writeBlocked,
    blocked:
      busy.value ||
      !!plan.value ||
      !!uncertainPlan.value ||
      serviceDraftDirty.value ||
      fileDirty.value ||
      iconDirty.value ||
      (source !== "dlna" && dlnaDirty.value) ||
      (source !== "waf" && wafDirty.value) ||
      (source !== "ftp" && ftpDirty.value) ||
      Object.entries(mutations.modules).some(
        ([id, m]) => id !== source && (m.pending || m.unknown || m.awaiting),
      ),
  };
}
// MCP delivery uncertainty is module-local. Only in-flight work enters the
// global mutation registry; core writeBlocked remains a global fence.
const mcpViewContext = computed<MCPContext>(() => ({
  owner: workspace.owner,
  session: sessionStamp.value,
  identityVersion: state.value.identityVersion ?? 0,
  configVersion: state.value.version,
}));
const localAIConversation = ref<InstanceType<typeof LocalAIConversation>>();
const localAIPending = ref(false);
const localAIReady = ref(false);
function localAILiveActive() {
  return assistantOpen.value && prefs.orb;
}
function localAICurrent(): LocalAIContext | null {
  if (
    !authenticated.value ||
    authMode.value !== "local-account" ||
    !sessionViewKey.value ||
    state.value.sessionStamp !== sessionStamp.value ||
    state.value.ownerStamp !== workspace.owner ||
    !/^[a-f0-9]{64}$/.test(sessionStamp.value) ||
    !/^[a-f0-9]{64}$/.test(workspace.owner) ||
    !(state.value.identityVersion! > 0)
  )
    return null;
  return {
    session: sessionStamp.value,
    owner: workspace.owner,
    identityVersion: state.value.identityVersion!,
    configVersion: state.value.version,
  };
}
const localAIContext = computed(localAICurrent);
const localAIServices = computed(() =>
  stateReadStatus.value === "current" && localAIContext.value
    ? state.value.services.map((s) => ({
        name: s.name,
        ...(assistantLocalProxyOwner() &&
        state.value.canWrite === true &&
        !state.value.writeBlocked &&
        state.value.appliedVersion === state.value.version &&
        state.value.runtime?.[s.name] === "stopped" &&
        assistantTCPIdleAllowed(s)
          ? { idle: s.tcpIdleSeconds || 60 }
          : {}),
      }))
    : [],
);
const localAITransport: typeof sendLocalAIRequest = async (
  action,
  body,
  context,
  signal,
  onDispatch,
) => {
  const original = decodeLocalAIContext(context),
    ticket = workspace.ticket(),
    view = sessionViewKey.value;
  const snapshot =
    body === undefined
      ? undefined
      : parsePasskeyJSON(JSON.stringify(body), 32768);
  const reducing =
    action === "cancel" || action === "review-cancel" || action === "status";
  const current = () => {
    const live = localAICurrent();
    return (
      !!live &&
      workspace.accepts(ticket) &&
      view === sessionViewKey.value &&
      live.session === original.session &&
      live.owner === original.owner &&
      live.identityVersion === original.identityVersion &&
      (reducing ||
        (live.configVersion === original.configVersion &&
          localAILiveActive() &&
          stateReadStatus.value === "current"))
    );
  };
  if (!current()) throw Error("authentication_superseded");
  return authenticationTransaction(async () => {
    if (!current()) throw Error("authentication_superseded");
    const response = await sendLocalAIRequest(
      action,
      snapshot,
      original,
      signal,
      () => {
        if (!current()) throw Error("authentication_superseded");
        onDispatch?.();
      },
    );
    // An admitted execute response carries the only job ID needed to cancel
    // after close. The component still suppresses all retired private output.
    if (action !== "execute" && !current())
      throw Error("authentication_superseded");
    return response;
  }, current);
};
const cloudAIScope = computed(() => {
  const context = localAICurrent();
  if (
    !context ||
    !localAILiveActive() ||
    stateReadStatus.value !== "current" ||
    state.value.canWrite !== true
  )
    return "";
  return [
    context.session,
    context.owner,
    context.identityVersion,
    context.configVersion,
    tab.value,
  ].join(":");
});
const cloudAITransport: CloudRequest = (
  action,
  body,
  signal,
  expectedScope,
) => {
  const original = localAICurrent();
  const current = () =>
    !!expectedScope && cloudAIScope.value === expectedScope && !signal.aborted;
  if (!original || !current())
    return Promise.reject(new Error("authentication_superseded"));
  const snapshot = body ? { ...body } : undefined;
  return authenticationTransaction(async () => {
    if (!current()) throw Error("authentication_superseded");
    const response = await cloudAIRequest(
      action,
      snapshot,
      original.session,
      original.owner,
      signal,
      () => {
        if (!current()) throw Error("authentication_superseded");
      },
    );
    if (!current()) throw Error("authentication_superseded");
    return response;
  }, current);
};
function inspectAssistantEvent(id: string) {
  if (!/^[a-f0-9]{48}$/.test(id)) return;
  const ticket = workspace.ticket(),
    identity = state.value.identityVersion,
    jobs = state.value.jobs,
    focused = document.activeElement;
  const sameSnapshot = () =>
    localAILiveActive() &&
    authenticated.value &&
    workspace.accepts(ticket) &&
    identity === state.value.identityVersion &&
    stateReadStatus.value === "current" &&
    jobs === state.value.jobs;
  if (!sameSnapshot()) return;
  const matches = jobs.filter(
    (job) => typeof job?.id === "string" && job.id.startsWith(id),
  );
  if (
    matches.length !== 1 ||
    matches[0].id !== id ||
    !navigate("history") ||
    !sameSnapshot()
  )
    return;

  historyView.value = "audit";
  Object.assign(jobHistoryCriteria, {
    service: "",
    status: "",
    idPrefix: id,
  });
  jobHistoryPage.value = 1;
  void nextTick(() => {
    if (
      !sameSnapshot() ||
      tab.value !== "history" ||
      historyView.value !== "audit" ||
      jobHistoryCriteria.idPrefix !== id ||
      jobHistory.value.total !== 1 ||
      jobHistory.value.rows[0]?.id !== id ||
      (document.activeElement !== focused &&
        !(
          focused &&
          !focused.isConnected &&
          document.activeElement === document.body
        ))
    )
      return;
    document.getElementById("job-history-row-" + id)?.focus();
  });
}
watch(query, () => localAIConversation.value?.invalidateDraft(), {
  flush: "sync",
});
watch(
  [
    assistantOpen,
    () => prefs.orb,
    () => state.value.identityVersion,
    sessionStamp,
    () => state.value.version,
    tab,
  ],
  () => {
    // Deterministic commands are not model prompts: preserve the existing
    // dirty-draft retry journey. Private free-form questions never survive.
    if (
      parseAssistantCommand({ source: "user", text: query.value }, prefs.locale)
        .kind !== "intent"
    )
      query.value = "";
  },
  { flush: "sync" },
);

function ddnsCurrentState(): State | null {
  return authenticated.value &&
    tab.value === "ddns" &&
    stateReadStatus.value === "current"
    ? state.value
    : null;
}
let cloudflareOperationGeneration = 0;
watch(
  [
    tab,
    sessionViewKey,
    () => state.value.identityVersion,
    () => state.value.version,
  ],
  () => {
    cloudflareOperationGeneration++;
  },
  { flush: "sync" },
);
const cloudflareOperationRecovery = shallowRef<Record<string, CloudflareFlow>>(
  {},
);
function retainCloudflareOperation(value: {
  owner: string;
  flow: CloudflareFlow | null;
}) {
  const saved = cloudflareOperationRecovery.value;
  if (value.flow) {
    if (Object.hasOwn(saved, value.owner) || Object.keys(saved).length < 64)
      cloudflareOperationRecovery.value = {
        ...saved,
        [value.owner]: value.flow,
      };
  } else if (
    saved[value.owner]?.job?.status === "succeeded" &&
    !saved[value.owner].uncertain
  ) {
    const next = { ...saved };
    delete next[value.owner];
    cloudflareOperationRecovery.value = next;
  }
}
const cloudflareOperationBlocked = computed(
  () =>
    busy.value ||
    !!uncertainPlan.value ||
    !!plan.value ||
    Object.entries(mutations.modules).some(
      ([id, m]) =>
        id !== "cloudflare-operation" && (m.pending || m.unknown || m.awaiting),
    ),
);
function cloudflareOperationCurrent(): CloudflareContext | null {
  const s = cloudflareConfigState();
  return s
    ? {
        session: s.sessionStamp!,
        owner: s.ownerStamp!,
        identityVersion: s.identityVersion!,
        configVersion: s.version,
      }
    : null;
}
const cloudflareOperationContext = computed(cloudflareOperationCurrent);
function cloudflareOperationActive() {
  return tab.value === "ddns" && authenticated.value;
}
const cloudflareOperationTransport: typeof sendCloudflareRequest = async (
  action,
  body,
  context,
  signal,
  dispatch,
) => {
  const generation = cloudflareOperationGeneration;
  const original = { ...context },
    ticket = workspace.ticket(),
    view = sessionViewKey.value,
    snapshot =
      body === undefined
        ? undefined
        : parsePasskeyJSON(JSON.stringify(body), 4096);
  const current = () => {
    const c = cloudflareOperationCurrent();
    return (
      generation === cloudflareOperationGeneration &&
      !!c &&
      generation === cloudflareOperationGeneration &&
      workspace.accepts(ticket) &&
      view === sessionViewKey.value &&
      cloudflareOperationActive() &&
      !cloudflareOperationBlocked.value &&
      c.session === original.session &&
      c.owner === original.owner &&
      c.identityVersion === original.identityVersion &&
      c.configVersion === original.configVersion
    );
  };
  if (!current()) throw Error("authentication_superseded");
  return authenticationTransaction(async () => {
    if (!current()) throw Error("authentication_superseded");
    const dispatchRecord: { flow?: CloudflareFlow } = {};
    try {
      return await sendCloudflareRequest(
        action,
        snapshot,
        original,
        signal,
        () => {
          if (!current()) throw Error("authentication_superseded");
          dispatch?.();
          if (action === "execute")
            dispatchRecord.flow =
              cloudflareOperationRecovery.value[original.owner];
        },
      );
    } catch (e) {
      const submitted = dispatchRecord.flow;
      // Only the typed pre-admission refusal for this exact dispatch can
      // retire the recovery copy. A lost reply still needs its original key.
      if (
        e instanceof APIError &&
        (e.code === "approval_stale" ||
          e.code === "cloudflare_dns_unknown_fenced" ||
          e.code === "plan_missing") &&
        current() &&
        submitted?.dispatched &&
        submitted.uncertain &&
        !submitted.job &&
        submitted === cloudflareOperationRecovery.value[original.owner] &&
        submitted.context.owner === original.owner &&
        submitted.context.session === original.session &&
        submitted.context.identityVersion === original.identityVersion &&
        submitted.context.configVersion === original.configVersion &&
        snapshot &&
        typeof snapshot === "object" &&
        "planId" in snapshot &&
        "key" in snapshot &&
        snapshot.planId === submitted.review.id &&
        snapshot.key === submitted.key
      ) {
        const next = { ...cloudflareOperationRecovery.value };
        delete next[original.owner];
        cloudflareOperationRecovery.value = next;
      }
      if (current() && e instanceof APIError && e.code === "unauthorized")
        onError(e);
      throw e;
    }
  }, current);
};
async function cancelCloudflareOperationReview(
  id: string,
  c: CloudflareContext,
) {
  const generation = cloudflareOperationGeneration;
  const ticket = workspace.ticket(),
    view = sessionViewKey.value;
  const current = () =>
    generation === cloudflareOperationGeneration &&
    workspace.accepts(ticket) &&
    view === sessionViewKey.value &&
    cloudflareOperationActive() &&
    sessionStamp.value === c.session &&
    workspace.owner === c.owner &&
    state.value.identityVersion === c.identityVersion;
  if (!current()) return;
  return authenticationTransaction(async () => {
    if (!current()) return;
    try {
      return await api("cancel", { planId: id });
    } catch (e) {
      if (current()) onError(e);
      throw e;
    }
  }, current);
}
interface CloudflareConfigOwner {
  draftId: symbol;
  proposal: CloudflareProposal;
  version: number;
  identity: number;
  session: string;
  owner: string;
  ticket: ReturnType<typeof workspace.ticket>;
  planId: string;
  retired: boolean;
}
const cloudflareConfigReview = shallowRef<CloudflareConfigOwner | null>(null);
const cloudflareConfigReceipt = ref("");
const cloudflareSavedDraft = shallowRef<symbol>();
let rootCancellationGeneration = 0;
let rootCancellationOwner: object | null = null;
function cloudflareConfigState(): State | null {
  const s = ddnsCurrentState();
  return s &&
    authMode.value === "local-account" &&
    installedManagementSchema() &&
    s.canManageAccounts === true &&
    s.canWrite === true &&
    !s.writeBlocked &&
    (s.identityVersion ?? 0) > 0 &&
    /^[a-f0-9]{64}$/.test(s.sessionStamp ?? "") &&
    /^[a-f0-9]{64}$/.test(s.ownerStamp ?? "")
    ? s
    : null;
}
function cloudflareConfigCurrent(c: CloudflareConfigOwner): boolean {
  const s = cloudflareConfigState();
  if (
    !s ||
    c.retired ||
    cloudflareConfigReview.value !== c ||
    !workspace.accepts(c.ticket) ||
    s.version !== c.version ||
    s.identityVersion !== c.identity ||
    s.sessionStamp !== c.session ||
    s.ownerStamp !== c.owner
  )
    return false;
  try {
    cloudflareProposal(c.proposal.after, c.proposal.before, s.services);
    return true;
  } catch {
    return false;
  }
}
const cloudflareConfigBlocked = computed(
  () =>
    mutationHeld.value ||
    moduleAwaiting.value ||
    serviceDraftDirty.value ||
    !!plan.value,
);
async function retireCloudflarePlan(value: unknown, c: CloudflareConfigOwner) {
  if (!value || typeof value !== "object" || !Object.hasOwn(value, "id"))
    return;
  const id = (value as { id: unknown }).id;
  if (
    typeof id !== "string" ||
    !/^[a-f0-9]{48}$/.test(id) ||
    !workspace.accepts(c.ticket) ||
    state.value.sessionStamp !== c.session
  )
    return;
  try {
    await api("cancel", { planId: id });
  } catch (e) {
    if (cloudflareConfigCurrent(c)) onError(e);
  }
}
function invalidateCloudflareConfig() {
  const c = cloudflareConfigReview.value;
  if (!c) return;
  c.retired = true;
  // A submitted tuple is not an editable review. Its original receipt survives.
  if (
    c.planId &&
    (uncertainPlan.value === c.planId || executingReceipt.value === c.planId)
  )
    return;
  cloudflareConfigReview.value = null;
  rootPreviewGate.invalidate();
  if (c.planId && plan.value?.id === c.planId) {
    const old = toRaw(plan.value);
    plan.value = null;
    key.value = "";
    void retireCloudflarePlan(old, c);
  }
}
watch(
  [
    tab,
    authenticated,
    sessionViewKey,
    () => state.value.identityVersion,
    () => state.value.version,
    () => state.value.sessionStamp,
    () => state.value.ownerStamp,
  ],
  () => {
    rootCancellationGeneration++;
    invalidateCloudflareConfig();
  },
  { flush: "sync" },
);
async function previewCloudflareConfig(
  proposal: CloudflareProposal,
  draftId: symbol,
) {
  if (cloudflareConfigBlocked.value) return;
  const s = cloudflareConfigState();
  if (!s) return;
  let detached: CloudflareProposal;
  try {
    detached = cloudflareProposal(proposal.after, proposal.before, s.services);
  } catch {
    errorCode.value = "config_conflict";
    return;
  }
  const c: CloudflareConfigOwner = {
    draftId,
    proposal: detached,
    version: s.version,
    identity: s.identityVersion ?? 0,
    session: s.sessionStamp ?? "",
    owner: s.ownerStamp ?? "",
    ticket: workspace.ticket(),
    planId: "",
    retired: false,
  };
  cloudflareConfigReview.value = c;
  cloudflareConfigReceipt.value = "";
  const gate = rootPreviewGate.begin(c.version, c.identity),
    owner = {};
  rootPreviewOwner = owner;
  busy.value = true;
  errorCode.value = "";
  notice.value = "";
  const focused = document.activeElement;
  try {
    const loaded = await api<unknown>("preview", detached.after);
    if (
      !cloudflareConfigCurrent(c) ||
      !rootPreviewGate.accepts(
        gate,
        state.value.version,
        state.value.identityVersion ?? 0,
      ) ||
      !cloudflarePlanMatches(loaded, detached, c.version, c.identity)
    ) {
      if (cloudflareConfigCurrent(c)) errorCode.value = "approval_binding";
      await retireCloudflarePlan(loaded, c);
      return;
    }
    c.planId = loaded.id;
    plan.value = loaded;
    key.value = crypto.randomUUID();
    await nextTick();
    if (
      cloudflareConfigCurrent(c) &&
      (document.activeElement === focused ||
        document.activeElement === document.body)
    )
      document.getElementById("cf-config-review")?.focus();
  } catch (e) {
    if (cloudflareConfigCurrent(c)) onError(e);
  } finally {
    if (workspace.accepts(c.ticket) && rootPreviewOwner === owner) {
      rootPreviewOwner = null;
      busy.value = false;
    }
  }
}
function mcpCurrent(): MCPContext | null {
  const c = centralModuleContext("mcp");
  return c.active &&
    c.current &&
    authenticated.value &&
    authMode.value === "local-account" &&
    installedManagementSchema() &&
    state.value.canManageMCPGrants === true &&
    state.value.ownerStamp === c.owner &&
    state.value.sessionStamp === c.session &&
    /^[a-f0-9]{64}$/.test(c.owner) &&
    /^[a-f0-9]{64}$/.test(c.session) &&
    c.identity > 0
    ? mcpViewContext.value
    : null;
}
const mcpBlocked = computed(
  () =>
    centralModuleContext("mcp").blocked ||
    state.value.writeBlocked ||
    state.value.canWrite !== true,
);
const mcpTransport = computed<MCPRequest>(() => {
  const ticket = workspace.ticket(),
    view = sessionViewKey.value;
  return async (action, body, context, onDispatch) => {
    const original = decodeMCPContext(context),
      snapshot =
        body === undefined
          ? undefined
          : parsePasskeyJSON(JSON.stringify(body), 8192);
    const writing = ["preview", "execute", "revoke", "retire"].includes(action);
    const current = () =>
      workspace.accepts(ticket) &&
      view === sessionViewKey.value &&
      sameMCPContext(original, mcpCurrent()) &&
      (!writing || !mcpBlocked.value);
    if (!current()) throw Error("authentication_superseded");
    try {
      return await authenticationTransaction(async () => {
        if (!current()) throw Error("authentication_superseded");
        const result = await sendMCPRequest(
          action,
          snapshot,
          original,
          undefined,
          () => {
            if (!current()) throw Error("authentication_superseded");
            onDispatch?.();
          },
        );
        if (!current()) throw Error("authentication_superseded");
        return result;
      }, current);
    } catch (e) {
      if (current() && e instanceof APIError && e.code === "unauthorized")
        onError(e);
      throw e;
    }
  };
});
function mcpEvents() {
  return {
    pending: workspace.bind((pending: boolean) =>
      mutations.state("mcp", pending, false, false),
    ),
    recovery: workspace.bind((r: MCPRecoveryState | null) => {
      mcpRecovery.value = r ? decodeMCPRecoveryState(r) : null;
    }),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind(() => {
      if (mcpCurrent()) onError(new APIError("unauthorized"));
    }),
  };
}
function terminalContext() {
  const c = centralModuleContext("terminal");
  return {
    ...c,
    allowed:
      c.allowed &&
      state.value.sessionStamp === c.session &&
      state.value.ownerStamp === c.owner &&
      /^[a-f0-9]{64}$/.test(c.session) &&
      /^[a-f0-9]{64}$/.test(c.owner) &&
      Number.isSafeInteger(c.identity) &&
      c.identity > 0 &&
      Number.isSafeInteger(c.version) &&
      c.version >= 0,
  };
}
const terminalViewContext = computed<TerminalContext>(() => ({
  sessionStamp: sessionStamp.value,
  ownerStamp: workspace.owner,
  identityVersion: state.value.identityVersion ?? 0,
  configVersion: state.value.version,
}));
function terminalFreshContext(): TerminalContext | null {
  const c = terminalContext();
  return c.active && c.current && c.allowed ? terminalViewContext.value : null;
}
function terminalConnectionContext(): TerminalContext | null {
  const c = terminalContext();
  // This is NOT admission for a ticket/new connection. The component may use it
  // only after its original socket has established, comparing the exact lease.
  return c.active &&
    c.allowed &&
    !c.blocked &&
    (stateReadStatus.value === "current" || stateReadStatus.value === "reading")
    ? terminalViewContext.value
    : null;
}
const terminalTransport = computed<TerminalTransport>(() => {
  const viewKey = sessionViewKey.value,
    ticket = workspace.ticket();
  return async (action, body, context, signal, onDispatch) => {
    const original = { ...context },
      write =
        action === "preview" || action === "execute" || action === "ticket";
    const current = () => {
      const now = terminalFreshContext();
      return (
        viewKey === sessionViewKey.value &&
        workspace.accepts(ticket) &&
        !!now &&
        sameTerminalContext(original, now) &&
        (!write || !terminalContext().blocked)
      );
    };
    if (!current()) throw Error("cancelled");
    try {
      const result = await authenticationTransaction(
        () =>
          terminalManagementRequest(
            "terminal/" + action,
            body,
            original,
            signal,
            () => {
              if (!current()) return false;
              onDispatch?.();
              return true;
            },
          ),
        current,
      );
      if (!current()) throw Error("cancelled");
      return result;
    } catch (e) {
      if (!current()) throw Error("cancelled", { cause: e });
      throw e;
    }
  };
});
function terminalEvidenceProjection(e: TerminalEvidence): ReceiptEvidence {
  // Pinned actor/id/time refine only the dedicated decoder, never change the
  // original registry identity after dispatch.
  return receiptEvidence({
    module: "terminal",
    planId: e.planId,
    digest: e.digest,
    operation: e.operation,
    version: e.version,
    ownerStamp: e.ownerStamp,
    identityVersion: e.identityVersion,
  });
}
function terminalEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("terminal", pending, unknown, awaiting),
    ),
    recovery: workspace.bind((incoming: TerminalRecovery) => {
      const c = terminalContext();
      let merged: TerminalEvidence[];
      try {
        const parsed = mergeTerminalRecovery([], incoming);
        merged = mergeTerminalRecovery(terminalRecovery.value?.receipts ?? [], {
          receipts: parsed.filter(
            (e) => e.ownerStamp === c.owner && e.identityVersion <= c.identity,
          ),
        });
      } catch {
        mutations.state("terminal", false, true, false);
        return;
      }
      for (const e of merged) mutations.retain(terminalEvidenceProjection(e));
      const value = { receipts: merged };
      if (JSON.stringify(value) !== JSON.stringify(terminalRecovery.value))
        terminalRecovery.value = value;
    }),
    settled: workspace.bind((original: TerminalEvidence, job: unknown) => {
      const c = terminalContext();
      if (
        !c.active ||
        !c.current ||
        !c.allowed ||
        original.ownerStamp !== c.owner ||
        original.identityVersion > c.identity
      )
        return;
      let event: TerminalEvidence;
      try {
        event = decodeTerminalEvidence(original);
      } catch {
        return;
      }
      const bound = terminalRecovery.value?.receipts.find((e) =>
        terminalEvidenceSame(e, event),
      );
      if (!bound) return;
      let expected: TerminalEvidence;
      try {
        expected = mergeTerminalRecovery([bound], { receipts: [event] })[0]!;
      } catch {
        return;
      }
      const result = mutations.reconcileEvidence(
        terminalEvidenceProjection(bound),
        [job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        (v) => {
          try {
            return terminalReceiptJob(v, expected);
          } catch {
            return null;
          }
        },
      );
      if (result !== "unknown")
        terminalRecovery.value = {
          receipts: terminalRecovery.value!.receipts.filter(
            (e) => !terminalEvidenceSame(e, bound),
          ),
        };
    }),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind(() => {
      if (terminalFreshContext()) onError(new APIError("unauthorized"));
    }),
  };
}

// Root-owned observation records contain no executable review or idempotency key.
// They are never restored as authority. Only actual dispatch can add evidence;
// only an observed fresh, namespaced receipt can authorize removing that record.
function cloudflaredContext() {
  const c = centralModuleContext("cloudflared");
  return {
    ...c,
    active: tab.value === "cloudflare",
    allowed:
      c.allowed &&
      state.value.sessionStamp === c.session &&
      state.value.ownerStamp === c.owner &&
      /^[a-f0-9]{64}$/.test(c.session) &&
      /^[a-f0-9]{64}$/.test(c.owner) &&
      Number.isSafeInteger(c.identity) &&
      c.identity > 0,
  };
}
const cloudflaredViewContext = computed<CloudflaredContext>(() => ({
  sessionStamp: sessionStamp.value,
  ownerStamp: workspace.owner,
  identityVersion: state.value.identityVersion ?? 0,
  configVersion: state.value.version,
}));
function cloudflaredFreshContext(): CloudflaredContext | null {
  const c = cloudflaredContext();
  return c.active && c.current && c.allowed
    ? cloudflaredViewContext.value
    : null;
}
function cloudflaredAuthorityContext(): CloudflaredContext | null {
  const c = cloudflaredContext();
  return c.active &&
    c.allowed &&
    ["current", "reading"].includes(stateReadStatus.value)
    ? cloudflaredViewContext.value
    : null;
}
function currentCloudflaredSources() {
  try {
    const url = new URL(window.location.origin);
    return cloudflaredSourceOptions(
      state.value.services,
      state.value.runtime,
      Number(url.port || (url.protocol === "https:" ? 443 : 80)),
    );
  } catch {
    return [];
  }
}
const cloudflaredSources = computed(currentCloudflaredSources);
let cloudflaredScope = 0;
let cloudflaredStatus: { scope: number; value: CloudflaredStatus } | null =
  null;
const cloudflaredPreviews = new Map<
  string,
  { e: CloudflaredEvidence; expires: number; mono: number; scope: number }
>();
const cloudflaredReceipts = new Map<
  string,
  { job: CloudflaredJob; scope: number; context: string; mono: number }
>();
let cloudflaredDispatch: CloudflaredEvidence | null = null;
watch(
  () => JSON.stringify(cloudflaredAuthorityContext()),
  () => {
    cloudflaredScope++;
    cloudflaredStatus = null;
    cloudflaredPreviews.clear();
    cloudflaredReceipts.clear();
    cloudflaredDispatch = null;
  },
  { flush: "sync" },
);
function cloudflaredSourceMatches(e: CloudflaredEvidence) {
  const source = currentCloudflaredSources().find(
    (s) => s.name === e.sourceService,
  );
  return (
    !!source &&
    source.origin === e.definition.origin &&
    source.originHost === e.definition.originHost &&
    (e.operation === "cloudflared.prepare" || source.ready)
  );
}
const cloudflaredTransport = computed<CloudflaredTransport>(() => {
  const ticket = workspace.ticket(),
    view = sessionViewKey.value;
  return async (action, body, context, signal, onDispatch) => {
    const original = { ...context },
      scope = cloudflaredScope;
    const snapshot = parsePasskeyJSON(JSON.stringify(body), 4096);
    validateCloudflaredRequest(action, snapshot);
    const b = snapshot as Record<string, unknown>;
    const writing = action.endsWith("/preview") || action.endsWith("/execute");
    const current = () => {
      const now = cloudflaredFreshContext();
      return (
        workspace.accepts(ticket) &&
        view === sessionViewKey.value &&
        scope === cloudflaredScope &&
        !!now &&
        sameCloudflaredContext(now, original) &&
        (!writing || !cloudflaredContext().blocked) &&
        !signal?.aborted
      );
    };
    if (!current()) throw Error("cancelled");
    try {
      return await authenticationTransaction(async () => {
        if (!current()) throw Error("cancelled");
        const wall = Date.now(),
          mono = performance.now();
        const timely = () =>
          Date.now() - wall < 8000 &&
          Date.now() >= wall &&
          performance.now() - mono < 8000;
        const preparing = action.startsWith("prepare/");
        const namespaceMatches = (e: CloudflaredEvidence) =>
          (e.operation === "cloudflared.prepare") === preparing;
        let expected: CloudflaredReviewExpected | undefined;
        let observed: typeof cloudflaredPreviews extends Map<string, infer V>
          ? V
          : never;
        let receipt: CloudflaredEvidence | undefined;
        if (action.endsWith("/preview")) {
          const status =
            cloudflaredStatus?.scope === scope ? cloudflaredStatus.value : null;
          if (!status) throw Error("cancelled");
          const row = status.services.find((r) => r.name === b.name);
          const source = currentCloudflaredSources().find(
            (s) =>
              s.name === (preparing ? b.sourceService : row?.sourceService),
          );
          if (
            !source ||
            !status.component ||
            (!preparing &&
              (!source.ready ||
                !status.liveAvailable ||
                !row ||
                (b.operation === "cloudflared.start"
                  ? row.runtime !== "closed"
                  : row.runtime !== "not_connected")))
          )
            throw Error("cancelled");
          if (
            preparing
              ? b.version !== original.configVersion
              : b.configVersion !== status.configVersion
          )
            throw Error("cancelled");
          expected = {
            operation: preparing
              ? "cloudflared.prepare"
              : (b.operation as "cloudflared.start" | "cloudflared.stop"),
            name: b.name as string,
            version: original.configVersion,
            configVersion: status.configVersion,
            identityVersion: original.identityVersion,
            sourceService: source.name,
            definition: preparing
              ? {
                  tunnelID: b.tunnelID as string,
                  hostname: b.hostname as string,
                  origin: source.origin,
                  originHost: source.originHost,
                }
              : row!.definition,
            componentSHA256: status.component.sha256,
          };
          if (
            expected.definition.origin !== source.origin ||
            expected.definition.originHost !== source.originHost
          )
            throw Error("cancelled");
          if (cloudflaredPreviews.size >= 64) throw Error("cancelled");
        }
        if (action.endsWith("/execute") || action.endsWith("/cancel")) {
          observed = cloudflaredPreviews.get(b.planId as string)!;
          if (
            !observed ||
            observed.scope !== scope ||
            !namespaceMatches(observed.e)
          )
            throw Error("cancelled");
          if (
            action.endsWith("/execute") &&
            (Date.now() >= observed.expires ||
              performance.now() >= observed.mono ||
              !cloudflaredSourceMatches(observed.e) ||
              cloudflaredRecoveries.value.some(
                (e) => e.ownerStamp === original.ownerStamp,
              ))
          )
            throw Error("cancelled");
        }
        if (action.endsWith("/receipt")) {
          receipt = cloudflaredRecoveries.value.find(
            (e) =>
              e.planId === b.planId &&
              namespaceMatches(e) &&
              e.ownerStamp === original.ownerStamp &&
              e.identityVersion <= original.identityVersion &&
              e.version <= original.configVersion,
          );
          if (!receipt) throw Error("cancelled");
        }
        const value = await cloudflaredManagementRequest(
          action,
          snapshot,
          original,
          signal,
          () => {
            if (!current() || !timely()) throw Error("cancelled");
            if (
              action.endsWith("/preview") &&
              expected &&
              !cloudflaredSourceMatches({
                ...expected,
                operation: expected.operation,
              } as CloudflaredEvidence)
            )
              throw Error("cancelled");
            if (action.endsWith("/execute")) {
              if (
                !cloudflaredSourceMatches(observed.e) ||
                Date.now() >= observed.expires ||
                performance.now() >= observed.mono
              )
                throw Error("cancelled");
              cloudflaredDispatch = observed.e;
              try {
                onDispatch?.();
              } finally {
                cloudflaredDispatch = null;
              }
              if (
                !cloudflaredRecoveries.value.some(
                  (e) =>
                    cloudflaredEvidenceKey(e) ===
                    cloudflaredEvidenceKey(observed.e),
                )
              )
                throw Error("cancelled");
              if (!current() || !timely()) throw Error("cancelled");
              cloudflaredPreviews.delete(observed.e.planId);
            } else onDispatch?.();
          },
        );
        if (!current() || !timely()) throw Error("cancelled");
        if (action === "status")
          cloudflaredStatus = {
            scope,
            value: decodeCloudflaredStatus(value, original),
          };
        if (expected) {
          const review = decodeCloudflaredReview(value, expected);
          cloudflaredPreviews.set(review.id, {
            e: cloudflaredEvidence(review, original),
            expires: Date.parse(review.expires),
            mono:
              performance.now() +
              Math.min(120000, Date.parse(review.expires) - Date.now()),
            scope,
          });
        }
        if (action.endsWith("/cancel") && decodeCloudflaredCancelled(value))
          cloudflaredPreviews.delete(b.planId as string);
        if (receipt) {
          const job = cloudflaredReceiptJob(value, receipt);
          cloudflaredReceipts.set(cloudflaredEvidenceKey(receipt), {
            job,
            scope,
            context: JSON.stringify(original),
            mono: performance.now() + 8000,
          });
        }
        return value;
      }, current);
    } catch (e) {
      if (current() && e instanceof APIError && e.code === "unauthorized")
        onError(e);
      if (!current()) throw Error("cancelled", { cause: e });
      throw e;
    }
  };
});
function cloudflaredEvidenceProjection(
  e: CloudflaredEvidence,
): ReceiptEvidence {
  return receiptEvidence({
    module: "cloudflared",
    planId: e.planId,
    digest: e.digest,
    operation: e.operation,
    version: e.version,
    ownerStamp: e.ownerStamp,
    identityVersion: e.identityVersion,
  });
}
function cloudflaredEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("cloudflared", pending, unknown, awaiting),
    ),
    unresolved: workspace.bind((incoming: unknown) => {
      const c = cloudflaredContext();
      try {
        const parsed = mergeCloudflaredRecovery([], incoming);
        const accepted = parsed.filter(
          (e) =>
            e.ownerStamp === c.owner &&
            e.identityVersion <= c.identity &&
            e.version <= c.version &&
            (cloudflaredRecoveries.value.some(
              (old) =>
                cloudflaredEvidenceKey(old) === cloudflaredEvidenceKey(e),
            ) ||
              (cloudflaredDispatch &&
                cloudflaredFreshContext() &&
                cloudflaredEvidenceKey(cloudflaredDispatch) ===
                  cloudflaredEvidenceKey(e))),
        );
        const merged = mergeCloudflaredRecovery(
          cloudflaredRecoveries.value,
          accepted,
        );
        for (const e of merged)
          mutations.retain(cloudflaredEvidenceProjection(e));
        cloudflaredRecoveries.value = merged;
      } catch {
        mutations.state("cloudflared", false, true, false);
      }
    }),
    settled: workspace.bind((original: unknown, value: unknown) => {
      const ctx = cloudflaredFreshContext();
      if (!ctx) return;
      try {
        const event = decodeCloudflaredEvidence(original),
          key = cloudflaredEvidenceKey(event);
        const bound = cloudflaredRecoveries.value.find(
            (e) => cloudflaredEvidenceKey(e) === key,
          ),
          proof = cloudflaredReceipts.get(key);
        if (
          !bound ||
          !proof ||
          proof.scope !== cloudflaredScope ||
          proof.context !== JSON.stringify(ctx) ||
          performance.now() >= proof.mono ||
          bound.ownerStamp !== ctx.ownerStamp ||
          bound.identityVersion > ctx.identityVersion ||
          bound.version > ctx.configVersion
        )
          return;
        const expected = mergeCloudflaredRecovery([bound], [event])[0]!;
        const job = cloudflaredReceiptJob(value, expected);
        if (JSON.stringify(job) !== JSON.stringify(proof.job)) return;
        const result = mutations.reconcileEvidence(
          cloudflaredEvidenceProjection(bound),
          [job],
          { ownerStamp: ctx.ownerStamp, identityVersion: ctx.identityVersion },
          (v) => {
            try {
              return cloudflaredReceiptJob(v, expected);
            } catch {
              return null;
            }
          },
        );
        if (result !== "unknown") {
          cloudflaredRecoveries.value = cloudflaredRecoveries.value.filter(
            (e) => cloudflaredEvidenceKey(e) !== key,
          );
          cloudflaredReceipts.delete(key);
          cloudflaredStatus = null;
        }
      } catch {
        /* Unproven events cannot clear original evidence. */
      }
    }),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind((captured: CloudflaredContext) => {
      const current = cloudflaredFreshContext();
      if (current && sameCloudflaredContext(current, captured))
        onError(new APIError("unauthorized"));
    }),
  };
}

function dockerContext() {
  const c = centralModuleContext("docker");
  return {
    ...c,
    allowed:
      c.allowed &&
      state.value.sessionStamp === c.session &&
      state.value.ownerStamp === c.owner &&
      /^[a-f0-9]{64}$/.test(c.session) &&
      /^[a-f0-9]{64}$/.test(c.owner) &&
      Number.isSafeInteger(c.identity) &&
      c.identity > 0 &&
      Number.isSafeInteger(c.version) &&
      c.version >= 0,
  };
}
const dockerViewContext = computed<DockerContext>(() => ({
  sessionStamp: sessionStamp.value,
  ownerStamp: workspace.owner,
  identityVersion: state.value.identityVersion ?? 0,
  configVersion: state.value.version,
}));
function dockerFreshContext(): DockerContext | null {
  const c = dockerContext();
  return c.active && c.current && c.allowed ? dockerViewContext.value : null;
}
function dockerAuthorityContext(): DockerContext | null {
  const c = dockerContext();
  return c.active &&
    c.allowed &&
    (stateReadStatus.value === "current" || stateReadStatus.value === "reading")
    ? dockerViewContext.value
    : null;
}
const dockerTransport = computed<DockerRequest>(() => {
  const ticket = workspace.ticket(),
    viewKey = sessionViewKey.value;
  return async (action, body, context, signal, onDispatch) => {
    const original = { ...context },
      write = ["inspect", "stats", "preview", "execute"].includes(action);
    const current = () => {
      const now = dockerFreshContext();
      return (
        viewKey === sessionViewKey.value &&
        workspace.accepts(ticket) &&
        now !== null &&
        sameDockerContext(original, now) &&
        (!write || !dockerContext().blocked)
      );
    };
    if (!current()) throw Error("cancelled");
    try {
      const value = await authenticationTransaction(
        () =>
          dockerManagementRequest(
            "docker/" + action,
            body,
            original,
            signal,
            () => {
              if (!current()) return false;
              onDispatch?.();
              return true;
            },
          ),
        current,
      );
      if (!current()) throw Error("cancelled");
      return value;
    } catch (e) {
      if (
        current() &&
        e instanceof APIError &&
        ["unauthorized", "closed"].includes(e.code)
      )
        onError(new APIError("unauthorized"));
      if (!current()) throw Error("cancelled", { cause: e });
      throw e;
    }
  };
});
function dockerEvidenceProjection(e: DockerEvidence): ReceiptEvidence {
  return receiptEvidence({
    module: "docker",
    planId: e.planId,
    digest: e.digest,
    operation: e.operation,
    version: e.configVersion,
    ownerStamp: e.ownerStamp,
    identityVersion: e.identityVersion,
  });
}
function dockerEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("docker", pending, unknown, awaiting),
    ),
    unresolved: workspace.bind((incoming: unknown) => {
      const c = dockerContext();
      try {
        const parsed = mergeDockerRecovery([], incoming);
        const merged = mergeDockerRecovery(
          dockerRecoveries.value,
          parsed.filter(
            (e) =>
              e.ownerStamp === c.owner &&
              e.identityVersion <= c.identity &&
              e.configVersion <= c.version,
          ),
        );
        for (const e of merged) mutations.retain(dockerEvidenceProjection(e));
        if (JSON.stringify(merged) !== JSON.stringify(dockerRecoveries.value))
          dockerRecoveries.value = merged;
      } catch {
        mutations.state("docker", false, true, false);
      }
    }),
    settled: workspace.bind((original: unknown, value: unknown) => {
      const c = dockerContext();
      let event: DockerEvidence;
      try {
        event = decodeDockerEvidence(original);
      } catch {
        return;
      }
      if (
        !c.active ||
        !c.current ||
        !c.allowed ||
        event.ownerStamp !== c.owner ||
        event.identityVersion > c.identity ||
        event.configVersion > c.version
      )
        return;
      const bound = dockerRecoveries.value.find(
        (e) => dockerEvidenceKey(e) === dockerEvidenceKey(event),
      );
      if (!bound) return;
      let expected: DockerEvidence;
      let receipt: ReturnType<typeof decodeDockerReceipt>;
      try {
        expected = mergeDockerRecovery([bound], [event])[0]!;
        receipt = decodeDockerReceipt(value);
        if (!currentDockerSettlement(expected, value, receipt)) return;
      } catch {
        return;
      }
      const result = mutations.reconcileEvidence(
        dockerEvidenceProjection(bound),
        [receipt.job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        (v) => {
          try {
            return decodeDockerJob(v);
          } catch {
            return null;
          }
        },
      );
      if (result !== "unknown")
        dockerRecoveries.value = dockerRecoveries.value.filter(
          (e) => dockerEvidenceKey(e) !== dockerEvidenceKey(bound),
        );
    }),
    refresh: workspace.bind(() => void refresh()),
  };
}

function deviceIdentityContext() {
  const c = centralModuleContext("deviceIdentity");
  return {
    ...c,
    active: tab.value === "identity",
    allowed:
      c.allowed &&
      state.value.sessionStamp === c.session &&
      state.value.ownerStamp === c.owner &&
      /^[a-f0-9]{64}$/.test(c.session) &&
      /^[a-f0-9]{64}$/.test(c.owner) &&
      Number.isSafeInteger(c.identity) &&
      c.identity > 0 &&
      Number.isSafeInteger(c.version) &&
      c.version >= 0,
  };
}
const deviceIdentityViewContext = computed<DeviceContext>(() => ({
  sessionStamp: sessionStamp.value,
  ownerStamp: workspace.owner,
  identityVersion: state.value.identityVersion ?? 0,
  configVersion: state.value.version,
}));
function deviceIdentityFreshContext(): DeviceContext | null {
  const c = deviceIdentityContext();
  return c.active && c.current && c.allowed
    ? deviceIdentityViewContext.value
    : null;
}
function deviceIdentityAuthorityContext(): DeviceContext | null {
  const c = deviceIdentityContext();
  return c.active &&
    c.allowed &&
    (stateReadStatus.value === "current" || stateReadStatus.value === "reading")
    ? deviceIdentityViewContext.value
    : null;
}
const deviceIdentityTransport = computed<DeviceTransport>(() => {
  const ticket = workspace.ticket(),
    viewKey = sessionViewKey.value,
    original = { ...deviceIdentityViewContext.value };
  return async (action, body, signal, onDispatch) => {
    const write = ["approve/preview", "revoke/preview", "execute"].includes(
      action,
    );
    const current = () => {
      const now = deviceIdentityFreshContext();
      return (
        workspace.accepts(ticket) &&
        viewKey === sessionViewKey.value &&
        now !== null &&
        sameDeviceContext(original, now) &&
        (!write || !deviceIdentityContext().blocked)
      );
    };
    if (action === "mode" || action.startsWith("request/") || !current())
      throw Error("cancelled");
    const result = await authenticationTransaction(
      () =>
        deviceIdentityRequest(action, body, original, signal, () => {
          if (!current()) return false;
          onDispatch?.();
          return true;
        }),
      current,
    );
    if (!current()) throw Error("cancelled");
    return result;
  };
});
function deviceIdentityEvidence(e: DeviceEvidence): ReceiptEvidence {
  return receiptEvidence({
    module: "deviceIdentity",
    planId: e.planId,
    digest: e.digest,
    operation: e.operation,
    version: e.version,
    ownerStamp: e.ownerStamp,
    identityVersion: e.identityVersion,
  });
}
function deviceIdentityEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("deviceIdentity", pending, unknown, awaiting),
    ),
    unresolved: workspace.bind((incoming: DeviceEvidence[]) => {
      const c = deviceIdentityContext();
      try {
        const parsed = mergeDeviceRecovery([], incoming);
        const merged = mergeDeviceRecovery(
          deviceIdentityRecoveries.value,
          parsed.filter(
            (e) => e.ownerStamp === c.owner && e.identityVersion <= c.identity,
          ),
        );
        for (const e of merged) mutations.retain(deviceIdentityEvidence(e));
        if (
          JSON.stringify(merged) !==
          JSON.stringify(deviceIdentityRecoveries.value)
        )
          deviceIdentityRecoveries.value = merged;
      } catch {
        mutations.state("deviceIdentity", false, true, false);
      }
    }),
    settled: workspace.bind((original: DeviceEvidence, job: unknown) => {
      const c = deviceIdentityContext();
      let event: DeviceEvidence;
      try {
        event = decodeDeviceEvidence(original);
      } catch {
        return;
      }
      if (
        !c.active ||
        !c.current ||
        !c.allowed ||
        event.ownerStamp !== c.owner ||
        event.identityVersion > c.identity
      )
        return;
      const bound = deviceIdentityRecoveries.value.find(
        (e) => deviceEvidenceKey(e) === deviceEvidenceKey(event),
      );
      if (!bound) return;
      let expected: DeviceEvidence;
      try {
        expected = mergeDeviceRecovery([bound], [event])[0]!;
      } catch {
        return;
      }
      const result = mutations.reconcileEvidence(
        deviceIdentityEvidence(bound),
        [job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        (v) => {
          try {
            return deviceReceiptJob(v, expected);
          } catch {
            return null;
          }
        },
      );
      if (result !== "unknown")
        deviceIdentityRecoveries.value = deviceIdentityRecoveries.value.filter(
          (e) => deviceEvidenceKey(e) !== deviceEvidenceKey(bound),
        );
    }),
    unauthorized: workspace.bind(() => {
      if (deviceIdentityFreshContext()) onError(new APIError("unauthorized"));
    }),
    refresh: workspace.bind(() => void refresh()),
  };
}
function deviceCandidateIntent(): string | number | null {
  return !authenticated.value &&
    authMode.value === "local-account" &&
    !busy.value &&
    !modeReading.value &&
    !modeError.value &&
    !passkeySessionCheckRequired.value &&
    !passkeyLoginPending.value
    ? oidcIntentEpoch.value
    : null;
}
const deviceCandidateRequest = computed<DeviceTransport>(() => {
  const intent = oidcIntentEpoch.value;
  return async (action, body, signal, onDispatch) => {
    const current = () => deviceCandidateIntent() === intent;
    if ((action !== "mode" && !action.startsWith("request/")) || !current())
      throw Error("cancelled");
    const value = await authenticationTransaction(
      () =>
        deviceIdentityRequest(action, body, null, signal, () => {
          if (!current()) return false;
          onDispatch?.();
          return true;
        }),
      current,
    );
    if (!current()) throw Error("cancelled");
    return value;
  };
});
watch(
  deviceCandidatePending,
  (pending) => {
    if (pending) oidcLoginGeneration.value++;
  },
  { flush: "sync" },
);
function passkeyContext() {
  const c = centralModuleContext("passkey");
  return {
    ...c,
    allowed:
      authenticated.value &&
      authMode.value === "local-account" &&
      installedManagementSchema() &&
      state.value.canEditProfile === true &&
      (state.value.identityVersion ?? 0) > 0 &&
      !state.value.writeBlocked,
  };
}
const passkeyAdapter = computed(() => {
  const viewKey = sessionViewKey.value,
    ticket = workspace.ticket();
  const request: PasskeyTransport = async (
    action,
    body,
    signal,
    onDispatch,
  ) => {
    const c = passkeyContext(),
      write = [
        "enroll-begin",
        "enroll-preview",
        "delete-preview",
        "execute",
      ].includes(action);
    const current = () => {
      const now = passkeyContext();
      return (
        viewKey === sessionViewKey.value &&
        workspace.accepts(ticket) &&
        now.active &&
        // A confirmed key change refreshes both root state and its own inventory.
        // The account-scoped GET may run during that root read, but never a
        // mutation or receipt. The exact owner/session and versions still bind it.
        (now.current ||
          (action === "devices" && stateReadStatus.value === "reading")) &&
        now.allowed &&
        c.session === now.session &&
        c.owner === now.owner &&
        c.identity === now.identity &&
        c.version === now.version &&
        (!write || !now.blocked)
      );
    };
    if (!current()) throw Error("cancelled");
    try {
      const value = await authenticationTransaction(
        () => passkeyRequest(action, body, signal, onDispatch),
        current,
      );
      if (!current()) throw Error("cancelled");
      return value;
    } catch (e) {
      if (!current()) throw Error("cancelled", { cause: e });
      throw e;
    }
  };
  return request;
});
function passkeyEvidence(e: PasskeyRecovery): ReceiptEvidence {
  return receiptEvidence({
    module: e.module,
    planId: e.planId,
    actor: e.actor,
    digest: e.digest,
    operation: e.operation,
    version: e.version,
    ownerStamp: e.ownerStamp,
    identityVersion: e.identityVersion,
  });
}
function passkeyEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("passkey", pending, unknown, awaiting),
    ),
    unresolved: workspace.bind((values: PasskeyRecovery[]) => {
      const c = passkeyContext();
      let incoming: PasskeyRecovery[];
      try {
        if (!Array.isArray(values) || values.length > 64)
          throw Error("invalid");
        incoming = values.map(decodePasskeyRecovery);
        if (new Set(incoming.map((r) => r.planId)).size !== incoming.length)
          throw Error("duplicate");
      } catch {
        mutations.state("passkey", false, true, false);
        return;
      }
      const saved = passkeyRecoveries.value;
      for (const e of incoming) {
        if (e.ownerStamp !== c.owner || e.identityVersion > c.identity)
          continue;
        const prior = saved.find((r) => r.planId === e.planId);
        if (prior) {
          if (
            passkeyRecoveryKey(prior) !== passkeyRecoveryKey(e) ||
            (prior.jobId && e.jobId && prior.jobId !== e.jobId)
          ) {
            mutations.state("passkey", false, true, false);
            continue;
          }
          prior.jobId ??= e.jobId;
        } else {
          if (saved.length >= 64) {
            mutations.state("passkey", false, true, false);
            break;
          }
          saved.push(structuredCopy(e));
        }
        mutations.retain(passkeyEvidence(e));
      }
      passkeyRecoveries.value = [...saved];
    }),
    settled: workspace.bind((original: PasskeyRecovery, job: unknown) => {
      const c = passkeyContext();
      if (
        !c.active ||
        !c.current ||
        !c.allowed ||
        original.ownerStamp !== c.owner
      )
        return;
      const bound = passkeyRecoveries.value.find(
        (e) => passkeyRecoveryKey(e) === passkeyRecoveryKey(original),
      );
      if (!bound) return;
      const result = mutations.reconcileEvidence(
        passkeyEvidence(bound),
        [job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        passkeyReceiptDecoder(bound),
      );
      if (result !== "unknown")
        passkeyRecoveries.value = passkeyRecoveries.value.filter(
          (e) => passkeyRecoveryKey(e) !== passkeyRecoveryKey(bound),
        );
    }),
    "not-accepted": workspace.bind(
      (original: PasskeyRecovery, proof: PasskeyNotAcceptedProof) => {
        const c = passkeyContext();
        if (
          !c.active ||
          !c.current ||
          !c.allowed ||
          original.ownerStamp !== c.owner ||
          original.identityVersion !== c.identity
        )
          return;
        const bound = passkeyRecoveries.value.find(
          (e) => passkeyRecoveryKey(e) === passkeyRecoveryKey(original),
        );
        if (!bound || !verifyPasskeyNotAcceptedProof(proof, bound)) return;
        mutations.rejectEvidence(passkeyEvidence(bound));
        passkeyRecoveries.value = passkeyRecoveries.value.filter(
          (e) => passkeyRecoveryKey(e) !== passkeyRecoveryKey(bound),
        );
      },
    ),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind(
      (c: { session: string; owner: string; identity: number }) => {
        const now = passkeyContext();
        if (
          now.active &&
          now.allowed &&
          c.session === now.session &&
          c.owner === now.owner &&
          c.identity === now.identity
        )
          onError(new APIError("unauthorized"));
      },
    ),
  };
}
const passkeyLoginRequest = computed(() => {
  const epoch = oidcIntentEpoch.value;
  const request: PasskeyTransport = async (
    action,
    body,
    signal,
    onDispatch,
  ) => {
    const current = () =>
      epoch === oidcIntentEpoch.value &&
      !authenticated.value &&
      authMode.value === "local-account" &&
      !busy.value &&
      !modeReading.value &&
      !modeError.value &&
      !passkeySessionCheckRequired.value &&
      !deviceCandidatePending.value;
    if (
      !["mode", "login-begin", "login-finish", "login-cancel"].includes(
        action,
      ) ||
      !current()
    )
      throw Error("cancelled");
    const value = await authenticationTransaction(
      () => passkeyRequest(action, body, signal, onDispatch),
      current,
    );
    if (!current()) throw Error("cancelled");
    return value;
  };
  return request;
});
async function checkPasskeySession(
  epoch: string | number,
  knownFinish = false,
) {
  const current = () =>
    epoch === oidcIntentEpoch.value &&
    !authenticated.value &&
    authMode.value === "local-account" &&
    !modeReading.value &&
    !modeError.value;
  if (!current() || busy.value) return;
  authAttempts.invalidate();
  sessionState.invalidate();
  busy.value = true;
  errorCode.value = "";
  try {
    let published = false;
    await authenticationTransaction(
      () =>
        sessionState.run(
          () => api<State>("state"),
          (loaded) => {
            if (!current()) return;
            publishState(loaded);
            reconcileReceipts();
            published = true;
          },
          () => {},
        ),
      current,
    );
    if (!published && current() && knownFinish)
      passkeySessionCheckRequired.value = true;
    if (published) broadcastSession();
  } catch {
    if (current() && knownFinish) passkeySessionCheckRequired.value = true;
  } finally {
    if (epoch === oidcIntentEpoch.value) busy.value = false;
  }
}
watch(
  passkeyLoginPending,
  (pending) => {
    if (pending) oidcLoginGeneration.value++;
  },
  { flush: "sync" },
);
watch(
  oidcIntentEpoch,
  () => {
    passkeySessionCheckRequired.value = false;
    passkeyLoginPending.value = false;
    deviceCandidatePending.value = false;
  },
  { flush: "sync" },
);

function ftpContext(): FTPContext {
  return centralModuleContext("ftp");
}
function ftpEvidence(key: FTPEvidenceKey): ReceiptEvidence {
  return receiptEvidence({
    module: "ftp",
    planId: key.planId,
    digest: key.digest,
    operation: key.operation,
    version: key.version,
    ownerStamp: key.ownerStamp,
    identityVersion: key.identityVersion,
  });
}
function ftpEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("ftp", pending, unknown, awaiting),
    ),
    receipts: workspace.bind((keys: FTPEvidenceKey[]) => {
      const c = ftpContext();
      if (
        !c.session ||
        !c.active ||
        !c.allowed ||
        !Array.isArray(keys) ||
        keys.length > 32
      )
        return;
      for (const key of keys) {
        if (
          key.module !== "ftp" ||
          !["ftp.start", "ftp.stop"].includes(key.operation) ||
          key.ownerStamp !== c.owner ||
          key.identityVersion > c.identity
        )
          continue;
        try {
          mutations.retain(ftpEvidence(key));
        } catch {
          mutations.state("ftp", false, true, false);
        }
      }
    }),
    recovery: workspace.bind((value: FTPRecovery) => {
      const c = ftpContext(),
        incoming = restoreFTPRecovery(value);
      if (!c.session || !incoming) {
        mutations.state("ftp", false, true, false);
        return;
      }
      const saved = ftpRecovery.value?.receipts ?? [];
      for (const item of incoming) {
        if (item.ownerStamp !== c.owner || item.identityVersion > c.identity)
          continue;
        const prior = saved.find((r) => r.planId === item.planId);
        if (prior) {
          const immutable = (r: FTPReceipt) => ({
            ...r,
            jobId: "",
            jobAt: "",
            state: "unknown",
          });
          if (
            JSON.stringify(immutable(prior)) !==
              JSON.stringify(immutable(item)) ||
            (prior.jobId && item.jobId && prior.jobId !== item.jobId) ||
            (prior.jobAt && item.jobAt && prior.jobAt !== item.jobAt)
          ) {
            mutations.state("ftp", false, true, false);
            continue;
          }
          prior.jobId ||= item.jobId;
          prior.jobAt ||= item.jobAt;
        } else {
          if (saved.length >= 32) {
            mutations.state("ftp", false, true, false);
            break;
          }
          saved.push(ftpCopy(item));
        }
        mutations.retain(ftpEvidence(ftpEvidenceKey(item)));
      }
      ftpRecovery.value = { receipts: saved };
    }),
    settled: workspace.bind((key: FTPEvidenceKey, job: unknown) => {
      const c = ftpContext();
      if (!c.active || !c.current || !c.allowed || key.ownerStamp !== c.owner)
        return;
      const bound = ftpRecovery.value?.receipts.find((r) =>
        ftpEvidenceSame(ftpEvidenceKey(r), key),
      );
      if (!bound) return;
      const result = mutations.reconcileEvidence(
        ftpEvidence(key),
        [job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        (v) => ftpReceiptJob(bound, v),
      );
      if (result !== "unknown")
        ftpRecovery.value = {
          receipts: ftpRecovery.value!.receipts.filter(
            (r) => !ftpEvidenceSame(ftpEvidenceKey(r), key),
          ),
        };
    }),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind(() => {
      const c = ftpContext();
      if (c.active && c.current && c.allowed)
        onError(new APIError("unauthorized"));
    }),
    dirty: workspace.bind((value: boolean) => {
      ftpDirty.value = value;
    }),
    "open-certificates": workspace.bind(() => navigate("certificates")),
  };
}

function wafContext(): WAFContext {
  const c = centralModuleContext("waf");
  return {
    ...c,
    allowed:
      authenticated.value &&
      authMode.value === "local-account" &&
      installedManagementSchema() &&
      (state.value.identityVersion ?? 0) > 0 &&
      state.value.canWrite === true &&
      !state.value.writeBlocked,
  };
}
function wafEvidence(key: WAFEvidenceKey): ReceiptEvidence {
  return receiptEvidence({
    module: "waf",
    planId: key.planId,
    digest: key.digest,
    operation: key.operation,
    version: key.version,
    ownerStamp: key.ownerStamp,
    identityVersion: key.identityVersion,
  });
}
const wafRequest: WAFRequest = (path, body, signal, onDispatch) =>
  wafManagementRequest(path, body, workspace.owner, signal, onDispatch);
function canRecoverWAF(intent: WAFRestartRecoveryIntent): boolean {
  const c = wafContext(),
    spec = state.value.services.find((s) => s.name === intent.service);
  const saved = wafRecovery.value?.receipts ?? [];
  if (
    !spec ||
    !wafSame(spec, intent.spec) ||
    !wafContextSame(c, intent.context) ||
    !intent.originals.length ||
    intent.originals.length !== saved.length ||
    !intent.originals.every((key) =>
      saved.some((r) => wafSame(wafReceiptKey(r), key)),
    )
  )
    return false;
  return canPrepareRestartRecovery({
    read: intent.read,
    service: spec,
    readContext: intent.context,
    context: c,
    receipts: saved,
    fresh: stateReadStatus.value === "current",
  });
}
function wafEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("waf", pending, unknown, awaiting),
    ),
    receipt: () => {},
    receipts: workspace.bind((keys: WAFEvidenceKey[]) => {
      const c = wafContext();
      if (
        !c.session ||
        !c.active ||
        !c.allowed ||
        !Array.isArray(keys) ||
        keys.length > 64
      )
        return;
      for (const key of keys) {
        if (
          key.module !== "waf" ||
          key.operation !== "http.waf" ||
          key.ownerStamp !== c.owner ||
          key.identityVersion > c.identity
        )
          continue;
        try {
          if (
            !restoreWAFRecovery({
              receipts: [{ ...key, jobId: "", jobAt: "", state: "unknown" }],
            })
          )
            throw Error("invalid");
          mutations.retain(wafEvidence(key));
        } catch {
          mutations.state("waf", false, true, false);
        }
      }
    }),
    recovery: workspace.bind((value: WAFRecovery) => {
      const c = wafContext(),
        incoming = restoreWAFRecovery(value);
      if (!c.session || !incoming) {
        mutations.state("waf", false, true, false);
        return;
      }
      const saved = wafRecovery.value?.receipts ?? [];
      for (const item of incoming) {
        if (item.ownerStamp !== c.owner || item.identityVersion > c.identity)
          continue;
        const key = wafReceiptKey(item),
          existing = saved.find((r) => wafSame(wafReceiptKey(r), key));
        // An immutable original tuple and its service cannot be rewritten by later lists.
        if (
          saved.some(
            (r) => r.planId === item.planId && !wafSame(wafReceiptKey(r), key),
          )
        ) {
          mutations.state("waf", false, true, false);
          continue;
        }
        if (existing) {
          if (
            (existing.jobId && item.jobId && existing.jobId !== item.jobId) ||
            (existing.jobAt && item.jobAt && existing.jobAt !== item.jobAt)
          ) {
            mutations.state("waf", false, true, false);
            continue;
          }
          existing.jobId ||= item.jobId;
          existing.jobAt ||= item.jobAt;
        } else {
          if (saved.length >= 64) {
            mutations.state("waf", false, true, false);
            break;
          }
          saved.push(wafCopy(item));
        }
        mutations.retain(wafEvidence(key));
      }
      wafRecovery.value = { receipts: saved };
    }),
    settled: workspace.bind((key: WAFEvidenceKey, job: unknown) => {
      const c = wafContext();
      if (!c.active || !c.current || !c.allowed || key.ownerStamp !== c.owner)
        return;
      const bound = wafRecovery.value?.receipts.find((r) =>
        wafSame(wafReceiptKey(r), key),
      );
      if (!bound) return;
      const outcome = mutations.reconcileEvidence(
        wafEvidence(key),
        [job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        (v) => wafReceiptJob(bound, v, c),
      );
      if (outcome !== "unknown")
        wafRecovery.value = {
          receipts: wafRecovery.value!.receipts.filter(
            (r) => !wafSame(wafReceiptKey(r), key),
          ),
        };
    }),
    rejected: workspace.bind(
      (key: WAFEvidenceKey, code: string, status: number) => {
        const c = wafContext();
        if (
          !c.active ||
          !c.current ||
          !c.allowed ||
          key.ownerStamp !== c.owner ||
          key.identityVersion !== c.identity ||
          !wafDefiniteRejection(code, status)
        )
          return;
        const bound = wafRecovery.value?.receipts.find((r) =>
          wafSame(wafReceiptKey(r), key),
        );
        if (!bound) return;
        mutations.rejectEvidence(wafEvidence(key));
        wafRecovery.value = {
          receipts: wafRecovery.value!.receipts.filter(
            (r) => !wafSame(wafReceiptKey(r), key),
          ),
        };
      },
    ),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind((origin: WAFContext) => {
      if (origin.session && wafContextSame(origin, wafContext()))
        onError(new APIError("unauthorized"));
    }),
    dirty: workspace.bind((value: boolean) => {
      wafDirty.value = value;
    }),
  };
}

function dlnaContext(): DLNAContext {
  return centralModuleContext("dlna");
}
function dlnaEvidence(key: DLNAEvidenceKey): ReceiptEvidence {
  return receiptEvidence({
    module: "dlna",
    planId: key.planId,
    digest: key.digest,
    operation: key.operation,
    version: key.version,
    ownerStamp: key.ownerStamp,
    identityVersion: key.identityVersion,
  });
}
function dlnaEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("dlna", pending, unknown, awaiting),
    ),
    // Legacy IDs and a missing item in a component's latest list never erase ledger evidence.
    receipt: () => {},
    receipts: workspace.bind((keys: DLNAEvidenceKey[]) => {
      const c = dlnaContext();
      if (!c.session || !c.active || !c.allowed || keys.length > 64) return;
      for (const key of keys) {
        if (key.ownerStamp !== c.owner || key.identityVersion > c.identity)
          continue;
        mutations.retain(dlnaEvidence(key));
      }
    }),
    recovery: workspace.bind((value: DLNARecovery) => {
      const c = dlnaContext(),
        incoming = restoreDLNARecovery(value);
      if (!c.session || !incoming) return;
      const saved = dlnaRecovery.value?.receipts ?? [];
      for (const item of incoming) {
        if (item.ownerStamp !== c.owner || item.identityVersion > c.identity)
          continue;
        const key = dlnaEvidenceKey(item);
        const existing = saved.find((r) =>
          dlnaEvidenceSame(dlnaEvidenceKey(r), key),
        );
        if (existing) {
          if (
            existing.name !== item.name ||
            JSON.stringify(existing.resources) !==
              JSON.stringify(item.resources) ||
            (existing.jobId && item.jobId && existing.jobId !== item.jobId) ||
            (existing.jobAt && item.jobAt && existing.jobAt !== item.jobAt)
          ) {
            mutations.state("dlna", false, true, false);
            continue;
          }
          // A later validated read may pin previously unknown immutable job metadata.
          existing.jobId ||= item.jobId;
          existing.jobAt ||= item.jobAt;
        } else {
          if (saved.length >= 64) {
            mutations.state("dlna", false, true, false);
            break;
          }
          saved.push(dlnaCopy(item));
        }
        mutations.retain(dlnaEvidence(key));
      }
      dlnaRecovery.value = { receipts: saved };
    }),
    settled: workspace.bind((key: DLNAEvidenceKey, job: unknown) => {
      const c = dlnaContext();
      if (!c.active || !c.current || !c.allowed || key.ownerStamp !== c.owner)
        return;
      const bound = dlnaRecovery.value?.receipts.find((r) =>
        dlnaEvidenceSame(dlnaEvidenceKey(r), key),
      );
      if (!bound) return;
      const outcome = mutations.reconcileEvidence(
        dlnaEvidence(key),
        [job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        (v) => dlnaReceiptJob(bound, v),
      );
      if (outcome !== "unknown")
        dlnaRecovery.value = {
          receipts: dlnaRecovery.value!.receipts.filter(
            (r) => !dlnaEvidenceSame(dlnaEvidenceKey(r), key),
          ),
        };
    }),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind(() => {
      const c = dlnaContext();
      if (c.active && c.allowed) onError(new APIError("unauthorized"));
    }),
    "open-files": workspace.bind(() => navigate("files")),
    dirty: workspace.bind((value: boolean) => {
      dlnaDirty.value = value;
    }),
  };
}
function structuredCopy<T>(value: T): T {
  return JSON.parse(JSON.stringify(value));
}
function webdavContext(): WebDAVContext {
  const c = centralModuleContext("webdav");
  const live = c.active && c.allowed && c.current;
  return {
    sessionStamp: live ? c.session : "",
    ownerStamp: live ? c.owner : "",
    identityVersion: c.identity,
  };
}
function webdavEvidence(e: WebDAVReceipt): ReceiptEvidence {
  return receiptEvidence({
    module: e.module,
    planId: e.planId,
    digest: e.digest,
    operation: e.operation,
    version: e.version,
    ownerStamp: e.ownerStamp,
    identityVersion: e.identityVersion,
  });
}
function webdavEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("webdav", pending, unknown, awaiting),
    ),
    recovery: workspace.bind((value: WebDAVReceipt[]) => {
      const c = centralModuleContext("webdav");
      let incoming: WebDAVReceipt[];
      try {
        incoming = parseWebDAVRecovery(value);
      } catch {
        mutations.state("webdav", false, true, false);
        return;
      }
      const saved = webdavRecovery.value;
      for (const e of incoming) {
        if (e.ownerStamp !== c.owner || e.identityVersion > c.identity)
          continue;
        const prior = saved.find((r) => r.planId === e.planId);
        if (prior && !sameWebDAVReceipt(prior, e)) {
          mutations.state("webdav", false, true, false);
          continue;
        }
        if (!prior) {
          if (saved.length >= 64) {
            mutations.state("webdav", false, true, false);
            break;
          }
          saved.push(structuredCopy(e));
        }
        mutations.retain(webdavEvidence(e));
      }
      webdavRecovery.value = [...saved];
    }),
    settled: workspace.bind((e: WebDAVReceipt, job: unknown) => {
      const c = centralModuleContext("webdav");
      if (
        !c.session ||
        !c.active ||
        !c.current ||
        !c.allowed ||
        e.ownerStamp !== c.owner
      )
        return;
      const bound = webdavRecovery.value.find((r) => sameWebDAVReceipt(r, e));
      if (!bound) return;
      const outcome = mutations.reconcileEvidence(
        webdavEvidence(bound),
        [job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        (v) => webdavReceiptJob(bound, [v]),
      );
      if (outcome !== "unknown")
        webdavRecovery.value = webdavRecovery.value.filter(
          (r) => !sameWebDAVReceipt(r, bound),
        );
    }),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind((c: WebDAVContext) => {
      if (c.sessionStamp && sameOIDCContext(c, webdavContext()))
        onError(new APIError("unauthorized"));
    }),
    "open-tls": workspace.bind(() => {
      navigate("web");
      void nextTick(() =>
        document.getElementById("service-tls-panel")?.focus(),
      );
    }),
  };
}
function rcloneEvidence(r: RcloneRecovery): ReceiptEvidence {
  // The actor pseudonym may be sealed later by the bound decoder; it is not a new receipt identity.
  return receiptEvidence({
    module: r.module,
    planId: r.planId,
    digest: r.digest,
    operation: r.operation,
    version: r.version,
    ownerStamp: r.ownerStamp,
    identityVersion: r.identityVersion,
  });
}
function rcloneEvents() {
  return {
    "mutation-state": workspace.bind(
      (pending: boolean, unknown: boolean, awaiting: boolean) =>
        moduleMutationState("rclone", pending, unknown, awaiting),
    ),
    unresolved: workspace.bind((values: RcloneRecovery[]) => {
      const c = centralModuleContext("rclone");
      let incoming: RcloneRecovery[];
      try {
        if (!Array.isArray(values) || values.length > 64)
          throw Error("invalid");
        incoming = values.map(decodeRcloneRecovery);
        if (new Set(incoming.map((r) => r.planId)).size !== incoming.length)
          throw Error("duplicate");
      } catch {
        mutations.state("rclone", false, true, false);
        return;
      }
      const saved = rcloneRecoveries.value;
      for (const r of incoming) {
        if (r.ownerStamp !== c.owner || r.identityVersion > c.identity)
          continue;
        const prior = saved.find((e) => e.planId === r.planId);
        if (prior) {
          if (
            rcloneRecoveryKey(prior) !== rcloneRecoveryKey(r) ||
            prior.identityVersion !== r.identityVersion ||
            (prior.jobId && r.jobId && prior.jobId !== r.jobId) ||
            (prior.actor && r.actor && prior.actor !== r.actor)
          ) {
            mutations.state("rclone", false, true, false);
            continue;
          }
          prior.jobId ||= r.jobId;
          if (!prior.actor && r.actor) prior.actor = r.actor;
        } else {
          if (saved.length >= 64) {
            mutations.state("rclone", false, true, false);
            break;
          }
          saved.push(structuredCopy(r));
        }
        mutations.retain(rcloneEvidence(r));
      }
      rcloneRecoveries.value = [...saved];
    }),
    settled: workspace.bind((r: RcloneRecovery, job: unknown) => {
      const c = centralModuleContext("rclone");
      if (
        !c.session ||
        !c.active ||
        !c.current ||
        !c.allowed ||
        r.ownerStamp !== c.owner
      )
        return;
      const bound = rcloneRecoveries.value.find(
        (e) =>
          rcloneRecoveryKey(e) === rcloneRecoveryKey(r) &&
          e.identityVersion === r.identityVersion,
      );
      if (!bound) return;
      const outcome = mutations.reconcileEvidence(
        rcloneEvidence(bound),
        [job],
        { ownerStamp: c.owner, identityVersion: c.identity },
        rcloneReceiptDecoder(bound),
      );
      if (outcome !== "unknown")
        rcloneRecoveries.value = rcloneRecoveries.value.filter(
          (e) =>
            rcloneRecoveryKey(e) !== rcloneRecoveryKey(bound) ||
            e.identityVersion !== bound.identityVersion,
        );
    }),
    refresh: workspace.bind(() => void refresh()),
    unauthorized: workspace.bind(
      (c: { session: string; owner: string; identity: number }) => {
        const now = centralModuleContext("rclone");
        if (
          now.active &&
          now.allowed &&
          c.session === now.session &&
          c.owner === now.owner &&
          c.identity === now.identity
        )
          onError(new APIError("unauthorized"));
      },
    ),
    "open-files": workspace.bind(() => navigate("files")),
  };
}
const rcloneAdapters = computed(() => {
  const viewKey = sessionViewKey.value,
    ticket = workspace.ticket();
  type Access = "read" | "write" | "verified-copy";
  function guard(c: ReturnType<typeof centralModuleContext>, access: Access) {
    const now = centralModuleContext("rclone");
    return (
      viewKey === sessionViewKey.value &&
      workspace.accepts(ticket) &&
      now.active &&
      // Adopting a successful receipt starts a separate background state
      // refresh. The already-qualified result read keeps the same owner,
      // session, versions and auth lock; mutations and other reads don't.
      (now.current ||
        (access === "verified-copy" && stateReadStatus.value === "reading")) &&
      now.allowed &&
      c.session === now.session &&
      c.owner === now.owner &&
      c.identity === now.identity &&
      c.version === now.version &&
      (access !== "write" || !now.blocked)
    );
  }
  async function checked<T>(
    operation: () => Promise<T>,
    access: Access = "read",
  ): Promise<T> {
    const c = centralModuleContext("rclone");
    const current = () => guard(c, access);
    if (!current()) throw Error("cancelled");
    try {
      const value = await authenticationTransaction(operation, current);
      if (!current()) throw Error("cancelled");
      return value;
    } catch (e) {
      if (!current()) throw Error("cancelled", { cause: e });
      if (e instanceof APIError && e.code === "unauthorized") onError(e);
      throw e;
    }
  }
  const request: RcloneTransport = (action, body, signal, onDispatch) =>
    checked(
      () => rcloneRequest(action, body, signal, onDispatch),
      action === "preview" || action === "execute" ? "write" : "read",
    );
  return {
    request,
    rejectSource(
      original: RcloneRecovery,
      signal: AbortSignal,
      key: string,
      error: unknown,
    ) {
      const c = centralModuleContext("rclone");
      if (
        !guard(c, "write") ||
        c.owner !== original.ownerStamp ||
        c.identity !== original.identityVersion ||
        c.version !== original.version ||
        state.value.jobs.some((j) => j.planId === original.planId)
      )
        return false;
      const bound = rcloneRecoveries.value.find(
        (row) =>
          rcloneRecoveryKey(row) === rcloneRecoveryKey(original) &&
          row.identityVersion === original.identityVersion,
      );
      if (
        !bound ||
        bound.jobId ||
        bound.actor ||
        !consumeRcloneSourceRefusal(error, signal, original.planId, key)
      )
        return false;
      mutations.rejectEvidence(rcloneEvidence(bound));
      rcloneRecoveries.value = rcloneRecoveries.value.filter(
        (r) => r !== bound,
      );
      return true;
    },
    loadFiles: (signal?: AbortSignal) => checked(() => loadRcloneFiles(signal)),
    download: (...args: Parameters<typeof downloadRcloneResult>) =>
      checked(() => downloadRcloneResult(...args), "verified-copy"),
  };
});
function frontendTLSEvents() {
  const epoch = frontendPairEpoch;
  return {
    ...moduleEvents("frontend-tls"),
    "pair-decision": workspace.bind(
      (value: typeof frontendPairDecision.value) => {
        if (epoch === frontendPairEpoch) frontendPairDecision.value = value;
      },
    ),
    recovery: workspace.bind((evidence: FrontendTLSRecovery | null) => {
      frontendTLSRecovery.value = evidence;
    }),
  };
}
function grpcEvents() {
  return {
    ...moduleEvents("grpc"),
    recovery: workspace.bind((evidence: GrpcRecovery | null) => {
      grpcRecovery.value = evidence;
    }),
  };
}
function grpcContext(): GrpcContext {
  return {
    session: sessionStamp.value,
    owner: workspace.owner,
    identity: state.value.identityVersion ?? 0,
    version: state.value.version,
    active: tab.value === "grpc",
    current: stateReadStatus.value === "current",
    allowed:
      authenticated.value &&
      authMode.value === "local-account" &&
      state.value.canWrite === true &&
      !state.value.writeBlocked,
    blocked:
      busy.value ||
      !!plan.value ||
      !!uncertainPlan.value ||
      serviceDraftDirty.value ||
      fileDirty.value ||
      iconDirty.value ||
      dlnaDirty.value ||
      wafDirty.value ||
      ftpDirty.value ||
      Object.entries(mutations.modules).some(
        ([id, m]) => id !== "grpc" && (m.pending || m.unknown || m.awaiting),
      ),
  };
}
function wolEvents() {
  return {
    ...moduleEvents("wol"),
    recovery: workspace.bind((evidence: WOLRecovery | null) => {
      wolRecovery.value = evidence;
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
    accounts: workspace.bind(
      () => void openAccountDestination("accounts", "access-heading"),
    ),
    sessions: workspace.bind(
      () => void openAccountDestination("sessions", "sessions-heading"),
    ),
    passkeys: workspace.bind(
      () => void openAccountDestination("passkey", "passkey-heading"),
    ),
    signout: workspace.bind(() => void signOut()),
    unauthorized: workspace.bind(() => onError(new APIError("unauthorized"))),
  };
}
async function sendAudit(request: AuditRequest) {
  clearAuditArtifact();
  const ticket = workspace.ticket(),
    identity = state.value.identityVersion;
  const current = () =>
    workspace.accepts(ticket) &&
    identity === state.value.identityVersion &&
    authenticated.value &&
    tab.value === "history" &&
    historyView.value === "audit";
  try {
    const page = await api<AuditPage>("audit/query", request.query);
    if (!current()) return;
    assertMCPAuditEntries(
      page.entries,
      state.value.canManageMCPGrants === true,
    );
    auditPager.accept(request, page);
  } catch (e) {
    if (!current()) return;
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
  clearAuditArtifact();
  auditNeedsSearch = false;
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
  if (
    !authenticated.value ||
    tab.value !== "history" ||
    historyView.value !== "audit" ||
    !auditPager.page ||
    !auditPager.active ||
    auditPager.loading ||
    auditExportBusy.value ||
    auditFullBusy.value
  )
    return;
  clearAuditArtifact();
  auditPager.error = "";
  auditExportBusy.value = true;
  const generation = auditExportGeneration;
  const page = auditPager.page;
  const query = { ...auditPager.active };
  const locale = prefs.locale,
    format = auditExportFormat.value;
  const ticket = workspace.ticket(),
    identity = state.value.identityVersion;
  const current = () =>
    generation === auditExportGeneration &&
    workspace.accepts(ticket) &&
    identity === state.value.identityVersion &&
    authenticated.value &&
    tab.value === "history" &&
    historyView.value === "audit" &&
    auditPager.page === page &&
    prefs.locale === locale &&
    auditExportFormat.value === format;
  try {
    const artifact = await exportAudit(query, locale, format);
    if (!current()) return;
    auditArtifact.value = artifact;
    auditDownload.replace(
      new Blob([artifact.content], { type: artifact.contentType }),
    );
  } catch (e) {
    if (current()) {
      auditPager.error =
        e instanceof APIError ? e.code : "audit_request_failed";
      if (e instanceof APIError && e.code === "unauthorized") onError(e);
    }
  } finally {
    if (current()) auditExportBusy.value = false;
  }
}
async function generateAuditFullExport() {
  if (
    !authenticated.value ||
    tab.value !== "history" ||
    historyView.value !== "audit" ||
    !auditPager.active ||
    !auditPager.page ||
    auditPager.loading ||
    auditExportBusy.value ||
    auditFullBusy.value ||
    !auditFullMatches.value
  )
    return;
  clearAuditArtifact();
  auditFullBusy.value = true;
  const generation = auditFullGeneration;
  const controller = new AbortController();
  auditFullController = controller;
  const ticket = workspace.ticket(),
    identity = state.value.identityVersion;
  const locale = prefs.locale,
    format = auditExportFormat.value;
  const query = auditFullFilter(auditPager.active);
  const current = () =>
    generation === auditFullGeneration &&
    workspace.accepts(ticket) &&
    identity === state.value.identityVersion &&
    authenticated.value &&
    tab.value === "history" &&
    historyView.value === "audit" &&
    prefs.locale === locale &&
    auditExportFormat.value === format &&
    auditFullMatches.value;
  try {
    const artifact = await exportAllAudit(
      query,
      locale,
      format,
      controller.signal,
    );
    if (!current()) return;
    auditFullDownload.replace(artifact.blob);
    auditFullArtifact.value = artifact;
  } catch (error) {
    if (!current()) return;
    auditFullError.value =
      error instanceof APIError ? error.code : "audit_request_failed";
    if (error instanceof APIError && error.code === "unauthorized")
      onError(error);
  } finally {
    if (current()) {
      auditFullBusy.value = false;
      auditFullController = null;
    }
  }
}
watch(
  () => [
    auditDraft.service,
    auditDraft.action,
    auditDraft.status,
    auditDraft.from,
    auditDraft.until,
  ],
  clearAuditFullArtifact,
  { flush: "sync" },
);
watch([auditExportFormat, () => prefs.locale], clearAuditArtifact, {
  flush: "sync",
});
watch(
  [sessionViewKey, () => state.value.identityVersion],
  () => {
    resetJobHistory();
    auditPager.reset();
    clearAuditArtifact();
    auditNeedsSearch = authenticated.value;
  },
  { flush: "sync" },
);
watch(
  [tab, authenticated, historyView],
  ([current, signedIn, view]) => {
    if (!signedIn || current !== "history" || view !== "audit") {
      clearJobHistoryArtifact();
      auditPageActor.value = "";
    }
    if (!signedIn) {
      auditPager.reset();
      clearAuditArtifact();
      return;
    }
    if (current !== "history" || view !== "audit") {
      auditPager.invalidate();
      clearAuditArtifact();
      return;
    }
    if (!auditPager.page && !auditNeedsSearch) void searchAudit();
  },
  { flush: "sync" },
);
onUnmounted(() => {
  sessionState.invalidate();
  jobHistoryActive = false;
  clearJobHistoryArtifact();
  modeGate.invalidate();
  authAttempts.invalidate();
  workspace.clear();
  sessionChannel?.close();
  auditPager.invalidate();
  clearAuditArtifact();
});
async function refresh() {
  stateReadStatus.value = "reading";
  clearJobHistoryArtifact();
  clearAuditArtifact();
  return sessionState.run(
    () => api<State>("state"),
    (loaded) => {
      publishState(loaded);
      reconcileReceipts();
    },
    (e) => {
      stateReadStatus.value = "failed";
      onError(e);
    },
  );
}
function reconcileReceipts() {
  // TLS receipts require exact digest/service/version readback in their typed owner.
  const moduleOutcome = mutations.reconcile(
    state.value.jobs.filter(
      (j) =>
        j.planId !== mutations.modules.grpc?.receipt &&
        j.operation !== "http.frontend_tls" &&
        !/^(?:identity\.oidc\.|identity\.passkey\.|identity\.device\.|mcp\.|cloudflared\.|docker\.|terminal\.|dlna\.|rclone\.|webdav\.|ftp\.|http\.waf)/.test(
          j.operation ?? "",
        ) &&
        j.operation !== "wol.send" &&
        j.operation !== "files.initialize",
    ),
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
  if (uncertainPlan.value) acceptServiceReceipt(state.value.jobs);
}
function acceptServiceReceipt(jobs: Job[]) {
  const receipt = rootReceipt.value;
  const job = serviceReceiptJob(receipt, jobs);
  if (!receipt || !job) return false;
  // At and id are immutable in the backend job; status/code may advance on readback.
  receipt.jobId = job.id;
  receipt.jobAt = job.at;
  const result = serviceReceiptOutcome(receipt, [job]);
  if (result === "unknown") return false;
  if (result === "succeeded" && receipt.service === form.name) {
    const conversation = assistantService.value;
    if (
      conversation?.intent.kind === "service.set-tcp-idle" &&
      conversation.planId === receipt.planId &&
      state.value.version === receipt.version &&
      !serviceDraftDirty.value
    ) {
      const live = state.value.services.find((s) => s.name === receipt.service);
      if (live && assistantTCPIdleAllowed(live))
        form.tcpIdleSeconds = live.tcpIdleSeconds || 60;
    }
    localPlaintext.value = undefined;
    editingName.value = receipt.service;
    if (receipt.version === state.value.version) {
      staticDraftConflict = false;
      proxyDraftConflict = false;
    }
    serviceDraftSnapshot.value = null;
    cleanServiceDraft.value = serviceDraftFingerprint();
  }
  lastServiceResult.value = configurationResult(receipt, [job]);
  if (cloudflareConfigReview.value?.planId === receipt.planId) {
    cloudflareConfigReview.value.retired = true;
    cloudflareConfigReview.value = null;
  }
  notice.value = result;
  uncertainPlan.value = executingReceipt.value = "";
  rootReceipt.value = null;
  plan.value = null;
  key.value = "";
  errorCode.value = result === "failed" ? job.code || "request_failed" : "";
  return true;
}
async function restoreBrowserSession() {
  stateReadStatus.value = "reading";
  return sessionState.run(
    () => api<State>("state"),
    (loaded) => {
      publishState(loaded);
      reconcileReceipts();
    },
    (e) => {
      stateReadStatus.value = "failed";
      if (!(e instanceof APIError && e.code === "unauthorized")) onError(e);
    },
  );
}
async function loadAuthenticationMode(locked = false, enrollment = false) {
  const epoch = modeGate.begin();
  modeReading.value = true;
  modeError.value = false;
  const read = async () => {
    if (!modeGate.accepts(epoch)) return false;
    const mode = parseAuthMode(await api<unknown>("auth/mode"));
    if (!modeGate.accepts(epoch) || (enrollment && authenticated.value))
      return false;
    if (enrollment && mode !== authMode.value) {
      token.value = "";
      username.value = "";
      password.value = "";
      showPassword.value = false;
      errorCode.value = "";
    }
    authMode.value = mode;
    oidcIntentEpoch.value++;
    return true;
  };
  try {
    return await (locked
      ? read()
      : authenticationTransaction(read, () => modeGate.accepts(epoch)));
  } catch {
    if (modeGate.accepts(epoch)) {
      if (!enrollment) authMode.value = "unknown";
      modeError.value = true;
    }
    return false;
  } finally {
    if (modeGate.accepts(epoch)) modeReading.value = false;
  }
}
async function recheckOwnerEnrollment() {
  if (
    authenticated.value ||
    busy.value ||
    modeReading.value ||
    (authMode.value !== "bootstrap-token" &&
      authMode.value !== "recovery" &&
      authMode.value !== "first-run")
  )
    return;
  // A local administrator may have finished setup while this page was open.
  // Only re-read the public mode; do not submit drafts or restore a session.
  await loadAuthenticationMode(false, true);
}
async function firstRunDone() {
  firstRunFinished.value = true;
  // The service leaves setup mode by restarting, so its answer is briefly
  // unavailable. Only a different mode ends the wait; nothing is re-submitted.
  for (let attempt = 0; attempt < 60 && firstRunFinished.value; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 1000));
    if (
      (await loadAuthenticationMode(false, true)) &&
      authMode.value !== "first-run"
    )
      return;
  }
  // Still in setup mode after a minute: fall back to the ordinary reload.
  if (firstRunFinished.value && authMode.value === "first-run")
    await loadAuthenticationMode();
}
async function retryAuthentication() {
  if (await loadAuthenticationMode()) await restoreBrowserSession();
}
async function signIn() {
  if (busy.value || modeReading.value || deviceCandidatePending.value) return;
  oidcIntentEpoch.value++;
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
async function openAccountDestination(
  destination: string,
  focusTarget: string,
) {
  if (destination === "passkey") {
    const access = passkeyContext();
    if (!access.allowed || !access.current) return;
  }
  const ticket = workspace.ticket(),
    identity = state.value.identityVersion;
  const focused = document.activeElement;
  if (!navigate(destination)) {
    if (fileNavigation?.destination === destination)
      fileNavigation.focusTarget = focusTarget;
    return;
  }
  const generation = fileNavigationGeneration;
  await nextTick();
  if (
    workspace.accepts(ticket) &&
    identity === state.value.identityVersion &&
    generation === fileNavigationGeneration &&
    tab.value === destination &&
    (document.activeElement === focused ||
      document.activeElement === document.body)
  )
    document.getElementById(focusTarget)?.focus();
}
function openPersonalProfile() {
  return openAccountDestination("profile", "profile-heading");
}
watch([() => state.value.version, () => state.value.identityVersion], () => {
  serviceReplacement.value = null;
  rootPreviewGate.invalidate();
  businessAuthGeneration.value++;
  if (!uncertainPlan.value) plan.value = null;
});
function openAccountPreferences() {
  return openAccountDestination("settings", "theme");
}
async function signOut() {
  if (logoutHeld.value) return;
  if (protectFileNavigation("signout")) return;
  businessAuthEditor.value?.reset();
  if (iconDirty.value) {
    tab.value = "icons";
    await nextTick();
    document.getElementById("icon-discard")?.focus();
    return;
  }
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
    !serviceNameTaken.value &&
    (form.kind !== "static" ||
      /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(form.site ?? "")) &&
    (network.enabled
      ? networkErrorField.value === null
      : loopbackEndpointsValid(
          form.kind,
          form.listen,
          validationTarget.value,
          form.httpAction,
        )) &&
    (form.kind === "static" || texting.value || form.listen !== form.target)
  );
}
async function preview(event?: Event) {
  if (
    serviceComposing.value ||
    (event as KeyboardEvent | undefined)?.isComposing
  )
    return;
  if (
    !serviceEditorVisible.value ||
    mutationHeld.value ||
    networkLocked.value ||
    backendDNSLocked.value
  )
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
  if (proxyDraftConflict && editingName.value && !assistantService.value) {
    errorCode.value = "config_conflict";
    return;
  }
  if (staticDraftConflict && editingName.value && form.kind === "static") {
    errorCode.value = "config_conflict";
    return;
  }
  if (serviceNameTaken.value) {
    errorCode.value = "servicesNameExists";
    await nextTick();
    nameInput.value?.focus();
    return;
  }
  const poolField = backendPoolError(form, network);
  if (poolField) {
    errorCode.value = "backend_pool_invalid";
    await nextTick();
    document.getElementById(poolField)?.focus();
    return;
  }
  if (backendDNSField.value) {
    errorCode.value = "backend_dns_invalid";
    await nextTick();
    document.getElementById(backendDNSField.value)?.focus();
    return;
  }
  if (network.enabled && networkErrorField.value !== null) {
    errorCode.value = "network_invalid";
    await nextTick();
    document.getElementById(networkErrorField.value ?? "network-mode")?.focus();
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
  const policyField =
    form.kind === "static" ? staticPolicyError(form.staticPolicy) : null;
  if (policyField) {
    errorCode.value = "static_policy_invalid";
    await nextTick();
    document.getElementById(policyField)?.focus();
    return;
  }
  if (httpService.value && !httpHostValid(form.httpHost ?? "", form.listen)) {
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
    httpService.value &&
    !httpPathValid(
      form.httpPathPrefix ?? "",
      (form.kind === "static" || proxying.value) && !!form.httpStripPrefix,
    )
  ) {
    errorCode.value = "invalid_http_path_policy";
    await nextTick();
    document.getElementById("http-path")?.focus();
    return;
  }
  if (
    proxying.value &&
    form.webSocket &&
    (!Number.isInteger(form.webSocketMaxSeconds) ||
      (form.webSocketMaxSeconds ?? 0) < 1 ||
      (form.webSocketMaxSeconds ?? 0) > 3600)
  ) {
    errorCode.value = "invalid_websocket_policy";
    await nextTick();
    document.getElementById("ws-seconds")?.focus();
    return;
  }
  const tcpField = tcpResourceField(form);
  if (tcpField) {
    errorCode.value = "tcp_policy_invalid";
    await nextTick();
    document.getElementById(tcpField)?.focus();
    return;
  }
  if (
    tcpResourceRequiresStop(
      state.value.services.find((s) => s.name === editingName.value),
      form,
    )
  ) {
    errorCode.value = "tcp_policy_change_requires_stop";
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
  if (textField.value) {
    errorCode.value = "http_text_policy_invalid";
    await nextTick();
    document
      .getElementById(
        textField.value === "http-text-body" &&
          !document.getElementById("http-text-body")
          ? "http-text-replace"
          : textField.value,
      )
      ?.focus();
    return;
  }
  if (transferField.value) {
    errorCode.value = "http_transfer_policy_invalid";
    await nextTick();
    document.getElementById(transferField.value)?.focus();
    return;
  }
  const authField = httpService.value
    ? businessAuthError(form.httpAuth, form.kind, form.httpAction)
    : null;
  if (authField) {
    errorCode.value = "business_auth_policy_invalid";
    await nextTick();
    document.getElementById(authField)?.focus();
    return;
  }
  if (!valid()) {
    errorCode.value = "invalid_spec";
    await nextTick();
    nameInput.value?.focus();
    return;
  }
  if (forwardingConflict.value) {
    await nextTick();
    document.getElementById("listen")?.focus();
    return;
  }
  if (
    httpService.value &&
    form.httpAuth &&
    form.enabled &&
    !businessAuthEditor.value?.validate()
  )
    return;
  // A new preflight supersedes all unsubmitted local execution authority.
  plan.value = null;
  key.value = "";
  const ticket = workspace.ticket();
  const context = rootPreviewGate.begin(
    state.value.version,
    state.value.identityVersion ?? 0,
  );
  const owner = {};
  const focused = document.activeElement;
  const previewRoute = tab.value;
  const conversation = assistantService.value;
  let focusInvalidName = false;
  rootPreviewOwner = owner;
  busy.value = true;
  try {
    // These narrow operations send one exact Spec, not a draft rebuilt from
    // the generic editor (which may normalize unrelated defaults).
    const reviewedSpec =
      conversation &&
      (conversation.before.kind === "http" ||
        conversation.intent.kind === "service.set-tcp-idle")
        ? assistantResolveService(
            conversation.intent,
            conversation.proxyRestore,
          )
        : undefined;
    if (reviewedSpec && reviewedSpec.kind !== "change") return;
    if (conversation?.before.frontendProtocol === "https") {
      const approved = await readAssistantHTTPSProof(conversation);
      if (!assistantServiceCurrent(conversation)) return;
      if (!approved) {
        assistantServiceNotice.value = "serviceUnavailable";
        return;
      }
      conversation.tlsProof = approved;
    }
    const payload =
      reviewedSpec?.after ??
      servicePayload(form, network, cors, transfer, text);
    const loaded =
      payload.httpAuth && payload.enabled
        ? await businessAuthEditor.value?.preview(payload, false)
        : await api<Plan>("preview", payload);
    if (!loaded) return;
    if (
      !workspace.accepts(ticket) ||
      !rootPreviewGate.accepts(
        context,
        state.value.version,
        state.value.identityVersion ?? 0,
      )
    ) {
      if (conversation)
        await retireReturnedAssistantPreview(loaded, conversation);
      return;
    }
    // The server may already have moved past our editor without a local refresh.
    if (!conversation && (isHTTPProxy(payload) || payload.kind === "static")) {
      const privateReview =
        payload.network?.mode === "private-v1" ||
        loaded.before?.network?.mode === "private-v1";
      if (
        loaded.version !== context.version ||
        (Object.hasOwn(loaded, "identityVersion") &&
          loaded.identityVersion !== context.identityVersion) ||
        (privateReview &&
          (!Number.isSafeInteger(context.identityVersion) ||
            context.identityVersion < 1 ||
            !Object.hasOwn(loaded, "identityVersion")))
      ) {
        if (payload.kind === "static" && editingName.value)
          staticDraftConflict = true;
        errorCode.value = "config_conflict";
        return;
      }
    }
    // Generic preview is an upsert. A create/copy must never silently become an update.
    if (!editingName.value && loaded.before !== null) {
      businessAuthEditor.value?.reset();
      try {
        await api("cancel", { planId: loaded.id });
      } catch (e) {
        if (
          workspace.accepts(ticket) &&
          rootPreviewGate.accepts(
            context,
            state.value.version,
            state.value.identityVersion ?? 0,
          ) &&
          e instanceof APIError &&
          e.code === "unauthorized"
        ) {
          onError(e);
          return;
        }
        // Even if preview retirement fails, no execution authority is published.
        // The server's ordinary preview expiry remains authoritative.
      }
      if (
        !workspace.accepts(ticket) ||
        !rootPreviewGate.accepts(
          context,
          state.value.version,
          state.value.identityVersion ?? 0,
        )
      )
        return;
      errorCode.value = "servicesNameExists";
      focusInvalidName = true;
      return;
    }
    if (
      conversation &&
      (!assistantServiceCurrent(conversation) ||
        !assistantServiceReviewMatches(
          loaded,
          conversation.intent,
          conversation.before,
          conversation.version,
          conversation.identity,
          {
            owner: assistantLocalProxyOwner(),
            restore: conversation.proxyRestore,
          },
        ))
    ) {
      assistantServiceNotice.value = "serviceRejected";
      await retireReturnedAssistantPreview(loaded, conversation);
      return;
    }
    if (conversation) conversation.planId = loaded.id;
    plan.value = loaded;
    key.value = crypto.randomUUID();
    await nextTick();
    if (
      workspace.accepts(ticket) &&
      rootPreviewOwner === owner &&
      tab.value === previewRoute &&
      serviceEditorVisible.value &&
      (document.activeElement === focused ||
        document.activeElement === document.body)
    )
      document
        .getElementById(
          conversation?.intent.kind === "service.set-tcp-idle"
            ? "assistant-service-review"
            : "review",
        )
        ?.focus();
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
    if (workspace.accepts(ticket) && rootPreviewOwner === owner) {
      rootPreviewOwner = null;
      busy.value = false;
      if (focusInvalidName) {
        await nextTick();
        if (
          workspace.accepts(ticket) &&
          rootPreviewOwner === null &&
          !mutationHeld.value &&
          tab.value === previewRoute &&
          serviceEditorVisible.value &&
          rootPreviewGate.accepts(
            context,
            state.value.version,
            state.value.identityVersion ?? 0,
          ) &&
          (document.activeElement === focused ||
            document.activeElement === document.body)
        )
          nameInput.value?.focus();
      }
    }
  }
}
async function execute() {
  const cf = cloudflareConfigReview.value;
  const cloudflareOwned = !!cf && cf.planId === plan.value?.id;
  if (
    (!serviceEditorVisible.value && !cloudflareOwned) ||
    mutationHeld.value ||
    !plan.value
  )
    return;
  if (
    cloudflareOwned &&
    (!cloudflareConfigCurrent(cf!) ||
      !cloudflarePlanMatches(
        toRaw(plan.value),
        cf!.proposal,
        cf!.version,
        cf!.identity,
      ) ||
      Date.parse(plan.value.expires) <= Date.now())
  )
    return;
  if (
    !cloudflareOwned &&
    assistantService.value &&
    (assistantService.value.planId !== plan.value.id ||
      !assistantServiceCurrent(assistantService.value) ||
      !assistantServiceReviewMatches(
        plan.value,
        assistantService.value.intent,
        assistantService.value.before,
        assistantService.value.version,
        assistantService.value.identity,
        {
          owner: assistantLocalProxyOwner(),
          restore: assistantService.value.proxyRestore,
        },
      ) ||
      Date.parse(plan.value.expires) <= Date.now())
  ) {
    assistantServiceNotice.value = "serviceRejected";
    return;
  }
  const assistantReview = !cloudflareOwned && assistantService.value;
  if (assistantReview) {
    // The confirmation covers the reviewed rule, not whatever the last
    // dashboard read showed. Re-read for every assistant service change;
    // native CAS still covers config changes after this read.
    const viewed = plan.value;
    const readTicket = workspace.ticket();
    busy.value = true;
    let sameTLS = assistantReview.before.frontendProtocol !== "https";
    try {
      await refresh();
      if (!sameTLS && assistantServiceCurrent(assistantReview)) {
        const approved = await readAssistantHTTPSProof(assistantReview);
        sameTLS = !!approved && approved === assistantReview.tlsProof;
      }
    } finally {
      if (workspace.accepts(readTicket)) busy.value = false;
    }
    if (!workspace.accepts(readTicket)) return;
    if (
      !sameTLS ||
      mutationHeld.value ||
      plan.value !== viewed ||
      !assistantServiceCurrent(assistantReview) ||
      Date.parse(viewed.expires) <= Date.now()
    ) {
      if (
        assistantService.value === assistantReview &&
        (!plan.value || plan.value === viewed)
      ) {
        assistantServiceNotice.value = "serviceRejected";
        // The version watcher can already have discarded the local review.
        // In that case retire only the original server plan, if still allowed.
        if (!plan.value && !mutationHeld.value)
          void retireReturnedAssistantPreview(viewed, assistantReview);
        retireAssistantServiceReview();
      }
      return;
    }
  }
  const ticket = workspace.ticket();
  const approved = plan.value;
  const executionKey = key.value;
  if (cloudflareOwned) cloudflareConfigReceipt.value = approved.id;
  rootReceipt.value = serviceReceipt(approved);
  lastServiceResult.value = configurationResult(rootReceipt.value, []);
  // Seal execution authority before dispatch, including a lost/unknown 200 response.
  uncertainPlan.value = executingReceipt.value = approved.id;
  busy.value = true;
  businessAuthEditor.value?.submitted();
  errorCode.value = "";
  try {
    const job = await api<Job>("execute", {
      planId: approved.id,
      key: executionKey,
      confirm: true,
    });
    if (!workspace.accepts(ticket)) return;
    const accepted = acceptServiceReceipt([job]);
    if (!accepted) errorCode.value = "outcome_unknown";
    executingReceipt.value = "";
    await refresh();
    // A matching configuration alone never settles an ambiguous submission.
    if (
      cloudflareOwned &&
      cf &&
      accepted &&
      job.status === "succeeded" &&
      job.actor === approved.actor &&
      workspace.accepts(ticket)
    ) {
      const s = cloudflareConfigState();
      const result = lastServiceResult.value;
      if (
        s &&
        s.sessionStamp === cf.session &&
        s.ownerStamp === cf.owner &&
        s.identityVersion === cf.identity &&
        s.version === cf.version + 1 &&
        result?.outcome === "succeeded" &&
        result.receipt.planId === cf.planId
      ) {
        const saved = serviceReceiptJob(result.receipt, s.jobs);
        if (saved?.status === "succeeded" && saved.actor === approved.actor)
          cloudflareSavedDraft.value = cf.draftId;
      }
    }
  } catch (e) {
    if (!workspace.accepts(ticket)) return;
    const unknown =
      cloudflareOwned ||
      !(e instanceof APIError) ||
      ["connection_unknown", "outcome_unknown"].includes(e.code);
    if (!unknown) {
      if (rootReceipt.value)
        lastServiceResult.value = {
          receipt: { ...rootReceipt.value },
          outcome: "rejected",
          code: e instanceof APIError ? e.code : "",
        };
      uncertainPlan.value = executingReceipt.value = "";
      rootReceipt.value = null;
      plan.value = null;
      key.value = "";
    }
    onError(e);
    if (!workspace.accepts(ticket)) return;
    executingReceipt.value = "";
    await refresh();
  } finally {
    if (workspace.accepts(ticket)) busy.value = false;
  }
}
async function cancel(conversation?: AssistantServiceContext) {
  const conversationOwned =
    conversation &&
    assistantService.value === conversation &&
    workspace.accepts(conversation.ticket) &&
    plan.value?.id === conversation.planId;
  if (
    (!serviceEditorVisible.value &&
      !conversationOwned &&
      !(
        cloudflareConfigReview.value &&
        cloudflareConfigCurrent(cloudflareConfigReview.value)
      )) ||
    mutationHeld.value ||
    !plan.value
  )
    return;
  const ticket = workspace.ticket();
  const cancellationOwner = {};
  rootCancellationOwner = cancellationOwner;
  const cancellationGeneration = rootCancellationGeneration;
  const cancellationState = {
    version: state.value.version,
    identity: state.value.identityVersion,
    session: state.value.sessionStamp,
    owner: state.value.ownerStamp,
  };
  busy.value = true;
  let canceled = false;
  const cancellingPlan = plan.value.id;
  const cancellingCloudflareContext = cloudflareConfigReview.value;
  const cancellingCloudflare =
    cancellingCloudflareContext?.planId === cancellingPlan;
  if (cancellingCloudflare && cloudflareConfigReview.value) {
    cloudflareConfigReview.value.retired = true;
    cloudflareConfigReview.value = null;
  }
  const cancellingRoute = tab.value;
  const cancellationCurrent = () => {
    if (
      !workspace.accepts(ticket) ||
      rootCancellationOwner !== cancellationOwner ||
      rootCancellationGeneration !== cancellationGeneration ||
      tab.value !== cancellingRoute ||
      !authenticated.value ||
      stateReadStatus.value !== "current" ||
      state.value.version !== cancellationState.version ||
      state.value.identityVersion !== cancellationState.identity ||
      state.value.sessionStamp !== cancellationState.session ||
      state.value.ownerStamp !== cancellationState.owner
    )
      return false;
    if (!cancellingCloudflare) return serviceEditorVisible.value;
    const current = cloudflareConfigState();
    return (
      !!current &&
      !!cancellingCloudflareContext &&
      tab.value === cancellingRoute &&
      current.version === cancellingCloudflareContext.version &&
      current.identityVersion === cancellingCloudflareContext.identity &&
      current.sessionStamp === cancellingCloudflareContext.session &&
      current.ownerStamp === cancellingCloudflareContext.owner
    );
  };
  const focused = document.activeElement;
  const ownedFocus = !!document
    .getElementById(cancellingCloudflare ? "cf-config-review" : "review")
    ?.contains(focused);
  plan.value = null;
  key.value = "";
  rootPreviewGate.invalidate();
  businessAuthEditor.value?.reset();
  try {
    await api("cancel", { planId: cancellingPlan });
    if (!cancellationCurrent()) return;
    plan.value = null;
    canceled = true;
  } catch (e) {
    if (!cancellationCurrent()) return;
    onError(e);
    if (!cancellationCurrent()) return;
  } finally {
    const owns = rootCancellationOwner === cancellationOwner;
    if (owns) rootCancellationOwner = null;
    if (owns && workspace.accepts(ticket)) {
      busy.value = false;
      if (canceled) {
        await nextTick();
        if (
          workspace.accepts(ticket) &&
          rootCancellationGeneration === cancellationGeneration &&
          ownedFocus &&
          tab.value === cancellingRoute &&
          serviceEditorVisible.value &&
          (document.activeElement === focused ||
            document.activeElement === document.body)
        )
          rootPreviewButton.value?.focus();
        if (
          cancellingCloudflare &&
          workspace.accepts(ticket) &&
          rootCancellationGeneration === cancellationGeneration &&
          ownedFocus &&
          tab.value === cancellingRoute &&
          cloudflareConfigState() &&
          (document.activeElement === focused ||
            document.activeElement === document.body)
        )
          document.getElementById("cf-config-preview")?.focus();
      }
    }
  }
}
function load(s: Spec) {
  if (s.kind === "grpc" || Object.hasOwn(s, "grpc")) {
    navigate("grpc");
    return;
  }
  if (s.kind === "wol") {
    navigate("wol");
    return;
  }
  if (s.kind === "ddns" || s.kind === "stun") {
    tab.value = s.kind;
    return;
  }
  if (s.kind === "ipdb" || s.kind === "certificate") {
    tab.value = s.kind === "certificate" ? "certificates" : "ipdb";
    return;
  }
  requestServiceEditor("edit", s.name, undefined, `service-edit-${s.name}`);
}
function serviceIntentSource(name: string, snapshotVersion?: number) {
  const services =
    snapshotVersion === undefined
      ? state.value.services
      : (state.value.snapshots.find(
          (snapshot) => snapshot.version === snapshotVersion,
        )?.services ?? []);
  return services.find((service) => service.name === name);
}
function loadSnapshot(version: number, service: Spec) {
  const live = serviceIntentSource(service.name, version);
  if (
    service.kind === "grpc" ||
    Object.hasOwn(service, "grpc") ||
    live?.kind === "grpc" ||
    (live && Object.hasOwn(live, "grpc"))
  )
    return;
  if (!serviceWorkspaceRoute(service)) {
    load(service);
    return;
  }
  requestServiceEditor(
    "historical",
    service.name,
    undefined,
    `snapshot-load-${version}-${service.name}`,
    version,
  );
}
function requestServiceEditor(
  mode: ServiceEditorIntent["mode"],
  name?: string,
  enabled?: boolean,
  launcher = "service-new",
  snapshotVersion?: number,
) {
  if (mutationHeld.value) return;
  const source = name ? serviceIntentSource(name, snapshotVersion) : undefined;
  if (name && !source) return;
  if (source && (source.kind === "grpc" || Object.hasOwn(source, "grpc")))
    return;
  const intent: ServiceEditorIntent = {
    mode,
    name,
    enabled,
    launcher,
    route: source
      ? (serviceWorkspaceRoute(source) ?? serviceEditorRoute.value)
      : isServiceWorkspaceRoute(tab.value)
        ? tab.value
        : "forwarding",
    snapshotVersion,
    ticket: workspace.ticket(),
    version: state.value.version,
    identity: state.value.identityVersion,
  };
  if (serviceDraftDirty.value) {
    if (!serviceWorkspaceActive.value) tab.value = serviceEditorRoute.value;
    const focused = document.activeElement;
    serviceReplacement.value = intent;
    nextTick(() => {
      if (
        serviceReplacement.value === intent &&
        workspace.accepts(intent.ticket) &&
        (document.activeElement === focused ||
          document.activeElement === document.body)
      )
        document.getElementById("service-draft-keep")?.focus();
    });
    return;
  }
  applyServiceEditor(intent);
}
function applyServiceEditor(intent: ServiceEditorIntent) {
  if (
    mutationBlocked.value ||
    !workspace.accepts(intent.ticket) ||
    intent.version !== state.value.version ||
    intent.identity !== state.value.identityVersion
  )
    return;
  const source = intent.name
    ? serviceIntentSource(intent.name, intent.snapshotVersion)
    : undefined;
  if (
    intent.mode !== "new" &&
    (!source ||
      !["tcp", "udp", "http", "static"].includes(source.kind ?? "tcp"))
  )
    return;
  const focused = document.activeElement;
  serviceReplacement.value = null;
  businessAuthEditor.value?.reset();
  businessAuthGeneration.value++;
  replaceServiceDraft(
    form,
    intent.mode === "copy" ? freshService(source, "copy") : source,
  );
  if (!source) form.kind = workspaceDefaultKind(intent.route);
  Object.assign(network, networkDraft(source?.network));
  Object.assign(cors, corsDraft(source?.httpCORS));
  replaceTransferDraft(transfer, source?.httpTransfer);
  replaceTextDraft(
    text,
    source?.httpText,
    !!source && isHTTPTextAction(source),
  );
  staticDraftConflict = false;
  proxyDraftConflict = false;
  editingName.value =
    intent.mode === "edit" ||
    intent.mode === "enabled" ||
    intent.mode === "historical"
      ? source!.name
      : "";
  cleanServiceDraft.value =
    intent.mode === "copy" || intent.mode === "historical"
      ? initialServiceDraft
      : serviceDraftFingerprint();
  if (intent.mode === "enabled") form.enabled = !!intent.enabled;
  tried.value = false;
  errorCode.value = notice.value = "";
  serviceEditorRoute.value = intent.route;
  serviceDraftSnapshot.value =
    intent.mode === "historical" ? (intent.snapshotVersion ?? null) : null;
  if (source) serviceSelection[intent.route] = source.name;
  // The synchronous tab watcher retires a conversation AND its pending
  // command. On an explicit cross-workspace handoff, detach only the old
  // settled context first. Never carry a live approval or receipt across.
  if (
    intent.launcher === "assistant-command" &&
    assistantServicePending.value &&
    assistantService.value &&
    tab.value !== intent.route &&
    !plan.value &&
    !rootReceipt.value &&
    !uncertainPlan.value &&
    !executingReceipt.value
  ) {
    assistantService.value.retired = true;
    assistantService.value = null;
  }
  tab.value = intent.route;
  if (
    intent.launcher === "assistant-command" &&
    assistantServicePending.value
  ) {
    const conversation = assistantServicePending.value;
    assistantServicePending.value = null;
    assistantService.value = conversation;
    nextTick(async () => {
      if (assistantServiceCurrent(conversation)) await preview();
    });
  } else {
    assistantServicePending.value = null;
    assistantService.value = null;
  }
  nextTick(() => {
    if (
      !workspace.accepts(intent.ticket) ||
      tab.value !== intent.route ||
      !serviceEditorVisible.value ||
      (document.activeElement !== focused &&
        document.activeElement !== document.body)
    )
      return;
    if (
      intent.launcher === "assistant-command" &&
      assistantService.value?.intent.kind === "service.set-tcp-idle"
    )
      return;
    if (intent.mode === "enabled") rootPreviewButton.value?.focus();
    else nameInput.value?.focus();
  });
}
async function keepServiceDraft() {
  const keepingRoute = tab.value;
  const intent = serviceReplacement.value;
  if (!intent) return;
  const focused = document.activeElement;
  const owned = document.getElementById("service-discard")?.contains(focused);
  serviceReplacement.value = null;
  await nextTick();
  if (
    owned &&
    tab.value === keepingRoute &&
    serviceWorkspaceActive.value &&
    workspace.accepts(intent.ticket) &&
    state.value.version === intent.version &&
    state.value.identityVersion === intent.identity &&
    (document.activeElement === focused ||
      document.activeElement === document.body)
  ) {
    const launcher = !mutationBlocked.value
      ? document.getElementById(intent.launcher)
      : null;
    const fallback = document.getElementById(
      serviceEditorVisible.value
        ? "service-editor-title"
        : "service-continue-draft",
    );
    (launcher ?? fallback)?.focus();
  }
}
function discardServiceDraft() {
  const intent = serviceReplacement.value;
  if (intent) applyServiceEditor(intent);
}
const poolOrderEditable = computed(
  () =>
    serviceEditorVisible.value &&
    !mutationHeld.value &&
    !networkLocked.value &&
    stateReadStatus.value === "current" &&
    (!editingName.value ||
      (state.value.version === state.value.appliedVersion &&
        serviceIntentSource(editingName.value)?.enabled === false &&
        state.value.runtime[editingName.value] === "stopped")),
);
function canUndoPlaintext(policy: Spec["httpPlaintext"]) {
  const live = serviceIntentSource(form.name);
  if (
    !policy ||
    policy !== localPlaintext.value ||
    policy !== form.httpPlaintext ||
    form.frontendProtocol ||
    serviceDraftSnapshot.value !== null ||
    (editingName.value ? !live || live.name !== editingName.value : !!live) ||
    live?.httpPlaintext ||
    live?.frontendProtocol ||
    !authenticated.value ||
    !serviceEditorVisible.value ||
    !httpService.value ||
    stateReadStatus.value !== "current" ||
    !state.value.canManageAccounts ||
    mutationHeld.value ||
    networkLocked.value ||
    backendDNSLocked.value ||
    plan.value ||
    rootReceipt.value ||
    executingReceipt.value ||
    assistantService.value
  )
    return false;
  return true;
}
const undoPlaintext = computed(() => {
  const policy = localPlaintext.value;
  if (!canUndoPlaintext(policy)) return;
  const ticket = workspace.ticket();
  return () => {
    if (!workspace.accepts(ticket) || !canUndoPlaintext(policy)) return;
    localPlaintext.value = undefined;
    form.httpPlaintext = undefined;
    if (errorCode.value === "invalid_http_plaintext_policy")
      errorCode.value = "";
  };
});
function proxyRuntimePending(service: Spec) {
  return isHTTPProxy(service) && stateReadStatus.value !== "current";
}
function prepareServiceEnabled(service: Spec) {
  if (proxyRuntimePending(service)) return;
  requestServiceEditor(
    "enabled",
    service.name,
    !service.enabled,
    `service-toggle-${service.name}`,
  );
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
  if (source && (source.kind === "grpc" || Object.hasOwn(source, "grpc")))
    return;
  if (source?.kind === "stun" || source?.kind === "ddns") {
    tab.value = source.kind;
    return;
  }
  requestServiceEditor(
    source ? "copy" : "new",
    source?.name,
    undefined,
    source ? `service-copy-${source.name}` : "service-new",
  );
}
let assistantFocusEpoch = 0;
function assistantFocusEvent(event: FocusEvent) {
  if (event.target !== document.body) assistantFocusEpoch++;
}
onMounted(() => document.addEventListener("focusin", assistantFocusEvent));
onUnmounted(() => document.removeEventListener("focusin", assistantFocusEvent));
function assistantPreferenceFocusLease() {
  return {
    epoch: assistantFocusEpoch,
    owned: !!document
      .getElementById("assistant-preference-review")
      ?.contains(document.activeElement),
  };
}
function restoreAssistantPreferenceFocus(
  lease: ReturnType<typeof assistantPreferenceFocusLease>,
) {
  if (
    lease.owned &&
    lease.epoch === assistantFocusEpoch &&
    document.activeElement === document.body &&
    assistantOpen.value &&
    authenticated.value
  )
    document.getElementById("query")?.focus();
}
async function cancelAssistantPreference() {
  const lease = assistantPreferenceFocusLease();
  assistantPreference.value = null;
  await nextTick();
  restoreAssistantPreferenceFocus(lease);
}
function invalidatePreferenceReversalOnStorage(event: StorageEvent) {
  if (event.key !== null && event.key !== "happy.preferences") return;
  assistantReversibleChange.value = null;
  const review = assistantPreference.value;
  if (review && assistantPreferenceReversals.has(review)) {
    assistantPreference.value = null;
    assistantPreferenceNotice.value = "storageChanged";
  }
}
onMounted(() =>
  window.addEventListener("storage", invalidatePreferenceReversalOnStorage),
);
onUnmounted(() =>
  window.removeEventListener("storage", invalidatePreferenceReversalOnStorage),
);

function reviewAssistantPreferenceReversal() {
  const change = assistantReversibleCurrent.value;
  if (
    !change ||
    assistantPreference.value ||
    !assistantOpen.value ||
    !authenticated.value ||
    !prefs.orb
  )
    return;
  const review = assistantPreferenceInverse(
    change,
    prefs,
    preferenceRevision.value,
  );
  if (!review) return;
  let raw: string | null;
  try {
    raw = localStorage.getItem("happy.preferences");
  } catch {
    assistantReversibleChange.value = null;
    assistantPreferenceNotice.value = "storageUnreadable";
    return;
  }
  if (raw !== change.persisted || raw !== preferencePersistedRaw) {
    assistantReversibleChange.value = null;
    assistantPreferenceNotice.value = "storageChanged";
    return;
  }
  preferenceStorageBaseline.set(review, raw);
  assistantPreferenceReversals.add(review);
  assistantPreference.value = review;
  assistantPreferenceNotice.value = "";
}

async function confirmAssistantPreference() {
  const lease = assistantPreferenceFocusLease();
  const review = assistantPreference.value;
  const reversing = !!review && assistantPreferenceReversals.has(review);
  assistantPreference.value = null;
  if (reversing) assistantReversibleChange.value = null;
  if (
    !review ||
    !assistantOpen.value ||
    !authenticated.value ||
    !preferencePreviewCurrent(review, prefs, preferenceRevision.value)
  ) {
    assistantPreferenceNotice.value = "stale";
    return;
  }
  let raw: string | null;
  try {
    raw = localStorage.getItem("happy.preferences");
  } catch {
    assistantPreferenceNotice.value = "storageUnreadable";
    await nextTick();
    restoreAssistantPreferenceFocus(lease);
    return;
  }
  if (
    !preferenceStorageBaseline.has(review) ||
    raw !== preferenceStorageBaseline.get(review)
  ) {
    assistantPreferenceNotice.value = "storageChanged";
    await nextTick();
    restoreAssistantPreferenceFocus(lease);
    return;
  }
  const ticket = workspace.ticket();
  if (
    review.intent.kind === "preferences.set-theme" ||
    review.intent.kind === "preferences.set-candidate"
  ) {
    const field =
      review.intent.kind === "preferences.set-theme" ? "theme" : "candidate";
    const expected = JSON.stringify(review.after);
    try {
      if (raw !== expected) localStorage.setItem("happy.preferences", expected);
      if (localStorage.getItem("happy.preferences") !== expected)
        throw Error("preference_readback_mismatch");
    } catch {
      // Another tab may own a newer value; do not write a rollback.
      assistantPreferenceNotice.value = "storageUnverified";
      await nextTick();
      restoreAssistantPreferenceFocus(lease);
      return;
    }
    preferencePersistedRaw = expected;
    assistantAlreadyPersistedSnapshot = expected;
    if (field === "theme") prefs.theme = review.after.theme;
    else prefs.candidate = review.after.candidate;
    await nextTick();
    if (assistantAlreadyPersistedSnapshot === expected)
      assistantAlreadyPersistedSnapshot = null;
    if (!workspace.accepts(ticket) || !assistantOpen.value) return;
    let currentSaved = false;
    try {
      currentSaved = localStorage.getItem("happy.preferences") === expected;
    } catch {
      // The earlier save was verified; without current readback no reversal is offered.
    }
    if (
      review.changed &&
      preferenceRevision.value === review.revision + 1 &&
      JSON.stringify(prefs) === expected &&
      currentSaved
    )
      assistantReversibleChange.value = {
        ...(field === "theme"
          ? { field, from: review.before.theme, to: review.after.theme }
          : {
              field,
              from: review.before.candidate,
              to: review.after.candidate,
            }),
        persisted: expected,
        revision: preferenceRevision.value,
        reversible: !reversing,
      };
    if (!currentSaved) assistantReversibleChange.value = null;
    restoreAssistantPreferenceFocus(lease);
    assistantPreferenceNotice.value = currentSaved
      ? "applied"
      : "storageCurrentUnverified";
    return;
  }
  const guard = { raw };
  preferenceWriteGuard = guard;
  Object.assign(prefs, review.after);
  await nextTick();
  if (preferenceWriteGuard === guard) preferenceWriteGuard = null;
  if (!workspace.accepts(ticket) || !assistantOpen.value) return;
  restoreAssistantPreferenceFocus(lease);
  assistantPreferenceNotice.value = preferencesStored.value
    ? "applied"
    : "unsaved";
}
function assistantServiceAuthorized(context: AssistantServiceContext) {
  return (
    context.grant === assistantServiceGrant &&
    authenticated.value &&
    workspace.accepts(context.ticket) &&
    (state.value.identityVersion ?? 0) === context.identity &&
    state.value.canWrite === true &&
    !state.value.writeBlocked &&
    ((context.before.kind !== "http" &&
      context.intent.kind !== "service.set-tcp-idle") ||
      assistantLocalProxyOwner())
  );
}
async function retireReturnedAssistantPreview(
  value: unknown,
  context: AssistantServiceContext,
) {
  if (
    !assistantServiceAuthorized(context) ||
    !value ||
    typeof value !== "object" ||
    Array.isArray(value)
  )
    return;
  const id = (value as Record<string, unknown>).id;
  if (typeof id !== "string" || !/^[a-f0-9]{48}$/.test(id)) return;
  try {
    await api("cancel", { planId: id });
  } catch (error) {
    if (
      workspace.accepts(context.ticket) &&
      assistantService.value === context &&
      (state.value.identityVersion ?? 0) === context.identity &&
      error instanceof APIError &&
      error.code === "unauthorized"
    )
      onError(error);
  }
}
function retireAssistantServiceReview() {
  assistantServicePending.value = null;
  const context = assistantService.value;
  if (!context) return;
  context.retired = true;
  if (
    context.planId &&
    (rootReceipt.value?.planId === context.planId ||
      uncertainPlan.value === context.planId ||
      executingReceipt.value === context.planId)
  )
    return;
  // Existing root cancellation owns the exact original review. Local authority
  // is invalidated even when cancellation is blocked or its result is unknown.
  if (plan.value?.id === context.planId && assistantServiceAuthorized(context))
    void cancel(context);
  if (!context.planId || plan.value?.id === context.planId) {
    rootPreviewGate.invalidate();
    if (!uncertainPlan.value && !executingReceipt.value) {
      plan.value = null;
      key.value = "";
    }
  }
  assistantService.value = null;
}
watch(
  [
    assistantOpen,
    () => prefs.orb,
    authenticated,
    sessionStamp,
    sessionViewKey,
    () => state.value.identityVersion,
    tab,
  ],
  () => {
    const context = assistantService.value;
    if (
      !assistantOpen.value ||
      !prefs.orb ||
      !authenticated.value ||
      (context &&
        (!workspace.accepts(context.ticket) ||
          (state.value.identityVersion ?? 0) !== context.identity ||
          tab.value !== serviceWorkspaceRoute(context.before)))
    )
      retireAssistantServiceReview();
  },
  { flush: "sync" },
);
// A new grant with the same session, identity and config revision is not
// permission to confirm (or cancel) the previous grant's proposal.
watch(
  [
    () => state.value.canWrite,
    () => state.value.writeBlocked,
    assistantLocalProxyOwner,
    () => state.value.identityVersion,
  ],
  ([write, blocked, owner, identity], [, , oldOwner, oldIdentity]) => {
    if (
      write === true &&
      !blocked &&
      (!oldOwner || owner) &&
      identity === oldIdentity
    )
      return;
    assistantServiceGrant = Symbol();
    if (serviceReplacement.value?.launcher === "assistant-command")
      serviceReplacement.value = null;
    retireAssistantServiceReview();
  },
  { flush: "sync" },
);
function assistantLocalProxyOwner(): boolean {
  return (
    authMode.value === "local-account" && state.value.canManageAccounts === true
  );
}
function assistantResolveService(
  intent: AssistantServiceMutation,
  restore = false,
) {
  // A disabled rule is desired configuration, not evidence that its
  // listener has stopped. This already-bounded action never stops it itself.
  if (
    intent.kind === "service.set-tcp-idle" &&
    (state.value.appliedVersion !== state.value.version ||
      state.value.runtime?.[intent.name] !== "stopped")
  )
    return { kind: "unavailable" } as const;
  return resolveAssistantService(intent, state.value.services, {
    owner: assistantLocalProxyOwner(),
    restore,
  });
}
async function readAssistantHTTPSProof(context: AssistantServiceContext) {
  try {
    const snapshot = await api<FrontendTLSState>("http/tls");
    if (!assistantServiceCurrent(context)) return null;
    const source = state.value.services.find(
      (row) => row.name === context.before.name,
    );
    return source
      ? assistantHTTPSProof(
          snapshot,
          source,
          state.value.services,
          context.version,
        )
      : null;
  } catch (error) {
    if (
      assistantServiceCurrent(context) &&
      error instanceof APIError &&
      error.code === "unauthorized"
    )
      onError(error);
    return null;
  }
}
function assistantServiceCurrent(context: AssistantServiceContext): boolean {
  if (
    context.retired ||
    assistantService.value !== context ||
    !assistantOpen.value ||
    !assistantServiceAuthorized(context) ||
    state.value.version !== context.version ||
    !serviceEditorVisible.value ||
    stateReadStatus.value !== "current"
  )
    return false;
  const live = assistantResolveService(context.intent, context.proxyRestore);
  return (
    live.kind === "change" &&
    JSON.stringify(live.before) === JSON.stringify(context.before)
  );
}
function fillAssistantServiceCommand(enabled: boolean) {
  if (
    !authenticated.value ||
    stateReadStatus.value !== "current" ||
    !assistantServiceOptions.value.some(
      (s) =>
        s.name === assistantServiceName.value &&
        (!enabled || s.kind !== "http"),
    )
  )
    return;
  query.value = assistantCommandText(prefs.locale, {
    kind: "service.set-enabled",
    name: assistantServiceName.value,
    enabled,
  });
}
const assistantCurrentEvidence = computed(() => {
  const context = assistantService.value;
  if (
    !context ||
    context.retired ||
    !localAILiveActive() ||
    !authenticated.value ||
    !workspace.accepts(context.ticket) ||
    stateReadStatus.value !== "current" ||
    (state.value.identityVersion ?? 0) !== context.identity
  )
    return null;
  return assistantServiceEvidence(
    {
      planId: context.planId,
      service: context.intent.name,
      proposedAtVersion: context.version,
    },
    serviceResult.value,
    state.value.jobs,
  );
});
function inspectAssistantServiceEvidence() {
  const evidence = assistantCurrentEvidence.value;
  if (evidence) inspectAssistantEvent(evidence.id);
}
// Reversal is a new proposal, not replay or restoration of the older plan.
const assistantServiceReversal = computed<AssistantServiceMutation | null>(
  () => {
    const context = assistantService.value;
    const result = serviceResult.value;
    if (
      !context ||
      context.retired ||
      !assistantOpen.value ||
      !prefs.orb ||
      !authenticated.value ||
      !workspace.accepts(context.ticket) ||
      !serviceEditorVisible.value ||
      stateReadStatus.value !== "current" ||
      state.value.canWrite !== true ||
      state.value.writeBlocked ||
      (state.value.identityVersion ?? 0) !== context.identity ||
      result?.outcome !== "succeeded" ||
      result.receipt.planId !== context.planId ||
      result.receipt.service !== context.intent.name ||
      result.receipt.version !== context.version + 1 ||
      state.value.version !== result.receipt.version ||
      state.value.appliedVersion !== result.receipt.version ||
      serviceReceiptOutcome(result.receipt, state.value.jobs) !== "succeeded"
    )
      return null;
    const intent = assistantServiceInverse(context.intent, context.before);
    const live = assistantResolveService(
      intent,
      context.before.kind === "http",
    );
    if (live.kind !== "change") return null;
    if (context.intent.kind === "service.set-tcp-idle") {
      if (assistantCurrentEvidence.value?.outcome !== "succeeded") return null;
      const original = resolveAssistantService(
        context.intent,
        [context.before],
        {
          owner: assistantLocalProxyOwner(),
        },
      );
      return original.kind === "change" &&
        assistantSameApprovedTCPIdle(live.before, original.after)
        ? intent
        : null;
    }
    const expected = { ...context.before, enabled: context.intent.enabled };
    return JSON.stringify(live.before) === JSON.stringify(expected)
      ? intent
      : null;
  },
);
function reviewAssistantServiceReversal() {
  const intent = assistantServiceReversal.value;
  const context = assistantService.value;
  if (!intent || !context || mutationHeld.value) return;
  if (
    intent.kind === "service.set-enabled" &&
    intent.enabled &&
    context.before.httpAuth
  ) {
    // A protected route does not hold a reusable business credential. Hand
    // the exact current rule to the normal private owner editor, not to the
    // conversation; the editor requires fresh staging and confirmation.
    const ticket = workspace.ticket();
    closePanel();
    requestServiceEditor(
      "enabled",
      intent.name,
      true,
      "assistant-protected-restore",
    );
    void nextTick(() => {
      if (
        !workspace.accepts(ticket) ||
        serviceReplacement.value ||
        !serviceEditorVisible.value ||
        editingName.value !== intent.name
      )
        return;
      document.getElementById("business-auth-username")?.focus();
    });
    return;
  }
  requestAssistantService(intent, true);
}
function reviewLocalAIServiceSuggestion(
  intent: AssistantServiceMutation,
  context: LocalAIContext,
  before?: number,
): boolean {
  const live = localAICurrent();
  if (
    !live ||
    !localAILiveActive() ||
    state.value.canWrite !== true ||
    state.value.writeBlocked ||
    (intent.kind === "service.set-tcp-idle"
      ? before === undefined ||
        !localAIServices.value.some(
          (s) => s.name === intent.name && s.idle === before,
        )
      : intent.kind !== "service.set-enabled" ||
        intent.enabled !== false ||
        before !== undefined) ||
    live.owner !== context.owner ||
    live.session !== context.session ||
    live.configVersion !== context.configVersion ||
    live.identityVersion !== context.identityVersion
  )
    return false;
  return requestAssistantService(intent);
}
function requestAssistantService(
  intent: AssistantServiceMutation,
  reversal = false,
): boolean {
  assistantServiceNotice.value = "";
  if (mutationHeld.value || stateReadStatus.value !== "current") {
    assistantServiceNotice.value = "serviceUnavailable";
    return false;
  }
  const resolved = assistantResolveService(intent, reversal);
  if (resolved.kind !== "change") {
    assistantServiceNotice.value =
      resolved.kind === "unchanged"
        ? intent.kind === "service.set-tcp-idle"
          ? "tcpIdleUnchanged"
          : "serviceUnchanged"
        : "serviceUnavailable";
    return false;
  }
  const handoff: AssistantServiceContext = {
    grant: assistantServiceGrant,
    intent,
    before: resolved.before,
    version: state.value.version,
    identity: state.value.identityVersion ?? 0,
    ticket: workspace.ticket(),
    planId: "",
    proxyRestore: reversal && resolved.before.kind === "http",
  };
  assistantServicePending.value = handoff;
  requestServiceEditor(
    intent.kind === "service.set-tcp-idle" ? "edit" : "enabled",
    intent.name,
    intent.kind === "service.set-enabled" ? intent.enabled : undefined,
    "assistant-command",
  );
  if (assistantService.value === handoff) return true;
  if (assistantServicePending.value === handoff) {
    if (serviceReplacement.value?.launcher === "assistant-command") {
      assistantServiceNotice.value = "serviceDraft";
      return true;
    }
    assistantServicePending.value = null;
  }
  assistantServiceNotice.value = "serviceUnavailable";
  return false;
}
function openAssistantBulkStop() {
  const context = localAICurrent();
  const view = sessionViewKey.value;
  const route = serviceWorkspaceActive.value ? tab.value : "forwarding";
  if (
    !context ||
    !localAILiveActive() ||
    stateReadStatus.value !== "current" ||
    state.value.canWrite !== true ||
    mutationHeld.value ||
    moduleAwaiting.value ||
    serviceDraftDirty.value ||
    fileDirty.value ||
    iconDirty.value ||
    !!plan.value ||
    !bulkStopView.value?.clearSelectionForHandoff() ||
    !navigate(route)
  ) {
    assistantBulkStopUnavailable.value = true;
    return;
  }
  // This is navigation only. The standard bulk-stop reviewer owns all API
  // calls, and begins with no rules selected and no page-wide selection.
  bulkStopIndividualOnly.value = true;
  assistantOpen.value = false;
  void nextTick(() => {
    if (
      view === sessionViewKey.value &&
      localAICurrent()?.identityVersion === context.identityVersion &&
      bulkStopIndividualOnly.value &&
      route === tab.value &&
      !assistantOpen.value
    )
      document.getElementById("bulk-stop-title")?.focus();
  });
}
const serviceGrantHandoff = computed<(() => void) | null>(() => {
  const answer = assistantStatusAnswer.value;
  if (
    !answer ||
    answer === "unavailable" ||
    !assistantStatusStateCurrent.value ||
    !localAILiveActive() ||
    !localAICurrent() ||
    !installedManagementSchema() ||
    state.value.canManageMCPGrants !== true ||
    assistantExternalMCP.value ||
    mcpBlocked.value ||
    !mcpManagementView.value?.canFilterService?.(
      answer.name,
      mcpViewContext.value,
    )
  )
    return null;
  const context = mcpViewContext.value;
  return () => {
    if (
      !serviceGrantHandoff.value ||
      answer !== assistantStatusAnswer.value ||
      !sameMCPContext(context, mcpViewContext.value) ||
      !mcpManagementView.value?.canFilterService(answer.name, context) ||
      (tab.value !== "mcp" && !navigate("mcp"))
    )
      return;
    mcpManagementView.value?.filterService(answer.name, context);
    assistantOpen.value = false;
    void nextTick(() => {
      if (sameMCPContext(context, mcpCurrent()) && !assistantOpen.value)
        document.getElementById("mcp-service-grants")?.focus();
    });
  };
});
function openAssistantExternalMCP(mode: AssistantExternalMode) {
  const context = localAICurrent();
  if (
    !context ||
    !assistantExternalMCPTarget.value ||
    !localAILiveActive() ||
    !installedManagementSchema() ||
    state.value.canManageMCPGrants !== true ||
    stateReadStatus.value !== "current" ||
    mcpBlocked.value ||
    mutationHeld.value ||
    moduleAwaiting.value
  ) {
    assistantExternalMCPUnavailable.value = true;
    return;
  }
  if (assistantExternalMCP.value) {
    assistantExternalMCPUnavailable.value = assistantExternalMCP.value !== mode;
    return;
  }
  if (!mcpManagementView.value?.prepareAssistantRead() || !navigate("mcp")) {
    assistantExternalMCPUnavailable.value = true;
    return;
  }
  const viewport = sessionViewKey.value;
  assistantExternalMCP.value = mode;
  void nextTick(() => {
    if (
      assistantExternalMCP.value &&
      viewport === sessionViewKey.value &&
      sameMCPContext(context, mcpCurrent())
    )
      document.getElementById("mcp-external-title")?.focus();
  });
}
// A local command remains local across language changes. Never reinterpret
// it in another locale to authorize an action or prepare a model question.
const assistantOtherLanguage = ref(false);
watch(
  [query, () => prefs.locale, assistantOpen],
  () => {
    assistantOtherLanguage.value = false;
  },
  { flush: "sync" },
);
function isLocalAssistantCommand(text: string, locale: Locale) {
  return (
    parseAssistantCommand({ source: "user", text }, locale).kind === "intent" ||
    text === mcpAssistantCopy[locale][0] ||
    text === mcpAssistantResourceCopy[locale][0] ||
    text === mcpAssistantDisconnectCopy[locale][0] ||
    text === bulkStopText(locale, "assistantCommand") ||
    text === runningBuildCommands[locale]
  );
}
async function ask() {
  if (!authenticated.value || !assistantOpen.value) return;
  if (query.value === assistantExternalMCPText.value[0]) {
    openAssistantExternalMCP("tool");
    return; // Local deterministic presentation, not a model prompt.
  }
  if (query.value === assistantExternalResourceText.value[0]) {
    openAssistantExternalMCP("resource");
    return; // Resource metadata and text never enter model preparation.
  }
  if (query.value === assistantExternalDisconnectText.value[0]) {
    openAssistantExternalMCP("disconnect");
    return; // Navigation only; disconnect requires a separate owner approval.
  }
  if (query.value === assistantBulkStopCommand.value) {
    openAssistantBulkStop();
    return; // Navigation only; never send the command to a model.
  }
  if (query.value === assistantBuildText.value) {
    assistantBuildReview.value = assistantBuildScope();
    assistantBuildUnavailable.value = !assistantBuildReview.value;
    return; // The exact local command never enters model preparation.
  }
  const command = parseAssistantCommand(
    { source: "user", text: query.value },
    prefs.locale,
  );
  if (command.kind === "intent" && command.intent.kind === "service.status") {
    assistantStatusAnswer.value = assistantStatusStateCurrent.value
      ? (resolveAssistantServiceStatus(
          command.intent,
          state.value.services,
          state.value,
        ) ?? "unavailable")
      : "unavailable";
    return;
  }
  if (command.kind === "unavailable") {
    assistantServiceNotice.value = "serviceUnavailable";
    return;
  }
  if (
    command.kind === "intent" &&
    (command.intent.kind === "service.set-enabled" ||
      command.intent.kind === "service.set-tcp-idle")
  ) {
    requestAssistantService(command.intent);
    return;
  }
  if (command.kind === "intent") {
    assistantPreferenceNotice.value = "";
    let raw: string | null;
    try {
      raw = localStorage.getItem("happy.preferences");
    } catch {
      assistantPreference.value = null;
      assistantPreferenceNotice.value = "storageUnreadable";
      return;
    }
    if (raw !== preferencePersistedRaw) {
      assistantPreference.value = null;
      assistantPreferenceNotice.value = "storageChanged";
      return;
    }
    const review = previewAssistantPreference(
      command.intent,
      prefs,
      preferenceRevision.value,
    );
    preferenceStorageBaseline.set(review, raw);
    assistantPreference.value = review;
    return;
  }
  if (
    locales.some(
      (locale) =>
        locale !== prefs.locale && isLocalAssistantCommand(query.value, locale),
    )
  ) {
    assistantOtherLanguage.value = true;
    return;
  }
  if (localAIPending.value || !localAIReady.value) return;
  // Keep local input editable after validation/preview failure. The existing
  // input watcher invalidates old review; privacy/context watchers still clear it.
  const question = query.value;
  await localAIConversation.value?.prepare(question);
}
watch(
  () => state.value.identityVersion,
  () => {
    orbRetry.value = null;
  },
  { flush: "sync" },
);
watch(
  () => prefs.orb,
  (visible) => {
    if (!visible) assistantOpen.value = false;
  },
  { flush: "sync" },
);
function hideOrb() {
  prefs.orb = false;
  nextTick(() => {
    if (!prefs.orb)
      (orbPreferenceToggle.value ?? consoleHeading.value)?.focus();
  });
}
function restoreOrb() {
  prefs.orb = true;
  nextTick(() => {
    if (prefs.orb) orbPreferenceToggle.value?.focus();
  });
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
  return Object.hasOwn(messages.en, s) ? t(s as MessageKey) : s;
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
  window.addEventListener("beforeunload", protectIconDraft);
  document.addEventListener("pointerdown", outside);
  document.addEventListener("keydown", escape);
  await loadAuthenticationMode();
  await restoreBrowserSession();
});
onUnmounted(() => {
  window.removeEventListener("beforeunload", protectIconDraft);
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
      :can-manage-m-c-p-grants="
        authenticated && state.canManageMCPGrants === true
      "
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
        :can-manage-passkeys="
          passkeyContext().allowed && stateReadStatus === 'current'
        "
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
            v-model="selectedLocale"
            :aria-busy="localeLoading !== null"
          >
            <option
              v-for="name in locales"
              :key="name"
              :value="name"
              :lang="name"
            >
              {{ languageNames[name] }}
            </option>
          </select>
        </div>
      </div>
      <div class="console-content">
        <div
          v-if="authenticated && (orbRetry || orbStorageConflict)"
          class="actions"
        >
          <p id="orb-save-notice" role="status">
            {{ t("orb") }} ·
            {{
              orbStorageConflict
                ? operationText.storageCurrentUnverified
                : operationText.unsaved
            }}
          </p>
          <button
            v-if="orbRetry && !orbStorageConflict"
            id="orb-save-retry"
            type="button"
            aria-describedby="orb-save-notice"
            @click="retryOrbSave"
          >
            {{ operationText.confirm }}
          </button>
        </div>
        <p
          v-else-if="!preferencesStored && preferenceRevision > 1"
          id="preferences-save-notice"
          role="status"
        >
          {{ operationText.unsaved }}
        </p>
        <p v-if="localeLoading" id="language-load-status" role="status">
          {{ t("language") }}: {{ t("pending") }}
        </p>
        <div v-if="localeFailure" class="actions">
          <p id="language-load-error" class="feedback danger" role="alert">
            {{ t("language") }}: {{ t("failed") }}
          </p>
          <button
            id="language-load-retry"
            type="button"
            aria-describedby="language-load-error"
            @click="chooseLocale(localeFailure)"
          >
            {{ t("refresh") }}
          </button>
        </div>
        <header class="console-heading">
          <div>
            <p class="console-eyebrow">Happy · {{ t("layoutConsole") }}</p>
            <h1 ref="consoleHeading" tabindex="-1">{{ pageTitle }}</h1>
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
          <FRPDashboard
            v-if="
              placeholder === 'frp' &&
              authenticated &&
              authMode === 'local-account' &&
              state.canManageAccounts === true
            "
            :key="(state.ownerStamp ?? '') + ':' + sessionStamp"
            :locale="prefs.locale"
            :owner="state.ownerStamp ?? ''"
            :session="sessionStamp"
            :identity-version="state.identityVersion"
          />
          <SMBNativePanel
            v-if="
              placeholder === 'smb' &&
              authenticated &&
              authMode === 'local-account' &&
              state.canManageAccounts === true
            "
            :active="true"
            :locale="prefs.locale"
            :owner="state.ownerStamp ?? ''"
            :session="sessionStamp"
          />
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
          <p
            v-if="authenticated && uncertainPlan && !plan"
            class="feedback danger"
            role="alert"
          >
            {{ t("unknown") }}
            {{ t("serviceReceiptAuthUnavailable") }}
            <button
              id="service-receipt-check"
              :disabled="busy"
              @click="refresh"
            >
              {{ t("refresh") }}
            </button>
          </p>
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
              <button
                v-if="authMode === 'unknown'"
                @click="retryAuthentication"
              >
                {{ t("authRetry") }}
              </button>
            </template>
            <p v-else-if="authMode === 'recovery'" role="alert">
              {{ t("authRecovery") }}
            </p>
            <FirstRunSetup
              v-else-if="authMode === 'first-run'"
              :locale="prefs.locale"
              :finished="firstRunFinished"
              @done="firstRunDone"
            />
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
            <button
              v-if="
                !modeReading &&
                (authMode === 'recovery' ||
                  (authMode === 'bootstrap-token' && (!errorCode || modeError)))
              "
              id="owner-enrollment-recheck"
              type="button"
              :disabled="busy"
              @click="recheckOwnerEnrollment"
            >
              {{ t("authRetry") }}
            </button>
            <DeviceAuthorizationRequest
              v-if="
                !authenticated &&
                !modeReading &&
                !modeError &&
                authMode === 'local-account'
              "
              :locale="prefs.locale"
              :active="!authenticated && authMode === 'local-account'"
              :blocked="
                busy ||
                modeReading ||
                passkeyLoginPending ||
                passkeySessionCheckRequired
              "
              :intent-epoch="oidcIntentEpoch"
              :current-intent="deviceCandidateIntent"
              :request="deviceCandidateRequest"
              @pending="(value) => (deviceCandidatePending = value)"
            />
            <PasskeyLogin
              v-if="
                !authenticated &&
                !modeReading &&
                !modeError &&
                authMode === 'local-account'
              "
              :locale="prefs.locale"
              :active="!authenticated && authMode === 'local-account'"
              :blocked="
                busy ||
                modeReading ||
                passkeySessionCheckRequired ||
                deviceCandidatePending
              "
              :intent-epoch="oidcIntentEpoch"
              :request="passkeyLoginRequest"
              @authenticated="(epoch) => checkPasskeySession(epoch, true)"
              @check-session="(epoch) => checkPasskeySession(epoch)"
              @pending="(value) => (passkeyLoginPending = value)"
            />
            <div
              v-if="passkeySessionCheckRequired && !authenticated"
              class="feedback danger"
              role="alert"
            >
              <p>{{ passkeyMessages[prefs.locale].loginUnknown }}</p>
              <button
                id="passkey-root-check-session"
                type="button"
                :disabled="busy || modeReading"
                @click="checkPasskeySession(oidcIntentEpoch, true)"
              >
                {{ passkeyMessages[prefs.locale].checkSession }}
              </button>
            </div>
            <OIDCLogin
              v-if="
                !authenticated &&
                !modeReading &&
                !modeError &&
                authMode === 'local-account'
              "
              :locale="prefs.locale"
              :active="!authenticated && authMode === 'local-account'"
              :blocked="
                busy ||
                modeReading ||
                passkeyLoginPending ||
                deviceCandidatePending
              "
              :intent-epoch="oidcIntentEpoch + ':' + oidcLoginGeneration"
              @authorized="continueOIDC"
            />
            <LocalIdentityGuide
              v-if="
                !modeError && authMode !== 'unknown' && authMode !== 'first-run'
              "
              :hidden="modeReading"
              :mode="authMode"
              :locale="prefs.locale"
            />
          </section>
          <p v-if="authenticated && state.canWrite !== true" class="feedback">
            {{ t("authReadOnly") }}
          </p>
          <ServiceBulkStop
            ref="bulkStopView"
            v-if="authenticated"
            :key="sessionViewKey + '-bulk-stop'"
            :rows="inventory.rows"
            :version="state.version"
            :identity="state.identityVersion"
            :session="sessionStamp"
            :owner="workspace.owner"
            :active="serviceWorkspaceActive"
            :selection-key="JSON.stringify([tab, serviceFilters, servicePage])"
            :individual-only="bulkStopIndividualOnly"
            :enrolled="authMode === 'local-account'"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              state.writeBlocked ||
              state.canWrite !== true ||
              serviceDraftDirty ||
              !!serviceReplacement ||
              Object.entries(mutations.modules).some(
                ([id, m]) =>
                  id !== 'bulkStop' && (m.pending || m.unknown || m.awaiting),
              )
            "
            @state="bulkStopState"
            @unauthorized="onError(new APIError('unauthorized'))"
          />
          <template
            v-if="
              authenticated && (tab === 'overview' || serviceWorkspaceActive)
            "
          >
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
            <section
              v-if="tab === 'overview'"
              id="services-overview"
              class="surface"
            >
              <h2>{{ t("services") }}</h2>
              <p>{{ t("servicesOverviewHelp") }}</p>
              <div class="actions">
                <button
                  id="services-open-web"
                  type="button"
                  @click="navigate('web')"
                >
                  {{ t("navWeb") }} ·
                  {{ workspaceServices(state.services, "web").length }}
                </button>
                <button
                  id="services-open-forwarding"
                  type="button"
                  @click="navigate('forwarding')"
                >
                  {{ t("navForwarding") }} ·
                  {{ workspaceServices(state.services, "forwarding").length }}
                </button>
              </div>
            </section>
            <template v-else>
              <section class="surface" aria-labelledby="services-title">
                <div class="service-editor-heading">
                  <h2 id="services-title">
                    {{ t(tab === "web" ? "navWeb" : "navForwarding") }}
                  </h2>
                  <button
                    id="service-new"
                    type="button"
                    :disabled="mutationHeld"
                    @click="newService()"
                  >
                    {{ t("serviceNew") }}
                  </button>
                </div>
                <p class="caption">{{ t("servicesBoundary") }}</p>
                <p
                  v-if="tab === 'web' && state.canManageAccounts"
                  class="caption"
                >
                  <a href="#service-tls-panel">{{ t("frontendTLSTitle") }}</a>
                </p>
                <div class="fields service-inventory-filters">
                  <div>
                    <label for="services-query">{{
                      t("servicesSearch")
                    }}</label>
                    <div class="service-search">
                      <input
                        id="services-query"
                        ref="serviceSearchInput"
                        v-model="serviceFilters.query"
                        type="search"
                        :aria-label="t('servicesSearch')"
                        autocomplete="off"
                      />
                      <button
                        v-if="serviceFilters.query"
                        id="services-query-clear"
                        type="button"
                        :aria-label="t('servicesClearSearch')"
                        @click="clearServiceSearch"
                      >
                        {{ t("servicesClearSearch") }}
                      </button>
                    </div>
                    <label
                      v-if="
                        tab === 'web' &&
                        serviceFilters.kind !== 'static' &&
                        serviceFilters.query.trim()
                      "
                      class="check"
                    >
                      <input
                        id="services-search-secondary"
                        v-model="serviceFilters.includeSecondary"
                        type="checkbox"
                      />
                      {{ t("servicesSearchSecondary") }}
                    </label>
                  </div>
                  <div>
                    <label for="services-kind">{{ t("protocol") }}</label>
                    <select id="services-kind" v-model="serviceFilters.kind">
                      <option value="all">{{ t("servicesAllKinds") }}</option>
                      <option v-if="tab === 'forwarding'" value="tcp">
                        TCP
                      </option>
                      <option v-if="tab === 'forwarding'" value="udp">
                        UDP
                      </option>
                      <option v-if="tab === 'web'" value="http">HTTP</option>
                      <option v-if="tab === 'web'" value="static">
                        {{ t("staticSite") }}
                      </option>
                    </select>
                  </div>
                  <div>
                    <label for="services-enabled">{{
                      t("servicesDesired")
                    }}</label>
                    <select
                      id="services-enabled"
                      v-model="serviceFilters.enabled"
                    >
                      <option value="all">{{ t("servicesAllStates") }}</option>
                      <option value="enabled">{{ t("enabled") }}</option>
                      <option value="disabled">
                        {{ t("servicesDisabled") }}
                      </option>
                    </select>
                  </div>
                </div>
                <p v-if="!inventory.total" class="muted" role="status">
                  {{ t("servicesNoMatches") }}
                </p>
                <ul v-else class="services">
                  <li
                    v-for="s in inventory.rows"
                    :key="s.name"
                    :data-service-name="s.name"
                    :class="{ 'http-service': s.kind === 'http' }"
                  >
                    <div>
                      <input
                        :id="'bulk-stop-select-' + s.name"
                        type="checkbox"
                        :aria-label="
                          bulkStopText(prefs.locale, 'selectItem') +
                          ' ' +
                          s.name
                        "
                        :checked="
                          bulkStopView?.selected.includes(s.name) ?? false
                        "
                        :disabled="!bulkStopView?.canSelect || !s.enabled"
                        @change="bulkStopView?.toggle(s.name)"
                      />
                      <strong>{{ s.name }}</strong
                      ><code
                        >{{ (s.kind ?? "tcp").toUpperCase() }} · {{ s.listen
                        }}<template v-if="!isHTTPTextAction(s)">
                          →
                          {{
                            s.kind === "static" ? s.site : s.target
                          }}</template
                        ></code
                      >
                      <p class="caption">
                        {{ t("servicesDesired") }}:
                        {{ s.enabled ? t("enabled") : t("servicesDisabled") }}
                      </p>
                      <div
                        v-if="selectedService?.name === s.name"
                        :id="`service-details-${s.name}`"
                        class="service-saved-details"
                        tabindex="-1"
                        :aria-label="t('servicesSavedDetails')"
                      >
                        <h3>{{ t("servicesSavedDetails") }} · {{ s.name }}</h3>
                        <details class="service-published">
                          <summary>{{ t("servicesConfiguration") }}</summary>
                          <p class="caption">
                            {{ t("servicesConfigurationHelp") }}
                          </p>
                          <pre
                            :id="`service-config-${s.name}`"
                            class="technical-wrap service-configuration"
                            data-orb-avoid
                            >{{ serviceConfiguration(s) }}</pre
                          >
                        </details>
                        <p
                          v-if="ordinaryTCP(s)"
                          :id="`tcp-resource-effective-${s.name}`"
                          class="caption"
                        >
                          {{ t("tcpResourceEffective") }} ·
                          {{ t("tcpMaxConnections") }}:
                          {{ tcpResourceEffective(s).maxConnections }} ·
                          {{ t("tcpIdleSeconds") }}:
                          {{ tcpResourceEffective(s).idleSeconds }}
                        </p>
                        <ForwardingDiagnostics
                          v-if="(s.kind ?? 'tcp') === 'tcp' || s.kind === 'udp'"
                          :service="s"
                          :diagnostics="state.forwardingDiagnostics"
                          :read-status="stateReadStatus"
                          :locale="prefs.locale"
                        />
                        <p v-if="isHTTPTextAction(s)" class="caption">
                          {{ t("textTitle") }} · {{ s.httpText?.status }} ·
                          {{ t("textBytes") }}:
                          {{ textBodyBytes(s.httpText?.body ?? "") }}
                        </p>
                        <p v-if="s.httpAction === 'redirect'" class="caption">
                          {{ t("redirectFixed") }} ·
                          {{ s.httpRedirectStatus }} ·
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
                        <p
                          v-if="s.frontendProtocol === 'https'"
                          class="caption"
                        >
                          {{ t("frontendTLSTitle") }}
                        </p>
                        <p v-if="s.httpHost" class="caption">
                          {{ t("proxyHostRule") }}
                          <code
                            >{{ s.httpHost }}{{ s.httpPathPrefix || "/" }}</code
                          >
                        </p>
                        <details
                          v-if="s.kind === 'http' && !isHTTPTextAction(s)"
                          class="caption"
                        >
                          <summary>{{ t("proxyDiagnostics") }}</summary>
                          <button
                            v-if="isHTTPProxy(s)"
                            :id="`proxy-reread-${s.name}`"
                            type="button"
                            :disabled="busy || stateReadStatus === 'reading'"
                            @click="refresh"
                          >
                            {{ t("refresh") }}
                          </button>
                          <p>
                            {{
                              t(
                                s.httpAction === "redirect"
                                  ? "redirectObservationHelp"
                                  : "proxyObservationHelp",
                              )
                            }}
                          </p>
                          <p v-if="currentHTTPDiagnostics?.[s.name]">
                            {{
                              t(
                                diagnosticMessage(
                                  currentHTTPDiagnostics[s.name]!.code,
                                ),
                              )
                            }}
                            <code v-if="currentHTTPDiagnostics[s.name]!.status"
                              >HTTP
                              {{ currentHTTPDiagnostics[s.name]!.status }}</code
                            >
                          </p>
                          <p
                            v-else-if="stateReadStatus === 'reading'"
                            role="status"
                          >
                            {{ t("proxyStatusReading") }}
                          </p>
                          <p
                            v-else-if="stateReadStatus === 'failed'"
                            role="status"
                          >
                            {{ t("proxyStatusReadFailed") }}
                          </p>
                          <p v-else-if="stateReadStatus === 'current'">
                            {{ t("proxyNotObserved") }}
                          </p>
                          <p
                            v-if="
                              s.httpTransfer ||
                              currentHTTPDiagnostics?.[s.name]?.code ===
                                'http_transfer_completion_unverified'
                            "
                            class="caption"
                            data-orb-avoid
                          >
                            {{ t("transferObservationHelp") }}
                          </p>
                          <p
                            v-if="
                              currentHTTPDiagnostics?.[s.name]?.code ===
                              'http_transfer_completion_unverified'
                            "
                            class="caption"
                            data-orb-avoid
                          >
                            {{ t("transferUnverifiedHelp") }}
                          </p>

                          <dl
                            v-if="currentHTTPDiagnostics?.[s.name]"
                            class="proxy-observations"
                            data-orb-avoid
                          >
                            <div>
                              <dt>{{ t("proxyRequests") }}</dt>
                              <dd>
                                {{ currentHTTPDiagnostics[s.name]!.requests }}
                              </dd>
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
                                {{ currentHTTPDiagnostics[s.name]!.responses }}
                              </dd>
                            </div>
                            <div>
                              <dt>{{ t("proxyRejected") }}</dt>
                              <dd>
                                {{ currentHTTPDiagnostics[s.name]!.rejected }}
                              </dd>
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
                              <dd>
                                {{ currentHTTPDiagnostics[s.name]!.failures }}
                              </dd>
                            </div>
                          </dl>
                          <BackendPoolStatus
                            v-if="
                              isHTTPProxy(s) &&
                              currentHTTPDiagnostics?.[s.name]?.backendPool
                            "
                            :pool="currentHTTPDiagnostics[s.name]!.backendPool!"
                            :locale="prefs.locale"
                          />
                          <p
                            v-if="
                              currentHTTPDiagnostics?.[s.name]?.at &&
                              currentHTTPDiagnostics[s.name]!.code !==
                                'no_traffic'
                            "
                          >
                            {{ t("proxyLastObserved") }}
                            <time>{{
                              currentHTTPDiagnostics[s.name]!.at
                            }}</time>
                          </p>
                        </details>
                        <div
                          v-if="
                            isHTTPProxy(s) &&
                            currentHTTPDiagnostics?.[s.name]?.backendDNS
                          "
                          class="backend-dns-observation"
                          :data-backend-dns-service="s.name"
                          data-orb-avoid
                        >
                          <p>
                            {{ t("backendDNSStatus") }} ·
                            {{
                              t(
                                backendDNSMessage(
                                  currentHTTPDiagnostics[s.name]!.backendDNS!
                                    .code,
                                ),
                              )
                            }}
                          </p>
                          <p
                            v-if="
                              currentHTTPDiagnostics[s.name]!.backendDNS!
                                .observation?.selectedAddress
                            "
                            class="technical-wrap"
                          >
                            {{ t("backendDNSSelected") }}
                            <code>{{
                              currentHTTPDiagnostics[s.name]!.backendDNS!
                                .observation!.selectedAddress
                            }}</code>
                          </p>
                          <p
                            v-if="
                              currentHTTPDiagnostics[s.name]!.backendDNS!
                                .observation
                            "
                            class="technical-wrap"
                          >
                            {{ t("backendDNSPins") }}
                            <code>{{
                              currentHTTPDiagnostics[
                                s.name
                              ]!.backendDNS!.observation!.addresses.join(", ")
                            }}</code>
                            · {{ t("backendDNSTTL") }}
                            {{
                              currentHTTPDiagnostics[s.name]!.backendDNS!
                                .observation!.ttlSeconds
                            }}
                            s
                          </p>
                          <p
                            v-if="
                              currentHTTPDiagnostics[s.name]!.backendDNS!
                                .observation?.cnameChain?.length
                            "
                            class="technical-wrap"
                          >
                            {{ t("backendDNSChain") }}
                            <code>{{
                              currentHTTPDiagnostics[
                                s.name
                              ]!.backendDNS!.observation!.cnameChain!.join(
                                " → ",
                              )
                            }}</code>
                          </p>
                          <p
                            v-if="
                              ![
                                'backend_dns_checked',
                                'backend_dns_pending',
                              ].includes(
                                currentHTTPDiagnostics[s.name]!.backendDNS!
                                  .code,
                              )
                            "
                            class="caption danger"
                          >
                            {{ t("backendDNSRecovery") }}
                          </p>
                        </div>
                      </div>
                    </div>
                    <span
                      :id="`service-runtime-${s.name}`"
                      :class="
                        stateReadStatus === 'current' &&
                        state.runtime[s.name] === 'failed'
                          ? 'danger'
                          : 'muted'
                      "
                      >{{ t("servicesRuntime") }}:
                      {{
                        status(
                          stateReadStatus !== "current"
                            ? "unknown"
                            : (state.runtime[s.name] ?? "unknown"),
                        )
                      }}
                      <template
                        v-if="
                          isHTTPProxy(s) &&
                          stateReadStatus === 'current' &&
                          state.appliedVersion !== state.version
                        "
                      >
                        · {{ t("proxyAppliedMismatch") }} {{ t("version") }}:
                        {{ state.version }} · {{ t("applied") }}:
                        {{ state.appliedVersion }}
                      </template></span
                    ><button
                      :id="`service-inspect-${s.name}`"
                      type="button"
                      :aria-expanded="selectedService?.name === s.name"
                      :aria-controls="
                        selectedService?.name === s.name
                          ? `service-details-${s.name}`
                          : undefined
                      "
                      @click="inspectService(s)"
                    >
                      {{ t("servicesInspect") }}</button
                    ><button
                      :id="`service-edit-${s.name}`"
                      :disabled="mutationHeld"
                      @click="load(s)"
                    >
                      {{ t("edit") }}
                    </button>
                    <button
                      :id="`service-copy-${s.name}`"
                      :disabled="mutationHeld"
                      @click="newService(s)"
                    >
                      {{ t("serviceCopy") }}
                    </button>
                    <button
                      :id="`service-toggle-${s.name}`"
                      :disabled="mutationHeld || proxyRuntimePending(s)"
                      @click="prepareServiceEnabled(s)"
                    >
                      {{
                        t(
                          s.enabled
                            ? "servicesPrepareStop"
                            : "servicesPrepareEnable",
                        )
                      }}
                    </button>
                  </li>
                </ul>
                <nav
                  class="inventory-pagination"
                  :aria-label="t('servicesPages')"
                >
                  <span role="status">{{
                    t("servicesRange")
                      .replace("{start}", String(inventory.start))
                      .replace("{end}", String(inventory.end))
                      .replace("{total}", String(inventory.total))
                  }}</span>
                  <div>
                    <button
                      id="services-previous"
                      type="button"
                      :disabled="inventory.page === 1"
                      @click="servicePage = inventory.page - 1"
                    >
                      {{ t("layoutPrevious") }}
                    </button>
                    <span>{{ inventory.page }} / {{ inventory.pages }}</span>
                    <button
                      id="services-next"
                      type="button"
                      :disabled="inventory.page === inventory.pages"
                      @click="servicePage = inventory.page + 1"
                    >
                      {{ t("layoutNext") }}
                    </button>
                  </div>
                </nav>
              </section>
              <ServiceConfigExport
                v-if="authenticated && serviceWorkspaceActive"
                :names="serviceExportNames"
                :version="state.version"
                :active="stateReadStatus === 'current'"
                :context="serviceExportContext"
                :current-context="currentServiceExportContext"
                :locale="prefs.locale"
                @unauthorized="onError(new APIError('unauthorized'))"
              />
              <section
                v-if="serviceResult"
                id="service-result"
                class="surface"
                :data-outcome="
                  executingReceipt ? 'pending' : serviceResult.outcome
                "
                aria-labelledby="service-result-title"
              >
                <h2 id="service-result-title">
                  {{ t("servicesResultTitle") }} ·
                  <span id="service-result-service">{{
                    serviceResult.receipt.service
                  }}</span>
                </h2>
                <p role="status">
                  {{
                    executingReceipt
                      ? t("pending")
                      : serviceResult.outcome === "rejected"
                        ? t("servicesResultRejected")
                        : status(serviceResult.outcome)
                  }}
                </p>
                <p class="caption">{{ t("servicesResultBoundary") }}</p>
                <p
                  v-if="
                    !executingReceipt && serviceResult.outcome !== 'succeeded'
                  "
                >
                  {{ serviceResultReason }}
                  <code v-if="serviceResultCode" id="service-result-code">{{
                    serviceResultCode
                  }}</code>
                </p>
                <p id="service-result-evidence" class="technical-wrap">
                  {{ t("jobId") }}:
                  {{ serviceResult.receipt.jobId || t("none") }} ·
                  {{ serviceResult.receipt.planId }} ·
                  {{ t("servicesReceiptVersion") }}
                  {{ serviceResult.receipt.version }} ·
                  {{ serviceResult.receipt.digest }}
                </p>
                <div class="actions">
                  <button type="button" :disabled="busy" @click="refresh">
                    {{ t("refresh") }}
                  </button>
                  <button
                    id="service-result-open"
                    type="button"
                    :disabled="
                      !state.services.some(
                        (s) => s.name === serviceResult?.receipt.service,
                      )
                    "
                    @click="openServiceResult"
                  >
                    {{ t("servicesOpenSaved") }}
                  </button>
                  <button
                    type="button"
                    :disabled="!serviceEditorVisible"
                    @click="nameInput?.focus()"
                  >
                    {{ t("servicesReturnEditor") }}
                  </button>
                  <button
                    id="service-result-history"
                    type="button"
                    @click="openServiceResultHistory"
                  >
                    {{ t("servicesResultHistory") }}
                  </button>
                </div>
              </section>
              <section
                v-if="!serviceEditorVisible"
                id="service-retained-draft"
                class="surface"
                aria-labelledby="service-retained-title"
              >
                <h2 id="service-retained-title">
                  {{ t("servicesRetainedDraft") }} ·
                  {{
                    t(serviceEditorRoute === "web" ? "navWeb" : "navForwarding")
                  }}
                </h2>
                <p>{{ t("servicesRetainedHelp") }}</p>
                <button
                  id="service-continue-draft"
                  type="button"
                  @click="navigate(serviceEditorRoute)"
                >
                  {{ t("servicesContinueDraft") }}
                </button>
              </section>
              <section
                v-if="serviceReplacement"
                id="service-discard"
                class="feedback"
                aria-labelledby="service-discard-title"
              >
                <h3 id="service-discard-title">
                  {{ iconMessages[prefs.locale].confirmDiscard }}
                </h3>
                <p>{{ t("servicesDiscardHelp") }}</p>
                <div class="actions">
                  <button
                    id="service-draft-keep"
                    type="button"
                    @click="keepServiceDraft"
                  >
                    {{ iconMessages[prefs.locale].keep }}
                  </button>
                  <button
                    id="service-draft-discard"
                    type="button"
                    :disabled="mutationBlocked"
                    @click="discardServiceDraft"
                  >
                    {{ iconMessages[prefs.locale].discard }}
                  </button>
                </div>
              </section>
              <section
                id="service-editor"
                v-show="serviceEditorVisible"
                class="surface"
              >
                <div class="service-editor-heading">
                  <h2 id="service-editor-title" tabindex="-1">
                    {{ t("configure")
                    }}<span v-if="editingName"> · {{ editingName }}</span>
                  </h2>
                  <button
                    id="service-editor-new"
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
                  {{ t(form.kind === "http" ? "localHelp" : "tcpLocalHelp") }}
                </p>
                <p class="caption" data-orb-avoid>
                  {{ t("servicesPreparationHelp") }}
                </p>
                <p
                  v-if="serviceDraftSnapshot !== null"
                  id="service-historical-draft"
                  class="caption"
                  data-orb-avoid
                >
                  {{ t("servicesHistoricalDraft") }} {{ serviceDraftSnapshot }}
                </p>
                <p v-if="form.kind === 'http'" class="caption">
                  {{ t("httpLimit") }}
                </p>
                <p v-if="httpService" class="caption" id="shared-http-help">
                  {{ t("sharedHTTPHelp") }}
                </p>
                <form
                  id="service-editor-form"
                  novalidate
                  @compositionstart="serviceComposing = true"
                  @compositionend="serviceComposing = false"
                  @submit.prevent="preview"
                >
                  <fieldset
                    :disabled="
                      !serviceEditorVisible ||
                      mutationHeld ||
                      networkLocked ||
                      backendDNSLocked
                    "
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
                          :aria-invalid="
                            tried && (!serviceNameValid || serviceNameTaken)
                          "
                          :aria-describedby="
                            tried && serviceNameTaken
                              ? 'service-name-existing'
                              : tried && !serviceNameValid
                                ? 'spec-help'
                                : undefined
                          "
                          required
                        />
                        <p
                          v-if="tried && serviceNameTaken"
                          id="service-name-existing"
                          class="danger"
                        >
                          {{ t("servicesNameExists") }}
                        </p>
                      </div>
                      <div>
                        <label for="listen">{{ t("listen") }}</label
                        ><input
                          id="listen"
                          v-model="form.listen"
                          :aria-invalid="
                            networkFieldInvalid('listen') ||
                            !!forwardingConflict
                          "
                          :aria-describedby="
                            networkFieldDescription('listen') ??
                            (forwardingConflict
                              ? 'forward-listen-conflict'
                              : undefined)
                          "
                          inputmode="url"
                          spellcheck="false"
                          required
                        />
                        <template v-if="forwardingConflict">
                          <p
                            id="forward-listen-conflict"
                            class="danger"
                            role="status"
                          >
                            <code id="forward-listen-owner">{{
                              forwardingConflict.name
                            }}</code>
                            · {{ t("listen_conflict") }}
                          </p>
                          <button
                            v-if="canKeepForwardDisabled"
                            id="forward-keep-disabled"
                            type="button"
                            @click="keepForwardDisabled"
                          >
                            {{ t("forwardKeepDisabled") }}
                          </button>
                        </template>
                      </div>
                      <div v-if="form.kind !== 'static' && !texting">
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

                    <div v-if="proxying" class="backend-dns-fields">
                      <label class="check"
                        ><input
                          id="backend-dns-enabled"
                          type="checkbox"
                          v-model="backendDNSActive"
                          :disabled="!state.canConfigureBackendDNS"
                        />{{ t("backendDNSEnable") }}</label
                      >
                      <BackendPoolForm
                        :draft="form"
                        @update:draft="Object.assign(form, $event)"
                        :locale="prefs.locale"
                        :disabled="!state.canConfigureBackendDNS"
                        :can-reorder="poolOrderEditable"
                      />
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
                          <option value="ipv4">
                            {{ t("backendDNSIPv4") }}
                          </option>
                          <option value="ipv6">
                            {{ t("backendDNSIPv6") }}
                          </option>
                          <option value="dual">
                            {{ t("backendDNSDual") }}
                          </option>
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
                    <fieldset class="network-fields">
                      <legend id="network-title">{{ t("networkMode") }}</legend>
                      <select
                        id="network-mode"
                        v-model="network.enabled"
                        :disabled="!state.canConfigurePrivateNetwork"
                        aria-describedby="network-help"
                        aria-labelledby="network-title"
                      >
                        <option :value="false">
                          {{ t("networkLoopback") }}
                        </option>
                        <option :value="true">{{ t("networkPrivate") }}</option>
                      </select>
                      <p id="network-help" class="caption">
                        {{
                          t(
                            form.kind === "static" && network.enabled
                              ? "staticNetworkHelp"
                              : network.enabled
                                ? "networkHelp"
                                : "networkDefaultHelp",
                          )
                        }}
                      </p>
                      <p
                        v-if="!state.canConfigurePrivateNetwork"
                        class="caption"
                      >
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
                        <template v-if="form.kind !== 'static' && !texting">
                          <label for="network-target">{{
                            t("networkTarget")
                          }}</label>
                          <input
                            id="network-target"
                            v-model="network.target"
                            :aria-invalid="
                              networkFieldInvalid('network-target')
                            "
                            :aria-describedby="
                              networkFieldDescription('network-target')
                            "
                            spellcheck="false"
                          />
                        </template>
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
                            :aria-invalid="
                              networkFieldInvalid('network-target6')
                            "
                            :aria-describedby="
                              networkFieldDescription('network-target6') ??
                              'backend-ipv6-help'
                            "
                          />
                        </template>
                        <template v-if="httpService">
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
                    <template v-if="ordinaryTCP(form)">
                      <p id="tcp-resource-help" class="caption" data-orb-avoid>
                        {{ t("tcpResourceHelp") }}
                      </p>
                      <label for="tcp-max-connections">{{
                        t("tcpMaxConnections")
                      }}</label>
                      <input
                        id="tcp-max-connections"
                        v-model.number="form.tcpMaxConnections"
                        type="number"
                        min="1"
                        max="64"
                        step="1"
                        :aria-invalid="
                          tried &&
                          tcpResourceField(form) === 'tcp-max-connections'
                        "
                        :aria-describedby="
                          tried &&
                          tcpResourceField(form) === 'tcp-max-connections'
                            ? 'tcp-resource-help tcp-resource-error'
                            : 'tcp-resource-help'
                        "
                      />
                      <label for="tcp-idle-seconds">{{
                        t("tcpIdleSeconds")
                      }}</label>
                      <input
                        id="tcp-idle-seconds"
                        v-model.number="form.tcpIdleSeconds"
                        type="number"
                        min="1"
                        max="300"
                        step="1"
                        :aria-invalid="
                          tried && tcpResourceField(form) === 'tcp-idle-seconds'
                        "
                        :aria-describedby="
                          tried && tcpResourceField(form) === 'tcp-idle-seconds'
                            ? 'tcp-resource-help tcp-resource-error'
                            : 'tcp-resource-help'
                        "
                      />
                      <p
                        v-if="tried && tcpResourceField(form)"
                        id="tcp-resource-error"
                        class="danger"
                      >
                        {{ t("tcp_policy_invalid") }}
                      </p>
                      <p class="caption" data-orb-avoid>
                        {{ t("tcpResourceCompatibility") }}
                      </p>
                    </template>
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
                      <label for="udp-sessions">{{
                        t("udpMaxSessions")
                      }}</label>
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
                      <StaticSitePolicyEditor
                        v-model="form.staticPolicy"
                        :locale="prefs.locale"
                        :disabled="mutationHeld"
                        :tried="tried"
                      />
                    </template>
                    <template v-if="httpService">
                      <p
                        id="http-frontend-transport"
                        class="caption"
                        data-orb-avoid
                      >
                        {{
                          t(
                            form.frontendProtocol === "https"
                              ? "frontendTLSConfigured"
                              : "frontendTLSLegacyHTTP",
                          )
                        }}
                      </p>
                      <template v-if="form.kind === 'http'">
                        <label for="http-action">{{
                          t("redirectAction")
                        }}</label>
                        <select id="http-action" v-model="form.httpAction">
                          <option value="proxy">
                            {{ t("redirectProxy") }}
                          </option>
                          <option value="redirect">
                            {{ t("redirectFixed") }}
                          </option>
                          <option value="text">{{ t("textTitle") }}</option>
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
                            :value="
                              redirectPathMode(form.httpRedirectURL ?? '')
                            "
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
                          <p
                            id="redirect-path-help"
                            class="caption"
                            data-orb-avoid
                          >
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
                                  tried &&
                                  redirectField === 'http-redirect-status'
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
                                  tried &&
                                  redirectField === 'http-redirect-query'
                                "
                                :aria-describedby="
                                  tried &&
                                  redirectField === 'http-redirect-query'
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
                      <template v-if="proxying">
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
                      </template>
                      <template v-if="proxying || texting">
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
                            <p class="caption">
                              {{ t("responseHeadersHelp") }}
                            </p>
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
                      </template>
                      <template v-if="proxying">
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
                        <p
                          id="http-headers-help"
                          class="caption"
                          data-orb-avoid
                        >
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
                            (form.kind === 'static' || proxying) &&
                              !!form.httpStripPrefix,
                          )
                        "
                      />
                      <label
                        v-if="form.kind === 'static' || proxying"
                        class="check"
                        ><input
                          v-model="form.httpStripPrefix"
                          type="checkbox"
                        />{{ t("proxyStripPrefix") }}</label
                      >
                      <p id="http-path-help" class="caption" data-orb-avoid>
                        {{ t(texting ? "textPathHelp" : "proxyPathHelp") }}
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
                      <button
                        v-if="undoPlaintext"
                        id="http-plaintext-undo"
                        type="button"
                        @click="undoPlaintext"
                      >
                        {{ t("plaintextUndoDraft") }}
                      </button>
                      <p
                        id="http-plaintext-help"
                        class="caption"
                        data-orb-avoid
                      >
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
                      <template v-if="proxying">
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
                          <label for="ws-seconds">{{
                            t("wsMaxSeconds")
                          }}</label>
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
                    <HTTPTextEditor
                      v-if="texting"
                      :model="text"
                      :locale="prefs.locale"
                      :disabled="mutationHeld"
                      :tried="tried"
                      @invalidate="invalidateAuthReview"
                    />
                    <HTTPTransferEditor
                      v-if="proxying"
                      :model="transfer"
                      :locale="prefs.locale"
                      :disabled="mutationHeld"
                      :tried="tried"
                      @invalidate="invalidateAuthReview"
                    />
                    <BusinessAuthEditor
                      v-if="httpService"
                      ref="businessAuthEditor"
                      :review-plan-id="
                        !uncertainPlan && !executingReceipt
                          ? plan?.id
                          : undefined
                      "
                      v-model="form.httpAuth"
                      :tried="tried"
                      :authority="sessionViewKey"
                      :current="businessAuthOwnerCurrent()"
                      @invalidate="invalidateAuthReview"
                      :kind="form.kind"
                      :action="form.httpAction"
                      :locale="prefs.locale"
                      :service="form.name"
                      :enabled="form.enabled"
                      :active="authenticated && serviceWorkspaceActive"
                      :blocked="
                        modulePending ||
                        moduleUnknown ||
                        !!mutations.modules.bulkStop?.awaiting ||
                        !!mutations.modules.grpc?.awaiting ||
                        !!mutations.modules.oidc?.awaiting ||
                        !!mutations.modules.dlna?.awaiting ||
                        !!mutations.modules.rclone?.awaiting ||
                        !!mutations.modules.webdav?.awaiting ||
                        !!mutations.modules.waf?.awaiting ||
                        !!mutations.modules.ftp?.awaiting ||
                        !!mutations.modules.passkey?.awaiting ||
                        !!mutations.modules.terminal?.awaiting ||
                        !!mutations.modules.deviceIdentity?.awaiting ||
                        !!mutations.modules.cloudflared?.awaiting ||
                        !!mutations.modules.docker?.awaiting ||
                        wafDirty ||
                        ftpDirty ||
                        !!uncertainPlan ||
                        state.writeBlocked ||
                        state.canWrite !== true
                      "
                      :can-manage="state.canManageAccounts === true"
                      :context="
                        sessionViewKey +
                        ':' +
                        businessAuthGeneration +
                        ':' +
                        state.version +
                        ':' +
                        state.identityVersion
                      "
                      @unauthorized="onError(new APIError('unauthorized'))"
                    />
                    <p
                      v-if="form.httpAuth || form.kind === 'static'"
                      class="caption"
                      data-orb-avoid
                    >
                      {{ t("authStaticSchema") }}
                    </p>
                    <p
                      v-if="form.httpAuth || form.kind === 'static'"
                      class="caption"
                      data-orb-avoid
                    >
                      {{ t("authStaticStop") }}
                    </p>
                    <label class="check"
                      ><input
                        id="service-enabled"
                        v-model="form.enabled"
                        type="checkbox"
                      />{{ t("enabled") }}</label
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
                      id="root-preview"
                      class="primary"
                      :disabled="busy || !!uncertainPlan || state.writeBlocked"
                    >
                      {{ busy ? t("pending") : t("preview") }}
                    </button>
                  </fieldset>
                  <div
                    v-if="businessAuthEditor?.staging"
                    class="actions"
                    data-orb-avoid
                  >
                    <p role="status">{{ t("businessAuthStaging") }}</p>
                    <button
                      id="business-auth-cancel-staging"
                      type="button"
                      :disabled="
                        !rootPreviewOwner ||
                        !busy ||
                        !!uncertainPlan ||
                        !!executingReceipt ||
                        modulePending ||
                        moduleUnknown
                      "
                      @click="cancelBusinessAuthStaging"
                    >
                      {{ t("businessAuthCancelStaging") }}
                    </button>
                  </div>
                </form>
              </section>
              <ConfigurationReview
                v-if="plan"
                v-show="serviceEditorVisible"
                :plan="plan"
                :locale="prefs.locale"
                :busy="
                  !serviceEditorVisible ||
                  busy ||
                  modulePending ||
                  moduleUnknown ||
                  !!mutations.modules.bulkStop?.awaiting ||
                  !!mutations.modules.grpc?.awaiting ||
                  !!mutations.modules.oidc?.awaiting ||
                  !!mutations.modules.dlna?.awaiting ||
                  !!mutations.modules.rclone?.awaiting ||
                  !!mutations.modules.webdav?.awaiting ||
                  !!mutations.modules.waf?.awaiting ||
                  !!mutations.modules.ftp?.awaiting ||
                  !!mutations.modules.passkey?.awaiting ||
                  !!mutations.modules.terminal?.awaiting ||
                  !!mutations.modules.deviceIdentity?.awaiting ||
                  !!mutations.modules.cloudflared?.awaiting ||
                  !!mutations.modules.docker?.awaiting ||
                  wafDirty ||
                  ftpDirty ||
                  !!serviceReplacement
                "
                :uncertain="!!uncertainPlan"
                @execute="execute"
                @cancel="cancel"
              />
            </template>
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
              <p id="job-history-scope" class="caption">
                {{ t("jobHistoryLoadedScope") }}
              </p>
              <div class="fields">
                <div>
                  <label for="job-history-service">{{
                    t("jobHistoryService")
                  }}</label>
                  <input
                    id="job-history-service"
                    ref="jobHistoryServiceInput"
                    v-model="jobHistoryCriteria.service"
                    type="text"
                    maxlength="48"
                    autocomplete="off"
                    aria-describedby="job-history-scope"
                  />
                  <button
                    v-if="jobHistoryCriteria.service"
                    id="job-history-clear-service"
                    type="button"
                    @click="clearJobHistoryField('service')"
                  >
                    {{ t("jobHistoryClearService") }}
                  </button>
                </div>
                <div>
                  <label for="job-history-status">{{ t("status") }}</label>
                  <select
                    id="job-history-status"
                    v-model="jobHistoryCriteria.status"
                    aria-describedby="job-history-scope"
                  >
                    <option value="">{{ t("auditAll") }}</option>
                    <option
                      v-for="value in jobHistoryStatusOptions"
                      :key="value"
                      :value="value"
                    >
                      {{ status(value) }}
                    </option>
                  </select>
                </div>
                <div>
                  <label for="job-history-prefix">{{
                    t("jobHistoryPrefix")
                  }}</label>
                  <input
                    id="job-history-prefix"
                    ref="jobHistoryPrefixInput"
                    v-model="jobHistoryCriteria.idPrefix"
                    type="text"
                    maxlength="128"
                    autocomplete="off"
                    aria-describedby="job-history-scope"
                  />
                  <button
                    v-if="jobHistoryCriteria.idPrefix"
                    id="job-history-clear-prefix"
                    type="button"
                    @click="clearJobHistoryField('idPrefix')"
                  >
                    {{ t("jobHistoryClearPrefix") }}
                  </button>
                </div>
              </div>
              <div class="actions">
                <button
                  id="job-history-clear"
                  type="button"
                  :disabled="!hasJobHistoryCriteria"
                  @click="clearJobHistory"
                >
                  {{ t("jobHistoryClear") }}
                </button>
              </div>
              <p v-if="!state.jobs.length" class="muted">{{ t("noJobs") }}</p>
              <p
                v-else-if="!jobHistory.total"
                id="job-history-no-matches"
                class="muted"
                role="status"
              >
                {{ t("jobHistoryNoMatches") }}
              </p>
              <div v-else class="table-scroll">
                <table id="job-history-table">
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
                      v-for="job in jobHistory.rows"
                      :id="
                        /^[a-f0-9]{48}$/.test(job.id)
                          ? 'job-history-row-' + job.id
                          : undefined
                      "
                      :key="job.id"
                      tabindex="-1"
                    >
                      <td>
                        <code>{{ job.id.slice(0, 12) }}</code>
                        <template v-if="job.mcpGrant"
                          ><br /><code>{{ job.operation }}</code
                          ><br /><span class="technical-wrap">{{
                            job.mcpGrant.names.join(", ")
                          }}</span></template
                        >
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
              <div class="inventory-pagination">
                <span id="job-history-range"
                  >{{ jobHistory.start }}–{{ jobHistory.end }} /
                  {{ jobHistory.total }}</span
                >
                <div>
                  <button
                    id="job-history-previous"
                    type="button"
                    :disabled="jobHistory.page === 1"
                    :aria-label="t('layoutPrevious')"
                    @click="jobHistoryPage = jobHistory.page - 1"
                  >
                    ‹
                  </button>
                  <span id="job-history-page"
                    >{{ t("layoutPage") }} {{ jobHistory.page }} /
                    {{ jobHistory.pages }}</span
                  >
                  <button
                    id="job-history-next"
                    type="button"
                    :disabled="jobHistory.page === jobHistory.pages"
                    :aria-label="t('layoutNext')"
                    @click="jobHistoryPage = jobHistory.page + 1"
                  >
                    ›
                  </button>
                </div>
              </div>
              <div class="actions">
                <button
                  id="job-history-export-generate"
                  type="button"
                  aria-describedby="job-history-csv-help"
                  @click="generateJobHistoryExport"
                >
                  {{ t("jobHistoryExport") }}
                </button>
              </div>
              <p id="job-history-csv-help" class="caption">
                {{ t("jobHistoryCSVHelp") }}
              </p>
              <p id="job-history-export-status" role="status">
                {{ jobHistoryArtifact ? t("jobHistoryExportReady") : "" }}
              </p>
              <p id="job-history-export-error" class="error" role="alert">
                {{ jobHistoryExportError ? t(jobHistoryExportError) : "" }}
              </p>
              <section
                v-if="jobHistoryArtifact"
                :aria-label="t('jobHistoryExportPreview')"
              >
                <h4>{{ t("jobHistoryExportPreview") }}</h4>
                <a
                  id="job-history-export-download"
                  class="download-link"
                  :href="jobHistoryDownload.url"
                  :download="jobHistoryArtifact.filename"
                  >{{ t("jobHistoryDownload") }}</a
                >
                <pre id="job-history-export-preview">{{
                  jobHistoryArtifact.content
                }}</pre>
              </section>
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
              <div v-if="auditPageActors.length > 1" class="fields">
                <div>
                  <label for="audit-page-actor">{{
                    t("auditPageActor")
                  }}</label>
                  <select
                    id="audit-page-actor"
                    v-model="auditPageActor"
                    aria-describedby="audit-page-actor-scope"
                  >
                    <option value="">{{ t("auditAll") }}</option>
                    <option
                      v-for="actor in auditPageActors"
                      :key="actor"
                      :value="actor"
                    >
                      {{ actor }}
                    </option>
                  </select>
                  <p id="audit-page-actor-scope" class="caption">
                    {{ t("auditPageActorScope") }}
                  </p>
                  <p id="audit-page-actor-count" role="status" class="caption">
                    {{ auditPageActorCount }}
                  </p>
                </div>
              </div>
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
                    <tr v-for="entry in auditVisibleEntries" :key="entry.id">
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
                        <dl v-if="entry.mcpGrant" class="technical-wrap">
                          <dt>{{ mcpMessages[prefs.locale].names }}</dt>
                          <dd>{{ entry.mcpGrant.names.join(", ") }}</dd>
                          <dt>{{ mcpMessages[prefs.locale].grantExpiry }}</dt>
                          <dd>{{ date(entry.mcpGrant.expires) }}</dd>
                          <dt>{{ t("version") }}</dt>
                          <dd>{{ entry.mcpGrant.configVersion }}</dd>
                        </dl>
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
                <label for="audit-export-format">{{
                  t("auditExportFormat")
                }}</label>
                <select
                  id="audit-export-format"
                  v-model="auditExportFormat"
                  aria-describedby="audit-csv-help"
                >
                  <option value="markdown">
                    {{ t("auditFormatMarkdown") }}
                  </option>
                  <option value="csv">{{ t("auditFormatCSV") }}</option>
                </select>
                <button
                  id="audit-export-generate"
                  type="button"
                  :aria-busy="auditExportBusy"
                  :disabled="
                    auditPager.loading ||
                    !auditPager.active ||
                    auditExportBusy ||
                    auditFullBusy
                  "
                  @click="generateAuditExport"
                >
                  {{ auditExportBusy ? t("pending") : t("auditExport") }}
                </button>
              </div>
              <p id="audit-csv-help" class="caption">{{ t("auditCSVHelp") }}</p>
              <section
                v-if="auditArtifact"
                :aria-label="t('auditExportPreview')"
              >
                <h4>{{ t("auditExportPreview") }}</h4>
                <p role="status">
                  {{
                    t(
                      auditArtifact.format === "csv"
                        ? "auditCSVReady"
                        : "auditExportReady",
                    )
                  }}
                </p>
                <a
                  id="audit-export-download"
                  class="download-link"
                  :href="auditDownload.url"
                  :download="auditArtifact.filename"
                  >{{
                    t(
                      auditArtifact.format === "csv"
                        ? "auditCSVDownload"
                        : "auditDownload",
                    )
                  }}</a
                >
                <pre id="audit-export-preview">{{ auditArtifact.content }}</pre>
              </section>
              <section aria-labelledby="audit-full-export-title">
                <h4 id="audit-full-export-title">
                  {{ t("auditFullExportTitle") }}
                </h4>
                <p id="audit-full-export-help" class="caption" data-orb-avoid>
                  {{ t("auditFullExportHelp") }}
                </p>
                <p v-if="!auditFullMatches" class="caption">
                  {{ t("auditFullExportApplyFilters") }}
                </p>
                <button
                  id="audit-full-export-generate"
                  type="button"
                  :disabled="
                    auditPager.loading ||
                    !auditPager.active ||
                    auditExportBusy ||
                    auditFullBusy ||
                    !auditFullMatches
                  "
                  :aria-busy="auditFullBusy"
                  aria-describedby="audit-full-export-help"
                  @click="generateAuditFullExport"
                >
                  {{
                    auditFullBusy ? t("pending") : t("auditFullExportGenerate")
                  }}
                </button>
                <button
                  v-if="auditFullBusy"
                  id="audit-full-export-cancel"
                  type="button"
                  @click="cancelAuditFullExport"
                >
                  {{ t("auditFullExportCancel") }}
                </button>
                <p
                  v-if="auditFullCancelled"
                  id="audit-full-export-cancelled"
                  role="status"
                >
                  {{ t("auditFullExportCancelled") }}
                </p>
                <p
                  v-if="auditFullError"
                  id="audit-full-export-error"
                  role="alert"
                  class="danger"
                >
                  {{ t("auditFullExportFailed") }}
                  {{
                    t(
                      auditFullError in messages.en
                        ? (auditFullError as MessageKey)
                        : "audit_request_failed",
                    )
                  }}
                </p>
                <template v-if="auditFullArtifact">
                  <p role="status">
                    {{ t("auditFullExportReady") }} ·
                    {{ auditFullArtifact.bytes }}
                    {{ t("auditFullExportBytes") }}
                  </p>
                  <a
                    id="audit-full-export-download"
                    class="download-link"
                    :href="auditFullDownload.url"
                    :download="auditFullArtifact.filename"
                    >{{ t("auditFullExportDownload") }}</a
                  >
                  <p class="caption">{{ t("auditFullExportPreview") }}</p>
                  <pre id="audit-full-export-preview">{{
                    auditFullArtifact.preview
                  }}</pre>
                </template>
              </section>
              <h3>{{ t("snapshots") }}</h3>
              <p
                v-if="
                  state.snapshots.some((snapshot) =>
                    snapshot.services.some((s) => s.kind === 'grpc'),
                  )
                "
              >
                {{ grpcMessages[prefs.locale].history }}
              </p>
              <div
                v-for="snapshot in state.snapshots.slice(-10).reverse()"
                :key="snapshot.version"
              >
                <p>{{ t("version") }} {{ snapshot.version }}</p>
                <span v-for="s in snapshot.services" :key="s.name">
                  <button
                    :id="`snapshot-load-${snapshot.version}-${s.name}`"
                    :disabled="
                      s.kind === 'grpc' ||
                      (!!serviceWorkspaceRoute(s) && mutationHeld)
                    "
                    :title="
                      s.kind === 'grpc'
                        ? grpcMessages[prefs.locale].history
                        : undefined
                    "
                    @click="loadSnapshot(snapshot.version, s)"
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
                  <button
                    v-if="
                      historyComparisonScope() && historyComparisonFields(s)
                    "
                    :id="`snapshot-compare-${snapshot.version}-${s.name}`"
                    type="button"
                    :aria-label="
                      t('historyCompareAction') +
                      ' · ' +
                      s.name +
                      ' · ' +
                      snapshot.version
                    "
                    @click="chooseHistoryComparison(snapshot.version, s.name)"
                  >
                    {{ t("historyCompareAction") }}
                  </button>
                </span>
              </div>
              <section
                v-if="historyComparison"
                id="history-comparison"
                aria-labelledby="history-comparison-heading"
              >
                <h4 id="history-comparison-heading" tabindex="-1">
                  {{ t("historyCompareAction") }} ·
                  <bdi>{{ historyComparison.name }}</bdi>
                </h4>
                <p class="caption">{{ t("historyCompareScope") }}</p>
                <div class="fields">
                  <div
                    v-for="(comparison, index) in [
                      historyComparison.current,
                      historyComparison.prior,
                    ]"
                    :key="index"
                  >
                    <h5>
                      {{
                        index === 0
                          ? t("historyCompareCurrent")
                          : t("historyCompareOld") +
                            " · " +
                            historyComparison.version
                      }}
                    </h5>
                    <dl v-if="comparison">
                      <dt>{{ t("protocol") }}</dt>
                      <dd>{{ comparison.kind }}</dd>
                      <dt>{{ t("servicesDesired") }}</dt>
                      <dd>
                        {{
                          comparison.enabled
                            ? t("enabled")
                            : t("servicesDisabled")
                        }}
                      </dd>
                      <dt v-if="comparison.listen">{{ t("listen") }}</dt>
                      <dd v-if="comparison.listen" class="technical-wrap">
                        <code>{{ comparison.listen }}</code>
                      </dd>
                      <dt v-if="comparison.target">{{ t("target") }}</dt>
                      <dd v-if="comparison.target" class="technical-wrap">
                        <code
                          :id="
                            index === 0
                              ? 'history-comparison-current-target'
                              : 'history-comparison-old-target'
                          "
                          >{{ comparison.target }}</code
                        >
                      </dd>
                    </dl>
                    <p
                      v-else
                      :id="
                        historyComparison.currentVisible
                          ? 'history-comparison-outside'
                          : 'history-comparison-absent'
                      "
                    >
                      {{
                        t(
                          historyComparison.currentVisible
                            ? "historyCompareOther"
                            : "historyCompareAbsent",
                        )
                      }}
                    </p>
                  </div>
                </div>
              </section>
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
                ><select
                  id="language"
                  v-model="selectedLocale"
                  :aria-busy="localeLoading !== null"
                >
                  <option
                    v-for="locale in locales"
                    :key="locale"
                    :value="locale"
                    :lang="locale"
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
              ><input
                id="orb-visibility"
                ref="orbPreferenceToggle"
                v-model="prefs.orb"
                type="checkbox"
              />{{ t("orb") }}</label
            >
            <p class="muted">{{ t("hideHelp") }}</p>
            <button v-if="!prefs.orb" @click="restoreOrb">
              <img :src="assets.orbs.restore" alt="" width="24" height="24" />{{
                t("restore")
              }}
            </button>
            <p class="caption">{{ t("candidate") }} · {{ t("testAdapter") }}</p>
            <RunningBuildView
              v-if="runningBuildScope()"
              :scope="runningBuildScope()"
              :current-scope="runningBuildScope"
              :locale="prefs.locale"
              :request="requestRunningBuild"
            />
          </section>
          <StorageCapacityView
            v-if="authenticated && tab === 'storage'"
            :key="
              sessionViewKey + '-storage-' + String(storageCapacityPublication)
            "
            :session-stamp="sessionStamp"
            :owner-stamp="state.ownerStamp ?? ''"
            :identity-version="state.identityVersion ?? 0"
            :can-read="authenticated && state.canReadStorageCapacity === true"
            :locale="prefs.locale"
            :request="readStorageCapacity"
            @auth-failure="storageCapacityAuthFailure"
          />
          <p
            v-if="
              authenticated &&
              tab === 'files' &&
              authMode === 'local-account' &&
              state.canManageAccounts === true &&
              regionalStorageHTTPS
            "
          >
            <a href="/cloud-storage">{{
              {
                "zh-Hans": "国际与中国区网盘",
                "zh-Hant": "國際與中國區網盤",
                "lzh-Hant": "中外雲藏",
                en: "International and China cloud drives",
                fr: "Stockage cloud international et chinois",
                eo: "Internaciaj kaj ĉinaj nubdiskoj",
              }[prefs.locale]
            }}</a>
          </p>
          <FileBrowserView
            v-if="authenticated"
            ref="fileView"
            :key="sessionViewKey + '-files'"
            v-show="tab === 'files'"
            :active="tab === 'files'"
            :main-version="state.version"
            :locale="prefs.locale"
            :can-manage="
              authMode === 'local-account' &&
              fileCapability?.available === true &&
              state.canWrite === true &&
              state.canManageAccounts === true
            "
            :initialized="fileCapability?.initialized === true"
            :externally-blocked="
              busy ||
              !!ownedFolderPending ||
              !!uncertainPlan ||
              !!plan ||
              state.writeBlocked ||
              fileCapability?.blocked !== false ||
              Object.entries(mutations.modules).some(
                ([id, m]) =>
                  id !== 'files' && (m.pending || m.unknown || m.awaiting),
              )
            "
            :session-stamp="sessionStamp"
            :owner-stamp="state.ownerStamp"
            :identity-version="state.identityVersion ?? 0"
            :recovery="fileRecovery"
            :transport="fileTransport"
            v-on="fileEvents()"
          />
          <DSMReadback
            v-if="state.canCheckDSM === true && ownedFoldersScope()"
            :key="'dsm-' + ownedFoldersScope()"
            :session="sessionStamp"
            :locale="prefs.locale"
            :disabled="mutationHeld"
          />
          <OwnedFoldersPane
            v-if="ownedFoldersScope()"
            :key="ownedFoldersScope()"
            :scope="ownedFoldersScope()"
            :library-seen="librarySeen"
            @library-seen="rememberLibrary"
            :locale="prefs.locale"
            :can-create="!mutationHeld"
            :trash-readback="
              otherMutationBlocked || serviceReplacement ? 'held' : 'available'
            "
            :list="listOwnedFolders"
            :create="createOwnedFolder"
            :move="moveOwnedFolder"
            :move-file="moveOwnedFile"
            :rename-folder="renameOwnedFolder"
            :rename-file="renameOwnedFile"
            :set-file-trashed="setOwnedFileTrashed"
            :upload="uploadOwnedFolder"
            :media-intake="ownedMediaIntake"
            :download="downloadOwnedFolder"
          />
          <IconLibraryView
            v-if="authenticated"
            :key="sessionViewKey + '-icons'"
            v-show="tab === 'icons'"
            :active="tab === 'icons'"
            :locale="prefs.locale"
            :identity-key="sessionStamp"
            :owner-key="state.ownerStamp ?? ''"
            :can-manage="state.canManageIcons === true"
            :blocked="
              busy ||
              !!uncertainPlan ||
              !!plan ||
              state.writeBlocked ||
              Object.entries(mutations.modules).some(
                ([id, m]) =>
                  id !== 'icons' && (m.pending || m.unknown || m.awaiting),
              )
            "
            :transport="iconTransport"
            :download-png="verifiedIconPNG"
            :recovery="iconRecovery"
            v-on="iconEvents()"
          />
          <MCPManagement
            v-if="authenticated"
            ref="mcpManagementView"
            :assistant-external="assistantExternalMCP"
            :assistant-target="assistantExternalMCPTarget"
            v-show="tab === 'mcp'"
            :key="sessionViewKey + '-mcp'"
            :active="tab === 'mcp'"
            :locale="prefs.locale"
            :state="state"
            :context="mcpViewContext"
            :current="mcpCurrent"
            :blocked="mcpBlocked"
            :recovery="mcpRecovery"
            :request="mcpTransport"
            v-on="mcpEvents()"
          />
          <ScheduleView
            v-if="authenticated"
            :key="sessionViewKey + '-schedule'"
            v-show="tab === 'schedule'"
            :active="tab === 'schedule'"
            :state="state"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              Object.entries(mutations.modules).some(
                ([id, m]) => id !== 'schedule' && (m.pending || m.unknown),
              ) ||
              !!mutations.modules.bulkStop?.awaiting ||
              !!mutations.modules.grpc?.awaiting ||
              !!mutations.modules.oidc?.awaiting ||
              !!mutations.modules.dlna?.awaiting ||
              !!mutations.modules.rclone?.awaiting ||
              !!mutations.modules.webdav?.awaiting ||
              !!mutations.modules.waf?.awaiting ||
              !!mutations.modules.ftp?.awaiting ||
              !!mutations.modules.passkey?.awaiting ||
              !!mutations.modules.terminal?.awaiting ||
              !!mutations.modules.deviceIdentity?.awaiting ||
              !!mutations.modules.cloudflared?.awaiting ||
              !!mutations.modules.docker?.awaiting ||
              wafDirty ||
              ftpDirty ||
              !!mutations.modules.files?.awaiting
            "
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
            :blocked="
              busy ||
              !!uncertainPlan ||
              moduleUnknown ||
              !!mutations.modules.bulkStop?.awaiting ||
              !!mutations.modules.grpc?.awaiting ||
              !!mutations.modules.oidc?.awaiting ||
              !!mutations.modules.dlna?.awaiting ||
              !!mutations.modules.rclone?.awaiting ||
              !!mutations.modules.webdav?.awaiting ||
              !!mutations.modules.waf?.awaiting ||
              !!mutations.modules.ftp?.awaiting ||
              !!mutations.modules.passkey?.awaiting ||
              !!mutations.modules.terminal?.awaiting ||
              !!mutations.modules.deviceIdentity?.awaiting ||
              !!mutations.modules.cloudflared?.awaiting ||
              !!mutations.modules.docker?.awaiting ||
              wafDirty ||
              ftpDirty ||
              modulePending ||
              !!mutations.modules.files?.awaiting
            "
            :recovery="accessRecovery"
            v-on="accessLogEvents()"
          />
          <IPDatabaseView
            v-if="authenticated"
            :key="sessionViewKey + '-ipdb'"
            v-show="tab === 'ipdb'"
            :active="tab === 'ipdb'"
            :state="state"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              moduleUnknown ||
              !!mutations.modules.bulkStop?.awaiting ||
              !!mutations.modules.grpc?.awaiting ||
              !!mutations.modules.oidc?.awaiting ||
              !!mutations.modules.dlna?.awaiting ||
              !!mutations.modules.rclone?.awaiting ||
              !!mutations.modules.webdav?.awaiting ||
              !!mutations.modules.waf?.awaiting ||
              !!mutations.modules.ftp?.awaiting ||
              !!mutations.modules.passkey?.awaiting ||
              !!mutations.modules.terminal?.awaiting ||
              !!mutations.modules.deviceIdentity?.awaiting ||
              !!mutations.modules.cloudflared?.awaiting ||
              !!mutations.modules.docker?.awaiting ||
              wafDirty ||
              ftpDirty ||
              modulePending ||
              !!mutations.modules.files?.awaiting
            "
            v-on="moduleEvents('ipdb')"
          />
          <FrontendTLSView
            v-if="authenticated && state.canManageAccounts"
            :key="sessionViewKey + '-frontend-tls'"
            id="service-tls-panel"
            v-show="tab === 'web'"
            :active="tab === 'web'"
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
            :pending-decision="frontendPairDecision"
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
                ([id, m]) =>
                  id !== 'stun' &&
                  (m.pending ||
                    m.unknown ||
                    (['files', 'bulkStop', 'grpc'].includes(id) && m.awaiting)),
              )
            "
            :recovery="stunRecovery"
            v-on="stunEvents()"
          />
          <GrpcView
            v-if="authenticated"
            :key="sessionViewKey + '-grpc'"
            v-show="tab === 'grpc'"
            :active="tab === 'grpc'"
            :state="state"
            :locale="prefs.locale"
            :enrolled="authMode === 'local-account'"
            :read-status="stateReadStatus"
            :blocked="grpcContext().blocked"
            :current-context="grpcContext"
            :recovery="grpcRecovery"
            v-on="grpcEvents()"
          />
          <WOLView
            v-if="authenticated"
            :key="sessionViewKey + '-wol'"
            v-show="tab === 'wol'"
            :active="tab === 'wol'"
            :state="state"
            :locale="prefs.locale"
            :owner="
              authMode === 'local-account' && state.canManageAccounts === true
            "
            :blocked="
              busy ||
              !!uncertainPlan ||
              Object.entries(mutations.modules).some(
                ([id, m]) =>
                  id !== 'wol' && (m.pending || m.unknown || m.awaiting),
              )
            "
            :recovery="wolRecovery"
            v-on="wolEvents()"
          />
          <CloudflareOperation
            v-if="authenticated"
            :active="tab === 'ddns'"
            :locale="prefs.locale"
            :services="state.services"
            :context="cloudflareOperationContext"
            :recovery="cloudflareOperationRecovery"
            @retain="retainCloudflareOperation"
            :current="cloudflareOperationCurrent"
            :live-active="cloudflareOperationActive"
            :blocked="cloudflareOperationBlocked"
            :request="cloudflareOperationTransport"
            :cancel-review="cancelCloudflareOperationReview"
            @pending="
              mutations.state('cloudflare-operation', $event, false, false)
            "
          />
          <CloudflareConfigForm
            v-if="
              authenticated &&
              authMode === 'local-account' &&
              state.canManageAccounts === true
            "
            :key="
              sessionViewKey +
              '-cloudflare-config:' +
              state.sessionStamp +
              ':' +
              state.ownerStamp
            "
            :active="tab === 'ddns'"
            :state="state"
            :locale="prefs.locale"
            :blocked="cloudflareConfigBlocked"
            :saved-draft="cloudflareSavedDraft"
            :current-state="cloudflareConfigState"
            @preview="previewCloudflareConfig"
            @change="invalidateCloudflareConfig"
          />
          <section
            v-if="tab === 'ddns' && cloudflareConfigReview"
            aria-label="Cloudflare DNS"
          >
            <p>{{ cloudflareConfigText[prefs.locale].boundary }}</p>
            <p v-if="errorCode" role="alert">{{ errorText }}</p>
            <ConfigurationReview
              v-if="plan && plan.id === cloudflareConfigReview.planId"
              :plan="plan"
              :locale="prefs.locale"
              :busy="
                mutationHeld || !cloudflareConfigCurrent(cloudflareConfigReview)
              "
              :uncertain="!!uncertainPlan"
              review-id="cf-config-review"
              @execute="execute"
              @cancel="cancel"
            />
          </section>
          <p
            v-if="
              tab === 'ddns' &&
              cloudflareConfigReceipt &&
              lastServiceResult?.receipt.planId === cloudflareConfigReceipt
            "
            role="status"
          >
            {{ cloudflareConfigText[prefs.locale].title }} ·
            {{ status(lastServiceResult.outcome) }}
          </p>
          <DDNSView
            v-if="authenticated"
            :key="sessionViewKey + '-ddns'"
            v-show="tab === 'ddns'"
            :state="state"
            :current-state="ddnsCurrentState"
            :locale="prefs.locale"
            :blocked="
              !!cloudflareConfigReview ||
              busy ||
              !!uncertainPlan ||
              moduleUnknown ||
              !!mutations.modules.bulkStop?.awaiting ||
              !!mutations.modules.grpc?.awaiting ||
              !!mutations.modules.oidc?.awaiting ||
              !!mutations.modules.dlna?.awaiting ||
              !!mutations.modules.rclone?.awaiting ||
              !!mutations.modules.webdav?.awaiting ||
              !!mutations.modules.waf?.awaiting ||
              !!mutations.modules.ftp?.awaiting ||
              !!mutations.modules.passkey?.awaiting ||
              !!mutations.modules.terminal?.awaiting ||
              !!mutations.modules.deviceIdentity?.awaiting ||
              !!mutations.modules.cloudflared?.awaiting ||
              !!mutations.modules.docker?.awaiting ||
              wafDirty ||
              ftpDirty ||
              modulePending ||
              !!mutations.modules.files?.awaiting
            "
            v-on="moduleEvents('ddns')"
          />
          <CertificateView
            :active="tab === 'certificates'"
            v-if="authenticated"
            :key="sessionViewKey + '-certificate'"
            v-show="tab === 'certificates'"
            :state="state"
            :read-status="stateReadStatus"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              moduleUnknown ||
              !!mutations.modules.bulkStop?.awaiting ||
              !!mutations.modules.grpc?.awaiting ||
              !!mutations.modules.oidc?.awaiting ||
              !!mutations.modules.dlna?.awaiting ||
              !!mutations.modules.rclone?.awaiting ||
              !!mutations.modules.webdav?.awaiting ||
              !!mutations.modules.waf?.awaiting ||
              !!mutations.modules.ftp?.awaiting ||
              !!mutations.modules.passkey?.awaiting ||
              !!mutations.modules.terminal?.awaiting ||
              !!mutations.modules.deviceIdentity?.awaiting ||
              !!mutations.modules.cloudflared?.awaiting ||
              !!mutations.modules.docker?.awaiting ||
              wafDirty ||
              ftpDirty ||
              modulePending ||
              !!mutations.modules.files?.awaiting
            "
            v-on="moduleEvents('certificate')"
          />
          <WebDAVManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-webdav'"
            v-show="tab === 'webdav'"
            :state="state"
            :locale="prefs.locale"
            :active="tab === 'webdav'"
            :blocked="centralModuleContext('webdav').blocked"
            :read-status="stateReadStatus"
            :recovery="webdavRecovery"
            :current-context="webdavContext"
            v-on="webdavEvents()"
          />
          <RcloneManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-rclone'"
            v-show="tab === 'rclone'"
            :active="tab === 'rclone'"
            :can-manage="centralModuleContext('rclone').allowed"
            :externally-blocked="centralModuleContext('rclone').blocked"
            :session-stamp="sessionStamp"
            :owner-stamp="state.ownerStamp ?? ''"
            :version="state.version"
            :identity-version="state.identityVersion ?? 0"
            :files-initialized="fileCapability?.initialized === true"
            :locale="prefs.locale"
            :jobs="state.jobs"
            :recoveries="rcloneRecoveries"
            :request="rcloneAdapters.request"
            :reject-source="rcloneAdapters.rejectSource"
            :load-files="rcloneAdapters.loadFiles"
            :download="rcloneAdapters.download"
            v-on="rcloneEvents()"
          />
          <OneDriveManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-onedrive'"
            v-show="tab === 'rclone'"
            :active="tab === 'rclone'"
            :blocked="centralModuleContext('rclone').blocked"
            :locale="prefs.locale"
          />
          <CloudflaredManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-cloudflared'"
            v-show="tab === 'cloudflare'"
            :locale="prefs.locale"
            :active="tab === 'cloudflare'"
            :can-manage="cloudflaredContext().allowed"
            :externally-blocked="cloudflaredContext().blocked"
            :context="cloudflaredViewContext"
            :current-context="cloudflaredFreshContext"
            :authority-context="cloudflaredAuthorityContext"
            :sources="cloudflaredSources"
            :transport="cloudflaredTransport"
            :recoveries="cloudflaredRecoveries"
            v-on="cloudflaredEvents()"
          />
          <DockerManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-docker'"
            v-show="tab === 'docker'"
            :locale="prefs.locale"
            :active="tab === 'docker'"
            :can-manage="dockerContext().allowed"
            :externally-blocked="dockerContext().blocked"
            :context="dockerViewContext"
            :current-context="dockerFreshContext"
            :authority-context="dockerAuthorityContext"
            :request="dockerTransport"
            :recoveries="dockerRecoveries"
            v-on="dockerEvents()"
          />
          <DeviceIdentityManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-deviceIdentity'"
            v-show="tab === 'identity'"
            :locale="prefs.locale"
            :active="tab === 'identity'"
            :can-manage="deviceIdentityContext().allowed"
            :blocked="deviceIdentityContext().blocked"
            :context="deviceIdentityViewContext"
            :current-context="deviceIdentityFreshContext"
            :authority-context="deviceIdentityAuthorityContext"
            :request="deviceIdentityTransport"
            :recoveries="deviceIdentityRecoveries"
            v-on="deviceIdentityEvents()"
          />
          <TerminalManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-terminal'"
            v-show="tab === 'terminal'"
            :active="tab === 'terminal'"
            :locale="prefs.locale"
            :theme="prefs.theme"
            :blocked="terminalContext().blocked || !terminalContext().allowed"
            :context="terminalViewContext"
            :current-context="terminalFreshContext"
            :connection-context="terminalConnectionContext"
            :transport="terminalTransport"
            :recovery="terminalRecovery"
            v-on="terminalEvents()"
          />
          <PasskeyManagement
            v-if="authenticated && state.canEditProfile === true"
            :key="sessionViewKey + '-passkey'"
            v-show="tab === 'passkey'"
            :active="tab === 'passkey'"
            :can-manage="passkeyContext().allowed"
            :externally-blocked="passkeyContext().blocked"
            :session-stamp="sessionStamp"
            :owner-stamp="state.ownerStamp ?? ''"
            :version="state.version"
            :identity-version="state.identityVersion ?? 0"
            :locale="prefs.locale"
            :jobs="state.jobs"
            :recoveries="passkeyRecoveries"
            :state-reading="stateReadStatus === 'reading'"
            :state-failed="stateReadStatus === 'failed'"
            :request="passkeyAdapter"
            v-on="passkeyEvents()"
          />
          <FTPManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-ftp'"
            v-show="tab === 'ftp'"
            :state="state"
            :locale="prefs.locale"
            :active="tab === 'ftp'"
            :blocked="ftpContext().blocked"
            :enrolled="authMode === 'local-account' && !!state.identityVersion"
            :read-status="stateReadStatus"
            :recovery="ftpRecovery"
            :current-context="ftpContext"
            :request="ftpManagementRequest"
            v-on="ftpEvents()"
          />
          <WAFManagement
            v-if="authenticated"
            :key="sessionViewKey + '-waf'"
            v-show="tab === 'waf'"
            :state="state"
            :locale="prefs.locale"
            :active="tab === 'waf'"
            :blocked="wafContext().blocked"
            :enrolled="authMode === 'local-account' && !!state.identityVersion"
            :read-status="stateReadStatus"
            :recovery="wafRecovery"
            :current-context="wafContext"
            :request="wafRequest"
            :can-recover-w-a-f="canRecoverWAF"
            v-on="wafEvents()"
          />
          <DLNAManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-dlna'"
            v-show="tab === 'dlna'"
            :state="state"
            :locale="prefs.locale"
            :active="tab === 'dlna'"
            :blocked="dlnaContext().blocked"
            :enrolled="authMode === 'local-account' && !!state.identityVersion"
            :can-configure-l-a-n="state.canConfigurePrivateNetwork === true"
            :read-status="stateReadStatus"
            :recovery="dlnaRecovery"
            :current-context="dlnaContext"
            v-on="dlnaEvents()"
          />
          <OIDCManagement
            v-if="authenticated && state.canManageAccounts === true"
            :key="sessionViewKey + '-oidc'"
            v-show="tab === 'auth'"
            :locale="prefs.locale"
            :state="state"
            :active="tab === 'auth'"
            :accounts="oidcAccounts"
            :current-context="oidcContext"
            :blocked="
              busy ||
              !!uncertainPlan ||
              !!plan ||
              !!mutations.modules.oidc?.unknown ||
              Object.entries(mutations.modules).some(
                ([id, m]) =>
                  id !== 'oidc' && (m.pending || m.unknown || m.awaiting),
              )
            "
            v-on="oidcEvents()"
          />
          <AccountAccessView
            v-if="authenticated"
            :key="sessionViewKey + '-accounts'"
            v-show="tab === 'accounts'"
            :active="tab === 'accounts'"
            :state="state"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              moduleUnknown ||
              !!mutations.modules.bulkStop?.awaiting ||
              !!mutations.modules.grpc?.awaiting ||
              !!mutations.modules.oidc?.awaiting ||
              !!mutations.modules.dlna?.awaiting ||
              !!mutations.modules.rclone?.awaiting ||
              !!mutations.modules.webdav?.awaiting ||
              !!mutations.modules.waf?.awaiting ||
              !!mutations.modules.ftp?.awaiting ||
              !!mutations.modules.passkey?.awaiting ||
              !!mutations.modules.terminal?.awaiting ||
              !!mutations.modules.deviceIdentity?.awaiting ||
              !!mutations.modules.cloudflared?.awaiting ||
              !!mutations.modules.docker?.awaiting ||
              wafDirty ||
              ftpDirty ||
              modulePending ||
              !!mutations.modules.files?.awaiting
            "
            v-on="moduleEvents('accounts')"
          />
          <AccountSessionsView
            v-if="authenticated"
            :key="sessionViewKey + '-sessions'"
            v-show="tab === 'sessions'"
            :active="tab === 'sessions'"
            :state="state"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              moduleUnknown ||
              !!mutations.modules.bulkStop?.awaiting ||
              !!mutations.modules.grpc?.awaiting ||
              !!mutations.modules.oidc?.awaiting ||
              !!mutations.modules.dlna?.awaiting ||
              !!mutations.modules.rclone?.awaiting ||
              !!mutations.modules.webdav?.awaiting ||
              !!mutations.modules.waf?.awaiting ||
              !!mutations.modules.ftp?.awaiting ||
              !!mutations.modules.passkey?.awaiting ||
              !!mutations.modules.terminal?.awaiting ||
              !!mutations.modules.deviceIdentity?.awaiting ||
              !!mutations.modules.cloudflared?.awaiting ||
              !!mutations.modules.docker?.awaiting ||
              wafDirty ||
              ftpDirty ||
              modulePending ||
              !!mutations.modules.files?.awaiting
            "
            v-on="moduleEvents('sessions')"
          />
          <ProfileView
            v-if="authenticated"
            :key="sessionViewKey + '-profile'"
            v-show="tab === 'profile'"
            :active="tab === 'profile'"
            :state="state"
            :locale="prefs.locale"
            :blocked="
              busy ||
              !!uncertainPlan ||
              moduleUnknown ||
              !!mutations.modules.bulkStop?.awaiting ||
              !!mutations.modules.grpc?.awaiting ||
              !!mutations.modules.oidc?.awaiting ||
              !!mutations.modules.dlna?.awaiting ||
              !!mutations.modules.rclone?.awaiting ||
              !!mutations.modules.webdav?.awaiting ||
              !!mutations.modules.waf?.awaiting ||
              !!mutations.modules.ftp?.awaiting ||
              !!mutations.modules.passkey?.awaiting ||
              !!mutations.modules.terminal?.awaiting ||
              !!mutations.modules.deviceIdentity?.awaiting ||
              !!mutations.modules.cloudflared?.awaiting ||
              !!mutations.modules.docker?.awaiting ||
              wafDirty ||
              ftpDirty ||
              modulePending ||
              !!mutations.modules.files?.awaiting
            "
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
      v-show="assistantOpen && prefs.orb"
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
        <div
          id="assistant-external-mcp-slot"
          ref="assistantExternalMCPTarget"
          v-show="assistantExternalMCP"
        ></div>
        <p
          v-if="assistantExternalMCPUnavailable"
          id="assistant-external-mcp-unavailable"
          role="status"
        >
          {{ assistantExternalMCPText[2] }}
        </p>
        <LocalAIConversation
          ref="localAIConversation"
          :active="assistantOpen && prefs.orb"
          :context="localAIContext"
          :read-status="stateReadStatus"
          :navigation-key="tab"
          :locale="prefs.locale"
          :services="localAIServices"
          :request="localAITransport"
          :current="localAICurrent"
          :live-active="localAILiveActive"
          @pending="localAIPending = $event"
          @ready="localAIReady = $event"
          :suggestion-blocked="mutationHeld || stateReadStatus !== 'current'"
          :handoff-suggestion="reviewLocalAIServiceSuggestion"
          @unauthorized="onError(new APIError('unauthorized'))"
        />
        <CloudAIConsent
          :active="assistantOpen && prefs.orb"
          :scope="cloudAIScope"
          :locale="prefs.locale"
          :request="cloudAITransport"
        />
        <AssistantEvents
          :active="assistantOpen && prefs.orb && authenticated"
          :locale="prefs.locale"
          :session-key="sessionViewKey + ':' + (state.identityVersion ?? 0)"
          :read-status="stateReadStatus"
          :jobs="state.jobs"
          @inspect="inspectAssistantEvent"
        />
        <p v-if="assistantServiceNotice" role="status">
          {{ operationText[assistantServiceNotice] }}
        </p>
        <ConfigurationReview
          v-if="assistantService && plan && assistantService.planId === plan.id"
          :plan="plan"
          :locale="prefs.locale"
          :busy="mutationHeld || !assistantServiceCurrent(assistantService)"
          :uncertain="!!uncertainPlan"
          review-id="assistant-service-review"
          @execute="execute"
          @cancel="cancel"
        />
        <p
          v-if="
            assistantService &&
            serviceResult?.receipt.planId === assistantService.planId
          "
          role="status"
        >
          {{
            status(
              assistantCurrentEvidence?.outcome ??
                (serviceResult.outcome === "rejected" ? "rejected" : "unknown"),
            )
          }}
          · {{ serviceResult.receipt.service }}
          <time
            v-if="assistantCurrentEvidence"
            :datetime="assistantCurrentEvidence.at"
            >{{ assistantCurrentEvidence.at }}</time
          >
        </p>
        <button
          v-if="assistantCurrentEvidence"
          id="assistant-service-audit"
          type="button"
          @click="inspectAssistantServiceEvidence"
        >
          {{ assistantEventText[prefs.locale].inspect }}
          {{ assistantCurrentEvidence.id.slice(0, 12) }}
        </button>
        <button
          v-if="assistantServiceReversal"
          id="assistant-service-reverse"
          type="button"
          :disabled="mutationHeld"
          @click="reviewAssistantServiceReversal"
        >
          {{
            assistantServiceReversal.kind === "service.set-enabled" &&
            assistantServiceReversal.enabled &&
            assistantService?.before.httpAuth
              ? operationText.serviceProtectedRestore
              : operationText.serviceReverse
          }}
        </button>
        <details>
          <summary>{{ operationText.commands }}</summary>
          <div v-if="assistantServiceOptions.length && assistantServiceName">
            <label for="assistant-service-name">{{
              operationText.serviceCommands
            }}</label>
            <select id="assistant-service-name" v-model="assistantServiceName">
              <option
                v-for="service in assistantServiceOptions"
                :key="service.name"
                :value="service.name"
              >
                {{ service.name }}
              </option>
            </select>
            <button
              v-if="
                assistantServiceOptions.find(
                  (s) => s.name === assistantServiceName,
                )?.kind !== 'http'
              "
              id="assistant-service-enable-command"
              type="button"
              :disabled="mutationHeld"
              @click="fillAssistantServiceCommand(true)"
            >
              {{
                assistantCommandText(prefs.locale, {
                  kind: "service.set-enabled",
                  name: assistantServiceName,
                  enabled: true,
                })
              }}
            </button>
            <button
              id="assistant-service-disable-command"
              type="button"
              :disabled="mutationHeld"
              @click="fillAssistantServiceCommand(false)"
            >
              {{
                assistantCommandText(prefs.locale, {
                  kind: "service.set-enabled",
                  name: assistantServiceName,
                  enabled: false,
                })
              }}
            </button>
          </div>
          <p
            v-if="
              assistantLocalProxyOwner() &&
              assistantServiceOptions.some(
                (s) =>
                  s.name === assistantServiceName && assistantTCPIdleAllowed(s),
              )
            "
            id="assistant-tcp-idle-command"
          >
            {{ operationText.tcpIdleHelp }}
            <code>{{
              assistantCommandText(prefs.locale, {
                kind: "service.set-tcp-idle",
                name: assistantServiceName,
                seconds: 30,
              })
            }}</code>
          </p>
          <div
            v-if="
              assistantReadableServices.length && assistantStatusServiceName
            "
          >
            <label for="assistant-status-service">{{
              operationText.serviceStatusSelector
            }}</label>
            <select
              id="assistant-status-service"
              v-model="assistantStatusServiceName"
            >
              <option
                v-for="service in assistantReadableServices"
                :key="service.name"
                :value="service.name"
              >
                {{ service.name }}
              </option>
            </select>
            <button
              id="assistant-service-status-command"
              type="button"
              @click="fillAssistantStatusCommand"
            >
              {{
                assistantCommandText(prefs.locale, {
                  kind: "service.status",
                  name: assistantStatusServiceName,
                })
              }}
            </button>
          </div>
          <button
            v-if="localAIContext && state.canWrite === true"
            id="assistant-command-bulk-stop"
            type="button"
            @click="query = assistantBulkStopCommand"
          >
            {{ assistantBulkStopCommand }}
          </button>
          <button
            v-if="
              localAIContext &&
              state.canWrite === true &&
              state.canManageMCPGrants === true
            "
            id="assistant-command-external-mcp"
            type="button"
            @click="query = assistantExternalMCPText[0]"
          >
            {{ assistantExternalMCPText[0] }}
          </button>
          <button
            v-if="
              localAIContext &&
              state.canWrite === true &&
              state.canManageMCPGrants === true
            "
            id="assistant-command-external-resource"
            type="button"
            @click="query = assistantExternalResourceText[0]"
          >
            {{ assistantExternalResourceText[0] }}
          </button>
          <button
            v-if="
              localAIContext &&
              state.canWrite === true &&
              state.canManageMCPGrants === true
            "
            id="assistant-command-external-disconnect"
            type="button"
            @click="query = assistantExternalDisconnectText[0]"
          >
            {{ assistantExternalDisconnectText[0] }}
          </button>
          <p>{{ operationText.local }}</p>
          <button
            id="assistant-command-name"
            type="button"
            @click="
              query = assistantCommandText(prefs.locale, {
                kind: 'preferences.set-name',
                name: '墨麟',
              })
            "
          >
            {{
              assistantCommandText(prefs.locale, {
                kind: "preferences.set-name",
                name: "墨麟",
              })
            }}
          </button>
          <button
            id="assistant-command-candidate"
            type="button"
            @click="
              query = assistantCommandText(prefs.locale, {
                kind: 'preferences.set-candidate',
                candidate: 'baize',
              })
            "
          >
            {{
              assistantCommandText(prefs.locale, {
                kind: "preferences.set-candidate",
                candidate: "baize",
              })
            }}
          </button>
          <button
            id="assistant-command-theme"
            type="button"
            @click="
              query = assistantCommandText(prefs.locale, {
                kind: 'preferences.set-theme',
                theme: 'jize',
              })
            "
          >
            {{
              assistantCommandText(prefs.locale, {
                kind: "preferences.set-theme",
                theme: "jize",
              })
            }}
          </button>
          <button
            v-if="runningBuildOwnerScope()"
            id="assistant-command-build"
            type="button"
            @click="query = assistantBuildText"
          >
            {{ assistantBuildText }}
          </button>
        </details>
        <p
          v-if="assistantOtherLanguage"
          id="assistant-other-language"
          role="status"
        >
          {{ operationText.otherLanguage }}
        </p>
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
        <p
          v-if="assistantStatusAnswer"
          id="assistant-service-status-result"
          role="status"
        >
          <template v-if="assistantStatusAnswer === 'unavailable'">
            {{ operationText.serviceStatusUnavailable }}
          </template>
          <template v-else>
            {{ assistantStatusAnswer.name }} ·
            {{
              assistantStatusAnswer.enabled
                ? operationText.serviceStatusEnabled
                : operationText.serviceStatusDisabled
            }}
            <span
              v-if="assistantStatusAnswer.listener"
              id="assistant-service-listener-observation"
            >
              {{ operationText.serviceListener }}:
              {{
                operationText[
                  assistantStatusAnswer.listener === "listening"
                    ? "serviceListenerListening"
                    : assistantStatusAnswer.listener === "stopped"
                      ? "serviceListenerStopped"
                      : assistantStatusAnswer.listener === "unconfirmed"
                        ? "serviceListenerUnconfirmed"
                        : "serviceListenerUnavailable"
                ]
              }}
            </span>
            <span class="caption">{{ operationText.serviceStatusScope }}</span>
          </template>
        </p>
        <button
          v-if="serviceGrantHandoff"
          id="assistant-service-grants"
          type="button"
          :onClick="serviceGrantHandoff"
        >
          {{ mcpMessages[prefs.locale].inspectService }}
        </button>
        <RunningBuildView
          v-if="assistantReviewedBuildScope()"
          assistant
          :scope="assistantReviewedBuildScope()"
          :current-scope="assistantReviewedBuildScope"
          :locale="prefs.locale"
          :request="requestAssistantRunningBuild"
        />
        <p
          v-if="assistantBulkStopUnavailable"
          id="assistant-bulk-stop-unavailable"
          role="status"
        >
          {{ bulkStopText(prefs.locale, "assistantUnavailable") }}
        </p>
        <p v-if="assistantBuildUnavailable" role="status">
          {{ runningBuildMessages[prefs.locale][4] }}
        </p>
        <section
          v-if="assistantPreference"
          id="assistant-preference-review"
          aria-labelledby="assistant-preference-heading"
        >
          <h3 id="assistant-preference-heading">{{ operationText.review }}</h3>
          <p>{{ operationText.local }}</p>
          <p
            v-if="
              assistantPreference.intent.kind === 'preferences.set-theme' &&
              assistantPreferenceReversals.has(assistantPreference)
            "
            id="assistant-theme-review"
          >
            {{ themeNames[assistantPreference.before.theme] }} →
            {{ themeNames[assistantPreference.after.theme] }}
          </p>
          <p
            v-else-if="
              assistantPreference.intent.kind === 'preferences.set-candidate'
            "
            id="assistant-mascot-review"
          >
            {{ t(assistantPreference.before.candidate) }} →
            {{ t(assistantPreference.after.candidate) }}
          </p>
          <pre v-else class="evidence"
            >{{ JSON.stringify(assistantPreference.before, null, 2) }} → {{
              JSON.stringify(assistantPreference.after, null, 2)
            }}</pre
          >
          <p v-if="assistantPreference.normalized">
            {{ operationText.normalized }}
          </p>
          <button
            id="assistant-preference-confirm"
            type="button"
            @click="confirmAssistantPreference"
          >
            {{ operationText.confirm }}
          </button>
          <button
            id="assistant-preference-cancel"
            type="button"
            @click="cancelAssistantPreference"
          >
            {{ operationText.cancel }}
          </button>
        </section>
        <section
          v-if="assistantReversibleCurrent && !assistantPreference"
          :id="
            assistantReversibleCurrent.field === 'theme'
              ? 'assistant-theme-change'
              : 'assistant-mascot-change'
          "
          :data-from="assistantReversibleCurrent.from"
          :data-to="assistantReversibleCurrent.to"
        >
          <p>
            <template v-if="assistantReversibleCurrent.field === 'theme'">
              {{ operationText.themeChange }}:
              {{ themeNames[assistantReversibleCurrent.from] }} →
              {{ themeNames[assistantReversibleCurrent.to] }}
            </template>
            <template v-else>
              {{ operationText.mascotChange }}:
              {{ t(assistantReversibleCurrent.from) }} →
              {{ t(assistantReversibleCurrent.to) }}
            </template>
          </p>
          <button
            v-if="assistantReversibleCurrent.reversible"
            :id="
              assistantReversibleCurrent.field === 'theme'
                ? 'assistant-theme-reverse'
                : 'assistant-mascot-reverse'
            "
            type="button"
            @click="reviewAssistantPreferenceReversal"
          >
            {{
              assistantReversibleCurrent.field === "theme"
                ? operationText.themeReverse
                : operationText.mascotReverse
            }}
          </button>
        </section>
        <p v-if="assistantPreferenceNotice" role="status">
          {{ operationText[assistantPreferenceNotice] }}
        </p>

        <p>{{ t("hideHelp") }}</p>
        <button @click="hideOrb">
          <img :src="assets.orbs.closed" alt="" width="24" height="24" />{{
            t("hide")
          }}
        </button>
      </div>
    </aside>
  </div>
</template>
