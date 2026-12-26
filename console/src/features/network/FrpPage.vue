<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { ApiError } from "../../app/api";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import {
  fetchManagedSTCP,
  fetchNamedPair,
  fetchNativeLocal,
  fetchOrdinary,
  fetchOrdinaryConfig,
  fetchPeerStatus,
  fetchRoles,
  frpProblem,
  namedControl,
  ordinaryConfigExecute,
  ordinaryConfigPreview,
  ordinaryExecute,
  ordinaryPreview,
  roleCommand,
  roles,
  stcpAction,
  stcpPrepareAction,
  type ManagedSTCP,
  type NamedPair,
  type OrdinaryConfig,
  type OrdinaryTCP,
  type PeerStatus,
  type RoleKey,
  type RoleProfile,
  type RoleResult,
  type STCPPrepare,
} from "./frp/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const services = useServices();
const { data: serviceData, isPending: servicesPending } = services;
// The FRP surface speaks for an unrestricted owner; the list knows who asks.
const writable = computed(
  () => !!serviceData.value?.canWrite && !serviceData.value.writeBlocked,
);

async function refresh(): Promise<void> {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: ["frp-peer"] }),
    queryClient.invalidateQueries({ queryKey: ["frp-native"] }),
    queryClient.invalidateQueries({ queryKey: ["frp-roles"] }),
    queryClient.invalidateQueries({ queryKey: ["frp-named"] }),
    queryClient.invalidateQueries({ queryKey: ["frp-stcp"] }),
    queryClient.invalidateQueries({ queryKey: ["frp-ordinary"] }),
    queryClient.invalidateQueries({ queryKey: ["frp-ordinary-config"] }),
  ]);
}

const peerQuery = useQuery({
  queryKey: ["frp-peer"],
  queryFn: fetchPeerStatus,
  refetchInterval: 5_000,
  retry: false,
  enabled: writable,
});
const nativeQuery = useQuery({
  queryKey: ["frp-native"],
  queryFn: fetchNativeLocal,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const rolesQuery = useQuery({
  queryKey: ["frp-roles"],
  queryFn: fetchRoles,
  refetchInterval: 5_000,
  retry: false,
  enabled: writable,
});
const namedQuery = useQuery({
  queryKey: ["frp-named"],
  queryFn: fetchNamedPair,
  refetchInterval: 8_000,
  retry: false,
  enabled: writable,
});
const stcpQuery = useQuery({
  queryKey: ["frp-stcp"],
  queryFn: fetchManagedSTCP,
  refetchInterval: 8_000,
  retry: false,
  enabled: writable,
});
const ordinaryQuery = useQuery({
  queryKey: ["frp-ordinary"],
  queryFn: fetchOrdinary,
  refetchInterval: 5_000,
  retry: false,
  enabled: writable,
});
const configQuery = useQuery({
  queryKey: ["frp-ordinary-config"],
  queryFn: fetchOrdinaryConfig,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});

// Only top-level refs unwrap in the template; read the queries here.
const peerData = computed(() => peerQuery.data.value as PeerStatus | undefined);
const peerError = computed(() => peerQuery.error.value);
const nativeData = computed(() => nativeQuery.data.value);
const rolesData = computed(
  () => rolesQuery.data.value as Record<RoleKey, RoleResult> | undefined,
);
const namedData = computed(
  () => namedQuery.data.value as NamedPair | undefined,
);
const namedError = computed(() => namedQuery.error.value);
const stcpData = computed(
  () => stcpQuery.data.value as ManagedSTCP | STCPPrepare | undefined,
);
const stcpError = computed(() => stcpQuery.error.value);
const ordinaryData = computed(() => ordinaryQuery.data.value);
const configData = computed(
  () => configQuery.data.value as OrdinaryConfig | undefined,
);

// A plain-HTTP instance refuses the whole FRP surface; that is the truth to show.
const refused = computed(() => {
  const error = peerError.value;
  return (
    error instanceof ApiError &&
    [
      "frp_visitor_forbidden",
      "frp_peer_status_forbidden",
      "frp_native_local_forbidden",
      "frp_ordinary_forbidden",
    ].includes(error.code)
  );
});
const pending = computed(
  () =>
    servicesPending.value ||
    (writable.value &&
      (peerQuery.isPending.value ||
        rolesQuery.isPending.value ||
        ordinaryQuery.isPending.value)),
);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const stateOf = (state: string) => {
  switch (state) {
    case "running":
    case "probe-match":
    case "bound":
    case "prepared":
    case "enrolled":
      return { tone: "ok" as const, label: state };
    case "starting":
    case "stopping":
    case "preview":
    case "prepare":
    case "review":
    case "resume":
      return { tone: "warn" as const, label: state };
    case "failed":
    case "probe-failed":
    case "refused":
      return { tone: "bad" as const, label: state };
    default:
      // stopped, revoked, unconfigured, retired, unknown, absent.
      return { tone: "muted" as const, label: state };
  }
};
const stateText = (state: string) => t(`network.frp.state.${state}`, state);

// ---- a role's editor and its power actions -----------------------------------

const roleEditor = ref<{ key: RoleKey; profile: RoleProfile } | null>(null);
const roleEditorOpen = ref(false);
const roleAttempted = ref(false);
const roleProblem = ref("");

const roleTitle = (key: RoleKey) => t(`network.frp.role.${key}`);

function openRoleEditor(key: RoleKey): void {
  const view = rolesData.value?.[key]?.view;
  const empty: RoleProfile = {
    relayIP: "",
    relayPort: 17441,
    ca: "",
    certificate: "",
    privateKey: "",
    token: "",
    visitorSecret: "",
  };
  const saved: RoleProfile = view
    ? {
        relayIP: view.relayIP ?? "",
        relayPort: view.relayPort ?? 17441,
        visitorPort: view.visitorPort,
        targetPort: view.targetPort,
        ca: "",
        certificate: "",
        privateKey: "",
        token: "",
        visitorSecret: "",
        serviceName: view.serviceName,
        secondServiceName: view.secondServiceName,
      }
    : empty;
  // Secrets stay on the machine that holds them: a save replaces the whole
  // profile, so an edit that keeps the old secrets types them again.
  roleEditor.value = { key, profile: saved };
  roleAttempted.value = false;
  roleProblem.value = "";
  roleEditorOpen.value = true;
}

const hex64 = /^[0-9a-f]{64}$/;

function profileProblems(profile: RoleProfile): string[] {
  const found: string[] = [];
  // The form's numbers arrive as text; the wire wants integers.
  const port = (value: unknown): value is number => {
    if (value === undefined || value === null || value === "") return false;
    const n = Number(value);
    return (
      /^\d{4,5}$/.test(String(value)) &&
      Number.isInteger(n) &&
      n >= 1024 &&
      n <= 65535
    );
  };
  const given = (value: unknown) =>
    value !== undefined && value !== null && String(value) !== "";
  if (!port(profile.relayPort)) found.push("relayPort");
  if (given(profile.visitorPort) && !port(profile.visitorPort))
    found.push("visitorPort");
  if (given(profile.targetPort) && !port(profile.targetPort))
    found.push("targetPort");
  if (!profile.relayIP.trim()) found.push("relayIP");
  if (!profile.ca.trim() || !profile.certificate.trim()) found.push("material");
  if (!profile.privateKey.trim()) found.push("material");
  if (!profile.token.trim()) found.push("secrets");
  if (!profile.visitorSecret.trim()) found.push("secrets");
  if (profile.probeSHA256 && !hex64.test(profile.probeSHA256.trim()))
    found.push("probe");
  return [...new Set(found)];
}

async function saveRole(): Promise<void> {
  const editor = roleEditor.value;
  if (!editor || busy.value) return;
  roleAttempted.value = true;
  const problems = profileProblems(editor.profile);
  if (problems.length > 0) return;
  busy.value = true;
  roleProblem.value = "";
  const profile = editor.profile;
  try {
    await roleCommand(editor.key, {
      action: "save",
      revision: rolesData.value?.[editor.key].view?.revision ?? "",
      profile: {
        relayIP: profile.relayIP.trim(),
        relayPort: Number(profile.relayPort),
        ...(profile.visitorPort
          ? { visitorPort: Number(profile.visitorPort) }
          : {}),
        ...(profile.targetPort
          ? { targetPort: Number(profile.targetPort) }
          : {}),
        ca: profile.ca.trim(),
        certificate: profile.certificate.trim(),
        privateKey: profile.privateKey.trim(),
        token: profile.token.trim(),
        visitorSecret: profile.visitorSecret.trim(),
        ...(profile.serviceName?.trim()
          ? { serviceName: profile.serviceName.trim() }
          : {}),
        ...(profile.secondServiceName?.trim()
          ? {
              secondServiceName: profile.secondServiceName.trim(),
              secondServiceSecret: profile.secondServiceSecret?.trim() ?? "",
            }
          : {}),
        ...(profile.probeSHA256?.trim()
          ? { probeSHA256: profile.probeSHA256.trim() }
          : {}),
        ...(profile.namedTLSHost?.trim()
          ? { namedTLSHost: profile.namedTLSHost.trim() }
          : {}),
      },
    });
    roleEditorOpen.value = false;
    notice.value = {
      tone: "notice",
      text: t("network.frp.result.saved", { role: roleTitle(editor.key) }),
    };
    await refresh();
  } catch (e) {
    roleProblem.value = t(frpProblem(e));
  } finally {
    busy.value = false;
  }
}

/**
 * A role's power actions are direct confirmed calls: what they will do is
 * said here, and the receipt is checked when the answer comes back.
 */
const confirmBox = ref<{
  title: string;
  body: string;
  action: () => Promise<void>;
} | null>(null);

async function runConfirmed(): Promise<void> {
  const box = confirmBox.value;
  if (!box || busy.value) return;
  busy.value = true;
  try {
    await box.action();
    confirmBox.value = null;
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
    confirmBox.value = null;
  } finally {
    busy.value = false;
  }
}

function actOnRole(
  key: RoleKey,
  action: "start" | "stop" | "clear" | "revoke",
): void {
  const view = rolesData.value?.[key]?.view;
  if (!view) return;
  confirmBox.value = {
    title: t(`network.frp.confirm.${action}Title`, {
      role: roleTitle(key),
    }),
    body: t(`network.frp.confirm.${action}Body`, { role: roleTitle(key) }),
    action: async () => {
      const receipt = await roleCommand(key, {
        action,
        revision: view.revision,
      });
      if (action === "stop" && receipt.stoppedFromRevision !== view.revision) {
        notice.value = {
          tone: "error",
          text: t("network.frp.result.stopMismatch"),
        };
      } else {
        notice.value = {
          tone: "notice",
          text: t(`network.frp.result.${action}`, { role: roleTitle(key) }),
        };
      }
    },
  };
}

// ---- the named pair ------------------------------------------------------------

const namedRetire = ref<{
  slot: "a" | "b";
  preview: string;
  host: string;
  otherHost: string;
} | null>(null);
const namedRetireOpen = ref(false);
const namedProblem = ref("");

async function previewNamedRetire(slot: "a" | "b"): Promise<void> {
  const pair = namedData.value;
  if (!pair || busy.value) return;
  busy.value = true;
  namedProblem.value = "";
  try {
    const review = await namedControl({
      action: "preview-retirement",
      slot,
      version: pair.version,
    });
    if (review.status !== "preview" || typeof review.preview !== "string") {
      namedProblem.value = t("network.frp.error.named_refused");
      return;
    }
    namedRetire.value = {
      slot,
      preview: review.preview,
      host: String(review.host ?? ""),
      otherHost: String(review.otherHost ?? ""),
    };
    namedRetireOpen.value = true;
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function retireNamed(): Promise<void> {
  const retire = namedRetire.value;
  if (!retire || busy.value) return;
  busy.value = true;
  try {
    const receipt = await namedControl({
      action: "retire",
      slot: retire.slot,
      preview: retire.preview,
      version: 0,
      confirm: true,
    });
    namedRetireOpen.value = false;
    notice.value = {
      tone: receipt.durable ? "notice" : "error",
      text: t(
        receipt.durable
          ? "network.frp.result.namedRetired"
          : "network.frp.error.named_refused",
        { host: retire.host },
      ),
    };
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function startNamed(slot: "a" | "b"): Promise<void> {
  const pair = namedData.value;
  const service = pair?.services.find((s) => s.slot === slot);
  if (!pair || !service?.revision || busy.value) return;
  busy.value = true;
  try {
    await namedControl({
      action: "start",
      slot,
      version: pair.version,
      revision: service.revision,
      confirm: true,
    });
    notice.value = {
      tone: "notice",
      text: t("network.frp.result.namedStarted", { slot: slot.toUpperCase() }),
    };
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

// ---- the managed STCP pair -------------------------------------------------------

const stcpConfirm = ref<{
  action: "enroll" | "start" | "retire";
  body: string;
} | null>(null);
const stcpConfirmOpen = ref(false);
const stcpProblem = ref("");
const stcpSetup = ref({ first: "", second: "", target: "", port: "" });
const stcpSetupOpen = ref(false);
const stcpSetupProblem = ref("");

const stcpLedger = computed(() =>
  stcpData.value !== undefined && "service" in stcpData.value
    ? (stcpData.value as ManagedSTCP)
    : null,
);
const stcpPrepare = computed(() =>
  stcpData.value !== undefined && "pins" in stcpData.value
    ? (stcpData.value as STCPPrepare)
    : null,
);

async function runStcp(action: "enroll" | "start" | "retire"): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  stcpProblem.value = "";
  try {
    const review = await stcpAction({ action });
    if (review.status !== "preview" || !review.preview) {
      stcpProblem.value = t("network.frp.error.control_refused");
      return;
    }
    stcpConfirm.value = {
      action,
      body: t(`network.frp.stcp.confirm.${action}`),
    };
    pendingPreview.value = review.preview;
    stcpConfirmOpen.value = true;
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

const pendingPreview = ref("");

async function confirmStcp(): Promise<void> {
  const box = stcpConfirm.value;
  if (!box || busy.value) return;
  busy.value = true;
  try {
    const receipt = await stcpAction({
      action: box.action,
      preview: pendingPreview.value,
      confirm: true,
    });
    stcpConfirmOpen.value = false;
    notice.value = {
      tone: receipt.status === "refused" ? "error" : "notice",
      text: t(
        receipt.status === "refused"
          ? "network.frp.error.control_refused"
          : `network.frp.stcp.done.${box.action}`,
      ),
    };
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function submitStcpSetup(): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  stcpSetupProblem.value = "";
  const port = Number(stcpSetup.value.port);
  try {
    const review = await stcpPrepareAction({
      action: "prepare",
      first: stcpSetup.value.first.trim(),
      second: stcpSetup.value.second.trim(),
      target: stcpSetup.value.target.trim(),
      port,
    });
    if (review.status !== "review" || !review.preview) {
      stcpSetupProblem.value = t("network.frp.error.control_refused");
      return;
    }
    pendingPreview.value = review.preview;
    stcpConfirm.value = {
      action: "enroll",
      body: t("network.frp.stcp.confirm.prepare"),
    };
    stcpConfirmOpen.value = true;
  } catch (e) {
    stcpSetupProblem.value = t(frpProblem(e));
  } finally {
    busy.value = false;
  }
}

async function confirmStcpPrepare(): Promise<void> {
  const box = stcpConfirm.value;
  if (!box || busy.value) return;
  busy.value = true;
  try {
    const receipt = await stcpPrepareAction({
      action: "prepare",
      first: stcpSetup.value.first.trim(),
      second: stcpSetup.value.second.trim(),
      target: stcpSetup.value.target.trim(),
      port: Number(stcpSetup.value.port),
      preview: pendingPreview.value,
      confirm: true,
    });
    stcpConfirmOpen.value = false;
    if (receipt.status === "prepared") {
      stcpSetupOpen.value = false;
      notice.value = {
        tone: "notice",
        text: t("network.frp.stcp.done.enroll"),
      };
    } else {
      stcpSetupProblem.value = t("network.frp.error.control_refused");
    }
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

// ---- the ordinary TCP connectors ---------------------------------------------------

const ordinaryReview = ref<{
  id: string;
  revision: string;
  action: "start" | "stop";
  plan: string;
} | null>(null);
const ordinaryReviewOpen = ref(false);
const ordinaryProblem = ref("");

async function reviewOrdinary(
  row: OrdinaryTCP,
  action: "start" | "stop",
): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  ordinaryProblem.value = "";
  try {
    const plan = await ordinaryPreview({
      id: row.id,
      revision: row.revision,
      action,
    });
    ordinaryReview.value = { ...plan, action };
    ordinaryReviewOpen.value = true;
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function applyOrdinary(): Promise<void> {
  const review = ordinaryReview.value;
  if (!review || busy.value) return;
  busy.value = true;
  try {
    const receipt = await ordinaryExecute(review);
    ordinaryReviewOpen.value = false;
    if (
      review.action === "stop" &&
      receipt.revision !== review.revision &&
      !receipt.stoppedFromRevision
    ) {
      notice.value = {
        tone: "error",
        text: t("network.frp.result.stopMismatch"),
      };
    } else {
      notice.value = {
        tone: receipt.relayPortObservation === "refused" ? "error" : "notice",
        text: t(`network.frp.ordinary.done.${review.action}`, {
          id: receipt.label || receipt.id,
        }),
      };
    }
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(frpProblem(e)) };
  } finally {
    busy.value = false;
  }
}

// ---- the registry of ordinary connectors --------------------------------------------

const configEditor = ref<{
  action: "add" | "edit" | "remove";
  id: string;
  grant: string;
  label: string;
} | null>(null);
const configEditorOpen = ref(false);
const configAttempted = ref(false);
const configProblem = ref("");

const idPattern = /^[a-z][a-z0-9-]{0,23}$/;

function configProblems(): boolean {
  const editor = configEditor.value;
  if (!editor) return true;
  if (!idPattern.test(editor.id)) return true;
  if (editor.action !== "remove" && !editor.label.trim()) return true;
  return !editor.grant;
}

async function submitConfig(): Promise<void> {
  const editor = configEditor.value;
  const config = configData.value;
  if (!editor || !config || busy.value) return;
  configAttempted.value = true;
  if (configProblems()) return;
  busy.value = true;
  configProblem.value = "";
  try {
    const plan = await ordinaryConfigPreview({
      id: editor.id,
      grant: editor.grant,
      label: editor.label.trim(),
      action: editor.action,
      revision: config.revision,
    });
    await ordinaryConfigExecute({
      id: editor.id,
      grant: editor.grant,
      label: editor.label.trim(),
      action: editor.action,
      revision: config.revision,
      plan: String(plan.plan ?? ""),
    });
    configEditorOpen.value = false;
    notice.value = {
      tone: "notice",
      text: t(`network.frp.config.done.${editor.action}`),
    };
    await refresh();
  } catch (e) {
    configProblem.value = t(frpProblem(e));
  } finally {
    busy.value = false;
  }
}

// ---- the tables ----------------------------------------------------------------------

const roleColumns = computed<Column[]>(() => [
  { key: "role", label: t("network.frp.column.role"), truncate: true },
  { key: "endpoint", label: t("network.frp.column.endpoint"), truncate: true },
  { key: "state", label: t("network.frp.column.state"), width: "120px" },
  { key: "actions", label: t("network.frp.column.actions"), width: "220px" },
]);

const endpointOf = (result: RoleResult): string => {
  const view = result.view;
  if (!view) return "";
  const parts: string[] = [];
  if (view.relayIP && view.relayPort)
    parts.push(`${view.relayIP}:${view.relayPort}`);
  if (view.visitorPort) parts.push(`127.0.0.1:${view.visitorPort}`);
  if (view.targetPort) parts.push(`127.0.0.1:${view.targetPort}`);
  return parts.join(" · ");
};

const canRunRole = (result: RoleResult | undefined, action: string) => {
  const view = result?.view;
  if (!view) return false;
  switch (action) {
    case "start":
      return ["stopped", "revoked", "failed"].includes(view.state);
    case "stop":
      return ["starting", "running"].includes(view.state);
    case "revoke":
      return view.state !== "unconfigured";
    default:
      return false;
  }
};

const namedColumns = computed<Column[]>(() => [
  { key: "slot", label: t("network.frp.column.slot"), width: "80px" },
  { key: "host", label: t("network.frp.column.host"), truncate: true },
  { key: "state", label: t("network.frp.column.state"), width: "120px" },
  { key: "actions", label: t("network.frp.column.actions"), width: "180px" },
]);

const ordinaryColumns = computed<Column[]>(() => [
  { key: "name", label: t("network.frp.column.name"), truncate: true },
  { key: "route", label: t("network.frp.column.route"), width: "260px" },
  { key: "state", label: t("network.frp.column.state"), width: "120px" },
  { key: "actions", label: t("network.frp.column.actions"), width: "160px" },
]);

const ordinaryRoute = (row: OrdinaryTCP) =>
  `127.0.0.1:${row.relayPort} → 127.0.0.1:${row.targetPort}`;

const ordinaryCan = (row: OrdinaryTCP, action: "start" | "stop") =>
  action === "start"
    ? ["stopped", "revoked", "failed"].includes(row.state)
    : ["starting", "running"].includes(row.state);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("network.frp.title") }}</template>
    <template #description>{{ t("network.frp.description") }}</template>
  </PageHeader>

  <AppAlert v-if="!writable && !servicesPending" tone="notice">
    {{ t("network.frp.readonly") }}
  </AppAlert>
  <AppAlert v-else-if="refused" tone="notice">
    {{ t("network.frp.httpsRequired") }}
  </AppAlert>
  <p v-else-if="pending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <!-- the peer's three roles as the instance last saw them -->
    <AppCard :title="t('network.frp.peer.title')">
      <template v-if="nativeData?.enabled" #badge>
        <AppStatus :tone="nativeData.running ? 'ok' : 'muted'">
          {{ t("network.frp.peer.native", { mode: nativeData.mode ?? "" }) }}
        </AppStatus>
      </template>
      <div
        v-if="peerData"
        class="grid gap-3 px-5 py-4 text-[13px] sm:grid-cols-3"
      >
        <div
          v-for="role in ['relay', 'connector', 'visitor'] as const"
          :key="role"
          class="flex items-center justify-between gap-2"
        >
          <span class="text-muted">{{ t(`network.frp.role.${role}`) }}</span>
          <AppStatus :tone="stateOf(peerData[role]).tone">
            {{ stateText(peerData[role]) }}
          </AppStatus>
        </div>
      </div>
      <p v-else class="px-5 py-4 text-[13px] text-muted">
        {{ t("network.frp.peer.absent") }}
      </p>
    </AppCard>

    <!-- the six managed roles and what each may do -->
    <AppCard :title="t('network.frp.roles.title')">
      <template v-if="rolesData" #badge>
        <span class="count">{{ roles.length }}</span>
      </template>
      <AppTable
        v-if="rolesData"
        :label="t('network.frp.roles.title')"
        :columns="roleColumns"
        :rows="roles"
        :row-key="(row: (typeof roles)[number]) => row.key"
        :titles="{ role: (row: (typeof roles)[number]) => roleTitle(row.key) }"
      >
        <template #cell-role="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            roleTitle(row.key)
          }}</span>
          <span
            v-if="rolesData[row.key].view?.serviceName"
            class="block text-xs text-muted"
          >
            {{ rolesData[row.key].view?.serviceName
            }}<template v-if="rolesData[row.key].view?.secondServiceName">
              · {{ rolesData[row.key].view?.secondServiceName }}</template
            >
          </span>
        </template>
        <template #cell-endpoint="{ row }">
          <span class="font-mono text-[13px]">{{
            endpointOf(rolesData[row.key]) || "—"
          }}</span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus
            v-if="rolesData[row.key].view"
            :tone="stateOf(rolesData[row.key].view!.state).tone"
          >
            {{ stateText(rolesData[row.key].view!.state) }}
          </AppStatus>
          <span v-else class="text-[13px] text-muted">{{
            rolesData[row.key].unconfigured
              ? t("network.frp.roles.absent")
              : t("network.frp.roles.unavailable")
          }}</span>
        </template>
        <template #cell-actions="{ row }">
          <div
            v-if="rolesData[row.key].view"
            class="flex flex-wrap gap-x-3 gap-y-1"
          >
            <button
              type="button"
              class="linkbtn"
              @click="openRoleEditor(row.key)"
            >
              {{ t("network.frp.roles.configure") }}
            </button>
            <button
              v-if="canRunRole(rolesData[row.key], 'start')"
              type="button"
              class="linkbtn"
              @click="actOnRole(row.key, 'start')"
            >
              {{ t("network.frp.roles.start") }}
            </button>
            <button
              v-if="canRunRole(rolesData[row.key], 'stop')"
              type="button"
              class="linkbtn"
              @click="actOnRole(row.key, 'stop')"
            >
              {{ t("network.frp.roles.stop") }}
            </button>
            <button
              v-if="
                canRunRole(rolesData[row.key], 'revoke') &&
                row.key.startsWith('relay')
              "
              type="button"
              class="linkbtn danger"
              @click="actOnRole(row.key, 'revoke')"
            >
              {{ t("network.frp.roles.revoke") }}
            </button>
            <button
              v-if="rolesData[row.key].view!.state === 'stopped'"
              type="button"
              class="linkbtn danger"
              @click="actOnRole(row.key, 'clear')"
            >
              {{ t("network.frp.roles.clear") }}
            </button>
          </div>
        </template>
      </AppTable>
      <p v-else class="px-5 py-4 text-[13px] text-muted">
        {{ t("network.frp.roles.absent") }}
      </p>
    </AppCard>

    <!-- the named ingress pair -->
    <AppCard :title="t('network.frp.named.title')">
      <template v-if="namedData" #badge>
        <span class="font-mono text-xs text-muted">{{
          `127.0.0.1:${namedData.port}`
        }}</span>
      </template>
      <AppTable
        v-if="namedData"
        :label="t('network.frp.named.title')"
        :columns="namedColumns"
        :rows="namedData.services"
        :row-key="(row: NamedPair['services'][number]) => row.slot"
        :titles="{ slot: (row: NamedPair['services'][number]) => row.slot }"
      >
        <template #cell-slot="{ row }">
          <span class="font-medium">{{ row.slot.toUpperCase() }}</span>
        </template>
        <template #cell-host="{ row }">
          <span class="font-mono text-[13px]">{{ row.host }}</span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="stateOf(row.state).tone">
            {{ stateText(row.state) }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex flex-wrap gap-x-3">
            <button
              v-if="row.revision && ['stopped', 'failed'].includes(row.state)"
              type="button"
              class="linkbtn"
              @click="startNamed(row.slot)"
            >
              {{ t("network.frp.roles.start") }}
            </button>
            <button
              v-if="row.state === 'running'"
              type="button"
              class="linkbtn danger"
              @click="previewNamedRetire(row.slot)"
            >
              {{ t("network.frp.named.retire") }}
            </button>
          </div>
        </template>
      </AppTable>
      <p v-else-if="namedError" class="px-5 py-4 text-[13px] text-muted">
        {{ t("network.frp.named.absent") }}
      </p>
      <p v-else class="px-5 py-4 text-[13px] text-muted">
        {{ t("common.loading") }}
      </p>
    </AppCard>

    <!-- the managed STCP pair -->
    <AppCard :title="t('network.frp.stcp.title')">
      <div
        v-if="stcpLedger"
        class="flex flex-wrap items-center justify-between gap-3 px-5 py-4"
      >
        <div class="text-[13px]">
          <AppStatus :tone="stateOf(stcpLedger.status).tone">
            {{ stateText(stcpLedger.status) }}
          </AppStatus>
          <span v-if="stcpLedger.service" class="ml-3 text-muted">
            {{ stcpLedger.service }}
            <template v-if="stcpLedger.otherService">
              · {{ stcpLedger.otherService }}</template
            >
          </span>
          <span v-if="stcpLedger.port" class="ml-3 font-mono text-xs">
            127.0.0.1:{{ stcpLedger.port }}
          </span>
        </div>
        <div class="flex flex-wrap gap-x-3">
          <button
            v-if="stcpLedger.status === 'new'"
            type="button"
            class="linkbtn"
            @click="runStcp('enroll')"
          >
            {{ t("network.frp.stcp.enroll") }}
          </button>
          <button
            v-if="['enrolled', 'resume'].includes(stcpLedger.status)"
            type="button"
            class="linkbtn"
            @click="runStcp('start')"
          >
            {{ t("network.frp.roles.start") }}
          </button>
          <button
            v-if="stcpLedger.status === 'bound'"
            type="button"
            class="linkbtn danger"
            @click="runStcp('retire')"
          >
            {{ t("network.frp.stcp.retire") }}
          </button>
        </div>
      </div>
      <div
        v-else-if="
          stcpPrepare && ['prepare', 'review'].includes(stcpPrepare.status)
        "
        class="px-5 py-4"
      >
        <p class="mb-3 text-[13px] text-muted">
          {{ t("network.frp.stcp.prepareHint") }}
        </p>
        <form class="grid gap-4" novalidate @submit.prevent="submitStcpSetup">
          <div class="grid gap-4 sm:grid-cols-2">
            <AppField v-slot="{ id }" :label="t('network.frp.stcp.first')">
              <AppInput
                :id="id"
                v-model="stcpSetup.first"
                name="stcp-first"
                autocomplete="off"
                :spellcheck="false"
              />
            </AppField>
            <AppField v-slot="{ id }" :label="t('network.frp.stcp.second')">
              <AppInput
                :id="id"
                v-model="stcpSetup.second"
                name="stcp-second"
                autocomplete="off"
                :spellcheck="false"
              />
            </AppField>
          </div>
          <div class="grid gap-4 sm:grid-cols-[1fr_140px]">
            <AppField v-slot="{ id }" :label="t('network.frp.stcp.target')">
              <AppInput
                :id="id"
                v-model="stcpSetup.target"
                name="stcp-target"
                autocomplete="off"
                :spellcheck="false"
                class="font-mono"
              />
            </AppField>
            <AppField v-slot="{ id }" :label="t('network.frp.stcp.port')">
              <AppInput
                :id="id"
                v-model="stcpSetup.port"
                name="stcp-port"
                inputmode="numeric"
                autocomplete="off"
                class="tnum font-mono"
              />
            </AppField>
          </div>
          <AppAlert v-if="stcpSetupProblem" tone="error">{{
            stcpSetupProblem
          }}</AppAlert>
          <div class="flex justify-end">
            <AppButton type="submit" variant="primary">{{
              t("network.frp.stcp.prepare")
            }}</AppButton>
          </div>
        </form>
      </div>
      <p v-else-if="stcpError" class="px-5 py-4 text-[13px] text-muted">
        {{ t("network.frp.stcp.absent") }}
      </p>
      <p v-else class="px-5 py-4 text-[13px] text-muted">
        {{ t("common.loading") }}
      </p>
    </AppCard>

    <!-- the ordinary TCP connectors -->
    <AppCard :title="t('network.frp.ordinary.title')">
      <AppTable
        v-if="ordinaryData?.length"
        :label="t('network.frp.ordinary.title')"
        :columns="ordinaryColumns"
        :rows="ordinaryData"
        :row-key="(row: OrdinaryTCP) => row.id"
        :titles="{ name: (row: OrdinaryTCP) => row.label || row.id }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.label || row.id
          }}</span>
          <span class="block text-xs text-muted font-mono">{{ row.id }}</span>
        </template>
        <template #cell-route="{ row }">
          <span class="font-mono text-[13px]">{{ ordinaryRoute(row) }}</span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="stateOf(row.state).tone">
            {{ stateText(row.state) }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex flex-wrap gap-x-3">
            <button
              v-if="ordinaryCan(row, 'start')"
              type="button"
              class="linkbtn"
              @click="reviewOrdinary(row, 'start')"
            >
              {{ t("network.frp.roles.start") }}
            </button>
            <button
              v-if="ordinaryCan(row, 'stop')"
              type="button"
              class="linkbtn danger"
              @click="reviewOrdinary(row, 'stop')"
            >
              {{ t("network.frp.roles.stop") }}
            </button>
          </div>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{
        t("network.frp.ordinary.empty")
      }}</AppEmptyState>
      <!-- which connectors this instance approves at all -->
      <div
        v-if="configData?.available && configData.rows"
        class="mt-2 border-t border-hair px-5 py-4"
      >
        <div class="mb-3 flex items-center justify-between">
          <h3 class="text-[13px] font-medium">
            {{ t("network.frp.config.title") }}
          </h3>
          <AppButton
            variant="primary"
            @click="
              configEditor = { action: 'add', id: '', grant: '', label: '' };
              configAttempted = false;
              configProblem = '';
              configEditorOpen = true;
            "
          >
            <AppIcon name="plus" />
            {{ t("network.frp.config.add") }}
          </AppButton>
        </div>
        <ul class="grid gap-1 text-[13px]">
          <li
            v-for="row in configData.rows"
            :key="row.id"
            class="flex items-center justify-between gap-3 py-1"
          >
            <span class="min-w-0 truncate">
              {{ row.label || row.id }}
              <span class="ml-2 font-mono text-xs text-muted">{{
                configData.grants?.find((g) => g.id === row.grant)
                  ? ordinaryRoute({
                      id: row.id,
                      revision: "",
                      state: "",
                      relayPort: configData.grants!.find(
                        (g) => g.id === row.grant,
                      )!.relayPort,
                      targetPort: configData.grants!.find(
                        (g) => g.id === row.grant,
                      )!.targetPort,
                    })
                  : row.grant
              }}</span>
            </span>
            <span class="flex shrink-0 gap-x-3">
              <template v-if="!row.busy">
                <button
                  type="button"
                  class="linkbtn"
                  @click="
                    configEditor = {
                      action: 'edit',
                      id: row.id,
                      grant: row.grant,
                      label: row.label,
                    };
                    configAttempted = false;
                    configProblem = '';
                    configEditorOpen = true;
                  "
                >
                  {{ t("network.forwarding.edit") }}
                </button>
                <button
                  type="button"
                  class="linkbtn danger"
                  @click="
                    configEditor = {
                      action: 'remove',
                      id: row.id,
                      grant: row.grant,
                      label: row.label,
                    };
                    configProblem = '';
                    configEditorOpen = true;
                  "
                >
                  {{ t("network.frp.config.remove") }}
                </button>
              </template>
              <span v-else class="text-xs text-muted">{{
                t("network.frp.config.busy")
              }}</span>
            </span>
          </li>
        </ul>
        <p v-if="configData.blocked" class="mt-2 text-xs text-muted">
          {{ t("network.frp.config.blocked") }}
        </p>
      </div>
    </AppCard>

    <!-- a role's profile -->
    <AppDialog
      v-model:open="roleEditorOpen"
      :title="
        roleEditor
          ? t('network.frp.roles.editorTitle', {
              role: roleTitle(roleEditor.key),
            })
          : ''
      "
      :description="t('network.frp.roles.editorDescription')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
    >
      <form
        v-if="roleEditor"
        class="grid gap-4"
        novalidate
        @submit.prevent="saveRole"
      >
        <div class="grid gap-4 sm:grid-cols-[1fr_140px]">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.frp.profile.relayIP')"
            :error="
              roleAttempted &&
              profileProblems(roleEditor.profile).includes('relayIP')
                ? t('network.frp.problem.required')
                : undefined
            "
          >
            <AppInput
              :id="id"
              v-model="roleEditor.profile.relayIP"
              name="role-relay-ip"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.frp.profile.relayPort')"
            :error="
              roleAttempted &&
              profileProblems(roleEditor.profile).includes('relayPort')
                ? t('network.frp.problem.port')
                : undefined
            "
          >
            <AppInput
              :id="id"
              v-model="roleEditor.profile.relayPort"
              name="role-relay-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.frp.profile.visitorPort')"
            :hint="t('network.frp.profile.visitorPortHint')"
            :error="
              roleAttempted &&
              profileProblems(roleEditor.profile).includes('visitorPort')
                ? t('network.frp.problem.port')
                : undefined
            "
          >
            <AppInput
              :id="id"
              v-model="roleEditor.profile.visitorPort"
              name="role-visitor-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('network.frp.profile.targetPort')"
            :hint="t('network.frp.profile.targetPortHint')"
            :error="
              roleAttempted &&
              profileProblems(roleEditor.profile).includes('targetPort')
                ? t('network.frp.problem.port')
                : undefined
            "
          >
            <AppInput
              :id="id"
              v-model="roleEditor.profile.targetPort"
              name="role-target-port"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('network.frp.profile.ca')"
          :error="
            roleAttempted &&
            profileProblems(roleEditor.profile).includes('material')
              ? t('network.frp.problem.required')
              : undefined
          "
        >
          <AppInput
            :id="id"
            v-model="roleEditor.profile.ca"
            name="role-ca"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('network.frp.profile.certificate')">
          <AppInput
            :id="id"
            v-model="roleEditor.profile.certificate"
            name="role-certificate"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('network.frp.profile.privateKey')">
          <AppInput
            :id="id"
            v-model="roleEditor.profile.privateKey"
            name="role-private-key"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField v-slot="{ id }" :label="t('network.frp.profile.token')">
            <AppInput
              :id="id"
              v-model="roleEditor.profile.token"
              name="role-token"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
          <AppField
            v-slot="{ id }"
            :label="t('network.frp.profile.visitorSecret')"
          >
            <AppInput
              :id="id"
              v-model="roleEditor.profile.visitorSecret"
              name="role-visitor-secret"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
        </div>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id }"
            :label="t('network.frp.profile.serviceName')"
          >
            <AppInput
              :id="id"
              v-model="roleEditor.profile.serviceName"
              name="role-service-name"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
          <AppField
            v-slot="{ id }"
            :label="t('network.frp.profile.probeSHA256')"
          >
            <AppInput
              :id="id"
              v-model="roleEditor.profile.probeSHA256"
              name="role-probe"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
        </div>
        <AppAlert v-if="roleProblem" tone="error">{{ roleProblem }}</AppAlert>
        <div class="mt-1 flex justify-end gap-2">
          <AppButton :disabled="busy" @click="roleEditorOpen = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- one power action, said plainly before it runs -->
    <AppDialog
      :open="confirmBox !== null"
      :title="confirmBox?.title ?? ''"
      :close="t('common.cancel')"
      size="sm"
      :busy="busy"
      @update:open="!$event && (confirmBox = null)"
    >
      <p class="text-sm">{{ confirmBox?.body }}</p>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="confirmBox = null">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="runConfirmed">
          {{ t("common.apply") }}
        </AppButton>
      </div>
    </AppDialog>

    <!-- the server's own retirement preview for one named slot -->
    <AppDialog
      :open="namedRetireOpen"
      :title="t('network.frp.named.retireTitle')"
      :description="t('network.frp.named.retireBody')"
      :close="t('common.cancel')"
      :busy="busy"
      @update:open="!$event && (namedRetireOpen = false)"
    >
      <div
        v-if="namedRetire"
        class="grid grid-cols-[minmax(72px,auto)_minmax(0,1fr)] items-baseline gap-x-3 gap-y-2 text-sm"
      >
        <span class="text-muted">{{ t("network.frp.named.retireSlot") }}</span>
        <span class="font-medium"
          >{{ namedRetire.slot.toUpperCase() }} · {{ namedRetire.host }}</span
        >
        <span class="text-muted">{{ t("network.frp.named.retireKeep") }}</span>
        <span>{{ namedRetire.otherHost }}</span>
      </div>
      <AppAlert v-if="namedProblem" tone="error" class="mt-4">{{
        namedProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="namedRetireOpen = false">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="retireNamed">
          {{ t("network.frp.named.retire") }}
        </AppButton>
      </div>
    </AppDialog>

    <!-- the managed STCP's own preview -->
    <AppDialog
      :open="stcpConfirmOpen"
      :title="
        stcpConfirm
          ? t(`network.frp.stcp.confirmTitle.${stcpConfirm.action}`)
          : ''
      "
      :close="t('common.cancel')"
      :busy="busy"
      @update:open="!$event && (stcpConfirmOpen = false)"
    >
      <p class="text-sm">{{ stcpConfirm?.body }}</p>
      <AppAlert v-if="stcpProblem" tone="error" class="mt-4">{{
        stcpProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="stcpConfirmOpen = false">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton
          variant="primary"
          :loading="busy"
          @click="
            stcpPrepare && stcpConfirm?.action === 'enroll'
              ? confirmStcpPrepare()
              : confirmStcp()
          "
        >
          {{ t("common.apply") }}
        </AppButton>
      </div>
    </AppDialog>

    <!-- what one start or stop of an ordinary connector would do -->
    <AppDialog
      :open="ordinaryReviewOpen"
      :title="
        ordinaryReview
          ? t(`network.frp.ordinary.reviewTitle.${ordinaryReview.action}`, {
              id: ordinaryReview.id,
            })
          : ''
      "
      :close="t('common.cancel')"
      :busy="busy"
      @update:open="!$event && (ordinaryReviewOpen = false)"
    >
      <p class="text-sm">
        {{
          ordinaryReview
            ? t(`network.frp.ordinary.reviewBody.${ordinaryReview.action}`, {
                id: ordinaryReview.id,
              })
            : ""
        }}
      </p>
      <AppAlert v-if="ordinaryProblem" tone="error" class="mt-4">{{
        ordinaryProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="ordinaryReviewOpen = false">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="applyOrdinary">
          {{ t("common.apply") }}
        </AppButton>
      </div>
    </AppDialog>

    <!-- the registry's add/edit form -->
    <AppDialog
      v-model:open="configEditorOpen"
      :title="
        configEditor ? t(`network.frp.config.title.${configEditor.action}`) : ''
      "
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && (configEditorOpen = false)"
    >
      <form
        v-if="configEditor"
        class="grid gap-4"
        novalidate
        @submit.prevent="submitConfig"
      >
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('network.frp.config.id')"
          :hint="t('network.frp.config.idHint')"
          :error="
            configAttempted && !idPattern.test(configEditor.id)
              ? t('network.frp.problem.id')
              : undefined
          "
        >
          <AppInput
            :id="id"
            v-model="configEditor.id"
            name="config-id"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
            :disabled="configEditor.action === 'edit'"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('network.frp.config.label')">
          <AppInput
            :id="id"
            v-model="configEditor.label"
            name="config-label"
            autocomplete="off"
            :spellcheck="false"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('network.frp.config.grant')">
          <AppSelect
            :id="id"
            v-model="configEditor.grant"
            name="config-grant"
            :label="t('network.frp.config.grant')"
            fill
            :disabled="configEditor.action === 'edit'"
          >
            <option value="" disabled>
              {{ t("network.frp.config.grantChoose") }}
            </option>
            <option
              v-for="grant in configData?.grants ?? []"
              :key="grant.id"
              :value="grant.id"
            >
              {{ grant.id }} · 127.0.0.1:{{ grant.relayPort }} → 127.0.0.1:{{
                grant.targetPort
              }}
            </option>
          </AppSelect>
        </AppField>
        <AppAlert v-if="configProblem" tone="error">{{
          configProblem
        }}</AppAlert>
        <div class="mt-1 flex justify-end gap-2">
          <AppButton :disabled="busy" @click="configEditorOpen = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>
  </template>
</template>

<style scoped>
.count {
  margin-left: 8px;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--raised);
  font-size: 12px;
  font-weight: 500;
  color: var(--count);
}
</style>
