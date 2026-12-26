<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import AppTextarea from "../../components/ui/AppTextarea.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import {
  executeTLS,
  fetchDeviceGate,
  fetchTLSState,
  previewTLS,
  sendDeviceCommand,
  sendFileSource,
  sendManualCustody,
  stageTLSMaterial,
  tlsProblem,
  type DeviceGateView,
  type FrontendTLSListener,
} from "./tls/model";
import { useServices } from "../services/useServices";
import type { StoredSpec } from "../services/model";

const { t } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const stateQuery = useQuery({
  queryKey: ["frontend-tls"],
  queryFn: fetchTLSState,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const state = computed(() => stateQuery.data.value);
const stateError = computed(() => stateQuery.error.value);

const gateQuery = useQuery({
  queryKey: ["frontend-devices"],
  queryFn: fetchDeviceGate,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const gate = computed(() => gateQuery.data.value as DeviceGateView | undefined);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["frontend-tls"] });
  await queryClient.invalidateQueries({ queryKey: ["frontend-devices"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);

const columns = computed<Column[]>(() => [
  { key: "listen", label: t("sites.tls.column.listen"), truncate: true },
  {
    key: "certificate",
    label: t("sites.tls.column.certificate"),
    truncate: true,
    phone: false,
  },
  {
    key: "hosts",
    label: t("sites.tls.column.hosts"),
    truncate: true,
    phone: false,
  },
  { key: "state", label: t("sites.tls.column.state"), width: "130px" },
]);

const statusTone = (item: FrontendTLSListener) =>
  item.status === "listening" || item.status === "started"
    ? ("ok" as const)
    : item.status === "locked"
      ? ("bad" as const)
      : ("muted" as const);

// ---- the device gate ------------------------------------------------------------

const deviceBusy = ref(false);
const issueOpen = ref(false);
const issueLabel = ref("");
const issuePassword = ref("");
const issueProblem = ref("");
const pfx = ref<string | null>(null);

const activeDevices = computed(() =>
  (gate.value?.devices ?? []).filter((d) => !d.revoked),
);

function openIssue(): void {
  issueLabel.value = "";
  issuePassword.value = "";
  issueProblem.value = "";
  issueOpen.value = true;
}

async function submitIssue(): Promise<void> {
  if (!gate.value || deviceBusy.value) return;
  if (!issueLabel.value.trim()) {
    issueProblem.value = t("sites.tls.error.label");
    return;
  }
  if (issuePassword.value.length < 12 || issuePassword.value.length > 96) {
    issueProblem.value = t("sites.tls.error.password");
    return;
  }
  deviceBusy.value = true;
  issueProblem.value = "";
  try {
    const reply = await sendDeviceCommand({
      action: "issue",
      revision: gate.value.revision,
      confirm: true,
      label: issueLabel.value.trim(),
      password: issuePassword.value,
    });
    issueOpen.value = false;
    if (reply.pfx) pfx.value = reply.pfx;
    await queryClient.invalidateQueries({ queryKey: ["frontend-devices"] });
  } catch (e) {
    issueProblem.value = t(tlsProblem(e));
  } finally {
    deviceBusy.value = false;
  }
}

async function revokeDevice(id: string): Promise<void> {
  if (!gate.value || deviceBusy.value) return;
  deviceBusy.value = true;
  try {
    await sendDeviceCommand({
      action: "revoke",
      revision: gate.value.revision,
      confirm: true,
      id,
    });
    await queryClient.invalidateQueries({ queryKey: ["frontend-devices"] });
  } catch (e) {
    notice.value = { tone: "error", text: t(tlsProblem(e)) };
  } finally {
    deviceBusy.value = false;
  }
}

// protecting a site: pick the host/listen of one HTTPS service and the devices
const siteOpen = ref(false);
const siteForm = ref<{
  host: string;
  listen: string;
  deviceIds: string[];
} | null>(null);
const siteProblem = ref("");

const siteHosts = computed(() => {
  const hosts: { host: string; listen: string }[] = [];
  for (const item of state.value?.items ?? []) {
    for (const host of item.httpHosts)
      hosts.push({ host, listen: item.listen });
    if (!item.httpHosts.length && item.hosts.length)
      hosts.push({ host: item.hosts[0]!, listen: item.listen });
  }
  return hosts;
});

function openSite(): void {
  const first = siteHosts.value[0];
  siteForm.value = first
    ? { host: first.host, listen: first.listen, deviceIds: [] }
    : null;
  siteProblem.value = "";
  siteOpen.value = !!siteForm.value;
  if (!siteForm.value)
    notice.value = {
      tone: "error",
      text: t("sites.tls.error.noSite"),
    };
}

async function submitSite(): Promise<void> {
  const form = siteForm.value;
  if (!form || !gate.value || deviceBusy.value) return;
  if (!form.host || !form.listen || form.deviceIds.length === 0) {
    siteProblem.value = t("sites.tls.error.site");
    return;
  }
  deviceBusy.value = true;
  siteProblem.value = "";
  try {
    await sendDeviceCommand({
      action: "save-site",
      revision: gate.value.revision,
      confirm: true,
      host: form.host,
      listen: form.listen,
      deviceIds: form.deviceIds,
    });
    siteOpen.value = false;
    await queryClient.invalidateQueries({ queryKey: ["frontend-devices"] });
  } catch (e) {
    siteProblem.value = t(tlsProblem(e));
  } finally {
    deviceBusy.value = false;
  }
}

async function clearSite(site: {
  host: string;
  listen: string;
}): Promise<void> {
  if (!gate.value || deviceBusy.value) return;
  deviceBusy.value = true;
  try {
    await sendDeviceCommand({
      action: "clear-site",
      revision: gate.value.revision,
      confirm: true,
      host: site.host,
      listen: site.listen,
    });
    await queryClient.invalidateQueries({ queryKey: ["frontend-devices"] });
  } catch (e) {
    notice.value = { tone: "error", text: t(tlsProblem(e)) };
  } finally {
    deviceBusy.value = false;
  }
}

async function clearAll(): Promise<void> {
  if (!gate.value?.host || deviceBusy.value) return;
  deviceBusy.value = true;
  try {
    await sendDeviceCommand({
      action: "clear",
      revision: gate.value.revision,
      confirm: true,
      host: gate.value.host,
      listen: gate.value.listen ?? "",
    });
    await queryClient.invalidateQueries({ queryKey: ["frontend-devices"] });
  } catch (e) {
    notice.value = { tone: "error", text: t(tlsProblem(e)) };
  } finally {
    deviceBusy.value = false;
  }
}

function downloadPfx(): void {
  const raw = pfx.value;
  if (!raw) return;
  const url = URL.createObjectURL(
    new Blob([raw], { type: "application/x-pkcs12" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = "happy-device.pfx";
  a.click();
  URL.revokeObjectURL(url);
  pfx.value = null;
}

// ---- the per-listener custody -----------------------------------------------------

const custody = ref<{ listener: FrontendTLSListener; keyPEM: string } | null>(
  null,
);
const custodyProblem = ref("");

function openCustody(listener: FrontendTLSListener): void {
  custody.value = { listener, keyPEM: "" };
  custodyProblem.value = "";
}

async function submitCustody(): Promise<void> {
  const draft = custody.value;
  if (!draft || deviceBusy.value) return;
  if (!draft.keyPEM.trim()) {
    custodyProblem.value = t("sites.tls.error.key");
    return;
  }
  deviceBusy.value = true;
  custodyProblem.value = "";
  try {
    await sendManualCustody({
      action: "install",
      listen: draft.listener.listen,
      version: state.value?.version ?? 0,
      keyPEM: draft.keyPEM,
    });
    custody.value = null;
    await refresh();
  } catch (e) {
    custodyProblem.value = t(tlsProblem(e));
  } finally {
    deviceBusy.value = false;
  }
}

async function removeCustody(listener: FrontendTLSListener): Promise<void> {
  if (deviceBusy.value) return;
  deviceBusy.value = true;
  try {
    await sendManualCustody({
      action: "remove",
      listen: listener.listen,
      version: state.value?.version ?? 0,
    });
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(tlsProblem(e)) };
  } finally {
    deviceBusy.value = false;
  }
}

async function toggleFileAuto(listener: FrontendTLSListener): Promise<void> {
  if (deviceBusy.value || !listener.fileSource) return;
  deviceBusy.value = true;
  try {
    await sendFileSource({
      listen: listener.listen,
      host: listener.httpHosts[0] ?? listener.hosts[0] ?? "",
      source: listener.fileSource,
      action: listener.fileAutomatic ? "disable-auto" : "enable-auto",
      automatic: !listener.fileAutomatic,
      confirm: true,
      version: state.value?.version ?? 0,
    });
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(tlsProblem(e)) };
  } finally {
    deviceBusy.value = false;
  }
}

// ---- enabling HTTPS: from a plain HTTP service or an existing listener ----------

const enable = ref<{
  listener?: FrontendTLSListener;
  spec?: StoredSpec;
  certificate: string;
  keyPEM: string;
  materialId: string;
} | null>(null);
const enableProblem = ref("");

const certificateServices = computed(() =>
  (services.value?.services ?? [])
    .filter((spec) => spec.kind === "certificate" && spec.enabled === true)
    .map((spec) => String(spec.name)),
);

// Plain HTTP services whose listen carries no TLS listener yet.
const plainHTTP = computed(() =>
  (services.value?.services ?? []).filter(
    (spec) =>
      spec.kind === "http" &&
      spec.enabled === true &&
      typeof spec.listen === "string" &&
      !(state.value?.items ?? []).some((i) => i.listen === spec.listen),
  ),
);

const bareHost = (authority: string) =>
  authority.slice(
    0,
    authority.indexOf(":") > 0 ? authority.indexOf(":") : undefined,
  );

function openEnable(listener?: FrontendTLSListener, spec?: StoredSpec): void {
  enable.value = {
    listener,
    spec,
    certificate: listener?.certificate ?? "",
    keyPEM: "",
    materialId: "",
  };
  enableProblem.value = "";
}

async function stageEnableMaterial(): Promise<void> {
  const draft = enable.value;
  if (!draft || deviceBusy.value) return;
  enableProblem.value = "";
  try {
    const material = await stageTLSMaterial({
      certificate: draft.certificate,
      version: state.value?.version ?? 0,
      keyPEM: draft.keyPEM,
    });
    draft.materialId = material.id;
  } catch (e) {
    enableProblem.value = t(tlsProblem(e));
  }
}

async function submitEnable(): Promise<void> {
  const draft = enable.value;
  if (!draft || deviceBusy.value) return;
  deviceBusy.value = true;
  enableProblem.value = "";
  try {
    if (draft.listener) {
      // An existing listener toggles with its retained certificate/material.
      const plan = await previewTLS({
        listen: draft.listener.listen,
        certificate: draft.listener.certificate,
        enabled: !draft.listener.enabled,
        version: state.value?.version ?? 0,
      });
      await executeTLS(plan.id);
    } else if (draft.spec) {
      // A plain HTTP service becomes HTTPS: its host moves onto the listener.
      const host = bareHost(String(draft.spec.httpHost ?? ""));
      if (!host || !draft.certificate || !draft.materialId) {
        enableProblem.value = t("sites.tls.error.enable");
        deviceBusy.value = false;
        return;
      }
      const plan = await previewTLS({
        listen: String(draft.spec.listen ?? ""),
        certificate: draft.certificate,
        materialId: draft.materialId,
        httpHosts: [host],
        enabled: true,
        version: state.value?.version ?? 0,
      });
      await executeTLS(plan.id);
    }
    enable.value = null;
    notice.value = { tone: "notice", text: t("sites.tls.result.applied") };
    await refresh();
  } catch (e) {
    enableProblem.value = t(tlsProblem(e));
  } finally {
    deviceBusy.value = false;
  }
}

function dismissEnable(): void {
  enable.value = null;
  enableProblem.value = "";
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("sites.tls.title") }}</template>
    <template #description>{{ t("sites.tls.description") }}</template>
  </PageHeader>

  <AppAlert v-if="stateError && writable" tone="error">
    {{ t(tlsProblem(stateError)) }}
  </AppAlert>
  <p
    v-else-if="stateQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && state">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('sites.tls.listeners')">
      <template v-if="state.items.length" #badge>
        <span class="count">{{ state.items.length }}</span>
      </template>
      <AppTable
        v-if="state.items.length"
        :label="t('sites.tls.listeners')"
        :columns="columns"
        :rows="state.items"
        :row-key="(row: FrontendTLSListener) => row.listen"
        :titles="{ listen: (row: FrontendTLSListener) => row.listen }"
        :sortable="['listen']"
      >
        <template #cell-listen="{ row }">
          <span class="block max-w-full truncate font-mono text-[13px]">
            {{ row.listen }}
          </span>
        </template>
        <template #cell-certificate="{ row }">
          <span class="block max-w-full truncate text-[13px]">
            {{ row.certificate || "—" }}
          </span>
          <span
            v-if="row.fingerprint"
            class="block font-mono text-xs text-muted"
            >{{ row.fingerprint.slice(0, 16) }}</span
          >
        </template>
        <template #cell-hosts="{ row }">
          <span class="block max-w-full truncate text-[13px]">
            {{ row.httpHosts.join("、") || row.hosts.join("、") || "—" }}
          </span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="statusTone(row)">
            {{ t(`sites.tls.status.${row.status}`, row.status) }}
          </AppStatus>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("sites.tls.empty") }}</AppEmptyState>
      <p
        v-if="state.pairRenewal"
        class="border-t border-hair px-5 py-3 text-xs text-muted"
      >
        {{ t("sites.tls.pairRenewal") }}:
        {{
          state.pairRenewal.enabled
            ? state.pairRenewal.phase
            : t("sites.tls.pairOff")
        }}
      </p>
    </AppCard>

    <AppCard :title="t('sites.tls.devices.title')">
      <template #actions>
        <AppButton
          variant="primary"
          :loading="deviceBusy"
          :disabled="!gate"
          @click="openIssue"
        >
          {{ t("sites.tls.devices.issue") }}
        </AppButton>
      </template>
      <template v-if="activeDevices.length" #badge>
        <span class="count">{{ activeDevices.length }}</span>
      </template>

      <div
        v-if="gate?.ca"
        class="border-b border-hair px-5 py-3 font-mono text-xs text-muted"
      >
        {{ t("sites.tls.devices.ca") }}: {{ gate.ca.fingerprint.slice(0, 24) }}
      </div>

      <AppTable
        v-if="gate?.devices.length"
        class="pt-2"
        :label="t('sites.tls.devices.title')"
        :columns="[
          { key: 'label', label: t('sites.tls.devices.label'), truncate: true },
          {
            key: 'expires',
            label: t('sites.tls.devices.expires'),
            width: '150px',
            phone: false,
          },
          {
            key: 'actions',
            label: t('sites.tls.column.actions'),
            width: '110px',
          },
        ]"
        :rows="gate.devices"
        :row-key="(row: (typeof gate.devices)[number]) => row.id"
        :titles="{ label: (row: (typeof gate.devices)[number]) => row.label }"
        :sortable="['label']"
      >
        <template #cell-label="{ row }">
          <span
            class="block max-w-full truncate"
            :class="row.revoked ? 'text-muted line-through' : 'font-medium'"
            >{{ row.label }}</span
          >
        </template>
        <template #cell-expires="{ row }">
          <span class="tnum text-[13px]">{{ row.expires.slice(0, 10) }}</span>
        </template>
        <template #cell-actions="{ row }">
          <span class="flex flex-wrap justify-end gap-x-1 gap-y-1 py-1">
            <button
              v-if="!row.revoked"
              type="button"
              class="linkbtn"
              :disabled="deviceBusy"
              @click="revokeDevice(row.id)"
            >
              {{ t("sites.tls.devices.revoke") }}
            </button>
          </span>
        </template>
      </AppTable>
      <AppEmptyState v-else-if="gate">{{
        t("sites.tls.devices.empty")
      }}</AppEmptyState>

      <div class="border-t border-hair px-5 py-4">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <span class="text-[13px] font-medium">
            {{ t("sites.tls.sites.title") }}
          </span>
          <AppButton :loading="deviceBusy" :disabled="!gate" @click="openSite">
            {{ t("sites.tls.sites.protect") }}
          </AppButton>
        </div>
        <ul v-if="gate?.sites?.length" class="mt-3 grid">
          <li
            v-for="site in gate.sites"
            :key="site.host + site.listen"
            class="flex flex-wrap items-center gap-2 border-b border-hair px-1 py-2 text-[13px] last:border-b-0"
          >
            <span class="font-mono">{{ site.host }}</span>
            <span class="font-mono text-muted">{{ site.listen }}</span>
            <span class="text-muted">
              {{ t("sites.tls.sites.count", { count: site.deviceIds.length }) }}
            </span>
            <span class="flex-1" />
            <button
              type="button"
              class="linkbtn"
              :disabled="deviceBusy"
              @click="clearSite(site)"
            >
              {{ t("sites.tls.sites.clear") }}
            </button>
          </li>
        </ul>
        <p v-else class="mt-2 text-[13px] text-muted">
          {{ t("sites.tls.sites.empty") }}
        </p>
        <div
          v-if="gate?.host"
          class="mt-2 flex items-center justify-between gap-3"
        >
          <span class="text-[13px] text-muted">
            {{ t("sites.tls.sites.legacy", { host: gate.host }) }}
          </span>
          <button
            type="button"
            class="linkbtn"
            :disabled="deviceBusy"
            @click="clearAll"
          >
            {{ t("sites.tls.sites.clearLegacy") }}
          </button>
        </div>
      </div>
    </AppCard>

    <!-- plain HTTP services that can gain HTTPS -->
    <AppCard v-if="plainHTTP.length" :title="t('sites.tls.upgrade.title')">
      <ul class="grid">
        <li
          v-for="spec in plainHTTP"
          :key="String(spec.name)"
          class="flex flex-wrap items-center gap-2 border-b border-hair px-5 py-3 text-[13px] last:border-b-0"
        >
          <span class="font-medium">{{ String(spec.name) }}</span>
          <span class="font-mono text-muted">{{
            String(spec.listen ?? "")
          }}</span>
          <span class="font-mono text-muted">{{
            String(spec.httpHost ?? "")
          }}</span>
          <span class="flex-1" />
          <AppButton
            :disabled="deviceBusy"
            @click="openEnable(undefined, spec)"
          >
            {{ t("sites.tls.upgrade.action") }}
          </AppButton>
        </li>
      </ul>
    </AppCard>

    <!-- per-listener custody and enablement -->
    <AppCard :title="t('sites.tls.custody.title')">
      <ul v-if="state.items.length" class="grid">
        <li
          v-for="item in state.items"
          :key="item.listen"
          class="flex flex-wrap items-center gap-2 border-b border-hair px-5 py-3 text-[13px] last:border-b-0"
        >
          <span class="font-mono">{{ item.listen }}</span>
          <span v-if="item.manualRetained" class="text-muted">
            {{ t("sites.tls.custody.manualRetained") }}
          </span>
          <span v-if="item.fileSource" class="text-muted">
            {{ t("sites.tls.custody.fileSource") }}:
            {{ item.fileSource }}
            <button
              type="button"
              class="linkbtn"
              :disabled="deviceBusy"
              @click="toggleFileAuto(item)"
            >
              {{
                item.fileAutomatic
                  ? t("sites.tls.custody.autoOff")
                  : t("sites.tls.custody.autoOn")
              }}
            </button>
          </span>
          <span class="flex-1" />
          <button
            v-if="item.manualEligible || item.manualRetained"
            type="button"
            class="linkbtn"
            :disabled="deviceBusy"
            @click="
              item.manualRetained ? removeCustody(item) : openCustody(item)
            "
          >
            {{
              item.manualRetained
                ? t("sites.tls.custody.remove")
                : t("sites.tls.custody.install")
            }}
          </button>
          <button
            type="button"
            class="linkbtn"
            :disabled="deviceBusy"
            @click="openEnable(item)"
          >
            {{
              item.enabled
                ? t("sites.tls.custody.stop")
                : t("sites.tls.custody.start")
            }}
          </button>
        </li>
      </ul>
      <AppEmptyState v-else>{{ t("sites.tls.empty") }}</AppEmptyState>
    </AppCard>

    <!-- the device issue dialog -->
    <AppDialog
      v-if="issueOpen"
      :open="issueOpen"
      :title="t('sites.tls.devices.issueTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="deviceBusy"
      @update:open="!$event && (issueOpen = false)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitIssue">
        <AppField v-slot="{ id }" :label="t('sites.tls.devices.label')">
          <AppInput
            :id="id"
            v-model="issueLabel"
            name="device-label"
            autocomplete="off"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('sites.tls.devices.password')"
          :hint="t('sites.tls.devices.passwordHint')"
        >
          <AppInput
            :id="id"
            v-model="issuePassword"
            name="device-pass"
            type="password"
            autocomplete="new-password"
          />
        </AppField>
        <AppAlert v-if="issueProblem" tone="error">{{ issueProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="deviceBusy" @click="issueOpen = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="deviceBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the one-time device bundle -->
    <AppDialog
      v-if="pfx"
      :open="pfx !== null"
      :title="t('sites.tls.devices.pfxTitle')"
      :close="t('common.close')"
      size="md"
      @update:open="!$event && (pfx = null)"
    >
      <div class="grid gap-4">
        <p class="text-[13px] text-muted">
          {{ t("sites.tls.devices.pfxBody") }}
        </p>
        <div class="flex justify-end gap-2">
          <AppButton variant="primary" @click="downloadPfx">
            {{ t("sites.tls.devices.pfxDownload") }}
          </AppButton>
        </div>
      </div>
    </AppDialog>

    <!-- protecting a site -->
    <AppDialog
      v-if="siteForm"
      :open="siteOpen"
      :title="t('sites.tls.sites.protectTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="deviceBusy"
      @update:open="!$event && (siteOpen = false)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitSite">
        <AppField v-slot="{ id }" :label="t('sites.tls.sites.host')">
          <AppInput
            :id="id"
            v-model="siteForm.host"
            name="site-host"
            autocomplete="off"
            ::spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('sites.tls.sites.listen')">
          <AppInput
            :id="id"
            v-model="siteForm.listen"
            name="site-listen"
            autocomplete="off"
            ::spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField
          :label="t('sites.tls.sites.devices')"
          :hint="t('sites.tls.sites.devicesHint')"
        >
          <div
            class="grid max-h-40 gap-1 overflow-y-auto rounded-control border border-line p-3"
          >
            <label
              v-for="device in activeDevices"
              :key="device.id"
              class="flex items-center gap-2 text-[13px]"
            >
              <input
                type="checkbox"
                class="h-4 w-4 accent-accent"
                :checked="siteForm.deviceIds.includes(device.id)"
                @change="
                  ($event.target as HTMLInputElement).checked
                    ? siteForm.deviceIds.push(device.id)
                    : (siteForm.deviceIds = siteForm.deviceIds.filter(
                        (x) => x !== device.id,
                      ))
                "
              />
              <span>{{ device.label }}</span>
            </label>
          </div>
        </AppField>
        <AppAlert v-if="siteProblem" tone="error">{{ siteProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="deviceBusy" @click="siteOpen = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="deviceBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the hand-held key -->
    <AppDialog
      v-if="custody"
      :open="custody !== null"
      :title="t('sites.tls.custody.installTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="deviceBusy"
      @update:open="!$event && (custody = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitCustody">
        <AppField
          v-slot="{ id }"
          :label="t('sites.tls.custody.keyPEM')"
          :hint="t('sites.tls.custody.keyHint')"
        >
          <AppTextarea
            :id="id"
            v-model="custody.keyPEM"
            name="custody-key"
            :rows="6"
            ::spellcheck="false"
            autocomplete="off"
            class="font-mono"
          />
        </AppField>
        <AppAlert v-if="custodyProblem" tone="error">{{
          custodyProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="deviceBusy" @click="custody = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="deviceBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- enabling or stopping a listener -->
    <AppDialog
      v-if="enable"
      :open="enable !== null"
      :title="
        enable.spec
          ? t('sites.tls.upgrade.title')
          : enable.listener?.enabled
            ? t('sites.tls.custody.stopTitle')
            : t('sites.tls.custody.startTitle')
      "
      :close="t('common.cancel')"
      size="md"
      :busy="deviceBusy"
      @update:open="!$event && dismissEnable()"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitEnable">
        <template v-if="enable.spec">
          <AppField
            v-slot="{ id }"
            :label="t('sites.tls.field.certificate')"
            :hint="t('sites.tls.hint.certificate')"
          >
            <AppSelect
              :id="id"
              v-model="enable.certificate"
              name="tls-cert"
              :label="t('sites.tls.field.certificate')"
              fill
            >
              <option value="">—</option>
              <option
                v-for="name in certificateServices"
                :key="name"
                :value="name"
              >
                {{ name }}
              </option>
            </AppSelect>
          </AppField>
          <AppField
            v-if="enable.certificate && !enable.materialId"
            v-slot="{ id }"
            :label="t('sites.tls.custody.keyPEM')"
          >
            <AppTextarea
              :id="id"
              v-model="enable.keyPEM"
              name="tls-key"
              :rows="5"
              ::spellcheck="false"
              autocomplete="off"
              class="font-mono"
            />
          </AppField>
          <div
            v-if="enable.certificate"
            class="flex items-center justify-end gap-3"
          >
            <AppButton
              type="button"
              :disabled="deviceBusy || !enable.keyPEM || !!enable.materialId"
              :loading="deviceBusy"
              @click="stageEnableMaterial"
            >
              {{
                enable.materialId
                  ? t("files.ftp.result.staged")
                  : t("sites.tls.stageKey")
              }}
            </AppButton>
          </div>
        </template>
        <p v-else class="text-sm">{{ t("sites.tls.custody.enableBody") }}</p>
        <AppAlert v-if="enableProblem" tone="error">{{
          enableProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="deviceBusy" @click="dismissEnable">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton
            type="submit"
            variant="primary"
            :loading="deviceBusy"
            :disabled="!!enable.spec && !enable.materialId"
          >
            {{ t("common.apply") }}
          </AppButton>
        </div>
      </form>
    </AppDialog>
  </template>
  <p v-else-if="writable" class="text-[13px] text-muted">
    {{ t("common.loading") }}
  </p>
  <p v-else class="text-[13px] text-muted">{{ t("sites.tls.readonly") }}</p>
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
.linkbtn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  margin: -4px -6px;
  padding: 4px 6px;
  border-radius: 6px;
  color: var(--muted);
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}
.linkbtn:hover {
  background: var(--raised);
  color: var(--ink);
}
</style>
