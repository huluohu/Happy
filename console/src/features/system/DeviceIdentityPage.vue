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
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { clockFor, formatMoment } from "../overview/model";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  cancelDevice,
  deviceProblem,
  executeDevice,
  fetchDeviceMode,
  fetchDevices,
  grantExpiry,
  grantHours,
  normalizeCode,
  previewApproval,
  previewRevocation,
  receiptDevice,
  type DeviceGrant,
} from "./deviceidentity/model";

const { t, locale } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const modeQuery = useQuery({
  queryKey: ["device-mode"],
  queryFn: fetchDeviceMode,
  retry: false,
  enabled: writable,
});

/** Every device, page after page; a list longer than one page is rare. */
async function everyDevice() {
  let page = await fetchDevices();
  const devices = [...page.devices];
  for (let follow = 0; page.nextOffset !== undefined && follow < 20; follow++) {
    page = await fetchDevices(page);
    devices.push(...page.devices);
  }
  return devices;
}

const devicesQuery = useQuery({
  queryKey: ["devices"],
  queryFn: everyDevice,
  retry: false,
  refetchInterval: 60_000,
  enabled: writable,
});
const devices = computed(() => devicesQuery.data.value ?? []);

// The one reason the page cannot work: this instance does not authorize devices.
const blocked = computed(() => {
  if (devicesQuery.error.value)
    return t(deviceProblem(devicesQuery.error.value));
  if (modeQuery.data.value === false)
    return t("system.deviceIdentity.error.unavailable");
  return "";
});

const clock = computed(() => clockFor(locale.value, new Date()));
const moment = (iso: string) => (iso ? formatMoment(iso, clock.value) : "");

const roleOf = (device: { role: string }) =>
  t(device.role === "owner" ? "common.role.owner" : "common.role.viewer");
const accessOf = (device: { scoped: boolean; serviceNames: string[] }) =>
  device.scoped
    ? t("system.deviceIdentity.someServices", { n: device.serviceNames.length })
    : t("system.deviceIdentity.allServices");
const stateOf = (device: DeviceGrant) =>
  device.revoked ? "revoked" : device.active ? "active" : "expired";
const stateText = (state: string) => t(`system.deviceIdentity.state.${state}`);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["devices"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- the review every change goes through ---------------------------------------

const review = ref<{
  planId: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const job = await executeDevice(current.planId);
    // An answer that went missing is read back by the plan's own receipt.
    const settled =
      job.status === "unknown" ? await receiptDevice(current.planId) : job;
    review.value = null;
    notice.value =
      settled.status === "succeeded"
        ? { tone: "notice", text: t("system.deviceIdentity.result.applied") }
        : {
            tone: "error",
            text: t(deviceProblem(new ApiError(400, settled.code))),
          };
    await refresh();
  } catch (error) {
    reviewProblem.value = t(deviceProblem(error));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelDevice(current.planId).catch(() => undefined);
}

// ---- authorizing a device by the code it shows -----------------------------------

const authorizing = ref<{ code: string; hours: string } | null>(null);
const authorizeProblem = ref("");

function openAuthorize(): void {
  authorizing.value = { code: "", hours: String(grantHours[1]) };
  authorizeProblem.value = "";
}

async function submitAuthorize(): Promise<void> {
  const draft = authorizing.value;
  if (!draft || busy.value) return;
  authorizeProblem.value = "";
  const code = normalizeCode(draft.code);
  if (!code) {
    authorizeProblem.value = t("system.deviceIdentity.error.code");
    return;
  }
  busy.value = true;
  try {
    const hours = Number(draft.hours);
    const plan = await previewApproval(
      code,
      grantExpiry(
        (grantHours as readonly number[]).includes(hours)
          ? hours
          : grantHours[0],
      ),
    );
    review.value = {
      planId: plan.id,
      changes: [
        { field: "operation", before: "", after: "authorize" },
        { field: "label", before: "", after: plan.label },
        { field: "role", before: "", after: roleOf(plan) },
        { field: "access", before: "", after: accessOf(plan) },
        { field: "expires", before: "", after: moment(plan.grantExpires) },
      ],
    };
    authorizing.value = null;
  } catch (error) {
    authorizeProblem.value = t(deviceProblem(error));
  } finally {
    busy.value = false;
  }
}

// ---- taking it back -------------------------------------------------------------

const revoking = ref<DeviceGrant | null>(null);
const revokeProblem = ref("");

async function submitRevoke(): Promise<void> {
  const device = revoking.value;
  if (!device || busy.value) return;
  revokeProblem.value = "";
  busy.value = true;
  try {
    const plan = await previewRevocation(device.id);
    review.value = {
      planId: plan.id,
      changes: [
        { field: "operation", before: "", after: "revoke" },
        { field: "label", before: plan.label, after: "revoked" },
        { field: "role", before: roleOf(plan), after: "revoked" },
        {
          field: "expires",
          before: moment(plan.grantExpires),
          after: "revoked",
        },
      ],
    };
    revoking.value = null;
  } catch (error) {
    revokeProblem.value = t(deviceProblem(error));
  } finally {
    busy.value = false;
  }
}

function openRevoke(device: DeviceGrant): void {
  revoking.value = device;
  revokeProblem.value = "";
}
const columns = computed<Column[]>(() => [
  {
    key: "label",
    label: t("system.deviceIdentity.column.label"),
    truncate: true,
  },
  {
    key: "access",
    label: t("system.deviceIdentity.column.access"),
    phone: false,
  },
  {
    key: "created",
    label: t("system.deviceIdentity.column.created"),
    width: "150px",
    phone: false,
  },
  {
    key: "expires",
    label: t("system.deviceIdentity.column.expires"),
    width: "150px",
  },
  {
    key: "state",
    label: t("system.deviceIdentity.column.state"),
    width: "130px",
  },
  {
    key: "actions",
    label: t("system.deviceIdentity.column.actions"),
    width: "120px",
    phone: false,
  },
]);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("system.deviceIdentity.title") }}</template>
    <template #description>{{
      t("system.deviceIdentity.description")
    }}</template>
    <template v-if="writable && !blocked" #actions>
      <AppButton variant="primary" @click="openAuthorize">
        {{ t("system.deviceIdentity.authorize") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>
  <AppAlert v-if="blocked" tone="error">{{ blocked }}</AppAlert>
  <p
    v-else-if="devicesQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <AppCard v-else-if="writable" :title="t('system.deviceIdentity.devices')">
    <template #badge>
      <span class="count tnum">{{ devices.length }}</span>
    </template>
    <p class="px-5 pt-4 text-[13px] text-muted">
      {{ t("system.deviceIdentity.explainer") }}
    </p>
    <AppTable
      v-if="devices.length"
      class="pt-2"
      :label="t('system.deviceIdentity.devices')"
      :columns="columns"
      :rows="devices"
      :row-key="(row: DeviceGrant) => row.id"
      :titles="{ label: (row: DeviceGrant) => row.label }"
    >
      <template #cell-label="{ row }">
        <span class="block max-w-full truncate text-[13px] font-medium">
          {{ row.label }}
        </span>
        <span class="block max-w-full truncate text-xs text-muted">
          {{ roleOf(row) }}
        </span>
      </template>
      <template #cell-access="{ row }">
        <span class="text-[13px]">{{ accessOf(row) }}</span>
      </template>
      <template #cell-created="{ row }">
        <span class="tnum text-[13px]">{{ moment(row.created) }}</span>
      </template>
      <template #cell-expires="{ row }">
        <span class="tnum text-[13px]">{{ moment(row.expires) }}</span>
      </template>
      <template #cell-state="{ row }">
        <AppStatus
          :tone="
            stateOf(row) === 'active'
              ? 'ok'
              : stateOf(row) === 'revoked'
                ? 'bad'
                : 'muted'
          "
        >
          {{ stateText(stateOf(row)) }}
        </AppStatus>
      </template>
      <template #cell-actions="{ row }">
        <AppButton
          v-if="row.active"
          size="sm"
          :disabled="busy"
          @click="openRevoke(row)"
        >
          {{ t("system.deviceIdentity.revoke") }}
        </AppButton>
      </template>
    </AppTable>
    <AppEmptyState v-else>{{ t("system.deviceIdentity.empty") }}</AppEmptyState>
  </AppCard>

  <!-- authorizing: the code the device shows, and how long it may act -->
  <AppDialog
    v-if="authorizing"
    :open="authorizing !== null"
    :title="t('system.deviceIdentity.authorizeTitle')"
    :close="t('common.cancel')"
    size="md"
    :busy="busy"
    @update:open="!$event && !busy && (authorizing = null)"
  >
    <form class="grid gap-4" novalidate @submit.prevent="submitAuthorize">
      <p class="text-sm">{{ t("system.deviceIdentity.authorizeBody") }}</p>
      <AppField
        v-slot="{ id }"
        :label="t('system.deviceIdentity.field.code')"
        :hint="t('system.deviceIdentity.hint.code')"
      >
        <AppInput
          :id="id"
          v-model="authorizing.code"
          name="device-code"
          autocomplete="off"
          autocapitalize="characters"
          :spellcheck="false"
          class="font-mono text-base tracking-widest"
        />
      </AppField>
      <AppField
        v-slot="{ id }"
        :label="t('system.deviceIdentity.field.duration')"
      >
        <AppSelect
          :id="id"
          v-model="authorizing.hours"
          name="device-hours"
          :label="t('system.deviceIdentity.field.duration')"
          fill
        >
          <option
            v-for="hours in grantHours"
            :key="hours"
            :value="String(hours)"
          >
            {{
              hours === 1
                ? t("system.deviceIdentity.hour")
                : t("system.deviceIdentity.hours", { n: hours })
            }}
          </option>
        </AppSelect>
      </AppField>
      <AppAlert v-if="authorizeProblem" tone="error">{{
        authorizeProblem
      }}</AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="busy" @click="authorizing = null">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton type="submit" variant="primary" :loading="busy">{{
          t("system.deviceIdentity.continue")
        }}</AppButton>
      </div>
    </form>
  </AppDialog>

  <!-- revoking -->
  <AppDialog
    v-if="revoking"
    :open="revoking !== null"
    :title="t('system.deviceIdentity.revokeTitle')"
    :close="t('common.cancel')"
    size="md"
    :busy="busy"
    @update:open="!$event && !busy && (revoking = null)"
  >
    <form class="grid gap-4" novalidate @submit.prevent="submitRevoke">
      <p class="text-sm">
        {{ t("system.deviceIdentity.revokeBody", { name: revoking.label }) }}
      </p>
      <AppAlert v-if="revokeProblem" tone="error">{{ revokeProblem }}</AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="busy" @click="revoking = null">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton type="submit" variant="danger" :loading="busy">{{
          t("system.deviceIdentity.continue")
        }}</AppButton>
      </div>
    </form>
  </AppDialog>

  <ChangeReviewDialog
    :open="review !== null"
    :title="t('system.deviceIdentity.reviewTitle')"
    :description="t('system.deviceIdentity.reviewBody')"
    :changes="review?.changes ?? []"
    :labels="{
      operation: t('system.deviceIdentity.field.operation'),
      label: t('system.deviceIdentity.column.label'),
      role: t('system.deviceIdentity.field.role'),
      access: t('system.deviceIdentity.column.access'),
      expires: t('system.deviceIdentity.column.expires'),
    }"
    :values="{
      authorize: t('system.deviceIdentity.operation.authorize'),
      revoke: t('system.deviceIdentity.operation.revoke'),
      revoked: t('system.deviceIdentity.state.revoked'),
    }"
    :busy="busy"
    :problem="reviewProblem"
    @update:open="!$event && dismissReview()"
    @apply="applyReview"
  />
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
