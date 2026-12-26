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
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { clockFor, formatMoment } from "../overview/model";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  cancelPasskey,
  enrollPasskey,
  executePasskey,
  fetchPasskeys,
  passkeyReceipt,
  passkeyLabelLimit,
  passkeyLimit,
  passkeyProblem,
  previewRemoval,
  type PasskeyDevice,
} from "./passkey/model";

const { t, locale } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const viewQuery = useQuery({
  queryKey: ["passkeys"],
  queryFn: fetchPasskeys,
  refetchInterval: 60_000,
  retry: false,
  enabled: writable,
});
const view = computed(() => viewQuery.data.value);
const devices = computed(() => view.value?.devices ?? []);
// The one reason the page cannot work: the instance does not sign in with
// passkeys, or this page was opened over plain HTTP on another machine.
const blocked = computed(() => {
  if (viewQuery.error.value) return t(passkeyProblem(viewQuery.error.value));
  if (view.value && !view.value.available)
    return t("system.passkey.error.unavailable");
  return "";
});
const atLimit = computed(() => devices.value.length >= passkeyLimit);

const clock = computed(() => clockFor(locale.value, new Date()));
// A passkey the server has not seen in use carries a zero time.
const lastUsed = (device: PasskeyDevice) =>
  /^0001-/.test(device.lastUsed)
    ? t("system.passkey.never")
    : formatMoment(device.lastUsed, clock.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["passkeys"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- adding and removing --------------------------------------------------------

type Review = {
  planId: string;
  kind: "add" | "remove";
  changes: { field: string; before: string; after: string }[];
};
const review = ref<Review | null>(null);
const reviewProblem = ref("");

const adding = ref<{
  label: string;
  password: string;
  waiting: boolean;
} | null>(null);
const addProblem = ref("");

function openAdd(): void {
  if (atLimit.value) return;
  adding.value = { label: "", password: "", waiting: false };
  addProblem.value = "";
}

async function submitAdd(): Promise<void> {
  const draft = adding.value;
  if (!draft || busy.value) return;
  const label = draft.label.trim();
  addProblem.value = "";
  if (!label || [...label].length > passkeyLabelLimit) {
    addProblem.value = t("system.passkey.error.label");
    return;
  }
  if (!draft.password) {
    addProblem.value = t("system.passkey.error.password");
    return;
  }
  busy.value = true;
  draft.waiting = true;
  try {
    const plan = await enrollPasskey(draft.password, label);
    review.value = {
      planId: plan.id,
      kind: "add",
      changes: [
        { field: "operation", before: "", after: "add" },
        { field: "label", before: "", after: plan.label || label },
        { field: "rpId", before: "", after: plan.rpId },
      ],
    };
    adding.value = null;
  } catch (error) {
    addProblem.value = t(passkeyProblem(error));
  } finally {
    busy.value = false;
    if (adding.value) adding.value.waiting = false;
  }
}

const removing = ref<{ device: PasskeyDevice; password: string } | null>(null);
const removeProblem = ref("");

function openRemove(device: PasskeyDevice): void {
  removing.value = { device, password: "" };
  removeProblem.value = "";
}

async function submitRemove(): Promise<void> {
  const draft = removing.value;
  if (!draft || busy.value) return;
  removeProblem.value = "";
  if (!draft.password) {
    removeProblem.value = t("system.passkey.error.password");
    return;
  }
  busy.value = true;
  try {
    const plan = await previewRemoval(draft.device.id, draft.password);
    review.value = {
      planId: plan.id,
      kind: "remove",
      changes: [
        { field: "operation", before: "", after: "remove" },
        {
          field: "label",
          before: plan.label || draft.device.label,
          after: "removed",
        },
        {
          field: "rpId",
          before: plan.rpId || draft.device.rpId,
          after: "removed",
        },
      ],
    };
    removing.value = null;
  } catch (error) {
    removeProblem.value = t(passkeyProblem(error));
  } finally {
    busy.value = false;
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const job = await executePasskey(current.planId);
    // An answer that went missing is read back by the job's own receipt.
    const settled =
      job.status === "unknown" ? await passkeyReceipt(job.id) : job;
    review.value = null;
    notice.value =
      settled.status === "succeeded"
        ? {
            tone: "notice",
            text: t(
              current.kind === "add"
                ? "system.passkey.result.added"
                : "system.passkey.result.removed",
            ),
          }
        : {
            tone: "error",
            text: t(passkeyProblem(new ApiError(400, settled.code))),
          };
    await refresh();
  } catch (error) {
    reviewProblem.value = t(passkeyProblem(error));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelPasskey(current.planId).catch(() => undefined);
}

const columns = computed<Column[]>(() => [
  { key: "label", label: t("system.passkey.column.label"), truncate: true },
  {
    key: "kept",
    label: t("system.passkey.column.kept"),
    width: "190px",
    phone: false,
  },
  { key: "created", label: t("system.passkey.column.created"), width: "150px" },
  {
    key: "lastUsed",
    label: t("system.passkey.column.lastUsed"),
    width: "150px",
    phone: false,
  },
  {
    key: "actions",
    label: t("system.passkey.column.actions"),
    width: "110px",
    phone: false,
  },
]);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("system.passkey.title") }}</template>
    <template #description>{{ t("system.passkey.description") }}</template>
    <template v-if="writable && !blocked && !atLimit" #actions>
      <AppButton variant="primary" @click="openAdd">
        {{ t("system.passkey.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>
  <AppAlert v-if="blocked" tone="error">{{ blocked }}</AppAlert>
  <p
    v-else-if="viewQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && view">
    <AppAlert v-if="atLimit" tone="notice" class="mb-4">
      {{ t("system.passkey.limit", { max: passkeyLimit }) }}
    </AppAlert>

    <AppCard :title="t('system.passkey.yours')">
      <template #badge>
        <span class="count tnum"
          >{{ devices.length }} / {{ passkeyLimit }}</span
        >
      </template>
      <p class="px-5 pt-4 text-[13px] text-muted">
        {{ t("system.passkey.explainer") }}
      </p>
      <AppTable
        v-if="devices.length"
        class="pt-2"
        :label="t('system.passkey.yours')"
        :columns="columns"
        :rows="devices"
        :row-key="(row: PasskeyDevice) => row.id"
        :titles="{ label: (row: PasskeyDevice) => row.label }"
      >
        <template #cell-label="{ row }">
          <span class="block max-w-full truncate text-[13px] font-medium">
            {{ row.label }}
          </span>
          <span class="block max-w-full truncate text-xs text-muted">
            {{ row.rpId }}
          </span>
        </template>
        <template #cell-kept="{ row }">
          <span class="text-[13px]">
            {{
              t(
                row.backupState
                  ? "system.passkey.synced"
                  : "system.passkey.onDevice",
              )
            }}
          </span>
        </template>
        <template #cell-created="{ row }">
          <span class="tnum text-[13px]">{{
            formatMoment(row.created, clock)
          }}</span>
        </template>
        <template #cell-lastUsed="{ row }">
          <span class="tnum text-[13px]">{{ lastUsed(row) }}</span>
        </template>
        <template #cell-actions="{ row }">
          <AppButton size="sm" :disabled="busy" @click="openRemove(row)">
            {{ t("system.passkey.remove") }}
          </AppButton>
        </template>
      </AppTable>
      <div v-else class="px-5 pb-5 pt-2">
        <AppEmptyState>{{ t("system.passkey.empty") }}</AppEmptyState>
        <div v-if="!atLimit" class="mt-2 flex justify-center">
          <AppButton variant="primary" @click="openAdd">
            {{ t("system.passkey.addFirst") }}
          </AppButton>
        </div>
      </div>
    </AppCard>

    <!-- adding: the name and the password, then the browser's own prompt -->
    <AppDialog
      v-if="adding"
      :open="adding !== null"
      :title="t('system.passkey.addTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && !busy && (adding = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitAdd">
        <AppField
          v-slot="{ id }"
          :label="t('system.passkey.field.label')"
          :hint="t('system.passkey.hint.label')"
        >
          <AppInput
            :id="id"
            v-model="adding.label"
            name="passkey-label"
            autocomplete="off"
            :maxlength="passkeyLabelLimit"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('system.passkey.field.password')"
          :hint="t('system.passkey.hint.password')"
        >
          <AppInput
            :id="id"
            v-model="adding.password"
            type="password"
            name="passkey-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppAlert v-if="adding.waiting" tone="notice">
          {{ t("system.passkey.waiting") }}
        </AppAlert>
        <AppAlert v-else-if="addProblem" tone="error">{{
          addProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="adding = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("system.passkey.continue")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- removing: the password again, because losing a passkey loses a way in -->
    <AppDialog
      v-if="removing"
      :open="removing !== null"
      :title="t('system.passkey.removeTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && !busy && (removing = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitRemove">
        <p class="text-sm">
          {{ t("system.passkey.removeBody", { name: removing.device.label }) }}
        </p>
        <!-- Removing a passkey ends the sessions it opened, this one included. -->
        <p class="text-[13px] text-muted">
          {{ t("system.passkey.removeNote") }}
        </p>
        <AppField v-slot="{ id }" :label="t('system.passkey.field.password')">
          <AppInput
            :id="id"
            v-model="removing.password"
            type="password"
            name="passkey-remove-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppAlert v-if="removeProblem" tone="error">{{
          removeProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="removing = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="danger" :loading="busy">{{
            t("system.passkey.continue")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <ChangeReviewDialog
      :open="review !== null"
      :title="t('system.passkey.reviewTitle')"
      :description="t('system.passkey.reviewBody')"
      :changes="review?.changes ?? []"
      :labels="{
        operation: t('system.passkey.field.operation'),
        label: t('system.passkey.field.label'),
        rpId: t('system.passkey.field.rpId'),
      }"
      :values="{
        add: t('system.passkey.operation.add'),
        remove: t('system.passkey.operation.remove'),
        removed: t('system.passkey.operation.removed'),
      }"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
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
