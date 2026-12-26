<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable from "../../components/ui/AppTable.vue";
import WolConfigSection from "./wol/WolConfigSection.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  acknowledgeUnknown,
  fetchInterfaces,
  sendExecute,
  sendPreview,
  sendResult,
  wolProblem,
  type WOLInterfaces,
} from "./wol/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const interfacesQuery = useQuery({
  queryKey: ["wol-interfaces"],
  queryFn: fetchInterfaces,
  refetchInterval: 60_000,
  retry: false,
  enabled: writable,
});
const interfaces = computed(
  () => interfacesQuery.data.value as WOLInterfaces | undefined,
);
const interfacesError = computed(() => interfacesQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["wol-interfaces"] });
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const savedWolServices = computed(() =>
  (services.value?.services ?? [])
    .filter((spec) => spec.kind === "wol")
    .map((spec) => ({
      name: String(spec.name),
      mac:
        typeof (spec.wol as Record<string, unknown>)?.mac === "string"
          ? String((spec.wol as Record<string, unknown>).mac)
          : "",
      enabled: spec.enabled === true,
      spec,
    })),
);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const name = ref("");
const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;

const review = ref<{
  planId: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  name: t("devices.wol.change.name"),
}));
const reviewValues = computed<Record<string, string>>(() => ({}));

async function sendWake(): Promise<void> {
  if (busy.value) return;
  notice.value = null;
  if (!namePattern.test(name.value)) {
    notice.value = { tone: "error", text: t("devices.wol.error.name_invalid") };
    return;
  }
  busy.value = true;
  try {
    const plan = await sendPreview({ name: name.value });
    review.value = {
      planId: plan.id,
      changes: [{ field: "name", before: "", after: name.value }],
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(wolProblem(e)) };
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
    const answer = (await sendExecute(current.planId)) as { id?: string };
    review.value = null;
    const jobId = answer?.id ?? "";
    if (jobId) {
      const result = await sendResult(jobId);
      if (result.unknownReview) {
        await acknowledgeUnknown(result.unknownReview.id);
        notice.value = {
          tone: "notice",
          text: t("devices.wol.result.unknownAcked"),
        };
      } else {
        notice.value = {
          tone: "notice",
          text: t("devices.wol.result.applied"),
        };
      }
    }
    await refresh();
  } catch (e) {
    reviewProblem.value = t(wolProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  review.value = null;
  reviewProblem.value = "";
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("devices.wol.title") }}</template>
    <template #description>{{ t("devices.wol.description") }}</template>
  </PageHeader>

  <AppAlert v-if="interfacesError && writable" tone="error">
    {{ t(wolProblem(interfacesError)) }}
  </AppAlert>
  <p
    v-else-if="interfacesQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && interfaces">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppAlert v-if="!interfaces.available" tone="notice">
      {{ t(`devices.wol.reason.${interfaces.reason}`, interfaces.reason) }}
    </AppAlert>

    <template v-else>
      <AppCard :title="t('devices.wol.interfaces.title')">
        <AppTable
          :label="t('devices.wol.interfaces.title')"
          :columns="[
            {
              key: 'name',
              label: t('devices.wol.column.name'),
              truncate: true,
            },
            {
              key: 'address',
              label: t('devices.wol.column.address'),
              width: '200px',
              phone: false,
            },
            {
              key: 'caps',
              label: t('devices.wol.column.caps'),
              width: '180px',
            },
          ]"
          :rows="interfaces.interfaces"
          :row-key="(row: (typeof interfaces.interfaces)[number]) => row.index"
          :titles="{
            name: (row: (typeof interfaces.interfaces)[number]) => row.name,
          }"
        >
          <template #cell-name="{ row }">
            <span class="font-mono text-[13px] font-medium">{{
              row.name
            }}</span>
          </template>
          <template #cell-address="{ row }">
            <span class="font-mono text-xs"
              >{{ row.sourceIPv4 }} / {{ row.subnetCIDR }}</span
            >
          </template>
          <template #cell-caps="{ row }">
            <AppStatus
              :tone="row.canUnicast || row.canBroadcast ? 'ok' : 'muted'"
            >
              {{
                row.canUnicast
                  ? t("devices.wol.caps.unicast")
                  : row.canBroadcast
                    ? t("devices.wol.caps.broadcast")
                    : "—"
              }}
            </AppStatus>
          </template>
        </AppTable>
      </AppCard>

      <AppCard :title="t('devices.wol.send.title')">
        <form
          class="grid gap-4 px-5 py-4"
          novalidate
          @submit.prevent="sendWake"
        >
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('devices.wol.send.target')"
            :hint="t('devices.wol.send.targetHint')"
          >
            <AppInput
              :id="id"
              v-model="name"
              name="wol-name"
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <div class="flex justify-end">
            <AppButton type="submit" variant="primary" :loading="busy">
              {{ t("devices.wol.send.go") }}
            </AppButton>
          </div>
        </form>
      </AppCard>

      <WolConfigSection
        :interfaces="interfaces"
        :writable="writable"
        :existing="savedWolServices"
        @changed="refresh"
      />

      <ChangeReviewDialog
        :open="review !== null"
        :title="t('devices.wol.review.title')"
        :description="t('devices.wol.review.body')"
        :changes="review?.changes ?? []"
        :labels="reviewLabels"
        :values="reviewValues"
        :busy="busy"
        :problem="reviewProblem"
        @update:open="!$event && dismissReview()"
        @apply="applyReview"
      />
    </template>
  </template>
  <p v-else class="text-[13px] text-muted">{{ t("devices.wol.readonly") }}</p>
</template>
