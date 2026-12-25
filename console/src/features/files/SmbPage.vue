<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { useServices } from "../services/useServices";
import {
  fetchSMBSetup,
  fetchSMBStatus,
  retireExecute,
  retirePreview,
  retireReceipt,
  setupConfirm,
  setupConfirmWorkspace,
  setupMigrateDedicated,
  setupReview,
  setupRevokeWorkspace,
  smbProblem,
  type SMBSetup,
  type SMBStatus,
} from "./smb/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const statusQuery = useQuery({
  queryKey: ["smb-status"],
  queryFn: fetchSMBStatus,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const setupQuery = useQuery({
  queryKey: ["smb-setup"],
  queryFn: fetchSMBSetup,
  retry: false,
  enabled: writable,
});
const status = computed(() => statusQuery.data.value as SMBStatus | undefined);
const statusError = computed(() => statusQuery.error.value);
const setup = computed(() => setupQuery.data.value as SMBSetup | undefined);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["smb-status"] });
  await queryClient.invalidateQueries({ queryKey: ["smb-setup"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- first setup ----------------------------------------------------------------

const review = ref<{
  reviewId: string;
  revision: number;
  dedicatedMigration?: boolean;
  workspace?: { name: string; directoryId: string; writers: string[] };
} | null>(null);
const reviewProblem = ref("");

async function startSetup(): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const asked = await setupReview(setup.value?.revision ?? 0);
    review.value = { reviewId: asked.reviewId, revision: asked.revision };
  } catch (e) {
    notice.value = { tone: "error", text: t(smbProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function applySetup(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    if (current.revision === 1 && current.dedicatedMigration) {
      await setupMigrateDedicated(current.reviewId);
    } else if (current.revision === 1 && current.workspace && revoking.value) {
      await setupRevokeWorkspace(
        current.reviewId,
        current.workspace.directoryId,
      );
      revoking.value = false;
    } else if (current.revision === 1 && current.workspace) {
      await setupConfirmWorkspace(
        current.reviewId,
        current.workspace.directoryId,
      );
    } else {
      await setupConfirm({
        revision: current.revision,
        reviewId: current.reviewId,
      });
    }
    review.value = null;
    notice.value = { tone: "notice", text: t("files.smb.result.applied") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(smbProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  review.value = null;
  reviewProblem.value = "";
}

// Revoking a workspace's writes is its own reviewed change: ask, show, confirm.
const revoking = ref(false);

async function revokeWorkspaceWrites(): Promise<void> {
  const workspace = setup.value?.workspace;
  if (!workspace || busy.value) return;
  revoking.value = true;
  reviewProblem.value = "";
  try {
    const asked = await setupReview(1);
    review.value = {
      reviewId: asked.reviewId,
      revision: asked.revision,
      workspace: asked.workspace,
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(smbProblem(e)) };
  } finally {
    revoking.value = false;
  }
}

// ---- retirement / data-freeze ------------------------------------------------------

const pending = ref<{
  kind: "retire" | "data";
  account: string;
  review: string;
} | null>(null);

async function askRetire(kind: "retire" | "data"): Promise<void> {
  const account = status.value?.savedWritableWorkspace?.directoryId ?? "";
  if (!account || busy.value) return;
  busy.value = true;
  try {
    const asked = await retirePreview({ account, dataOnly: kind === "data" });
    pending.value = { kind, account, review: asked.review };
  } catch (e) {
    notice.value = { tone: "error", text: t(smbProblem(e)) };
  } finally {
    busy.value = false;
  }
}

async function applyPending(): Promise<void> {
  const current = pending.value;
  if (!current || busy.value) return;
  busy.value = true;
  try {
    let result = await retireExecute({
      account: current.account,
      review: current.review,
      dataOnly: current.kind === "data",
    });
    // The operation settles asynchronously: ask until it answers.
    for (let tries = 0; tries < 4 && result.state !== "settled"; tries += 1) {
      await new Promise((resolve) => setTimeout(resolve, 1200));
      result = await retireReceipt({
        account: current.account,
        dataOnly: current.kind === "data",
      });
    }
    pending.value = null;
    notice.value = {
      tone: result.state === "settled" ? "notice" : "notice",
      text:
        result.state === "settled"
          ? t("files.smb.result.applied")
          : t("files.smb.result.pending"),
    };
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(smbProblem(e)) };
    pending.value = null;
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("files.smb.title") }}</template>
    <template #description>{{ t("files.smb.description") }}</template>
  </PageHeader>

  <AppAlert v-if="statusError && writable" tone="error">
    {{ t(smbProblem(statusError)) }}
  </AppAlert>
  <p
    v-else-if="statusQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('files.smb.status.title')">
      <template #badge>
        <AppStatus :tone="status?.listening ? 'ok' : 'muted'">
          {{
            status?.listening
              ? t("files.smb.status.listening")
              : t("files.smb.status.idle")
          }}
        </AppStatus>
      </template>
      <div v-if="status" class="grid gap-2 px-5 py-4 text-[13px]">
        <p v-if="status.address">
          {{ t("files.smb.status.address") }}:
          <span class="font-mono">{{ status.address }}</span>
        </p>
        <p v-if="status.share">
          {{ t("files.smb.status.share") }}:
          <span class="font-mono">{{ status.share }}</span>
        </p>
        <p>
          {{ t("files.smb.status.readOnly") }}:
          {{
            status.readOnly
              ? t("files.storage.readOnlyYes")
              : t("files.storage.readOnlyNo")
          }}
          · {{ t("files.smb.status.signing") }}:
          {{
            status.signingRequired
              ? t("files.storage.readOnlyYes")
              : t("files.storage.readOnlyNo")
          }}
        </p>
        <p v-if="status.writableWorkspace" class="text-muted">
          {{ t("files.smb.status.workspace") }}:
          {{ status.writableWorkspace }}
        </p>
      </div>
    </AppCard>

    <!-- the workspace setup, through the server's own review -->
    <AppCard v-if="setup" :title="t('files.smb.setup.title')">
      <div class="grid gap-3 px-5 py-4 text-[13px]">
        <p>
          {{ t("files.smb.setup.state") }}:
          {{ t(`files.smb.setup.state_${setup.state}`, setup.state) }}
        </p>
        <p v-if="setup.workspace">
          {{ t("files.smb.setup.workspace") }}:
          {{ setup.workspace.name }}
          <span class="text-muted"
            >({{ setup.workspace.writers.join("、") }})</span
          >
        </p>
        <p v-if="setup.migrationInterrupted" class="text-muted">
          {{ t("files.smb.setup.migrationInterrupted") }}
        </p>
        <div
          v-if="['ready', 'legacy'].includes(setup.state) && !status?.listening"
          class="flex justify-end"
        >
          <AppButton variant="primary" :loading="busy" @click="startSetup">
            {{ t("files.smb.setup.start") }}
          </AppButton>
        </div>
        <div
          v-if="setup.state === 'saved' && setup.workspace"
          class="flex flex-wrap justify-end gap-x-4"
        >
          <AppButton
            variant="danger"
            :loading="busy"
            @click="revokeWorkspaceWrites"
          >
            {{ t("files.smb.setup.revokeWorkspace") }}
          </AppButton>
        </div>
      </div>
    </AppCard>

    <!-- retirement and data-freeze -->
    <AppCard
      v-if="status?.savedWritableWorkspace"
      :title="t('files.smb.retire.title')"
    >
      <div class="grid gap-3 px-5 py-4 text-[13px]">
        <p class="text-muted">{{ t("files.smb.retire.body") }}</p>
        <div class="flex flex-wrap justify-end gap-x-4">
          <AppButton
            variant="primary"
            :loading="busy"
            @click="askRetire('data')"
          >
            {{ t("files.smb.retire.freeze") }}
          </AppButton>
          <AppButton
            variant="danger"
            :loading="busy"
            @click="askRetire('retire')"
          >
            {{ t("files.smb.retire.go") }}
          </AppButton>
        </div>
      </div>
    </AppCard>

    <!-- the server's own review / the async confirmation -->
    <AppDialog
      :open="review !== null"
      :title="t('files.smb.setup.reviewTitle')"
      :close="t('common.cancel')"
      size="sm"
      :busy="busy"
      @update:open="!$event && dismissReview()"
    >
      <p class="text-sm">{{ t("files.smb.setup.reviewBody") }}</p>
      <div class="mt-3 grid gap-1 text-sm">
        <span class="text-muted"
          >{{ t("files.smb.change.port") }} → {{ setup?.port }}</span
        >
      </div>
      <AppAlert v-if="reviewProblem" tone="error" class="mt-4">{{
        reviewProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="dismissReview">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="applySetup">
          {{ t("common.apply") }}
        </AppButton>
      </div>
    </AppDialog>

    <AppDialog
      :open="pending !== null"
      :title="
        pending?.kind === 'data'
          ? t('files.smb.retire.freezeTitle')
          : t('files.smb.retire.goTitle')
      "
      :close="t('common.cancel')"
      size="sm"
      :busy="busy"
      @update:open="!$event && (pending = null)"
    >
      <p class="text-sm">
        {{
          pending?.kind === "data"
            ? t("files.smb.retire.freezeBody")
            : t("files.smb.retire.goBody")
        }}
      </p>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="pending = null">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="applyPending">
          {{ t("common.apply") }}
        </AppButton>
      </div>
    </AppDialog>
  </template>
  <p v-else class="text-[13px] text-muted">{{ t("files.smb.readonly") }}</p>
</template>
