<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTextarea from "../../components/ui/AppTextarea.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { request } from "../../app/api";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  cancelFTP,
  stageCredentials,
  stageFTPTLS,
  executeFTP,
  fetchFTPStatus,
  ftpProblem,
  previewFTP,
  previewFTPStop,
  type FTPConfig,
  type FTPServiceState,
} from "./ftp/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const statusQuery = useQuery({
  queryKey: ["ftp"],
  queryFn: fetchFTPStatus,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const status = computed(() => statusQuery.data.value);
const statusError = computed(() => statusQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["ftp"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const columns = computed<Column[]>(() => [
  { key: "name", label: t("files.ftp.column.name"), truncate: true },
  {
    key: "listen",
    label: t("files.ftp.column.listen"),
    width: "180px",
    phone: false,
  },
  {
    key: "sessions",
    label: t("files.ftp.column.sessions"),
    width: "120px",
    phone: false,
  },
  { key: "state", label: t("files.ftp.column.state"), width: "120px" },
  {
    key: "actions",
    label: t("files.ftp.column.actions"),
    width: "220px",
    phone: false,
  },
]);

const stateOf = (service: FTPServiceState) =>
  service.runtime === "listening"
    ? { tone: "ok" as const }
    : service.runtime === "failed"
      ? { tone: "bad" as const }
      : { tone: "muted" as const };

// ---- the draft editor -----------------------------------------------------------

// The instance carries its timeouts as nanosecond durations and requires a
// loopback control socket with at least one loopback client network.
const defaultConfig = (): FTPConfig => ({
  ControlListen: "127.0.0.1:23230",
  PassiveFirst: 23231,
  PassiveLast: 23238,
  AllowedClients: ["127.0.0.1/32"],
  ServiceID: "",
  ImplicitTLS: false,
  MaxSessions: 8,
  IdleTimeout: 15e9,
  TransferTimeout: 120e9,
  SessionTimeout: 3600e9,
});

const editorOpen = ref(false);
const editor = ref<{
  name: string;
  config: FTPConfig;
  users: string;
  certificate: string;
  keyPEM: string;
  materialId: string;
} | null>(null);
const editorAttempted = ref(false);
const editorProblem = ref("");
const stagedId = ref("");

function openEditor(): void {
  editor.value = {
    name: "",
    config: defaultConfig(),
    users: "",
    certificate: "",
    keyPEM: "",
    materialId: "",
  };
  editorAttempted.value = false;
  editorProblem.value = "";
  stagedId.value = "";
  editorOpen.value = true;
}

// A service locked after a restart re-enters through the same editor, with
// the stored config pre-filled; its credentials and TLS key are re-staged
// because the instance retains neither.
function recompose(row: FTPServiceState): void {
  if (!status.value) return;
  editor.value = {
    name: row.name,
    config: { ...row.config },
    users: "",
    certificate: row.certificate ?? "",
    keyPEM: "",
    materialId: "",
  };
  editorAttempted.value = false;
  editorProblem.value = "";
  stagedId.value = "";
  editorOpen.value = true;
}

// FTP serves its own TLS: the private key of one stored certificate service
// is staged first, and the review binds the resulting material.
const certificateServices = computed(() =>
  (services.value?.services ?? [])
    .filter((spec) => spec.kind === "certificate" && spec.enabled === true)
    .map((spec) => String(spec.name)),
);

async function stageTLS(): Promise<void> {
  const draft = editor.value;
  if (!draft || busy.value) return;
  editorProblem.value = "";
  try {
    const material = await stageFTPTLS({
      name: draft.name,
      certificate: draft.certificate,
      version: services.value?.version ?? 0,
      keyPEM: draft.keyPEM,
    });
    draft.materialId = material.id;
    notice.value = { tone: "notice", text: t("files.ftp.result.staged") };
  } catch (e) {
    editorProblem.value = t(ftpProblem(e));
  }
}

const accountDialog = ref<{ name: string; username: string } | null>(null);
const accountProblem = ref("");

async function applyAccount(): Promise<void> {
  const account = accountDialog.value;
  if (!account || busy.value || !status.value) return;
  busy.value = true;
  accountProblem.value = "";
  try {
    const service = status.value.services.find((s) => s.name === account.name);
    if (!service) throw new Error("ftp_invalid");
    const subject = service.subjects.find(
      (s) => s.username === account.username,
    );
    const result = await request<unknown>("/api/ftp/account-state", {
      method: "POST",
      body: {
        name: service.name,
        revision: service.revision,
        recordDigest: service.digest ?? "",
        resourceId: service.resourceId,
        username: account.username,
        subjectId: subject?.subjectId ?? "",
      },
    });
    const runId = (result as Record<string, unknown>).runId as string;
    // The suspension is a review of its own: reuse a pending review when the
    // instance holds one, otherwise ask for a fresh one, then confirm it.
    let reviewId = String((result as Record<string, unknown>).reviewId ?? "");
    if (!reviewId) {
      const preview = (await request<unknown>("/api/ftp/account-preview", {
        method: "POST",
        body: {
          name: service.name,
          revision: service.revision,
          recordDigest: service.digest ?? "",
          resourceId: service.resourceId,
          username: account.username,
          subjectId: subject?.subjectId ?? "",
          runId,
        },
      })) as Record<string, unknown>;
      reviewId = String(preview.reviewId ?? "");
    }
    await request("/api/ftp/account-suspend", {
      method: "POST",
      body: {
        name: service.name,
        revision: service.revision,
        recordDigest: service.digest ?? "",
        resourceId: service.resourceId,
        username: account.username,
        subjectId: subject?.subjectId ?? "",
        runId,
        reviewId,
        confirm: true,
      },
    });
    accountDialog.value = null;
    notice.value = { tone: "notice", text: t("files.ftp.result.applied") };
    await refresh();
  } catch (e) {
    accountProblem.value = t(ftpProblem(e));
  } finally {
    busy.value = false;
  }
}

const shownProblems = computed(() => {
  const found: Record<string, string> = {};
  if (!editor.value) return found;
  const draft = editor.value;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(draft.name))
    found.name = "name_invalid";
  const listen = draft.config.ControlListen;
  const port = Number(listen.slice(listen.indexOf(":") + 1));
  if (!/^127\.0\.0\.1:[0-9]{4,5}$/.test(listen) || port < 1024 || port > 65535)
    found.listen = "listen_invalid";
  if (
    draft.config.PassiveLast < draft.config.PassiveFirst ||
    draft.config.PassiveLast - draft.config.PassiveFirst > 31
  ) {
    found.passive = "passive_invalid";
  }
  return found;
});

const problemOf = (field: string) => {
  const key = shownProblems.value[field];
  return key && editorAttempted.value
    ? t(`files.ftp.problem.${key}`)
    : undefined;
};

// ---- the review ----------------------------------------------------------------

const review = ref<{
  planId: string;
  digest: string;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  name: t("files.ftp.change.name"),
  listen: t("files.ftp.change.listen"),
  passive: t("files.ftp.change.passive"),
}));

async function submitEditor(): Promise<void> {
  const draft = editor.value;
  if (!draft || busy.value) return;
  editorAttempted.value = true;
  if (Object.keys(shownProblems.value).length > 0) {
    editorProblem.value = "";
    return;
  }
  busy.value = true;
  editorProblem.value = "";
  try {
    let authStageId: string | undefined;
    const users = draft.users
      .split(/[,\s]+/)
      .map((pair) => pair.trim())
      .filter(Boolean);
    if (users.length > 0) {
      const staged = await stageCredentials({
        name: draft.name,
        users: users.map((entry) => {
          const cut = entry.indexOf(":");
          return {
            username: cut < 0 ? entry : entry.slice(0, cut),
            password: cut < 0 ? "" : entry.slice(cut + 1),
          };
        }),
      });
      authStageId = staged.id;
      stagedId.value = staged.id;
    }
    const answer = await previewFTP({
      name: draft.name,
      version: status.value?.version ?? 0,
      config: draft.config,
      authStageId,
      certificate: draft.certificate,
      materialId: draft.materialId,
    });
    review.value = {
      planId: answer.id,
      digest: answer.digest,
      changes: [
        { field: "name", before: "", after: draft.name },
        { field: "listen", before: "", after: draft.config.ControlListen },
        {
          field: "passive",
          before: "",
          after: `${draft.config.PassiveFirst}–${draft.config.PassiveLast}`,
        },
      ],
    };
    editorOpen.value = false;
  } catch (e) {
    editorProblem.value = t(ftpProblem(e));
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
    await executeFTP(current.planId, current.digest);
    review.value = null;
    stagedId.value = "";
    notice.value = { tone: "notice", text: t("files.ftp.result.applied") };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(ftpProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  if (!busy.value) void cancelFTP(current.planId).catch(() => undefined);
  stagedId.value = "";
}

// ---- stop ------------------------------------------------------------------------

async function stop(service: FTPServiceState): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  notice.value = null;
  try {
    const answer = await previewFTPStop({
      name: service.name,
      version: status.value?.version ?? 0,
    });
    await executeFTP(answer.id, service.digest ?? "");
    notice.value = { tone: "notice", text: t("files.ftp.result.stopped") };
    await refresh();
  } catch (e) {
    notice.value = { tone: "error", text: t(ftpProblem(e)) };
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("files.ftp.title") }}</template>
    <template #description>{{ t("files.ftp.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openEditor">
        <AppIcon name="plus" />
        {{ t("files.ftp.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="statusError && writable" tone="error">
    {{ t(ftpProblem(statusError)) }}
  </AppAlert>
  <p
    v-else-if="statusQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && status">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('files.ftp.status.title')">
      <template #badge>
        <AppStatus
          :tone="
            status.services.some((s) => s.runtime === 'listening')
              ? 'ok'
              : 'muted'
          "
        >
          {{ t(`files.ftp.mode.${status.tlsMode}`, status.tlsMode) }}
        </AppStatus>
      </template>
      <div class="grid gap-2 px-5 py-4 text-[13px]">
        <p>
          {{ t("files.ftp.status.credentials") }}:
          {{
            t(
              `files.ftp.credential.${status.credentialMode}`,
              status.credentialMode,
            )
          }}
        </p>
      </div>
    </AppCard>

    <AppCard :title="t('files.ftp.services')">
      <template v-if="status.services.length" #badge>
        <span class="count">{{ status.services.length }}</span>
      </template>
      <AppTable
        v-if="status.services.length"
        :label="t('files.ftp.services')"
        :columns="columns"
        :rows="status.services"
        :row-key="(row: FTPServiceState) => row.name"
        :titles="{ name: (row: FTPServiceState) => row.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.name
          }}</span>
          <span class="block text-xs text-muted">
            {{ row.subjects.map((s) => s.username).join("、") }}
          </span>
        </template>
        <template #cell-listen="{ row }">
          <span class="font-mono text-[13px]">{{
            row.config.ControlListen
          }}</span>
        </template>
        <template #cell-sessions="{ row }">
          <span class="tnum text-[13px]">{{ row.config.MaxSessions }}</span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="stateOf(row).tone">
            {{ t(`files.ftp.runtime.${row.runtime}`, row.runtime) }}
          </AppStatus>
          <span
            v-if="row.occupancy?.controlConnections"
            class="block text-xs text-muted"
          >
            {{ row.occupancy.controlConnections }}
          </span>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex flex-wrap gap-x-3">
            <AppButton
              v-if="row.runtime === 'restart_locked'"
              variant="primary"
              :loading="busy"
              @click="recompose(row)"
            >
              {{ t("files.ftp.recompose") }}
            </AppButton>
            <AppButton
              v-if="row.enabled"
              variant="danger"
              :loading="busy"
              @click="stop(row)"
            >
              {{ t("files.ftp.stop") }}
            </AppButton>
            <AppButton
              v-for="subject in row.subjects"
              :key="subject.username"
              variant="danger"
              :loading="busy"
              @click="
                accountDialog = {
                  name: row.name,
                  username: subject.username,
                }
              "
            >
              {{ t("files.ftp.suspend") }} {{ subject.username }}
            </AppButton>
          </div>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("files.ftp.empty") }}</AppEmptyState>
    </AppCard>

    <!-- the draft editor: credentials staged, config reviewed -->
    <AppDialog
      v-if="editor"
      :open="editorOpen"
      :title="t('files.ftp.editorTitle')"
      :description="t('files.ftp.editorDescription')"
      :close="t('common.cancel')"
      size="lg"
      :busy="busy"
      @update:open="!$event && (editorOpen = false)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitEditor">
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('files.ftp.field.name')"
            :error="problemOf('name')"
          >
            <AppInput
              :id="id"
              v-model="editor.name"
              name="ftp-name"
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('files.ftp.field.listen')"
            :error="problemOf('listen')"
          >
            <AppInput
              :id="id"
              v-model="editor.config.ControlListen"
              name="ftp-listen"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('files.ftp.field.passiveFirst')"
            :error="problemOf('passive')"
          >
            <AppInput
              :id="id"
              v-model.number="editor.config.PassiveFirst"
              name="ftp-passive-first"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('files.ftp.field.passiveLast')"
            :error="problemOf('passive')"
          >
            <AppInput
              :id="id"
              v-model.number="editor.config.PassiveLast"
              name="ftp-passive-last"
              inputmode="numeric"
              autocomplete="off"
              class="tnum font-mono"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
        </div>
        <AppField
          v-slot="{ id }"
          :label="t('files.ftp.field.users')"
          :hint="t('files.ftp.hint.users')"
        >
          <AppInput
            :id="id"
            v-model="editor.users"
            name="ftp-users"
            autocomplete="off"
            :spellcheck="false"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('files.ftp.field.certificate')"
          :hint="t('files.ftp.hint.certificate')"
        >
          <AppSelect
            :id="id"
            v-model="editor.certificate"
            name="ftp-cert"
            :label="t('files.ftp.field.certificate')"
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
          v-if="editor.certificate && !editor.materialId"
          v-slot="{ id }"
          :label="t('files.ftp.field.keyPEM')"
        >
          <AppTextarea
            :id="id"
            v-model="editor.keyPEM"
            name="ftp-key"
            :rows="4"
            :spellcheck="false"
            autocomplete="off"
            class="font-mono"
          />
        </AppField>
        <div v-if="editor.certificate" class="flex items-center gap-3">
          <AppButton
            type="button"
            :disabled="busy || !editor.keyPEM || !!editor.materialId"
            :loading="busy"
            @click="stageTLS"
          >
            {{
              editor.materialId
                ? t("files.ftp.result.staged")
                : t("files.ftp.action.stageTLS")
            }}
          </AppButton>
        </div>
        <AppAlert v-if="editorProblem" tone="error">{{
          editorProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="editorOpen = false">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- account suspend/retire -->
    <AppDialog
      v-if="accountDialog"
      :open="accountDialog !== null"
      :title="t('files.ftp.account.title')"
      :close="t('common.cancel')"
      size="sm"
      :busy="busy"
      @update:open="!$event && (accountDialog = null)"
    >
      <p class="text-sm">
        {{ t("files.ftp.account.body", { account: accountDialog.username }) }}
      </p>
      <AppAlert v-if="accountProblem" tone="error" class="mt-4">{{
        accountProblem
      }}</AppAlert>
      <div class="mt-5 flex justify-end gap-2">
        <AppButton :disabled="busy" @click="accountDialog = null">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton variant="primary" :loading="busy" @click="applyAccount">
          {{ t("common.apply") }}
        </AppButton>
      </div>
    </AppDialog>

    <ChangeReviewDialog
      :open="review !== null"
      :title="t('files.ftp.review.title')"
      :description="t('files.ftp.review.body')"
      :changes="review?.changes ?? []"
      :labels="reviewLabels"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
  </template>
  <p v-else class="text-[13px] text-muted">{{ t("files.ftp.readonly") }}</p>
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
