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
import AppIcon from "../../components/ui/AppIcon.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppSwitch from "../../components/ui/AppSwitch.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { executeService, previewService } from "../services/model";
import type { ServicePlan } from "../services/model";
import ChangeReviewDialog, {
  type Change,
} from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  certificateHistory,
  certificates,
  certificateProblem,
  exportCertificate,
  fetchState,
  inspectCertificate,
  previewCertificate,
  previewRestore,
  type CertificateEntry,
  type CertificateReport,
} from "./certificates/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data, isPending, error } = useServices();

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const writable = computed(
  () => !!data.value?.canWrite && !data.value.writeBlocked,
);

const rows = computed(() => (data.value ? certificates(data.value) : []));

const shortSHA = (sha256: string) =>
  `${sha256.slice(0, 12)}…${sha256.slice(-4)}`;

const columns = computed<Column[]>(() => [
  { key: "name", label: t("sites.certificates.column.name"), truncate: true },
  {
    key: "sha",
    label: t("sites.certificates.column.sha"),
    width: "200px",
    phone: false,
  },
  { key: "state", label: t("sites.certificates.column.state"), width: "120px" },
  {
    key: "enabled",
    label: t("sites.certificates.column.enabled"),
    width: "100px",
  },
  {
    key: "actions",
    label: t("sites.certificates.column.actions"),
    width: "120px",
    phone: false,
  },
]);

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- enabling and disabling ---------------------------------------------------

const review = ref<{
  plan: ServicePlan;
  kind: "deploy" | "stop" | "import" | "restore";
  name: string;
  changes: Change[];
} | null>(null);
const reviewProblem = ref("");

async function toggle(
  entry: CertificateEntry,
  enabled: boolean,
): Promise<void> {
  if (busy.value || enabled === entry.enabled) return;
  busy.value = true;
  notice.value = null;
  try {
    const plan = await previewService({ ...entry.spec, enabled });
    review.value = {
      plan,
      kind: enabled ? "deploy" : "stop",
      name: entry.name,
      changes: [
        {
          field: "enabled",
          before: entry.enabled ? "on" : "off",
          after: enabled ? "on" : "off",
        },
      ],
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(certificateProblem(e)) };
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
    const job = await executeService(current.plan);
    review.value = null;
    if (current.kind === "import") editorOpen.value = false;
    notice.value = {
      tone: "notice",
      text: t("sites.certificates.result.applied", { name: current.name }),
    };
    if (job.status === "unknown")
      notice.value = {
        tone: "notice",
        text: t("sites.certificates.result.unknown"),
      };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(certificateProblem(e));
  } finally {
    busy.value = false;
  }
}

// ---- the snapshot history of one certificate ------------------------------------

const historyQuery = useQuery({
  queryKey: ["certificate-history"],
  queryFn: fetchState,
  refetchInterval: 60_000,
  enabled: writable,
});
const historyOpen = ref<string | null>(null);
const historyEntries = computed(() => {
  const state = historyQuery.data.value;
  if (!state || !historyOpen.value) return [];
  return certificateHistory(state, historyOpen.value);
});

async function restoreVersion(
  entry: CertificateEntry,
  version: number,
): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  notice.value = null;
  try {
    const plan = await previewRestore(entry.name, version);
    review.value = {
      plan,
      kind: "restore",
      name: entry.name,
      changes: [
        {
          field: "version",
          before: String(data.value?.version ?? ""),
          after: String(version),
        },
      ],
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(certificateProblem(e)) };
  } finally {
    busy.value = false;
  }
}

// ---- importing and inspecting ---------------------------------------------------

const editorOpen = ref(false);
const editor = ref({
  name: "",
  format: "pem" as "pem" | "der",
  hostname: "",
  enabled: true,
});
const editorProblem = ref("");
const editorBusy = ref(false);
const editorReport = ref<CertificateReport | null>(null);
const material = ref<{ pem?: string; der?: string } | null>(null);

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;

function openEditor(): void {
  editor.value = { name: "", format: "pem", hostname: "", enabled: true };
  editorProblem.value = "";
  editorReport.value = null;
  material.value = null;
  editorOpen.value = true;
}

async function readFile(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  editorProblem.value = "";
  editorReport.value = null;
  material.value = null;
  if (!file) return;
  if (file.size > 512 * 1024) {
    editorProblem.value = t("sites.certificates.error.too_large");
    input.value = "";
    return;
  }
  try {
    if (editor.value.format === "pem") {
      material.value = { pem: await file.text() };
    } else {
      const raw = new Uint8Array(await file.arrayBuffer());
      let binary = "";
      for (let i = 0; i < raw.length; i += 0x8000)
        binary += String.fromCharCode(...raw.subarray(i, i + 0x8000));
      material.value = { der: btoa(binary) };
    }
  } catch {
    editorProblem.value = t("sites.certificates.error.read_failed");
    input.value = "";
  }
}

function editorProblems(): string | null {
  if (!namePattern.test(editor.value.name))
    return "sites.certificates.problem.name_invalid";
  if (!material.value) return "sites.certificates.problem.file_missing";
  return null;
}

async function runInspect(): Promise<void> {
  if (editorBusy.value) return;
  editorProblem.value = "";
  editorReport.value = null;
  if (!material.value) {
    editorProblem.value = t("sites.certificates.problem.file_missing");
    return;
  }
  editorBusy.value = true;
  try {
    editorReport.value = await inspectCertificate({
      ...material.value,
      hostname: editor.value.hostname.trim() || undefined,
    });
  } catch (e) {
    editorProblem.value = t(certificateProblem(e));
  } finally {
    editorBusy.value = false;
  }
}

async function submitEditor(): Promise<void> {
  if (editorBusy.value || busy.value) return;
  editorProblem.value = "";
  const problem = editorProblems();
  if (problem) {
    editorProblem.value = t(problem);
    return;
  }
  editorBusy.value = true;
  try {
    const plan = (await previewCertificate({
      name: editor.value.name,
      ...material.value!,
      enabled: editor.value.enabled,
    })) as ServicePlan;
    const sha = plan.after.certificateSHA256;
    review.value = {
      plan,
      kind: "import",
      name: editor.value.name,
      changes: [
        { field: "name", before: "", after: editor.value.name },
        {
          field: "sha",
          before: "",
          after: typeof sha === "string" ? shortSHA(sha) : "",
        },
        {
          field: "enabled",
          before: "",
          after: editor.value.enabled ? "on" : "off",
        },
      ],
    };
  } catch (e) {
    editorProblem.value = t(certificateProblem(e));
  } finally {
    editorBusy.value = false;
  }
}

// ---- exporting -----------------------------------------------------------------

async function exportEntry(entry: CertificateEntry): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  notice.value = null;
  try {
    const file = await exportCertificate({
      name: entry.name,
      sha256: entry.sha256,
      version: data.value?.version ?? 0,
    });
    const url = URL.createObjectURL(
      new Blob([file.content], { type: "application/x-pem-file" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = file.filename || `happy-${entry.name}.pem`;
    link.click();
    URL.revokeObjectURL(url);
    notice.value = {
      tone: "notice",
      text: t("sites.certificates.result.exported"),
    };
  } catch (e) {
    notice.value = { tone: "error", text: t(certificateProblem(e)) };
  } finally {
    busy.value = false;
  }
}

const reviewLabels = computed<Record<string, string>>(() => ({
  name: t("sites.certificates.review.name"),
  sha: t("sites.certificates.review.sha"),
  enabled: t("sites.certificates.review.enabled"),
  version: t("sites.certificates.change.version"),
}));
const reviewValues = computed<Record<string, string>>(() => ({
  on: t("sites.certificates.change.on"),
  off: t("sites.certificates.change.off"),
}));
</script>

<template>
  <PageHeader>
    <template #title>{{ t("sites.certificates.title") }}</template>
    <template #description>{{ t("sites.certificates.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openEditor">
        <AppIcon name="plus" />
        {{ t("sites.certificates.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <p v-if="!data.canWrite" class="text-[13px] text-muted">
      {{ t("sites.certificates.readonly") }}
    </p>
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard>
      <template v-if="rows.length" #badge>
        <span class="count">{{ rows.length }}</span>
      </template>
      <AppTable
        v-if="rows.length"
        :label="t('sites.certificates.title')"
        :columns="columns"
        :rows="rows"
        :row-key="(row: CertificateEntry) => row.name"
        :titles="{ name: (row: CertificateEntry) => row.name }"
        :sortable="['name']"
      >
        <template #cell-name="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.name
          }}</span>
          <span class="block text-xs text-muted">{{
            t("sites.certificates.restoreNote")
          }}</span>
          <span v-if="writable" class="phone-only mt-1">
            <button type="button" class="linkbtn" @click="exportEntry(row)">
              {{ t("sites.certificates.export") }}
            </button>
          </span>
        </template>
        <template #cell-sha="{ row }">
          <span class="font-mono text-xs" :title="row.sha256">{{
            shortSHA(row.sha256)
          }}</span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="row.enabled ? 'ok' : 'muted'">
            {{
              row.enabled
                ? t("sites.certificates.state.deployed")
                : t("sites.certificates.state.stored")
            }}
          </AppStatus>
        </template>
        <template #cell-enabled="{ row }">
          <AppSwitch
            :model-value="row.enabled"
            :label="t('sites.certificates.switch', { name: row.name })"
            :disabled="!writable"
            :busy="busy"
            @update:model-value="toggle(row, $event)"
          />
        </template>
        <template #cell-actions="{ row }">
          <button
            type="button"
            class="linkbtn"
            :disabled="busy"
            @click="historyOpen = row.name"
          >
            {{ t("sites.certificates.history") }}
          </button>
          <button type="button" class="linkbtn" @click="exportEntry(row)">
            {{ t("sites.certificates.export") }}
          </button>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("sites.certificates.empty") }}</AppEmptyState>
    </AppCard>

    <!-- import: inspect first, then review before anything is stored -->
    <AppDialog
      v-model:open="editorOpen"
      :title="t('sites.certificates.editorTitle')"
      :description="t('sites.certificates.editorDescription')"
      :close="t('common.cancel')"
      size="md"
      :busy="editorBusy || busy"
      @update:open="!$event && (editorOpen = false)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitEditor">
        <AppField
          v-slot="{ id, describedBy, invalid }"
          :label="t('sites.certificates.field.name')"
          :error="
            editorProblem === t('sites.certificates.problem.name_invalid')
              ? editorProblem
              : undefined
          "
        >
          <AppInput
            :id="id"
            v-model="editor.name"
            name="certificate-name"
            autocomplete="off"
            autocapitalize="off"
            :spellcheck="false"
            :described-by="describedBy"
            :invalid="invalid"
          />
        </AppField>
        <div class="grid gap-4 sm:grid-cols-[160px_minmax(0,1fr)]">
          <AppField
            v-slot="{ id }"
            :label="t('sites.certificates.field.format')"
          >
            <AppSelect
              :id="id"
              v-model="editor.format"
              name="certificate-format"
              :label="t('sites.certificates.field.format')"
              fill
              @update:model-value="material = null"
            >
              <option value="pem">PEM</option>
              <option value="der">DER</option>
            </AppSelect>
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('sites.certificates.field.file')"
            :error="
              editorProblem === t('sites.certificates.problem.file_missing')
                ? editorProblem
                : undefined
            "
          >
            <AppInput
              :id="id"
              type="file"
              name="certificate-file"
              :accept="editor.format === 'pem' ? '.pem,.crt,.cer' : '.der,.cer'"
              :described-by="describedBy"
              :invalid="invalid"
              @change="readFile"
            />
          </AppField>
        </div>
        <AppField
          v-slot="{ id }"
          :label="t('sites.certificates.field.hostname')"
          :hint="t('sites.certificates.hint.hostname')"
        >
          <AppInput
            :id="id"
            v-model="editor.hostname"
            name="certificate-hostname"
            autocomplete="off"
            autocapitalize="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <div class="flex items-center gap-3">
          <AppSwitch
            v-model="editor.enabled"
            :label="t('sites.certificates.field.enabled')"
          />
          <span class="text-[13px]">{{
            t("sites.certificates.field.enabled")
          }}</span>
        </div>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="editorBusy || busy" @click="runInspect">
            {{ t("sites.certificates.inspect") }}
          </AppButton>
        </div>
        <AppAlert v-if="editorProblem" tone="error">{{
          editorProblem
        }}</AppAlert>
        <div
          v-if="editorReport"
          class="rounded-card border border-hair px-4 py-3 text-[13px]"
          :aria-label="t('sites.certificates.report.title')"
        >
          <div class="flex items-center justify-between gap-2">
            <AppStatus :tone="editorReport.currentlyValid ? 'ok' : 'warn'">
              {{
                editorReport.currentlyValid
                  ? t("sites.certificates.report.valid")
                  : t("sites.certificates.report.notValid")
              }}
            </AppStatus>
            <span class="font-mono text-xs text-muted">{{
              shortSHA(editorReport.sha256)
            }}</span>
          </div>
          <p class="mt-2 text-muted">
            {{
              t(`sites.certificates.report.chain.${editorReport.chainStatus}`)
            }}
            <template v-if="editorReport.hostnameStatus !== 'not_checked'">
              ·
              {{
                t(
                  `sites.certificates.report.hostname.${editorReport.hostnameStatus}`,
                )
              }}
            </template>
          </p>
          <ul class="mt-3 grid gap-2">
            <li
              v-for="cert in editorReport.certificates"
              :key="cert.sha256"
              class="border-t border-hair pt-2 first:border-none first:pt-0"
            >
              <p class="font-medium">{{ cert.subject }}</p>
              <p class="text-muted">
                {{ t("sites.certificates.report.issuer") }}:
                {{ cert.issuer }}
              </p>
              <p class="text-muted tnum">
                {{ cert.notBefore }} → {{ cert.notAfter }}
              </p>
              <p v-if="cert.dnsNames.length" class="font-mono text-xs">
                {{ cert.dnsNames.join("、") }}
              </p>
            </li>
          </ul>
        </div>
        <div class="mt-1 flex justify-end gap-2">
          <AppButton
            :disabled="editorBusy || busy"
            @click="editorOpen = false"
            >{{ t("common.cancel") }}</AppButton
          >
          <AppButton type="submit" variant="primary" :loading="editorBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the one step before material is stored or deployed -->
    <!-- the certificate's snapshot history -->
    <AppDialog
      v-if="historyOpen"
      :open="historyOpen !== null"
      :title="t('sites.certificates.historyTitle', { name: historyOpen })"
      :close="t('common.close')"
      size="md"
      @update:open="!$event && (historyOpen = null)"
    >
      <ul v-if="historyEntries.length" class="grid">
        <li
          v-for="h in historyEntries"
          :key="h.version"
          class="flex items-center gap-3 border-b border-hair px-1 py-2 text-[13px] last:border-b-0"
        >
          <span class="tnum"
            >{{ t("sites.certificates.version") }} {{ h.version }}</span
          >
          <span class="flex-1" />
          <AppButton
            :disabled="busy"
            @click="
              restoreVersion(
                rows.find((e) => e.name === historyOpen)!,
                h.version,
              )
            "
          >
            {{ t("sites.certificates.restore") }}
          </AppButton>
        </li>
      </ul>
      <p v-else class="text-[13px] text-muted">
        {{ t("sites.certificates.historyEmpty") }}
      </p>
    </AppDialog>

    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review
          ? t(`sites.certificates.review.${review.kind}Title`, {
              name: review.name,
            })
          : ''
      "
      :description="
        review ? t(`sites.certificates.review.${review.kind}Body`) : ''
      "
      :changes="review?.changes ?? []"
      :labels="reviewLabels"
      :values="reviewValues"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && (review = null)"
      @apply="applyReview"
    />
  </template>
</template>

<style scoped>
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
