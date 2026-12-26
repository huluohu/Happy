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
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  cancelService,
  executeService,
  previewService,
  serviceProblem,
  type ServicePlan,
  type StoredSpec,
} from "../services/model";
import {
  fetchResources,
  initializeCancel,
  initializeExecute,
  previewInitialize,
  previewReader,
  readerExecute,
  webdavManagementProblem,
  type WebDAVResource,
} from "./webdav/model";

const { t } = useI18n();
const queryClient = useQueryClient();

const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);
const configVersion = computed(() => services.value?.version ?? 0);

const resourcesQuery = useQuery({
  queryKey: ["webdav"],
  queryFn: fetchResources,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const resources = computed(() => resourcesQuery.data.value?.resources ?? []);
const resourcesError = computed(() => resourcesQuery.error.value);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["webdav"] });
  await queryClient.invalidateQueries({ queryKey: ["services"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

const columns = computed<Column[]>(() => [
  { key: "service", label: t("files.webdav.column.service"), truncate: true },
  {
    key: "id",
    label: t("files.webdav.column.id"),
    width: "200px",
    phone: false,
  },
  {
    key: "subjects",
    label: t("files.webdav.column.subjects"),
    truncate: true,
    phone: false,
  },
  { key: "state", label: t("files.webdav.column.state"), width: "130px" },
  {
    key: "actions",
    label: t("files.webdav.column.actions"),
    width: "150px",
    phone: false,
  },
]);

const stateOf = (resource: WebDAVResource) =>
  resource.blocked
    ? { tone: "bad" as const }
    : resource.status === "started"
      ? { tone: "ok" as const }
      : { tone: "muted" as const };

// ---- the initialization review ------------------------------------------------

const review = ref<{
  kind: "init" | "reader" | "toggle";
  planId: string;
  digest: string;
  service: string;
  /** the toggle executes the very plan that was reviewed */
  plan?: ServicePlan;
  changes: { field: string; before: string; after: string }[];
} | null>(null);
const reviewProblem = ref("");
const reviewLabels = computed<Record<string, string>>(() => ({
  service: t("files.webdav.change.service"),
  id: t("files.webdav.column.id"),
  users: t("files.webdav.change.users"),
  writer: t("files.webdav.change.writer"),
  reader: t("files.webdav.change.reader"),
  host: t("files.webdav.change.host"),
  prefix: t("files.webdav.change.prefix"),
  listen: t("files.webdav.change.listen"),
  enabled: t("files.webdav.change.enabled"),
}));
const reviewValues = computed<Record<string, string>>(() => ({}));

async function submitInit(): Promise<void> {
  const open = init.value;
  if (!open || busy.value) return;
  initBusy.value = true;
  initProblem.value = "";
  try {
    const plan = await previewInitialize({
      version: configVersion.value,
      service: open.service,
      users: open.users,
    });
    review.value = {
      kind: "init",
      planId: plan.id,
      digest: plan.digest,
      service: plan.service,
      changes: [
        { field: "service", before: "", after: plan.service },
        { field: "id", before: "", after: plan.resourceID },
        { field: "users", before: "", after: open.users.join("、") },
      ],
    };
    init.value = null;
  } catch (e) {
    initProblem.value = t(webdavManagementProblem(e));
  } finally {
    initBusy.value = false;
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    if (current.kind === "reader") {
      await readerExecute(current.planId, current.digest);
    } else if (current.kind === "toggle") {
      await executeService(current.plan!);
    } else {
      await initializeExecute(current.planId);
    }
    review.value = null;
    notice.value = {
      tone: "notice",
      text: t(
        current.kind === "reader"
          ? "files.webdav.result.granted"
          : "files.webdav.result.applied",
      ),
    };
    await refresh();
  } catch (e) {
    reviewProblem.value = t(webdavManagementProblem(e));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  if (!current) return;
  review.value = null;
  // A reader plan is never cancelled: it expires on its own in two minutes.
  if (current.kind === "init" && !busy.value)
    void initializeCancel(current.planId).catch(() => undefined);
  if (current.kind === "toggle" && !busy.value)
    void cancelService(current.planId).catch(() => undefined);
}

// ---- the reader grant -----------------------------------------------------------

const grant = ref<{
  resource: WebDAVResource;
  writer: string;
  reader: string;
} | null>(null);
const grantBusy = ref(false);
const grantProblem = ref("");

const specOf = (service: string) =>
  (services.value?.services ?? []).find(
    (spec) => spec.kind === "webdav" && spec.name === service,
  );

const activeWriters = (resource: WebDAVResource): string[] =>
  resource.subjects
    .filter((subject) => !subject.retired && !subject.readOnlyFor)
    .map((subject) => subject.username);

// A reader binds to a writer only while the service is stopped, the owner
// owns the guard, and the guard still has room for one more subject.
// A resource takes its service once initialization has finished cleanly.
const serviceBindable = (resource: WebDAVResource): boolean =>
  !resource.blocked && resource.phase === "ready";

const grantable = (resource: WebDAVResource): boolean => {
  const spec = specOf(resource.service);
  if (!spec || spec.enabled !== false) return false;
  if (resource.subjects.length >= 8) return false;
  return activeWriters(resource).length > 0;
};

function openGrant(resource: WebDAVResource): void {
  grant.value = {
    resource,
    writer: activeWriters(resource)[0] ?? "",
    reader: "",
  };
  grantProblem.value = "";
}

async function submitGrant(): Promise<void> {
  const open = grant.value;
  if (!open || grantBusy.value) return;
  if (!open.writer || !open.reader.trim()) {
    grantProblem.value = t("files.webdav.error.invalid");
    return;
  }
  grantBusy.value = true;
  grantProblem.value = "";
  try {
    const plan = await previewReader({
      version: configVersion.value,
      service: open.resource.service,
      resourceId: open.resource.resourceID,
      reader: { username: open.reader.trim(), owner: open.writer },
    });
    grant.value = null;
    review.value = {
      kind: "reader",
      planId: plan.id,
      digest: plan.digest,
      service: plan.service,
      changes: [
        { field: "writer", before: "", after: open.writer },
        { field: "reader", before: "", after: open.reader.trim() },
      ],
    };
  } catch (e) {
    grantProblem.value = t(webdavManagementProblem(e));
  } finally {
    grantBusy.value = false;
  }
}

// ---- the service that binds one resource to a listener --------------------------

// The initialization only registers the resource; the service is a separate
// stored spec bound to it, created through the generic service contract.
const serviceForm = ref<{
  resource: WebDAVResource;
  listen: string;
  host: string;
  prefix: string;
} | null>(null);
const serviceBusy = ref(false);
const svcProblem = ref("");

const boundSpec = (resource: WebDAVResource): StoredSpec | undefined =>
  (services.value?.services ?? []).find(
    (spec) =>
      spec.kind === "webdav" &&
      (spec.webdav as Record<string, unknown> | undefined)?.resourceID ===
        resource.resourceID,
  );

function serviceFormProblem(): string | null {
  const f = serviceForm.value;
  if (!f) return "files.webdav.error.invalid";
  const port = Number(f.listen.slice(f.listen.indexOf(":") + 1));
  if (
    !/^127\.0\.0\.1:[0-9]{4,5}$/.test(f.listen) ||
    port < 1024 ||
    port > 65535
  )
    return "files.webdav.error.listen";
  const host = f.host.slice(
    0,
    f.host.indexOf(":") > 0 ? f.host.indexOf(":") : undefined,
  );
  const labels = host.split(".");
  if (
    !f.host ||
    host.length > 253 ||
    labels.length < 2 ||
    host.endsWith(".localhost") ||
    (labels.length === 4 &&
      labels.every((l) => /^(0|[1-9]\d{0,2})$/.test(l) && Number(l) <= 255))
  )
    return "files.webdav.error.host";
  if (!f.prefix.startsWith("/") || f.prefix === "/" || f.prefix.length > 256)
    return "files.webdav.error.prefix";
  return null;
}

function openService(resource: WebDAVResource): void {
  serviceForm.value = {
    resource,
    listen: "127.0.0.1:23001",
    host: "dav.test:23001",
    prefix: "/dav",
  };
  svcProblem.value = "";
}

async function submitService(): Promise<void> {
  const f = serviceForm.value;
  if (!f || serviceBusy.value) return;
  const problem = serviceFormProblem();
  if (problem) {
    svcProblem.value = t(problem);
    return;
  }
  serviceBusy.value = true;
  svcProblem.value = "";
  try {
    const spec = {
      kind: "webdav",
      name: f.resource.service,
      listen: f.listen,
      target: "",
      enabled: false,
      frontendProtocol: "https",
      httpHost: f.host,
      httpPathPrefix: f.prefix,
      httpAuth: { version: "rebuild-v1", mode: "basic" },
      webdav: {
        version: "private-dav-v1",
        resourceID: f.resource.resourceID,
        maxRequestBytes: 67108864,
        requestTimeoutSeconds: 120,
      },
    };
    const plan = await previewService(spec);
    serviceForm.value = null;
    review.value = {
      kind: "toggle",
      planId: plan.id,
      digest: "",
      service: plan.after.name,
      plan,
      changes: [
        { field: "service", before: "", after: plan.after.name },
        { field: "listen", before: "", after: f.listen },
        { field: "host", before: "", after: f.host },
        { field: "prefix", before: "", after: f.prefix },
      ],
    };
  } catch (e) {
    svcProblem.value = t(serviceProblem(e));
  } finally {
    serviceBusy.value = false;
  }
}

// ---- stopping and starting the bound service ------------------------------------

const toggle = ref<{
  resource: WebDAVResource;
  spec: StoredSpec;
  enabled: boolean;
} | null>(null);
const toggleBusy = ref(false);
const toggleProblem = ref("");

const specOfResource = boundSpec;

async function askToggle(resource: WebDAVResource): Promise<void> {
  const spec = specOfResource(resource);
  if (!spec || toggleBusy.value) return;
  toggle.value = { resource, spec, enabled: spec.enabled === true };
  await submitToggle();
}

async function submitToggle(): Promise<void> {
  const open = toggle.value;
  if (!open || toggleBusy.value) return;
  toggleBusy.value = true;
  toggleProblem.value = "";
  try {
    const plan = await previewService({
      ...open.spec,
      enabled: open.enabled,
    });
    toggle.value = null;
    review.value = {
      kind: "toggle",
      planId: plan.id,
      digest: "",
      service: open.resource.service,
      plan,
      changes: [
        {
          field: "enabled",
          before: open.enabled ? "false" : "true",
          after: open.enabled ? "true" : "false",
        },
      ],
    };
  } catch (e) {
    toggleProblem.value = t(serviceProblem(e));
  } finally {
    toggleBusy.value = false;
  }
}

// ---- the initialize form --------------------------------------------------------

const init = ref<{ service: string; users: string[] } | null>(null);
const initBusy = ref(false);
const initProblem = ref("");

function openInit(): void {
  init.value = { service: "", users: [] };
  initProblem.value = "";
}

async function submitInitForm(): Promise<void> {
  const open = init.value;
  if (!open || initBusy.value) return;
  if (!open.service.trim() || open.users.length === 0) {
    initProblem.value = t("files.webdav.error.invalid");
    return;
  }
  await submitInit();
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("files.webdav.title") }}</template>
    <template #description>{{ t("files.webdav.description") }}</template>
    <template v-if="writable" #actions>
      <AppButton variant="primary" @click="openInit">
        <AppIcon name="plus" />
        {{ t("files.webdav.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="resourcesError && writable" tone="error">
    {{ t(webdavManagementProblem(resourcesError)) }}
  </AppAlert>
  <p
    v-else-if="resourcesQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <!-- A fresh instance answers the resource list with a conflict until it is
       initialized, so the management stays reachable alongside the message. -->
  <template v-if="writable">
    <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>

    <AppCard :title="t('files.webdav.resources')">
      <template v-if="resources.length" #badge>
        <span class="count">{{ resources.length }}</span>
      </template>
      <AppTable
        v-if="resources.length"
        :label="t('files.webdav.resources')"
        :columns="columns"
        :rows="resources"
        :row-key="(row: WebDAVResource) => row.resourceID"
        :titles="{ service: (row: WebDAVResource) => row.service }"
        :sortable="['service']"
      >
        <template #cell-service="{ row }">
          <span class="block max-w-full truncate font-medium">{{
            row.service
          }}</span>
          <span v-if="row.code" class="block text-xs text-muted">{{
            row.code
          }}</span>
        </template>
        <template #cell-id="{ row }">
          <span class="font-mono text-xs">{{ row.resourceID }}</span>
        </template>
        <template #cell-subjects="{ row }">
          <span class="block max-w-full truncate text-[13px]">
            {{
              row.subjects
                .filter((subject) => !subject.retired)
                .map((subject) => subject.username)
                .join("、") || "—"
            }}
          </span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="stateOf(row).tone">
            {{ t(`files.webdav.state.${row.status}`, row.status) }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <span
            v-if="specOfResource(row) || serviceBindable(row)"
            class="flex flex-wrap justify-end gap-x-1 gap-y-1 py-1"
          >
            <button
              v-if="!specOfResource(row) && serviceBindable(row)"
              type="button"
              class="linkbtn"
              :disabled="busy || serviceBusy"
              @click="openService(row)"
            >
              {{ t("files.webdav.action.service") }}
            </button>
            <button
              v-if="grantable(row)"
              type="button"
              class="linkbtn"
              :disabled="busy || grantBusy || toggleBusy"
              @click="openGrant(row)"
            >
              {{ t("files.webdav.action.grant") }}
            </button>
            <button
              v-if="specOfResource(row)"
              type="button"
              class="linkbtn"
              :disabled="busy || grantBusy || toggleBusy"
              @click="askToggle(row)"
            >
              {{
                specOfResource(row)?.enabled === true
                  ? t("files.webdav.action.stop")
                  : t("files.webdav.action.start")
              }}
            </button>
          </span>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("files.webdav.empty") }}</AppEmptyState>
    </AppCard>

    <!-- initialize: name the service and its writers -->
    <AppDialog
      v-if="init"
      :open="true"
      :title="t('files.webdav.initTitle')"
      :description="t('files.webdav.initDescription')"
      :close="t('common.cancel')"
      size="md"
      :busy="initBusy"
      @update:open="!$event && (init = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitInitForm">
        <AppField v-slot="{ id }" :label="t('files.webdav.field.service')">
          <AppInput
            :id="id"
            v-model="init.service"
            name="webdav-service"
            autocomplete="off"
            autocapitalize="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('files.webdav.field.users')"
          :hint="t('files.webdav.hint.users')"
        >
          <AppInput
            :id="id"
            :model-value="init.users.join('、')"
            name="webdav-users"
            autocomplete="off"
            :spellcheck="false"
            @update:model-value="
              init.users = String($event)
                .split(/[、,\s]+/)
                .map((name) => name.trim())
                .filter(Boolean)
            "
          />
        </AppField>
        <AppAlert v-if="initProblem" tone="error">{{ initProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="initBusy" @click="init = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="initBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the reader grant: bind a read-only account to a registered writer -->
    <AppDialog
      v-if="grant"
      :open="true"
      :title="t('files.webdav.grantTitle')"
      :description="t('files.webdav.grantDescription')"
      :close="t('common.cancel')"
      size="md"
      :busy="grantBusy"
      @update:open="!$event && (grant = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitGrant">
        <AppField v-slot="{ id }" :label="t('files.webdav.field.writer')">
          <AppSelect
            :id="id"
            v-model="grant.writer"
            name="webdav-writer"
            :label="t('files.webdav.field.writer')"
            fill
          >
            <option
              v-for="name in activeWriters(grant.resource)"
              :key="name"
              :value="name"
            >
              {{ name }}
            </option>
          </AppSelect>
        </AppField>
        <AppField v-slot="{ id }" :label="t('files.webdav.field.reader')">
          <AppInput
            :id="id"
            v-model="grant.reader"
            name="webdav-reader"
            autocomplete="off"
            autocapitalize="off"
            :spellcheck="false"
          />
        </AppField>
        <AppAlert v-if="grantProblem" tone="error">{{ grantProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="grantBusy" @click="grant = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="grantBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the service that binds the resource to a listener -->
    <AppDialog
      v-if="serviceForm"
      :open="true"
      :title="
        t('files.webdav.serviceTitle', { name: serviceForm.resource.service })
      "
      :close="t('common.cancel')"
      size="md"
      :busy="serviceBusy"
      @update:open="!$event && (serviceForm = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitService">
        <AppField v-slot="{ id }" :label="t('files.webdav.field.listen')">
          <AppInput
            :id="id"
            v-model="serviceForm.listen"
            name="davsvc-listen"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('files.webdav.field.host')">
          <AppInput
            :id="id"
            v-model="serviceForm.host"
            name="davsvc-host"
            autocomplete="off"
            autocapitalize="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('files.webdav.field.prefix')">
          <AppInput
            :id="id"
            v-model="serviceForm.prefix"
            name="davsvc-prefix"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppAlert v-if="svcProblem" tone="error">{{ svcProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="serviceBusy" @click="serviceForm = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="serviceBusy">{{
            t("common.save")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- the one step before a service is stored -->
    <ChangeReviewDialog
      :open="review !== null"
      :title="
        review
          ? review.kind === 'reader'
            ? t('files.webdav.grantTitle')
            : t('files.webdav.review.title', { service: review.service })
          : ''
      "
      :description="t('files.webdav.review.body')"
      :changes="review?.changes ?? []"
      :labels="reviewLabels"
      :values="reviewValues"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
  </template>
  <p v-else class="text-[13px] text-muted">
    {{ t("files.webdav.readonly") }}
  </p>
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
