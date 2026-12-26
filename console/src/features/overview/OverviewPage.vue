<script setup lang="ts">
import { computed, onUnmounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppAttentionStrip from "../../components/ui/AppAttentionStrip.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppIcon from "../../components/ui/AppIcon.vue";
import AppIconButton from "../../components/ui/AppIconButton.vue";
import AppKpiTile from "../../components/ui/AppKpiTile.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import type { IconName } from "../../components/ui/icons";
import PageHeader from "../../components/layout/PageHeader.vue";
import {
  attentionItems,
  clockFor,
  formatMoment,
  formatMomentOrNull,
  jobAction,
  jobModule,
  jobResult,
  serviceState,
  type OverviewJob,
  type OverviewService,
} from "./model";
import { useOverview } from "./useOverview";
import { kindRoute } from "../services/model";

const { t, te, locale } = useI18n();
const { data, isPending, error, refetch } = useOverview();

// Times read in the interface language, against the real now.
const clock = computed(() => clockFor(locale.value, new Date()));
const checkedAt = computed(() =>
  data.value ? formatMoment(data.value.observedAt, clock.value) : "",
);
const addressAt = computed(() =>
  formatMomentOrNull(data.value?.publicAddressAt ?? null, clock.value),
);

// The strip names two things until asked for all of them.
const attention = computed(() => attentionItems(data.value?.attention ?? []));
const showAll = ref(false);
const visibleAttention = computed(() =>
  showAll.value ? attention.value : attention.value.slice(0, 2),
);
const servicesNeedingAttention = computed(
  () =>
    (data.value?.attention ?? []).filter((item) =>
      item.message.startsWith("service_"),
    ).length,
);

const said = (one: string, other: string, count: number) =>
  t(count === 1 ? one : other, { count });

const copied = ref(false);
let copiedTimer: ReturnType<typeof setTimeout> | undefined;
onUnmounted(() => clearTimeout(copiedTimer));
async function copyAddress(): Promise<void> {
  const address = data.value?.publicAddress;
  if (!address) return;
  try {
    await navigator.clipboard.writeText(address);
    copied.value = true;
    copiedTimer = setTimeout(() => void (copied.value = false), 2000);
  } catch {
    // The browser refused: the address stays on screen to copy by hand.
  }
}

const serviceColumns = computed<Column[]>(() => [
  { key: "name", label: t("overview.services.service"), truncate: true },
  { key: "state", label: t("overview.services.status"), width: "120px" },
  { key: "details", label: t("overview.services.details"), truncate: true },
  {
    key: "view",
    label: t("overview.services.actions"),
    width: "84px",
    align: "end",
    phone: false,
  },
]);
const jobColumns = computed<Column[]>(() => [
  { key: "at", label: t("overview.jobs.time"), width: "120px" },
  {
    key: "module",
    label: t("overview.jobs.module"),
    width: "22%",
    truncate: true,
  },
  { key: "action", label: t("overview.jobs.content"), truncate: true },
  {
    key: "result",
    label: t("overview.jobs.result"),
    width: "88px",
    align: "end",
  },
]);

const stateOf = (service: OverviewService) => serviceState(service);
const resultOf = (job: OverviewJob) => jobResult(job.status);
const serviceName = (service: OverviewService) => service.name;
const detailsOf = (service: OverviewService) =>
  `${service.kind} · ${t(service.enabled ? "overview.details.enabled" : "overview.details.disabled")}`;
// The module a job belongs to in the navigation's words; an unknown one as its
// code. Configuration jobs reach the snapshot with their operation redacted,
// as the state endpoint has always redacted them: such a row shows a dash.
const moduleOf = (operation: string) => {
  if (!operation) return "—";
  const key = jobModule(operation);
  return key && te(key) ? t(key) : operation.split(/[.-]/)[0];
};
const actionOf = (job: OverviewJob) => {
  if (!job.operation) return "—";
  return job.serviceName
    ? `${job.serviceName} · ${jobAction(job.operation)}`
    : jobAction(job.operation);
};

// A shortcut goes to this console once its module has moved over, and to the
// current console until then.
const quickActions = computed<
  { icon: IconName; label: string; to?: { name: string } }[]
>(() => [
  {
    icon: "arrowLeftRight",
    label: t("overview.quick.portForwarding"),
    to: { name: "forwarding" },
  },
  {
    icon: "shieldCheck",
    label: t("overview.quick.certificate"),
    to: { name: "certificates" },
  },
  {
    icon: "terminal",
    label: t("overview.quick.terminal"),
    to: { name: "terminal" },
  },
  {
    icon: "calendarClock",
    label: t("overview.quick.schedule"),
    to: { name: "schedules" },
  },
]);

const routeOf = kindRoute;
</script>

<template>
  <PageHeader>
    <template #title>{{ t("shell.nav.overview") }}</template>
    <template v-if="data" #description>
      {{ t("overview.lastChecked", { time: checkedAt }) }}
    </template>
    <template #actions>
      <AppButton :to="{ name: 'terminal' }">{{
        t("overview.openTerminal")
      }}</AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">
    {{ t("overview.loadFailed") }}
    <AppButton size="sm" @click="refetch()">{{ t("common.retry") }}</AppButton>
  </AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("overview.loading") }}
  </p>

  <template v-else-if="data">
    <AppAttentionStrip
      v-if="attention.length"
      :expanded="showAll"
      @toggle="showAll = !showAll"
    >
      <template #title>
        {{
          said(
            "overview.attention.titleOne",
            "overview.attention.title",
            attention.length,
          )
        }}
      </template>
      <AppStatus
        v-for="(item, index) in visibleAttention"
        :key="index"
        :tone="item.tone"
      >
        {{ t(item.key, item.named) }}
      </AppStatus>
      <template #action>
        {{
          showAll
            ? t("overview.attention.showFewer")
            : t("overview.attention.showAll")
        }}
      </template>
    </AppAttentionStrip>

    <div class="kpis">
      <AppKpiTile mono>
        <template #title>{{ t("overview.kpi.publicAddress") }}</template>
        <template v-if="data.publicAddress" #actions>
          <AppIconButton
            size="sm"
            :label="copied ? t('overview.copied') : t('overview.copyAddress')"
            @click="copyAddress"
          >
            <AppIcon :name="copied ? 'check' : 'copy'" />
          </AppIconButton>
        </template>
        <template #value>{{
          data.publicAddress || t("overview.kpi.notObserved")
        }}</template>
        <template #note>
          {{
            addressAt
              ? t("overview.kpi.updated", { time: addressAt })
              : t("overview.kpi.neverObserved")
          }}
        </template>
      </AppKpiTile>

      <AppKpiTile>
        <template #title>{{ t("overview.kpi.services") }}</template>
        <template #value>
          {{ data.counts.running
          }}<span class="dim">/ {{ data.counts.services }}</span>
        </template>
        <template #note>
          <template v-if="data.services.length === 0">{{
            t("overview.kpi.noServices")
          }}</template>
          <template v-else-if="servicesNeedingAttention">
            <span
              aria-hidden="true"
              class="size-1.5 shrink-0 rounded-full bg-warn shadow-[0_0_0_3px_color-mix(in_srgb,var(--warn)_18%,transparent)]"
            />
            {{
              said(
                "overview.kpi.oneNeedsAttention",
                "overview.kpi.needsAttention",
                servicesNeedingAttention,
              )
            }}
          </template>
          <template v-else>
            <span
              aria-hidden="true"
              class="size-1.5 shrink-0 rounded-full bg-ok shadow-[0_0_0_3px_color-mix(in_srgb,var(--ok)_18%,transparent)]"
            />
            {{ t("overview.kpi.allWell") }}
          </template>
        </template>
      </AppKpiTile>

      <AppKpiTile class="kpi-wide">
        <template #title>{{ t("overview.kpi.jobsToday") }}</template>
        <template #value>{{ data.counts.todayJobs }}</template>
        <template #note>
          <template v-if="data.counts.failedJobs">
            <span
              aria-hidden="true"
              class="size-1.5 shrink-0 rounded-full bg-bad shadow-[0_0_0_3px_color-mix(in_srgb,var(--bad)_18%,transparent)]"
            />
            {{
              said(
                "overview.kpi.oneFailed",
                "overview.kpi.failed",
                data.counts.failedJobs,
              )
            }}
          </template>
          <template v-else-if="data.counts.todayJobs === 0">{{
            t("overview.kpi.noJobs")
          }}</template>
          <template v-else>
            <span
              aria-hidden="true"
              class="size-1.5 shrink-0 rounded-full bg-ok shadow-[0_0_0_3px_color-mix(in_srgb,var(--ok)_18%,transparent)]"
            />
            {{ t("overview.kpi.allSucceeded") }}
          </template>
        </template>
      </AppKpiTile>
    </div>

    <div class="cols">
      <div class="col col-main">
        <AppCard :title="t('overview.services.title')">
          <template #badge>
            <span class="count">{{ data.services.length }}</span>
          </template>
          <template v-if="data.services.length" #actions>
            <RouterLink class="linkbtn" :to="{ name: 'services' }">{{
              t("overview.services.all")
            }}</RouterLink>
          </template>
          <AppTable
            v-if="data.services.length"
            :label="t('overview.services.title')"
            :columns="serviceColumns"
            :rows="data.services"
            :row-key="serviceName"
            :titles="{ name: serviceName, details: detailsOf }"
          >
            <template #cell-name="{ row }">
              <span class="font-medium">{{ row.name }}</span>
            </template>
            <template #cell-state="{ row }">
              <AppStatus :tone="stateOf(row).tone">
                {{ t(`overview.state.${stateOf(row).label}`) }}
              </AppStatus>
            </template>
            <template #cell-details="{ row }">{{ detailsOf(row) }}</template>
            <template #cell-view="{ row }">
              <!-- Most kinds have their page here now. -->
              <RouterLink
                v-if="routeOf(row.kind)"
                class="linkbtn"
                :to="{ name: routeOf(row.kind) }"
                >{{ t("overview.services.view") }}</RouterLink
              >
              <a v-else class="linkbtn" href="/legacy/">{{
                t("overview.services.view")
              }}</a>
            </template>
          </AppTable>
          <AppEmptyState v-else>
            {{ t("overview.services.empty") }}
            <a
              class="text-accent-text underline underline-offset-4"
              href="/legacy/"
            >
              {{ t("overview.services.create") }}
            </a>
          </AppEmptyState>
        </AppCard>

        <AppCard :title="t('overview.jobs.title')">
          <template v-if="data.jobs.length" #actions>
            <a class="linkbtn" href="/legacy/">{{ t("overview.jobs.all") }}</a>
          </template>
          <AppTable
            v-if="data.jobs.length"
            :label="t('overview.jobs.title')"
            :columns="jobColumns"
            :rows="data.jobs"
            :row-key="(job: OverviewJob) => job.id"
            :titles="{
              module: (job: OverviewJob) => moduleOf(job.operation),
              action: actionOf,
            }"
          >
            <template #cell-at="{ row }">
              <span class="tnum font-mono text-[13px] text-muted">
                {{ formatMoment(row.at, clock) }}
              </span>
            </template>
            <template #cell-module="{ row }">{{
              moduleOf(row.operation)
            }}</template>
            <template #cell-action="{ row }">
              <span class="font-mono text-[13px]">{{ actionOf(row) }}</span>
            </template>
            <template #cell-result="{ row }">
              <AppStatus :tone="resultOf(row).tone">
                {{ t(`overview.result.${resultOf(row).label}`) }}
              </AppStatus>
            </template>
          </AppTable>
          <AppEmptyState v-else>{{ t("overview.jobs.empty") }}</AppEmptyState>
        </AppCard>
      </div>

      <aside class="col col-side">
        <AppCard :title="t('overview.todo.title')">
          <template #badge>
            <span class="count">{{ attention.length }}</span>
          </template>
          <ul v-if="attention.length" class="att">
            <li v-for="(item, index) in attention" :key="index">
              <AppStatus :tone="item.tone" halo>{{
                t(item.key, item.named)
              }}</AppStatus>
              <a
                class="inline-flex h-7 items-center rounded-[6px] border border-line bg-surface px-2.5 text-[13px] font-medium whitespace-nowrap text-ink hover:bg-raised"
                href="/legacy/"
              >
                {{ t("overview.todo.view") }}
              </a>
            </li>
          </ul>
          <AppEmptyState v-else>{{ t("overview.todo.empty") }}</AppEmptyState>
        </AppCard>

        <AppCard :title="t('overview.quick.title')">
          <ul class="quick">
            <li v-for="action in quickActions" :key="action.label">
              <RouterLink v-if="action.to" :to="action.to">
                <span class="qic"><AppIcon :name="action.icon" /></span>
                <span>{{ action.label }}</span>
              </RouterLink>
              <a v-else href="/legacy/">
                <span class="qic"><AppIcon :name="action.icon" /></span>
                <span>{{ action.label }}</span>
              </a>
            </li>
          </ul>
        </AppCard>
      </aside>
    </div>
  </template>
</template>

<style scoped>
/*
 * Layout follows the width of the page container, not of the window. Two
 * columns only while there is room for them; at medium widths the two side
 * cards sit side by side, stretched to one height, between the two tables.
 */
.kpis {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
}
.cols {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 300px;
  gap: 16px;
  align-items: start;
}
.col {
  display: grid;
  gap: 16px;
  min-width: 0;
}
.dim {
  margin-left: 3px;
  font-size: 15px;
  font-weight: 500;
  color: var(--muted);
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
.linkbtn {
  display: inline-flex;
  align-items: center;
  gap: 2px;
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
.att {
  padding: 0;
  margin: 0;
  list-style: none;
}
.att li {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 2px 12px;
  padding: 12px 16px 12px 20px;
}
.att li + li {
  border-top: 1px solid var(--hair);
}
.quick {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
  padding: 12px;
  margin: 0;
  list-style: none;
}
.quick a {
  display: flex;
  min-height: 88px;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 10px 6px;
  border: 1px solid var(--hair);
  border-radius: 10px;
  font-size: 13px;
  font-weight: 500;
  text-align: center;
  color: var(--ink);
  transition: background-color 120ms ease-out;
}
.quick a:hover {
  background: var(--raised);
}
.qic {
  display: grid;
  width: 32px;
  height: 32px;
  place-items: center;
  border-radius: 9px;
  background: var(--selected);
  color: var(--accent-text);
}

@container page (max-width: 1020px) {
  .cols {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    align-items: stretch;
  }
  .cols > .col {
    display: contents;
  }
  .col-side > * {
    order: 1;
  }
  .col-main > :nth-child(1) {
    grid-column: 1 / -1;
  }
  .col-main > :nth-child(2) {
    grid-column: 1 / -1;
    order: 2;
  }
}
/* Three figures: two side by side, the third taking the whole row under them. */
@container page (max-width: 1000px) {
  .kpis {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .kpi-wide {
    grid-column: 1 / -1;
  }
}
@container page (max-width: 560px) {
  .kpis,
  .cols {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
