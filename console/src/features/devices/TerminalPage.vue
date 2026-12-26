<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref } from "vue";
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
import PageHeader from "../../components/layout/PageHeader.vue";
import { formatMoment, clockFor } from "../overview/model";
import { useServices } from "../services/useServices";
import {
  cancelTerminal,
  executeTerminal,
  fetchTerminalStatus,
  issueTerminalTicket,
  previewTerminal,
  terminalProblem,
  type TerminalJob,
  type TerminalReview,
  type TerminalSessionView,
  type TerminalStatus,
} from "./terminal/model";
import { TerminalConnection } from "./terminal/socket";

/**
 * A shell on the instance. The instance prepares one of its profiles, the
 * owner reviews the start, and the shell runs in this page over a one-use
 * ticket. Nothing here survives the page: closing it closes the shell.
 */

const { t, locale } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);
const https = window.location.protocol === "https:";

const statusQuery = useQuery({
  queryKey: ["terminal"],
  queryFn: fetchTerminalStatus,
  refetchInterval: 30_000,
  retry: false,
  enabled: writable,
});
const status = computed<TerminalStatus | undefined>(
  () => statusQuery.data.value,
);

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["terminal"] });
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- starting a session ---------------------------------------------------------

const form = ref({ profile: "", rows: 24, cols: 80 });
const dimensions = computed(
  () =>
    Number.isInteger(form.value.rows) &&
    form.value.rows >= 2 &&
    form.value.rows <= 300 &&
    Number.isInteger(form.value.cols) &&
    form.value.cols >= 2 &&
    form.value.cols <= 500,
);

const review = ref<TerminalReview | null>(null);
const reviewProblem = ref("");
const reviewBusy = ref(false);

async function prepareStart(): Promise<void> {
  const current = status.value;
  if (!current?.available || busy.value) return;
  if (
    !current.profiles.some((p) => p.name === form.value.profile) ||
    !dimensions.value
  ) {
    notice.value = { tone: "error", text: t("devices.terminal.error.form") };
    return;
  }
  busy.value = true;
  reviewProblem.value = "";
  try {
    review.value = await previewTerminal({
      operation: "terminal.start",
      profile: form.value.profile,
      sessionId: "",
      version: current.version,
      rows: form.value.rows,
      cols: form.value.cols,
    });
  } catch (error) {
    notice.value = { tone: "error", text: t(terminalProblem(error)) };
  } finally {
    busy.value = false;
  }
}

async function prepareStop(session: TerminalSessionView): Promise<void> {
  const current = status.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    review.value = await previewTerminal({
      operation: "terminal.stop",
      profile: "",
      sessionId: session.id,
      version: current.version,
      rows: 0,
      cols: 0,
    });
  } catch (error) {
    notice.value = { tone: "error", text: t(terminalProblem(error)) };
  } finally {
    busy.value = false;
  }
}

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || reviewBusy.value) return;
  reviewBusy.value = true;
  reviewProblem.value = "";
  let job: TerminalJob;
  try {
    job = await executeTerminal(current);
  } catch (error) {
    reviewProblem.value = t(terminalProblem(error));
    reviewBusy.value = false;
    return;
  }
  review.value = null;
  reviewBusy.value = false;
  if (current.operation === "terminal.stop" && job.status === "succeeded")
    disconnect();
  notice.value =
    job.status === "succeeded"
      ? { tone: "notice", text: t("devices.terminal.result.applied") }
      : {
          tone: "error",
          text: t("devices.terminal.result.failed", { code: job.code }),
        };
  await refresh();
}

async function dismissReview(): Promise<void> {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !reviewBusy.value)
    await cancelTerminal(current.id).catch(() => undefined);
}

// ---- connecting -----------------------------------------------------------------

const connected = ref(false);
const connecting = ref(false);
const sessionLabel = ref("");
const message = ref("");
const host = ref<HTMLElement | null>(null);
const resizeForm = ref({ rows: 24, cols: 80 });

// The renderer arrives from its own library; the page uses the parts above.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type XTerm = any;
let renderer: XTerm | null = null;
let connection: TerminalConnection | null = null;
let keepMountTimer: number | undefined;

function endConnection(): void {
  window.clearInterval(keepMountTimer);
  connection = null;
  renderer = null;
  connected.value = false;
  if (host.value) host.value.textContent = "";
}

function disconnect(): void {
  const active = connection;
  connection = null;
  active?.close();
  endConnection();
}

async function connect(session: TerminalSessionView): Promise<void> {
  const current = status.value;
  if (!current || busy.value || connecting.value || connected.value) return;
  if (
    !current.sessions.some((s) => s.id === session.id && s.runtime === "ready")
  )
    return;
  connecting.value = true;
  notice.value = null;
  message.value = t("devices.terminal.connecting");
  try {
    const ticket = await issueTerminalTicket(session.id);
    if (
      ticket.sessionId !== session.id ||
      Date.parse(ticket.expires) <= Date.now()
    )
      throw new Error("terminal_ticket_invalid");
    const { Terminal } = await import("@xterm/xterm");
    await import("@xterm/xterm/css/xterm.css");
    await nextTick();
    if (!host.value) throw new Error("terminal_unavailable");
    const style = getComputedStyle(host.value);
    const instance = new Terminal({
      rows: form.value.rows,
      cols: form.value.cols,
      scrollback: 2000,
      convertEol: false,
      allowProposedApi: false,
      theme: {
        background: style.getPropertyValue("--surface").trim() || "",
        foreground: style.getPropertyValue("--ink").trim() || "",
        cursor: style.getPropertyValue("--ink").trim() || "",
      },
    });
    renderer = instance;
    // The terminal's DOM lives in a wrapper created outside Vue's render.
    // A re-render may replace the host element; the watcher below carries
    // the wrapper (with the whole shell) back into whichever element is
    // current, so the session's output is never lost mid-run.
    const mount = document.createElement("div");
    mount.dataset.termMount = "1";
    host.value.appendChild(mount);
    instance.open(mount);

    resizeForm.value = { rows: form.value.rows, cols: form.value.cols };
    keepMountTimer = window.setInterval(() => {
      const current = host.value;
      if (!current) return;
      if (mount.parentElement !== current) current.appendChild(mount);
    }, 500);
    const live = new TerminalConnection(
      window.location.origin,
      ticket.token,
      {
        write: (bytes) => instance.write(bytes),
        dispose: () => {
          instance.dispose();
          if (host.value) host.value.textContent = "";
        },
      },
      () => {
        // The instance answered the ticket; the shell is here now.
        connected.value = true;
        connecting.value = false;
        sessionLabel.value = `${session.profile} · ${session.id.slice(0, 8)}…`;
        message.value = "";
        instance.focus();
      },
      () => {
        const wasLive = connected.value;
        if (connection === live) endConnection();
        connecting.value = false;
        if (wasLive) message.value = t("devices.terminal.closed");
      },
    );
    connection = live;
    instance.onData((data) => {
      if (connection !== live || !connected.value) return;
      if (!live.input(data)) disconnect();
    });
    instance.onResize(({ rows, cols }) => {
      if (connection !== live || !connected.value) return;
      live.resize(rows, cols);
    });
  } catch (error) {
    disconnect();
    message.value = "";
    notice.value = {
      tone: "error",
      text: t(
        error instanceof Error && error.message === "terminal_ticket_invalid"
          ? "devices.terminal.error.ticket"
          : terminalProblem(error),
      ),
    };
  } finally {
    connecting.value = false;
  }
}

function applyResize(): void {
  const rows = resizeForm.value.rows;
  const cols = resizeForm.value.cols;
  if (!connected.value || !connection) return;
  if (!connection.resize(rows, cols)) return;
  renderer?.resize(cols, rows);
}

onBeforeUnmount(disconnect);

const clock = computed(() => clockFor(locale.value, new Date()));
const reviewExpiry = computed(() =>
  review.value ? formatMoment(review.value.expires, clock.value) : "",
);

const columns = computed<Column[]>(() => [
  {
    key: "profile",
    label: t("devices.terminal.column.profile"),
    truncate: true,
  },
  {
    key: "id",
    label: t("devices.terminal.column.id"),
    width: "140px",
    phone: false,
  },
  {
    key: "runtime",
    label: t("devices.terminal.column.state"),
    width: "120px",
  },
  {
    key: "actions",
    label: t("devices.terminal.column.actions"),
    width: "160px",
    phone: false,
  },
]);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("devices.terminal.title") }}</template>
    <template #description>{{ t("devices.terminal.description") }}</template>
    <template v-if="connected" #actions>
      <AppButton @click="disconnect">
        {{ t("devices.terminal.disconnect") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>
  <AppAlert v-if="statusQuery.error.value && writable" tone="error">
    {{ t(terminalProblem(statusQuery.error.value)) }}
  </AppAlert>
  <p
    v-else-if="statusQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-if="writable && status">
    <AppAlert v-if="!https" tone="notice">
      {{ t("devices.terminal.httpsRequired") }}
    </AppAlert>

    <!-- the shell, once it is here -->
    <AppCard
      v-if="connected || connecting"
      :title="t('devices.terminal.shell')"
    >
      <template #badge>
        <span class="font-mono text-xs text-muted">{{ sessionLabel }}</span>
      </template>
      <div ref="host" class="host" :aria-label="t('devices.terminal.shell')" />
      <p v-if="connecting" role="status" class="text-sm text-muted">
        {{ message }}
      </p>
      <form
        v-if="connected"
        class="resize mt-3 grid gap-3 sm:grid-cols-3 sm:items-end"
        novalidate
        @submit.prevent="applyResize"
      >
        <AppField v-slot="{ id }" :label="t('devices.terminal.rows')">
          <AppInput
            :id="id"
            v-model.number="resizeForm.rows"
            name="terminal-resize-rows"
            inputmode="numeric"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('devices.terminal.cols')">
          <AppInput
            :id="id"
            v-model.number="resizeForm.cols"
            name="terminal-resize-cols"
            inputmode="numeric"
          />
        </AppField>
        <AppButton type="submit">{{ t("devices.terminal.resize") }}</AppButton>
      </form>
    </AppCard>

    <!-- what may start -->
    <AppCard v-if="status.available" :title="t('devices.terminal.start')">
      <template #badge>
        <span class="count tnum">{{ status.remaining }}</span>
      </template>
      <p class="px-5 pt-4 text-[13px] text-muted">
        {{ t("devices.terminal.explainer", { isolation: status.isolation }) }}
      </p>
      <form
        class="grid gap-4 px-5 pt-4"
        novalidate
        @submit.prevent="prepareStart"
      >
        <div class="grid gap-3 sm:grid-cols-3 sm:items-start">
          <AppField v-slot="{ id }" :label="t('devices.terminal.profile')">
            <AppSelect
              :id="id"
              v-model="form.profile"
              name="terminal-profile"
              :label="t('devices.terminal.profile')"
              fill
            >
              <option
                v-for="p in status.profiles"
                :key="p.name"
                :value="p.name"
              >
                {{ p.name }}
              </option>
            </AppSelect>
          </AppField>
          <AppField v-slot="{ id }" :label="t('devices.terminal.rows')">
            <AppInput
              :id="id"
              v-model.number="form.rows"
              name="terminal-rows"
              inputmode="numeric"
            />
          </AppField>
          <AppField v-slot="{ id }" :label="t('devices.terminal.cols')">
            <AppInput
              :id="id"
              v-model.number="form.cols"
              name="terminal-cols"
              inputmode="numeric"
            />
          </AppField>
        </div>
        <div class="flex justify-end">
          <AppButton
            type="submit"
            variant="primary"
            :disabled="status.remaining === 0 || busy || !https"
            :loading="busy"
          >
            {{ t("devices.terminal.prepare") }}
          </AppButton>
        </div>
      </form>
    </AppCard>
    <AppAlert v-else tone="notice">
      {{ t("devices.terminal.unavailable") }}
    </AppAlert>

    <!-- what runs -->
    <AppCard :title="t('devices.terminal.sessions')">
      <template #badge>
        <span class="count tnum">{{ status.sessions.length }}</span>
      </template>
      <AppTable
        v-if="status.sessions.length"
        class="pt-2"
        :label="t('devices.terminal.sessions')"
        :columns="columns"
        :rows="status.sessions"
        :row-key="(row: TerminalSessionView) => row.id"
        :titles="{ profile: (row: TerminalSessionView) => row.profile }"
      >
        <template #cell-profile="{ row }">
          <span class="block max-w-full truncate font-mono text-[13px]">
            {{ row.profile }}
          </span>
        </template>
        <template #cell-id="{ row }">
          <span class="font-mono text-xs">{{ row.id.slice(0, 12) }}…</span>
        </template>
        <template #cell-runtime="{ row }">
          <AppStatus
            :tone="
              row.runtime === 'ready'
                ? 'ok'
                : row.runtime === 'closed'
                  ? 'muted'
                  : 'warn'
            "
          >
            {{ t(`devices.terminal.runtime.${row.runtime}`, row.runtime) }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex items-center gap-1.5">
            <AppButton
              size="sm"
              :disabled="row.runtime !== 'ready' || busy || connected || !https"
              @click="connect(row)"
            >
              {{ t("devices.terminal.connect") }}
            </AppButton>
            <AppButton
              size="sm"
              :disabled="row.runtime !== 'ready' || busy"
              @click="prepareStop(row)"
            >
              {{ t("devices.terminal.stop") }}
            </AppButton>
          </div>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("devices.terminal.empty") }}</AppEmptyState>
    </AppCard>
  </template>
  <p v-else-if="writable" class="text-[13px] text-muted">
    {{ t("common.error.generic") }}
  </p>
  <p v-else class="text-[13px] text-muted">
    {{ t("devices.terminal.readonly") }}
  </p>

  <!-- starting or stopping one session, reviewed -->
  <AppDialog
    v-if="review"
    :open="review !== null"
    :title="
      t(
        review.operation === 'terminal.start'
          ? 'devices.terminal.review.startTitle'
          : 'devices.terminal.review.stopTitle',
      )
    "
    :close="t('common.cancel')"
    size="md"
    :busy="reviewBusy"
    @update:open="!$event && !reviewBusy && dismissReview()"
  >
    <div class="grid gap-3">
      <template v-if="review.operation === 'terminal.start'">
        <p class="text-sm">{{ t("devices.terminal.review.startBody") }}</p>
        <p class="font-mono text-[13px]">{{ review.profile.name }}</p>
        <p class="break-all font-mono text-xs text-muted">
          {{ review.profile.programSHA256 }}
        </p>
        <p class="text-[13px] text-muted">
          {{
            t("devices.terminal.review.binding", {
              binding: review.profile.binding,
            })
          }}
        </p>
      </template>
      <p v-else class="text-sm">
        {{ t("devices.terminal.review.stopBody") }}
      </p>
      <p class="text-xs text-muted">
        {{ t("devices.terminal.review.until", { until: reviewExpiry }) }}
      </p>
      <AppAlert v-if="reviewProblem" tone="error">{{ reviewProblem }}</AppAlert>
      <div class="flex justify-end gap-2">
        <AppButton :disabled="reviewBusy" @click="dismissReview">{{
          t("common.cancel")
        }}</AppButton>
        <AppButton
          type="button"
          :variant="review.operation === 'terminal.stop' ? 'danger' : 'primary'"
          :loading="reviewBusy"
          @click="applyReview"
        >
          {{ t("devices.terminal.review.apply") }}
        </AppButton>
      </div>
    </div>
  </AppDialog>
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
.host {
  min-height: 18rem;
  border-radius: 10px;
  background: var(--surface);
  padding: 4px;
}
.resize {
  border-top: 1px solid var(--hair);
  padding-top: 12px;
}
</style>
