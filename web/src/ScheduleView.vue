<script setup lang="ts">
import {
  computed,
  reactive,
  ref,
  watch,
  onMounted,
  onUnmounted,
  nextTick,
} from "vue";
import { api, APIError, authenticationTransaction, type State } from "./api";
import {
  ScheduleApproval,
  scheduleDraft,
  scheduleField,
  editScheduleExpiry,
  scheduleReasonKey,
  scheduleRuntimeKey,
  scheduleSpec,
  loadSchedule,
  type ScheduleList,
  type ScheduleSpec,
  type SchedulePlan,
  type ScheduleReceipt,
  type ScheduleRecovery,
} from "./schedule-model";
import { ReadEpoch } from "./request-gate";
import { pageSlice } from "./navigation-model";
import ApprovalReview from "./ApprovalReview.vue";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  state: State;
  active: boolean;
  blocked: boolean;
  recovery: ScheduleRecovery | null;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  recovery: [ScheduleRecovery | null];
  refresh: [];
  unauthorized: [];
}>();
const t = (k: MessageKey) => messages[props.locale][k];
const owner = computed(() => props.state.canManageSchedules === true);
const approval = reactive(new ScheduleApproval());
if (props.recovery) approval.restore(props.recovery);
const draft = reactive(scheduleDraft()),
  list = ref<ScheduleList | null>(null),
  busy = ref(false),
  reading = ref(false),
  error = ref(""),
  notice = ref(false),
  tried = ref(false),
  validationNow = ref(Date.now()),
  selected = ref(""),
  runPage = ref(1);
const taskTable = ref<HTMLDivElement>();
const gate = new ReadEpoch();
let alive = true,
  focusEpoch = 0;
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    busy.value ||
    reading.value ||
    approval.unknown ||
    props.state.writeBlocked ||
    list.value?.status !== "ready" ||
    !owner.value,
);
const field = computed(() =>
  tried.value ? scheduleField(draft, validationNow.value) : null,
);
const runs = computed(() =>
  pageSlice(list.value?.runs ?? [], runPage.value, 10),
);
const errorText = computed(() =>
  t(
    error.value === "schedule_receipt_missing"
      ? "scheduleReceiptMissing"
      : error.value === "schedule_blocked"
        ? "scheduleBlocked"
        : error.value === "schedule_busy"
          ? "scheduleBusy"
          : error.value === "schedule_identity_required"
            ? "scheduleIdentity"
            : error.value === "invalid_schedule"
              ? "scheduleInvalid"
              : error.value in messages.en
                ? (error.value as MessageKey)
                : "scheduleFailed",
  ),
);
const date = (s: string) => {
  const value = Date.parse(s);
  return Number.isFinite(value)
    ? new Intl.DateTimeFormat(formatLocale(props.locale), {
        dateStyle: "medium",
        timeStyle: "medium",
      }).format(value)
    : s;
};
const invalid = (name: string) => field.value === name;
const described = (name: string) =>
  invalid(name) ? "schedule-help schedule-error" : "schedule-help";
function request<T>(path: string, body?: unknown) {
  return authenticationTransaction(
    () => api<T>("schedules" + (path ? "/" + path : ""), body),
    () => alive && props.active,
  );
}
function report(e: unknown) {
  error.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error
        ? e.message
        : "scheduleFailed";
  if (error.value === "unauthorized") emit("unauthorized");
}
function focused(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function lease() {
  return {
    epoch: focusEpoch,
    owned:
      !!document
        .getElementById("schedule-review")
        ?.contains(document.activeElement) ||
      document.activeElement?.id === "schedule-receipt",
  };
}
async function restore(l: ReturnType<typeof lease>, id: string) {
  await nextTick();
  if (
    alive &&
    props.active &&
    l.owned &&
    l.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
async function read() {
  if (!props.active) return;
  const epoch = gate.begin();
  reading.value = true;
  try {
    const v = await request<ScheduleList>("");
    if (!alive || !props.active || !gate.accepts(epoch)) return;
    list.value = v;
    runPage.value = pageSlice(v.runs, runPage.value, 10).page;
  } catch (e) {
    if (alive && props.active && gate.accepts(epoch)) report(e);
  } finally {
    if (alive && gate.accepts(epoch)) reading.value = false;
  }
}
function select(spec: ScheduleSpec, copy = false) {
  if (held.value || approval.plan) return;
  Object.assign(draft, loadSchedule(spec));
  selected.value = copy ? "" : spec.name;
  if (copy) {
    draft.name = "";
    draft.enabled = false;
  }
  tried.value = false;
  error.value = "";
  void nextTick(() => {
    if (!alive || !props.active) return;
    document.getElementById("schedule-name")?.focus();
    if (taskTable.value) taskTable.value.scrollLeft = 0;
  });
}
function fresh() {
  if (held.value || approval.plan) return;
  Object.assign(draft, scheduleDraft());
  selected.value = "";
  tried.value = false;
  error.value = "";
  void nextTick(() => document.getElementById("schedule-name")?.focus());
}
async function preview() {
  if (held.value || approval.plan || !list.value) return;
  validationNow.value = Date.now();
  tried.value = true;
  if (field.value) {
    error.value = "invalid_schedule";
    document.getElementById("schedule-" + field.value)?.focus();
    return;
  }
  const spec = scheduleSpec(draft);
  const expected = {
    version: list.value.version,
    configVersion: props.state.version,
    spec,
    before:
      list.value.items.find((i) => i.spec.name === spec.name)?.spec ?? null,
  };
  const epoch = gate.begin();
  busy.value = true;
  error.value = "";
  notice.value = false;
  try {
    const p = await request<SchedulePlan>("preview", {
      version: expected.version,
      spec,
    });
    if (!alive || !props.active || !gate.accepts(epoch)) return;
    approval.review(p, crypto.randomUUID(), expected);
    await nextTick();
    document.getElementById("schedule-review")?.focus();
  } catch (e) {
    if (alive && props.active && gate.accepts(epoch)) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
async function cancel() {
  if (held.value || !approval.plan) return;
  const l = lease(),
    identity = props.state.identityVersion;
  busy.value = true;
  error.value = "";
  let done = false;
  try {
    await request("cancel", { planId: approval.plan.id });
    if (alive && props.active && identity === props.state.identityVersion) {
      approval.clear();
      done = true;
    }
  } catch (e) {
    if (alive && identity === props.state.identityVersion) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      if (done) await restore(l, "schedule-preview");
    }
  }
}
async function execute() {
  if (held.value || !approval.plan) return;
  let payload;
  try {
    payload = approval.execution();
  } catch (e) {
    report(e);
    if (error.value === "plan_expired") approval.clear();
    return;
  }
  const l = lease(),
    identity = props.state.identityVersion;
  busy.value = true;
  error.value = "";
  emit("recovery", approval.recovery());
  emit("receipt", payload.planId);
  try {
    const r = await request<ScheduleReceipt>("execute", {
      ...payload,
      confirm: true,
    });
    if (!alive) return;
    if (identity !== props.state.identityVersion) {
      approval.unknown = true;
      return;
    }
    if (approval.resolve(r)) {
      selected.value = draft.name;
      emit("recovery", null);
      emit("receipt", "");
      notice.value = true;
      await read();
    } else {
      approval.unknown = true;
      error.value = "outcome_unknown";
    }
  } catch (e) {
    if (!alive) return;
    const code =
      e instanceof APIError ? e.code : e instanceof Error ? e.message : "";
    if (
      [
        "forbidden",
        "unauthorized",
        "approval_binding",
        "plan_expired",
        "plan_missing",
        "config_conflict",
        "invalid_key",
        "invalid_schedule",
        "schedule_identity_required",
        "confirmation_required",
        "authentication_superseded",
        "login_unavailable",
      ].includes(code)
    ) {
      approval.clear();
      emit("recovery", null);
      emit("receipt", "");
    } else approval.unknown = true;
    report(e);
  } finally {
    if (alive) {
      busy.value = false;
      await restore(l, approval.plan ? "schedule-review" : "schedule-preview");
    }
  }
}
async function receipt() {
  if (!approval.unknown || !approval.plan || busy.value || !props.active)
    return;
  const l = lease(),
    identity = props.state.identityVersion;
  busy.value = true;
  error.value = "";
  let done = false;
  try {
    const r = await request<ScheduleReceipt>("receipt", {
      planId: approval.plan.id,
      key: approval.key,
    });
    if (!alive || !props.active || identity !== props.state.identityVersion)
      return;
    if (approval.resolve(r)) {
      done = true;
      notice.value = true;
      emit("recovery", null);
      emit("receipt", "");
      await read();
    } else error.value = "outcome_unknown";
  } catch (e) {
    if (alive && props.active && identity === props.state.identityVersion)
      report(e);
  } finally {
    if (alive) {
      busy.value = false;
      if (done) await restore(l, "schedule-preview");
    }
  }
}
watch(
  [busy, () => approval.unknown, () => approval.plan],
  () => emit("mutation-state", busy.value, approval.unknown, !!approval.plan),
  { immediate: true },
);
watch(
  [
    () => props.active,
    () => props.state.version,
    () => props.state.identityVersion,
  ],
  () => {
    gate.invalidate();
    reading.value = false;
    if (!approval.unknown && !busy.value) approval.clear();
    if (props.active) void read();
  },
);
onMounted(() => {
  document.addEventListener("focusin", focused);
  if (props.active) void read();
});
onUnmounted(() => {
  alive = false;
  gate.invalidate();
  document.removeEventListener("focusin", focused);
});
</script>
<template>
  <div>
    <section class="surface" data-orb-avoid>
      <h2 id="schedule-heading" tabindex="-1">{{ t("schedule") }}</h2>
      <p>{{ t("schedulePassive") }}</p>
      <p id="schedule-help" class="caption">{{ t("scheduleRules") }}</p>
      <p v-if="error" id="schedule-error" class="feedback danger" role="alert">
        {{ errorText }}
      </p>
      <p v-if="list?.status === 'blocked'" class="danger" role="alert">
        {{ t("scheduleBlocked") }}
      </p>
      <p role="status" aria-live="polite">
        {{ busy || reading ? t("pending") : notice ? t("succeeded") : "" }}
      </p>
      <button :disabled="busy || reading" @click="read">
        {{ t("refresh") }}
      </button>
      <p v-if="list && !list.items.length && !reading">
        {{ t("scheduleEmpty") }}
      </p>
      <div
        ref="taskTable"
        v-if="list?.items.length"
        class="table-scroll"
        :aria-busy="reading"
      >
        <table>
          <thead>
            <tr>
              <th>{{ t("scheduleName") }}</th>
              <th>{{ t("accessService") }}</th>
              <th>{{ t("status") }}</th>
              <th>{{ t("scheduleNext") }}</th>
              <th v-if="owner">{{ t("scheduleSelect") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in list.items" :key="item.spec.name">
              <td class="technical-wrap">{{ item.spec.name }}</td>
              <td class="technical-wrap">{{ item.spec.service }}</td>
              <td>
                {{ t(("schedule_" + item.condition) as MessageKey)
                }}<template v-if="item.code">
                  · {{ t(scheduleReasonKey(item.code)) }}</template
                >
              </td>
              <td>
                <time v-if="item.nextAt" :datetime="item.nextAt">{{
                  date(item.nextAt)
                }}</time
                ><span v-else>—</span>
              </td>
              <td v-if="owner">
                <div class="actions">
                  <button
                    :disabled="held || !!approval.plan"
                    @click="select(item.spec)"
                  >
                    {{ t("scheduleSelect") }}</button
                  ><button
                    :disabled="held || !!approval.plan"
                    @click="select(item.spec, true)"
                  >
                    {{ t("scheduleCopy") }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
    <section v-if="owner" class="surface">
      <h3>{{ t("scheduleEdit") }}</h3>
      <p>{{ t("scheduleDraftHelp") }}</p>
      <button :disabled="held || !!approval.plan" @click="fresh">
        {{ t("scheduleNew") }}
      </button>
      <form
        novalidate
        @keydown.enter="$event.isComposing && $event.preventDefault()"
        @submit.prevent="preview"
      >
        <fieldset :disabled="held || !!approval.plan">
          <div class="fields">
            <div>
              <label for="schedule-name">{{ t("scheduleName") }}</label
              ><input
                id="schedule-name"
                v-model="draft.name"
                :readonly="!!selected"
                maxlength="48"
                :aria-invalid="invalid('name')"
                :aria-describedby="described('name')"
              />
            </div>
            <div>
              <label for="schedule-service">{{ t("accessService") }}</label
              ><select
                id="schedule-service"
                v-model="draft.service"
                :aria-invalid="invalid('service')"
                :aria-describedby="described('service')"
              >
                <option value="">{{ t("scheduleChooseService") }}</option>
                <option
                  v-for="s in state.services"
                  :key="s.name"
                  :value="s.name"
                >
                  {{ s.name }}
                </option>
              </select>
            </div>
            <div>
              <label for="schedule-mode">{{ t("scheduleTiming") }}</label
              ><select id="schedule-mode" v-model="draft.mode">
                <option value="interval">{{ t("scheduleInterval") }}</option>
                <option value="daily">{{ t("scheduleDaily") }}</option>
              </select>
            </div>
            <div>
              <label for="schedule-zone">{{ t("scheduleZone") }}</label
              ><input
                id="schedule-zone"
                v-model="draft.zone"
                maxlength="64"
                :aria-invalid="invalid('zone')"
                :aria-describedby="described('zone')"
              />
            </div>
            <div v-if="draft.mode === 'interval'">
              <label for="schedule-everySeconds">{{
                t("scheduleSeconds")
              }}</label
              ><input
                id="schedule-everySeconds"
                v-model.number="draft.everySeconds"
                type="number"
                min="10"
                max="86400"
                :aria-invalid="invalid('everySeconds')"
                :aria-describedby="described('everySeconds')"
              />
            </div>
            <div v-else>
              <label for="schedule-at">{{ t("scheduleAt") }}</label
              ><input
                id="schedule-at"
                v-model="draft.at"
                type="time"
                :aria-invalid="invalid('at')"
                :aria-describedby="described('at')"
              />
            </div>
            <div>
              <label for="schedule-until">{{ t("scheduleUntil") }}</label
              ><input
                id="schedule-until"
                :value="draft.until"
                @input="
                  editScheduleExpiry(
                    draft,
                    ($event.target as HTMLInputElement).value,
                  )
                "
                type="datetime-local"
                :aria-invalid="invalid('until')"
                :aria-describedby="described('until')"
              />
            </div>
          </div>
          <label class="check"
            ><input v-model="draft.enabled" type="checkbox" />{{
              t("scheduleEnabled")
            }}</label
          ><button id="schedule-preview" class="primary">
            {{ t("preview") }}
          </button>
        </fieldset>
      </form>
    </section>
    <section v-if="approval.unknown" class="surface">
      <p>{{ t("scheduleRecovery") }}</p>
      <button
        id="schedule-receipt"
        :disabled="busy || !active"
        @click="receipt"
      >
        {{ t("accessReceipt") }}
      </button>
    </section>
    <ApprovalReview
      v-if="approval.plan"
      :locale="locale"
      :busy="held"
      :uncertain="approval.unknown"
      :expires="approval.plan.expires"
      :version="approval.plan.version"
      review-id="schedule-review"
      @execute="execute"
      @cancel="cancel"
      ><template #impact
        ><p>{{ t("scheduleGrant") }}</p></template
      ><template #diff
        ><div
          v-for="(s, i) in [approval.plan.before, approval.plan.after]"
          :key="i"
        >
          <h3>{{ t(i === 0 ? "before" : "after") }}</h3>
          <template v-if="s"
            ><p class="technical-wrap">
              {{ s.name }} · {{ s.service }} · service_status
            </p>
            <p>{{ t(s.enabled ? "scheduleEnabled" : "schedule_disabled") }}</p>
            <p>
              {{
                t(
                  s.timing.mode === "interval"
                    ? "scheduleInterval"
                    : "scheduleDaily",
                )
              }}: {{ s.timing.everySeconds ?? s.timing.at }} ·
              {{ s.timing.zone }}
            </p>
            <p>{{ t("scheduleUntil") }}: {{ date(s.until) }}</p></template
          >
          <p v-else>—</p>
        </div></template
      ><template #recovery
        ><p>{{ t("scheduleRules") }}</p>
        <p v-if="approval.plan.nextAt">
          {{ t("scheduleNext") }}: {{ date(approval.plan.nextAt) }}
        </p></template
      ></ApprovalReview
    >
    <section class="surface">
      <h3>{{ t("scheduleRuns") }}</h3>
      <p>{{ t("scheduleRunLimit") }}</p>
      <p v-if="list && !list.runs.length && !reading">
        {{ t("scheduleNoRuns") }}
      </p>
      <div v-if="runs.rows.length" class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{{ t("scheduleName") }}</th>
              <th>{{ t("accessService") }}</th>
              <th>{{ t("time") }}</th>
              <th>{{ t("status") }}</th>
              <th>{{ t("scheduleResult") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="run in runs.rows" :key="run.id">
              <td class="technical-wrap">{{ run.name }}</td>
              <td class="technical-wrap">{{ run.service }}</td>
              <td>
                <time :datetime="run.dueAt">{{ date(run.dueAt) }}</time>
              </td>
              <td>
                {{ t(("schedule_" + run.status) as MessageKey)
                }}<template v-if="run.code">
                  · {{ t(scheduleReasonKey(run.code)) }}</template
                >
              </td>
              <td>
                <template v-if="run.result"
                  >{{ t(scheduleRuntimeKey(run.result.runtime)) }} ·
                  {{ t("version") }} {{ run.result.configVersion }} ·
                  {{ date(run.result.observedAt) }}</template
                ><span v-else>—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="actions">
        <button :disabled="runs.page <= 1" @click="runPage--">
          {{ t("auditPrevious") }}</button
        ><span>{{ runs.start }}–{{ runs.end }} / {{ runs.total }}</span
        ><button :disabled="runs.page >= runs.pages" @click="runPage++">
          {{ t("auditNext") }}
        </button>
      </div>
    </section>
  </div>
</template>
