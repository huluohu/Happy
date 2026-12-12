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
  AccessApproval,
  accessQuery,
  type AccessRecovery,
  type AccessStatus,
  type AccessPlan,
  type AccessReceipt,
  type AccessQuery,
  type AccessPage,
} from "./access-log-model";
import { AuditPager, type AuditRequest } from "./audit-model";
import { ReadEpoch } from "./request-gate";
import ApprovalReview from "./ApprovalReview.vue";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  state: State;
  active: boolean;
  blocked: boolean;
  recovery: AccessRecovery | null;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  recovery: [AccessRecovery | null];
  refresh: [];
  unauthorized: [];
}>();
const t = (k: MessageKey) => messages[props.locale][k];
const owner = computed(() => props.state.canManageAccessLog === true);
const pager = reactive(new AuditPager<AccessQuery, AccessPage>()),
  approval = reactive(new AccessApproval());
if (props.recovery) approval.restore(props.recovery);
const accessDraft = () => ({
  service: "",
  method: "",
  statusClass: "",
  from: "",
  until: "",
  limit: 25,
});
const draft = reactive(accessDraft());
const policy = reactive({
  enabled: false,
  retentionHours: 24,
  maxEntries: 1024,
});
const status = ref<AccessStatus | null>(null),
  busy = ref(false),
  reading = ref(false),
  error = ref(""),
  notice = ref("");
const gate = new ReadEpoch();
const queryGate = new ReadEpoch();
let alive = true,
  focusEpoch = 0,
  cancelGeneration = 0;
let cancelOwner: symbol | null = null;
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    busy.value ||
    reading.value ||
    approval.unknown ||
    props.state.writeBlocked ||
    status.value?.status !== "ready" ||
    !owner.value,
);
const errorText = computed(() => {
  const c = error.value || pager.error;
  return t(
    c === "access_log_receipt_missing"
      ? "accessReceiptMissing"
      : /cursor/.test(c)
        ? "accessCursorExpired"
        : /invalid/.test(c)
          ? "accessInvalid"
          : c in messages.en
            ? (c as MessageKey)
            : "accessFailed",
  );
});
const date = (s: string) =>
  new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(new Date(s));
const number = (n: number) =>
  new Intl.NumberFormat(formatLocale(props.locale)).format(n);
function request<T>(
  path: string,
  body?: unknown,
  current = () => alive && props.active,
) {
  return authenticationTransaction(
    () => api<T>("access-log/" + path, body),
    current,
  );
}
function compositionEnter(e: KeyboardEvent) {
  if (e.isComposing) e.preventDefault();
}
function report(e: unknown) {
  error.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error
        ? e.message
        : "accessFailed";
  if (error.value === "unauthorized") emit("unauthorized");
}
function focused(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function lease() {
  return {
    epoch: focusEpoch,
    owned: !!document
      .getElementById("access-review")
      ?.contains(document.activeElement),
  };
}
async function restore(
  l: ReturnType<typeof lease>,
  id: string,
  current = () => true,
) {
  await nextTick();
  if (
    alive &&
    props.active &&
    current() &&
    l.owned &&
    l.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
async function readPolicy() {
  if (!owner.value || !props.active) return;
  const epoch = gate.begin();
  // This read may retire only the unsubmitted review it started with.
  // Execution and receipt recovery own their evidence across policy refreshes.
  const review = !busy.value && !approval.unknown ? approval.plan : null;
  const ownsReview = () =>
    !!review && approval.plan === review && !busy.value && !approval.unknown;
  const current = () =>
    alive && props.active && owner.value && gate.accepts(epoch);
  status.value = null;
  reading.value = true;
  try {
    const v = await request<AccessStatus>("policy", undefined, current);
    if (!current()) return;
    status.value = v;
    if (review && ownsReview()) {
      const changed =
        v.version !== review.version ||
        props.state.version !== review.configVersion ||
        v.policy.enabled !== review.before.enabled ||
        v.policy.retentionHours !== review.before.retentionHours ||
        v.policy.maxEntries !== review.before.maxEntries;
      const expired = Date.parse(review.expires) <= Date.now();
      if (v.status !== "ready" || changed || expired) {
        approval.clear();
        if (v.status === "ready")
          error.value = changed ? "config_conflict" : "plan_expired";
      }
    } else if (!approval.plan) Object.assign(policy, v.policy);
  } catch (e) {
    if (current()) {
      if (ownsReview()) approval.clear();
      status.value = null;
      report(e);
    }
  } finally {
    if (alive && gate.accepts(epoch)) reading.value = false;
  }
}
async function send(q: AuditRequest<AccessQuery>) {
  const epoch = queryGate.begin();
  const current = () => alive && props.active && queryGate.accepts(epoch);
  try {
    const p = await request<AccessPage>("query", q.query, current);
    if (current()) pager.accept(q, p);
  } catch (e) {
    if (
      current() &&
      pager.reject(q, e instanceof APIError ? e.code : "accessFailed") &&
      e instanceof APIError &&
      e.code === "unauthorized"
    )
      emit("unauthorized");
  }
}
async function search() {
  error.value = "";
  try {
    await send(pager.begin(accessQuery(draft)));
  } catch {
    queryGate.invalidate();
    pager.invalidate();
    pager.error = "accessInvalid";
    document.getElementById("access-from")?.focus();
  }
}
function clearService() {
  draft.service = "";
  void search();
  document.getElementById("access-service")?.focus();
}
async function preview() {
  if (held.value || approval.plan || !status.value) return;
  if (
    !Number.isInteger(policy.retentionHours) ||
    policy.retentionHours < 1 ||
    policy.retentionHours > 168 ||
    !Number.isInteger(policy.maxEntries) ||
    policy.maxEntries < 16 ||
    policy.maxEntries > 4096
  ) {
    error.value = "accessInvalid";
    document
      .getElementById(
        !Number.isInteger(policy.retentionHours) ||
          policy.retentionHours < 1 ||
          policy.retentionHours > 168
          ? "access-hours"
          : "access-max",
      )
      ?.focus();
    return;
  }
  busy.value = true;
  error.value = notice.value = "";
  const epoch = gate.begin();
  const expected = {
    version: status.value.version,
    configVersion: props.state.version,
    policy: { ...policy },
    before: { ...status.value.policy },
  };
  try {
    const p = await request<AccessPlan>("preview", {
      version: status.value.version,
      policy: { ...policy },
    });
    if (!alive || !props.active || !gate.accepts(epoch)) return;
    approval.review(p, crypto.randomUUID(), expected);
    await nextTick();
    document.getElementById("access-review")?.focus();
  } catch (e) {
    if (alive && props.active && gate.accepts(epoch)) report(e);
  } finally {
    if (alive) busy.value = false;
  }
}
async function cancel() {
  if (held.value || !approval.plan) return;
  const l = lease(),
    plan = approval.plan,
    key = approval.key,
    identity = props.state.identityVersion,
    version = props.state.version,
    session = props.state.sessionStamp,
    generation = cancelGeneration,
    token = Symbol();
  const sameContext = () =>
    alive &&
    props.active &&
    generation === cancelGeneration &&
    identity === props.state.identityVersion &&
    version === props.state.version &&
    session === props.state.sessionStamp;
  const owns = () => sameContext() && cancelOwner === token;
  const current = () =>
    owns() &&
    approval.plan === plan &&
    approval.key === key &&
    !approval.unknown;
  cancelOwner = token;
  busy.value = true;
  error.value = "";
  let done = false;
  const dismiss = () => {
    approval.clear();
    notice.value = "";
    done = true;
  };
  try {
    await request("cancel", { planId: plan.id }, current);
    if (current()) dismiss();
  } catch (e) {
    if (current()) {
      if (e instanceof APIError && e.code === "plan_missing") dismiss();
      else report(e);
    }
  } finally {
    if (owns()) {
      cancelOwner = null;
      busy.value = false;
      if (done)
        await restore(
          l,
          "access-preview",
          () =>
            sameContext() &&
            cancelOwner === null &&
            !approval.plan &&
            !held.value,
        );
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
  const l = lease();
  const identity = props.state.identityVersion;
  busy.value = true;
  error.value = "";
  emit("recovery", approval.recovery());
  emit("receipt", payload.planId);
  try {
    const r = await request<AccessReceipt>("execute", {
      ...payload,
      confirm: true,
    });
    if (!alive) return;
    if (identity !== props.state.identityVersion) {
      approval.unknown = true;
      error.value = "outcome_unknown";
      return;
    }
    if (approval.resolve(r)) {
      emit("recovery", null);
      emit("receipt", "");
      notice.value = "succeeded";
      await readPolicy();
      pager.reset();
      await search();
    } else {
      approval.unknown = true;
      error.value = "outcome_unknown";
    }
  } catch (e) {
    if (!alive) return;
    error.value =
      e instanceof APIError
        ? e.code
        : e instanceof Error
          ? e.message
          : "accessFailed";
    if (
      ![
        "forbidden",
        "unauthorized",
        "approval_binding",
        "plan_expired",
        "plan_missing",
        "config_conflict",
        "invalid_key",
        "invalid_input",
        "confirmation_required",
        "authentication_superseded",
        "login_unavailable",
      ].includes(error.value)
    )
      approval.unknown = true;
    else {
      approval.clear();
      emit("recovery", null);
      emit("receipt", "");
      if (error.value !== "unauthorized") await readPolicy();
    }
    report(e);
  } finally {
    if (alive) {
      busy.value = false;
      await restore(l, approval.plan ? "access-review" : "access-preview");
    }
  }
}
async function receipt() {
  const l = lease();
  l.owned ||= document.activeElement?.id === "access-receipt";
  let completed = false;
  const identity = props.state.identityVersion;
  if (!approval.unknown || !approval.plan || busy.value || !props.active)
    return;
  busy.value = true;
  error.value = "";
  try {
    const r = await request<AccessReceipt>("receipt", {
      planId: approval.plan.id,
      key: approval.key,
    });
    if (!alive || !props.active || identity !== props.state.identityVersion)
      return;
    if (approval.resolve(r)) {
      completed = true;
      notice.value = "succeeded";
      emit("recovery", null);
      emit("receipt", "");
      await search();
    } else error.value = "outcome_unknown";
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      await readPolicy();
      if (completed) await restore(l, "access-preview");
    }
  }
}
watch(
  [busy, () => approval.unknown, () => approval.plan],
  () => emit("mutation-state", busy.value, approval.unknown, !!approval.plan),
  { immediate: true },
);
const accessScope = [
  () => props.active,
  () => props.state.version,
  () => props.state.identityVersion,
  () => props.state.sessionStamp,
  () => props.state.ownerStamp,
  () => owner.value,
];
// Cancellation owns only its ordinary review/busy state, never submitted evidence.
// A distinct generation survives read refreshes and rejects leave/return callbacks.
watch(
  accessScope,
  (scope, previous) => {
    gate.invalidate();
    queryGate.invalidate();
    pager.reset();
    // Search criteria belong to the operator, not to a future session.
    if (scope.slice(2).some((value, i) => value !== previous[i + 2]))
      Object.assign(draft, accessDraft());
    status.value = null;
    reading.value = false;
    cancelGeneration++;
    if (cancelOwner !== null) {
      cancelOwner = null;
      if (!approval.unknown) approval.clear();
      busy.value = false;
      error.value = "";
    }
  },
  { flush: "sync" },
);
watch(accessScope, () => {
  if (!approval.unknown && !busy.value) approval.clear();
  if (props.active) {
    void readPolicy();
    void search();
  }
});
onMounted(() => {
  document.addEventListener("focusin", focused);
  if (props.active) {
    void readPolicy();
    void search();
  }
});
onUnmounted(() => {
  alive = false;
  cancelGeneration++;
  cancelOwner = null;
  gate.invalidate();
  queryGate.invalidate();
  pager.reset();
  document.removeEventListener("focusin", focused);
});
</script>
<template>
  <div>
    <section class="surface" data-orb-avoid>
      <h3>{{ t("accessLog") }}</h3>
      <p>{{ t("accessPrivacy") }}</p>
      <p class="caption">{{ t("accessDurability") }}</p>
      <p
        v-if="error || pager.error"
        id="access-error"
        role="alert"
        class="feedback danger"
      >
        {{ errorText }}
      </p>
      <p role="status" aria-live="polite">
        {{
          busy || reading || pager.loading
            ? t("pending")
            : notice
              ? t("succeeded")
              : ""
        }}
      </p>
      <template v-if="owner"
        ><p v-if="status">
          {{ t("version") }} {{ number(status.version) }} ·
          {{ t("accessRetained") }} {{ number(status.retained) }} ·
          {{ t("accessDropped") }} {{ number(status.dropped) }}
        </p>
        <p v-if="status?.status === 'blocked'" class="danger" role="alert">
          {{ t("accessBlocked") }}
        </p>
        <button :disabled="busy || reading" @click="readPolicy">
          {{ t("refresh") }}
        </button>
        <form novalidate @submit.prevent="preview">
          <fieldset :disabled="held || !!approval.plan">
            <label class="check"
              ><input type="checkbox" v-model="policy.enabled" />{{
                t("accessEnabled")
              }}</label
            >
            <div class="fields">
              <div>
                <label for="access-hours">{{ t("accessHours") }}</label
                ><input
                  id="access-hours"
                  v-model.number="policy.retentionHours"
                  type="number"
                  min="1"
                  max="168"
                  :aria-invalid="error === 'accessInvalid'"
                  :aria-describedby="
                    error ? 'access-retention access-error' : 'access-retention'
                  "
                />
              </div>
              <div>
                <label for="access-max">{{ t("accessMax") }}</label
                ><input
                  id="access-max"
                  v-model.number="policy.maxEntries"
                  type="number"
                  min="16"
                  max="4096"
                  :aria-invalid="error === 'accessInvalid'"
                  :aria-describedby="
                    error ? 'access-retention access-error' : 'access-retention'
                  "
                />
              </div>
            </div>
            <p id="access-retention">{{ t("accessRetentionHelp") }}</p>
            <button id="access-preview" class="primary">
              {{ t("preview") }}
            </button>
          </fieldset>
        </form>
        <button
          id="access-receipt"
          v-if="approval.unknown"
          :disabled="busy"
          @click="receipt"
        >
          {{ t("accessReceipt") }}
        </button></template
      >
    </section>
    <section class="surface">
      <form
        novalidate
        @keydown.enter="compositionEnter"
        @submit.prevent="search"
      >
        <div class="fields">
          <div>
            <label for="access-service">{{ t("auditService") }}</label
            ><input
              id="access-service"
              v-model="draft.service"
              maxlength="48"
              autocomplete="off"
            /><button v-if="draft.service" type="button" @click="clearService">
              {{ t("accessClear") }}
            </button>
          </div>
          <div>
            <label for="access-method">{{ t("accessMethod") }}</label
            ><select id="access-method" v-model="draft.method">
              <option value="">{{ t("auditAll") }}</option>
              <option
                v-for="m in [
                  'GET',
                  'HEAD',
                  'POST',
                  'PUT',
                  'PATCH',
                  'DELETE',
                  'OPTIONS',
                  'CONNECT',
                  'TRACE',
                  'OTHER',
                ]"
                :key="m"
              >
                {{ m }}
              </option>
            </select>
          </div>
          <div>
            <label for="access-status">{{ t("accessStatusClass") }}</label
            ><select id="access-status" v-model="draft.statusClass">
              <option value="">{{ t("auditAll") }}</option>
              <option v-for="n in [1, 2, 3, 4, 5]" :key="n" :value="String(n)">
                {{ n }}xx
              </option>
            </select>
          </div>
          <div>
            <label for="access-from">{{ t("auditFrom") }}</label
            ><input
              id="access-from"
              v-model="draft.from"
              type="datetime-local"
            />
          </div>
          <div>
            <label for="access-until">{{ t("auditUntil") }}</label
            ><input
              id="access-until"
              v-model="draft.until"
              type="datetime-local"
            />
          </div>
          <div>
            <label for="access-limit">{{ t("auditPageSize") }}</label
            ><select id="access-limit" v-model.number="draft.limit">
              <option :value="25">25</option>
              <option :value="50">50</option>
              <option :value="100">100</option>
            </select>
          </div>
        </div>
        <button :disabled="pager.loading">{{ t("auditSearch") }}</button>
      </form>
      <p v-if="pager.page" class="caption">
        {{ t("auditSnapshot") }}: {{ date(pager.page.snapshotAt) }} ·
        {{ t("auditActiveHint") }}
      </p>
      <p
        v-if="pager.page && !pager.loading && !pager.page.entries.length"
        role="status"
      >
        {{ t("accessEmpty") }}
      </p>
      <div
        v-if="pager.page?.entries.length"
        class="table-scroll"
        :aria-busy="pager.loading"
      >
        <table>
          <thead>
            <tr>
              <th>{{ t("accessService") }}</th>
              <th>{{ t("accessMethod") }}</th>
              <th>{{ t("status") }}</th>
              <th>{{ t("accessDuration") }}</th>
              <th>{{ t("time") }} (UTC)</th>
              <th>{{ t("accessEventID") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="entry in pager.page.entries" :key="entry.id">
              <td class="technical-wrap">{{ entry.service }}</td>
              <td>{{ entry.method }}</td>
              <td>{{ number(entry.status) }}</td>
              <td>{{ number(entry.durationMs) }}</td>
              <td>
                <time :datetime="entry.at">{{ entry.at }}</time>
              </td>
              <td>
                <details>
                  <summary
                    :title="entry.id"
                    :aria-label="t('accessEventID') + ': ' + entry.id"
                  >
                    <code>{{ entry.id.slice(0, 12) }}</code>
                  </summary>
                  <code class="technical-wrap">{{ entry.id }}</code>
                </details>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="actions">
        <button
          :disabled="pager.loading || !pager.history.length"
          @click="send(pager.previous())"
        >
          {{ t("auditPrevious") }}</button
        ><button
          :disabled="pager.loading || !pager.page?.nextCursor"
          @click="send(pager.next())"
        >
          {{ t("auditNext") }}
        </button>
      </div>
    </section>
    <ApprovalReview
      v-if="approval.plan"
      :locale="locale"
      :busy="held"
      :uncertain="approval.unknown"
      :expires="approval.plan.expires"
      :version="approval.plan.version"
      review-id="access-review"
      @execute="execute"
      @cancel="cancel"
      ><template #impact
        ><p class="danger">{{ t("accessReview") }}</p></template
      ><template #diff
        ><div
          v-for="(p, i) in [approval.plan.before, approval.plan.after]"
          :key="i"
        >
          <h3>{{ t(i === 0 ? "before" : "after") }}</h3>
          <p>
            {{ t("accessEnabled") }}:
            {{ t(p.enabled ? "enabled" : "accessOff") }}
          </p>
          <p>{{ t("accessHours") }}: {{ number(p.retentionHours) }}</p>
          <p>{{ t("accessMax") }}: {{ number(p.maxEntries) }}</p>
        </div></template
      ><template #recovery
        ><p>{{ t("accessRetentionHelp") }}</p>
        <p>{{ t("accessDurability") }}</p></template
      ></ApprovalReview
    >
  </div>
</template>
