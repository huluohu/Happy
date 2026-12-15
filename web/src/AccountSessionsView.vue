<script setup lang="ts">
import { ref, computed, watch, onMounted, onUnmounted, nextTick } from "vue";
import { api, APIError, type State } from "./api";
import { ReadEpoch } from "./request-gate";
import { ProfileGate, type ProfileAccount } from "./profile-model";
import { parseAccountsState } from "./account-access-model";
import {
  parseSessionsState,
  sessionRevokeOutcome,
  sessionRevokePayload,
  parseSessionPlan,
  parseSelectiveSessionPlan,
  selectiveSessionPayload,
  type SessionMode,
  type SessionsState,
  type SessionPlan,
} from "./account-sessions-model";
import ApprovalReview from "./ApprovalReview.vue";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  state: State;
  active: boolean;
  blocked: boolean;
}>();
const emit = defineEmits<{
  "mutation-state": [boolean, boolean, boolean];
  receipt: [string];
  refresh: [];
  unauthorized: [];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const returnToOwnText: Record<Locale, string> = {
  "zh-Hans": "返回我的会话",
  "zh-Hant": "返回我的工作階段",
  "lzh-Hant": "返觀己之會話",
  en: "Return to my sessions",
  fr: "Revenir à mes sessions",
  eo: "Reveni al miaj seancoj",
};
const cancelUnconfirmedText: Record<Locale, string> = {
  "zh-Hans": "已撤下本次确认。服务器未确认取消；如需撤销会话，请重新发起审核。",
  "zh-Hant":
    "已撤下本次確認。伺服器未確認取消；若要撤銷工作階段，請重新發起審核。",
  "lzh-Hant": "此確認已撤；伺服者未證取消。欲撤會話，須復請審。",
  en: "The review was withdrawn. The server did not confirm cancellation. Request a new review if you still want to revoke sessions.",
  fr: "La confirmation a été retirée. Le serveur n’a pas confirmé l’annulation. Pour révoquer les sessions, demandez une nouvelle vérification.",
  eo: "La konfirmo estis retirita. La servilo ne konfirmis la nuligon. Petu novan revizion se vi ankoraŭ volas revoki seancojn.",
};
const data = ref<SessionsState | null>(null),
  options = ref<ProfileAccount[]>([]),
  ownID = ref(""),
  selected = ref(""),
  password = ref(""),
  showPassword = ref(false),
  mode = ref<SessionMode>("one"),
  sessionID = ref(""),
  reading = ref(false),
  busy = ref(false),
  error = ref(""),
  notice = ref(""),
  uncertain = ref(""),
  sessionEnded = ref(false),
  plan = ref<SessionPlan | null>(null);
const readGate = new ReadEpoch(),
  previewGate = new ProfileGate();
let alive = true,
  key = "",
  focusEpoch = 0,
  uncertainEndsCurrent = false,
  uncertainApproval: SessionPlan | null = null,
  reviewReturn = "sessions-mode";
// Both Go revoke operations atomically advance the identity book. A
// matching but earlier pair of reads must not restore revoked session rows.
let confirmedFloor:
  | { session: string | undefined; owner: string | undefined; version: number }
  | undefined;
function versionFloor() {
  return confirmedFloor?.session === props.state.sessionStamp &&
    confirmedFloor?.owner === props.state.ownerStamp
    ? (confirmedFloor?.version ?? 0)
    : 0;
}
function currentBrowserSession() {
  const { sessionStamp, ownerStamp } = props.state;
  return () =>
    alive &&
    props.state.sessionStamp === sessionStamp &&
    props.state.ownerStamp === ownerStamp;
}
const target = () => selected.value || ownID.value;
const selectHeld = computed(
  () =>
    !props.active ||
    sessionEnded.value ||
    props.blocked ||
    busy.value ||
    reading.value ||
    !!uncertain.value ||
    !!plan.value ||
    props.state.writeBlocked ||
    !props.state.canManageAccounts,
);
const viewingOther = computed(
  () =>
    props.state.canManageAccounts === true &&
    !!ownID.value &&
    !!selected.value &&
    selected.value !== ownID.value,
);
const canReturnToOwn = computed(
  () =>
    viewingOther.value &&
    props.state.canEditProfile === true &&
    (data.value
      ? data.value.account.id === target() &&
        data.value.identityVersion === props.state.identityVersion
      : !!error.value && error.value !== "unauthorized"),
);
const canOthers = computed(
  () =>
    !!data.value &&
    data.value.account.id === ownID.value &&
    data.value.sessions.some((s) => s.current) &&
    data.value.sessions.some((s) => !s.current),
);
const selectedEntry = computed(() =>
  data.value?.sessions.find((s) => s.id === sessionID.value),
);
const selectionMissing = computed(() =>
  mode.value === "one"
    ? !selectedEntry.value
    : mode.value === "others" && !canOthers.value,
);
const held = computed(
  () =>
    !props.active ||
    sessionEnded.value ||
    props.blocked ||
    busy.value ||
    reading.value ||
    !!uncertain.value ||
    props.state.writeBlocked ||
    !props.state.canEditProfile ||
    !data.value ||
    data.value.account.id !== target() ||
    data.value.identityVersion !== props.state.identityVersion,
);
const errorText = computed(() =>
  error.value === "session_cancel_unconfirmed"
    ? cancelUnconfirmedText[props.locale]
    : t(
        error.value in messages.en
          ? (error.value as MessageKey)
          : "account_access_failed",
      ),
);
const date = (value: string) =>
  new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(value));
function report(e: unknown) {
  error.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error && e.message in messages.en
        ? e.message
        : "account_access_failed";
  if (error.value === "unauthorized") emit("unauthorized");
}
function invalidate() {
  previewGate.invalidate();
  if (!uncertain.value) plan.value = null;
}
function focusChanged(e: FocusEvent) {
  if (e.target !== document.body) focusEpoch++;
}
function focusLease() {
  return {
    owned: !!document
      .getElementById("sessions-review")
      ?.contains(document.activeElement),
    epoch: focusEpoch,
  };
}
async function restoreFocus(
  lease: ReturnType<typeof focusLease>,
  id: string,
  current = () => true,
) {
  await nextTick();
  if (
    alive &&
    props.active &&
    current() &&
    lease.owned &&
    lease.epoch === focusEpoch &&
    document.activeElement === document.body
  )
    document.getElementById(id)?.focus();
}
function settle(
  approval: SessionPlan,
  result: "succeeded" | "failed",
  endsCurrent: boolean,
) {
  if (result === "succeeded") {
    confirmedFloor = {
      session: props.state.sessionStamp,
      owner: props.state.ownerStamp,
      version: Math.max(versionFloor(), approval.identityVersion + 1),
    };
    if (data.value && data.value.identityVersion < confirmedFloor.version) {
      data.value = null;
      options.value = [];
    }
  }
  uncertain.value = "";
  uncertainEndsCurrent = false;
  uncertainApproval = null;
  plan.value = null;
  error.value = "";
  notice.value = result;
  const reauthenticate = result === "succeeded" && endsCurrent;
  if (reauthenticate) {
    sessionEnded.value = true;
    readGate.invalidate();
    reading.value = false;
    data.value = null;
    options.value = [];
    ownID.value = selected.value = sessionID.value = password.value = "";
    showPassword.value = false;
  }
  emit("receipt", "");
  if (reauthenticate) emit("unauthorized");
  return reauthenticate;
}

async function read() {
  if (sessionEnded.value || !props.active || !props.state.canEditProfile)
    return;
  const request = readGate.begin(),
    expected = target(),
    sameSession = currentBrowserSession(),
    // A failed targeted read must not strand the caller on that route.
    // Read self through the authenticated default, still checking identity.
    id = expected === ownID.value ? "" : expected;
  reading.value = true;
  password.value = "";
  showPassword.value = false;
  data.value = null;
  options.value = [];
  sessionID.value = "";
  error.value = "";
  const managed = props.state.canManageAccounts === true;
  try {
    const [raw, accounts] = await Promise.all([
      api<unknown>(
        "account/sessions" + (id ? "?accountId=" + encodeURIComponent(id) : ""),
      ),
      managed ? api<unknown>("account/list") : Promise.resolve(null),
    ]);
    if (!sameSession() || !props.active || !readGate.accepts(request)) return;
    const value = parseSessionsState(raw);
    if (expected && value.account.id !== expected)
      throw new Error("account_access_failed");
    const pending = uncertainApproval;
    const result = pending
      ? sessionRevokeOutcome(pending, value.jobs)
      : "unknown";
    if (
      pending &&
      result !== "unknown" &&
      settle(pending, result, uncertainEndsCurrent)
    )
      return;
    if (value.identityVersion < versionFloor()) {
      emit("refresh");
      throw new Error("account_access_failed");
    }
    // Exact receipts above remain authoritative, but the two reads must
    // agree before either the selector or the editable subject is shown.
    if (value.identityVersion !== props.state.identityVersion) {
      emit("refresh");
      if (managed) throw new Error("account_access_failed");
    }
    const list = managed ? parseAccountsState(accounts) : null;
    if (list) {
      const row = list.accounts.find((a) => a.id === value.account.id);
      // Both projections are normalized by parseManagedAccount.
      if (
        list.identityVersion !== value.identityVersion ||
        !row ||
        JSON.stringify(row) !== JSON.stringify(value.account)
      )
        throw new Error("account_access_failed");
    }
    if (!ownID.value) ownID.value = value.account.id;
    options.value = list?.accounts ?? [value.account];
    data.value = value;
  } catch (e) {
    if (sameSession() && readGate.accepts(request)) report(e);
  } finally {
    if (sameSession() && readGate.accepts(request)) reading.value = false;
  }
}
function changeAccountTarget(id: string) {
  if (selectHeld.value) return;
  data.value = null;
  selected.value = id;
  mode.value = "one";
  sessionID.value = "";
  password.value = "";
  showPassword.value = false;
  invalidate();
  void read();
}
function choose(event: Event) {
  const id = (event.target as HTMLSelectElement).value;
  if (options.value.some((a) => a.id === id)) changeAccountTarget(id);
}
async function returnToOwn(event: MouseEvent) {
  if (!canReturnToOwn.value || selectHeld.value) return;
  const origin = event.target;
  const originOwned = document.activeElement === origin;
  const epoch = focusEpoch;
  const identity = props.state.identityVersion;
  const own = ownID.value;
  changeAccountTarget("");
  await nextTick();
  if (
    alive &&
    props.active &&
    props.state.canManageAccounts &&
    props.state.identityVersion === identity &&
    target() === own &&
    originOwned &&
    epoch === focusEpoch &&
    (document.activeElement === origin ||
      document.activeElement === document.body)
  )
    document.getElementById("sessions-heading")?.focus();
}
function changeSelection(event: Event) {
  if (held.value || plan.value) return;
  if ((event.target as HTMLInputElement).name === "sessions-choice")
    sessionID.value = (event.target as HTMLInputElement).value;
  else {
    mode.value = (event.target as HTMLSelectElement).value as SessionMode;
    sessionID.value = "";
  }
  password.value = "";
  showPassword.value = false;
  error.value = notice.value = "";
  invalidate();
}
const planRoute = (approval: SessionPlan) =>
  approval.sessionSelection ? "sessions-selective" : "sessions";
async function preview() {
  if (held.value || plan.value || !data.value) return;
  error.value = notice.value = "";
  let payload:
    | ReturnType<typeof sessionRevokePayload>
    | ReturnType<typeof selectiveSessionPayload>;
  const source = data.value,
    chosenMode = mode.value,
    chosenID = sessionID.value;
  try {
    if (selectionMissing.value) throw new Error("session_selection_conflict");
    payload =
      chosenMode === "all"
        ? sessionRevokePayload(source.account.id, password.value)
        : selectiveSessionPayload(
            source.account.id,
            chosenMode,
            chosenID,
            password.value,
          );
  } catch (e) {
    report(e);
    document
      .getElementById(
        selectionMissing.value ? "sessions-mode" : "sessions-password",
      )
      ?.focus();
    return;
  }
  const before = source.account,
    request = previewGate.begin(
      props.state.version,
      props.state.identityVersion ?? 0,
      target(),
    );
  busy.value = true;
  showPassword.value = false;
  try {
    const value = await api<unknown>(
      "account/" +
        (chosenMode === "all" ? "sessions" : "sessions-selective") +
        "-preview",
      payload,
    );
    if (
      !alive ||
      !props.active ||
      !previewGate.accepts(
        request,
        props.state.version,
        props.state.identityVersion ?? 0,
        target(),
      )
    )
      return;
    plan.value =
      chosenMode === "all"
        ? parseSessionPlan(
            value,
            before,
            ownID.value,
            request.version,
            request.identityVersion,
          )
        : parseSelectiveSessionPlan(
            value,
            source,
            ownID.value,
            request.version,
            request.identityVersion,
            chosenMode,
            chosenID,
          );
    reviewReturn =
      chosenMode === "one" ? "sessions-choice-" + chosenID : "sessions-mode";
    key = crypto.randomUUID();
    await nextTick();
    if (props.active) document.getElementById("sessions-review")?.focus();
  } catch (e) {
    if (
      alive &&
      previewGate.accepts(
        request,
        props.state.version,
        props.state.identityVersion ?? 0,
        target(),
      )
    )
      report(
        e instanceof APIError && e.code === "connection_unknown"
          ? new APIError("account_access_failed")
          : e,
      );
  } finally {
    if (alive) {
      password.value = "";
      showPassword.value = false;
      busy.value = false;
    }
  }
}
let cancelViewEpoch = 0;
// The parent's blocked flag includes our own busy state. It gates dispatch,
// but is not a change of view, account or permissions for the reply.
watch(
  [
    () => props.active,
    () => props.state.ownerStamp,
    () => props.state.sessionStamp,
    () => props.state.identityVersion,
    () => props.state.canEditProfile,
    () => props.state.canManageAccounts,
    () => props.state.writeBlocked,
    target,
  ],
  () => {
    cancelViewEpoch++;
  },
  { flush: "sync" },
);
async function cancel() {
  if (held.value || !plan.value) return;
  const approval = plan.value,
    lease = focusLease(),
    returnTarget = reviewReturn,
    viewEpoch = cancelViewEpoch,
    { ownerStamp, sessionStamp, identityVersion, canManageAccounts } =
      props.state;
  const sameScope = () =>
    alive &&
    props.active &&
    cancelViewEpoch === viewEpoch &&
    props.state.canEditProfile === true &&
    props.state.canManageAccounts === canManageAccounts &&
    props.state.identityVersion === identityVersion &&
    props.state.ownerStamp === ownerStamp &&
    props.state.sessionStamp === sessionStamp;
  busy.value = true;
  error.value = "";
  // Local withdrawal is final even when the server's cancel reply is lost.
  invalidate();
  key = "";
  try {
    await api("account/" + planRoute(approval) + "-cancel", {
      planId: approval.id,
    });
  } catch (e) {
    if (sameScope()) {
      if (e instanceof APIError && e.code === "unauthorized") report(e);
      else error.value = "session_cancel_unconfirmed";
    }
  } finally {
    if (alive) busy.value = false;
    if (sameScope()) await restoreFocus(lease, returnTarget, sameScope);
  }
}
function recordUncertain(
  approval: SessionPlan,
  endsCurrent: boolean,
  code: string,
) {
  // The root may already hold the exact receipt while execute is still pending.
  // Its jobs watcher could not match this proposal until uncertainty was set.
  const observed = sessionRevokeOutcome(approval, props.state.jobs);
  if (observed !== "unknown") return settle(approval, observed, endsCurrent);
  uncertainEndsCurrent = endsCurrent;
  uncertainApproval = approval;
  uncertain.value = approval.id;
  error.value = code;
  return false;
}

async function execute() {
  if (held.value || !plan.value) return;
  const approval = plan.value,
    lease = focusLease(),
    sameSession = currentBrowserSession(),
    endsCurrent = approval.sessionSelection
      ? approval.sessionSelection.actorSelected
      : approval.before.id === ownID.value;
  busy.value = true;
  error.value = "";
  emit("receipt", approval.id);
  let focusTarget = "";
  try {
    const job = await api<unknown>(
      "account/" + planRoute(approval) + "-execute",
      {
        planId: approval.id,
        key,
        confirm: true,
      },
    );
    if (!sameSession()) return;
    const result = sessionRevokeOutcome(approval, [job]);
    if (result === "unknown") {
      if (recordUncertain(approval, endsCurrent, "outcome_unknown")) return;
    } else {
      if (settle(approval, result, endsCurrent)) return;
      focusTarget = "sessions-heading";
      await read();
    }
    emit("refresh");
  } catch (e) {
    if (!sameSession()) return;
    report(e);
    if (
      error.value === "connection_unknown" ||
      error.value === "outcome_unknown"
    ) {
      if (recordUncertain(approval, endsCurrent, error.value)) return;
    } else {
      plan.value = null;
      emit("receipt", "");
      focusTarget = reviewReturn;
    }
    emit("refresh");
  } finally {
    if (sameSession()) {
      busy.value = false;
      if (focusTarget) await restoreFocus(lease, focusTarget);
    }
  }
}
watch(
  [busy, uncertain, plan],
  () => emit("mutation-state", busy.value, !!uncertain.value, !!plan.value),
  { immediate: true },
);
const sessionPermissions = [
  () => props.state.canEditProfile,
  () => props.state.canManageAccounts,
];
watch(
  sessionPermissions,
  () => {
    readGate.invalidate();
    invalidate();
    reading.value = false;
    data.value = null;
    options.value = [];
    selected.value = ownID.value = sessionID.value = password.value = "";
    showPassword.value = false;
    mode.value = "one";
  },
  { flush: "sync" },
);
watch(
  [
    () => props.state.version,
    () => props.state.identityVersion,
    ...sessionPermissions,
  ],
  () => {
    invalidate();
    password.value = "";
    showPassword.value = false;
    if (props.active) void read();
  },
);
watch(
  () => props.active,
  (active) => {
    password.value = "";
    showPassword.value = false;
    invalidate();
    readGate.invalidate();
    reading.value = false;
    if (active) void read();
  },
);
watch(
  () => props.state.jobs,
  () => {
    if (!uncertainApproval) return;
    const result = sessionRevokeOutcome(uncertainApproval, props.state.jobs);
    if (
      result !== "unknown" &&
      !settle(uncertainApproval, result, uncertainEndsCurrent) &&
      props.active
    )
      void read();
  },
);
onMounted(() => {
  document.addEventListener("focusin", focusChanged);
  if (props.active) void read();
});
onUnmounted(() => {
  alive = false;
  readGate.invalidate();
  previewGate.invalidate();
  password.value = "";
  data.value = null;
  options.value = [];
  document.removeEventListener("focusin", focusChanged);
});
</script>
<template>
  <div>
    <section class="surface">
      <h2 id="sessions-heading" tabindex="-1">{{ t("sessions") }}</h2>
      <p>{{ t("accountSessionStorageHelp") }}</p>
      <p>{{ t("sessionSelectionHelp") }}</p>
      <p v-if="error" id="sessions-error" class="feedback danger" role="alert">
        {{ errorText }}
      </p>
      <p role="status" aria-live="polite">
        {{
          reading
            ? t("pending")
            : notice
              ? t(notice in messages.en ? (notice as MessageKey) : "unknown")
              : ""
        }}
      </p>
      <button
        id="sessions-refresh"
        :disabled="
          sessionEnded || busy || reading || !active || (!!plan && !uncertain)
        "
        @click="read"
      >
        {{ t("refresh") }}
      </button>
      <label v-if="state.canManageAccounts" for="sessions-target">{{
        t("sessionTarget")
      }}</label>
      <select
        v-if="state.canManageAccounts"
        id="sessions-target"
        :value="target()"
        :disabled="selectHeld || !options.length"
        @change="choose"
      >
        <option v-for="a in options" :key="a.id" :value="a.id">
          {{ a.displayName }} · {{ a.username }}
        </option>
      </select>
      <button
        v-if="viewingOther"
        id="sessions-return-own"
        type="button"
        :disabled="selectHeld || !canReturnToOwn"
        @click="returnToOwn"
      >
        {{ returnToOwnText[locale] }}
      </button>
      <p v-if="data">
        {{ data.account.displayName }} ·
        <code>{{ data.account.username }}</code>
      </p>
      <h3>{{ t("sessionAction") }}</h3>
      <label for="sessions-mode">{{ t("sessionAction") }}</label>
      <select
        id="sessions-mode"
        :disabled="held || !!plan"
        :value="mode"
        @change="changeSelection"
      >
        <option value="one">{{ t("sessionRevokeOne") }}</option>
        <option value="others" :disabled="!canOthers">
          {{ t("sessionRevokeOthers") }}
        </option>
        <option value="all">{{ t("sessionRevokeAll") }}</option>
      </select>
      <p v-if="!canOthers" class="muted">{{ t("sessionOtherUnavailable") }}</p>
      <p v-if="mode === 'one'" class="technical-wrap">
        {{ selectedEntry ? selectedEntry.id : t("sessionChooseOne") }}
      </p>
      <p v-if="mode === 'one' && selectedEntry?.current" class="danger">
        {{ t("sessionCurrentWarning") }}
      </p>
      <p v-if="mode === 'all'" class="danger">
        {{ t("sessionRevokeSemantics") }}
      </p>
      <p v-else>{{ t("sessionSelectedSemantics") }}</p>

      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{{ t("sessionSelect") }}</th>
              <th>{{ t("sessionLabel") }}</th>
              <th>{{ t("sessionCreated") }}</th>
              <th>{{ t("accountExpires") }}</th>
              <th>{{ t("status") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in data?.sessions ?? []" :key="s.id">
              <td>
                <input
                  type="radio"
                  name="sessions-choice"
                  :id="'sessions-choice-' + s.id"
                  :value="s.id"
                  :checked="sessionID === s.id"
                  :disabled="held || !!plan || mode !== 'one'"
                  :aria-label="
                    t('sessionSelect') +
                    ' ' +
                    s.id.slice(0, 12) +
                    ' · ' +
                    (s.current ? t('accountCurrentSession') : t('sessionOther'))
                  "
                  @change="changeSelection"
                />
              </td>
              <td>
                <details>
                  <summary>
                    <code>{{ s.id.slice(0, 12) }}</code>
                  </summary>
                  <code class="technical-wrap">{{ s.id }}</code>
                </details>
              </td>
              <td>{{ date(s.createdAt) }}</td>
              <td>{{ date(s.expiresAt) }}</td>
              <td>
                {{ s.current ? t("accountCurrentSession") : t("sessionOther") }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-if="data && !reading && data.sessions.length === 0">
        {{ t("sessionNone") }}
      </p>
      <form novalidate @submit.prevent="preview">
        <fieldset :disabled="held || !!plan">
          <label for="sessions-password">{{
            t("profileCurrentPassword")
          }}</label
          ><input
            id="sessions-password"
            v-model="password"
            :type="showPassword ? 'text' : 'password'"
            :aria-invalid="
              error === 'reauth_failed' || error === 'profile_password_required'
            "
            :aria-describedby="error ? 'sessions-error' : undefined"
            autocomplete="current-password"
            maxlength="1024"
          /><label class="check"
            ><input type="checkbox" v-model="showPassword" />{{
              t("authShowPassword")
            }}</label
          ><button
            class="primary"
            :disabled="held || !!plan || selectionMissing"
          >
            {{ t("preview") }}
          </button>
        </fieldset>
      </form>
      <h3>{{ t("sessionRecent") }}</h3>
      <ul>
        <li v-for="job in data?.jobs ?? []" :key="job.id">
          <time :datetime="job.at">{{ date(job.at) }}</time> ·
          {{
            t(
              job.status in messages.en
                ? (job.status as MessageKey)
                : "unknown",
            )
          }}
          · <code>{{ job.planId }}</code>
          <template v-if="job.sessionSelection">
            <p>
              {{
                t(
                  job.sessionSelection.mode === "one"
                    ? "sessionRevokeOne"
                    : "sessionRevokeOthers",
                )
              }}
            </p>
            <p>
              {{ t("sessionTarget") }}:
              <code class="technical-wrap">{{
                job.sessionSelection.targetId
              }}</code>
            </p>
            <ul>
              <li v-for="id in job.sessionSelection.ids" :key="id">
                <code class="technical-wrap">{{ id }}</code>
              </li>
            </ul>
            <p v-if="job.sessionSelection.actorSelected">
              {{ t("sessionReceiptActor") }}
            </p>
          </template>
        </li>
      </ul>
      <p v-if="data?.more">{{ t("profileMore") }}</p>
    </section>
    <ApprovalReview
      v-if="plan"
      :locale="locale"
      :busy="held"
      :uncertain="!!uncertain"
      :expires="plan.expires"
      :version="plan.version"
      :identity-version="plan.identityVersion"
      review-id="sessions-review"
      @execute="execute"
      @cancel="cancel"
    >
      <template #impact
        ><p class="danger">
          {{
            t(
              plan.sessionSelection
                ? plan.sessionSelection.mode === "one"
                  ? "sessionRevokeOne"
                  : "sessionRevokeOthers"
                : "sessionRevokeAll",
            )
          }}
        </p>
        <p>
          {{ plan.before.displayName }} ·
          <code>{{ plan.before.username }}</code>
        </p>
        <template v-if="plan.sessionSelection">
          <ul>
            <li v-for="id in plan.sessionSelection.ids" :key="id">
              <code class="technical-wrap">{{ id }}</code>
            </li>
          </ul>
          <p class="danger" v-if="plan.sessionSelection.actorSelected">
            {{ t("sessionCurrentWarning") }}
          </p>
          <p>{{ t("sessionSelectedSemantics") }}</p>
        </template>
        <template v-else
          ><p>{{ t("sessionRevokeSemantics") }}</p>
          <p v-if="plan.before.id === ownID" class="danger">
            {{ t("sessionCurrentWarning") }}
          </p></template
        ></template
      >
      >
      <template #diff
        ><div>
          <h3>{{ t("before") }}</h3>
          <p>
            {{
              t(
                plan.sessionSelection
                  ? "sessionSelectedBefore"
                  : "sessionBefore",
              )
            }}
          </p>
        </div>
        <div>
          <h3>{{ t("after") }}</h3>
          <p>
            {{
              t(plan.sessionSelection ? "sessionSelectedAfter" : "sessionAfter")
            }}
          </p>
        </div></template
      >
      <template #recovery
        ><p>{{ t("sessionUnknownHelp") }}</p>
        <p v-if="plan.sessionSelection">
          {{ t("sessionFailureBoundary") }}
        </p></template
      >
    </ApprovalReview>
  </div>
</template>
