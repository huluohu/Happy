<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { api, APIError, type State } from "./api";
import { ReadEpoch } from "./request-gate";
import {
  ProfileGate,
  parseProfileState,
  profilePayload,
  profileOutcome,
  parseProfilePlan,
  type ProfileState,
  type AccountPlan,
} from "./profile-model";
import ApprovalReview from "./ApprovalReview.vue";
import { messages, type MessageKey } from "./locales";
import { formatLocale, type Locale } from "./preferences";
import { resolveOutcome } from "./outcome";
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
  history: [];
}>();
const t = (key: MessageKey) => messages[props.locale][key];
const discardLabel: Record<Locale, string> = {
  "zh-Hans": "放弃未保存的修改",
  "zh-Hant": "捨棄未儲存的修改",
  "lzh-Hant": "棄未存之改",
  en: "Discard unsaved changes",
  fr: "Abandonner les modifications non enregistrées",
  eo: "Forĵeti nekonservitajn ŝanĝojn",
};
const profile = ref<ProfileState | null>(null),
  name = ref(""),
  password = ref(""),
  showPassword = ref(false),
  reading = ref(false),
  busy = ref(false),
  error = ref(""),
  notice = ref(""),
  plan = ref<AccountPlan | null>(null),
  uncertain = ref("");
const readGate = new ReadEpoch(),
  previewGate = new ProfileGate();
let alive = true,
  edited = false,
  key = "";
// Keep an already submitted review across a refresh; its reply may arrive
// after the state change. Never use an aggregate job as a profile receipt.
let submitted:
  | {
      id: string;
      session: string | undefined;
      owner: string | undefined;
      username: string;
      recheck?: boolean;
    }
  | undefined;
function canRecheck() {
  return (
    !!submitted?.recheck &&
    submitted.id === uncertain.value &&
    !!submitted.session &&
    !!submitted.owner &&
    submitted.session === props.state.sessionStamp &&
    submitted.owner === props.state.ownerStamp
  );
}
let focusGeneration = 0;
function focusChanged(event: FocusEvent) {
  if (event.target !== document.body) focusGeneration++;
}
function reviewFocus() {
  return {
    owned: !!document
      .getElementById("profile-review")
      ?.contains(document.activeElement),
    generation: focusGeneration,
  };
}
async function restoreReviewFocus(
  snapshot: ReturnType<typeof reviewFocus>,
  target: string,
) {
  await nextTick();
  if (
    alive &&
    props.active &&
    snapshot.owned &&
    snapshot.generation === focusGeneration &&
    document.activeElement === document.body
  )
    document.getElementById(target)?.focus();
}
const held = computed(
  () =>
    !props.active ||
    props.blocked ||
    busy.value ||
    reading.value ||
    !!uncertain.value ||
    props.state.writeBlocked ||
    props.state.canEditProfile !== true ||
    !profile.value ||
    profile.value.identityVersion !== props.state.identityVersion,
);
// Only the current verified self-profile can supply a reset baseline.
const canDiscardDraft = computed(
  () =>
    props.active &&
    props.state.canEditProfile === true &&
    !!profile.value &&
    profile.value.identityVersion === props.state.identityVersion &&
    !busy.value &&
    !reading.value &&
    !plan.value &&
    !uncertain.value &&
    (name.value !== profile.value.displayName ||
      !!password.value ||
      showPassword.value),
);
const errorText = computed(() =>
  t(
    error.value in messages.en
      ? (error.value as MessageKey)
      : "profile_request_failed",
  ),
);
const date = (value: string) =>
  new Intl.DateTimeFormat(formatLocale(props.locale), {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(new Date(value));
function report(e: unknown) {
  error.value =
    e instanceof APIError
      ? e.code
      : e instanceof Error && e.message in messages.en
        ? e.message
        : "profile_request_failed";
  if (error.value === "unauthorized") emit("unauthorized");
}
function invalidate() {
  previewGate.invalidate();
  if (!uncertain.value && !submitted) plan.value = null;
}
watch(
  [busy, uncertain, plan],
  () => emit("mutation-state", busy.value, !!uncertain.value, !!plan.value),
  { immediate: true },
);
watch(name, () => {
  edited = name.value !== profile.value?.displayName;
  invalidate();
});
watch([() => props.state.version, () => props.state.identityVersion], () => {
  invalidate();
  password.value = "";
  showPassword.value = false;
  if (props.active) void read();
});
watch(
  () => props.active,
  (active) => {
    if (!active) {
      password.value = "";
      showPassword.value = false;
      readGate.invalidate();
      reading.value = false;
    }
    // This view stays mounted across tabs. An off-page identity change
    // invalidates the old editing baseline without starting a hidden read.
    if (
      active &&
      props.state.canEditProfile === true &&
      !reading.value &&
      (canRecheck() ||
        !profile.value ||
        profile.value.identityVersion !== props.state.identityVersion)
    )
      void read();
  },
);
watch(
  () => props.state.jobs,
  () => {
    // Aggregate history is only a hint. The dedicated self-profile read
    // filters receipts to this actor and this operation on the server.
    if (
      uncertain.value &&
      !reading.value &&
      resolveOutcome(uncertain.value, props.state.jobs) !== "unknown"
    )
      void read();
  },
);
function settleFromProfile(value: ProfileState) {
  if (!uncertain.value) return;
  const original = value.jobs.filter((job) => job.planId === uncertain.value);
  if (original.length !== 1) return;
  const result = original[0]?.status;
  if (result !== "succeeded" && result !== "failed") return;
  if (result === "succeeded") {
    const review = plan.value;
    if (
      !review ||
      value.identityVersion <= review.identityVersion ||
      value.revision < review.after.revision ||
      (value.revision === review.after.revision &&
        value.displayName !== review.after.displayName)
    )
      return;
    // A later revision can supersede the name; this account's matching
    // durable job still proves that the original rename completed.
  }
  submitted = undefined;
  uncertain.value = "";
  plan.value = null;
  notice.value = result;
  error.value = "";
  if (result === "succeeded") edited = false;
  emit("receipt", "");
}
async function read(manual = false) {
  if (!props.active || props.state.canEditProfile !== true) return;
  // An explicit refresh may revalidate this same account after session renewal;
  // background work must not cross the submitting session.
  if (
    submitted &&
    (submitted.owner !== props.state.ownerStamp ||
      (!manual && submitted.session !== props.state.sessionStamp))
  )
    return;
  const pending = uncertain.value;
  if (submitted && pending) submitted.recheck = false;
  const request = readGate.begin();
  const sessionStamp = props.state.sessionStamp;
  const ownerStamp = props.state.ownerStamp;
  const current = () =>
    alive &&
    props.active &&
    props.state.canEditProfile === true &&
    props.state.sessionStamp === sessionStamp &&
    props.state.ownerStamp === ownerStamp &&
    readGate.accepts(request);
  reading.value = true;
  if (!uncertain.value) error.value = "";
  try {
    const value = parseProfileState(await api<unknown>("account/profile"));
    if (
      !current() ||
      value.identityVersion < (props.state.identityVersion ?? 0)
    )
      return;
    if (
      submitted &&
      (submitted.owner !== ownerStamp || submitted.username !== value.username)
    )
      return;
    if (pending && pending === uncertain.value) settleFromProfile(value);
    profile.value = value;
    if (!edited) {
      name.value = value.displayName;
      await nextTick();
      edited = false;
    }
  } catch (e) {
    if (current()) report(e);
  } finally {
    if (alive && readGate.accepts(request)) reading.value = false;
  }
}
async function discardDraft() {
  if (!canDiscardDraft.value || !profile.value) return;
  const heldFocus =
    document.activeElement === document.getElementById("profile-discard-draft");
  const generation = focusGeneration;
  name.value = profile.value.displayName;
  edited = false;
  password.value = "";
  showPassword.value = false;
  error.value = notice.value = "";
  await nextTick();
  if (
    alive &&
    props.active &&
    heldFocus &&
    generation === focusGeneration &&
    document.activeElement === document.body
  )
    document.getElementById("profile-name")?.focus();
}
async function refresh() {
  emit("refresh");
  await read(true);
}
async function prepare() {
  if (held.value || !profile.value) return;
  error.value = notice.value = "";
  let payload: ReturnType<typeof profilePayload>;
  try {
    payload = profilePayload(name.value, password.value);
    if (payload.displayName === profile.value.displayName)
      throw new Error("identity_unchanged");
  } catch (e) {
    report(e);
    return;
  }
  const before = profile.value,
    request = previewGate.begin(
      props.state.version,
      props.state.identityVersion ?? 0,
      name.value,
    );
  busy.value = true;
  showPassword.value = false;
  try {
    const value = await api<unknown>("account/profile-preview", payload);
    if (
      !alive ||
      !previewGate.accepts(
        request,
        props.state.version,
        props.state.identityVersion ?? 0,
        name.value,
      )
    )
      return;
    plan.value = parseProfilePlan(
      value,
      request.name,
      before,
      request.version,
      request.identityVersion,
    );
    key = crypto.randomUUID();
    await nextTick();
    if (props.active) document.getElementById("profile-review")?.focus();
  } catch (e) {
    if (
      alive &&
      previewGate.accepts(
        request,
        props.state.version,
        props.state.identityVersion ?? 0,
        name.value,
      )
    )
      report(
        e instanceof APIError && e.code === "connection_unknown"
          ? new APIError("profile_request_failed")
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
async function execute() {
  if (held.value || !plan.value) return;
  const id = plan.value.id,
    focus = reviewFocus();
  let focusTarget = "";
  let acceptedReply = false;
  busy.value = true;
  error.value = "";
  submitted = {
    id,
    session: props.state.sessionStamp,
    owner: props.state.ownerStamp,
    username: plan.value.before.username,
  };
  emit("receipt", id);
  try {
    const job = await api<unknown>("account/profile-execute", {
      planId: id,
      key,
      confirm: true,
    });
    if (!alive) return;
    const outcome = profileOutcome(id, job);
    if (outcome !== "failed") {
      uncertain.value = id;
      acceptedReply = outcome === "succeeded";
      if (!acceptedReply) error.value = "outcome_unknown";
    } else {
      submitted = undefined;
      notice.value = outcome;
      plan.value = null;
      emit("receipt", "");
      edited = false;
      await read();
      focusTarget = "profile-heading";
    }
    emit("refresh");
  } catch (e) {
    if (!alive) return;
    if (e instanceof APIError && e.code === "unauthorized") emit("receipt", "");
    report(e);
    if (
      error.value === "connection_unknown" ||
      error.value === "outcome_unknown"
    )
      uncertain.value = id;
    else {
      submitted = undefined;
      plan.value = null;
      emit("receipt", "");
    }
    emit("refresh");
  } finally {
    if (alive) {
      busy.value = false;
      // Do not wait for another identity-version change or resend the rename.
      if (submitted && submitted.id === uncertain.value)
        submitted.recheck = true;
      if (canRecheck())
        void read().then(() => {
          if (acceptedReply && !uncertain.value && notice.value === "succeeded")
            return restoreReviewFocus(focus, "profile-heading");
        });
      if (focusTarget) await restoreReviewFocus(focus, focusTarget);
    }
  }
}
async function cancel() {
  if (props.blocked || busy.value || !plan.value || uncertain.value) return;
  const focus = reviewFocus();
  let completed = false;
  busy.value = true;
  try {
    await api("account/profile-cancel", { planId: plan.value.id });
    if (alive) {
      plan.value = null;
      completed = true;
    }
  } catch (e) {
    if (alive) report(e);
  } finally {
    if (alive) {
      busy.value = false;
      if (completed) await restoreReviewFocus(focus, "profile-name");
    }
  }
}
onMounted(() => {
  document.addEventListener("focusin", focusChanged);
  if (props.active) void read();
});
onUnmounted(() => {
  document.removeEventListener("focusin", focusChanged);
  alive = false;
  readGate.invalidate();
  previewGate.invalidate();
  password.value = "";
  showPassword.value = false;
});
</script>
<template>
  <div>
    <section class="surface">
      <h2 id="profile-heading" tabindex="-1">{{ t("profile") }}</h2>
      <p>{{ t("profileIntro") }}</p>
      <p v-if="!state.canEditProfile" class="feedback">
        {{ t("profile_unavailable") }}
      </p>
      <p v-if="error" class="feedback danger" role="alert">{{ errorText }}</p>
      <p role="status" aria-live="polite">
        {{
          busy || reading ? t("pending") : notice ? t(notice as MessageKey) : ""
        }}
      </p>
      <button :disabled="busy || reading" @click="refresh">
        {{ t("refresh") }}
      </button>
      <form v-if="profile" novalidate @submit.prevent="prepare">
        <fieldset :disabled="held">
          <div class="fields">
            <div>
              <label for="profile-username">{{ t("authUsername") }}</label
              ><input
                id="profile-username"
                :value="profile.username"
                autocomplete="username"
                readonly
              />
            </div>
            <div>
              <label for="profile-name">{{ t("profileDisplayName") }}</label
              ><input
                id="profile-name"
                v-model="name"
                maxlength="160"
                autocomplete="nickname"
                aria-describedby="profile-name-help"
                required
              />
              <p id="profile-name-help" class="caption">
                {{ t("profileNameHelp") }}
              </p>
            </div>
            <div>
              <label for="profile-password">{{
                t("profileCurrentPassword")
              }}</label
              ><input
                id="profile-password"
                v-model="password"
                :type="showPassword ? 'text' : 'password'"
                autocomplete="current-password"
                maxlength="1024"
                required
              /><button
                type="button"
                :aria-pressed="showPassword"
                @click="showPassword = !showPassword"
              >
                {{ t(showPassword ? "authHidePassword" : "authShowPassword") }}
              </button>
            </div>
          </div>
          <button class="primary">{{ t("preview") }}</button>
        </fieldset>
        <button
          v-if="canDiscardDraft"
          id="profile-discard-draft"
          type="button"
          @click="discardDraft"
        >
          {{ discardLabel[locale] }}
        </button>
      </form>
    </section>
    <ApprovalReview
      v-if="plan"
      review-id="profile-review"
      :locale="locale"
      :busy="busy || blocked"
      :uncertain="!!uncertain"
      :expires="plan.expires"
      :version="plan.version"
      :identity-version="plan.identityVersion"
      @execute="execute"
      @cancel="cancel"
    >
      <template #impact
        ><p>{{ t("profileImpact") }}</p></template
      >
      <template #diff
        ><div>
          <h3>{{ t("before") }}</h3>
          <p>{{ plan.before.displayName }}</p>
        </div>
        <div>
          <h3>{{ t("after") }}</h3>
          <p>{{ plan.after.displayName }}</p>
        </div></template
      >
      <template #recovery
        ><p>{{ t("profileRecovery") }}</p></template
      >
    </ApprovalReview>
    <section v-if="profile" class="surface">
      <h2>{{ t("profileRecent") }}</h2>
      <p v-if="!profile.jobs.length" class="muted">
        {{ t("profileNoChanges") }}
      </p>
      <div v-else class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{{ t("jobId") }}</th>
              <th>{{ t("status") }}</th>
              <th>{{ t("time") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="job in profile.jobs" :key="job.id">
              <td>
                <code>{{ job.id.slice(0, 12) }}</code>
              </td>
              <td>
                {{
                  job.status in messages.en
                    ? t(job.status as MessageKey)
                    : t("unknown")
                }}
              </td>
              <td>{{ date(job.at) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <button @click="emit('history')">{{ t("profileMore") }}</button>
    </section>
  </div>
</template>
