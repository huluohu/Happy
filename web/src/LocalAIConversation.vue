<script setup lang="ts">
import {
  computed,
  onBeforeUnmount,
  onMounted,
  nextTick,
  ref,
  shallowRef,
  watch,
} from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import type { Locale } from "./preferences";
import { localAIText } from "./local-ai-locales";
import {
  localAISuggestionText,
  localAIIdleText,
} from "./local-ai-service-suggestion-locales";
import {
  localAIStopSuggestion,
  localAIIdleQuestion,
  localAIIdleSuggestion,
  type IdleTarget,
  localAIStopSuggestionQuestion,
} from "./local-ai-service-suggestion";
import type { AssistantServiceMutation } from "./assistant-operation-model";
import {
  decodeLocalAICapability,
  LOOPBACK_AI_ID,
  decodeLocalAIReview,
  decodeLocalAIStatus,
  decodeLocalAIResult,
  validLocalAIQuestion,
  type LocalAIContext,
  type LocalAIReview,
  type LocalAIStatus,
  type LocalAICapability,
} from "./local-ai-model";
import type { localAIRequest } from "./local-ai-api";
import type { StateReadStatus } from "./forwarding-diagnostics";
const props = defineProps<{
  readStatus?: StateReadStatus;
  active: boolean;
  context: LocalAIContext | null;
  navigationKey: string;
  locale: Locale;
  services: readonly { name: string; idle?: number }[];
  request: typeof localAIRequest;
  current: () => LocalAIContext | null;
  liveActive: () => boolean;
  suggestionBlocked?: boolean;
  handoffSuggestion?: (
    intent: AssistantServiceMutation,
    context: LocalAIContext,
    before?: number,
  ) => boolean;
}>();
const emit = defineEmits<{
  pending: [boolean];
  ready: [boolean];
  unauthorized: [];
}>();
const currentState = computed(
  () => props.readStatus === undefined || props.readStatus === "current",
);
const t = computed(() => localAIText[props.locale]);
const suggestionText = computed(() => localAISuggestionText[props.locale]);
const capability = shallowRef<LocalAICapability | null>(null),
  review = shallowRef<LocalAIReview | null>(null);
const approvedInput = ref("");
const wantsSuggestion = ref(false);
const wantsIdle = ref(false);
const idleTarget = computed<IdleTarget | null>(() => {
  if (selected.value.length !== 1) return null;
  const service = props.services.find((s) => s.name === selected.value[0]);
  return service?.idle ? { name: service.name, before: service.idle } : null;
});
const idleText = computed(() => localAIIdleText[props.locale]);
type Target = string | IdleTarget | null;
let reviewSuggestion: Target = null;
const selected = ref<string[]>([]),
  output = ref(""),
  notice = ref(""),
  pending = ref(0);
type Flow = {
  context: LocalAIContext;
  planId: string;
  modelId: string;
  key: string;
  jobId: string;
  status: LocalAIStatus | null;
  unknown: boolean;
  dispatched: boolean;
  cancelSent?: boolean;
  retired: boolean;
  readAttempted: boolean;
  suggestionTarget: Target;
  suggestionUsed: boolean;
};
const flow = shallowRef<Flow | null>(null);
let reviewContext: LocalAIContext | null = null;
let epoch = 0,
  draft = 0,
  disposed = false,
  timer: ReturnType<typeof setTimeout> | undefined,
  polls = 0;
const same = (
  a: LocalAIContext | null,
  b: LocalAIContext | null,
  full = true,
) =>
  !!a &&
  !!b &&
  a.session === b.session &&
  a.owner === b.owner &&
  a.identityVersion === b.identityVersion &&
  (!full || a.configVersion === b.configVersion);
const valid = (c: LocalAIContext, e: number) =>
  !disposed &&
  e === epoch &&
  props.active &&
  props.liveActive() &&
  same(c, props.current());
const authority = (c: LocalAIContext) =>
  !disposed && same(c, props.current(), false);
const suggestion = computed(() => {
  const f = flow.value;
  return f &&
    f.status?.status === "succeeded" &&
    !f.retired &&
    !f.suggestionUsed &&
    currentState.value &&
    valid(f.context, epoch) &&
    Date.parse(f.status.expires) > Date.now()
    ? f.suggestionTarget && typeof f.suggestionTarget !== "string"
      ? idleTarget.value?.name === f.suggestionTarget.name &&
        idleTarget.value.before === f.suggestionTarget.before
        ? localAIIdleSuggestion(output.value, f.suggestionTarget)
        : null
      : localAIStopSuggestion(output.value, f.suggestionTarget)
    : null;
});
// A button captured from one answer must not spend its replacement.
const reviewSuggestionFromAnswer = computed(() => {
  const f = flow.value;
  const next = suggestion.value;
  return () => {
    if (f !== flow.value || next !== suggestion.value) return;
    if (
      !f ||
      !next ||
      props.suggestionBlocked ||
      pending.value ||
      !valid(f.context, epoch) ||
      f.suggestionUsed ||
      Date.parse(f.status?.expires ?? "") <= Date.now()
    )
      return;
    // A blocked or stale editor handoff must not spend the local answer.
    const before =
      f.suggestionTarget && typeof f.suggestionTarget !== "string"
        ? f.suggestionTarget.before
        : undefined;
    if (!props.handoffSuggestion?.(next, { ...f.context }, before)) return;
    f.suggestionUsed = true;
    publish(f);
  };
});
const ready = computed(
  () =>
    props.active &&
    !!props.context &&
    currentState.value &&
    capability.value?.available === true &&
    !pending.value &&
    !flow.value,
);
watch(ready, (v) => emit("ready", v), { immediate: true });
watch(pending, (v) => emit("pending", v > 0));
const terminal = (f: Flow) =>
  !!f.status &&
  ["succeeded", "failed", "cancelled"].includes(f.status.status) &&
  !f.unknown;
function stopPoll() {
  if (timer !== undefined) clearTimeout(timer);
  timer = undefined;
}
// Resolve ownership by tuple, not object identity: shallow publication copies metadata.
function owned(f: Flow) {
  return (
    flow.value?.key === f.key && same(flow.value.context, f.context, false)
  );
}
function publish(f: Flow) {
  if (owned(f)) flow.value = { ...f };
}
async function call(
  action: Parameters<typeof localAIRequest>[0],
  body: unknown,
  c: LocalAIContext,
  dispatch?: () => void,
) {
  pending.value++;
  try {
    return await props.request(action, body, c, undefined, dispatch);
  } finally {
    pending.value--;
  }
}
function error(
  c: LocalAIContext,
  e: number,
  err: unknown,
  message = t.value.requestFailed,
) {
  if (!valid(c, e)) return;
  notice.value = message;
  if (
    err &&
    typeof err === "object" &&
    (("status" in err && err.status === 401) ||
      ("code" in err && err.code === "unauthorized"))
  )
    emit("unauthorized");
}
async function discard(r: LocalAIReview, c: LocalAIContext) {
  if (!authority(c)) return;
  try {
    await call("review-cancel", { planId: r.id }, c);
  } catch {
    /* A discarded review is not a cancellation receipt for an admitted job. */
  }
}
let focusEpoch = 0;
function focusEvent(event: FocusEvent) {
  if (event.target !== document.body) focusEpoch++;
}
function focusLease() {
  return {
    focusEpoch,
    epoch,
    context: props.context,
    owned: !!document
      .getElementById("local-ai-review")
      ?.contains(document.activeElement),
  };
}
async function restoreFocus(lease: ReturnType<typeof focusLease>) {
  await nextTick();
  if (
    lease.owned &&
    lease.focusEpoch === focusEpoch &&
    lease.context &&
    valid(lease.context, lease.epoch) &&
    document.activeElement === document.body
  )
    document.getElementById("local-ai-heading")?.focus();
}
function cancelReview() {
  const lease = focusLease();
  invalidateDraft();
  void restoreFocus(lease);
}
onMounted(() => document.addEventListener("focusin", focusEvent));
function invalidateDraft() {
  draft++;
  const r = review.value,
    c = reviewContext;
  review.value = null;
  reviewContext = null;
  reviewSuggestion = null;
  if (r && c) void discard(r, { ...c });
}
// Expiry withdraws only an unused local approval. It is not a reason to
// issue cancellation or discard a previously dispatched request.
function expireReview(r: LocalAIReview) {
  if (review.value !== r) return;
  const lease = focusLease();
  review.value = null;
  reviewContext = null;
  reviewSuggestion = null;
  notice.value = t.value.reviewStale;
  void restoreFocus(lease);
}
watch(review, (r, _, cleanup) => {
  if (!r) return;
  let alarm: ReturnType<typeof setTimeout>;
  const checkDeadline = () => {
    if (review.value !== r) return;
    const left = Date.parse(r.expires) - Date.now();
    if (left <= 0) expireReview(r);
    else alarm = setTimeout(checkDeadline, Math.min(left, 2_147_483_647));
  };
  cleanup(() => clearTimeout(alarm));
  checkDeadline();
});
async function availability() {
  const c = props.context;
  if (!c || !props.active || pending.value) return;
  const e = epoch;
  try {
    const v = decodeLocalAICapability(await call("descriptor", undefined, c));
    if (valid(c, e)) capability.value = v;
  } catch (err) {
    error(c, e, err);
  }
}
async function prepare(question: string) {
  if (!ready.value) {
    notice.value = flow.value ? t.value.busy : t.value.unavailable;
    return;
  }
  const c = props.context!;
  const target = wantsIdle.value
    ? idleTarget.value
    : wantsSuggestion.value && selected.value.length === 1
      ? (selected.value[0] ?? null)
      : null;
  if (target)
    question =
      (typeof target === "string"
        ? localAIStopSuggestionQuestion(question, target)
        : localAIIdleQuestion(question, target)) ?? "";
  if (!validLocalAIQuestion(question)) {
    notice.value = t.value.questionInvalid;
    return;
  }
  invalidateDraft();
  const d = draft,
    e = epoch,
    names = [...selected.value].sort(),
    modelId = capability.value?.model?.ID;
  notice.value = "";
  try {
    const r = decodeLocalAIReview(
      await call("preview", { question, serviceNames: names }, c),
      modelId,
    );
    if (!valid(c, e) || d !== draft) {
      void discard(r, c);
      return;
    }
    if (
      r.question !== question ||
      r.version !== c.configVersion ||
      r.identityVersion !== c.identityVersion ||
      JSON.stringify(r.evidence.map((x) => x.name)) !== JSON.stringify(names)
    ) {
      void discard(r, c);
      notice.value = t.value.reviewStale;
      return;
    }
    if (Date.parse(r.expires) <= Date.now()) {
      notice.value = t.value.reviewStale;
      return;
    }
    reviewContext = { ...c };
    reviewSuggestion =
      target &&
      r.evidence.length === 1 &&
      r.evidence[0]?.state ===
        (typeof target === "string" ? "running" : "stopped")
        ? target
        : null;
    review.value = r;
  } catch (err) {
    error(c, e, err);
  }
}
// Changes of eligibility or baseline cannot silently change what was opted into.
watch(
  () => idleTarget.value?.before,
  () => {
    if (flow.value) return;
    wantsIdle.value = false;
    wantsSuggestion.value = false;
    invalidateDraft();
  },
);
function clearServiceContext() {
  selected.value = [];
  wantsSuggestion.value = false;
  wantsIdle.value = false;
}
function questionOnly() {
  if (flow.value || pending.value || !selected.value.length) return;
  clearServiceContext();
  notice.value = "";
  invalidateDraft();
}
watch(
  [() => props.services.map((s) => s.name), () => !!flow.value],
  ([names]) => {
    if (flow.value || selected.value.every((name) => names.includes(name)))
      return;
    // Losing the current roster must not leave an invisible selection
    // or let a late preview restore its original approval.
    clearServiceContext();
    invalidateDraft();
    notice.value = t.value.reviewStale;
  },
);
function choose(name: string, event: Event) {
  const checked = (event.target as HTMLInputElement).checked;
  if (
    flow.value ||
    pending.value ||
    !props.services.some((s) => s.name === name)
  )
    return;
  const next = checked
    ? [...selected.value, name]
    : selected.value.filter((n) => n !== name);
  if (next.length > 8) {
    (event.target as HTMLInputElement).checked = false;
    notice.value = t.value.selectionLimit;
    return;
  }
  selected.value = next;
  wantsSuggestion.value = false;
  wantsIdle.value = false;
  invalidateDraft();
}
// Keep the admitted job for explicit readback, never the answer or its
// service suggestion after the owner can no longer confirm that job.
function unconfirmedJob(f: Flow) {
  const live = flow.value;
  if (!live?.jobId || !owned(f) || f.jobId !== live.jobId) return;
  output.value = "";
  publish({ ...live, unknown: true });
}
// A detached button must not resolve against a replacement owner or job.
const readAnswer = computed(() => {
  const f = flow.value;
  return () => {
    if (f && f === flow.value && f.status?.status === "succeeded")
      return result(f);
  };
});
async function result(f: Flow, automatic = false) {
  if (
    !currentState.value ||
    !owned(f) ||
    f.retired ||
    !valid(f.context, epoch) ||
    pending.value
  )
    return;
  if (automatic && f.readAttempted) return;
  f.readAttempted = true;
  publish(f);
  const e = epoch;
  try {
    const r = decodeLocalAIResult(
      await call("result", { jobId: f.jobId }, f.context),
      f.modelId,
    );
    if (r.jobId !== f.jobId) throw Error("invalid_response");
    if (!owned(f) || !valid(f.context, e) || f.retired) return;
    f.status = r;
    f.unknown = false;
    publish(f);
    output.value = r.status === "succeeded" ? r.text! : "";
    if (notice.value === t.value.requestFailed) notice.value = "";
  } catch (err) {
    unconfirmedJob(f);
    error(f.context, e, err);
  }
}
function schedule(f: Flow) {
  stopPoll();
  if (
    !owned(f) ||
    !valid(f.context, epoch) ||
    f.retired ||
    terminal(f) ||
    polls >= 120
  )
    return;
  timer = setTimeout(() => {
    polls++;
    if (props.readStatus === "reading") schedule(f);
    else void check();
  }, 1000);
}
async function check() {
  const f = flow.value;
  if (
    !currentState.value ||
    !f?.jobId ||
    pending.value ||
    !authority(f.context)
  )
    return;
  const e = epoch;
  try {
    const s = decodeLocalAIStatus(
      await call("status", { jobId: f.jobId }, f.context),
    );
    if (s.jobId !== f.jobId) throw Error("invalid_response");
    if (!owned(f) || !authority(f.context)) return;
    if (s.status !== "succeeded") output.value = "";
    f.status = s;
    f.unknown = false;
    publish(f);
    if (
      s.status === "cancelled" &&
      valid(f.context, e) &&
      notice.value === t.value.cancelUnknown
    )
      notice.value = "";
    if (valid(f.context, e) && !f.retired && s.status === "succeeded")
      await result(f, true);
    else schedule(f);
  } catch (err) {
    unconfirmedJob(f);
    error(f.context, e, err);
  }
}
// Closing can race an explicit cancellation in the authentication queue.
// Never enqueue a second one or retry a dispatched unknown on navigation.
let cancelling: Flow | undefined;
function cancelOnClose(f: Flow) {
  if (
    f.jobId &&
    !f.cancelSent &&
    f.status?.status !== "cancelled" &&
    f.status?.status !== "cancel_requested"
  )
    void cancel(f);
}
async function cancel(f = flow.value) {
  if (!f?.jobId || !authority(f.context) || cancelling === f) return;
  cancelling = f;
  stopPoll();
  const e = epoch;
  try {
    const s = decodeLocalAIStatus(
      await call("cancel", { jobId: f.jobId }, f.context, () => {
        if (!authority(f.context)) throw Error("stale");
        f.cancelSent = true;
      }),
    );
    if (s.jobId !== f.jobId) throw Error("invalid_response");
    if (!owned(f) || !authority(f.context)) return;
    if (s.status !== "succeeded") output.value = "";
    f.status = s;
    f.unknown = false;
    publish(f);
    if (valid(f.context, e)) schedule(f);
  } catch (err) {
    unconfirmedJob(f);
    error(f.context, e, err, t.value.cancelUnknown);
  } finally {
    if (cancelling === f) cancelling = undefined;
  }
}
async function execute(recover = false) {
  if (pending.value) return;
  let f = flow.value;
  let firstDeadline: number | undefined;
  const c = props.context,
    e = epoch;
  if (!currentState.value || !c || !valid(c, e)) return;
  if (recover) {
    if (!f || !same(f.context, c) || !f.unknown) return;
  } else {
    const r = review.value;
    if (f || !r || !capability.value?.available) return;
    if (
      r.version !== c.configVersion ||
      r.identityVersion !== c.identityVersion
    )
      return;
    firstDeadline = Date.parse(r.expires);
    if (firstDeadline <= Date.now()) {
      expireReview(r);
      return;
    }
    f = {
      context: { ...c },
      planId: r.id,
      modelId: r.modelId,
      key: crypto.randomUUID().replaceAll("-", ""),
      jobId: "",
      status: null,
      unknown: false,
      dispatched: false,
      retired: false,
      readAttempted: false,
      suggestionTarget: reviewSuggestion,
      suggestionUsed: false,
    };
    const lease = focusLease();
    approvedInput.value = r.inputText;
    flow.value = f;
    review.value = null;
    void restoreFocus(lease);
    reviewContext = null;
    reviewSuggestion = null;
    draft++;
    output.value = "";
    polls = 0;
  }
  const original = f!;
  let expiredBeforeDispatch = false;
  try {
    const s = decodeLocalAIStatus(
      await call(
        "execute",
        { planId: original.planId, key: original.key, confirm: true },
        original.context,
        () => {
          if (
            !currentState.value ||
            !valid(original.context, e) ||
            !owned(original)
          )
            throw Error("stale");
          // Authentication can wait behind another tab. Only the very first
          // send needs unused approval; recovery keeps the original key.
          if (firstDeadline !== undefined && firstDeadline <= Date.now()) {
            expiredBeforeDispatch = true;
            throw Error("stale");
          }
          original.dispatched = true;
          publish(original);
        },
      ),
    );
    if (!owned(original) || !authority(original.context)) return;
    original.jobId = s.jobId;
    original.status = s;
    original.unknown = false;
    original.retired ||= !valid(original.context, e);
    publish(original);
    if (original.retired) {
      cancelOnClose(original);
      return;
    }
    if (s.status === "succeeded") await result(original, true);
    else schedule(original);
  } catch (err) {
    if (owned(original)) {
      if (original.dispatched) {
        original.unknown = true;
        publish(original);
      } else {
        flow.value = null;
        approvedInput.value = "";
      }
    }
    error(
      original.context,
      e,
      err,
      expiredBeforeDispatch ? t.value.reviewStale : t.value.requestFailed,
    );
  }
}
function clear() {
  const f = flow.value;
  if (f && terminal(f) && !pending.value) {
    clearServiceContext();
    flow.value = null;
    approvedInput.value = "";
    output.value = "";
    notice.value = "";
  }
}
function retire() {
  epoch++;
  stopPoll();
  invalidateDraft();
  clearServiceContext();
  approvedInput.value = "";
  output.value = "";
  capability.value = null;
  notice.value = "";
  const f = flow.value;
  if (f && !f.retired) {
    f.retired = true;
    publish(f);
    cancelOnClose(f);
  }
}
// A dashboard read replaces the context object, but does not by itself
// withdraw a confirmed local job. Compare the authority fields individually.
watch(
  [
    () => props.active,
    () => props.navigationKey,
    () => props.context?.session,
    () => props.context?.owner,
    () => props.context?.identityVersion,
    () => props.context?.configVersion,
  ],
  () => {
    retire();
    if (flow.value && !same(flow.value.context, props.context, false))
      flow.value = null;
    if (props.active && currentState.value) void availability();
  },
  { immediate: true },
);
watch(
  () => props.readStatus,
  (state) => {
    if (state === "failed" || state === "idle") {
      retire();
    } else if (state === "reading") {
      // Never carry an unused approval across a non-current dashboard.
      invalidateDraft();
    } else if (props.active && !flow.value && !capability.value) {
      void availability();
    }
  },
);
onBeforeUnmount(() => {
  document.removeEventListener("focusin", focusEvent);
  retire();
  disposed = true;
  emit("pending", false);
  emit("ready", false);
});
defineExpose({ prepare, invalidateDraft });
</script>
<template>
  <section
    v-if="currentState"
    v-show="active"
    class="local-ai-conversation"
    aria-labelledby="local-ai-heading"
  >
    <h3 id="local-ai-heading" tabindex="-1">{{ t.title }}</h3>
    <p class="muted">{{ t.boundary }}</p>
    <p v-if="!context">{{ t.owner }}</p>
    <p v-else-if="capability && !capability.available">{{ t.unavailable }}</p>
    <button
      v-if="!capability"
      :disabled="!!pending || !context"
      @click="availability"
    >
      {{ t.availability }}
    </button>
    <fieldset v-if="capability?.available" :disabled="!!pending || !!flow">
      <legend>{{ t.evidence }} · {{ selected.length }}/8</legend>
      <p v-if="capability.model">
        <bdi>{{ capability.model.Model }}</bdi>
      </p>
      <button
        v-if="selected.length > 0 && !flow"
        id="local-ai-question-only"
        type="button"
        @click="questionOnly"
      >
        {{ t.questionOnly }}
      </button>
      <p class="muted">{{ t.evidenceHelp }}</p>
      <label v-for="service in services" :key="service.name"
        ><input
          type="checkbox"
          :checked="selected.includes(service.name)"
          @change="choose(service.name, $event)"
        />{{ service.name }}</label
      >
      <label v-if="idleTarget"
        ><input
          id="local-ai-opt-in-tcp-idle"
          v-model="wantsIdle"
          type="checkbox"
          @change="invalidateDraft"
        />{{ idleText[0] }} · {{ idleTarget.before }} s</label
      >
      <label v-else-if="selected.length === 1">
        <input
          id="local-ai-opt-in-service-suggestion"
          v-model="wantsSuggestion"
          type="checkbox"
          @change="invalidateDraft"
        />
        {{ suggestionText[0] }}
      </label>
    </fieldset>
    <ApprovalReview
      v-if="review"
      :locale="locale"
      :busy="!!pending"
      :uncertain="false"
      :expires="review.expires"
      :version="review.version"
      :identity-version="review.identityVersion"
      review-id="local-ai-review"
      :execute-label="t.run"
      @execute="execute()"
      @cancel="cancelReview"
      ><template #impact
        ><p>
          {{
            t.limits.replace(
              "{tokens}",
              String(capability?.model?.MaxGeneratedTokens ?? 128),
            )
          }}
        </p>
        <p v-if="capability?.model?.ID === LOOPBACK_AI_ID">
          {{ capability.model.Model }}: {{ t.loopbackNotice }}
        </p>
        <p v-else>{{ t.network }}</p>
        <p>{{ t.budget }}: {{ review.budget.remaining }}</p></template
      ><template #diff
        ><h4>{{ t.input }}</h4>
        <pre>{{ review.inputText }}</pre>
      </template></ApprovalReview
    >
    <p v-if="notice" role="status">{{ notice }}</p>
    <section v-if="flow">
      <section v-if="approvedInput" aria-labelledby="local-ai-original-input">
        <h4 id="local-ai-original-input">{{ t.originalInput }}</h4>
        <pre>{{ approvedInput }}</pre>
      </section>
      <p role="status">
        {{
          flow.unknown
            ? t.unknown
            : flow.status
              ? t[flow.status.status]
              : t.pending
        }}
      </p>
      <p v-if="flow.retired" class="muted">{{ t.resultCleared }}</p>
      <template v-if="flow.unknown && !flow.jobId"
        ><p>{{ t.recoverHelp }}</p>
        <button
          id="local-ai-recover"
          :disabled="!!pending || !same(flow.context, context)"
          @click="execute(true)"
        >
          {{ t.recover }}
        </button></template
      >
      <template v-if="flow.jobId"
        ><button id="local-ai-check" :disabled="!!pending" @click="check">
          {{ t.check }}</button
        ><button :disabled="!!pending" @click="cancel()">{{ t.cancel }}</button
        ><button
          v-if="flow.status?.status === 'succeeded' && !flow.retired"
          :disabled="!!pending"
          v-on="{ click: readAnswer }"
        >
          {{ t.read }}
        </button></template
      >
      <button
        id="local-ai-clear"
        v-if="terminal(flow)"
        :disabled="!!pending"
        @click="clear"
      >
        {{ t.clear }}
      </button>
    </section>
    <section v-if="output" aria-labelledby="local-ai-answer">
      <h4 id="local-ai-answer">{{ t.result }}</h4>
      <pre>{{ output }}</pre>
      <p class="muted">{{ t.finish }}</p>
      <button
        v-if="suggestion"
        id="local-ai-review-service-suggestion"
        type="button"
        :disabled="!!pending || suggestionBlocked || !handoffSuggestion"
        @click="reviewSuggestionFromAnswer"
      >
        <template v-if="suggestion.kind === 'service.set-tcp-idle'"
          >{{ idleText[1] }}: <bdi>{{ suggestion.name }}</bdi> ·
          {{ idleTarget?.before }} s → {{ suggestion.seconds }} s</template
        >
        <template v-else
          >{{ suggestionText[1] }}: <bdi>{{ suggestion.name }}</bdi></template
        >
      </button>
    </section>
  </section>
</template>
