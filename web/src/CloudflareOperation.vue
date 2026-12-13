<script setup lang="ts">
import {
  computed,
  ref,
  shallowRef,
  watch,
  onBeforeUnmount,
  toRaw,
  onMounted,
  nextTick,
} from "vue";
import ApprovalReview from "./ApprovalReview.vue";
import {
  CloudflareController,
  copyCloudflareFlow,
  type CloudflareFlow,
} from "./cloudflare-operation-controller";
import {
  decodeCloudflareCapability,
  decodeCloudflareCurrent,
  type CloudflareCapability,
  type CloudflareCurrent,
  type CloudflareUnresolvedView,
} from "./cloudflare-operation-model";
import { decodeCloudflareDNSSpec } from "./cloudflare-dns-model";
function isCloudflareDNSSpec(value: unknown): boolean {
  try {
    decodeCloudflareDNSSpec(toRaw(value));
    return true;
  } catch {
    return false;
  }
}
import type {
  CloudflareContext,
  cloudflareRequest,
} from "./cloudflare-operation-api";
import type { Spec } from "./api";
import type { Locale } from "./preferences";
import {
  cloudflareOperationText,
  cloudflareOperationLabels,
} from "./cloudflare-operation-locales";
const props = defineProps<{
  recovery?: Readonly<Record<string, CloudflareFlow>>;
  active: boolean;
  locale: Locale;
  services: Spec[];
  context: CloudflareContext | null;
  current: () => CloudflareContext | null;
  liveActive: () => boolean;
  blocked: boolean;
  request: typeof cloudflareRequest;
  cancelReview: (id: string, context: CloudflareContext) => Promise<unknown>;
}>();
const emit = defineEmits<{
  pending: [boolean];
  retain: [{ owner: string; flow: CloudflareFlow | null }];
}>();
const revision = ref(0),
  consent = ref(false),
  name = ref(""),
  loading = ref(false),
  loadError = ref(false);
const capability = shallowRef<CloudflareCapability | null>(null);
const historyBusy = ref(false);
const historyError = ref(false);
const historyObservation = shallowRef<CloudflareCurrent | null>(null);
const controller = new CloudflareController(
  props.current,
  () => props.active && props.liveActive() && !props.blocked,
  props.request,
  () => {
    revision.value++;
    const owner = controller.flow?.context.owner ?? props.context?.owner;
    // A queued confirmation has no server receipt. Retain its exact tuple
    // only once the transport enters dispatch, before awaiting any reply.
    if (owner && (!controller.flow || controller.flow.dispatched))
      emit("retain", {
        owner,
        flow: controller.flow ? copyCloudflareFlow(controller.flow) : null,
      });
    emit("pending", controller.pending || loading.value || historyBusy.value);
  },
  Date.now,
  props.cancelReview,
);
controller.flow = props.context
  ? (props.recovery?.[props.context.owner] ?? null)
  : null;
const model = computed(() => {
  void revision.value;
  return {
    review: controller.review,
    flow:
      controller.flow?.dispatched &&
      props.context?.owner === controller.flow.context.owner
        ? controller.flow
        : null,
    observation:
      props.context?.owner === controller.flow?.context.owner
        ? controller.observation
        : null,
    pending: controller.pending,
    error: controller.error,
  };
});
const labels = computed(() => cloudflareOperationLabels[props.locale]);
const composing = ref(false);
const retentionFull = computed(
  () =>
    Object.keys(props.recovery ?? {}).length >= 64 &&
    !props.recovery?.[props.context?.owner ?? ""],
);
const text = computed(() => cloudflareOperationText[props.locale]);
const choices = computed(() =>
  props.services.filter((s) => isCloudflareDNSSpec(s) && s.enabled),
);
const selected = computed(() =>
  choices.value.find((s) => s.name === name.value),
);
const binding = computed<"missingReference" | "wrongZone" | "matched" | null>(
  () => {
    const service = selected.value,
      descriptor = capability.value;
    if (!descriptor?.available || !service || !isCloudflareDNSSpec(service))
      return null;
    const config = service.cloudflareDNS!;
    const entry = descriptor.credentials.find(
      (c) => c.ref === config.credentialRef,
    );
    if (!entry) return "missingReference";
    return entry.zoneId === config.zoneId ? "matched" : "wrongZone";
  },
);
const available = computed(() => binding.value === "matched");
let generation = 0;
async function load() {
  const c = props.current();
  if (
    !c ||
    !props.active ||
    !props.liveActive() ||
    props.blocked ||
    loading.value ||
    historyBusy.value ||
    controller.pending
  )
    return;
  const e = generation;
  loading.value = true;
  // Refresh cannot reuse the previous descriptor, consent or unsubmitted review.
  // A dispatched flow still owns its original receipt, even if this read fails.
  capability.value = null;
  consent.value = false;
  if (controller.review) controller.retire();
  loadError.value = false;
  historyObservation.value = null;
  historyError.value = false;
  emit("pending", true);
  try {
    const v = await props.request("descriptor", undefined, c);
    if (
      e === generation &&
      props.active &&
      props.liveActive() &&
      !props.blocked &&
      JSON.stringify(c) === JSON.stringify(props.current())
    )
      capability.value = decodeCloudflareCapability(v);
  } catch {
    if (e === generation) loadError.value = true;
  } finally {
    loading.value = false;
    emit("pending", controller.pending);
  }
}
async function observeHistory(row: CloudflareUnresolvedView) {
  const c = props.current();
  if (
    !c ||
    !props.active ||
    !props.liveActive() ||
    props.blocked ||
    historyBusy.value ||
    loading.value ||
    controller.pending ||
    controller.review ||
    controller.flow ||
    !capability.value?.recentUnresolved?.includes(row)
  )
    return;
  const e = generation;
  const current = () =>
    e === generation &&
    props.active &&
    props.liveActive() &&
    !props.blocked &&
    JSON.stringify(c) === JSON.stringify(props.current());
  historyBusy.value = true;
  historyObservation.value = null;
  historyError.value = false;
  emit("pending", true);
  try {
    const result = await props.request(
      "read-current",
      { jobId: row.id, readConsent: true },
      c,
    );
    if (current())
      historyObservation.value = decodeCloudflareCurrent(result, row);
  } catch {
    if (current()) historyError.value = true;
  } finally {
    historyBusy.value = false;
    emit("pending", controller.pending || loading.value);
  }
}
async function prepare(event?: Event) {
  event?.preventDefault();
  if (
    (Object.keys(props.recovery ?? {}).length >= 64 &&
      !props.recovery?.[props.context?.owner ?? ""]) ||
    composing.value ||
    loading.value ||
    historyBusy.value ||
    (event as Event & { isComposing?: boolean })?.isComposing ||
    controller.review ||
    controller.flow ||
    controller.pending ||
    props.blocked ||
    !available.value ||
    !selected.value ||
    !consent.value
  )
    return;
  // Spend this one read before dispatch, even if the response is lost.
  consent.value = false;
  await controller.prepare(toRaw(selected.value), true);
}
let focusEpoch = 0;
function focused(event: FocusEvent) {
  if (event.target !== document.body) focusEpoch++;
}
onMounted(() => document.addEventListener("focusin", focused));
function lease() {
  return {
    focusEpoch,
    generation,
    owner: props.context?.owner,
    owned: !!document
      .getElementById("cf-operation-review")
      ?.contains(document.activeElement),
  };
}
async function restoreFocus(l: ReturnType<typeof lease>) {
  await nextTick();
  if (
    l.owned &&
    l.generation === generation &&
    l.focusEpoch === focusEpoch &&
    props.active &&
    props.liveActive() &&
    l.owner === props.context?.owner &&
    document.activeElement === document.body
  )
    document.getElementById("cf-operation-heading")?.focus();
}
async function execute() {
  const l = lease();
  await controller.execute();
  void restoreFocus(l);
}
function discard() {
  const l = lease();
  controller.retire();
  void restoreFocus(l);
  consent.value = false;
}
watch(name, discard);
watch(
  () => [
    props.active,
    props.context?.session,
    props.context?.owner,
    props.context?.identityVersion,
    props.context?.configVersion,
  ],
  () => {
    generation++;
    composing.value = false;
    discard();
    controller.flow = props.context
      ? (props.recovery?.[props.context.owner] ?? null)
      : null;
    revision.value++;
    capability.value = null;
    historyObservation.value = null;
    historyError.value = false;
    name.value = "";
    consent.value = false;
  },
);
onBeforeUnmount(() => {
  document.removeEventListener("focusin", focused);
  generation++;
  discard();
});
</script>
<template>
  <section
    v-show="active"
    class="surface"
    aria-labelledby="cf-operation-heading"
  >
    <h2 id="cf-operation-heading" tabindex="-1">{{ text.title }}</h2>
    <p>{{ text.boundary }}</p>
    <button
      id="cf-operation-load"
      :disabled="loading || historyBusy || model.pending || blocked || !context"
      @click="load"
    >
      {{ text.load }}
    </button>
    <p v-if="capability && !capability.available">{{ text.unavailable }}</p>
    <section v-if="capability?.recentUnresolved?.length && !model.flow">
      <h3>{{ text.unresolved }}</h3>
      <p>{{ text.unknown }}</p>
      <p v-if="historyError" role="alert">{{ text.failed }}</p>
      <ul>
        <li v-for="row in capability.recentUnresolved" :key="row.id">
          <p :id="'cf-operation-history-target-' + row.id">
            {{ row.service }} · {{ row.recordName }} · {{ row.recordType }} ·
            {{ text.target }}: {{ row.after }} · {{ row.at }}
          </p>
          <button
            :id="'cf-operation-history-observe-' + row.id"
            type="button"
            :disabled="
              loading ||
              historyBusy ||
              model.pending ||
              !!model.review ||
              blocked ||
              !context
            "
            @click="observeHistory(row)"
          >
            {{ text.observe }}
          </button>
          <p
            v-if="historyObservation?.jobId === row.id"
            :id="'cf-operation-history-result-' + row.id"
            role="status"
          >
            {{ text.observed }}: {{ historyObservation.content }} ·
            {{ historyObservation.observedAt }} ·
            {{
              historyObservation.matchesTarget ? text.matches : text.differs
            }}
            ·
            {{ labels.unknown }}
          </p>
        </li>
      </ul>
    </section>
    <p v-if="!choices.length" id="cf-operation-empty">{{ labels.empty }}</p>
    <p v-if="!context">{{ labels.permission }}</p>
    <form
      novalidate
      @submit="prepare"
      @compositionstart="composing = true"
      @compositionend="composing = false"
    >
      <label
        >{{ text.service
        }}<select
          id="cf-operation-service"
          v-model="name"
          :disabled="model.pending || !!model.flow || blocked"
        >
          <option value="">—</option>
          <option v-for="s in choices" :key="s.name" :value="s.name">
            {{ s.name }}
          </option>
        </select></label
      >
      <p
        v-if="
          active &&
          context &&
          !blocked &&
          !model.flow &&
          binding &&
          binding !== 'matched'
        "
        id="cf-operation-binding"
        role="status"
      >
        {{ labels[binding] }}
      </p>
      <label class="check"
        ><input
          id="cf-operation-consent"
          v-model="consent"
          type="checkbox"
          :disabled="
            loading ||
            model.pending ||
            !!model.review ||
            !!model.flow ||
            blocked
          "
        />{{ text.consent }}</label
      >
      <button
        id="cf-operation-preview"
        :disabled="
          retentionFull ||
          !available ||
          !consent ||
          !!model.review ||
          historyBusy ||
          model.pending ||
          !!model.flow ||
          blocked ||
          !context
        "
      >
        {{ text.preview }}
      </button>
    </form>
    <p v-if="retentionFull" role="alert">{{ labels.capacity }}</p>
    <p v-if="loadError || model.error" role="alert">{{ text.failed }}</p>
    <ApprovalReview
      v-if="model.review"
      :locale="locale"
      :busy="model.pending || blocked || model.review.noOp"
      :uncertain="false"
      :expires="model.review.expires"
      :version="model.review.version"
      :identity-version="model.review.identityVersion"
      review-id="cf-operation-review"
      :execute-label="text.patch"
      @execute="execute"
      @cancel="discard"
    >
      <template #impact
        ><p>{{ text.boundary }}</p>
        <p v-if="model.review.noOp">{{ text.noOp }}</p></template
      >
      <template #diff
        ><dl>
          <dt>{{ text.service }}</dt>
          <dd>{{ model.review.service }}</dd>
          <dt>{{ labels.provider }}</dt>
          <dd>{{ model.review.provider }} · {{ model.review.origin }}</dd>
          <dt>{{ labels.reference }}</dt>
          <dd>
            {{ model.review.credentialRef }} / {{ model.review.zoneId }} /
            {{ model.review.recordId }}
          </dd>
          <dt>DNS</dt>
          <dd>{{ model.review.recordName }} · {{ model.review.recordType }}</dd>
          <dt>{{ text.before }}</dt>
          <dd>{{ model.review.before }}</dd>
          <dt>{{ text.after }}</dt>
          <dd>{{ model.review.after }}</dd>
          <dt>{{ labels.observedWhen }}</dt>
          <dd>{{ model.review.observedAt }}</dd>
        </dl></template
      >
    </ApprovalReview>
    <button
      v-if="model.review?.noOp"
      :disabled="model.pending"
      @click="discard"
    >
      {{ text.cancel }}
    </button>
    <section v-if="model.flow" aria-live="polite">
      <p>
        {{ text.status }}: {{ labels[model.flow.job?.status ?? "unknown"] }}
      </p>
      <p
        v-if="model.flow.uncertain && active && !blocked && context"
        id="cf-operation-original-target"
      >
        {{ model.flow.review.service }} · {{ model.flow.review.recordName }} ·
        {{ model.flow.review.recordType }} · {{ model.flow.review.zoneId }} /
        {{ model.flow.review.recordId }} · {{ text.target }}:
        {{ model.flow.review.after }}
      </p>
      <p v-if="model.flow.uncertain">{{ text.unknown }}</p>
      <button
        v-if="model.flow.job?.status === 'succeeded' && !model.flow.uncertain"
        id="cf-operation-finish"
        :disabled="model.pending || blocked"
        @click="controller.finish()"
      >
        {{ text.done }}
      </button>
      <p v-if="model.flow.job">
        {{ model.flow.job.id }} · {{ model.flow.job.at }}
      </p>
      <button
        id="cf-operation-recover"
        :disabled="model.pending || blocked || !context"
        @click="controller.recover()"
      >
        {{ text.recover }}</button
      ><button
        v-if="model.flow.job?.status === 'unknown'"
        id="cf-operation-observe"
        :disabled="model.pending || blocked || !context"
        @click="controller.observe(true)"
      >
        {{ text.observe }}
      </button>
      <p
        v-if="
          model.observation &&
          model.observation.jobId === model.flow.job?.id &&
          active &&
          !blocked &&
          context
        "
        id="cf-operation-observation"
        role="status"
      >
        {{ text.observed }}: {{ model.observation.content }} ·
        {{ model.observation.observedAt }} ·
        {{ model.observation.matchesTarget ? text.matches : text.differs }} ·
        {{ labels.unknown }}
      </p>
    </section>
  </section>
</template>
