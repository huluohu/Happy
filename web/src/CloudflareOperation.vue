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
  type CloudflareCapability,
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
const controller = new CloudflareController(
  props.current,
  () => props.active && props.liveActive() && !props.blocked,
  props.request,
  () => {
    revision.value++;
    const owner = controller.flow?.context.owner ?? props.context?.owner;
    if (owner)
      emit("retain", {
        owner,
        flow: controller.flow ? copyCloudflareFlow(controller.flow) : null,
      });
    emit("pending", controller.pending || loading.value);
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
      props.context?.owner === controller.flow?.context.owner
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
const available = computed(
  () =>
    !!selected.value &&
    capability.value?.available === true &&
    isCloudflareDNSSpec(selected.value) &&
    capability.value.credentials.some(
      (c) =>
        c.ref === selected.value!.cloudflareDNS!.credentialRef &&
        c.zoneId === selected.value!.cloudflareDNS!.zoneId,
    ),
);
let generation = 0;
async function load() {
  const c = props.current();
  if (
    !c ||
    !props.active ||
    props.blocked ||
    loading.value ||
    controller.pending
  )
    return;
  const e = generation;
  loading.value = true;
  loadError.value = false;
  emit("pending", true);
  try {
    const v = await props.request("descriptor", undefined, c);
    if (
      e === generation &&
      props.active &&
      props.liveActive() &&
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
async function prepare(event?: Event) {
  event?.preventDefault();
  if (
    (Object.keys(props.recovery ?? {}).length >= 64 &&
      !props.recovery?.[props.context?.owner ?? ""]) ||
    composing.value ||
    (event as Event & { isComposing?: boolean })?.isComposing ||
    !available.value ||
    !selected.value ||
    !consent.value
  )
    return;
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
      :disabled="loading || model.pending || blocked || !context"
      @click="load"
    >
      {{ text.load }}
    </button>
    <p v-if="capability && !capability.available">{{ text.unavailable }}</p>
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
      <label class="check"
        ><input
          id="cf-operation-consent"
          v-model="consent"
          type="checkbox"
          :disabled="model.pending || !!model.flow || blocked"
        />{{ text.consent }}</label
      >
      <button
        id="cf-operation-preview"
        :disabled="
          retentionFull ||
          !available ||
          !consent ||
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
      <p v-if="model.observation">
        {{ text.observed }}: {{ model.observation.content }} ·
        {{ model.observation.observedAt }}. {{ text.unknown }}
      </p>
    </section>
  </section>
</template>
