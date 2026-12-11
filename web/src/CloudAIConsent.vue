<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import {
  buildCloudConsent,
  validCloudPrompt,
  type CloudRequest,
  type CloudReview,
} from "./cloud-ai-model";
import { cloudCopy } from "./cloud-ai-locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  active: boolean;
  scope: string;
  locale: Locale;
  request: CloudRequest;
}>();
const labels = computed(() => cloudCopy[props.locale]);
const open = ref(false),
  available = ref(false),
  busy = ref(false),
  acknowledged = ref(false);
const prompt = ref(""),
  review = ref<CloudReview>(),
  submitted = ref(false),
  answer = ref("");
const notice = ref<9 | 10 | 11 | 12>();
let generation = 0;
let aborter = new AbortController();
function erase() {
  prompt.value = "";
  review.value = undefined;
  acknowledged.value = false;
  submitted.value = false;
  answer.value = "";
  notice.value = undefined;
}
function retire() {
  generation++;
  aborter.abort();
  aborter = new AbortController();
  open.value = available.value = busy.value = false;
  erase();
}
function isCurrent(seq: number) {
  return seq === generation && props.active && !!props.scope;
}
watch(
  () => [props.active, props.scope],
  async () => {
    retire();
    if (!props.active || !props.scope) return;
    const seq = generation;
    try {
      const v = await props.request(
        "descriptor",
        undefined,
        aborter.signal,
        props.scope,
      );
      if (isCurrent(seq) && "available" in v) available.value = v.available;
    } catch {
      /* A disabled or unverified cloud capability is never substituted. */
    }
  },
  { immediate: true, flush: "sync" },
);
onBeforeUnmount(retire);
function setPrompt(event: Event) {
  if (!review.value && !busy.value)
    prompt.value = (event.target as HTMLTextAreaElement).value;
}
function acknowledge(event: Event) {
  if (review.value && !submitted.value && !busy.value)
    acknowledged.value = (event.target as HTMLInputElement).checked;
}

async function preview() {
  if (
    !open.value ||
    !available.value ||
    busy.value ||
    review.value ||
    !validCloudPrompt(prompt.value)
  )
    return;
  const seq = generation,
    exact = prompt.value;
  busy.value = true;
  notice.value = undefined;
  try {
    const result = await props.request(
      "preview",
      { prompt: exact },
      aborter.signal,
      props.scope,
    );
    if (!isCurrent(seq)) return;
    if (
      !("prompt" in result) ||
      result.prompt !== exact ||
      prompt.value !== exact
    )
      throw Error("cloud_preview_mismatch");
    review.value = result;
    acknowledged.value = false;
  } catch {
    if (isCurrent(seq)) notice.value = 12;
  } finally {
    if (isCurrent(seq)) busy.value = false;
  }
}

async function execute() {
  if (
    !open.value ||
    !review.value ||
    busy.value ||
    submitted.value ||
    !acknowledged.value
  )
    return;
  const seq = generation;
  let consent;
  try {
    consent = buildCloudConsent(review.value, prompt.value, acknowledged.value);
  } catch {
    notice.value = 12;
    return;
  }
  busy.value = submitted.value = true;
  acknowledged.value = false;
  try {
    await props.request("execute", consent, aborter.signal, props.scope);
    if (isCurrent(seq)) notice.value = 9;
  } catch {
    // A lost receipt may already have caused transmission. Never retry send.
    if (isCurrent(seq)) notice.value = 10;
  } finally {
    if (isCurrent(seq)) busy.value = false;
  }
}
async function query(action: "result" | "cancel") {
  if (!review.value || busy.value || (action === "result" && !submitted.value))
    return;
  const seq = generation,
    reviewId = review.value.id;
  busy.value = true;
  try {
    const v = await props.request(
      action,
      { reviewId },
      aborter.signal,
      props.scope,
    );
    if (!isCurrent(seq)) return;
    if (!("status" in v)) throw Error("cloud_invalid_response");
    if (v.status === "cancelled_locally") {
      erase();
      notice.value = 11;
    } else if (v.status === "succeeded") {
      answer.value = v.text;
      notice.value = undefined;
    } else {
      notice.value = v.status === "running" ? 9 : 10;
    }
  } catch {
    if (isCurrent(seq)) notice.value = 10;
  } finally {
    if (isCurrent(seq)) busy.value = false;
  }
}
</script>

<template>
  <section v-if="available" class="surface cloud-ai-consent">
    <button
      id="cloud-ai-toggle"
      type="button"
      :aria-expanded="open"
      aria-controls="cloud-ai-body"
      @click="open = !open"
    >
      {{ labels[0] }}
    </button>
    <div v-show="open" id="cloud-ai-body">
      <label for="cloud-ai-prompt">{{ labels[1] }}</label>
      <textarea
        id="cloud-ai-prompt"
        :value="prompt"
        @input="setPrompt"
        rows="4"
        :readonly="!!review || busy"
      />
      <button
        id="cloud-ai-preview"
        type="button"
        :disabled="busy || !!review || !validCloudPrompt(prompt)"
        @click="preview"
      >
        {{ labels[2] }}
      </button>
      <fieldset v-if="review">
        <legend>{{ labels[13] }}</legend>
        <p>
          <strong>{{ labels[3] }}</strong>
        </p>
        <pre>{{ review.prompt }}</pre>
        <label v-if="!submitted">
          <input
            id="cloud-ai-acknowledge"
            :checked="acknowledged"
            type="checkbox"
            :disabled="busy"
            @change="acknowledge"
          />
          {{ labels[4] }}
        </label>
        <button
          v-if="!submitted"
          id="cloud-ai-execute"
          type="button"
          class="primary"
          :disabled="busy || !acknowledged"
          @click="execute"
        >
          {{ labels[5] }}
        </button>
        <button
          v-if="submitted"
          id="cloud-ai-result"
          type="button"
          :disabled="busy"
          @click="query('result')"
        >
          {{ labels[6] }}
        </button>
        <button type="button" :disabled="busy" @click="query('cancel')">
          {{ labels[7] }}
        </button>
        <button v-if="submitted" type="button" :disabled="busy" @click="erase">
          {{ labels[8] }}
        </button>
      </fieldset>
      <p v-if="notice !== undefined" role="status">{{ labels[notice] }}</p>
      <pre v-if="answer">{{ answer }}</pre>
    </div>
  </section>
</template>

<style scoped>
.cloud-ai-consent textarea {
  display: block;
  width: 100%;
}
.cloud-ai-consent pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
