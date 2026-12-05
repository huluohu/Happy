<script setup lang="ts">
import { computed, nextTick, watch } from "vue";
import {
  textStatuses,
  textBodyBytes,
  textBodyEditable,
  textBodyDisclosure,
  replaceTextBody,
  textErrorField,
  type HTTPTextDraft,
} from "./http-text-model";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  disabled: boolean;
  tried: boolean;
}>();
const model = defineModel<HTTPTextDraft>("model", { required: true });
const emit = defineEmits<{ invalidate: [] }>();
const t = (key: MessageKey) => messages[props.locale][key];
const editable = computed(
  () =>
    model.value.invalidBody === undefined && textBodyEditable(model.value.body),
);
const error = computed(() =>
  props.tried || !editable.value ? textErrorField(model.value) : null,
);
watch(
  () => [model.value.status, model.value.body, model.value.invalidBody],
  () => emit("invalidate"),
  { flush: "sync" },
);
async function replaceBody() {
  if (props.disabled) return;
  replaceTextBody(model.value);
  await nextTick();
  document.getElementById("http-text-body")?.focus();
}
</script>
<template>
  <fieldset
    class="network-fields"
    :disabled="disabled"
    aria-describedby="http-text-help http-text-privacy"
  >
    <legend>{{ t("textTitle") }}</legend>
    <label for="http-text-status">{{ t("textStatus") }}</label>
    <select
      id="http-text-status"
      v-model="model.status"
      :aria-invalid="error === 'http-text-status'"
      aria-describedby="http-text-help http-text-error"
    >
      <option
        v-if="!textStatuses.some((status) => String(status) === model.status)"
        :value="model.status"
      >
        {{ model.status }}
      </option>
      <option
        v-for="status in textStatuses"
        :key="status"
        :value="String(status)"
      >
        {{ status }}
      </option>
    </select>
    <template v-if="editable">
      <label for="http-text-body">{{ t("textBody") }}</label>
      <textarea
        class="resize-none"
        id="http-text-body"
        v-model="model.body"
        rows="8"
        autocomplete="off"
        spellcheck="false"
        :aria-invalid="error === 'http-text-body'"
        aria-describedby="http-text-help http-text-error http-text-bytes"
      />
    </template>
    <template v-else>
      <p>{{ t("textDetached") }}</p>
      <pre id="http-text-detached-body" class="http-text-disclosure">{{
        textBodyDisclosure(model)
      }}</pre>
      <button
        id="http-text-replace"
        type="button"
        aria-describedby="http-text-error"
        @click="replaceBody"
      >
        {{ t("textReplace") }}
      </button>
    </template>
    <p id="http-text-bytes" class="caption" aria-live="polite">
      {{ t("textBytes") }}:
      {{
        model.invalidBody === undefined ? textBodyBytes(model.body) : t("none")
      }}
      / 8192
    </p>
    <p id="http-text-error" class="danger" :role="error ? 'alert' : undefined">
      {{ error ? t("http_text_policy_invalid") : "" }}
    </p>
    <p id="http-text-help" class="caption" data-orb-avoid>
      {{ t("textHelp") }}
    </p>
    <p id="http-text-privacy" class="caption" data-orb-avoid>
      {{ t("textPrivacy") }}
    </p>
    <p class="caption" data-orb-avoid>{{ t("textSchema") }}</p>
    <p class="caption" data-orb-avoid>{{ t("textRestart") }}</p>
  </fieldset>
</template>
<style scoped>
.http-text-disclosure {
  max-block-size: 16em;
  overflow: auto;
}
#http-text-error {
  min-block-size: 1.5em;
}
</style>
