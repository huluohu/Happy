<script setup lang="ts">
import { computed, watch } from "vue";
import {
  transferErrorField,
  type HTTPTransferDraft,
} from "./http-transfer-model";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  locale: Locale;
  disabled: boolean;
  tried: boolean;
}>();
// The parent owns this mutable draft; like BackendPoolForm, never replace it locally.
const model = defineModel<HTTPTransferDraft>("model", { required: true });
const emit = defineEmits<{ invalidate: [] }>();
const t = (key: MessageKey) => messages[props.locale][key];
const error = computed(() =>
  props.tried ? transferErrorField(model.value) : null,
);
watch(model, () => emit("invalidate"), { deep: true, flush: "sync" });
const fields = [
  {
    id: "http-transfer-total",
    key: "totalSeconds",
    label: "transferTotal",
  },
  {
    id: "http-transfer-upload",
    key: "uploadSeconds",
    label: "transferUpload",
  },
  {
    id: "http-transfer-header",
    key: "responseHeaderSeconds",
    label: "transferHeader",
  },
] as const;
</script>
<template>
  <fieldset
    class="network-fields"
    :disabled="disabled"
    aria-describedby="http-transfer-help http-transfer-cost http-transfer-restart"
  >
    <legend>{{ t("transferTitle") }}</legend>
    <label class="check" for="http-transfer-enabled"
      ><input
        id="http-transfer-enabled"
        v-model="model.enabled"
        type="checkbox"
      />{{ t("transferEnabled") }}</label
    >
    <p v-if="!model.enabled" class="caption">{{ t("transferLegacy") }}</p>
    <template v-if="model.enabled">
      <template v-for="field in fields" :key="field.id">
        <label :for="field.id">{{ t(field.label) }}</label>
        <input
          :id="field.id"
          v-model="model[field.key]"
          type="text"
          inputmode="numeric"
          autocomplete="off"
          spellcheck="false"
          :aria-invalid="error === field.id"
          aria-describedby="http-transfer-limits http-transfer-error"
        />
      </template>
      <p id="http-transfer-limits" class="caption" data-orb-avoid>
        {{ t("transferLimits") }}
      </p>
      <p
        id="http-transfer-error"
        :role="error ? 'alert' : undefined"
        class="danger"
      >
        {{ error ? t("http_transfer_policy_invalid") : "" }}
      </p>
    </template>
    <p id="http-transfer-help" class="caption" data-orb-avoid>
      {{ t("transferHelp") }}
    </p>
    <p id="http-transfer-cost" class="caption" data-orb-avoid>
      {{ t("transferCost") }}
    </p>
    <p id="http-transfer-restart" class="caption" data-orb-avoid>
      {{ t("transferRestart") }}
    </p>
  </fieldset>
</template>
