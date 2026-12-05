<script setup lang="ts">
import { computed, nextTick } from "vue";
import type { StaticSitePolicy } from "./api";
import {
  moveStaticIndex,
  staticIndexOrder,
  staticPolicyError,
} from "./static-site-policy";
import { messages, type MessageKey } from "./locales";
import type { Locale } from "./preferences";
const props = defineProps<{
  modelValue?: StaticSitePolicy;
  locale: Locale;
  disabled: boolean;
  tried: boolean;
}>();
const emit = defineEmits<{
  "update:modelValue": [StaticSitePolicy | undefined];
}>();
const t = (k: MessageKey) => messages[props.locale][k];
const error = computed(() =>
  props.tried ? staticPolicyError(props.modelValue) : null,
);
const enabled = computed({
  get: () => !!props.modelValue,
  set: (v: boolean) =>
    emit(
      "update:modelValue",
      v
        ? {
            version: "rebuild-v1",
            indexFiles: ["index.html"],
            cacheMode: "revalidate",
          }
        : undefined,
    ),
});
function change<K extends keyof StaticSitePolicy>(
  key: K,
  value: StaticSitePolicy[K],
) {
  if (props.modelValue)
    emit("update:modelValue", { ...props.modelValue, [key]: value });
}
const indexes = computed({
  get: () => props.modelValue?.indexFiles?.join(", ") ?? "",
  set: (v: string) =>
    change("indexFiles", v === "" ? [] : v.split(",").map((s) => s.trim())),
});
const order = computed(() =>
  props.modelValue ? staticIndexOrder(props.modelValue) : null,
);
async function move(index: number, direction: -1 | 1, event: MouseEvent) {
  const source = props.modelValue;
  if (props.disabled || !source) return;
  const next = moveStaticIndex(source, index, direction);
  if (!next) return;
  const active = event.currentTarget === document.activeElement;
  change("indexFiles", next);
  if (active) {
    await nextTick();
    if (
      !props.disabled &&
      props.modelValue?.indexFiles?.join("\0") === next.join("\0")
    ) {
      const i = index + direction;
      const move =
        (direction === -1 && i > 0) || i === next.length - 1 ? "up" : "down";
      document.getElementById(`static-index-${move}-${i}`)?.focus();
    }
  }
}
</script>
<template>
  <fieldset class="network-fields" :disabled="disabled">
    <legend>{{ t("staticSite") }}</legend>
    <label class="check"
      ><input id="static-policy-enabled" v-model="enabled" type="checkbox" />{{
        t("staticPolicyEnable")
      }}</label
    >
    <p id="static-policy-help" class="caption" data-orb-avoid>
      {{ t("staticPolicyHelp") }}
    </p>
    <template v-if="modelValue">
      <label for="static-index">{{ t("staticIndex") }}</label
      ><input
        id="static-index"
        v-model="indexes"
        :aria-invalid="error === 'static-index'"
        aria-describedby="static-policy-help static-policy-error"
        spellcheck="false"
      />
      <div v-if="order?.length" class="static-index-priority">
        <p id="static-index-priority-help" class="caption">
          {{ t("staticIndexPriorityHelp") }}
        </p>
        <ol aria-describedby="static-index-priority-help">
          <li v-for="(name, index) in order" :key="name">
            <code>{{ name }}</code>
            <button
              :id="`static-index-up-${index}`"
              type="button"
              :disabled="disabled || index === 0"
              :aria-label="`${t('staticIndexEarlier')} · ${name}`"
              @click="move(index, -1, $event)"
            >
              {{ t("staticIndexEarlier") }}
            </button>
            <button
              :id="`static-index-down-${index}`"
              type="button"
              :disabled="disabled || index === order.length - 1"
              :aria-label="`${t('staticIndexLater')} · ${name}`"
              @click="move(index, 1, $event)"
            >
              {{ t("staticIndexLater") }}
            </button>
          </li>
        </ol>
      </div>
      <label for="static-not-found">{{ t("staticNotFound") }}</label
      ><input
        id="static-not-found"
        :value="modelValue.notFoundFile ?? ''"
        @input="
          change('notFoundFile', ($event.target as HTMLInputElement).value)
        "
        :aria-invalid="error === 'static-not-found'"
        aria-describedby="static-policy-help static-policy-error"
        spellcheck="false"
      />
      <label for="static-fallback">{{ t("staticFallback") }}</label
      ><input
        id="static-fallback"
        :value="modelValue.spaFallback ?? ''"
        @input="
          change('spaFallback', ($event.target as HTMLInputElement).value)
        "
        :aria-invalid="error === 'static-fallback'"
        aria-describedby="static-policy-help static-policy-error"
        spellcheck="false"
      />
      <label class="check"
        ><input
          id="static-listing"
          :checked="!!modelValue.directoryListing"
          type="checkbox"
          @change="
            change(
              'directoryListing',
              ($event.target as HTMLInputElement).checked,
            )
          "
        />{{ t("staticListing") }}</label
      >
      <label for="static-cache">{{ t("staticCache") }}</label
      ><select
        id="static-cache"
        :value="modelValue.cacheMode"
        @change="
          change(
            'cacheMode',
            ($event.target as HTMLSelectElement)
              .value as StaticSitePolicy['cacheMode'],
          )
        "
        :aria-invalid="error === 'static-cache'"
        aria-describedby="static-policy-error"
      >
        <option value="revalidate">{{ t("staticRevalidate") }}</option>
        <option value="no-store">{{ t("staticNoStore") }}</option>
      </select>
    </template>
    <p
      id="static-policy-error"
      :role="error ? 'alert' : undefined"
      class="danger"
    >
      {{ error ? t("static_policy_invalid") : "" }}
    </p>
  </fieldset>
</template>
