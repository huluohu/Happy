<script setup lang="ts">
import { useI18n } from "vue-i18n";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppDialog from "../../components/ui/AppDialog.vue";

// The one step before a change is committed: what is different now and what
// it would become, field by field, so nothing is applied unseen.
export interface Change {
  field: string;
  before: string;
  after: string;
}

const props = withDefaults(
  defineProps<{
    title: string;
    description?: string;
    changes: Change[];
    /** The words for each field, by key. */
    labels: Record<string, string>;
    /** How a value reads; a raw value when it has no entry. */
    values?: Record<string, string>;
    busy?: boolean;
    problem?: string;
  }>(),
  { description: "", values: () => ({}), busy: false, problem: "" },
);
const open = defineModel<boolean>("open", { default: false });
defineEmits<{ apply: [] }>();
const { t } = useI18n();
const read = (value: string) => props.values[value] ?? value;
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="title"
    :description="description"
    :close="t('services.review.cancel')"
    :busy="busy"
  >
    <div v-if="changes.length">
      <div
        class="grid grid-cols-[minmax(72px,auto)_minmax(0,1fr)_auto_minmax(0,1fr)] items-baseline gap-x-3 gap-y-2 text-sm"
        :aria-label="t('services.review.title')"
      >
        <template v-for="change in changes" :key="change.field">
          <span class="text-muted">{{
            labels[change.field] ?? change.field
          }}</span>
          <span class="truncate text-muted" :title="change.before">
            {{ change.before ? read(change.before) : "—" }}
          </span>
          <span aria-hidden="true" class="text-faint">→</span>
          <span class="truncate font-medium" :title="change.after">
            <span class="sr-only">{{ t("services.review.after") }} </span>{{
              read(change.after)
            }}
          </span>
        </template>
      </div>
    </div>
    <p v-else class="text-sm text-muted">
      {{ t("services.review.unchanged") }}
    </p>
    <AppAlert v-if="problem" tone="error" class="mt-4">{{ problem }}</AppAlert>
    <div class="mt-5 flex justify-end gap-2">
      <AppButton :disabled="busy" @click="open = false">{{
        t("services.review.cancel")
      }}</AppButton>
      <AppButton
        variant="primary"
        :loading="busy"
        :disabled="!changes.length"
        @click="$emit('apply')"
      >
        {{ t("services.review.apply") }}
      </AppButton>
    </div>
  </AppDialog>
</template>
