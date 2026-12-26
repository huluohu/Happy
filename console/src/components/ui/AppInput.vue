<script setup lang="ts">
withDefaults(
  defineProps<{
    id?: string;
    type?: string;
    name?: string;
    autocomplete?: string;
    placeholder?: string;
    describedBy?: string;
    invalid?: boolean;
    required?: boolean;
    spellcheck?: boolean;
  }>(),
  { type: "text" },
);
// A number input hands its value back as a number, as a text input does as text.
const model = defineModel<string | number>({ default: "" });
</script>

<template>
  <input
    :id="id"
    v-model="model"
    :type="type"
    :name="name"
    :autocomplete="autocomplete"
    :placeholder="placeholder"
    :aria-describedby="describedBy"
    :aria-invalid="invalid || undefined"
    :required="required"
    :spellcheck="spellcheck"
    class="box-border h-10 w-full rounded-control border border-line bg-surface px-3 text-ink placeholder:text-muted focus:border-accent focus:outline-none focus:ring-3 focus:ring-focus-ring"
  />
</template>
