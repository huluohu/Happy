<template>
  <header class="flex flex-wrap items-center justify-between gap-4">
    <div class="min-w-0">
      <h1 class="text-2xl font-semibold leading-[1.25] tracking-[-0.02em]">
        <slot name="title" />
      </h1>
      <p v-if="$slots.description" class="mt-1 text-[13px] text-muted">
        <slot name="description" />
      </p>
    </div>
    <div v-if="$slots.actions" class="flex flex-wrap gap-2">
      <slot name="actions" />
    </div>
  </header>
</template>
