<script setup lang="ts">
import { ref, watch } from "vue";
import { useRoute } from "vue-router";
import {
  DialogClose,
  DialogContent,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  DialogTrigger,
} from "reka-ui";
import { useI18n } from "vue-i18n";
import AppIcon from "../ui/AppIcon.vue";
import AppIconButton from "../ui/AppIconButton.vue";
import AppSidebarContent from "./AppSidebarContent.vue";
import AttentionIndicator from "./AttentionIndicator.vue";

// The signed-in frame: navigation on the left, the page on the right. Below
// 900 pixels the sidebar moves into a drawer behind a menu button.
const { t } = useI18n();
const route = useRoute();
const navigationOpen = ref(false);
// Choosing a destination closes the drawer, as on any phone.
watch(
  () => route.fullPath,
  () => void (navigationOpen.value = false),
);
</script>

<template>
  <DialogRoot v-model:open="navigationOpen">
    <div
      class="grid min-h-dvh grid-cols-1 min-[901px]:grid-cols-[248px_minmax(0,1fr)]"
    >
      <aside
        class="hidden min-[901px]:flex flex-col border-r border-hair bg-surface px-3 pb-3 pt-[18px]"
      >
        <AppSidebarContent />
      </aside>
      <div class="flex min-w-0 flex-col">
        <header
          class="flex h-14 items-center gap-4 border-b border-hair bg-surface pr-6 pl-4 min-[901px]:pl-6"
        >
          <DialogTrigger as-child>
            <AppIconButton
              :label="t('shell.nav.open')"
              class="min-[901px]:hidden"
            >
              <AppIcon name="menu" />
            </AppIconButton>
          </DialogTrigger>
          <AttentionIndicator />
        </header>
        <main class="page flex-1">
          <RouterView />
        </main>
      </div>
    </div>
    <DialogPortal>
      <DialogOverlay class="fade-in fixed inset-0 z-40 bg-black/45" />
      <DialogContent
        class="slide-in fixed inset-y-0 left-0 z-50 flex w-[min(300px,85vw)] flex-col border-r border-hair bg-surface px-3 pb-3 pt-[18px]"
      >
        <DialogTitle class="sr-only">{{ t("shell.nav.main") }}</DialogTitle>
        <DialogClose as-child>
          <AppIconButton
            :label="t('shell.nav.close')"
            class="absolute right-3 top-[21px]"
          >
            <AppIcon name="x" />
          </AppIconButton>
        </DialogClose>
        <AppSidebarContent />
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
