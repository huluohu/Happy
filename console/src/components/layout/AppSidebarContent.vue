<script setup lang="ts">
import { ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useI18n } from "vue-i18n";
import { navigation, type NavGroup } from "../../app/navigation";
import { useSession } from "../../app/session";
import AppIcon from "../ui/AppIcon.vue";
import AppIconButton from "../ui/AppIconButton.vue";
import BrandLockup from "../brand/BrandLockup.vue";

const { t } = useI18n();
const route = useRoute();
const router = useRouter();
const session = useSession();
// The brand's own name, which an instance carries until it is given another.
const brandName = "Happy";

const storageKey = "happy.navigation.v1";
// Groups a reader closed stay closed; one holding the current page opens itself.
const closed = ref<Record<string, boolean>>(read());

function read(): Record<string, boolean> {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(storageKey) ?? "{}");
    return typeof value === "object" && value !== null
      ? (value as Record<string, boolean>)
      : {};
  } catch {
    return {};
  }
}
watch(
  closed,
  (value) => localStorage.setItem(storageKey, JSON.stringify(value)),
  { deep: true },
);

function holds(group: NavGroup): boolean {
  return group.entries.some((entry) => entry.to?.name === route.name);
}
function isOpen(group: NavGroup): boolean {
  return closed.value[group.key] === undefined
    ? holds(group)
    : !closed.value[group.key];
}
function toggle(group: NavGroup): void {
  closed.value = { ...closed.value, [group.key]: isOpen(group) };
}

const initial = () => [...(session.profile?.label ?? "")][0] ?? "";

async function signOut(): Promise<void> {
  // Signed out here whatever the server says; sign-in is where the reader goes.
  await session.signOut().catch(() => undefined);
  await router.replace({ name: "login" });
}
</script>

<template>
  <div class="flex min-h-0 flex-col">
    <RouterLink
      :to="{ name: 'overview' }"
      class="px-2 py-0 text-ink focus-visible:rounded-control"
      :aria-label="session.instanceName"
    >
      <BrandLockup />
    </RouterLink>
    <!-- The instance's own name, when it has one apart from the brand's. -->
    <p
      v-if="session.instanceName !== brandName"
      class="truncate px-2 pt-2 text-xs text-muted"
    >
      {{ session.instanceName }}
    </p>

    <nav
      :aria-label="t('shell.nav.main')"
      class="mt-3.5 flex flex-col gap-0.5 overflow-y-auto"
    >
      <RouterLink
        :to="{ name: 'overview' }"
        :aria-current="route.name === 'overview' ? 'page' : undefined"
        :class="[
          'flex h-9 items-center gap-2.5 rounded-control px-2.5 transition-colors',
          route.name === 'overview'
            ? 'bg-selected font-semibold text-accent-text'
            : 'hover:bg-raised hover:text-ink',
        ]"
      >
        <AppIcon
          name="layoutDashboard"
          :class="route.name === 'overview' ? 'text-accent-text' : 'text-faint'"
        />
        <span>{{ t("shell.nav.overview") }}</span>
      </RouterLink>

      <template v-for="group in navigation" :key="group.key">
        <button
          type="button"
          class="mt-2.5 flex h-8 items-center gap-2.5 rounded-control px-2.5 text-[13px] font-medium hover:bg-raised hover:text-ink"
          :aria-expanded="isOpen(group)"
          @click="toggle(group)"
        >
          <AppIcon :name="group.icon" class="text-faint" />
          <span>{{ t(`shell.nav.group.${group.key}`) }}</span>
          <AppIcon
            :name="isOpen(group) ? 'chevronDown' : 'chevronRight'"
            class="ml-auto text-faint"
          />
        </button>
        <ul v-show="isOpen(group)" class="flex flex-col gap-0.5">
          <li v-for="entry in group.entries" :key="entry.key">
            <a
              v-if="!entry.to"
              href="/legacy/"
              class="flex h-9 items-center gap-2.5 rounded-control pl-9 pr-2.5 transition-colors hover:bg-raised hover:text-ink"
            >
              <AppIcon :name="entry.icon" class="text-faint" />
              <span>{{ t(`shell.nav.${entry.key}`) }}</span>
              <span class="sr-only">{{ t("shell.nav.legacyHint") }}</span>
            </a>
            <RouterLink
              v-else
              :to="entry.to"
              :aria-current="route.name === entry.to.name ? 'page' : undefined"
              :class="[
                'flex h-9 items-center gap-2.5 rounded-control pl-9 pr-2.5 transition-colors',
                route.name === entry.to.name
                  ? 'bg-selected font-semibold text-accent-text'
                  : 'hover:bg-raised hover:text-ink',
              ]"
            >
              <AppIcon
                :name="entry.icon"
                :class="
                  route.name === entry.to.name
                    ? 'text-accent-text'
                    : 'text-faint'
                "
              />
              <span>{{ t(`shell.nav.${entry.key}`) }}</span>
            </RouterLink>
          </li>
        </ul>
      </template>
    </nav>

    <div
      class="mt-auto flex items-center gap-2.5 border-t border-hair px-2 pb-1.5 pt-2.5"
    >
      <span
        class="inline-grid size-7 shrink-0 place-items-center rounded-full bg-selected text-xs font-semibold text-accent-text"
        aria-hidden="true"
      >
        {{ initial() }}
      </span>
      <span class="flex min-w-0 flex-col leading-[1.3]">
        <span class="truncate text-[13px] font-semibold">{{
          session.profile?.label
        }}</span>
        <span class="text-xs text-muted">{{
          t(`common.role.${session.profile?.role ?? "viewer"}`)
        }}</span>
      </span>
      <AppIconButton
        :label="t('common.signOut')"
        class="ml-auto"
        @click="signOut"
      >
        <AppIcon name="logOut" />
      </AppIconButton>
    </div>
  </div>
</template>
