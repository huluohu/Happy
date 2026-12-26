<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { useRoute, useRouter } from "vue-router";
import { ApiError } from "../../app/api";
import { clockFor, formatMoment } from "../overview/model";
import {
  accountProblem,
  cancelAccount,
  executeAccount,
  fetchSessions,
  previewAccount,
  type SessionView,
} from "./model";
import { useSession } from "../../app/session";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import PageHeader from "../../components/layout/PageHeader.vue";

const { t, locale } = useI18n();
const session = useSession();
const route = useRoute();
const router = useRouter();
const queryClient = useQueryClient();

// No route parameter means the signed-in member's own sessions.
const memberId = computed(() => String(route.params.memberId ?? ""));

const { data, isPending, error } = useQuery({
  queryKey: computed(() => ["member-sessions", memberId.value]),
  queryFn: () => fetchSessions(memberId.value),
});

const clock = computed(() => clockFor(locale.value, new Date()));
// The "sign out the others" shortcut is the signed-in member's own privilege.
const own = computed(() => memberId.value === "");
const busy = ref(false);
const problem = ref("");

const columns = computed<Column[]>(() => [
  { key: "created", label: t("accounts.sessions.created"), width: "160px" },
  { key: "expires", label: t("accounts.sessions.expires"), width: "160px" },
  { key: "state", label: t("accounts.status"), truncate: true },
  {
    key: "actions",
    label: t("accounts.actions"),
    width: "110px",
    align: "end",
    phone: false,
  },
]);

const others = computed(() =>
  (data.value?.sessions ?? []).filter((s) => !s.current),
);

// Signing a session out re-asks for the caller's own password on the server.
const confirming = ref<SessionView | "others" | "all" | null>(null);
const revokePassword = ref("");

function openConfirm(target: SessionView | "others" | "all"): void {
  revokePassword.value = "";
  problem.value = "";
  confirming.value = target;
}

async function revoke(target: SessionView | "others" | "all"): Promise<void> {
  if (!revokePassword.value) {
    problem.value = t("accounts.error.yourRequired");
    return;
  }
  busy.value = true;
  problem.value = "";
  try {
    const member = data.value?.account;
    if (!member) throw new Error("sessions_invalid");
    const plan =
      target === "all"
        ? await previewAccount("sessions", {
            operation: "sessions",
            targetId: member.id,
            currentPassword: revokePassword.value,
          })
        : target === "others"
          ? await previewAccount("sessions-selective", {
              operation: "sessions-selective",
              targetId: member.id,
              mode: "others",
              currentPassword: revokePassword.value,
            })
          : await previewAccount("sessions-selective", {
              operation: "sessions-selective",
              targetId: member.id,
              mode: "one",
              sessionId: target.id,
              currentPassword: revokePassword.value,
            });
    const family = target === "all" ? "sessions" : "sessions-selective";
    try {
      await executeAccount(family, plan);
    } catch (e) {
      // Revoking every session consumes the very session that asked; the
      // answer arrives after the instance has already closed it.
      if (!(target === "all" && e instanceof ApiError && e.status === 401)) {
        await cancelAccount(family, plan.id).catch(() => undefined);
        throw e;
      }
    }
    confirming.value = null;
    await queryClient.invalidateQueries({
      queryKey: ["member-sessions", memberId.value],
    });
    // A revoked current session ends here and now: the guard picks it up.
    // The refresh of a just-revoked session answers 401; that is the success.
    await session.refresh().catch(() => undefined);
    if (!session.signedIn) {
      await router.replace({
        name: "login",
        query: { redirect: route.fullPath, reason: "session-ended" },
      });
      return;
    }
  } catch (e) {
    problem.value = t(accountProblem(e));
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <PageHeader>
    <template #title>{{ t("accounts.sessions.title") }}</template>
    <template v-if="data" #description>
      <span class="font-mono">{{ data.account.username }}</span>
    </template>
    <template #actions>
      <AppButton v-if="own && others.length" @click="openConfirm('others')">
        {{ t("accounts.sessions.revokeOthers") }}
      </AppButton>
      <AppButton @click="openConfirm('all')">
        {{ t("accounts.sessions.revokeAll") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <AppAlert v-if="problem" tone="error">{{ problem }}</AppAlert>

    <AppCard :title="t('accounts.sessions.title')">
      <template #badge>
        <span class="count">{{ data.sessions.length }}</span>
      </template>
      <AppTable
        v-if="data.sessions.length"
        :label="t('accounts.sessions.title')"
        :columns="columns"
        :rows="data.sessions"
        :row-key="(row: SessionView) => row.id"
      >
        <template #cell-created="{ row }">
          <span class="tnum font-mono text-[13px] text-muted">{{
            formatMoment(row.createdAt, clock)
          }}</span>
        </template>
        <template #cell-expires="{ row }">
          <span class="tnum font-mono text-[13px] text-muted">{{
            formatMoment(row.expiresAt, clock)
          }}</span>
        </template>
        <template #cell-state="{ row }">
          <AppStatus :tone="row.current ? 'ok' : 'muted'">
            {{ row.current ? t("accounts.sessions.current") : "" }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <button
            v-if="!row.current"
            type="button"
            class="linkbtn"
            @click="openConfirm(row)"
          >
            {{ t("accounts.sessions.revoke") }}
          </button>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("accounts.sessions.empty") }}</AppEmptyState>
    </AppCard>

    <div
      v-if="confirming"
      class="fixed inset-0 z-40 grid place-items-center bg-black/45 p-5"
      @click.self="confirming = null"
    >
      <div
        class="w-full max-w-[420px] rounded-card border border-hair bg-surface p-6 shadow-strong"
      >
        <h2 class="mb-2 text-lg font-semibold">
          {{
            confirming === "others"
              ? t("accounts.sessions.revokeOthers")
              : confirming === "all"
                ? t("accounts.sessions.revokeAll")
                : t("accounts.sessions.confirm")
          }}
        </h2>
        <p class="text-sm leading-6 text-muted">
          {{
            confirming === "others"
              ? t("accounts.sessions.confirmOthersBody")
              : t("accounts.sessions.confirmBody")
          }}
        </p>
        <AppField
          v-slot="{ id }"
          class="mt-3"
          :label="t('accounts.confirm.yourPassword')"
        >
          <AppInput
            :id="id"
            v-model="revokePassword"
            type="password"
            name="your-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppAlert v-if="problem" tone="error" class="mt-3">{{
          problem
        }}</AppAlert>
        <div class="mt-4 flex justify-end gap-2">
          <AppButton :disabled="busy" @click="confirming = null">{{
            t("accounts.sessions.cancel")
          }}</AppButton>
          <AppButton
            variant="primary"
            :loading="busy"
            @click="revoke(confirming)"
          >
            {{ t("accounts.sessions.confirm") }}
          </AppButton>
        </div>
      </div>
    </div>
  </template>
</template>

<style scoped>
.count {
  margin-left: 8px;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--raised);
  font-size: 12px;
  font-weight: 500;
  color: var(--count);
}
.linkbtn {
  display: inline-flex;
  align-items: center;
  margin: -4px -6px;
  padding: 4px 6px;
  border-radius: 6px;
  color: var(--muted);
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}
.linkbtn:hover {
  background: var(--raised);
  color: var(--ink);
}
</style>
