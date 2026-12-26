<script setup lang="ts">
import { computed, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import {
  accountProblem,
  cancelAccount,
  executeAccount,
  fetchAccounts,
  previewAccount,
  type Member,
} from "./model";
import { useSession } from "../../app/session";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppSwitch from "../../components/ui/AppSwitch.vue";
import AppTable, { type Column } from "../../components/ui/AppTable.vue";
import AppTextarea from "../../components/ui/AppTextarea.vue";
import PageHeader from "../../components/layout/PageHeader.vue";

const { t } = useI18n();
const session = useSession();
const queryClient = useQueryClient();

const { data, isPending, error } = useQuery({
  queryKey: ["accounts"],
  queryFn: fetchAccounts,
});

async function refresh(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: ["accounts"] });
}

const busy = ref(false);

// ---- create member ---------------------------------------------------------

const createOpen = ref(false);
function openCreate(): void {
  createOpen.value = true;
  createAttempted.value = false;
  createProblem.value = "";
}
const createForm = reactive({
  username: "",
  displayName: "",
  password: "",
  confirm: "",
  yourPassword: "",
});
const createProblem = ref("");
// Field errors wait for a submit attempt; an empty form opens without scolding.
const createAttempted = ref(false);

const usernamePattern = /^[a-z0-9][a-z0-9_-]{2,47}$/;

function createProblems(): Partial<
  Record<"username" | "password" | "confirm" | "yourPassword", string>
> {
  const found: Partial<
    Record<"username" | "password" | "confirm" | "yourPassword", string>
  > = {};
  if (!usernamePattern.test(createForm.username))
    found.username = t("accounts.error.identity_invalid");
  if ([...createForm.password].length < session.passwordMinLength)
    found.password = t("accounts.error.password_invalid");
  if (
    createForm.password
      .toLowerCase()
      .includes(createForm.username.toLowerCase())
  )
    found.password = t("accounts.error.password_blocked");
  if (createForm.confirm !== createForm.password)
    found.confirm = t("accounts.create.error.confirm");
  if (!createForm.yourPassword)
    found.yourPassword = t("accounts.create.error.your");
  return found;
}

const shownCreateProblems = computed(() =>
  createAttempted.value ? createProblems() : {},
);

const fieldProblem = (
  problems: Partial<Record<string, string>>,
  field: string,
) => problems[field] ?? undefined;

async function submitCreate(): Promise<void> {
  createAttempted.value = true;
  const found = createProblems();
  const first = (Object.keys(found) as (keyof typeof found)[])[0];
  if (first !== undefined) {
    createProblem.value = found[first] ?? "";
    return;
  }
  createProblem.value = "";
  busy.value = true;
  try {
    const plan = await previewAccount("credential", {
      operation: "create",
      username: createForm.username,
      displayName: createForm.displayName.trim() || createForm.username,
      role: "viewer",
      scoped: false,
      serviceNames: [],
      disabled: false,
      currentPassword: createForm.yourPassword,
      newPassword: createForm.password,
      confirmPassword: createForm.confirm,
    });
    await executeAccount("credential", plan);
    await refresh();
    createOpen.value = false;
    Object.assign(createForm, {
      username: "",
      displayName: "",
      password: "",
      confirm: "",
      yourPassword: "",
    });
  } catch (e) {
    createProblem.value = t(accountProblem(e));
  } finally {
    busy.value = false;
  }
}

// ---- access (role, disabled) ----------------------------------------------

const confirmState = ref<{
  member: Member;
  makeOwner: boolean;
  disable: boolean;
  yourPassword: string;
} | null>(null);
const confirmProblem = ref("");

const said = (member: Member) =>
  member.username === session.profile?.username ? t("accounts.you") : "";

async function applyAccess(): Promise<void> {
  const form = confirmState.value;
  if (!form) return;
  // Every account change re-asks for the caller's own password on the server.
  if (!form.yourPassword) {
    confirmProblem.value = t("accounts.error.yourRequired");
    return;
  }
  busy.value = true;
  confirmProblem.value = "";
  try {
    const plan = await previewAccount("access", {
      operation: "access",
      targetId: form.member.id,
      role: form.makeOwner ? "owner" : "viewer",
      disabled: form.disable,
      currentPassword: form.yourPassword,
    });
    try {
      await executeAccount("access", plan);
      await refresh();
      confirmState.value = null;
    } catch (e) {
      await cancelAccount("access", plan.id).catch(() => undefined);
      throw e;
    }
  } catch (e) {
    confirmProblem.value = t(accountProblem(e));
  } finally {
    busy.value = false;
  }
}

// ---- hold a member to named services --------------------------------------

const scopeState = ref<{
  member: Member;
  scoped: boolean;
  names: string;
  yourPassword: string;
} | null>(null);
const scopeProblem = ref("");

async function submitScope(): Promise<void> {
  const form = scopeState.value;
  if (!form || busy.value) return;
  if (!form.yourPassword) {
    scopeProblem.value = t("accounts.error.yourRequired");
    return;
  }
  const names = form.names
    .split(/[\n,]/)
    .map((name) => name.trim())
    .filter(Boolean);
  if (form.scoped && names.length < 1) {
    scopeProblem.value = t("accounts.scope.error.names");
    return;
  }
  busy.value = true;
  scopeProblem.value = "";
  try {
    const plan = await previewAccount("scope", {
      operation: "scope",
      targetId: form.member.id,
      scoped: form.scoped,
      serviceNames: names,
      currentPassword: form.yourPassword,
    });
    try {
      await executeAccount("scope", plan);
    } catch (e) {
      await cancelAccount("scope", plan.id).catch(() => undefined);
      throw e;
    }
    await refresh();
    scopeState.value = null;
  } catch (e) {
    scopeProblem.value = t(accountProblem(e));
  } finally {
    busy.value = false;
  }
}

// ---- reset a member's password --------------------------------------------

const resetState = ref<{
  member: Member;
  newPassword: string;
  confirm: string;
  yourPassword: string;
} | null>(null);
const resetProblem = ref("");

async function submitReset(): Promise<void> {
  const form = resetState.value;
  if (!form) return;
  if (form.newPassword !== form.confirm) {
    resetProblem.value = t("accounts.reset.error.confirm");
    return;
  }
  if (!form.yourPassword) {
    resetProblem.value = t("accounts.reset.error.your");
    return;
  }
  busy.value = true;
  resetProblem.value = "";
  try {
    const plan = await previewAccount("credential", {
      operation: "password",
      targetId: form.member.id,
      currentPassword: form.yourPassword,
      newPassword: form.newPassword,
      confirmPassword: form.confirm,
    });
    try {
      await executeAccount("credential", plan);
      await refresh();
      resetState.value = null;
    } catch (e) {
      await cancelAccount("credential", plan.id).catch(() => undefined);
      throw e;
    }
  } catch (e) {
    resetProblem.value = t(accountProblem(e));
  } finally {
    busy.value = false;
  }
}

// ---- table -----------------------------------------------------------------

const columns = computed<Column[]>(() => [
  { key: "name", label: t("accounts.member"), truncate: true },
  { key: "role", label: t("accounts.role"), width: "120px" },
  { key: "status", label: t("accounts.status"), width: "120px" },
  { key: "actions", label: t("accounts.actions"), align: "end" },
]);

const roleOf = (member: Member) =>
  t(member.role === "owner" ? "common.role.owner" : "common.role.viewer");

const rows = computed(() => data.value?.accounts ?? []);
</script>

<template>
  <PageHeader>
    <template #title>{{ t("accounts.title") }}</template>
    <template #actions>
      <AppButton
        variant="primary"
        data-testid="open-create"
        @click="openCreate"
      >
        {{ t("accounts.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="error" tone="error">{{ t("common.error.generic") }}</AppAlert>
  <p v-else-if="isPending" role="status" class="text-sm text-muted">
    {{ t("common.loading") }}
  </p>

  <template v-else-if="data">
    <AppCard :title="t('accounts.title')">
      <template #badge>
        <span class="count">{{ data.accounts.length }}</span>
      </template>
      <AppTable
        v-if="rows.length"
        :label="t('accounts.title')"
        :columns="columns"
        :rows="rows"
        :row-key="(member: Member) => member.id"
      >
        <template #cell-name="{ row }">
          <span class="font-medium">{{ row.displayName }}</span>
          <span v-if="said(row)" class="ml-1.5 text-xs text-muted"
            >· {{ said(row) }}</span
          >
          <span class="block font-mono text-xs text-muted">{{
            row.username
          }}</span>
        </template>
        <template #cell-role="{ row }">{{ roleOf(row) }}</template>
        <template #cell-status="{ row }">
          <AppStatus :tone="row.disabled ? 'muted' : 'ok'">
            {{ t(row.disabled ? "accounts.disabled" : "accounts.active") }}
          </AppStatus>
        </template>
        <template #cell-actions="{ row }">
          <span class="flex flex-wrap justify-end gap-x-1 gap-y-1 py-1">
            <button
              v-if="!row.disabled"
              type="button"
              class="linkbtn"
              @click="
                resetState = {
                  member: row,
                  newPassword: '',
                  confirm: '',
                  yourPassword: '',
                }
              "
            >
              {{ t("accounts.resetPassword") }}
            </button>
            <button
              type="button"
              class="linkbtn"
              @click="
                confirmState = {
                  member: row,
                  makeOwner: row.role === 'viewer',
                  disable: !row.disabled,
                  yourPassword: '',
                }
              "
            >
              {{ row.disabled ? t("accounts.enable") : t("accounts.disable") }}
            </button>
            <button
              v-if="row.role === 'viewer' || row.role === 'owner'"
              type="button"
              class="linkbtn"
              @click="
                confirmState = {
                  member: row,
                  makeOwner: row.role === 'viewer',
                  disable: row.disabled,
                  yourPassword: '',
                }
              "
            >
              {{
                row.role === "viewer"
                  ? t("accounts.makeOwner")
                  : t("accounts.makeViewer")
              }}
            </button>
            <button
              type="button"
              class="linkbtn"
              @click="
                scopeState = {
                  member: row,
                  scoped: row.scoped,
                  names: row.scoped ? row.serviceNames.join('\n') : '',
                  yourPassword: '',
                }
              "
            >
              {{ t("accounts.scope.action") }}
            </button>
            <RouterLink
              class="linkbtn"
              :to="{ name: 'member-sessions', params: { memberId: row.id } }"
            >
              {{ t("accounts.viewSessions") }}
            </RouterLink>
          </span>
        </template>
      </AppTable>
      <AppEmptyState v-else>{{ t("accounts.empty") }}</AppEmptyState>
    </AppCard>

    <!-- create member -->
    <div
      v-if="createOpen"
      class="fixed inset-0 z-40 grid place-items-center bg-black/45 p-5"
      @click.self="createOpen = false"
    >
      <div
        class="w-full max-w-[420px] rounded-card border border-hair bg-surface p-6 shadow-strong"
      >
        <h2 class="mb-1 text-lg font-semibold">
          {{ t("accounts.create.title") }}
        </h2>
        <p class="mb-4 text-[13px] text-muted">
          {{ t("accounts.create.roleNote") }}
        </p>
        <form class="grid gap-3" novalidate @submit.prevent="submitCreate">
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('accounts.create.username')"
            :error="fieldProblem(shownCreateProblems, 'username')"
          >
            <AppInput
              :id="id"
              v-model="createForm.username"
              name="new-username"
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField v-slot="{ id }" :label="t('accounts.create.displayName')">
            <AppInput
              :id="id"
              v-model="createForm.displayName"
              name="new-display-name"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('accounts.create.password')"
            :hint="
              t('accounts.create.passwordHint', {
                min: session.passwordMinLength,
              })
            "
            :error="fieldProblem(shownCreateProblems, 'password')"
          >
            <AppInput
              :id="id"
              v-model="createForm.password"
              type="password"
              name="new-password"
              autocomplete="new-password"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy }"
            :label="t('accounts.create.confirm')"
            :error="fieldProblem(shownCreateProblems, 'confirm')"
          >
            <AppInput
              :id="id"
              v-model="createForm.confirm"
              type="password"
              name="new-confirm"
              autocomplete="new-password"
              :described-by="describedBy"
            />
          </AppField>
          <AppField
            v-slot="{ id, describedBy, invalid }"
            :label="t('accounts.create.yourPassword')"
            :error="fieldProblem(shownCreateProblems, 'yourPassword')"
          >
            <AppInput
              :id="id"
              v-model="createForm.yourPassword"
              type="password"
              name="your-password"
              autocomplete="current-password"
              :described-by="describedBy"
              :invalid="invalid"
            />
          </AppField>
          <AppAlert v-if="createProblem" tone="error">{{
            createProblem
          }}</AppAlert>
          <div class="mt-1 flex justify-end gap-2">
            <AppButton type="button" @click="createOpen = false">{{
              t("accounts.confirm.cancel")
            }}</AppButton>
            <AppButton type="submit" variant="primary" :loading="busy">{{
              t("accounts.create.submit")
            }}</AppButton>
          </div>
        </form>
      </div>
    </div>

    <!-- confirm access change -->
    <div
      v-if="confirmState"
      class="fixed inset-0 z-40 grid place-items-center bg-black/45 p-5"
      @click.self="confirmState = null"
    >
      <div
        class="w-full max-w-[420px] rounded-card border border-hair bg-surface p-6 shadow-strong"
      >
        <h2 class="mb-2 text-lg font-semibold">
          {{
            confirmState.disable
              ? t("accounts.confirm.disableTitle", {
                  name: confirmState.member.displayName,
                })
              : confirmState.makeOwner
                ? t("accounts.confirm.ownerTitle", {
                    name: confirmState.member.displayName,
                  })
                : t("accounts.confirm.viewerTitle", {
                    name: confirmState.member.displayName,
                  })
          }}
        </h2>
        <p class="text-sm leading-6 text-muted">
          {{
            confirmState.disable
              ? t("accounts.confirm.disableBody")
              : confirmState.makeOwner
                ? t("accounts.confirm.ownerBody")
                : t("accounts.confirm.viewerBody")
          }}
        </p>
        <AppField
          v-slot="{ id }"
          class="mt-3"
          :label="t('accounts.confirm.yourPassword')"
        >
          <AppInput
            :id="id"
            v-model="confirmState.yourPassword"
            type="password"
            name="your-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppAlert v-if="confirmProblem" tone="error" class="mt-3">{{
          confirmProblem
        }}</AppAlert>
        <div class="mt-4 flex justify-end gap-2">
          <AppButton :disabled="busy" @click="confirmState = null">{{
            t("accounts.confirm.cancel")
          }}</AppButton>
          <AppButton variant="primary" :loading="busy" @click="applyAccess()">
            {{ t("accounts.confirm.confirm") }}
          </AppButton>
        </div>
      </div>
    </div>

    <!-- reset a member's password -->
    <div
      v-if="resetState"
      class="fixed inset-0 z-40 grid place-items-center bg-black/45 p-5"
      @click.self="resetState = null"
    >
      <div
        class="w-full max-w-[420px] rounded-card border border-hair bg-surface p-6 shadow-strong"
      >
        <h2 class="mb-4 text-lg font-semibold">
          {{
            t("accounts.reset.title", { name: resetState.member.displayName })
          }}
        </h2>
        <form class="grid gap-3" novalidate @submit.prevent="submitReset">
          <AppField v-slot="{ id }" :label="t('accounts.reset.yourPassword')">
            <AppInput
              :id="id"
              v-model="resetState.yourPassword"
              type="password"
              name="your-password"
              autocomplete="current-password"
            />
          </AppField>
          <AppField v-slot="{ id }" :label="t('accounts.reset.newPassword')">
            <AppInput
              :id="id"
              v-model="resetState.newPassword"
              type="password"
              name="member-new-password"
              autocomplete="new-password"
            />
          </AppField>
          <AppField
            v-slot="{ id }"
            :label="t('accounts.reset.confirm')"
            :error="
              resetState.confirm !== resetState.newPassword
                ? t('accounts.reset.error.confirm')
                : undefined
            "
          >
            <AppInput
              :id="id"
              v-model="resetState.confirm"
              type="password"
              name="member-confirm"
              autocomplete="new-password"
            />
          </AppField>
          <AppAlert v-if="resetProblem" tone="error">{{
            resetProblem
          }}</AppAlert>
          <div class="mt-1 flex justify-end gap-2">
            <AppButton type="button" @click="resetState = null">{{
              t("accounts.confirm.cancel")
            }}</AppButton>
            <AppButton type="submit" variant="primary" :loading="busy">{{
              t("accounts.reset.submit")
            }}</AppButton>
          </div>
        </form>
      </div>
    </div>

    <!-- holding a member to named services -->
    <div
      v-if="scopeState"
      class="fixed inset-0 z-40 grid place-items-center bg-black/45 p-5"
      @click.self="scopeState = null"
    >
      <div
        class="w-full max-w-[460px] rounded-card border border-hair bg-surface p-6 shadow-strong"
      >
        <h2 class="mb-4 text-lg font-semibold">
          {{
            t("accounts.scope.title", { name: scopeState.member.displayName })
          }}
        </h2>
        <form class="grid gap-3" novalidate @submit.prevent="submitScope">
          <div class="flex items-center gap-3">
            <AppSwitch
              v-model="scopeState.scoped"
              :label="t('accounts.scope.scoped')"
            />
            <span class="text-[13px]">{{ t("accounts.scope.scoped") }}</span>
          </div>
          <AppField
            v-if="scopeState.scoped"
            v-slot="{ id }"
            :label="t('accounts.scope.names')"
            :hint="t('accounts.scope.namesHint')"
          >
            <AppTextarea
              :id="id"
              v-model="scopeState.names"
              name="scope-names"
              :rows="4"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
          <p v-else class="text-[13px] text-muted">
            {{ t("accounts.scope.all") }}
          </p>
          <AppField v-slot="{ id }" :label="t('accounts.reset.yourPassword')">
            <AppInput
              :id="id"
              v-model="scopeState.yourPassword"
              type="password"
              name="scope-your-password"
              autocomplete="current-password"
            />
          </AppField>
          <AppAlert v-if="scopeProblem" tone="error">{{
            scopeProblem
          }}</AppAlert>
          <div class="mt-1 flex justify-end gap-2">
            <AppButton type="button" @click="scopeState = null">{{
              t("accounts.confirm.cancel")
            }}</AppButton>
            <AppButton type="submit" variant="primary" :loading="busy">{{
              t("common.save")
            }}</AppButton>
          </div>
        </form>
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
