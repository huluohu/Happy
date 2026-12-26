<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useQuery, useQueryClient } from "@tanstack/vue-query";
import { ApiError } from "../../app/api";
import AppAlert from "../../components/ui/AppAlert.vue";
import AppButton from "../../components/ui/AppButton.vue";
import AppCard from "../../components/ui/AppCard.vue";
import AppCheckbox from "../../components/ui/AppCheckbox.vue";
import AppDialog from "../../components/ui/AppDialog.vue";
import AppEmptyState from "../../components/ui/AppEmptyState.vue";
import AppField from "../../components/ui/AppField.vue";
import AppInput from "../../components/ui/AppInput.vue";
import AppSelect from "../../components/ui/AppSelect.vue";
import AppStatus from "../../components/ui/AppStatus.vue";
import AppSwitch from "../../components/ui/AppSwitch.vue";
import PageHeader from "../../components/layout/PageHeader.vue";
import { fetchAccounts, type Member } from "../accounts/model";
import ChangeReviewDialog from "../services/ChangeReviewDialog.vue";
import { useServices } from "../services/useServices";
import {
  algorithms,
  callbackURL,
  cancelOIDC,
  discoveryURL,
  executeOIDC,
  fetchConfiguration,
  parseAddresses,
  pinnedEndpoints,
  previewMapping,
  previewProvider,
  providerLimit,
  providerProblems,
  thirdPartyProblem,
  type Algorithm,
  type ClientAuth,
  type Mapping,
  type Provider,
  type ProviderDraft,
} from "./thirdparty/model";

const { t } = useI18n();
const queryClient = useQueryClient();
const { data: services } = useServices();
const writable = computed(
  () => !!services.value?.canWrite && !services.value.writeBlocked,
);

const configurationQuery = useQuery({
  queryKey: ["oidc-configuration"],
  queryFn: fetchConfiguration,
  retry: false,
  enabled: writable,
});
const configuration = computed(() => configurationQuery.data.value);
const providers = computed(() => configuration.value?.providers ?? []);
const mappings = computed(() => configuration.value?.mappings ?? []);
const problem = computed(() =>
  configurationQuery.error.value
    ? t(thirdPartyProblem(configurationQuery.error.value))
    : "",
);

const accountsQuery = useQuery({
  queryKey: ["accounts"],
  queryFn: fetchAccounts,
  retry: false,
  enabled: writable,
});
const accounts = computed(() =>
  (accountsQuery.data.value?.accounts ?? []).filter((a) => !a.disabled),
);
const accountName = (id: string) =>
  accounts.value.find((a) => a.id === id)?.username ?? id.slice(0, 12);

async function refresh(): Promise<void> {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: ["oidc-configuration"] }),
    queryClient.invalidateQueries({ queryKey: ["accounts"] }),
  ]);
}

const notice = ref<{ tone: "error" | "notice"; text: string } | null>(null);
const busy = ref(false);

// ---- the review every change goes through ---------------------------------------

interface Change {
  field: string;
  before: string;
  after: string;
}
const review = ref<{ planId: string; changes: Change[] } | null>(null);
const reviewProblem = ref("");

async function applyReview(): Promise<void> {
  const current = review.value;
  if (!current || busy.value) return;
  busy.value = true;
  reviewProblem.value = "";
  try {
    const job = await executeOIDC(current.planId);
    review.value = null;
    notice.value =
      job.status === "succeeded"
        ? { tone: "notice", text: t("system.thirdParty.result.applied") }
        : {
            tone: "error",
            text: t(thirdPartyProblem(new ApiError(400, job.code))),
          };
    await refresh();
  } catch (error) {
    reviewProblem.value = t(thirdPartyProblem(error));
  } finally {
    busy.value = false;
  }
}

function dismissReview(): void {
  const current = review.value;
  review.value = null;
  reviewProblem.value = "";
  if (current && !busy.value)
    void cancelOIDC(current.planId).catch(() => undefined);
}

const reviewLabels = computed<Record<string, string>>(() => ({
  operation: t("system.thirdParty.field.operation"),
  providerID: t("system.thirdParty.field.providerID"),
  issuer: t("system.thirdParty.field.issuer"),
  clientID: t("system.thirdParty.field.clientID"),
  authorizationEndpoint: t("system.thirdParty.field.authorizationEndpoint"),
  tokenEndpoint: t("system.thirdParty.field.tokenEndpoint"),
  jwksURI: t("system.thirdParty.field.jwksURI"),
  algorithms: t("system.thirdParty.field.algorithms"),
  clientAuth: t("system.thirdParty.field.clientAuth"),
  requireResponseIssuer: t("system.thirdParty.field.requireResponseIssuer"),
  pins: t("system.thirdParty.field.pins"),
  enabled: t("system.thirdParty.field.enabled"),
  subject: t("system.thirdParty.field.subject"),
  account: t("system.thirdParty.field.account"),
}));
const reviewValues = computed<Record<string, string>>(() => ({
  add: t("system.thirdParty.operation.add"),
  edit: t("system.thirdParty.operation.edit"),
  link: t("system.thirdParty.operation.link"),
  unlink: t("system.thirdParty.operation.unlink"),
  none: t("system.thirdParty.auth.none"),
  client_secret_basic: t("system.thirdParty.auth.secret"),
  yes: t("system.thirdParty.yes"),
  no: t("system.thirdParty.no"),
  on: t("system.thirdParty.on"),
  off: t("system.thirdParty.off"),
}));

// ---- a provider -----------------------------------------------------------------

/** The three pins by what they are for, so they survive an address being typed. */
type PinRole = "discovery" | "token" | "jwks";

interface ProviderEditor {
  mode: "add" | "edit";
  providerID: string;
  issuer: string;
  clientID: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksURI: string;
  algorithms: Algorithm[];
  clientAuth: ClientAuth;
  requireResponseIssuer: boolean;
  pins: Record<PinRole, string>;
  enabled: boolean;
  password: string;
}

const providerEditor = ref<ProviderEditor | null>(null);
const providerProblem = ref("");

function openProvider(provider?: Provider): void {
  const c = provider?.config;
  const pins =
    provider && c
      ? {
          discovery: (provider.pins[discoveryURL(c.issuer)] ?? []).join(", "),
          token: (provider.pins[c.tokenEndpoint] ?? []).join(", "),
          jwks: (provider.pins[c.jwksURI] ?? []).join(", "),
        }
      : { discovery: "", token: "", jwks: "" };
  providerEditor.value = {
    mode: provider ? "edit" : "add",
    providerID: c?.providerID ?? "",
    issuer: c?.issuer ?? "",
    clientID: c?.clientID ?? "",
    authorizationEndpoint: c?.authorizationEndpoint ?? "",
    tokenEndpoint: c?.tokenEndpoint ?? "",
    jwksURI: c?.jwksURI ?? "",
    algorithms: c ? [...c.algorithms] : ["RS256"],
    clientAuth: c?.clientAuth ?? "none",
    requireResponseIssuer: c ? c.requireResponseIssuer : true,
    pins,
    enabled: provider?.enabled ?? true,
    password: "",
  };
  providerProblem.value = "";
}

function draftOf(editor: ProviderEditor): ProviderDraft {
  const [discovery, token, jwks] = pinnedEndpoints({
    providerID: editor.providerID,
    issuer: editor.issuer,
    clientID: editor.clientID,
    redirectURI: callbackURL(),
    authorizationEndpoint: editor.authorizationEndpoint,
    tokenEndpoint: editor.tokenEndpoint,
    jwksURI: editor.jwksURI,
    algorithms: editor.algorithms,
    clientAuth: editor.clientAuth,
    requireResponseIssuer: editor.requireResponseIssuer,
  });
  return {
    config: {
      providerID: editor.providerID.trim(),
      issuer: editor.issuer.trim(),
      clientID: editor.clientID.trim(),
      redirectURI: callbackURL(),
      authorizationEndpoint: editor.authorizationEndpoint.trim(),
      tokenEndpoint: editor.tokenEndpoint.trim(),
      jwksURI: editor.jwksURI.trim(),
      algorithms: editor.algorithms,
      clientAuth: editor.clientAuth,
      requireResponseIssuer: editor.requireResponseIssuer,
    },
    pins: {
      [discovery]: parseAddresses(editor.pins.discovery),
      [token]: parseAddresses(editor.pins.token),
      [jwks]: parseAddresses(editor.pins.jwks),
    },
    enabled: editor.enabled,
  };
}

const pinsRead = (provider: Provider) =>
  pinnedEndpoints(provider.config)
    .map(
      (endpoint) =>
        `${endpoint} → ${(provider.pins[endpoint] ?? []).join(", ")}`,
    )
    .join("\n");

function toggleAlgorithm(one: Algorithm, on: boolean): void {
  const editor = providerEditor.value;
  if (!editor) return;
  editor.algorithms = on
    ? [...editor.algorithms.filter((a) => a !== one), one]
    : editor.algorithms.filter((a) => a !== one);
}

async function submitProvider(): Promise<void> {
  const editor = providerEditor.value;
  if (!editor || busy.value) return;
  providerProblem.value = "";
  const draft = draftOf(editor);
  const found = providerProblems(draft);
  if (Object.keys(found).length) {
    providerProblem.value = t("system.thirdParty.error.invalid");
    return;
  }
  if (!editor.password) {
    providerProblem.value = t("system.thirdParty.error.password");
    return;
  }
  busy.value = true;
  try {
    const before = providers.value.find(
      (p) => p.config.providerID === draft.config.providerID,
    );
    const plan = await previewProvider(draft, editor.password);
    const a = plan.providerAfter!;
    // One row of the review, for a member the provider keeps as text.
    const field = (key: keyof typeof a.config) => ({
      field: key,
      before: String(before?.config[key] ?? ""),
      after: String(a.config[key] ?? ""),
    });
    review.value = {
      planId: plan.id,
      changes: [
        { field: "operation", before: "", after: editor.mode },
        field("providerID"),
        field("issuer"),
        field("clientID"),
        field("authorizationEndpoint"),
        field("tokenEndpoint"),
        field("jwksURI"),
        {
          field: "algorithms",
          before: (before?.config.algorithms ?? []).join(", "),
          after: a.config.algorithms.join(", "),
        },
        {
          field: "clientAuth",
          before: before?.config.clientAuth ?? "",
          after: a.config.clientAuth,
        },
        {
          field: "requireResponseIssuer",
          before: before
            ? before.config.requireResponseIssuer
              ? "yes"
              : "no"
            : "",
          after: a.config.requireResponseIssuer ? "yes" : "no",
        },
        {
          field: "pins",
          before: before ? pinsRead(before) : "",
          after: pinsRead(a),
        },
        {
          field: "enabled",
          before: before ? (before.enabled ? "on" : "off") : "",
          after: a.enabled ? "on" : "off",
        },
      ],
    };
    providerEditor.value = null;
  } catch (error) {
    providerProblem.value = t(thirdPartyProblem(error));
  } finally {
    busy.value = false;
  }
}

// ---- a link between a provider's user and an account ----------------------------

const linkEditor = ref<{
  providerId: string;
  subject: string;
  accountId: string;
  password: string;
} | null>(null);
const linkProblem = ref("");

function openLink(): void {
  const first = providers.value.find((p) => p.enabled) ?? providers.value[0];
  linkEditor.value = {
    providerId: first?.config.providerID ?? "",
    subject: "",
    accountId: "",
    password: "",
  };
  linkProblem.value = "";
}

async function submitLink(): Promise<void> {
  const editor = linkEditor.value;
  if (!editor || busy.value) return;
  linkProblem.value = "";
  const subject = editor.subject.trim();
  if (!editor.providerId || !subject || !editor.accountId) {
    linkProblem.value = t("system.thirdParty.error.link");
    return;
  }
  if (!editor.password) {
    linkProblem.value = t("system.thirdParty.error.password");
    return;
  }
  busy.value = true;
  try {
    const plan = await previewMapping(
      {
        providerId: editor.providerId,
        subject,
        accountId: editor.accountId,
        revoke: false,
      },
      editor.password,
    );
    const after = plan.mappingAfter!;
    const before = plan.mappingBefore;
    review.value = {
      planId: plan.id,
      changes: [
        { field: "operation", before: "", after: before ? "edit" : "link" },
        {
          field: "providerID",
          before: before?.providerId ?? "",
          after: after.providerId,
        },
        {
          field: "subject",
          before: before?.subject ?? "",
          after: after.subject,
        },
        {
          field: "account",
          before: before ? accountName(before.accountId) : "",
          after: accountName(after.accountId),
        },
      ],
    };
    linkEditor.value = null;
  } catch (error) {
    linkProblem.value = t(thirdPartyProblem(error));
  } finally {
    busy.value = false;
  }
}

const unlinking = ref<{ mapping: Mapping; password: string } | null>(null);
const unlinkProblem = ref("");

function openUnlink(mapping: Mapping): void {
  unlinking.value = { mapping, password: "" };
  unlinkProblem.value = "";
}

async function submitUnlink(): Promise<void> {
  const draft = unlinking.value;
  if (!draft || busy.value) return;
  unlinkProblem.value = "";
  if (!draft.password) {
    unlinkProblem.value = t("system.thirdParty.error.password");
    return;
  }
  busy.value = true;
  try {
    const plan = await previewMapping(
      {
        providerId: draft.mapping.providerId,
        subject: draft.mapping.subject,
        accountId: "",
        revoke: true,
      },
      draft.password,
    );
    review.value = {
      planId: plan.id,
      changes: [
        { field: "operation", before: "", after: "unlink" },
        { field: "providerID", before: draft.mapping.providerId, after: "" },
        { field: "subject", before: draft.mapping.subject, after: "" },
        {
          field: "account",
          before: accountName(draft.mapping.accountId),
          after: "",
        },
      ],
    };
    unlinking.value = null;
  } catch (error) {
    unlinkProblem.value = t(thirdPartyProblem(error));
  } finally {
    busy.value = false;
  }
}

const subjectValid = (subject: string) => /^[\x21-\x7e]{1,255}$/.test(subject);
const memberLabel = (member: Member) =>
  member.displayName && member.displayName !== member.username
    ? `${member.username} · ${member.displayName}`
    : member.username;
</script>

<template>
  <PageHeader>
    <template #title>{{ t("system.thirdParty.title") }}</template>
    <template #description>{{ t("system.thirdParty.description") }}</template>
    <template v-if="writable && configuration" #actions>
      <AppButton
        variant="primary"
        :disabled="providers.length >= providerLimit"
        @click="openProvider()"
      >
        {{ t("system.thirdParty.provider.add") }}
      </AppButton>
    </template>
  </PageHeader>

  <AppAlert v-if="notice" :tone="notice.tone">{{ notice.text }}</AppAlert>
  <AppAlert v-if="problem" tone="error">{{ problem }}</AppAlert>
  <p
    v-else-if="configurationQuery.isPending.value && writable"
    role="status"
    class="text-sm text-muted"
  >
    {{ t("common.loading") }}
  </p>

  <template v-else-if="writable && configuration">
    <AppCard :title="t('system.thirdParty.provider.title')">
      <template #badge>
        <span class="count tnum"
          >{{ providers.length }} / {{ providerLimit }}</span
        >
      </template>
      <p class="px-5 pt-4 text-[13px] text-muted">
        {{ t("system.thirdParty.provider.explainer") }}
      </p>
      <ul v-if="providers.length" class="grid pt-1">
        <li
          v-for="provider in providers"
          :key="provider.config.providerID"
          class="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-hair px-5 py-3 text-[13px] last:border-b-0"
        >
          <span class="font-medium font-mono">{{
            provider.config.providerID
          }}</span>
          <AppStatus :tone="provider.enabled ? 'ok' : 'muted'">
            {{
              provider.enabled
                ? t("system.thirdParty.on")
                : t("system.thirdParty.off")
            }}
          </AppStatus>
          <span class="flex-1" />
          <AppButton size="sm" :disabled="busy" @click="openProvider(provider)">
            {{ t("common.edit") }}
          </AppButton>
          <span
            class="w-full truncate text-muted"
            :title="provider.config.issuer"
          >
            {{ provider.config.issuer }}
          </span>
          <span class="w-full text-xs text-muted">
            {{ provider.config.algorithms.join(", ") }} ·
            {{
              provider.config.clientAuth === "client_secret_basic"
                ? t("system.thirdParty.auth.secret")
                : t("system.thirdParty.auth.none")
            }}
          </span>
        </li>
      </ul>
      <AppEmptyState v-else>{{
        t("system.thirdParty.provider.empty")
      }}</AppEmptyState>
    </AppCard>

    <AppCard :title="t('system.thirdParty.link.title')">
      <template #actions>
        <AppButton size="sm" :disabled="!providers.length" @click="openLink">
          {{ t("system.thirdParty.link.add") }}
        </AppButton>
      </template>
      <p class="px-5 pt-4 text-[13px] text-muted">
        {{ t("system.thirdParty.link.explainer") }}
      </p>
      <ul v-if="mappings.length" class="grid pt-1">
        <li
          v-for="mapping in mappings"
          :key="mapping.id"
          class="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-hair px-5 py-3 text-[13px] last:border-b-0"
        >
          <span class="font-mono">{{ mapping.subject }}</span>
          <span aria-hidden="true" class="text-faint">→</span>
          <span class="font-medium">{{ accountName(mapping.accountId) }}</span>
          <span class="text-muted">{{ mapping.providerId }}</span>
          <AppStatus :tone="mapping.enabled ? 'ok' : 'muted'">
            {{
              mapping.enabled
                ? t("system.thirdParty.linked")
                : t("system.thirdParty.unlinked")
            }}
          </AppStatus>
          <span class="flex-1" />
          <AppButton
            v-if="mapping.enabled"
            size="sm"
            :disabled="busy"
            @click="openUnlink(mapping)"
          >
            {{ t("system.thirdParty.link.unlink") }}
          </AppButton>
        </li>
      </ul>
      <AppEmptyState v-else>{{
        t("system.thirdParty.link.empty")
      }}</AppEmptyState>
    </AppCard>

    <!-- what the redirect address and the client secret are for -->
    <AppCard :title="t('system.thirdParty.notes.title')">
      <ul class="grid gap-2 px-5 py-4 text-[13px] text-muted">
        <li>
          {{ t("system.thirdParty.notes.redirect") }}
          <span class="font-mono break-all text-ink">{{ callbackURL() }}</span>
        </li>
        <li>
          {{
            configuration.credentialResolverAvailable
              ? t("system.thirdParty.notes.secretAvailable")
              : t("system.thirdParty.notes.secretMissing")
          }}
        </li>
        <li>{{ t("system.thirdParty.notes.pins") }}</li>
      </ul>
    </AppCard>

    <!-- the provider editor -->
    <AppDialog
      v-if="providerEditor"
      :open="providerEditor !== null"
      :title="
        providerEditor.mode === 'add'
          ? t('system.thirdParty.provider.addTitle')
          : t('system.thirdParty.provider.editTitle')
      "
      :close="t('common.cancel')"
      size="lg"
      :busy="busy"
      @update:open="!$event && !busy && (providerEditor = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitProvider">
        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id, invalid }"
            :label="t('system.thirdParty.field.providerID')"
            :hint="
              providerEditor.mode === 'add'
                ? t('system.thirdParty.hint.providerID')
                : ''
            "
          >
            <AppInput
              :id="id"
              v-model="providerEditor.providerID"
              name="oidc-provider-id"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :disabled="providerEditor.mode === 'edit'"
              :invalid="invalid"
            />
          </AppField>
          <AppField
            v-slot="{ id }"
            :label="t('system.thirdParty.field.issuer')"
            :hint="t('system.thirdParty.hint.issuer')"
          >
            <AppInput
              :id="id"
              v-model="providerEditor.issuer"
              name="oidc-issuer"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :disabled="providerEditor.mode === 'edit'"
            />
          </AppField>
        </div>
        <AppField
          v-slot="{ id }"
          :label="t('system.thirdParty.field.clientID')"
        >
          <AppInput
            :id="id"
            v-model="providerEditor.clientID"
            name="oidc-client-id"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
          />
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('system.thirdParty.field.redirectURI')"
          :hint="t('system.thirdParty.hint.redirectURI')"
        >
          <AppInput
            :id="id"
            :model-value="callbackURL()"
            name="oidc-redirect"
            readonly
            class="font-mono"
          />
        </AppField>
        <fieldset class="grid gap-3">
          <legend class="text-[13px] font-medium">
            {{ t("system.thirdParty.field.endpoints") }}
          </legend>
          <AppField
            v-slot="{ id }"
            :label="t('system.thirdParty.field.authorizationEndpoint')"
            :hint="t('system.thirdParty.hint.authorizationEndpoint')"
          >
            <AppInput
              :id="id"
              v-model="providerEditor.authorizationEndpoint"
              name="oidc-authorization-endpoint"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
          <AppField
            v-slot="{ id }"
            :label="t('system.thirdParty.field.tokenEndpoint')"
          >
            <AppInput
              :id="id"
              v-model="providerEditor.tokenEndpoint"
              name="oidc-token-endpoint"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
          <AppField
            v-slot="{ id }"
            :label="t('system.thirdParty.field.jwksURI')"
          >
            <AppInput
              :id="id"
              v-model="providerEditor.jwksURI"
              name="oidc-jwks-uri"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
            />
          </AppField>
        </fieldset>

        <fieldset class="grid gap-2">
          <legend class="text-[13px] font-medium">
            {{ t("system.thirdParty.field.algorithms") }}
          </legend>
          <div class="flex flex-wrap gap-x-5 gap-y-2">
            <AppCheckbox
              v-for="one in algorithms"
              :key="one"
              :name="`oidc-algorithm-${one}`"
              :model-value="providerEditor.algorithms.includes(one)"
              @update:model-value="toggleAlgorithm(one, $event)"
            >
              <span class="font-mono">{{ one }}</span>
            </AppCheckbox>
          </div>
        </fieldset>

        <div class="grid gap-4 sm:grid-cols-2">
          <AppField
            v-slot="{ id }"
            :label="t('system.thirdParty.field.clientAuth')"
            :hint="t('system.thirdParty.hint.clientAuth')"
          >
            <AppSelect
              :id="id"
              v-model="providerEditor.clientAuth"
              name="oidc-client-auth"
              :label="t('system.thirdParty.field.clientAuth')"
              fill
            >
              <option value="none">
                {{ t("system.thirdParty.auth.none") }}
              </option>
              <option
                value="client_secret_basic"
                :disabled="!configuration.credentialResolverAvailable"
              >
                {{ t("system.thirdParty.auth.secret") }}
              </option>
            </AppSelect>
          </AppField>
          <AppField
            v-slot="{ id }"
            :label="t('system.thirdParty.field.requireResponseIssuer')"
            :hint="t('system.thirdParty.hint.requireResponseIssuer')"
          >
            <AppSwitch
              :id="id"
              v-model="providerEditor.requireResponseIssuer"
              class="mt-1.5"
              :label="t('system.thirdParty.field.requireResponseIssuer')"
            />
          </AppField>
        </div>

        <fieldset class="grid gap-3">
          <legend class="text-[13px] font-medium">
            {{ t("system.thirdParty.field.pins") }}
          </legend>
          <p class="-mt-1 text-xs text-muted">
            {{ t("system.thirdParty.hint.pins") }}
          </p>
          <AppField
            v-for="role in ['discovery', 'token', 'jwks'] as const"
            :key="role"
            v-slot="{ id }"
            :label="t(`system.thirdParty.pin.${role}`)"
          >
            <AppInput
              :id="id"
              v-model="providerEditor.pins[role]"
              :name="`oidc-pins-${role}`"
              autocomplete="off"
              :spellcheck="false"
              class="font-mono"
              :placeholder="t('system.thirdParty.hint.addresses')"
            />
          </AppField>
        </fieldset>

        <div class="flex items-center gap-3">
          <AppSwitch
            v-model="providerEditor.enabled"
            :label="t('system.thirdParty.field.enabled')"
          />
          <span class="text-[13px]">{{
            t("system.thirdParty.field.enabled")
          }}</span>
        </div>
        <AppField
          v-slot="{ id }"
          :label="t('system.thirdParty.field.password')"
          :hint="t('system.thirdParty.hint.password')"
        >
          <AppInput
            :id="id"
            v-model="providerEditor.password"
            type="password"
            name="oidc-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppAlert v-if="providerProblem" tone="error">{{
          providerProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="providerEditor = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("system.thirdParty.continue")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- linking a provider's user to an account -->
    <AppDialog
      v-if="linkEditor"
      :open="linkEditor !== null"
      :title="t('system.thirdParty.link.addTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && !busy && (linkEditor = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitLink">
        <AppField
          v-slot="{ id }"
          :label="t('system.thirdParty.field.providerID')"
        >
          <AppSelect
            :id="id"
            v-model="linkEditor.providerId"
            name="link-provider"
            :label="t('system.thirdParty.field.providerID')"
            fill
          >
            <option
              v-for="provider in providers"
              :key="provider.config.providerID"
              :value="provider.config.providerID"
            >
              {{ provider.config.providerID }}
            </option>
          </AppSelect>
        </AppField>
        <AppField
          v-slot="{ id, invalid }"
          :label="t('system.thirdParty.field.subject')"
          :hint="t('system.thirdParty.hint.subject')"
          :error="
            linkEditor.subject && !subjectValid(linkEditor.subject.trim())
              ? t('system.thirdParty.error.subject')
              : ''
          "
        >
          <AppInput
            :id="id"
            v-model="linkEditor.subject"
            name="link-subject"
            autocomplete="off"
            :spellcheck="false"
            class="font-mono"
            :invalid="invalid"
          />
        </AppField>
        <AppField v-slot="{ id }" :label="t('system.thirdParty.field.account')">
          <AppSelect
            :id="id"
            v-model="linkEditor.accountId"
            name="link-account"
            :label="t('system.thirdParty.field.account')"
            fill
          >
            <option value="">—</option>
            <option
              v-for="member in accounts"
              :key="member.id"
              :value="member.id"
            >
              {{ memberLabel(member) }}
            </option>
          </AppSelect>
        </AppField>
        <AppField
          v-slot="{ id }"
          :label="t('system.thirdParty.field.password')"
        >
          <AppInput
            :id="id"
            v-model="linkEditor.password"
            type="password"
            name="link-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppAlert v-if="linkProblem" tone="error">{{ linkProblem }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="linkEditor = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="primary" :loading="busy">{{
            t("system.thirdParty.continue")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <!-- taking a link back -->
    <AppDialog
      v-if="unlinking"
      :open="unlinking !== null"
      :title="t('system.thirdParty.link.unlinkTitle')"
      :close="t('common.cancel')"
      size="md"
      :busy="busy"
      @update:open="!$event && !busy && (unlinking = null)"
    >
      <form class="grid gap-4" novalidate @submit.prevent="submitUnlink">
        <p class="text-sm">
          {{
            t("system.thirdParty.link.unlinkBody", {
              subject: unlinking.mapping.subject,
              account: accountName(unlinking.mapping.accountId),
            })
          }}
        </p>
        <AppField
          v-slot="{ id }"
          :label="t('system.thirdParty.field.password')"
        >
          <AppInput
            :id="id"
            v-model="unlinking.password"
            type="password"
            name="unlink-password"
            autocomplete="current-password"
          />
        </AppField>
        <AppAlert v-if="unlinkProblem" tone="error">{{
          unlinkProblem
        }}</AppAlert>
        <div class="flex justify-end gap-2">
          <AppButton :disabled="busy" @click="unlinking = null">{{
            t("common.cancel")
          }}</AppButton>
          <AppButton type="submit" variant="danger" :loading="busy">{{
            t("system.thirdParty.continue")
          }}</AppButton>
        </div>
      </form>
    </AppDialog>

    <ChangeReviewDialog
      :open="review !== null"
      :title="t('system.thirdParty.reviewTitle')"
      :description="t('system.thirdParty.reviewBody')"
      :changes="review?.changes ?? []"
      :labels="reviewLabels"
      :values="reviewValues"
      :busy="busy"
      :problem="reviewProblem"
      @update:open="!$event && dismissReview()"
      @apply="applyReview"
    />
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
</style>
