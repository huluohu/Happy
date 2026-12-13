<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { Locale } from "./preferences";
import { receiverCopy } from "./managed-tls-receiver-copy";

type Phase =
  | "idle"
  | "listening"
  | "revoked"
  | "expired"
  | "unavailable"
  | "unsupported"
  | "review";
type Status = {
  phase: Phase;
  revision: number;
  service?: string;
  endpoint?: string;
  senderFingerprint?: string;
  previousLeaf?: string;
  expires?: string;
};
type Reply = { status: Status; review?: string; enrollment?: string };
const props = defineProps<{
  active: boolean;
  blocked: boolean;
  locale: Locale;
  authority: string;
  frontend?: boolean;
  refreshKey?: number;
}>();
const emit = defineEmits<{ unauthorized: [] }>();
const endpointPath = computed(() =>
  props.frontend ? "http/tls/frontend-receiver" : "http/tls/managed-receiver",
);
const dom = (value: string) => (props.frontend ? "frontend-" + value : value);
const siteCopy = computed(
  () =>
    ({
      "zh-Hans": [
        "接收双站证书更新",
        "只更新已批准的两个反向代理站点，不替换管理页面的证书。",
      ],
      "zh-Hant": [
        "接收雙站憑證更新",
        "只更新已核准的兩個反向代理站點，不替換管理頁面的憑證。",
      ],
      "lzh-Hant": [
        "受雙站憑證之更新",
        "僅易已准之二代理站憑證，不易管理頁憑證。",
      ],
      en: [
        "Receive certificate updates for two sites",
        "Only the two approved reverse proxy sites change; management HTTPS keeps its own certificate.",
      ],
      fr: [
        "Recevoir les mises à jour de deux certificats de site",
        "Seuls les deux sites proxy approuvés changent, pas le certificat d’administration.",
      ],
      eo: [
        "Ricevi atestilajn ĝisdatigojn por du retejoj",
        "Nur la du aprobitaj prokuraj retejoj ŝanĝiĝas, ne la administra atestilo.",
      ],
    })[props.locale],
);
const copy = computed(() => receiverCopy[props.locale]);
const current = ref<Status>();
const preview = ref<Reply>();
const revokeReview = ref(false);
const invitation = ref("");
const endpoint = ref("");
const label = ref("");
const senderCA = ref("");
const senderCertificate = ref("");
const busy = ref(false);
const failing = ref(false);
const needsRefresh = ref(false);
const deadlineElapsed = ref(false);
const expiresAt = (value: Status | undefined) =>
  Date.parse(value?.expires ?? "");
const canExport = (value: Status | undefined) =>
  value?.phase === "listening" && expiresAt(value) > Date.now();
let epoch = 0;
let draftVersion = 0;
// The form remains editable while the local review is being prepared.
// Editing back to the original text still requires a fresh submission.
watch(
  [endpoint, label, senderCA, senderCertificate],
  () => {
    draftVersion++;
    preview.value = undefined;
  },
  { flush: "sync" },
);
const phases = [
  "idle",
  "listening",
  "revoked",
  "expired",
  "unavailable",
] as const;
const phaseText = computed(
  () =>
    copy.value.phases[
      phases.findIndex(
        (p) => p === (deadlineElapsed.value ? "expired" : current.value?.phase),
      )
    ] ?? "",
);

function resetReview() {
  preview.value = undefined;
  revokeReview.value = false;
  invitation.value = "";
}
function forget() {
  ++epoch;
  resetReview();
  senderCA.value = "";
  senderCertificate.value = "";
  endpoint.value = "";
  label.value = "";
  current.value = undefined;
  busy.value = false;
  failing.value = false;
  needsRefresh.value = false;
  deadlineElapsed.value = false;
}
function stillCurrent(stamp: number) {
  const authority = props.authority;
  const target = endpointPath.value;
  return () =>
    props.active &&
    !props.blocked &&
    stamp === epoch &&
    props.authority === authority &&
    endpointPath.value === target;
}
function unavailable(error: unknown) {
  if (error instanceof APIError && error.code === "unauthorized") {
    emit("unauthorized");
  }
  failing.value = true;
}
async function refresh() {
  if (!props.active || props.blocked || busy.value) return;
  const stamp = ++epoch;
  const allowed = stillCurrent(stamp);
  busy.value = true;
  failing.value = false;
  resetReview();
  try {
    const got = await authenticationTransaction(
      () => api<Status>(endpointPath.value),
      allowed,
    );
    if (allowed()) {
      current.value = got;
      needsRefresh.value = false;
    }
  } catch (e) {
    if (allowed()) {
      needsRefresh.value = true;
      unavailable(e);
    }
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
async function command(action: "preview" | "enable" | "export" | "revoke") {
  const old = current.value;
  if (
    !old ||
    !props.active ||
    props.blocked ||
    busy.value ||
    needsRefresh.value ||
    (action === "export" && !canExport(old)) ||
    (action === "enable" && !preview.value?.review) ||
    (action === "revoke" && !revokeReview.value)
  )
    return;
  const stamp = ++epoch;
  const allowed = stillCurrent(stamp);
  const version = draftVersion;
  const submittedEndpoint = endpoint.value.trim();
  const currentRequest = () =>
    allowed() && (action !== "preview" || version === draftVersion);
  const body = {
    action,
    revision: old.revision,
    ...(action === "preview"
      ? {
          endpoint: submittedEndpoint,
          label: label.value.trim(),
          senderCA: senderCA.value.trim(),
          senderCertificate: senderCertificate.value.trim(),
        }
      : {
          confirm: true,
          ...(action === "enable" ? { review: preview.value?.review } : {}),
        }),
  };
  busy.value = true;
  failing.value = false;
  resetReview();
  try {
    const got = await authenticationTransaction(
      () => api<Reply>(endpointPath.value, body),
      currentRequest,
    );
    if (!currentRequest()) return;
    if (action === "preview") {
      if (
        got.status.phase !== "review" ||
        got.status.endpoint !== submittedEndpoint ||
        !got.review ||
        got.status.revision !== old.revision
      )
        throw new Error("unexpected review");
      preview.value = got;
    } else if (action === "export") {
      if (
        !canExport(got.status) ||
        got.status.revision !== old.revision ||
        got.status.expires !== old.expires ||
        !got.enrollment
      )
        throw new Error("expired or changed pairing");
      invitation.value = got.enrollment;
    } else {
      current.value = got.status;
      if (action === "enable") {
        senderCA.value = "";
        senderCertificate.value = "";
      }
    }
  } catch (e) {
    if (
      currentRequest() ||
      (allowed() && e instanceof APIError && e.code === "unauthorized")
    ) {
      if (action !== "preview") needsRefresh.value = true;
      unavailable(e);
    }
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
watch(current, (status, _, onCleanup) => {
  deadlineElapsed.value = false;
  const deadline = expiresAt(status);
  if (status?.phase !== "listening" || !Number.isFinite(deadline)) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  function expire() {
    if (current.value !== status || !props.active || props.blocked) return;
    const remaining = deadline - Date.now();
    if (remaining > 0) {
      timer = setTimeout(expire, Math.min(remaining, 2_147_483_647));
      return;
    }
    deadlineElapsed.value = true;
    invitation.value = "";
  }
  expire();
  onCleanup(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
});
const shown = computed(() => preview.value?.status ?? current.value);
const publicDigest = (value: string | undefined) =>
  !!value && /^[0-9a-f]{64}$/.test(value);
watch(
  () => [
    props.active,
    props.blocked,
    props.refreshKey,
    props.authority,
    props.frontend,
  ],
  () => {
    forget();
    if (props.active && !props.blocked) void refresh();
  },
  { immediate: true },
);
onUnmounted(forget);
</script>

<template>
  <section
    v-if="
      active && (needsRefresh || (current && current.phase !== 'unsupported'))
    "
    :id="dom('tls-managed-receiver')"
    :aria-labelledby="dom('tls-managed-receiver-heading')"
  >
    <h3 :id="dom('tls-managed-receiver-heading')">
      {{ frontend ? siteCopy[0] : copy.title }}
    </h3>
    <p class="muted">{{ frontend ? siteCopy[1] : copy.intro }}</p>
    <p
      v-if="current && !needsRefresh"
      :id="dom('tls-managed-receiver-status')"
      role="status"
    >
      {{ phaseText }}
    </p>
    <dl v-if="shown && !needsRefresh">
      <dt>{{ copy.service }}</dt>
      <dd>
        <bdi>{{ shown.service }}</bdi>
      </dd>
      <template v-if="shown.endpoint">
        <dt>{{ copy.endpoint }}</dt>
        <dd>
          <bdi>{{ shown.endpoint }}</bdi>
        </dd>
        <dt>{{ copy.validity }}</dt>
        <dd>
          <time :datetime="shown.expires">{{ shown.expires }}</time>
        </dd>
      </template>
      <template v-if="publicDigest(shown.senderFingerprint)">
        <dt>{{ copy.fingerprint }}</dt>
        <dd class="technical-wrap">
          <code>{{ shown.senderFingerprint }}</code>
        </dd>
      </template>
      <template v-if="publicDigest(shown.previousLeaf)">
        <dt>{{ preview ? copy.previous : copy.pairedLeaf }}</dt>
        <dd class="technical-wrap">
          <code>{{ shown.previousLeaf }}</code>
        </dd>
      </template>
    </dl>
    <p
      v-if="current?.phase === 'listening' && !deadlineElapsed && !needsRefresh"
      :id="dom('tls-receiver-listening-boundary')"
      class="muted"
    >
      {{ copy.listeningBoundary }}
    </p>
    <p
      v-if="current?.phase === 'expired' || deadlineElapsed"
      :id="dom('tls-receiver-expired-boundary')"
      class="muted"
    >
      {{ copy.expiredBoundary }}
    </p>
    <p v-if="failing" role="alert">{{ copy.error }}</p>
    <template v-if="preview">
      <p :id="dom('tls-receiver-review')">{{ copy.compare }}</p>
      <div class="actions">
        <button
          :id="dom('tls-receiver-approve')"
          type="button"
          :disabled="busy || blocked"
          :aria-describedby="dom('tls-receiver-review')"
          @click="command('enable')"
        >
          {{ copy.enable }}
        </button>
        <button type="button" :disabled="busy" @click="resetReview">
          {{ copy.cancel }}
        </button>
      </div>
    </template>
    <template v-else-if="revokeReview">
      <p :id="dom('tls-receiver-revoke-review')">{{ copy.revokeReview }}</p>
      <div class="actions">
        <button
          :id="dom('tls-receiver-revoke-approve')"
          type="button"
          :disabled="busy || blocked"
          :aria-describedby="dom('tls-receiver-revoke-review')"
          @click="command('revoke')"
        >
          {{ copy.revoke }}
        </button>
        <button type="button" :disabled="busy" @click="resetReview">
          {{ copy.cancel }}
        </button>
      </div>
    </template>
    <form
      v-else-if="
        !needsRefresh &&
        (current?.phase === 'idle' || current?.phase === 'revoked')
      "
      @submit.prevent="command('preview')"
    >
      <label
        >{{ copy.endpoint
        }}<input
          :id="dom('tls-receiver-endpoint')"
          type="url"
          placeholder="https://IPv4:port"
          v-model="endpoint"
          required
          autocomplete="off"
          spellcheck="false"
          maxlength="52"
      /></label>
      <label
        >{{ copy.label
        }}<input
          :id="dom('tls-receiver-label')"
          v-model="label"
          required
          autocomplete="off"
          maxlength="48"
      /></label>
      <label
        >{{ copy.senderCA
        }}<textarea
          :id="dom('tls-receiver-sender-ca')"
          v-model="senderCA"
          required
          autocomplete="off"
          spellcheck="false"
          maxlength="16384"
          rows="3"
        />
      </label>
      <label
        >{{ copy.senderCertificate
        }}<textarea
          :id="dom('tls-receiver-sender-cert')"
          v-model="senderCertificate"
          required
          autocomplete="off"
          spellcheck="false"
          maxlength="16384"
          rows="3"
        />
      </label>
      <button
        :id="dom('tls-receiver-preview')"
        type="submit"
        :disabled="busy || blocked"
      >
        {{ copy.review }}
      </button>
    </form>
    <div v-else-if="current && !needsRefresh" class="actions">
      <button
        v-if="!deadlineElapsed && canExport(current)"
        :id="dom('tls-receiver-export')"
        type="button"
        :disabled="busy || blocked"
        @click="command('export')"
      >
        {{ copy.export }}
      </button>
      <button
        :id="dom('tls-receiver-revoke')"
        type="button"
        :disabled="busy || blocked"
        @click="
          revokeReview = true;
          invitation = '';
        "
      >
        {{ copy.revoke }}
      </button>
    </div>
    <div v-if="invitation">
      <p :id="dom('tls-receiver-invitation-hint')">
        {{ copy.invitationHint }}
      </p>
      <label
        >{{ copy.invitation
        }}<textarea
          :id="dom('tls-receiver-invitation')"
          :value="invitation"
          readonly
          spellcheck="false"
          rows="6"
          :aria-describedby="dom('tls-receiver-invitation-hint')"
        />
      </label>
    </div>
    <button
      :id="dom('tls-receiver-refresh')"
      type="button"
      :disabled="blocked || busy"
      @click="refresh"
    >
      {{ copy.refresh }}
    </button>
  </section>
</template>
