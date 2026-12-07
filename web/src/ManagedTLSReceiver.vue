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
}>();
const emit = defineEmits<{ unauthorized: [] }>();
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
let epoch = 0;
const phases = [
  "idle",
  "listening",
  "revoked",
  "expired",
  "unavailable",
] as const;
const phaseText = computed(
  () =>
    copy.value.phases[phases.findIndex((p) => p === current.value?.phase)] ??
    "",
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
  busy.value = false;
  failing.value = false;
}
function unavailable(error: unknown) {
  if (error instanceof APIError && error.code === "unauthorized") {
    emit("unauthorized");
  }
  failing.value = true;
}
async function refresh() {
  if (!props.active || busy.value) return;
  const stamp = ++epoch;
  busy.value = true;
  failing.value = false;
  resetReview();
  try {
    const got = await authenticationTransaction(
      () => api<Status>("http/tls/managed-receiver"),
      () => props.active && stamp === epoch,
    );
    if (stamp === epoch && props.active) current.value = got;
  } catch (e) {
    if (stamp === epoch && props.active) unavailable(e);
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
async function command(action: "preview" | "enable" | "export" | "revoke") {
  const old = current.value;
  if (!old || !props.active || props.blocked || busy.value) return;
  const stamp = ++epoch;
  const body = {
    action,
    revision: old.revision,
    ...(action === "preview"
      ? {
          endpoint: endpoint.value.trim(),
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
      () => api<Reply>("http/tls/managed-receiver", body),
      () => props.active && stamp === epoch,
    );
    if (stamp !== epoch || !props.active) return;
    if (action === "preview") {
      if (
        got.status.phase !== "review" ||
        !got.review ||
        got.status.revision !== old.revision
      )
        throw new Error("unexpected review");
      preview.value = got;
    } else {
      current.value = got.status;
      invitation.value = got.enrollment ?? "";
      if (action === "enable") {
        senderCA.value = "";
        senderCertificate.value = "";
      }
    }
  } catch (e) {
    if (stamp === epoch && props.active) unavailable(e);
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
const shown = computed(() => preview.value?.status ?? current.value);
watch(
  () => props.active,
  (active) => (active ? void refresh() : forget()),
  { immediate: true },
);
onUnmounted(forget);
</script>

<template>
  <section
    v-if="active && current && current.phase !== 'unsupported'"
    id="tls-managed-receiver"
    aria-labelledby="tls-managed-receiver-heading"
  >
    <h3 id="tls-managed-receiver-heading">{{ copy.title }}</h3>
    <p class="muted">{{ copy.intro }}</p>
    <p id="tls-managed-receiver-status" role="status">{{ phaseText }}</p>
    <dl v-if="shown">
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
      <template v-if="preview">
        <dt>{{ copy.fingerprint }}</dt>
        <dd class="technical-wrap">
          <code>{{ shown.senderFingerprint }}</code>
        </dd>
        <dt>{{ copy.previous }}</dt>
        <dd class="technical-wrap">
          <code>{{ shown.previousLeaf }}</code>
        </dd>
      </template>
    </dl>
    <p v-if="failing" role="alert">{{ copy.error }}</p>
    <template v-if="preview">
      <p id="tls-receiver-review">{{ copy.compare }}</p>
      <div class="actions">
        <button
          id="tls-receiver-approve"
          type="button"
          :disabled="busy || blocked"
          aria-describedby="tls-receiver-review"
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
      <p id="tls-receiver-revoke-review">{{ copy.revokeReview }}</p>
      <div class="actions">
        <button
          id="tls-receiver-revoke-approve"
          type="button"
          :disabled="busy || blocked"
          aria-describedby="tls-receiver-revoke-review"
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
      v-else-if="current.phase === 'idle' || current.phase === 'revoked'"
      @submit.prevent="command('preview')"
    >
      <label
        >{{ copy.endpoint
        }}<input
          id="tls-receiver-endpoint"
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
          id="tls-receiver-label"
          v-model="label"
          required
          autocomplete="off"
          maxlength="48"
      /></label>
      <label
        >{{ copy.senderCA
        }}<textarea
          id="tls-receiver-sender-ca"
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
          id="tls-receiver-sender-cert"
          v-model="senderCertificate"
          required
          autocomplete="off"
          spellcheck="false"
          maxlength="16384"
          rows="3"
        />
      </label>
      <button
        id="tls-receiver-preview"
        type="submit"
        :disabled="busy || blocked"
      >
        {{ copy.review }}
      </button>
    </form>
    <div v-else class="actions">
      <button
        v-if="current.phase === 'listening'"
        id="tls-receiver-export"
        type="button"
        :disabled="busy || blocked"
        @click="command('export')"
      >
        {{ copy.export }}
      </button>
      <button
        id="tls-receiver-revoke"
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
      <p id="tls-receiver-invitation-hint">{{ copy.invitationHint }}</p>
      <label
        >{{ copy.invitation
        }}<textarea
          id="tls-receiver-invitation"
          :value="invitation"
          readonly
          spellcheck="false"
          rows="6"
          aria-describedby="tls-receiver-invitation-hint"
        />
      </label>
    </div>
    <button
      id="tls-receiver-refresh"
      type="button"
      :disabled="busy"
      @click="refresh"
    >
      {{ copy.refresh }}
    </button>
  </section>
</template>
