<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import { receiverCopy } from "./managed-tls-receiver-copy";
import type { Locale } from "./preferences";

type Sender = {
  phase: "idle" | "ready" | "review" | "paired" | "unsupported" | "unavailable";
  revision: number;
  service?: string;
  endpoint?: string;
  receiverFingerprint?: string;
  previousLeaf?: string;
  expires?: string;
};
type Reply = {
  status: Sender;
  review?: string;
  publicCA?: string;
  publicCertificate?: string;
};
const props = defineProps<{
  active: boolean;
  blocked: boolean;
  locale: Locale;
}>();
const emit = defineEmits<{ unauthorized: []; paired: [] }>();
const common = computed(() => receiverCopy[props.locale]);
const labels: Record<
  Locale,
  readonly [
    string,
    string,
    string,
    string,
    string,
    string,
    string,
    string,
    string,
  ]
> = {
  "zh-Hans": [
    "连接证书接收端",
    "建立发送端身份",
    "显示发送端公开证书",
    "核对配对资料",
    "确认配对",
    "接收端身份指纹",
    "已配对。续签和授权在下方管理。",
    "接收端 HTTPS 服务",
    "接收端地址",
  ],
  "zh-Hant": [
    "連接憑證接收端",
    "建立傳送端身分",
    "顯示傳送端公開憑證",
    "核對配對資料",
    "確認配對",
    "接收端身分指紋",
    "已配對。續簽和授權在下方管理。",
    "接收端 HTTPS 服務",
    "接收端位址",
  ],
  "lzh-Hant": [
    "連受證之端",
    "立授端之識",
    "示授端公憑證",
    "核配對之據",
    "允配",
    "受端之指紋",
    "已配。續簽與許可於下掌之。",
    "受端之 HTTPS",
    "受端之處",
  ],
  en: [
    "Connect a certificate receiver",
    "Create sending identity",
    "Show public sender certificates",
    "Review pairing details",
    "Confirm pairing",
    "Receiver identity fingerprint",
    "Paired. Manage renewal and permission below.",
    "Receiver HTTPS service",
    "Receiver address",
  ],
  fr: [
    "Connecter un destinataire",
    "Créer l’identité d’expédition",
    "Afficher les certificats publics",
    "Vérifier les données d’association",
    "Confirmer l’association",
    "Empreinte du destinataire",
    "Associé. Gérez le renouvellement et l’autorisation ci-dessous.",
    "Service HTTPS du destinataire",
    "Adresse du destinataire",
  ],
  eo: [
    "Konekti ricevilon de atestiloj",
    "Krei la sendan identecon",
    "Montri la publikajn atestilojn",
    "Kontroli la parigajn detalojn",
    "Konfirmi parigon",
    "Fingrospuro de la ricevanto",
    "Parigita. Administru renovigon kaj rajtigon sube.",
    "HTTPS-servo de la ricevanto",
    "Adreso de la ricevanto",
  ],
};
const copy = computed(() => labels[props.locale]);
const status = ref<Sender>();
const busy = ref(false);
const failed = ref(false);
const review = ref<Reply>();
const invitation = ref("");
const ca = ref("");
const client = ref("");
let epoch = 0;
function clean() {
  ca.value = "";
  client.value = "";
  invitation.value = "";
  review.value = undefined;
}
function deactivate() {
  ++epoch;
  busy.value = false;
  failed.value = false;
  clean();
}
async function perform(action?: "generate" | "export" | "preview" | "pair") {
  if (busy.value || !props.active || (action && props.blocked)) return;
  const old = status.value;
  if (action && !old) return;
  const stamp = ++epoch;
  busy.value = true;
  failed.value = false;
  const payload = action
    ? {
        action,
        revision: old?.revision,
        ...(action === "preview"
          ? { invitation: invitation.value.trim() }
          : { confirm: true }),
        ...(action === "pair" ? { review: review.value?.review } : {}),
      }
    : undefined;
  try {
    if (action) {
      const v = await authenticationTransaction(
        () => api<Reply>("http/tls/managed-sender", payload),
        () => props.active && stamp === epoch,
      );
      if (!props.active || stamp !== epoch) return;
      clean();
      if (action === "preview") {
        if (
          v.status.phase !== "review" ||
          v.status.revision !== old?.revision ||
          !v.review
        )
          throw new Error("unexpected sender review");
        review.value = v;
      } else {
        status.value = v.status;
        ca.value = v.publicCA ?? "";
        client.value = v.publicCertificate ?? "";
        if (action === "pair") emit("paired");
      }
    } else {
      const v = await authenticationTransaction(
        () => api<Sender>("http/tls/managed-sender"),
        () => props.active && stamp === epoch,
      );
      if (props.active && stamp === epoch) {
        clean();
        status.value = v;
      }
    }
  } catch (e) {
    if (props.active && stamp === epoch) {
      clean();
      failed.value = true;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
watch(
  () => props.active,
  (active) => (active ? void perform() : deactivate()),
  { immediate: true },
);
onUnmounted(deactivate);
</script>
<template>
  <section
    v-if="active && status && status.phase !== 'unsupported'"
    id="tls-managed-sender"
    aria-labelledby="tls-managed-sender-heading"
  >
    <h3 id="tls-managed-sender-heading">{{ copy[0] }}</h3>
    <p v-if="failed || status.phase === 'unavailable'" role="alert">
      {{ common.error }}
    </p>
    <button
      v-if="status.phase === 'idle'"
      id="tls-sender-generate"
      type="button"
      :disabled="blocked || busy"
      @click="perform('generate')"
    >
      {{ copy[1] }}
    </button>
    <template v-if="status.phase === 'ready'">
      <button
        id="tls-sender-export"
        type="button"
        :disabled="blocked || busy"
        @click="perform('export')"
      >
        {{ copy[2] }}
      </button>
      <div v-if="ca && client">
        <label
          >{{ common.senderCA
          }}<textarea id="tls-sender-ca" :value="ca" readonly rows="3" />
        </label>
        <label
          >{{ common.senderCertificate
          }}<textarea id="tls-sender-cert" :value="client" readonly rows="3" />
        </label>
      </div>
      <template v-if="review">
        <dl id="tls-sender-review">
          <dt>{{ copy[7] }}</dt>
          <dd>
            <bdi>{{ review.status.service }}</bdi>
          </dd>
          <dt>{{ copy[8] }}</dt>
          <dd>
            <bdi>{{ review.status.endpoint }}</bdi>
          </dd>
          <dt>{{ copy[5] }}</dt>
          <dd class="technical-wrap">
            <code>{{ review.status.receiverFingerprint }}</code>
          </dd>
          <dt>{{ common.previous }}</dt>
          <dd class="technical-wrap">
            <code>{{ review.status.previousLeaf }}</code>
          </dd>
          <dt>{{ common.validity }}</dt>
          <dd>{{ review.status.expires }}</dd>
        </dl>
        <button
          id="tls-sender-pair"
          type="button"
          :disabled="blocked || busy"
          aria-describedby="tls-sender-review"
          @click="perform('pair')"
        >
          {{ copy[4] }}
        </button>
        <button type="button" :disabled="busy" @click="clean">
          {{ common.cancel }}
        </button>
      </template>
      <form v-else @submit.prevent="perform('preview')">
        <label
          >{{ common.invitation
          }}<textarea
            id="tls-sender-invitation"
            v-model="invitation"
            required
            autocomplete="off"
            spellcheck="false"
            maxlength="16384"
            rows="4"
          />
        </label>
        <button
          id="tls-sender-preview"
          type="submit"
          :disabled="blocked || busy"
        >
          {{ copy[3] }}
        </button>
      </form>
    </template>
    <p v-if="status.phase === 'paired'" id="tls-sender-paired" role="status">
      {{ copy[6] }}
    </p>
    <button type="button" :disabled="busy" @click="perform()">
      {{ common.refresh }}
    </button>
  </section>
</template>
