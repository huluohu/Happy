<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import { messages } from "./locales";
import { receiverCopy } from "./managed-tls-receiver-copy";
import type { Locale } from "./preferences";

type Sender = {
  phase:
    | "idle"
    | "ready"
    | "review"
    | "paired"
    | "replace"
    | "replace-ready"
    | "unsupported"
    | "unavailable";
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
  decisionRevision?: number;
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
const replacementLabels: Record<
  Locale,
  readonly [string, string, string, string]
> = {
  "zh-Hans": [
    "如要更换接收端或更新同步授权，请先在下方撤销旧同步，再暂停这组续签。",
    "可在接收端重新授权当前身份，也可先生成新身份。请以两端正在使用的同一张证书重新配对。",
    "生成新发送端身份",
    "确认更换配对",
  ],
  "zh-Hant": [
    "若要更換接收端或更新同步授權，請先在下方撤銷舊同步，再暫停這組續簽。",
    "可在接收端重新授權目前身分，也可先產生新身分。請以兩端正在使用的同一張憑證重新配對。",
    "產生新傳送端身分",
    "確認更換配對",
  ],
  "lzh-Hant": [
    "欲易受端或更新其許，先於下撤舊許，次止此續簽。",
    "可於受端重許今識，亦可先立新識。兩端現用之憑證須同，乃可更配。",
    "立授端之新識",
    "允更配",
  ],
  en: [
    "To change receivers or renew permission, first revoke the old sync below, then pause this renewal plan.",
    "Authorize the existing identity on the receiver or create a new one first. Both sides must be serving the same current certificate.",
    "Create a new sending identity",
    "Confirm replacement",
  ],
  fr: [
    "Pour changer de destinataire ou renouveler l’autorisation, révoquez la synchronisation ci-dessous, puis suspendez le renouvellement.",
    "Autorisez à nouveau l’identité actuelle ou créez-en une nouvelle. Les deux côtés doivent présenter le même certificat en cours.",
    "Créer une nouvelle identité d’expédition",
    "Confirmer le remplacement",
  ],
  eo: [
    "Por ŝanĝi ricevilon aŭ renovigi rajtigon, revoku la malnovan sinkronigon sube kaj paŭzu la renovigan planon.",
    "Rajtigu la nunan identecon denove aŭ kreu novan. Ambaŭ flankoj devas servi la saman nunan atestilon.",
    "Krei novan sendan identecon",
    "Konfirmi anstataŭigon",
  ],
};
const replacementCopy = computed(() => replacementLabels[props.locale]);
const copy = computed(() => labels[props.locale]);
const status = ref<Sender>();
const busy = ref(false);
const failed = ref(false);
const denied = ref(false);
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
  denied.value = false;
  status.value = undefined;
  clean();
}
type SenderAction = "generate" | "rotate" | "export" | "preview" | "pair";
// A new read may legitimately give the same revision. An old control
// must never take on that reading or consume a replacement review.
function control(action?: SenderAction) {
  const stamp = epoch;
  const shown = status.value;
  const plan = review.value;
  return (event: Event) => {
    event.preventDefault();
    if (
      stamp === epoch &&
      shown === status.value &&
      plan === review.value &&
      !denied.value
    )
      return perform(action);
  };
}
async function perform(action?: SenderAction) {
  if (busy.value || !props.active || props.blocked) return;
  const old = status.value;
  if ((action && !old) || (action === "pair" && !review.value?.review)) return;
  const stamp = ++epoch;
  const decision = props.decisionRevision;
  const current = () =>
    props.active &&
    !props.blocked &&
    stamp === epoch &&
    props.decisionRevision === decision;
  busy.value = true;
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
        current,
      );
      if (!current()) return;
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
        current,
      );
      if (current()) {
        clean();
        status.value = v;
        failed.value = false;
      }
    }
  } catch (e) {
    if (current()) {
      clean();
      status.value = undefined;
      denied.value =
        e instanceof APIError &&
        (e.code === "unauthorized" || e.code === "forbidden");
      failed.value = !denied.value;
      if (e instanceof APIError && e.code === "unauthorized")
        emit("unauthorized");
    }
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
watch(
  () => [props.active, props.blocked, props.decisionRevision],
  () => {
    deactivate();
    if (props.active && !props.blocked) void perform();
  },
  { immediate: true, flush: "sync" },
);
onUnmounted(deactivate);
</script>
<template>
  <section
    v-if="
      active &&
      !blocked &&
      (failed || denied || (status && status.phase !== 'unsupported'))
    "
    id="tls-managed-sender"
    aria-labelledby="tls-managed-sender-heading"
  >
    <h3 id="tls-managed-sender-heading">{{ copy[0] }}</h3>
    <p v-if="denied" role="alert">{{ messages[locale].forbidden }}</p>
    <p v-else-if="failed || status?.phase === 'unavailable'" role="alert">
      {{ common.error }}
    </p>
    <button
      v-if="status?.phase === 'idle'"
      id="tls-sender-generate"
      type="button"
      :disabled="blocked || busy"
      :onClick="control('generate')"
    >
      {{ copy[1] }}
    </button>
    <p v-if="status?.phase === 'paired'">{{ replacementCopy[0] }}</p>
    <p v-if="status?.phase === 'replace' || status?.phase === 'replace-ready'">
      {{ replacementCopy[1] }}
    </p>
    <template
      v-if="
        status?.phase === 'ready' ||
        status?.phase === 'replace' ||
        status?.phase === 'replace-ready'
      "
    >
      <button
        v-if="status?.phase === 'replace'"
        id="tls-sender-rotate"
        type="button"
        :disabled="blocked || busy"
        :onClick="control('rotate')"
      >
        {{ replacementCopy[2] }}
      </button>
      <button
        id="tls-sender-export"
        type="button"
        :disabled="blocked || busy"
        :onClick="control('export')"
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
          :onClick="control('pair')"
        >
          {{ status?.phase === "ready" ? copy[4] : replacementCopy[3] }}
        </button>
        <button type="button" :disabled="busy" @click="clean">
          {{ common.cancel }}
        </button>
      </template>
      <form v-else :onSubmit="control('preview')">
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
    <p v-if="status?.phase === 'paired'" id="tls-sender-paired" role="status">
      {{ copy[6] }}
    </p>
    <button
      v-if="!denied"
      id="tls-sender-refresh"
      type="button"
      :disabled="blocked || busy"
      :onClick="control()"
    >
      {{ messages[locale].refresh }}
    </button>
  </section>
</template>
