<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { Locale } from "./preferences";
import { messages } from "./locales";
import { renewalGrantCopy } from "./frontend-renewal-grant-copy";

const props = defineProps<{
  active: boolean;
  authority: string;
  blocked: boolean;
  locale: Locale;
}>();
const emit = defineEmits<{ configured: []; unauthorized: [] }>();
const path = "http/tls/compose-pair-setup";
type Review = {
  token: string;
  listen: string;
  hosts: string[];
  leafSHA256: string;
  directory: string;
  caAddress: string;
  dnsAddress: string;
  transportRootSHA256: string;
  issuerRootSHA256: string;
  expires: string;
  grantExpires?: string;
  maxRenewals?: number;
};
type Setup = {
  phase: "ready" | "configured" | "unavailable" | "unknown";
  review?: Review;
};
const copy = {
  "zh-Hans": [
    "配置双站私有 CA 续签",
    "仅用于已批准的测试站点与自有 CA、DNS。保存配置不会启动续签。",
    "现有 HTTPS 监听地址",
    "主域名",
    "子域名",
    "签发服务的独立网段",
    "现有账户 URL",
    "私有签发配置文件（JSON）",
    "核对续签范围",
    "确认保存",
    "取消",
    "未能确认本次操作，请刷新后核对。",
    "上次保存的结果待核对。",
  ],
  "zh-Hant": [
    "設定雙站私有 CA 續簽",
    "僅用於已核准的測試站點與自有 CA、DNS。儲存設定不會啟動續簽。",
    "現有 HTTPS 監聽位址",
    "主網域",
    "子網域",
    "簽發服務的獨立網段",
    "現有帳戶 URL",
    "私有簽發設定檔（JSON）",
    "查核續簽範圍",
    "確認儲存",
    "取消",
    "未能確認本次操作，請重新整理後查核。",
    "上次儲存結果尚待查核。",
  ],
  "lzh-Hant": [
    "設雙站私有 CA 續簽",
    "限已准試站及己有 CA、DNS。儲其設，不即續簽。",
    "原 HTTPS 監聽址",
    "主域",
    "子域",
    "簽發服務專用網段",
    "原帳戶 URL",
    "私有簽發設定檔（JSON）",
    "覆核續簽之域",
    "確認儲存",
    "罷",
    "此事未可確證，請重載而覆核。",
    "前儲之果，尚待覆核。",
  ],
  en: [
    "Set up private CA renewal for two sites",
    "For approved test sites and a CA and DNS server you own. Saving does not turn on renewal.",
    "Existing HTTPS listener",
    "Apex domain",
    "Subdomain",
    "Dedicated issuer subnet",
    "Existing account URL",
    "Private issuer profile (JSON)",
    "Review renewal scope",
    "Confirm and save",
    "Cancel",
    "Could not confirm this operation. Refresh to check.",
    "The last save is unconfirmed.",
  ],
  fr: [
    "Configurer le renouvellement de deux sites par une AC privée",
    "Réservé aux sites de test approuvés et à vos propres serveurs AC et DNS. Enregistrer n’active pas le renouvellement.",
    "Adresse d’écoute HTTPS existante",
    "Domaine racine",
    "Sous-domaine",
    "Sous-réseau dédié à l’émetteur",
    "URL du compte existant",
    "Profil privé de l’émetteur (JSON)",
    "Vérifier le périmètre",
    "Confirmer et enregistrer",
    "Annuler",
    "Opération non confirmée. Actualisez pour vérifier.",
    "Dernier enregistrement non confirmé.",
  ],
  eo: [
    "Agordi renovigon de du retejoj per privata CA",
    "Por aprobitaj testretejoj kaj viaj propraj CA- kaj DNS-serviloj. Konservado ne ŝaltas renovigon.",
    "Ekzistanta HTTPS-aŭskultilo",
    "Ĉefa domajno",
    "Subdomajno",
    "Dediĉita subreto de la eldonanto",
    "URL de ekzistanta konto",
    "Privata profilo de eldonanto (JSON)",
    "Kontroli la renovigan amplekson",
    "Konfirmi kaj konservi",
    "Nuligi",
    "Ago ne konfirmita. Reŝargu por kontroli.",
    "La lasta konservado ne estas konfirmita.",
  ],
} satisfies Record<Locale, string[]>;
const t = computed(() => copy[props.locale]);
const receiveLabels = {
  "zh-Hans": [
    "只接收另一台 Happy 的证书更新",
    "当前站点的私钥文件（PEM）",
    "仅替换这两个已批准站点的证书，不修改管理页面的 HTTPS。接收端不需要 CA 账户或 DNS 密钥。",
  ],
  "zh-Hant": [
    "僅接收另一台 Happy 的憑證更新",
    "現有站點的私鑰檔案（PEM）",
    "僅更新兩個已核准站點的憑證，不修改管理頁面的 HTTPS。接收端無需 CA 帳戶或 DNS 金鑰。",
  ],
  "lzh-Hant": [
    "但受他 Happy 之憑證更新",
    "舊站私鑰檔（PEM）",
    "惟易所准二站之憑證，不易管理頁之 HTTPS。不需 CA 帳戶及 DNS 鑰。",
  ],
  en: [
    "Only receive updates from another Happy",
    "Current site private key file (PEM)",
    "Updates only the two approved sites, not management HTTPS. No CA account or DNS credentials are needed.",
  ],
  fr: [
    "Recevoir seulement les mises à jour d’un autre Happy",
    "Clé privée actuelle du site (PEM)",
    "Seuls les deux sites approuvés sont mis à jour. Aucun compte AC ni secret DNS n’est requis.",
  ],
  eo: [
    "Nur ricevi ĝisdatigojn de alia Happy",
    "Nuna privata ŝlosilo de la retejo (PEM)",
    "Ĝisdatigas nur la du aprobitajn retejojn, ne la administran HTTPS. Ne necesas CA-konto aŭ DNS-sekreto.",
  ],
} satisfies Record<Locale, string[]>;
const notSubmittedCopy = {
  "zh-Hans": "未提交保存。请重新核对续签范围。",
  "zh-Hant": "未提交儲存。請重新查核續簽範圍。",
  "lzh-Hant": "未呈儲存。請復核所續之域。",
  en: "Save not submitted. Review the renewal scope again.",
  fr: "Enregistrement non envoyé. Revérifiez le périmètre du renouvellement.",
  eo: "Konservo ne sendita. Rekontrolu la amplekson de la renovigo.",
} satisfies Record<Locale, string>;
const unknownSetupCopy = {
  "zh-Hans":
    "暂时无法核对续签配置。请先刷新；若仍未确认，检查 Happy 的应用数据卷是否可读写。不要重新上传签发配置。",
  "zh-Hant":
    "暫時無法查核續簽設定。請先重新整理；若仍未確認，檢查 Happy 的應用程式資料卷是否可讀寫。不要重新上傳簽發設定。",
  "lzh-Hant":
    "續簽之設未可核。請先重讀；若未明，察 Happy 應用資料卷能否讀寫，勿重呈簽發之設。",
  en: "Setup status could not be verified. Refresh first. If it stays unknown, check that Happy can read and write its application data volume. Do not re-upload the issuer profile.",
  fr: "Impossible de vérifier l’état de la configuration. Actualisez d’abord. Si l’état reste inconnu, vérifiez que Happy peut lire et écrire dans son volume de données d’application. Ne renvoyez pas le profil de l’émetteur.",
  eo: "Ne eblis kontroli la agordan staton. Unue refreŝigu. Se la stato restas nekonata, kontrolu ĉu Happy povas legi kaj skribi en sia aplika datumvolumo. Ne denove alŝutu la profilon de la eldonanto.",
} satisfies Record<Locale, string>;
const saveUnconfirmed = ref(false);
const notSubmitted = ref(false);
const receiverMode = ref(false);
const receivedCopy = computed(() => receiveLabels[props.locale]);
const setup = ref<Setup>();
// Both server previews last three minutes. Bound the local review from
// dispatch, including transit and any later wait for the authentication
// lock. Browser and server clocks need not agree; only the server decides
// whether the submitted token and its bound scope are still valid.
type ReviewWindow = { wall: number; mono: number };
const review = ref<Review & ReviewWindow>();
function remaining(shown: Review & ReviewWindow) {
  const wall = Date.now() - shown.wall;
  const mono = performance.now() - shown.mono;
  if (wall < 0 || mono < 0 || !Number.isFinite(Date.parse(shown.expires)))
    return 0;
  return 180_000 - Math.max(wall, mono);
}
watch(review, (shown, _, cleanup) => {
  if (!shown) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const check = () => {
    if (review.value !== shown) return;
    const delay = remaining(shown);
    if (delay > 0) {
      timer = setTimeout(check, Math.ceil(delay));
      return;
    }
    review.value = undefined;
    notSubmitted.value = true;
  };
  check();
  cleanup(() => clearTimeout(timer));
});
const busy = ref(false);
const problem = ref(false);
const listen = ref("");
const apex = ref("");
const child = ref("");
const subnet = ref("");
const account = ref("");
const renewalDays = ref<number | string>("");
const grantCopy = computed(() => renewalGrantCopy[props.locale]);
const file = ref<HTMLInputElement>();
let epoch = 0;
let pending:
  | { install: boolean; sent: boolean; interrupted: boolean }
  | undefined;
function forget() {
  ++epoch;
  pending = undefined;
  problem.value = false;
  notSubmitted.value = saveUnconfirmed.value = false;
  busy.value = false;
  setup.value = undefined;
  clearDraft();
}
function clearDraft() {
  receiverMode.value = false;
  listen.value = apex.value = child.value = subnet.value = "";
  review.value = undefined;
  account.value = "";
  renewalDays.value = "";
  if (file.value) file.value.value = "";
}
function unresolvedSave() {
  saveUnconfirmed.value = true;
  clearDraft();
  setup.value = { phase: "unknown" };
}
// An old control must not consume a later review, even after re-entering
// the same page and obtaining a new challenge.
function reviewedAction(action: "install" | "cancel") {
  const shown = review.value;
  return () => {
    if (shown && shown === review.value) return run(action);
  };
}
async function run(action?: "preview" | "install" | "cancel") {
  if (
    !props.active ||
    !props.authority ||
    busy.value ||
    (action && props.blocked)
  )
    return;
  if (action && setup.value?.phase !== "ready") return;
  const checkingUnknown = !action && setup.value?.phase === "unknown";
  const stamp = ++epoch;
  busy.value = true;
  if (setup.value) problem.value = false;
  const authority = props.authority;
  const request = {
    install: action === "install",
    sent: false,
    interrupted: false,
  };
  if (action) {
    pending = request;
    notSubmitted.value = false;
  }
  const attached = () =>
    stamp === epoch && props.active && authority === props.authority;
  const current = () =>
    attached() && (!action || (!request.interrupted && !props.blocked));
  const shown =
    action === "install" || action === "cancel" ? review.value : undefined;
  try {
    let body: Record<string, unknown> | undefined;
    const started: ReviewWindow = { wall: 0, mono: 0 };
    if (action === "preview") {
      const source = file.value?.files?.[0];
      if (!source || !source.size || source.size > 48 * 1024)
        throw new Error("profile");
      body = {
        action: receiverMode.value ? "preview-receiver" : action,
        listen: listen.value.trim(),
        apex: apex.value.trim(),
        child: child.value.trim(),
        ...(receiverMode.value
          ? { receiverKeyPEM: await source.text() }
          : {
              issuerSubnet: subnet.value.trim(),
              accountURL: account.value.trim(),
              profileJSON: await source.text(),
              ...(renewalDays.value && Number(renewalDays.value)
                ? { renewalDays: Number(renewalDays.value) }
                : {}),
            }),
      };
      if (!current()) return;
      if (file.value) file.value.value = "";
    } else if (action) {
      if (!shown?.token) return;
      body = {
        action,
        token: shown.token,
        ...(action === "install" ? { confirm: true } : {}),
      };
      review.value = undefined;
    }
    const dispatchable = () => current() && (!shown || remaining(shown) > 0);
    const value = await authenticationTransaction(() => {
      if (!dispatchable()) throw new Error("review_not_current");
      if (action === "preview") {
        started.wall = Date.now();
        started.mono = performance.now();
      }
      request.sent = true;
      return api<Setup>(path, body);
    }, dispatchable);
    if (!current()) return;
    if (!request.sent) {
      if (request.install) notSubmitted.value = true;
      return;
    }
    // A disabled or unreachable provider cannot establish what happened to
    // an earlier save. Only a current setup status can reopen the editor.
    if (
      checkingUnknown &&
      (Object.keys(value).length !== 1 ||
        !["ready", "configured", "unknown"].includes(value.phase))
    )
      throw Error("setup_unconfirmed");
    if (request.install && value.phase !== "configured")
      throw Error("setup_unconfirmed");
    problem.value = false;
    setup.value = { phase: value.phase };
    if (value.phase === "ready" || value.phase === "configured")
      saveUnconfirmed.value = false;
    review.value =
      action === "preview" && value.review
        ? { ...value.review, ...started }
        : undefined;
    if (
      value.phase === "configured" &&
      (action === "install" || checkingUnknown)
    ) {
      account.value = "";
      emit("configured");
    }
  } catch (e) {
    if (!current()) return;
    if (e instanceof APIError && e.code === "unauthorized") {
      emit("unauthorized");
      return;
    }
    if (action === "cancel" && !request.sent && shown && remaining(shown) <= 0)
      return;
    if (request.install) {
      if (request.sent) unresolvedSave();
      else {
        notSubmitted.value = true;
        return;
      }
    }
    problem.value = true;
  } finally {
    if (attached()) {
      busy.value = false;
      pending = undefined;
    }
  }
}
watch(
  [() => props.active, () => props.authority],
  ([active, authority], [, previous]) => {
    // Only retain the need for a manual status check in this same session.
    // Drop the preview, profile inputs and any late completion on every exit.
    const unresolved =
      authority &&
      authority === previous &&
      (saveUnconfirmed.value || (pending?.install && pending.sent));
    forget();
    if (unresolved) unresolvedSave();
    else if (active && authority) void run();
  },
  { immediate: true, flush: "sync" },
);
watch(
  () => props.blocked,
  (held) => {
    if (!held) return;
    review.value = undefined;
    if (file.value) file.value.value = "";
    if (!pending) return; // Read-only status requests remain valid during a hold.
    pending.interrupted = true;
    if (pending.install) {
      if (pending.sent) unresolvedSave();
      else notSubmitted.value = true;
    }
  },
  { flush: "sync" },
);
onUnmounted(forget);
</script>

<template>
  <section
    v-if="
      active &&
      ((!setup && problem) ||
        setup?.phase === 'ready' ||
        setup?.phase === 'unknown')
    "
    aria-labelledby="compose-pair-heading"
  >
    <h3 id="compose-pair-heading">{{ t[0] }}</h3>
    <template v-if="!setup || setup.phase === 'unknown'">
      <p v-if="setup" role="status">
        {{ saveUnconfirmed ? t[12] : unknownSetupCopy[locale] }}
      </p>
      <button
        id="compose-renewal-status-refresh"
        type="button"
        :disabled="busy || !active"
        @click="run()"
      >
        {{ messages[locale].refresh }}
      </button>
    </template>
    <template v-else>
      <p v-if="notSubmitted" role="status">{{ notSubmittedCopy[locale] }}</p>
      <p>{{ receiverMode ? receivedCopy[2] : t[1] }}</p>
      <form v-if="!review" @submit.prevent="run('preview')">
        <fieldset :disabled="blocked || busy">
          <label>
            <input
              v-model="receiverMode"
              type="checkbox"
              @change="file && (file.value = '')"
            />
            {{ receivedCopy[0] }}
          </label>
          <label
            >{{ t[2] }}
            <input v-model="listen" required maxlength="48" autocomplete="off"
          /></label>
          <label
            >{{ t[3] }}
            <input v-model="apex" required maxlength="237" autocomplete="off"
          /></label>
          <label
            >{{ t[4] }}
            <input v-model="child" required maxlength="237" autocomplete="off"
          /></label>
          <label v-if="!receiverMode"
            >{{ t[5] }}
            <input v-model="subnet" required maxlength="18" autocomplete="off"
          /></label>
          <label v-if="!receiverMode"
            >{{ t[6] }}
            <input
              v-model="account"
              required
              maxlength="2048"
              autocomplete="off"
          /></label>
          <label
            >{{ receiverMode ? receivedCopy[1] : t[7] }}
            <input
              ref="file"
              type="file"
              :accept="receiverMode ? '.pem,.key' : '.json,application/json'"
              required
          /></label>
          <label v-if="!receiverMode" for="compose-renewal-days">
            {{ grantCopy[0] }}
            <input
              id="compose-renewal-days"
              v-model.number="renewalDays"
              type="number"
              min="0"
              max="730"
              step="1"
              aria-describedby="compose-renewal-duration-hint"
            />
          </label>
          <small v-if="!receiverMode" id="compose-renewal-duration-hint">{{
            grantCopy[1]
          }}</small>
          <button type="submit">{{ t[8] }}</button>
        </fieldset>
      </form>
      <div v-else>
        <p>{{ review.hosts.join(", ") }} · {{ review.listen }}</p>
        <p>
          TLS SHA-256: <code>{{ review.leafSHA256 }}</code>
        </p>
        <p v-if="!review.directory">{{ receivedCopy[2] }}</p>
        <p v-if="review.directory">
          ACME: <code>{{ review.directory }}</code> ·
          <code>{{ review.caAddress }}</code>
        </p>
        <p v-if="review.directory">
          DNS: <code>{{ review.dnsAddress }}</code>
        </p>
        <p v-if="review.directory">
          CA SHA-256: <code>{{ review.transportRootSHA256 }}</code> /
          <code>{{ review.issuerRootSHA256 }}</code>
        </p>
        <p id="compose-renewal-grant-review" v-if="review.maxRenewals">
          {{ grantCopy[2] }}: <bdi>{{ review.maxRenewals }}</bdi>
          <template v-if="review.grantExpires">
            · {{ grantCopy[3] }}:
            <time :datetime="review.grantExpires">{{
              new Date(review.grantExpires).toLocaleString()
            }}</time>
          </template>
        </p>
        <button
          :disabled="blocked || busy"
          :onClick="reviewedAction('install')"
        >
          {{ t[9] }}
        </button>
        <button :disabled="blocked || busy" :onClick="reviewedAction('cancel')">
          {{ t[10] }}
        </button>
      </div>
    </template>
    <p v-if="problem" role="alert">{{ t[11] }}</p>
  </section>
</template>
