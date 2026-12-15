<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { FrontendTLSItem } from "./frontend-tls-model";
import type { Locale } from "./preferences";

const props = defineProps<{
  item: FrontendTLSItem;
  version: number;
  active: boolean;
  blocked: boolean;
  locale: Locale;
}>();
const emit = defineEmits<{ changed: []; unauthorized: [] }>();
type Review = {
  token: string;
  listen: string;
  leaf: string;
  hosts: string[];
  remove: boolean;
  expires: string;
};
const labels = {
  "zh-Hans": [
    "手动证书持久化",
    "已保存，容器重建后继续用于此监听。",
    "当前证书仅在本次运行中使用。",
    "核对持久保存",
    "核对停止保存",
    "私钥文件",
    "确认保存",
    "停止保存",
    "取消",
    "应用数据备份可能含有私钥，请加密保管。",
    "停止保存后当前连接不受影响；重启前请准备私钥。",
    "私钥与当前证书不匹配，或格式不支持。",
    "操作未确认，请刷新后核对。",
  ],
  "zh-Hant": [
    "手動憑證持久化",
    "已儲存，容器重建後仍用於此監聽。",
    "目前憑證僅在本次執行中使用。",
    "查核持久儲存",
    "查核停止儲存",
    "私鑰檔案",
    "確認儲存",
    "停止儲存",
    "取消",
    "應用程式資料備份可能包含私鑰，請加密保管。",
    "停止儲存後不影響目前連線；重新啟動前請備妥私鑰。",
    "私鑰與目前憑證不符，或格式不受支援。",
    "操作未確認，請重新整理查核。",
  ],
  "lzh-Hant": [
    "手置憑證久存",
    "已存；容器重建，仍守此埠。",
    "此憑證惟本運用之。",
    "覆核久存",
    "覆核止存",
    "私鑰之檔",
    "確認存之",
    "止存",
    "罷",
    "備份或藏私鑰，宜加密而保之。",
    "止存不斷今用；重啟前備其鑰。",
    "私鑰不合此憑證，或其式不允。",
    "未可確證，請重載而核。",
  ],
  en: [
    "Keep the manual certificate",
    "Saved for this listener across container recreation.",
    "This certificate is only available for the current run.",
    "Review saving",
    "Review stopping persistence",
    "Private key file",
    "Save private key",
    "Stop saving",
    "Cancel",
    "Application backups may contain private keys. Keep them encrypted.",
    "Current connections are not affected. Have the key ready before restarting.",
    "The key does not match the current certificate or uses an unsupported format.",
    "Could not confirm the change. Refresh to check.",
  ],
  fr: [
    "Conserver le certificat manuel",
    "Conservé pour cette écoute après recréation du conteneur.",
    "Ce certificat n'est disponible que pendant l'exécution actuelle.",
    "Vérifier la conservation",
    "Vérifier l'arrêt de la conservation",
    "Fichier de clé privée",
    "Enregistrer la clé",
    "Arrêter la conservation",
    "Annuler",
    "Les sauvegardes peuvent contenir des clés privées. Gardez-les chiffrées.",
    "Les connexions actuelles restent actives. Préparez la clé avant un redémarrage.",
    "La clé ne correspond pas au certificat ou son format n'est pas pris en charge.",
    "Modification non confirmée. Actualisez pour vérifier.",
  ],
  eo: [
    "Konservi la manan atestilon",
    "Konservita por ĉi tiu aŭskultilo post rekreo de la ujo.",
    "Ĉi tiu atestilo disponeblas nur dum la nuna rulo.",
    "Kontroli konservadon",
    "Kontroli ĉesigon de konservado",
    "Dosiero de privata ŝlosilo",
    "Konservi privatan ŝlosilon",
    "Ĉesigi konservadon",
    "Nuligi",
    "Sekurkopioj povas enhavi privatajn ŝlosilojn. Tenu ilin ĉifritaj.",
    "La nunaj konektoj daŭras. Pretigu la ŝlosilon antaŭ rekomenco.",
    "La ŝlosilo ne kongruas aŭ ĝia formato ne estas subtenata.",
    "Ŝanĝo ne konfirmita. Reŝargu por kontroli.",
  ],
} satisfies Record<Locale, string[]>;
const t = computed(() => labels[props.locale]);
type Offer = Review & { sequence: number; wall: number; monotonic: number };
const review = ref<Offer>();
const file = ref<HTMLInputElement[]>([]);
const busy = ref(false);
const expired = {
  "zh-Hans": "本次核对已过期，未提交。请重新核对。",
  "zh-Hant": "本次核對已過期，未送出。請重新核對。",
  "lzh-Hant": "覆核期滿，未呈。請復核之。",
  en: "This review expired before submission. Review again.",
  fr: "La vérification a expiré avant l’envoi. Vérifiez à nouveau.",
  eo: "La kontrolo eksvalidiĝis antaŭ sendo. Kontrolu denove.",
} satisfies Record<Locale, string>;
const problem = ref<"file" | "unknown" | "expired" | "">("");
let epoch = 0;
let timer: ReturnType<typeof setTimeout> | undefined;
let sent = false;
function clear() {
  ++epoch;
  clearTimeout(timer);
  if (file.value[0]) file.value[0].value = "";
  review.value = undefined;
  problem.value = sent ? "unknown" : "";
  sent = false;
  busy.value = false;
}
watch(
  () =>
    JSON.stringify([
      props.version,
      props.item.listen,
      props.item.revision,
      props.item.certificate,
      props.item.fingerprint,
      props.item.hosts,
      props.item.manualEligible,
      props.item.manualRetained,
      props.item.status,
      props.active,
      props.blocked,
    ]),
  clear,
  { flush: "sync" },
);
onUnmounted(clear);

function fresh(offer: Offer) {
  return Date.now() < offer.wall && performance.now() < offer.monotonic;
}
function scheduleExpiry() {
  const offer = review.value;
  if (!offer || sent) return;
  const ms = Math.min(
    offer.wall - Date.now(),
    offer.monotonic - performance.now(),
  );
  if (ms > 0) timer = setTimeout(scheduleExpiry, Math.ceil(ms));
  else {
    clear();
    problem.value = "expired";
  }
}
function acceptReview(
  value: Review | undefined,
  remove: boolean,
  start: number,
  wallStart: number,
) {
  // The view's fingerprint covers the chain, not the reviewed leaf.
  if (
    !value ||
    value.listen !== props.item.listen ||
    value.remove !== remove ||
    typeof value.token !== "string" ||
    !/^[a-f0-9]{48}$/.test(value.token) ||
    typeof value.leaf !== "string" ||
    !/^[a-f0-9]{64}$/.test(value.leaf) ||
    !Array.isArray(value.hosts) ||
    JSON.stringify(value.hosts) !== JSON.stringify(props.item.hosts) ||
    typeof value.expires !== "string"
  )
    throw Error("invalid_review");
  const server = Date.parse(value.expires);
  if (!Number.isFinite(server)) throw Error("invalid_review");
  const wall = Math.min(server, wallStart + 120000);
  const monotonic = Math.min(
    start + 120000,
    performance.now() + (wall - Date.now()),
  );
  const offer = { ...value, sequence: epoch, wall, monotonic };
  if (!fresh(offer)) {
    problem.value = "expired";
    return;
  }
  review.value = offer;
  scheduleExpiry();
}

async function command(action: string, offer?: Offer) {
  if (
    !props.active ||
    props.blocked ||
    busy.value ||
    !props.item.manualEligible ||
    !globalThis.isSecureContext
  )
    return;
  const reviewing = action.startsWith("preview");
  if (reviewing ? !!review.value : !offer || offer !== review.value) return;
  if (reviewing && !props.item.manualRetained && props.item.status !== "active")
    return;
  const stamp = ++epoch;
  const current = () => stamp === epoch && props.active && !props.blocked;
  const allowed = () =>
    current() && (!offer || (offer === review.value && fresh(offer)));
  const body: Record<string, unknown> = {
    action,
    version: props.version,
    listen: props.item.listen,
  };
  if (offer) {
    body.review = offer.token;
    if (action !== "cancel") body.confirm = true;
  }
  busy.value = true;
  problem.value = "";
  let raw: Uint8Array | undefined;
  try {
    if (!allowed()) throw Error("expired_review");
    if (action === "install") {
      const selected = file.value[0]?.files?.[0];
      if (!selected || selected.size < 1 || selected.size > 4096) {
        problem.value = "file";
        return;
      }
      raw = new Uint8Array(await selected.arrayBuffer());
      if (!allowed()) throw Error("expired_review");
      try {
        body.keyPEM = new TextDecoder("utf-8", { fatal: true }).decode(raw);
      } catch {
        problem.value = "file";
        return;
      }
    }
    const start = performance.now(),
      wallStart = Date.now();
    const reply = await authenticationTransaction(async () => {
      // Flush parent authority changes queued while waiting for the auth lock.
      await nextTick();
      if (!allowed()) throw Error("expired_review");
      // Expiration retires unsubmitted offers, not dispatched outcomes.
      clearTimeout(timer);
      sent = !reviewing;
      return api<{ review?: Review }>("http/tls/manual-custody", body);
    }, allowed);
    if (!current()) return;
    if (reviewing)
      acceptReview(reply.review, action === "preview-remove", start, wallStart);
    else {
      if (
        !sent ||
        !reply ||
        typeof reply !== "object" ||
        Array.isArray(reply) ||
        Object.keys(reply).length
      )
        throw Error("unconfirmed");
      review.value = undefined;
      if (action === "install" || action === "remove") emit("changed");
    }
  } catch (e) {
    if (!current()) return;
    if (e instanceof APIError && e.code === "unauthorized")
      emit("unauthorized");
    clearTimeout(timer);
    review.value = undefined;
    problem.value =
      e instanceof APIError && e.code === "frontend_tls_material_invalid"
        ? "file"
        : "unknown";
  } finally {
    raw?.fill(0);
    delete body.keyPEM;
    if (stamp === epoch) {
      if (file.value[0]) file.value[0].value = "";
      if (offer && !sent && !fresh(offer)) {
        clearTimeout(timer);
        review.value = undefined;
        problem.value = "expired";
      }
      sent = false;
      busy.value = false;
    }
  }
}
</script>

<template>
  <section
    aria-labelledby="frontend-manual-heading"
    id="frontend-manual-custody"
  >
    <h3 id="frontend-manual-heading">{{ t[0] }}</h3>
    <p
      id="frontend-manual-status"
      role="status"
      :data-retained="!!item.manualRetained"
    >
      {{ item.manualRetained ? t[1] : t[2] }}
    </p>
    <p v-if="problem" id="frontend-manual-error" role="alert">
      {{
        problem === "expired"
          ? expired[locale]
          : problem === "file"
            ? t[11]
            : t[12]
      }}
    </p>
    <template v-if="!review">
      <button
        id="frontend-manual-preview"
        type="button"
        :disabled="
          blocked || busy || (!item.manualRetained && item.status !== 'active')
        "
        @click="command(item.manualRetained ? 'preview-remove' : 'preview')"
      >
        {{ item.manualRetained ? t[4] : t[3] }}
      </button>
    </template>
    <form
      v-for="entry in review ? [review] : []"
      :key="entry.sequence"
      id="frontend-manual-review"
      @submit.prevent="command(entry.remove ? 'remove' : 'install', entry)"
    >
      <p class="technical-wrap">
        <bdi>{{ entry.listen }}</bdi> · {{ entry.hosts.join(", ") }}
      </p>
      <p class="technical-wrap">
        TLS SHA-256: <bdi>{{ entry.leaf }}</bdi>
      </p>
      <p>{{ entry.remove ? t[10] : t[9] }}</p>
      <label v-if="!entry.remove" for="frontend-manual-key"
        >{{ t[5] }}
        <input
          id="frontend-manual-key"
          type="file"
          ref="file"
          required
          :disabled="blocked || busy"
        />
      </label>
      <button
        id="frontend-manual-confirm"
        type="submit"
        :disabled="blocked || busy"
      >
        {{ entry.remove ? t[7] : t[6] }}
      </button>
      <button
        type="button"
        :disabled="blocked || busy"
        @click="command('cancel', entry)"
      >
        {{ t[8] }}
      </button>
    </form>
  </section>
</template>
