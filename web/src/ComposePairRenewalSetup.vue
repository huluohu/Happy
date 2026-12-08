<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { Locale } from "./preferences";

const props = defineProps<{
  active: boolean;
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
const setup = ref<Setup>();
const review = ref<Review>();
const busy = ref(false);
const problem = ref(false);
const listen = ref("");
const apex = ref("");
const child = ref("");
const subnet = ref("");
const account = ref("");
const file = ref<HTMLInputElement>();
let epoch = 0;
function forget() {
  ++epoch;
  busy.value = false;
  review.value = undefined;
  setup.value = undefined;
  account.value = "";
  if (file.value) file.value.value = "";
}
async function run(action?: "preview" | "install" | "cancel") {
  if (!props.active || busy.value || (action && props.blocked)) return;
  const stamp = ++epoch;
  busy.value = true;
  problem.value = false;
  const current = () => stamp === epoch && props.active;
  try {
    let body: Record<string, unknown> | undefined;
    if (action === "preview") {
      const source = file.value?.files?.[0];
      if (!source || !source.size || source.size > 48 * 1024)
        throw new Error("profile");
      body = {
        action,
        listen: listen.value.trim(),
        apex: apex.value.trim(),
        child: child.value.trim(),
        issuerSubnet: subnet.value.trim(),
        accountURL: account.value.trim(),
        profileJSON: await source.text(),
      };
      if (file.value) file.value.value = "";
      if (!current()) return;
    } else if (action) {
      if (!review.value?.token) return;
      body = {
        action,
        token: review.value.token,
        ...(action === "install" ? { confirm: true } : {}),
      };
      review.value = undefined;
    }
    const value = await authenticationTransaction(
      () => api<Setup>(path, body),
      current,
    );
    if (!current()) return;
    setup.value = value;
    review.value = value.review;
    if (value.phase === "configured" && action === "install") {
      account.value = "";
      emit("configured");
    }
  } catch (e) {
    if (!current()) return;
    if (e instanceof APIError && e.code === "unauthorized")
      emit("unauthorized");
    problem.value = true;
  } finally {
    if (current()) busy.value = false;
  }
}
watch(
  () => props.active,
  (active) => {
    if (active) void run();
    else forget();
  },
  { immediate: true },
);
onUnmounted(forget);
</script>

<template>
  <section
    v-if="setup?.phase === 'ready' || setup?.phase === 'unknown'"
    aria-labelledby="compose-pair-heading"
  >
    <h3 id="compose-pair-heading">{{ t[0] }}</h3>
    <p v-if="setup.phase === 'unknown'" role="status">{{ t[12] }}</p>
    <template v-else>
      <p>{{ t[1] }}</p>
      <form v-if="!review" @submit.prevent="run('preview')">
        <fieldset :disabled="blocked || busy">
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
          <label
            >{{ t[5] }}
            <input v-model="subnet" required maxlength="18" autocomplete="off"
          /></label>
          <label
            >{{ t[6] }}
            <input
              v-model="account"
              required
              maxlength="2048"
              autocomplete="off"
          /></label>
          <label
            >{{ t[7] }}
            <input
              ref="file"
              type="file"
              accept=".json,application/json"
              required
          /></label>
          <button type="submit">{{ t[8] }}</button>
        </fieldset>
      </form>
      <div v-else>
        <p>{{ review.hosts.join(", ") }} · {{ review.listen }}</p>
        <p>
          TLS SHA-256: <code>{{ review.leafSHA256 }}</code>
        </p>
        <p>
          ACME: <code>{{ review.directory }}</code> ·
          <code>{{ review.caAddress }}</code>
        </p>
        <p>
          DNS: <code>{{ review.dnsAddress }}</code>
        </p>
        <p>
          CA SHA-256: <code>{{ review.transportRootSHA256 }}</code> /
          <code>{{ review.issuerRootSHA256 }}</code>
        </p>
        <button :disabled="blocked || busy" @click="run('install')">
          {{ t[9] }}
        </button>
        <button :disabled="blocked || busy" @click="run('cancel')">
          {{ t[10] }}
        </button>
      </div>
      <p v-if="problem" role="alert">{{ t[11] }}</p>
    </template>
  </section>
</template>
