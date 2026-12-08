<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { managementHeaders } from "./api";
import type { Locale } from "./preferences";

const props = defineProps<{ owner: string; session: string; locale: Locale }>();
const copy: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "私有 FRP 访客",
    "访客只在大喜本机回环端口监听。进程已启动不代表远端服务已连通。",
    "中继私网 IP",
    "中继端口",
    "本机访客端口",
    "私有 CA 证书",
    "访客证书",
    "访客私钥",
    "中继令牌",
    "访客密钥",
    "确认保存但不启动",
    "启动访客",
    "停止并断开连接",
    "移除已保存配置",
    "确认操作",
    "取消",
    "尚未配置",
    "已停止",
    "正在启动",
    "进程已启动",
    "正在断开",
    "已撤权",
    "启动失败",
    "操作未确认，已重新读取状态。",
    "此部署没有可用的 FRP 运行程序。",
  ],
  "zh-Hant": [
    "私有 FRP 訪客",
    "訪客只在大喜本機回環連接埠監聽。程序已啟動不代表遠端服務已連通。",
    "中繼私網 IP",
    "中繼連接埠",
    "本機訪客連接埠",
    "私有 CA 憑證",
    "訪客憑證",
    "訪客私鑰",
    "中繼權杖",
    "訪客密鑰",
    "確認儲存但不啟動",
    "啟動訪客",
    "停止並中斷連線",
    "移除已儲存設定",
    "確認操作",
    "取消",
    "尚未設定",
    "已停止",
    "正在啟動",
    "程序已啟動",
    "正在中斷",
    "已撤權",
    "啟動失敗",
    "操作未確認，已重新讀取狀態。",
    "此部署沒有可用的 FRP 執行程式。",
  ],
  "lzh-Hant": [
    "私用 FRP 訪客",
    "訪客惟聽本機回環之埠。程序既啟，未必已通遠端。",
    "中繼私址",
    "中繼埠",
    "本機訪客埠",
    "私 CA 之憑",
    "訪客之憑",
    "訪客私鑰",
    "中繼之符",
    "訪客之密",
    "允藏而不啟",
    "啟訪客",
    "止並斷連",
    "除所藏之設",
    "允行",
    "罷",
    "未設",
    "已止",
    "將啟",
    "程序已啟",
    "將斷",
    "許已撤",
    "未能啟",
    "事未定，已再核其狀。",
    "此處無可行之 FRP。",
  ],
  en: [
    "Private FRP visitor",
    "The visitor listens only on Happy’s local loopback port. A started process does not prove the remote service is reachable.",
    "Private relay IP",
    "Relay port",
    "Local visitor port",
    "Private CA certificate",
    "Visitor certificate",
    "Visitor private key",
    "Relay token",
    "Visitor secret",
    "Save without starting",
    "Start visitor",
    "Stop and disconnect",
    "Remove saved profile",
    "Confirm action",
    "Cancel",
    "Not configured",
    "Stopped",
    "Starting",
    "Process started",
    "Disconnecting",
    "Revoked",
    "Start failed",
    "The change was not confirmed. Status was refreshed.",
    "This installation has no available FRP runtime.",
  ],
  fr: [
    "Visiteur FRP privé",
    "Le visiteur écoute uniquement sur la boucle locale de Happy. Un processus lancé ne garantit pas l’accès au service distant.",
    "IP privée du relais",
    "Port du relais",
    "Port local du visiteur",
    "Certificat d’AC privée",
    "Certificat du visiteur",
    "Clé privée du visiteur",
    "Jeton du relais",
    "Secret du visiteur",
    "Enregistrer sans démarrer",
    "Démarrer le visiteur",
    "Arrêter et déconnecter",
    "Supprimer la configuration",
    "Confirmer l’action",
    "Annuler",
    "Non configuré",
    "Arrêté",
    "Démarrage",
    "Processus démarré",
    "Déconnexion",
    "Révoqué",
    "Échec du démarrage",
    "Action non confirmée. État actualisé.",
    "Cette installation ne dispose pas d’un moteur FRP.",
  ],
  eo: [
    "Privata FRP-vizitanto",
    "La vizitanto aŭskultas nur ĉe la loka buklopordo de Happy. Startinta procezo ne garantias atingeblan foran servon.",
    "Privata relajsila IP",
    "Relajsila pordo",
    "Loka vizitanta pordo",
    "Atestilo de privata CA",
    "Atestilo de vizitanto",
    "Privata ŝlosilo de vizitanto",
    "Relajsila ĵetono",
    "Sekreto de vizitanto",
    "Konservi sen startigo",
    "Startigi vizitanton",
    "Haltigi kaj malkonekti",
    "Forigi konservitan agordon",
    "Konfirmi agon",
    "Nuligi",
    "Ne agordita",
    "Haltigita",
    "Startigata",
    "Procezo startis",
    "Malkonektata",
    "Revokita",
    "Startigo malsukcesis",
    "Ago ne konfirmita. Stato refreŝigita.",
    "Ĉi tiu instalaĵo ne havas disponeblan FRP-rultempon.",
  ],
};
const t = computed(() => copy[props.locale]);
const route = "frp-peer/visitor";
const states = [
  "unconfigured",
  "stopped",
  "starting",
  "running",
  "stopping",
  "revoked",
  "failed",
] as const;
type State = (typeof states)[number];
type View = {
  state: State;
  revision: string;
  relayIP?: string;
  relayPort?: number;
  visitorPort?: number;
};
type Action = "start" | "stop" | "clear";
const view = ref<View>();
const unavailable = ref(false);
const failed = ref(false);
const busy = ref(false);
const pending = ref<Action>();
const relayIP = ref(""),
  relayPort = ref(17441),
  visitorPort = ref(17444);
const ca = ref(""),
  certificate = ref(""),
  privateKey = ref(""),
  token = ref(""),
  visitorSecret = ref("");
const approved = ref(false);
const editing = ref(false);
const showForm = computed(
  () => editing.value || view.value?.state === "unconfigured",
);
const active = computed(() =>
  ["starting", "running", "stopping"].includes(view.value?.state ?? ""),
);
let life: AbortController | undefined;
let sequence = 0;
let timer: ReturnType<typeof setTimeout> | undefined;

function resetSecrets() {
  ca.value = "";
  certificate.value = "";
  privateKey.value = "";
  token.value = "";
  visitorSecret.value = "";
  approved.value = false;
}
function reset() {
  life?.abort();
  life = undefined;
  clearTimeout(timer);
  view.value = undefined;
  pending.value = undefined;
  failed.value = false;
  busy.value = false;
  unavailable.value = false;
  editing.value = false;
  resetSecrets();
}
async function request(operation: AbortController, command?: object) {
  const ongoing = ++sequence;
  const headers = managementHeaders(route);
  if (
    !/^[a-f0-9]{64}$/.test(props.owner) ||
    props.session !== headers["X-Happy-Session"]
  )
    throw Error("unauthorized");
  const signal = AbortSignal.any([operation.signal, AbortSignal.timeout(7000)]);
  const res = await fetch("/api/" + route, {
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal,
    headers: {
      ...headers,
      "X-Happy-Owner": props.owner,
      ...(command ? { "Content-Type": "application/json" } : {}),
    },
    method: command ? "POST" : "GET",
    body: command ? JSON.stringify(command) : undefined,
  });
  if (operation.signal.aborted || life !== operation || ongoing !== sequence)
    return;
  if (!command && res.status === 404) {
    unavailable.value = true;
    view.value = undefined;
    return;
  }
  if (!res.ok) throw Error("frp_visitor_unavailable");
  const result = (await res.json()) as View;
  if (operation.signal.aborted || life !== operation || ongoing !== sequence)
    return;
  if (
    !result ||
    !states.includes(result.state) ||
    !/^[a-f0-9]{32}$/.test(result.revision)
  )
    throw Error("frp_visitor_unavailable");
  if (view.value?.revision !== result.revision) pending.value = undefined;
  unavailable.value = false;
  view.value = result;
}
async function refresh(operation: AbortController) {
  const expected = sequence + 1;
  try {
    if (!busy.value) await request(operation);
  } catch {
    if (!operation.signal.aborted && !busy.value && sequence === expected) {
      view.value = undefined;
      failed.value = true;
    }
  } finally {
    if (!operation.signal.aborted)
      timer = setTimeout(() => void refresh(operation), 1400);
  }
}
watch(
  () => [props.owner, props.session],
  () => {
    reset();
    if (!props.owner || !props.session) return;
    life = new AbortController();
    void refresh(life);
  },
  { immediate: true, flush: "sync" },
);
onUnmounted(reset);

function edit() {
  relayIP.value = view.value?.relayIP ?? "";
  relayPort.value = view.value?.relayPort ?? 17441;
  visitorPort.value = view.value?.visitorPort ?? 17444;
  resetSecrets();
  pending.value = undefined;
  editing.value = true;
}
function invalidate() {
  approved.value = false;
}
async function change(action: Action | "save") {
  const operation = life,
    current = view.value;
  if (
    !operation ||
    !current ||
    busy.value ||
    (action === "save" && !approved.value) ||
    (action !== "save" && pending.value !== action)
  )
    return;
  const command = {
    action,
    revision: current.revision,
    confirm: true,
    ...(action === "save"
      ? {
          profile: {
            relayIP: relayIP.value.trim(),
            relayPort: relayPort.value,
            visitorPort: visitorPort.value,
            ca: ca.value,
            certificate: certificate.value,
            privateKey: privateKey.value,
            token: token.value.trim(),
            visitorSecret: visitorSecret.value.trim(),
          },
        }
      : {}),
  };
  resetSecrets();
  pending.value = undefined;
  failed.value = false;
  busy.value = true;
  try {
    await request(operation, command);
    if (life === operation) editing.value = false;
  } catch {
    if (life === operation) {
      failed.value = true;
      view.value = undefined;
      try {
        await request(operation);
      } catch {
        /* status stays unconfirmed */
      }
    }
  } finally {
    if (life === operation) busy.value = false;
  }
}
</script>

<template>
  <section
    id="frp-managed-visitor"
    class="surface"
    aria-labelledby="frp-managed-title"
  >
    <h2 id="frp-managed-title">{{ t[0] }}</h2>
    <p>{{ t[1] }}</p>
    <p v-if="unavailable" role="status">{{ t[24] }}</p>
    <p v-if="failed" role="alert">{{ t[23] }}</p>
    <template v-if="view">
      <p id="frp-managed-state" role="status" :data-state="view.state">
        {{ t[16 + states.indexOf(view.state)] }}
      </p>
      <p v-if="view.relayIP">
        <code>{{ view.relayIP }}:{{ view.relayPort }}</code> ·
        <code>127.0.0.1:{{ view.visitorPort }}</code>
      </p>
      <form v-if="showForm && !active" @submit.prevent="change('save')">
        <label
          >{{ t[2] }}
          <input
            id="frp-managed-relay"
            v-model="relayIP"
            maxlength="15"
            required
            @input="invalidate"
        /></label>
        <label
          >{{ t[3] }}
          <input
            id="frp-managed-relay-port"
            v-model.number="relayPort"
            type="number"
            min="1024"
            max="65535"
            required
            @input="invalidate"
        /></label>
        <label
          >{{ t[4] }}
          <input
            id="frp-managed-local-port"
            v-model.number="visitorPort"
            type="number"
            min="1024"
            max="65535"
            required
            @input="invalidate"
        /></label>
        <label
          >{{ t[5] }}
          <textarea
            id="frp-managed-ca"
            v-model="ca"
            maxlength="16384"
            required
            spellcheck="false"
            @input="invalidate"
          />
        </label>
        <label
          >{{ t[6] }}
          <textarea
            id="frp-managed-cert"
            v-model="certificate"
            maxlength="16384"
            required
            spellcheck="false"
            @input="invalidate"
          />
        </label>
        <label
          >{{ t[7] }}
          <textarea
            id="frp-managed-key"
            v-model="privateKey"
            maxlength="16384"
            required
            spellcheck="false"
            autocomplete="off"
            @input="invalidate"
          />
        </label>
        <label
          >{{ t[8] }}
          <input
            id="frp-managed-token"
            v-model="token"
            type="password"
            maxlength="64"
            minlength="64"
            autocomplete="off"
            required
            @input="invalidate"
        /></label>
        <label
          >{{ t[9] }}
          <input
            id="frp-managed-secret"
            v-model="visitorSecret"
            type="password"
            maxlength="64"
            minlength="64"
            autocomplete="off"
            required
            @input="invalidate"
        /></label>
        <label
          ><input id="frp-managed-review" v-model="approved" type="checkbox" />
          {{ t[14] }}</label
        >
        <button
          id="frp-managed-save"
          type="submit"
          :disabled="busy || !approved"
        >
          {{ t[10] }}
        </button>
        <button
          v-if="editing"
          type="button"
          @click="
            editing = false;
            resetSecrets();
          "
        >
          {{ t[15] }}
        </button>
      </form>
      <div v-else-if="pending">
        <p>{{ t[pending === "start" ? 11 : pending === "stop" ? 12 : 13] }}?</p>
        <button
          id="frp-managed-confirm"
          type="button"
          :disabled="busy"
          @click="change(pending)"
        >
          {{ t[14] }}
        </button>
        <button type="button" :disabled="busy" @click="pending = undefined">
          {{ t[15] }}
        </button>
      </div>
      <div v-else-if="view.state !== 'unconfigured'">
        <button
          v-if="active"
          id="frp-managed-stop"
          type="button"
          :disabled="busy || view.state === 'stopping'"
          @click="pending = 'stop'"
        >
          {{ t[12] }}
        </button>
        <template v-else>
          <button
            id="frp-managed-start"
            type="button"
            :disabled="busy"
            @click="pending = 'start'"
          >
            {{ t[11] }}
          </button>
          <button
            id="frp-managed-edit"
            type="button"
            :disabled="busy"
            @click="edit"
          >
            {{ t[10] }}
          </button>
          <button
            id="frp-managed-clear"
            type="button"
            :disabled="busy"
            @click="pending = 'clear'"
          >
            {{ t[13] }}
          </button>
        </template>
      </div>
    </template>
  </section>
</template>

<style scoped>
form {
  display: grid;
  gap: 0.65rem;
  max-width: 38rem;
}
label {
  display: grid;
  gap: 0.2rem;
}
label:has(input[type="checkbox"]) {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
}
textarea {
  resize: vertical;
  min-height: 4rem;
}
button {
  justify-self: start;
  margin-inline-end: 0.45rem;
}
</style>
