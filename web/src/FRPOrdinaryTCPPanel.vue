<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from "vue";
import { managementHeaders } from "./api";
import FRPOrdinaryTCPConfig from "./FRPOrdinaryTCPConfig.vue";
import { parseFileJSON } from "./file-browser-model";
import { frpPeerCopy } from "./frp-peer-locales";
import { messages } from "./locales";
import type { Locale } from "./preferences";

type Row = {
  id: string;
  label?: string;
  revision: string;
  state: "starting" | "running" | "stopping" | "stopped" | "revoked" | "failed";
  relayPort: number;
  targetPort: number;
  stoppedFromRevision?: string;
  actionPlan?: string;
  relayPortObservation?: "refused" | "unknown";
};
type Review = { key: symbol; row: Row; action: "start" | "stop"; plan: string };
const props = defineProps<{ owner: string; session: string; locale: Locale }>();
const wording: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "普通 TCP 独立连接端",
    "只控制本机为该服务单独启动的 FRP 进程。进程运行不代表服务可达。",
    "请在本机用 --frp-ordinary-profile 提供配置。",
    "启动",
    "停止",
    "确认",
    "取消",
    "本机连接端已停止；一次本机 TCP 连接被拒。不代表中继身份或运行状态已确认。",
    "已确认本机连接端停止；未确认中继端口状态。",
    "操作结果未确认。先刷新，不自动重试。",
    "确认已核对",
  ],
  "zh-Hant": [
    "普通 TCP 獨立連線端",
    "只控制本機為此服務個別啟動的 FRP 程序。程序運行不代表服務可達。",
    "請在本機以 --frp-ordinary-profile 提供設定。",
    "啟動",
    "停止",
    "確認",
    "取消",
    "已確認本機連線端停止；本機中繼連接埠拒絕了新連線。",
    "已確認本機連線端停止；未確認中繼連接埠狀態。",
    "操作結果未確認。先重新整理，不自動重試。",
    "確認已核對",
  ],
  "lzh-Hant": [
    "常式 TCP 獨立連端",
    "惟制本機為此役所起之 FRP。程行不證可達。",
    "請於本機以 --frp-ordinary-profile 入其設。",
    "啟",
    "止",
    "允",
    "罷",
    "本機連端已止；本機 TCP 一連遭拒，不證中繼之身分及行止。",
    "本機連端已止；中繼埠未明。",
    "果未證，宜先重讀，不自再行。",
    "已核",
  ],
  en: [
    "Independent TCP connectors",
    "Controls only the FRP process launched locally for this service. A running process does not prove reachability.",
    "Provide a local --frp-ordinary-profile to enable these controls.",
    "Start",
    "Stop",
    "Confirm",
    "Cancel",
    "Local connector stopped. A local TCP connection was refused; relay identity and health were not verified.",
    "Local connector stopped; relay port state is unconfirmed.",
    "Operation outcome unconfirmed. Refresh first; it will not be retried automatically.",
    "Acknowledge readback",
  ],
  fr: [
    "Connecteurs TCP indépendants",
    "Contrôle uniquement le processus FRP lancé localement pour ce service. Un processus actif ne prouve pas la disponibilité du service.",
    "Fournissez un profil local --frp-ordinary-profile.",
    "Démarrer",
    "Arrêter",
    "Confirmer",
    "Annuler",
    "Connecteur local arrêté. Une connexion TCP locale a été refusée ; identité et état du relais non vérifiés.",
    "Connecteur local arrêté ; état du port du relais non confirmé.",
    "Résultat non confirmé. Actualisez d’abord ; aucune relance automatique.",
    "Accepter la relecture",
  ],
  eo: [
    "Sendependaj TCP-konektiloj",
    "Regas nur la lokan FRP-procezon lanĉitan por ĉi tiu servo. Funkcianta procezo ne pruvas atingeblon.",
    "Provizu lokan profilon per --frp-ordinary-profile.",
    "Startigi",
    "Haltigi",
    "Konfirmi",
    "Nuligi",
    "Loka konektilo haltis. Unu loka TCP-konekto estis rifuzita; la identeco kaj stato de la relajso ne estis kontrolitaj.",
    "Loka konektilo haltis; stato de la relajsa pordo ne konfirmita.",
    "Rezulto ne konfirmita. Unue refreŝigu; ne estos aŭtomata reprovo.",
    "Agnoski relegon",
  ],
};
const emptyGuide: Record<Locale, string> = {
  "zh-Hans":
    "还没有服务。点击「配置服务」，从已授权的端口对添加一项；保存后再启动。",
  "zh-Hant":
    "還沒有服務。點選「設定服務」，從已授權的連接埠組合新增一項；儲存後再啟動。",
  "lzh-Hant": "尚無役。請入「設諸役」，擇已允之雙埠添一役；藏之乃啟。",
  en: "No services yet. Open Configure services, add a service using an approved port pair, then save before starting it.",
  fr: "Aucun service. Ouvrez Configurer les services, ajoutez un service avec une paire de ports autorisée, puis enregistrez avant de le démarrer.",
  eo: "Ankoraŭ neniu servo. Malfermu Agordi servojn, aldonu servon kun aprobita pordparo, kaj konservu antaŭ ol startigi ĝin.",
};
const copy = computed(() => wording[props.locale]);
const msg = computed(() => messages[props.locale]);
const rows = shallowRef<Row[] | null>();
const unavailable = Symbol("unavailable worker manager");
const review = shallowRef<Review>();
const busy = ref(false);
const failed = ref(false);
const outcome = ref<"refused" | "unknown" | "local-only">();
const reconciled = ref(false);
let scope: AbortController | undefined;
let configurationReadRequired = false;
const path = "frp-peer/ordinary-tcp";
const stamp = /^[a-f0-9]{64}$/;
const revision = /^[a-f0-9]{32}$/;
const aliases = /^[a-z][a-z0-9-]{0,23}$/;
const states: Row["state"][] = [
  "starting",
  "running",
  "stopping",
  "stopped",
  "revoked",
  "failed",
];
const peerState = {
  starting: 8,
  running: 9,
  stopping: 7,
  stopped: 13,
  revoked: 12,
  failed: 3,
} as const;

function row(value: unknown, receipt = false): Row {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error("invalid status");
  const r = value as Row;
  const safePort = (x: number) =>
    Number.isSafeInteger(x) && x >= 1024 && x <= 65535;
  if (
    (r.label !== undefined &&
      (typeof r.label !== "string" || [...r.label].length > 48)) ||
    typeof r.id !== "string" ||
    !aliases.test(r.id) ||
    typeof r.revision !== "string" ||
    !revision.test(r.revision) ||
    !states.includes(r.state) ||
    !safePort(r.relayPort) ||
    !safePort(r.targetPort) ||
    (!receipt &&
      (r.stoppedFromRevision !== undefined ||
        r.relayPortObservation !== undefined ||
        r.actionPlan !== undefined))
  )
    throw Error("invalid status");
  return r;
}

async function request(
  lifetime: AbortSignal,
  body?: {
    id: string;
    revision: string;
    action: Review["action"];
    confirm: boolean;
    plan?: string;
  },
) {
  const route = body && !body.confirm ? path + "/preview" : path;
  const headers = managementHeaders(route);
  if (headers["X-Happy-Session"] !== props.session || !stamp.test(props.owner))
    throw Error("session changed");
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(5000)]);
  const res = await fetch("/api/" + route, {
    method: body ? "POST" : "GET",
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    headers: {
      ...headers,
      "X-Happy-Owner": props.owner,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    signal,
  });
  if (!body && res.status === 404) return unavailable;
  const byteCount = Number(res.headers.get("Content-Length"));
  if (
    res.status !== 200 ||
    res.headers.get("Content-Type") !== "application/json" ||
    !res.body ||
    !Number.isSafeInteger(byteCount) ||
    byteCount < 1 ||
    byteCount > 4096
  )
    throw Error("unconfirmed");
  const reader = res.body.getReader();
  const bytes = new Uint8Array(byteCount);
  let length = 0;
  try {
    for (;;) {
      const part = await reader.read();
      signal.throwIfAborted();
      if (part.done) break;
      if (part.value.length === 0 || part.value.length > byteCount - length)
        throw Error("invalid status");
      bytes.set(part.value, length);
      length += part.value.length;
    }
    if (length !== byteCount) throw Error("invalid status");
    return parseFileJSON(
      new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      4096,
    );
  } finally {
    if (length !== byteCount) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

function finish(life: AbortController) {
  if (scope !== life) return;
  busy.value = false;
  if (configurationReadRequired) void refresh();
}
function configurationChanged() {
  if (!scope) return;
  // A status request may have captured the rows before the save. Only a new
  // read may expose the newly selected connector and its start revision.
  configurationReadRequired = true;
  rows.value = undefined;
  review.value = undefined;
  if (!busy.value) void refresh();
}
async function refresh() {
  const life = scope;
  if (!life || busy.value) return;
  configurationReadRequired = false;
  review.value = undefined;
  busy.value = true;
  failed.value = false;
  reconciled.value = false;
  try {
    const payload = await request(life.signal);
    if (scope !== life || life.signal.aborted || configurationReadRequired)
      return;
    if (payload === unavailable) {
      rows.value = null;
      return;
    }
    if (!Array.isArray(payload) || payload.length > 8)
      throw Error("invalid status");
    const next = payload.map((item) => row(item));
    if (new Set(next.map((item) => item.id)).size !== next.length)
      throw Error("invalid status");
    rows.value = next;
    if (outcome.value === "unknown") reconciled.value = true;
  } catch {
    if (scope !== life || configurationReadRequired) return;
    rows.value = undefined;
    failed.value = true;
  } finally {
    finish(life);
  }
}
async function choose(current: Row, action: Review["action"]) {
  const life = scope;
  if (
    !life ||
    busy.value ||
    review.value ||
    outcome.value === "unknown" ||
    !rows.value?.includes(current)
  )
    return;
  busy.value = true;
  failed.value = false;
  try {
    const result = await request(life.signal, {
      id: current.id,
      revision: current.revision,
      action,
      confirm: false,
    });
    if (scope !== life || life.signal.aborted || !rows.value?.includes(current))
      return;
    const p = result as
      | { id?: string; action?: string; revision?: string; plan?: string }
      | undefined;
    if (
      !p ||
      p.id !== current.id ||
      p.action !== action ||
      p.revision !== current.revision ||
      typeof p.plan !== "string" ||
      !revision.test(p.plan)
    )
      throw Error("unconfirmed review");
    review.value = { key: Symbol(), row: current, action, plan: p.plan };
  } catch {
    if (scope === life) {
      failed.value = true;
      rows.value = undefined;
    }
  } finally {
    finish(life);
  }
}

// Bind each rendered action to its review, not whichever review may
// replace it after a status/configuration refresh or session transition.
const reviewActions = computed(() => {
  const selected = review.value;
  if (!selected) return;
  return {
    confirm: () => confirm(selected),
    cancel: () => {
      if (review.value === selected) review.value = undefined;
    },
  };
});

async function confirm(selected: Review) {
  const life = scope;
  if (
    !life ||
    review.value !== selected ||
    busy.value ||
    outcome.value === "unknown" ||
    !rows.value?.includes(selected.row)
  )
    return;
  review.value = undefined;
  outcome.value = undefined;
  busy.value = true;
  reconciled.value = false;
  try {
    const seen = row(
      await request(life.signal, {
        id: selected.row.id,
        revision: selected.row.revision,
        action: selected.action,
        plan: selected.plan,
        confirm: true,
      }),
      true,
    );
    if (life.signal.aborted || scope !== life) return;
    if (
      seen.id !== selected.row.id ||
      seen.actionPlan !== selected.plan ||
      seen.revision === selected.row.revision ||
      seen.relayPort !== selected.row.relayPort ||
      seen.targetPort !== selected.row.targetPort
    )
      throw Error("wrong receipt");
    if (selected.action === "stop") {
      if (
        seen.state !== "stopped" ||
        seen.stoppedFromRevision !== selected.row.revision ||
        (seen.relayPortObservation !== "refused" &&
          seen.relayPortObservation !== "unknown")
      )
        throw Error("wrong stop receipt");
      outcome.value =
        seen.relayPortObservation === "refused" ? "refused" : "local-only";
    } else if (
      seen.state !== "starting" ||
      seen.stoppedFromRevision !== undefined ||
      seen.relayPortObservation !== undefined
    ) {
      throw Error("wrong start receipt");
    }
    rows.value = rows.value?.map((item) =>
      item === selected.row ? seen : item,
    );
  } catch {
    if (scope === life) outcome.value = "unknown";
  } finally {
    finish(life);
  }
}
watch(
  () => [props.owner, props.session],
  () => {
    scope?.abort();
    scope = undefined;
    rows.value = review.value = outcome.value = undefined;
    configurationReadRequired = false;
    busy.value = failed.value = reconciled.value = false;
    if (!stamp.test(props.owner) || !stamp.test(props.session)) return;
    scope = new AbortController();
    void refresh();
  },
  { immediate: true, flush: "sync" },
);
onUnmounted(() => {
  scope?.abort();
  scope = undefined;
});
</script>

<template>
  <section class="surface" aria-labelledby="frp-ordinary-heading">
    <h2 id="frp-ordinary-heading">{{ copy[0] }}</h2>
    <p>{{ copy[1] }}</p>
    <FRPOrdinaryTCPConfig
      :owner="owner"
      :session="session"
      :locale="locale"
      :blocked="busy || !!review || outcome === 'unknown'"
      @changed="configurationChanged"
    />
    <button
      id="frp-ordinary-refresh"
      type="button"
      :disabled="busy"
      @click="refresh"
    >
      {{ msg.refresh }}
    </button>
    <p v-if="failed" role="status">{{ frpPeerCopy[locale][3] }}</p>
    <p v-else-if="rows === null">{{ copy[2] }}</p>
    <p v-else-if="rows?.length === 0">{{ emptyGuide[locale] }}</p>
    <ul v-else-if="rows">
      <li v-for="r in rows" :key="r.id">
        <bdi>{{ r.id }}</bdi
        ><template v-if="r.label">
          · <bdi>{{ r.label }}</bdi></template
        >
        ·
        <code>127.0.0.1:{{ r.relayPort }} → 127.0.0.1:{{ r.targetPort }}</code>
        <span :id="'frp-ordinary-state-' + r.id" :data-state="r.state">{{
          frpPeerCopy[locale][peerState[r.state]]
        }}</span>
        <button
          :id="'frp-ordinary-start-' + r.id"
          type="button"
          :disabled="
            busy ||
            !!review ||
            outcome === 'unknown' ||
            !['stopped', 'revoked', 'failed'].includes(r.state)
          "
          @click="choose(r, 'start')"
        >
          {{ copy[3] }}
        </button>
        <button
          :id="'frp-ordinary-stop-' + r.id"
          type="button"
          :disabled="
            busy ||
            !!review ||
            outcome === 'unknown' ||
            !['starting', 'running'].includes(r.state)
          "
          @click="choose(r, 'stop')"
        >
          {{ copy[4] }}
        </button>
      </li>
    </ul>
    <div v-if="review && reviewActions" :key="review.key" role="group">
      <p>
        {{ review.action === "start" ? copy[3] : copy[4] }} ·
        {{ review.row.id }} · {{ review.row.relayPort }}
      </p>
      <button
        id="frp-ordinary-confirm"
        type="button"
        v-on="{ click: reviewActions.confirm }"
      >
        {{ copy[5] }}
      </button>
      <button type="button" v-on="{ click: reviewActions.cancel }">
        {{ copy[6] }}
      </button>
    </div>
    <p
      v-if="outcome"
      id="frp-ordinary-outcome"
      role="status"
      :data-outcome="outcome"
    >
      {{ copy[outcome === "refused" ? 7 : outcome === "local-only" ? 8 : 9] }}
    </p>
    <button
      v-if="outcome === 'unknown' && reconciled"
      type="button"
      @click="outcome = undefined"
    >
      {{ copy[10] }}
    </button>
  </section>
</template>
