<script lang="ts">
type NamedSlot = "a" | "b";
type NamedOutcome = {
  action: "retire" | "start";
  slot: NamedSlot;
  host: string;
  durable?: true;
};
type NamedAuthority = {
  actor: string;
  value?: NamedOutcome;
  retired?: {
    slot: NamedSlot;
    host: string;
    otherHost: string;
    port: number;
    version: number;
  };
};
let outstanding: NamedAuthority | undefined;
</script>

<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { managementHeaders } from "./api";
import type { Locale } from "./preferences";
import type { FRPRetirementLink } from "./frp-dashboard";

const props = defineProps<{ owner: string; session: string; locale: Locale }>();
const route = "frp-peer/named-pair";
const localPreviewWindow = 55_000;
const partialDurable: Record<Locale, string> = {
  "zh-Hans":
    "撤销已持久保存。旧连接是否全部关闭、另一中继是否仍为原进程，均未完整确认。请先只读核查；不会重发请求。",
  "zh-Hant":
    "撤銷已持久儲存。舊連線是否全部關閉、另一中繼是否仍為原程序，均未完整確認。請先唯讀查核；不會重送請求。",
  "lzh-Hant":
    "撤權已久存；舊接是否盡絕、他驛是否仍舊，未盡驗。請唯讀核之，不復發令。",
  en: "Retirement was saved. Closure of old connections and continuity of the other relay are not fully confirmed. Check current status read-only; the request will not be sent again.",
  fr: "Le retrait est enregistré. La fermeture des anciennes connexions et la continuité de l’autre relais ne sont pas entièrement confirmées. Vérifiez l’état en lecture seule ; la demande ne sera pas renvoyée.",
  eo: "La revoko estas konservita. Fermo de la malnovaj konektoj kaj daŭro de la alia relajso ne estas plene konfirmitaj. Kontrolu la staton nurlege; la peto ne estos resendita.",
};

const retirementPrerequisite: Record<Locale, string> = {
  "zh-Hans":
    "只有 A 和 B 的进程都在运行时，才能预览只撤销其中一项。旧中继的整体停止不是替代操作。",
  "zh-Hant":
    "只有 A 和 B 的程序都在執行時，才能預覽只撤銷其中一項。舊中繼的整體停止不能替代這項操作。",
  "lzh-Hant": "A、B 兩程序皆行，方可預覽獨撤其一。盡止舊中繼，非此事之替。",
  en: "Both A and B workers must be running to review retirement of just one. Stopping the entire old relay is a different action.",
  fr: "Les processus A et B doivent être actifs pour examiner le retrait d’un seul service. Arrêter l’ancien relais entier est une autre action.",
  eo: "La procezoj A kaj B devas funkcii por revizii la revokon de nur unu servo. Haltigi la tutan malnovan relajson estas alia ago.",
};

const copy: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "具名 FRP 共享入口",
    "这里显示本机中继进程，不代表远端可达。具名撤销与旧中继的整体停止不同。",
    "只读刷新",
    "预览撤销",
    "确认撤销",
    "取消",
    "显式启动",
    "此次撤销仅影响：",
    "不撤销、也不停止：",
    "已持久撤销，原连接已关闭，同伴中继仍为原进程。",
    "结果未确认。先只读查看当前状态，不会重发请求。",
    "确认已查看（不重试）",
    "启动已请求，尚未证明可达。",
    "暂无可用的当前状态。",
    "已停止",
    "正在启动",
    "进程运行",
    "正在停止",
    "撤销已记录；此状态不证明旧连接已关闭",
    "失败",
    "不可用",
  ],
  "zh-Hant": [
    "具名 FRP 共用入口",
    "此處顯示本機中繼程序，不代表遠端可連線。具名撤銷不同於舊中繼的整體停止。",
    "唯讀重新整理",
    "預覽撤銷",
    "確認撤銷",
    "取消",
    "手動啟動",
    "本次撤銷僅影響：",
    "不撤銷、也不停止：",
    "已持久撤銷，原連線已關閉，同伴中繼維持原程序。",
    "結果尚未確認。請先唯讀查看目前狀態，不會重送請求。",
    "確認已查看（不重試）",
    "已要求啟動，尚未證明可連線。",
    "目前沒有可用狀態。",
    "已停止",
    "正在啟動",
    "程序執行中",
    "正在停止",
    "撤銷已記錄；此狀態不證明舊連線已關閉",
    "失敗",
    "無法使用",
  ],
  "lzh-Hant": [
    "具名 FRP 共門",
    "此列本機中繼之狀，非遠通之證。撤一役與盡止舊中繼有別。",
    "唯讀復察",
    "預覽所撤",
    "確認撤許",
    "罷",
    "親啟",
    "此撤獨及：",
    "此役不撤亦不停：",
    "撤許已存，舊連已閉，旁役仍循原程序。",
    "結果未明。先唯讀察狀，不復發舊請。",
    "確認已觀（不復試）",
    "既請啟，未證其通。",
    "今狀未得。",
    "已止",
    "將啟",
    "程序在行",
    "將止",
    "撤許已存；此狀非舊接已絕之證",
    "事敗",
    "不可用",
  ],
  en: [
    "Named FRP shared ingress",
    "These are local relay processes, not proof of remote reachability. Named retirement is separate from stopping an old relay.",
    "Read current status",
    "Review retirement",
    "Confirm retirement",
    "Cancel",
    "Start explicitly",
    "Retire only:",
    "Do not retire or stop:",
    "Durably retired. Its connections closed and the other relay kept the same worker.",
    "Outcome unconfirmed. Read current status first. The request will not be sent again.",
    "Acknowledge current reading",
    "Start requested. Reachability has not been verified.",
    "Current status is unavailable.",
    "Stopped",
    "Starting",
    "Worker running",
    "Stopping",
    "Retirement saved; old connections not verified by status",
    "Failed",
    "Unavailable",
  ],
  fr: [
    "Entrée FRP partagée par nom",
    "Ces états sont ceux des processus locaux, pas une preuve d’accès distant. Ce retrait ne correspond pas à l’arrêt d’un ancien relais.",
    "Lire l’état actuel",
    "Vérifier le retrait",
    "Confirmer le retrait",
    "Annuler",
    "Démarrer manuellement",
    "Retirer uniquement :",
    "Ne pas retirer ni arrêter :",
    "Retrait enregistré. Ses connexions sont fermées et l’autre relais conserve le même processus.",
    "Résultat non confirmé. Consultez d’abord l’état actuel. La demande ne sera pas renvoyée.",
    "Valider la consultation",
    "Démarrage demandé. L’accès n’a pas été vérifié.",
    "État actuel indisponible.",
    "Arrêté",
    "Démarrage",
    "Processus actif",
    "Arrêt en cours",
    "Retrait enregistré ; cet état ne confirme pas la fermeture des anciennes connexions",
    "Échec",
    "Indisponible",
  ],
  eo: [
    "Nomita komuna FRP-enirejo",
    "Jen la lokaj relajso-procezoj, ne pruvo pri fora atingo. Nomita malrajtigo ne haltigas malnovan relajson.",
    "Legi nunan staton",
    "Revizii malrajtigon",
    "Konfirmi malrajtigon",
    "Rezigni",
    "Mane startigi",
    "Malrajtigi nur:",
    "Ne malrajtigi nek haltigi:",
    "Daŭre malrajtigita. Ĝiaj konektoj fermiĝis kaj la alia relajso konservis la saman procezon.",
    "Nekonfirmita rezulto. Unue legu la nunan staton. La peto ne estos resendita.",
    "Agnoski la legadon",
    "Starto petita. Atingo ne estas kontrolita.",
    "La nuna stato ne haveblas.",
    "Haltigita",
    "Startanta",
    "Procezo aktiva",
    "Haltanta",
    "Malrajtigo registrita; la stato ne konfirmas fermon de la malnovaj konektoj",
    "Malsukcesa",
    "Nehavebla",
  ],
};
const t = computed(() => copy[props.locale]);
const states = [
  "stopped",
  "starting",
  "running",
  "stopping",
  "retired",
  "failed",
  "unavailable",
] as const;
type State = (typeof states)[number];
type Service = {
  slot: NamedSlot;
  host: string;
  state: State;
  revision: string;
};
type Pair = { port: number; version: number; services: [Service, Service] };
type Clock = { wall: number; mono: number };
type Scope = { actor: string; controller: AbortController; visibility: number };
type Review = { slot: NamedSlot; token: string; pair: Pair; at: Clock };
const pair = ref<Pair>();
const plan = ref<Review>();
const unknown = ref<NamedOutcome>();
const receipt = ref<{ host: string; kind: "retired" | "start_requested" }>();
const seen = ref(false);
const busy = ref(false);
const acknowledgedRead = ref(false);
const confirmButton = ref<HTMLButtonElement>();
const receiptLine = ref<HTMLElement>();
let operation = new AbortController();
let visibility = 0;
let foregroundRead: Scope | undefined;
let expires: ReturnType<typeof setTimeout> | undefined;
const hashed = /^[a-f0-9]{64}$/;
const revision = /^[a-f0-9]{32}$/;
const host =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const port = (x: unknown) =>
  typeof x === "number" && Number.isInteger(x) && x >= 1024 && x <= 65535;
const visible = () => document.visibilityState !== "hidden";
const key = () => props.owner + ":" + props.session;
const clock = (): Clock => ({ wall: Date.now(), mono: performance.now() });
function fresh(at: Clock) {
  const now = clock(),
    a = now.wall - at.wall,
    b = now.mono - at.mono;
  return a >= 0 && b >= 0 && Math.max(a, b) < localPreviewWindow;
}
function parsePair(raw: unknown): Pair | undefined {
  if (!raw || typeof raw !== "object") return;
  const v = raw as Record<string, unknown>;
  if (
    !port(v.port) ||
    typeof v.version !== "number" ||
    !Number.isSafeInteger(v.version) ||
    v.version < 1 ||
    !Array.isArray(v.services) ||
    v.services.length !== 2
  )
    return;
  const roles = v.services.map((s, i): Service | undefined => {
    const slot = i === 0 ? "a" : "b";
    if (
      !s ||
      s.slot !== slot ||
      typeof s.host !== "string" ||
      s.host.length > 253 ||
      !host.test(s.host) ||
      !states.includes(s.state)
    )
      return;
    const inactive = s.state === "retired" || s.state === "unavailable";
    if (
      inactive
        ? s.revision !== undefined && s.revision !== ""
        : typeof s.revision !== "string" || !revision.test(s.revision)
    )
      return;
    return { slot, host: s.host, state: s.state, revision: s.revision ?? "" };
  });
  if (!roles[0] || !roles[1] || roles[0].host === roles[1].host) return;
  return {
    port: v.port as number,
    version: v.version,
    services: [roles[0], roles[1]],
  };
}
const idx = (slot: NamedSlot) => (slot === "a" ? 0 : 1);
const other = (slot: NamedSlot) => 1 - idx(slot);
const same = (a: Pair, b: Pair) =>
  a.version === b.version &&
  a.port === b.port &&
  a.services.every(
    (s, i) =>
      s.host === b.services[i]!.host &&
      s.state === b.services[i]!.state &&
      s.revision === b.services[i]!.revision,
  );
const canReview = (v: Pair) => v.services.every((s) => s.state === "running");
const canStart = (s: Service) => s.state === "stopped" || s.state === "failed";
function clearPlan() {
  clearTimeout(expires);
  expires = undefined;
  plan.value = undefined;
}
function readScope(): Scope | undefined {
  if (!visible() || !hashed.test(props.owner) || !hashed.test(props.session))
    return;
  if (managementHeaders(route)["X-Happy-Session"] !== props.session) return;
  return { actor: key(), controller: operation, visibility };
}
function own(s: Scope) {
  return (
    key() === s.actor &&
    operation === s.controller &&
    !s.controller.signal.aborted
  );
}
function sameAuthority(s: Scope) {
  return (
    own(s) && managementHeaders(route)["X-Happy-Session"] === props.session
  );
}
function valid(s: Scope) {
  return sameAuthority(s) && visibility === s.visibility && visible();
}
async function request(s: Scope, body?: Record<string, unknown>) {
  const headers = managementHeaders(route);
  if (!valid(s) || headers["X-Happy-Session"] !== props.session) throw Error();
  return fetch("/api/" + route, {
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal: AbortSignal.any([s.controller.signal, AbortSignal.timeout(10_000)]),
    headers: {
      ...headers,
      "X-Happy-Owner": props.owner,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    method: body ? "POST" : "GET",
    body: body ? JSON.stringify(body) : undefined,
  });
}
// A 202 cannot grant a preview, acknowledge a retirement, or substitute for
// a fresh manual observation after an uncertain operation.
const complete = (r: Response) => r.ok && r.status === 200 && !r.redirected;
async function observe(s: Scope) {
  const r = await request(s);
  const result = complete(r) ? parsePair(await r.json()) : undefined;
  if (!valid(s)) return;
  if (result) seen.value = true;
  // A durable retirement advances the ledger once. A contradictory read
  // cannot authorize a restart, another preview or dismissal of uncertainty.
  // The sibling's worker state and revision, however, can legitimately change.
  const saved =
    outstanding?.actor === s.actor ? outstanding.retired : undefined;
  if (
    result &&
    saved &&
    (result.port !== saved.port ||
      result.version !== saved.version ||
      result.services[idx(saved.slot)]!.host !== saved.host ||
      result.services[idx(saved.slot)]!.state !== "retired" ||
      result.services[other(saved.slot)]!.host !== saved.otherHost)
  ) {
    pair.value = undefined;
    return;
  }
  pair.value = result;
  return result;
}
async function refresh(manual = true) {
  const s = readScope();
  if (!s || busy.value) return;
  busy.value = true;
  clearPlan();
  acknowledgedRead.value = false;
  try {
    if (await observe(s)) {
      if (valid(s) && manual && unknown.value) acknowledgedRead.value = true;
    }
  } catch {
    if (valid(s)) pair.value = undefined;
  } finally {
    if (own(s)) busy.value = false;
  }
}
function reset() {
  foregroundRead = undefined;
  operation.abort();
  operation = new AbortController();
  clearPlan();
  pair.value = undefined;
  receipt.value = undefined;
  seen.value = false;
  busy.value = false;
  acknowledgedRead.value = false;
  const actor = key();
  if (outstanding?.actor !== actor) outstanding = { actor };
  unknown.value = outstanding.value;
  void refresh(false);
}
function visibilityChanged() {
  visibility++;
  clearPlan();
  pair.value = undefined;
  acknowledgedRead.value = false;
  foregroundRead = readScope();
  drainForegroundRead();
}
function drainForegroundRead() {
  if (busy.value || !foregroundRead) return;
  const s = foregroundRead;
  foregroundRead = undefined;
  // A foreground observation must never acknowledge an unknown mutation.
  if (valid(s)) void refresh(false);
}
watch(() => [props.owner, props.session], reset, { flush: "sync" });
watch(busy, drainForegroundRead, { flush: "post" });
onMounted(() => {
  document.addEventListener("visibilitychange", visibilityChanged);
  reset();
});
onUnmounted(() => {
  foregroundRead = undefined;
  document.removeEventListener("visibilitychange", visibilityChanged);
  operation.abort();
  clearPlan();
});
function acknowledge() {
  if (busy.value || !unknown.value || !acknowledgedRead.value || !readScope())
    return;
  if (outstanding?.actor === key()) outstanding.value = undefined;
  unknown.value = undefined;
  acknowledgedRead.value = false;
}
async function review(slot: NamedSlot) {
  const s = readScope(),
    before = pair.value,
    at = clock();
  if (!s || !before || !canReview(before) || busy.value || unknown.value)
    return;
  clearPlan();
  receipt.value = undefined;
  busy.value = true;
  let ready: Review | undefined;
  try {
    const now = await observe(s);
    if (!now || !valid(s) || !same(before, now) || !fresh(at)) return;
    const q = await request(s, {
      action: "preview-retirement",
      slot,
      version: now.version,
    });
    if (!complete(q)) return;
    const v = await q.json();
    if (
      !valid(s) ||
      !fresh(at) ||
      v.status !== "preview" ||
      typeof v.preview !== "string" ||
      !/^[A-Z2-7]{26}$/.test(v.preview) ||
      v.slot !== slot ||
      v.port !== now.port ||
      v.host !== now.services[idx(slot)]!.host ||
      v.otherHost !== now.services[other(slot)]!.host
    )
      return;
    plan.value = { slot, token: v.preview, pair: now, at };
    ready = plan.value;
    expires = setTimeout(
      clearPlan,
      Math.min(
        localPreviewWindow - (Date.now() - at.wall),
        localPreviewWindow - (performance.now() - at.mono),
      ),
    );
  } catch {
    if (valid(s)) clearPlan();
  } finally {
    if (own(s)) {
      busy.value = false;
      // A disabled native button cannot receive focus before this render.
      if (ready) {
        await nextTick();
        if (
          valid(s) &&
          !busy.value &&
          plan.value === ready &&
          fresh(ready.at)
        ) {
          confirmButton.value?.focus?.();
        }
      }
    }
  }
}
async function mutate(action: "start" | "retire", slot: NamedSlot) {
  const s = readScope(),
    before = pair.value,
    reviewed = plan.value;
  if (busy.value || unknown.value) return;
  clearPlan(); // discard before any asynchronous read or use; never replay
  if (
    !s ||
    !before ||
    (action === "retire" &&
      (!reviewed || reviewed.slot !== slot || !fresh(reviewed.at)))
  )
    return;
  busy.value = true;
  receipt.value = undefined;
  acknowledgedRead.value = false;
  try {
    const current = await observe(s);
    if (!current || !valid(s) || !same(before, current)) return;
    const target = current.services[idx(slot)]!;
    if (
      action === "retire" &&
      (!reviewed ||
        !fresh(reviewed.at) ||
        !same(reviewed.pair, current) ||
        !canReview(current))
    )
      return;
    if (action === "start" && !canStart(target)) return;
    const used: NamedOutcome = { action, slot, host: target.host };
    if (outstanding?.actor !== s.actor) return;
    outstanding.value = used;
    unknown.value = used;
    const response = await request(
      s,
      action === "retire"
        ? { action, slot, preview: reviewed!.token, confirm: true }
        : {
            action,
            slot,
            version: current.version,
            revision: target.revision,
            confirm: true,
          },
    );
    const v = complete(response) ? await response.json() : undefined;
    // Visibility expires previews and snapshots, not the exact reply to an
    // already dispatched retirement under the same authenticated operator.
    const receiptCurrent = action === "retire" ? sameAuthority(s) : valid(s);
    if (!receiptCurrent || !v || v.slot !== slot) return;
    if (
      action === "retire" &&
      (v.status === "unconfirmed" || v.status === "retired") &&
      v.host === target.host &&
      v.durable === true &&
      outstanding?.actor === s.actor
    ) {
      outstanding.retired = {
        slot,
        host: target.host,
        otherHost: current.services[other(slot)]!.host,
        port: current.port,
        version: current.version + 1,
      };
      pair.value = undefined;
      if (v.status === "unconfirmed") {
        const partial: NamedOutcome = { ...used, durable: true };
        outstanding.value = partial;
        unknown.value = partial;
        return;
      }
    }
    const kind =
      action === "start" && v.status === "start_requested"
        ? "start_requested"
        : action === "retire" &&
            v.status === "retired" &&
            v.host === target.host &&
            v.durable === true &&
            v.drained === true &&
            v.workerStopped === true &&
            v.sameSiblingObserved === true
          ? "retired"
          : undefined;
    if (!kind) return;
    if (outstanding?.actor === s.actor) outstanding.value = undefined;
    unknown.value = undefined;
    receipt.value = { host: target.host, kind };
    // If visibility moved, only the queued foreground read may refresh it.
    if (!valid(s)) return;
    try {
      await observe(s);
    } catch {
      if (valid(s)) pair.value = undefined;
    }
  } catch {
    // An HTTP refusal, lost or unparseable mutation response does not prove which work ran.
  } finally {
    if (own(s)) busy.value = false;
    await nextTick();
    if (valid(s) && (unknown.value || receipt.value))
      receiptLine.value?.focus?.();
  }
}

const retirements = computed<FRPRetirementLink[]>(() => {
  const entry = pair.value;
  if (!entry || !canReview(entry) || busy.value || plan.value || unknown.value)
    return [];
  const s = readScope();
  if (!s) return [];
  return entry.services.map<FRPRetirementLink>((service) => ({
    target: `frp-named-preview-${service.slot}`,
    title: t.value[0]!,
    port: entry.port,
    service: service.host,
    sibling: entry.services[other(service.slot)]!.host,
    current: (owner, session) =>
      owner === props.owner &&
      session === props.session &&
      valid(s) &&
      pair.value === entry,
  }));
});
defineExpose({ retirements });
</script>

<template>
  <section
    v-if="seen || unknown"
    id="frp-named-pane"
    class="surface"
    aria-labelledby="frp-named-heading"
  >
    <h2 id="frp-named-heading">{{ t[0] }}</h2>
    <p>{{ t[1] }}</p>
    <button
      id="frp-named-refresh"
      type="button"
      :disabled="busy"
      @click="refresh()"
    >
      {{ t[2] }}
    </button>
    <p
      v-if="unknown || receipt"
      id="frp-named-receipt"
      ref="receiptLine"
      tabindex="-1"
      role="status"
    >
      <code>{{ unknown?.host || receipt?.host }}</code
      >:
      {{
        unknown
          ? unknown.durable
            ? partialDurable[props.locale]
            : t[10]
          : receipt?.kind === "retired"
            ? t[9]
            : t[12]
      }}
    </p>
    <button
      v-if="unknown && acknowledgedRead"
      id="frp-named-ack"
      type="button"
      :disabled="busy"
      @click="acknowledge"
    >
      {{ t[11] }}
    </button>
    <p v-if="!pair" role="status">{{ t[13] }}</p>
    <template v-else>
      <p>
        <code>127.0.0.1:{{ pair.port }}</code>
      </p>
      <ul class="fields">
        <li v-for="service in pair.services" :key="service.slot">
          <strong>{{ service.slot.toUpperCase() }}</strong> ·
          <code>{{ service.host }}</code> ·
          {{ t[14 + states.indexOf(service.state)] }}
          <button
            v-if="!plan && !unknown && canStart(service)"
            :id="'frp-named-start-' + service.slot"
            type="button"
            :disabled="busy"
            @click="mutate('start', service.slot)"
          >
            {{ t[6] }}
          </button>
          <button
            v-if="!plan && !unknown && canReview(pair)"
            :id="'frp-named-preview-' + service.slot"
            type="button"
            :disabled="busy"
            @click="review(service.slot)"
          >
            {{ t[3] }}
          </button>
        </li>
      </ul>
      <p
        v-if="!plan && !unknown && !receipt && !canReview(pair)"
        id="frp-named-retirement-prerequisite"
      >
        {{ retirementPrerequisite[props.locale] }}
      </p>
      <div v-if="plan" id="frp-named-review" role="status">
        <p>
          {{ t[7] }} <code>{{ plan.pair.services[idx(plan.slot)].host }}</code>
        </p>
        <p>
          {{ t[8] }}
          <code>{{ plan.pair.services[other(plan.slot)].host }}</code>
        </p>
        <button
          id="frp-named-confirm"
          ref="confirmButton"
          type="button"
          :disabled="busy"
          @click="mutate('retire', plan.slot)"
        >
          {{ t[4] }}
        </button>
        <button type="button" :disabled="busy" @click="clearPlan">
          {{ t[5] }}
        </button>
      </div>
    </template>
  </section>
</template>
