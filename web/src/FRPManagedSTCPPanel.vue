<script lang="ts">
// The same app can unmount the whole dashboard between dispatch and receipt.
// Retain one non-replayable intent, never the preview, body or a success view.
type ManagedIntent = {
  owner: string;
  session: string;
  digest: string;
  service: string;
  otherService: string;
  port: number;
  version: number;
};
let unresolvedRetirement: ManagedIntent | undefined;
let pendingEnrollment:
  | (ManagedIntent & { identityVersion?: number })
  | undefined;
</script>
<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import FRPManagedSTCPSetup from "./FRPManagedSTCPSetup.vue";
import { managementHeaders } from "./api";
import type { Locale } from "./preferences";
import type { FRPRetirementLink } from "./frp-dashboard";

const props = defineProps<{
  owner: string;
  session: string;
  identityVersion?: number;
  locale: Locale;
}>();
const route = "frp-peer/managed-stcp";
const copy: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "本机受管 STCP",
    "只管理下方已批准的服务，不会停止整个中继。",
    "初始化本机记录",
    "启动本机监听",
    "只撤销这项服务",
    "预览",
    "确认",
    "取消",
    "刷新状态",
    "已绑定本机端口，尚未验证服务可达。",
    "已保存撤销记录，不代表旧连接已经关闭。",
    "已撤销该服务并关闭旧连接。",
    "结果未确认。请刷新状态，操作不会自动重发。",
    "监听已结束。",
    "保留撤销记录并恢复监听",
    "批准的撤销目标",
    "不在撤销范围内",
    "继续保持撤销",
    "可重新连接（尚未验证可达）",
  ],
  "zh-Hant": [
    "本機受管 STCP",
    "只管理下方已核准的服務，不會停止整個中繼。",
    "初始化本機記錄",
    "啟動本機監聽",
    "只撤銷這項服務",
    "預覽",
    "確認",
    "取消",
    "重新整理狀態",
    "已繫結本機連接埠，尚未驗證服務可達。",
    "已儲存撤銷記錄，不代表舊連線已關閉。",
    "已撤銷該服務並關閉舊連線。",
    "結果未確認。請重新整理狀態，不會自動重送。",
    "監聽已結束。",
    "保留撤銷記錄並恢復監聽",
    "已核准的撤銷目標",
    "不在撤銷範圍內",
    "繼續保持撤銷",
    "可重新連線（尚未驗證可達性）",
  ],
  "lzh-Hant": [
    "本機所管 STCP",
    "惟治下列已允之役，不停全驛。",
    "始立本簿",
    "啟本機之聽",
    "惟撤此役",
    "預覽",
    "確認",
    "作罷",
    "重閱",
    "本機已聽，未驗其通。",
    "撤役已記，未證舊接盡絕。",
    "已撤此役，舊接已絕。",
    "未能確知。請重閱，不復發令。",
    "聽已止。",
    "存撤役之記而復聽",
    "所准撤之役",
    "不在撤列",
    "仍撤之役",
    "可復接之役（未驗其通）",
  ],
  en: [
    "Local managed STCP",
    "Only the approved service below can be retired. The relay stays up.",
    "Initialize local records",
    "Start local listener",
    "Retire only this service",
    "Review",
    "Confirm",
    "Cancel",
    "Refresh status",
    "Local port bound. Service reachability has not been checked.",
    "Retirement recorded. This does not prove old connections closed.",
    "Service retired and its old connections closed.",
    "Outcome unconfirmed. Refresh the status. No request will be repeated automatically.",
    "Listener stopped.",
    "Resume listener with retirement preserved",
    "Approved retirement target",
    "Outside the retirement scope",
    "Remains retired",
    "Eligible to reconnect (reachability not verified)",
  ],
  fr: [
    "STCP local géré",
    "Seul le service approuvé peut être retiré. Le relais reste actif.",
    "Initialiser le registre",
    "Démarrer l’écoute locale",
    "Retirer uniquement ce service",
    "Vérifier",
    "Confirmer",
    "Annuler",
    "Actualiser",
    "Port local lié. L’accès au service n’est pas vérifié.",
    "Retrait enregistré, sans preuve de fermeture des anciennes connexions.",
    "Service retiré et anciennes connexions fermées.",
    "Résultat non confirmé. Actualisez l’état. Aucun renvoi automatique.",
    "Écoute terminée.",
    "Reprendre l’écoute en conservant le retrait",
    "Service dont le retrait est approuvé",
    "Hors du périmètre du retrait",
    "Reste retiré",
    "Reconnexion autorisée (accès non vérifié)",
  ],
  eo: [
    "Loka administrata STCP",
    "Nur la aprobita servo estas retirebla. La relajso plu funkcias.",
    "Komenci lokan registron",
    "Komenci lokan aŭskultadon",
    "Revoki nur ĉi tiun servon",
    "Revizii",
    "Konfirmi",
    "Nuligi",
    "Relegi staton",
    "Loka pordo ligita. Atingeblo ne estas kontrolita.",
    "Revoko registrita. Fermo de malnovaj konektoj ne estas pruvita.",
    "Servo revokita kaj antaŭaj konektoj fermitaj.",
    "Rezulto nekonfirmita. Relegu la staton. Neniu aŭtomata resendo.",
    "Aŭskultado ĉesis.",
    "Reaŭskulti konservante la revokon",
    "Aprobita celo de revoko",
    "Ekster la amplekso de la revoko",
    "Restas revokita",
    "Rekonekto permesata (atingeblo nekontrolita)",
  ],
};
const t = computed(() => copy[props.locale]);
type State = {
  service: string;
  otherService: string;
  digest: string;
  port: number;
  version: number;
  status: string;
};
type Action = "enroll" | "start" | "retire";
const state = ref<State>();
// This mounted owner may retain the canonical non-secret saved mapping,
// never a token or an open plan. Hiding still destroys the setup controls.
let preparedWire = "";
const setup = ref<{
  pins: string[];
  saved?: string;
  verifiedWire?: string;
  remember: (wire: string) => void;
}>();
const review = ref<{
  action: Action;
  token: string;
  at: number;
  mono: number;
}>();
const message = ref<number>();
const busy = ref(false);
const retryRead = ref(false);
let observedOwner = false;
function dropPair() {
  preparedWire = "";
  state.value = undefined;
  setup.value = undefined;
  message.value = undefined;
  retryRead.value = false;
  observedOwner = false;
  retired = undefined;
}
const action = computed<Action | undefined>(() => {
  switch (state.value?.status) {
    case "new":
      return "enroll";
    case "resume":
    case "enrolled":
      return "start";
    case "bound":
      return "retire";
    default:
      return undefined;
  }
});
const title = computed(
  () =>
    t.value[
      state.value?.status === "resume"
        ? 14
        : action.value === "enroll"
          ? 2
          : action.value === "start"
            ? 3
            : 4
    ],
);
let scope = new AbortController();
let timer: ReturnType<typeof setTimeout> | undefined;
// A detached button must not consume or dismiss a replacement review,
// even when the action and both service names are unchanged.
const reviewActions = computed(() => {
  const shown = review.value;
  return {
    confirm: () => {
      if (shown && review.value === shown) return send("confirm");
    },
    cancel: () => {
      if (shown && review.value === shown) dismiss();
    },
  };
});
function dismiss() {
  clearTimeout(timer);
  review.value = undefined;
}
// Keep the exact POST response for this mounted owner session. After a
// lost reply only a full, same-run receipt can supplement the ledger.
let retired: State | undefined;
// A lost enroll reply and a read still showing "new" cannot establish
// that the original initialization never reached the owner controller.
let detachedSession = "";
let receiving = false;
let refreshAfterReceipt = false;
function valid(c: AbortController) {
  return document.visibilityState !== "hidden" && sameOwner(c);
}
function sameOwner(c: AbortController) {
  return (
    c === scope &&
    props.session !== detachedSession &&
    !c.signal.aborted &&
    /^https:\/\/127\.0\.0\.1:\d+$/.test(window.location.origin) &&
    /^[a-f0-9]{64}$/.test(props.owner) &&
    /^[a-f0-9]{64}$/.test(props.session) &&
    managementHeaders(route)["X-Happy-Session"] === props.session
  );
}
function shape(s: State) {
  return (
    s &&
    typeof s.service === "string" &&
    s.service.length > 0 &&
    s.service.length <= 128 &&
    typeof s.otherService === "string" &&
    s.otherService.length > 0 &&
    s.otherService.length <= 128 &&
    s.otherService !== s.service &&
    typeof s.digest === "string" &&
    /^[a-f0-9]{64}$/.test(s.digest) &&
    s.digest !== "0".repeat(64) &&
    Number.isInteger(s.port) &&
    s.port >= 1024 &&
    s.port <= 65535 &&
    Number.isSafeInteger(s.version) &&
    s.version > 0
  );
}
function sameScope(result: State, before: Omit<State, "status">) {
  return (
    shape(result) &&
    result.service === before.service &&
    result.otherService === before.otherService &&
    result.port === before.port &&
    result.digest === before.digest
  );
}
function fresh(plan: NonNullable<typeof review.value>) {
  const wall = Date.now() - plan.at,
    mono = performance.now() - plan.mono;
  return wall >= 0 && mono >= 0 && Math.max(wall, mono) < 55000;
}
async function retirementReceipt(
  response: Response,
  before: State,
): Promise<State> {
  // Match fileServerJSON's complete ManagedSTCPResult, including Go's
  // string escaping. A generic OK or a ledger snapshot cannot prove closure.
  const { service, otherService, digest, port } = before;
  const expected = {
    status: "retired",
    service,
    otherService,
    digest,
    version: before.version + 1,
    port,
  };
  exactReceiptWire(response, expected, await response.text());
  return expected;
}
function exactReceiptWire(
  response: Response,
  expected: State & { receipt?: State },
  raw: string,
) {
  const wire = JSON.stringify(expected).replace(
    /[&<>\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  if (
    !shape(expected) ||
    response.status !== 200 ||
    response.headers.get("Content-Type") !== "application/json" ||
    response.headers.get("Content-Length") !==
      String(new TextEncoder().encode(wire).length) ||
    raw !== wire
  )
    throw Error();
}
async function readManagedState(response: Response) {
  const raw = await response.text();
  const result = JSON.parse(raw);
  if (result?.status === "stopped" && unresolvedRetirement) {
    // A reaped helper reports the original approval revision, not the
    // incremented ledger revision. This is NOT a retirement receipt.
    const { service, otherService, digest, version, port } =
      unresolvedRetirement;
    exactReceiptWire(
      response,
      { status: "stopped", service, otherService, digest, version, port },
      raw,
    );
  }
  if (result?.status === "resume") {
    // readOrdinary counts 1 + the number of retired entries, with exactly
    // two slots here. Only version 2 leaves the approved sibling eligible.
    if (
      !shape(result) ||
      ![2, 3].includes(result.version) ||
      Object.keys(result).length !== 6
    )
      throw Error();
  }
  if (result && Object.hasOwn(result, "receipt")) {
    if (!shape(result) || result.status !== "recorded" || result.version < 2)
      throw Error();
    const { service, otherService, digest, version, port } = result;
    const pair = { service, otherService, digest, version, port };
    exactReceiptWire(
      response,
      {
        status: "recorded",
        ...pair,
        receipt: { status: "retired", ...pair },
      },
      raw,
    );
  }
  return { result, raw };
}
async function send(kind: "read" | "review" | "confirm") {
  const c = scope,
    before = state.value,
    selected = action.value,
    plan = review.value;
  if (busy.value || !valid(c)) return;
  if (kind !== "read" && (!before || !selected || unresolvedRetirement)) return;
  if (
    kind === "confirm" &&
    (!plan || plan.action !== selected || !fresh(plan))
  ) {
    dismiss();
    return;
  }
  dismiss();
  busy.value = true;
  const at = Date.now(),
    mono = performance.now();
  try {
    const body =
      kind === "read"
        ? undefined
        : JSON.stringify({
            action: selected,
            ...(kind === "confirm"
              ? { confirm: true, preview: plan!.token }
              : {}),
          });
    const retiring = kind === "confirm" && selected === "retire";
    // All three owner mutations can outlive a background transition.
    // Wait for the dispatched request before a foreground ledger read.
    const enrolling = kind === "confirm" && selected === "enroll";
    if (kind === "confirm") receiving = true;
    if (retiring) retired = undefined;
    const signal = AbortSignal.any([
      c.signal,
      AbortSignal.timeout(kind === "confirm" ? 48000 : 10000),
    ]);
    if (enrolling || retiring) {
      const { service, otherService, port, digest, version } = before!;
      const intent = {
        owner: props.owner,
        session: props.session,
        service,
        otherService,
        port,
        digest,
        version,
      };
      if (enrolling)
        pendingEnrollment = {
          ...intent,
          identityVersion: props.identityVersion,
        };
      else unresolvedRetirement = intent;
    }
    const request = fetch("/api/" + route, {
      method: body ? "POST" : "GET",
      body,
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      signal,
      headers: {
        ...managementHeaders(route),
        "X-Happy-Owner": props.owner,
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
    });
    // A fresh login may lose the very first transport before any pair was
    // observed. Offer only a GET, never a presumed resume or an old review.
    const initialRead =
      kind === "read" && !observedOwner && !unresolvedRetirement;
    let response: Response;
    try {
      response = await request;
    } catch (error) {
      if (initialRead && valid(c)) retryRead.value = true;
      throw error;
    }
    if (initialRead && valid(c)) retryRead.value = false;
    if ([401, 403, 404, 409].includes(response.status)) {
      if (c !== scope || c.signal.aborted) return;
      if (!retiring) refreshAfterReceipt = false;
      dropPair();
      if (!sameOwner(c)) return;
      // The native owner route may be temporarily unavailable after a
      // session handoff. Only its own conflict permits a manual reread.
      if (response.status === 409) {
        const wire = '{"code":"frp_managed_control_refused"}';
        if (
          response.headers.get("Content-Type") === "application/json" &&
          response.headers.get("Content-Length") === String(wire.length) &&
          (await response.text()) === wire &&
          !signal.aborted &&
          sameOwner(c)
        ) {
          // The exact refusal settles this request even when hidden. Only
          // a fresh foreground read can make the next review available.
          if (enrolling) pendingEnrollment = undefined;
          if (retiring) unresolvedRetirement = undefined;
          observedOwner = true;
          if (document.visibilityState === "hidden") return;
          retryRead.value = true;
        }
      }
      return;
    }
    if (!response.ok) throw Error();
    const read =
      kind === "read" || enrolling
        ? await readManagedState(response)
        : undefined;
    const result = retiring
      ? await retirementReceipt(response, before!)
      : read
        ? read.result
        : await response.json();
    if (signal.aborted) throw Error();
    if (retiring && sameOwner(c)) {
      retired = result;
      unresolvedRetirement = undefined;
    }
    if (kind === "confirm" && refreshAfterReceipt) return;
    if (!valid(c)) return;
    if (kind === "read") {
      const previousWire = preparedWire;
      preparedWire = "";
      const enrollment = pendingEnrollment;
      if (enrollment) {
        // Navigation can abort the original response before the owner has
        // committed. Only an exact view of the same registration can unlock.
        const { status, version } = result;
        const current =
          ["enrolled", "bound", "stopped"].includes(status) &&
          version === enrollment.version;
        const advanced =
          ["resume", "recorded"].includes(status) &&
          [2, 3].includes(version) &&
          version > enrollment.version;
        if ((!current && !advanced) || !sameScope(result, enrollment))
          throw Error();
        if (!result.receipt) {
          // All six fields are bound above. Round-trip the received key order
          // to reject duplicate fields without depending on object ordering.
          if (Object.keys(result).length !== 6) throw Error();
          exactReceiptWire(response, result, read!.raw);
        }
        pendingEnrollment = undefined;
      }
      const intent = unresolvedRetirement;
      if (
        intent &&
        result.status === "stopped" &&
        sameScope(result, intent) &&
        result.version === intent.version
      ) {
        // Keep the original intent locked. Only an exact retirement receipt
        // can resolve it; listener exit alone says nothing about the ledger.
        retired = undefined;
        retryRead.value = false;
        state.value = result;
        message.value = 12;
        return;
      }
      if (intent) {
        // A read can overtake a lost POST. Even "bound" must not reopen
        // retirement. Match the full receipt already checked by readManagedState.
        if (
          result.status !== "recorded" ||
          !sameScope(result, intent) ||
          result.version !== intent.version + 1
        ) {
          state.value = undefined;
          message.value = undefined;
          retryRead.value = true;
          return;
        }
        if (result.receipt) unresolvedRetirement = undefined;
      }
      if (result.status === "prepare" || result.status === "prepared") {
        if (
          !Array.isArray(result.pins) ||
          result.pins.length !== 5 ||
          new Set(result.pins).size !== 5 ||
          !result.pins.every(
            (pin: unknown) =>
              typeof pin === "string" && /^[a-f0-9]{64}$/.test(pin),
          )
        )
          throw Error();
        if (
          result.status === "prepared" &&
          !(
            typeof result.digest === "string" &&
            /^[a-f0-9]{64}$/.test(result.digest)
          )
        )
          throw Error();
        dropPair();
        if (
          previousWire &&
          result.status === "prepared" &&
          response.status === 200 &&
          response.headers.get("Content-Type") === "application/json" &&
          response.headers.get("Content-Length") ===
            String(previousWire.length) &&
          read?.raw === previousWire
        )
          preparedWire = previousWire;
        setup.value = {
          pins: result.pins,
          saved: result.status === "prepared" ? result.digest : undefined,
          verifiedWire: preparedWire || undefined,
          remember(wire: string) {
            if (!valid(c) || !setup.value) return;
            preparedWire = wire;
            if (!wire) setup.value.verifiedWire = undefined;
          },
        };
        return;
      }
      if (
        !shape(result) ||
        ![
          "new",
          "enrolled",
          "resume",
          "bound",
          "recorded",
          "stopped",
          "unconfirmed",
        ].includes(result.status)
      )
        throw Error();
      if (
        retired &&
        (result.status !== "recorded" ||
          result.version !== retired.version ||
          !sameScope(result, retired))
      )
        retired = undefined;
      observedOwner = true;
      retryRead.value = false;
      state.value = result;
      message.value =
        retired || result.receipt
          ? 11
          : result.status === "bound"
            ? 9
            : result.status === "recorded" || result.status === "resume"
              ? 10
              : result.status === "unconfirmed"
                ? 12
                : result.status === "stopped"
                  ? 13
                  : undefined;
    } else if (kind === "review") {
      if (
        !sameScope(result, before!) ||
        result.status !== "preview" ||
        (before!.status === "resume" && Object.keys(result).length !== 7) ||
        result.version !== before!.version ||
        typeof result.preview !== "string" ||
        !/^[A-Za-z0-9_-]{20,64}$/.test(result.preview)
      )
        throw Error();
      const next = { action: selected!, token: result.preview, at, mono };
      if (!fresh(next)) return;
      review.value = next;
      timer = setTimeout(
        dismiss,
        55000 - Math.max(Date.now() - at, performance.now() - mono),
      );
    } else {
      const expected =
        selected === "enroll"
          ? "enrolled"
          : selected === "start"
            ? "bound"
            : "retired";
      if (
        result.status !== expected ||
        !sameScope(result, before!) ||
        result.version !== before!.version + (selected === "retire" ? 1 : 0)
      )
        throw Error();
      if (enrolling) {
        if (Object.keys(result).length !== 6) throw Error();
        exactReceiptWire(response, result, read!.raw);
        pendingEnrollment = undefined;
      }
      const resumed = before!.status === "resume";
      state.value = {
        ...before!,
        version: result.version,
        status: resumed ? "recorded" : expected,
      };
      message.value = resumed
        ? 10
        : selected === "retire"
          ? 11
          : selected === "start"
            ? 9
            : undefined;
    }
  } catch {
    if (
      valid(c) &&
      kind === "read" &&
      (observedOwner || unresolvedRetirement || pendingEnrollment)
    ) {
      state.value = undefined;
      message.value = undefined;
      retryRead.value = true;
    } else if (valid(c) && state.value) {
      state.value = { ...state.value, status: "unconfirmed" };
      message.value = 12;
    }
  } finally {
    if (c === scope) {
      busy.value = false;
      receiving = false;
      if (refreshAfterReceipt) {
        refreshAfterReceipt = false;
        reset();
      }
    }
  }
}
function reset() {
  if (
    pendingEnrollment &&
    (pendingEnrollment.session !== props.session ||
      pendingEnrollment.identityVersion !== props.identityVersion ||
      pendingEnrollment.owner !== props.owner)
  ) {
    if (
      pendingEnrollment.session === props.session &&
      pendingEnrollment.owner !== props.owner
    )
      detachedSession = props.session;
    pendingEnrollment = undefined;
  }
  if (unresolvedRetirement?.session !== props.session) {
    unresolvedRetirement = undefined;
  } else if (unresolvedRetirement.owner !== props.owner) {
    detachedSession = props.session;
    unresolvedRetirement = undefined;
  }
  scope.abort();
  scope = new AbortController();
  if (!sameOwner(scope)) preparedWire = "";
  dismiss();
  busy.value = false;
  retryRead.value = false;
  state.value = undefined;
  setup.value = undefined;
  message.value = undefined;
  if (valid(scope)) void send("read");
}
function visibilityChanged() {
  if (!receiving) return reset();
  // Clear controls and snapshots, not a dispatched start or retirement.
  // Wait for it before issuing a single foreground GET; never replay the POST.
  dismiss();
  state.value = undefined;
  message.value = undefined;
  refreshAfterReceipt = true;
}
watch(
  () => [props.owner, props.session, props.identityVersion] as const,
  () => {
    if (props.session !== detachedSession) detachedSession = "";
    receiving = refreshAfterReceipt = false;
    dropPair();
    reset();
  },
  { flush: "sync" },
);
onMounted(() => {
  document.addEventListener("visibilitychange", visibilityChanged);
  reset();
});
onUnmounted(() => {
  document.removeEventListener("visibilitychange", visibilityChanged);
  receiving = refreshAfterReceipt = false;
  retired = undefined;
  preparedWire = "";
  detachedSession = "";
  scope.abort();
  dismiss();
});

const retirements = computed<FRPRetirementLink[]>(() => {
  const entry = state.value,
    c = scope;
  if (
    !entry ||
    action.value !== "retire" ||
    busy.value ||
    review.value ||
    !valid(c)
  )
    return [];
  return [
    {
      target: "stcp-review",
      title: t.value[0]!,
      port: entry.port,
      service: entry.service,
      sibling: entry.otherService,
      current: (owner, session) =>
        owner === props.owner &&
        session === props.session &&
        valid(c) &&
        state.value === entry,
    },
  ];
});
defineExpose({ retirements });
</script>
<template>
  <FRPManagedSTCPSetup
    v-if="setup"
    :pins="setup.pins"
    :saved="setup.saved"
    :verified-wire="setup.verifiedWire"
    @verified="setup.remember"
    :session="session"
    :owner="owner"
    :locale="locale"
  />
  <section v-else-if="retryRead" class="surface" aria-labelledby="stcp-heading">
    <h2 id="stcp-heading">{{ t[0] }}</h2>
    <p id="stcp-result" role="status">{{ t[12] }}</p>
    <button id="stcp-read" type="button" :disabled="busy" @click="send('read')">
      {{ t[8] }}
    </button>
  </section>
  <section v-else-if="state" class="surface" aria-labelledby="stcp-heading">
    <h2 id="stcp-heading">{{ t[0] }}</h2>
    <p v-if="state.status !== 'stopped'">{{ t[1] }}</p>
    <p>
      <code>127.0.0.1:{{ state.port }}</code>
    </p>
    <dl class="fields">
      <div>
        <dt>{{ t[15] }}</dt>
        <dd>
          <bdi id="stcp-target">{{ state.service }}</bdi>
        </dd>
      </div>
      <div>
        <dt>{{ t[16] }}</dt>
        <dd>
          <bdi id="stcp-other">{{ state.otherService }}</bdi>
        </dd>
      </div>
    </dl>
    <p>
      approved.json SHA-256: <code id="stcp-digest">{{ state.digest }}</code>
    </p>
    <p v-if="message !== undefined" id="stcp-result" role="status">
      {{
        state.status === "stopped" && message === 12
          ? t[13] + " " + t[12]
          : t[message]
      }}
    </p>
    <div class="actions">
      <template v-if="review">
        <div v-if="state.status === 'resume'">
          <strong>{{ title }}</strong>
          <dl class="fields">
            <div>
              <dt id="stcp-resume-retired-label">{{ t[17] }}</dt>
              <dd>
                <bdi id="stcp-resume-retired">{{ state.service }}</bdi>
              </dd>
            </div>
            <div v-if="state.version === 2">
              <dt id="stcp-resume-eligible-label">{{ t[18] }}</dt>
              <dd>
                <bdi id="stcp-resume-eligible">{{ state.otherService }}</bdi>
              </dd>
            </div>
          </dl>
        </div>
        <strong v-else
          >{{ title }}: <bdi>{{ state.service }}</bdi></strong
        >
        <button
          id="stcp-confirm"
          type="button"
          :disabled="busy"
          v-on="{ click: reviewActions.confirm }"
        >
          {{ t[6] }}
        </button>
        <button
          id="stcp-cancel"
          type="button"
          v-on="{ click: reviewActions.cancel }"
        >
          {{ t[7] }}
        </button>
      </template>
      <template v-else>
        <button
          v-if="action"
          id="stcp-review"
          type="button"
          :disabled="busy"
          @click="send('review')"
        >
          {{ t[5] }} · {{ title }}
        </button>
        <button
          id="stcp-read"
          type="button"
          :disabled="busy"
          @click="send('read')"
        >
          {{ t[8] }}
        </button>
      </template>
    </div>
  </section>
</template>

<style scoped>
bdi,
code {
  white-space: normal;
  overflow-wrap: anywhere;
}
</style>
