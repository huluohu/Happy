<script setup lang="ts">
import { computed, ref, onUnmounted } from "vue";
import { managementHeaders } from "./api";
import { selectClientPlan } from "./frp-client-plan";
import type { Locale } from "./preferences";
const props = defineProps<{
  pins: string[];
  saved?: string;
  verifiedWire?: string;
  owner: string;
  session: string;
  locale: Locale;
}>();
const copy: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "准备受管 STCP",
    "按已固定的客户端证书填写两个代理名，再选允许单独撤销的服务。此处只生成配置，不启动监听。",
    "代理名",
    "监听端口",
    "允许撤销",
    "核对配置",
    "核对并保存",
    "返回修改",
    "配置已生成，未启用。重启时移除准备参数，保留私有目录并使用下列摘要参数。",
    "保存结果未确认。可只读核对本次保存回执，不会重发保存请求。",
    "本机证书或配置不符合要求，请重新核对。",
    "仅允许撤销",
    "核对保存回执",
    "尚未查到与本次审核完全一致的回执。未重发保存请求。",
  ],
  "zh-Hant": [
    "準備受管 STCP",
    "按已固定的用戶端憑證填寫兩個代理名稱，再選可單獨撤銷的服務。只產生設定，不啟動監聽。",
    "代理名稱",
    "監聽連接埠",
    "允許撤銷",
    "核對設定",
    "確認並儲存",
    "返回修改",
    "設定已產生，尚未啟用。重新啟動時移除準備參數，保留私有目錄並使用下方摘要參數。",
    "儲存結果未確認。可唯讀核對本次回執，不會重送儲存請求。",
    "請重新核對本機憑證及設定。",
    "只允許撤銷",
    "核對儲存回執",
    "尚未查到與本次審核完全相符的回執。未重送儲存請求。",
  ],
  "lzh-Hant": [
    "備受管 STCP",
    "據已定之憑書，書二役之名，擇其一許撤。惟製其簿，未啟聽。",
    "役名",
    "聽埠",
    "允撤",
    "審其簿",
    "審定而存",
    "返改",
    "簿已成，未啟。重啟時去備簿之參，留私目，加下列參。",
    "存否未決。可閱此回執，不復發令。",
    "請復核憑書與所設。",
    "惟允撤",
    "核存簿回執",
    "未得合於所審之回執，未再發令。",
  ],
  en: [
    "Prepare managed STCP",
    "Match both proxy names to the pinned client certificates, then choose which service may be retired. Saving does not start a listener.",
    "Proxy name",
    "Listener port",
    "Allow retirement",
    "Review configuration",
    "Confirm and save",
    "Edit",
    "Configuration saved, not enabled. On restart remove the preparation flag, keep the private directory and use this digest flag.",
    "Save unconfirmed. Check the original receipt without resending the save.",
    "Check the local certificate files and settings.",
    "Only eligible for retirement",
    "Check save receipt",
    "No matching receipt confirmed. The save was not resubmitted.",
  ],
  fr: [
    "Préparer STCP géré",
    "Associez les noms aux certificats clients épinglés puis choisissez le seul service révocable. Aucun démarrage automatique.",
    "Nom du proxy",
    "Port d’écoute",
    "Autoriser le retrait",
    "Vérifier",
    "Confirmer et enregistrer",
    "Modifier",
    "Configuration enregistrée, inactive. Au redémarrage, retirez l’option de préparation, gardez le dossier privé et utilisez cette option.",
    "Enregistrement incertain. Vérifiez le reçu sans renvoyer la demande.",
    "Vérifiez les certificats locaux et les réglages.",
    "Seul retrait autorisé",
    "Vérifier le reçu",
    "Aucun reçu correspondant confirmé. La demande n’a pas été renvoyée.",
  ],
  eo: [
    "Prepari administratan STCP",
    "Kongruigu la nomojn kun la fiksitaj klientaj atestiloj kaj elektu la solan revokeblan servon. Neniu aŭtomata lanĉo.",
    "Nomo de prokurilo",
    "Aŭskulta pordo",
    "Permesi revokon",
    "Revizii",
    "Konfirmi kaj konservi",
    "Redakti",
    "Agordo konservita, ne aktiva. Ĉe restarto anstataŭigu la preparan opcion per la jena, konservante la privatan dosierujon.",
    "Konservo necerta. Kontrolu la kvitancon sen resendi la peton.",
    "Kontrolu la lokajn atestilojn kaj agordojn.",
    "Nur revokebla servo",
    "Kontroli kvitancon",
    "Neniu kongrua kvitanco konfirmita. La peto ne estis resendita.",
  ],
};
const planLabels: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "核对并显示客户端填表资料",
    "隐藏资料",
    "复制下方 JSON，在本机连接器或访客的空白表单中粘贴。只填入服务名、证书指纹和中继地址，不含凭据，也不会启动服务。",
  ],
  "zh-Hant": [
    "核對並顯示用戶端填表資料",
    "隱藏資料",
    "複製下方 JSON，貼到本機連接器或訪客的空白表單。僅填入服務名、憑證指紋和中繼位址，不含憑證密鑰，也不啟動服務。",
  ],
  "lzh-Hant": [
    "核而示客端之表",
    "隱表",
    "複下方 JSON，貼於本機接者或訪者空表。惟錄役名、憑書指紋、中繼位址，無密鑰，亦不啟役。",
  ],
  en: [
    "Check and show client settings",
    "Hide settings",
    "Copy the JSON into a blank local connector or visitor form. It supplies only the service name, certificate fingerprint and relay address. No credentials or automatic start.",
  ],
  fr: [
    "Vérifier et afficher les réglages client",
    "Masquer",
    "Copiez le JSON dans un formulaire local vierge de connecteur ou de visiteur. Seuls le nom du service, l’empreinte du certificat et le relais sont fournis. Aucun secret ni démarrage automatique.",
  ],
  eo: [
    "Kontroli kaj montri klientajn agordojn",
    "Kaŝi",
    "Kopiu la JSON en malplenan lokan formularon de konektilo aŭ vizitanto. Nur servonomo, atestila fingrospuro kaj relajsa adreso estas inkluzivitaj. Sen sekretoj aŭ aŭtomata lanĉo.",
  ],
};
const leaveLabels: Record<Locale, [string, string]> = {
  "zh-Hans": [
    "服务端仍显示准备页面。返回仅结束本页的回执核对，不撤销服务器上的保存。请重新选择服务并审核。",
    "结束核对，返回修改",
  ],
  "zh-Hant": [
    "伺服器仍顯示準備頁面。返回只結束本頁的回執核對，不撤銷伺服器上的儲存。請重新選擇服務並審核。",
    "結束核對，返回修改",
  ],
  "lzh-Hant": [
    "主機猶示備簿。返改惟止此頁核據，不撤已存之簿。須重擇其役而審之。",
    "止核返改",
  ],
  en: [
    "The server still shows preparation. Leaving this check does not undo a server save. Select the service again for a new review.",
    "Leave receipt check and edit",
  ],
  fr: [
    "Le serveur indique la préparation. Quitter la vérification locale n’annule aucun enregistrement. Sélectionnez à nouveau le service pour un nouvel examen.",
    "Quitter la vérification et modifier",
  ],
  eo: [
    "La servilo ankoraŭ montras preparadon. Fini la lokan kontrolon ne malfaras konservon en la servilo. Reelektu la servon por nova revizio.",
    "Fini kontrolon kaj redakti",
  ],
};
const t = computed(() => copy[props.locale]);
const first = ref(""),
  second = ref(""),
  port = ref(""),
  target = ref<"a" | "b">();
const route = "frp-peer/managed-stcp";
const review = ref<{
  digest: string;
  manifest: string;
  token: string;
  wire: string;
  at: number;
  mono: number;
}>();
// Keep no replay token after an uncertain save. The server retains the
// published receipt only for this preparation process and owner session.
type SavedReview = { wire: string; digest: string };
const pending = ref<SavedReview>();
const emit = defineEmits<{ verified: [wire: string] }>();
// A digest alone is not a local review. The parent only restores a mapping
// after matching the original bytes; showing it still requires a fresh GET.
const savedReview = ref<SavedReview | undefined>(
  props.saved && props.verifiedWire
    ? { digest: props.saved, wire: props.verifiedWire }
    : undefined,
);
const plan = ref("");
function clientDefaults(wire: string) {
  const result = JSON.parse(wire);
  if (
    result.status !== "prepared" ||
    !["a", "b"].includes(result.target) ||
    result.digest !== digest.value ||
    JSON.stringify(result.pins) !== JSON.stringify(props.pins)
  )
    return "";
  const text = JSON.stringify({
    format: "happy-managed-stcp-client-plan-v1",
    relayIP: "127.0.0.1",
    relayPort: result.port,
    namedTLSHost: "",
    clients: ["a", "b"].map((slot, i) => ({
      slot,
      roles: i
        ? ["connector-secondary", "visitor-secondary"]
        : ["connector", "visitor"],
      serviceName: i ? result.second : result.first,
      certificateSHA256: result.pins[3 + i],
      retirementTarget: slot === result.target,
    })),
  });
  return selectClientPlan(text, "connector") &&
    selectClientPlan(text, "visitor-secondary")
    ? text
    : "";
}
const busy = ref(false),
  notice = ref<number>(),
  digest = ref(props.saved);
const names = [
  "happy-frp-managed-helper",
  "ca.crt",
  "server.crt",
  "a.crt",
  "b.crt",
];
const conflictLabel: Record<Locale, string> = {
  "zh-Hans": "此端口已由本机管理页面使用，请换一个监听端口。",
  "zh-Hant": "此連接埠已由本機管理頁面使用，請另選監聽連接埠。",
  "lzh-Hant": "此埠已供本機治事，請另擇聽埠。",
  en: "Local management uses this port. Choose a different listener port.",
  fr: "La gestion locale utilise déjà ce port. Choisissez un autre port d’écoute.",
  eo: "La loka administra paĝo jam uzas ĉi tiun pordon. Elektu alian aŭskultan pordon.",
};
const portConflict = computed(
  () =>
    !!port.value &&
    window.location.origin === "https://127.0.0.1:" + port.value,
);
const ready = computed(
  () =>
    !!target.value &&
    [first.value, second.value].every(
      (v) =>
        /^[a-z][a-z0-9-]{0,31}$/.test(v) &&
        !["happy-peer-stcp", "happy-peer-xtcp", "happy-peer-access"].includes(
          v,
        ),
    ) &&
    first.value !== second.value &&
    /^[1-9][0-9]{3,4}$/.test(port.value) &&
    Number(port.value) >= 1024 &&
    Number(port.value) <= 65535 &&
    !portConflict.value,
);
const controller = new AbortController();
let expiry: ReturnType<typeof setTimeout> | undefined;
function edit() {
  clearTimeout(expiry);
  review.value = undefined;
}
const owner = props.owner,
  session = props.session;
function current() {
  return (
    owner === props.owner &&
    session === props.session &&
    !controller.signal.aborted &&
    document.visibilityState !== "hidden" &&
    managementHeaders(route)["X-Happy-Session"] === props.session
  );
}
function elapsed(at: number, mono: number) {
  const a = Date.now() - at,
    b = performance.now() - mono;
  return a < 0 || b < 0 ? Infinity : Math.max(a, b);
}
// A preparation snapshot is not proof that no file was written. Only
// abandon the local wait; neither reuse the preview nor replay a request.
const leaveCheck = ref<SavedReview>();
function samePins(expected: SavedReview) {
  return (
    JSON.stringify(JSON.parse(expected.wire).pins) ===
    JSON.stringify(props.pins)
  );
}
function leaveReceipt() {
  const expected = leaveCheck.value;
  if (
    !expected ||
    !current() ||
    busy.value ||
    pending.value !== expected ||
    digest.value ||
    !samePins(expected)
  )
    return;
  leaveCheck.value = undefined;
  pending.value = undefined;
  notice.value = undefined;
  target.value = undefined;
  edit();
}
async function checkReceipt(showPlan = false) {
  if (showPlan && plan.value) {
    plan.value = "";
    return;
  }
  const source = showPlan ? savedReview : pending;
  const expected = source.value;
  if (
    !expected ||
    !current() ||
    busy.value ||
    (showPlan ? digest.value !== expected.digest : !!digest.value)
  )
    return;
  leaveCheck.value = undefined;
  busy.value = true;
  const signal = AbortSignal.any([
    controller.signal,
    AbortSignal.timeout(10000),
  ]);
  try {
    const r = await fetch("/api/" + route, {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      credentials: "same-origin",
      signal,
      headers: { ...managementHeaders(route), "X-Happy-Owner": owner },
    });
    // The canonical STCPPrepareResult contains only ASCII names, pins and
    // numbers. Require the exact original receipt, not merely "prepared".
    const open = JSON.stringify({ status: "prepare", pins: props.pins });
    const length = r.headers.get("Content-Length");
    if (
      showPlan &&
      current() &&
      source.value === expected &&
      [401, 403, 404, 409].includes(r.status)
    ) {
      savedReview.value = undefined;
      emit("verified", "");
      return;
    }
    if (
      r.status !== 200 ||
      r.headers.get("Content-Type") !== "application/json" ||
      (length !== String(expected.wire.length) &&
        (showPlan || length !== String(open.length)))
    )
      throw Error();
    const wire = await r.text();
    if (!current() || source.value !== expected) return;
    if (signal.aborted || length !== String(wire.length) || !samePins(expected))
      throw Error();
    if (!showPlan && wire === open) {
      notice.value = 13;
      leaveCheck.value = expected;
      return;
    }
    if (wire !== expected.wire) throw Error();
    if (showPlan) {
      plan.value = clientDefaults(expected.wire);
      if (!plan.value) throw Error();
    } else {
      digest.value = expected.digest;
      savedReview.value = expected;
      emit("verified", expected.wire);
      pending.value = undefined;
    }
    notice.value = undefined;
  } catch {
    if (current()) notice.value = 13;
  } finally {
    busy.value = false;
  }
}
async function submit(confirm: boolean) {
  const old = review.value;
  if (
    !current() ||
    busy.value ||
    !ready.value ||
    !!old !== confirm ||
    digest.value ||
    pending.value
  )
    return;
  if (old && elapsed(old.at, old.mono) >= 55000) {
    edit();
    return;
  }
  const q = {
    action: "prepare",
    first: first.value,
    second: second.value,
    port: Number(port.value),
    target: target.value,
  };
  const receipt = (manifest: string, digest: string) =>
    JSON.stringify({
      status: "prepared",
      first: q.first,
      second: q.second,
      target: q.target,
      port: q.port,
      pins: props.pins,
      manifest,
      digest,
    });
  if (old && old.wire !== receipt(old.manifest, old.digest)) {
    edit();
    return;
  }
  const at = Date.now(),
    mono = performance.now();
  busy.value = true;
  notice.value = undefined;
  try {
    const r = await fetch("/api/" + route, {
      method: "POST",
      redirect: "error",
      cache: "no-store",
      credentials: "same-origin",
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]),
      headers: {
        ...managementHeaders(route),
        "X-Happy-Owner": props.owner,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ...q,
        ...(old ? { preview: old.token, confirm: true } : {}),
      }),
    });
    if (!r.ok) throw Error();
    const x = await r.json();
    if (!current()) return;
    if (
      x.first !== q.first ||
      x.second !== q.second ||
      x.target !== q.target ||
      x.port !== q.port ||
      JSON.stringify(x.pins) !== JSON.stringify(props.pins) ||
      ![x.digest, x.manifest].every(
        (v) => typeof v === "string" && /^[a-f0-9]{64}$/.test(v),
      )
    )
      throw Error();
    if (old) {
      if (
        x.status !== "prepared" ||
        x.digest !== old.digest ||
        x.manifest !== old.manifest
      )
        throw Error();
      digest.value = x.digest;
      savedReview.value = { digest: old.digest, wire: old.wire };
      emit("verified", old.wire);
      edit();
    } else {
      if (
        x.status !== "review" ||
        typeof x.preview !== "string" ||
        !/^[A-Za-z0-9_-]{20,64}$/.test(x.preview) ||
        elapsed(at, mono) >= 55000
      )
        throw Error();
      review.value = {
        digest: x.digest,
        manifest: x.manifest,
        token: x.preview,
        wire: receipt(x.manifest, x.digest),
        at,
        mono,
      };
      expiry = setTimeout(edit, 55000 - elapsed(at, mono));
    }
  } catch {
    if (current()) {
      edit();
      if (old) pending.value = { digest: old.digest, wire: old.wire };
      notice.value = confirm ? 9 : 10;
    }
  } finally {
    busy.value = false;
  }
}
onUnmounted(() => {
  controller.abort();
  edit();
});
</script>
<template>
  <section class="surface" aria-labelledby="stcp-prepare-heading">
    <h2 id="stcp-prepare-heading">{{ t[0] }}</h2>
    <template v-if="digest"
      ><p role="status">{{ t[8] }}</p>
      <code id="stcp-prepare-digest"
        >--frp-managed-stcp-sha256={{ digest }}</code
      >
      <template v-if="savedReview">
        <button
          id="stcp-plan-show"
          type="button"
          :disabled="busy"
          :aria-expanded="!!plan"
          @click="checkReceipt(true)"
        >
          {{ planLabels[locale][plan ? 1 : 0] }}
        </button>
        <p v-if="notice" role="status">{{ t[notice] }}</p>
        <template v-if="plan">
          <p>{{ planLabels[locale][2] }}</p>
          <textarea
            id="stcp-plan-json"
            readonly
            rows="7"
            :aria-label="planLabels[locale][0]"
            :value="plan"
          />
        </template>
      </template>
    </template>
    <template v-else>
      <p>{{ t[1] }}</p>
      <dl class="fields">
        <div v-for="(name, i) in names" :key="name">
          <dt>{{ name }}</dt>
          <dd>
            <code>{{ pins[i] }}</code>
          </dd>
        </div>
      </dl>
      <fieldset :disabled="!!review || busy || !!pending">
        <label
          >A · a.crt · {{ t[2]
          }}<input
            id="stcp-first"
            placeholder="app-a"
            v-model="first"
            maxlength="32"
            autocomplete="off"
        /></label>
        <label
          >B · b.crt · {{ t[2]
          }}<input
            id="stcp-second"
            placeholder="app-b"
            v-model="second"
            maxlength="32"
            autocomplete="off"
        /></label>
        <label
          >{{ t[3] }} · 127.0.0.1
          <input
            id="stcp-port"
            v-model="port"
            :aria-invalid="portConflict"
            :aria-describedby="portConflict ? 'stcp-port-conflict' : undefined"
            inputmode="numeric"
            maxlength="5"
            autocomplete="off"
        /></label>
        <p v-if="portConflict" id="stcp-port-conflict" role="alert">
          {{ conflictLabel[locale] }}
        </p>
        <div class="actions">
          <button
            id="stcp-choose-a"
            type="button"
            :aria-pressed="target === 'a'"
            @click="target = 'a'"
          >
            {{ t[4] }} A
          </button>
          <button
            id="stcp-choose-b"
            type="button"
            :aria-pressed="target === 'b'"
            @click="target = 'b'"
          >
            {{ t[4] }} B
          </button>
        </div>
      </fieldset>
      <p v-if="target">
        <strong
          >{{ t[11] }}: {{ target.toUpperCase() }} ·
          {{ target === "a" ? first : second }}</strong
        >
      </p>
      <p v-if="notice" role="status">{{ t[notice] }}</p>
      <button
        v-if="pending"
        id="stcp-prepare-check"
        type="button"
        :disabled="busy"
        @click="checkReceipt()"
      >
        {{ t[12] }}
      </button>
      <template v-if="leaveCheck && pending && samePins(leaveCheck)">
        <p>{{ leaveLabels[locale][0] }}</p>
        <button
          id="stcp-prepare-forget"
          type="button"
          :disabled="busy"
          @click="leaveReceipt"
        >
          {{ leaveLabels[locale][1] }}
        </button>
      </template>
      <template v-if="!pending && review">
        <p>
          Manifest SHA-256: <code>{{ review.manifest }}</code>
        </p>
        <p>
          approved.json SHA-256: <code>{{ review.digest }}</code>
        </p>
        <div class="actions">
          <button
            id="stcp-prepare-confirm"
            type="button"
            :disabled="busy"
            @click="submit(true)"
          >
            {{ t[6] }}</button
          ><button type="button" :disabled="busy" @click="edit">
            {{ t[7] }}
          </button>
        </div>
      </template>
      <button
        id="stcp-prepare-review"
        v-else-if="!pending"
        type="button"
        :disabled="busy || !ready"
        @click="submit(false)"
      >
        {{ t[5] }}
      </button>
    </template>
  </section>
</template>
<style scoped>
code {
  overflow-wrap: anywhere;
  white-space: normal;
}
fieldset {
  min-width: 0;
  display: grid;
  gap: 0.75rem;
  border: 0;
  padding: 0;
}
label {
  display: grid;
  gap: 0.35rem;
}
button[aria-pressed="true"] {
  outline: 2px solid currentColor;
  outline-offset: 2px;
}
</style>
