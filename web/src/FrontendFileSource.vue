<script setup lang="ts">
import { computed, onUnmounted, reactive, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import { messages } from "./locales";
import type { FrontendTLSItem, FrontendTLSState } from "./frontend-tls-model";
import type { Locale } from "./preferences";

const props = defineProps<{
  item: FrontendTLSItem;
  readbacks?: { rows: WeakMap<FrontendTLSItem, "writing" | "check"> };
  version: number;
  active: boolean;
  blocked: boolean;
  locale: Locale;
}>();
const emit = defineEmits<{ changed: []; unauthorized: [] }>();
type Review = {
  token: string;
  listen: string;
  directory: string;
  hosts: string[];
  previousLeaf: string;
  nextLeaf: string;
  trustAnchor?: string;
};
const copy = {
  "zh-Hans": [
    "从本机目录导入证书",
    "在应用数据的 certificate-sources 下准备专用目录，放入 fullchain.pem 和 privkey.pem。目录仅应用账户可访问，两个文件权限为 0600。",
    "目录名",
    "核对证书",
    "确认替换",
    "取消",
    "目录或证书对未通过验证，未应用新证书。",
    "已导入来源",
    "当前证书",
    "候选证书",
    "未能确认替换结果，请刷新后核对在线证书。",
  ],
  "zh-Hant": [
    "從本機目錄匯入憑證",
    "在應用程式資料的 certificate-sources 下準備專用目錄，放入 fullchain.pem 與 privkey.pem。目錄僅供程式帳號存取，兩檔權限為 0600。",
    "目錄名",
    "查核憑證",
    "確認替換",
    "取消",
    "目錄或憑證配對未通過驗證，未套用新憑證。",
    "已匯入來源",
    "目前憑證",
    "候選憑證",
    "無法確認替換結果，請重新整理後查核線上憑證。",
  ],
  "lzh-Hant": [
    "自本機目錄納憑",
    "於程式資料 certificate-sources 下立私目，存 fullchain.pem 及 privkey.pem。惟程式帳可入，二檔權限 0600。",
    "目名",
    "覆核憑證",
    "確認更易",
    "罷",
    "目錄或憑鑰未合，新憑未用。",
    "所納之源",
    "今憑",
    "擬用之憑",
    "易憑結果未明，請重載核今憑。",
  ],
  en: [
    "Import a certificate from disk",
    "In the application data directory, create a private folder under certificate-sources with fullchain.pem and privkey.pem. Give only the application account access and use 0600 file permissions.",
    "Folder name",
    "Review certificate",
    "Confirm replacement",
    "Cancel",
    "The folder or certificate pair did not pass validation. The new certificate was not applied.",
    "Imported source",
    "Current certificate",
    "Candidate certificate",
    "Could not confirm the replacement. Refresh and check the live certificate.",
  ],
  fr: [
    "Importer un certificat local",
    "Dans les données de l’application, créez un dossier privé sous certificate-sources avec fullchain.pem et privkey.pem. Réservez l’accès au compte de l’application et utilisez les permissions 0600.",
    "Nom du dossier",
    "Vérifier le certificat",
    "Confirmer le remplacement",
    "Annuler",
    "Le dossier ou la paire est invalide. Le nouveau certificat n’a pas été appliqué.",
    "Source importée",
    "Certificat actuel",
    "Certificat candidat",
    "Remplacement non confirmé. Actualisez et vérifiez le certificat actif.",
  ],
  eo: [
    "Importi atestilon el loka dosierujo",
    "Sub certificate-sources en la aplikaĵaj datumoj kreu privatan dosierujon kun fullchain.pem kaj privkey.pem. Permesu aliron nur al la aplikaĵa konto kaj uzu dosierajn permesojn 0600.",
    "Dosieruja nomo",
    "Kontroli atestilon",
    "Konfirmi anstataŭigon",
    "Nuligi",
    "La dosierujo aŭ atestila paro ne validas. La nova atestilo ne estis aplikita.",
    "Importita fonto",
    "Nuna atestilo",
    "Kandidata atestilo",
    "Anstataŭigo ne konfirmita. Reŝargu kaj kontrolu la aktivan atestilon.",
  ],
} satisfies Record<Locale, string[]>;
const autoCopy = {
  "zh-Hans": [
    "允许从此目录自动换证",
    "只接受同一 CA 签发、有效期更晚且仍匹配站点的证书。证书链须包含该 CA。文件不完整时保留现有有效证书。",
    "受信 CA",
    "自动换证已授权",
    "关闭自动换证（保留当前证书）",
    "确认替换并授权自动换证",
  ],
  "zh-Hant": [
    "允許從此目錄自動換證",
    "只接受同一 CA 簽發、有效期更晚且仍符合站點的憑證。憑證鏈須含該 CA。檔案不完整時保留現行有效憑證。",
    "受信 CA",
    "已授權自動換證",
    "關閉自動換證（保留目前憑證）",
    "確認替換並授權自動換證",
  ],
  "lzh-Hant": [
    "允此目自易憑",
    "惟同 CA 所署、期更長、名仍合之憑可用。憑鏈須含此 CA；檔未備則留現行有效之憑。",
    "所信 CA",
    "已許自易",
    "止自易，留今憑",
    "確認更易並允自易",
  ],
  en: [
    "Allow automatic replacement from this folder",
    "Only newer certificates for these sites signed under the same CA are accepted. Include that CA in the chain. If the files are incomplete, Happy keeps the current valid certificate.",
    "Trusted CA",
    "Automatic replacement authorized",
    "Turn off automatic replacement and keep current certificate",
    "Replace and authorize automatic replacement",
  ],
  fr: [
    "Autoriser le remplacement automatique depuis ce dossier",
    "Seuls les certificats de ces sites expirant plus tard et signés par la même autorité sont acceptés. Incluez cette autorité dans la chaîne. Si les fichiers sont incomplets, le certificat valide reste actif.",
    "Autorité de confiance",
    "Remplacement automatique autorisé",
    "Désactiver le remplacement automatique et conserver le certificat",
    "Remplacer et autoriser le remplacement automatique",
  ],
  eo: [
    "Permesi aŭtomatan anstataŭigon el ĉi tiu dosierujo",
    "Nur atestiloj por ĉi tiuj retejoj kun pli posta limdato kaj la sama atesta aŭtoritato estas akceptataj. Enmetu tiun aŭtoritaton en la ĉenon. Se la dosieroj ne estas kompletaj, la valida atestilo restas aktiva.",
    "Fidata aŭtoritato",
    "Aŭtomata anstataŭigo permesita",
    "Malŝalti aŭtomatan anstataŭigon kaj konservi la atestilon",
    "Anstataŭigi kaj permesi aŭtomatan anstataŭigon",
  ],
} satisfies Record<Locale, string[]>;
const a = computed(() => autoCopy[props.locale]);
const scopeCopy: Record<Locale, string> = {
  "zh-Hans": "站点证书",
  "zh-Hant": "站點憑證",
  "lzh-Hant": "站之憑",
  en: "Site certificate",
  fr: "Certificat du site",
  eo: "Reteja atestilo",
};
const pauseCopy: Record<Locale, string> = {
  "zh-Hans":
    "自动换证已暂停：证书目录或原授权已变化。当前有效证书不受影响。请核对证书和签发机构，再确认授权。",
  "zh-Hant":
    "自動換證已暫停：憑證目錄或原授權已變更。目前有效的憑證不受影響。請查核憑證與簽發機構，再確認授權。",
  "lzh-Hant":
    "自易已止：憑目或舊許有變，今有效之憑如故。覆核憑及所署，而後更許。",
  en: "Automatic replacement is paused because the folder or prior authorization changed. The current valid certificate remains in use. Review the certificate and issuing authority to authorize the source again.",
  fr: "Le remplacement automatique est suspendu : le dossier ou l’autorisation a changé. Le certificat valide reste en service. Vérifiez le certificat et son émetteur avant de réautoriser la source.",
  eo: "Aŭtomata anstataŭigo estas paŭzita: la dosierujo aŭ permeso ŝanĝiĝis. La nuna valida atestilo restas aktiva. Kontrolu la atestilon kaj la eldonanton antaŭ ol denove permesi la fonton.",
};
const readbackCopy: Record<Locale, string> = {
  "zh-Hans":
    "请核对当前证书来源和自动换证授权。查询不会重试上次操作，也不能证明上次操作成功。",
  "zh-Hant":
    "請核對目前的憑證來源與自動換證授權。查詢不會重試上次操作，也不能證明上次操作成功。",
  "lzh-Hant": "請核今憑之源及易憑之授。查而不復行，亦不證前令已成。",
  en: "Check the current certificate source and automatic replacement permission. Reading them neither retries nor confirms your last request.",
  fr: "Vérifiez la source et l’autorisation de remplacement automatique. Cette lecture ne relance ni ne confirme la demande précédente.",
  eo: "Kontrolu la aktualajn fonton kaj permeson por aŭtomata anstataŭigo. La lego nek ripetas nek konfirmas la antaŭan peton.",
};
const t = computed(() => copy[props.locale]);
const host = ref(props.item.fileSlots?.[0]?.host ?? "");
const slot = computed(() =>
  props.item.fileSlots?.find((row) => row.host === host.value),
);
const currentSource = computed(() =>
  host.value ? slot.value?.fileSource : props.item.fileSource,
);
const paused = computed(() =>
  host.value ? slot.value?.automaticPaused : props.item.fileAutomaticPaused,
);
const currentAuto = computed(() =>
  host.value ? slot.value?.automatic : props.item.fileAutomatic,
);
const automatic = ref(!!currentAuto.value);
const folder = ref(currentSource.value ?? "");
const busy = ref(false);
const problem = ref<"" | "invalid" | "unknown">("");
const review = ref<Review>();
let seq = 0;
let attached = true;
// Only a fresh parent inventory, not a different tab or a management
// hold, replaces this item. It represents current state, not a receipt.
const local = reactive(new WeakMap<FrontendTLSItem, "writing" | "check">());
const readbacks = computed(() => props.readbacks?.rows ?? local);
const writing = computed(() => readbacks.value.get(props.item) === "writing");
const needsRead = computed(() => readbacks.value.has(props.item));

function clear() {
  ++seq;
  folder.value = currentSource.value ?? "";
  review.value = undefined;
  automatic.value = !!currentAuto.value;
  problem.value = "";
  busy.value = false;
}
watch(
  () => [
    props.item,
    props.item.listen,
    props.version,
    props.active,
    props.blocked,
    props.item.fileSlots,
  ],
  () => {
    if (!props.item.fileSlots?.some((row) => row.host === host.value))
      host.value = props.item.fileSlots?.[0]?.host ?? "";
    clear();
  },
  { flush: "sync" },
);
watch(host, clear, { flush: "sync" });
onUnmounted(() => {
  attached = false;
  clear();
});

// Ignore JSON property order and unrelated health changes. The selected
// listener, the service certificates and every editable source must match.
function sourceFrame(item: FrontendTLSItem) {
  return JSON.stringify([
    item.listen,
    item.revision,
    item.certificate,
    item.fingerprint,
    item.hosts,
    item.certificates?.map((c) => [c.certificate, c.fingerprint, c.hosts]),
    item.manualEligible,
    item.fileSource,
    item.fileAutomatic,
    item.fileAutomaticPaused,
    item.fileSlots?.map((s) => [
      s.host,
      s.hosts,
      s.fileSource,
      s.automatic,
      s.automaticPaused,
    ]),
  ]);
}

async function readSource() {
  if (
    !attached ||
    !props.active ||
    props.blocked ||
    busy.value ||
    writing.value ||
    !needsRead.value
  )
    return;
  const stamp = ++seq;
  const current = () =>
    attached && stamp === seq && props.active && !props.blocked;
  busy.value = true;
  try {
    const state = await authenticationTransaction(
      () => api<FrontendTLSState>("http/tls"),
      current,
    );
    if (
      !current() ||
      !state?.canManage ||
      state.mode !== "short-term-sealed-memory"
    )
      return;
    if (state.version !== props.version) {
      // The parent must refresh the application version before accepting
      // another listener snapshot. Never install an unrelated response.
      emit("changed");
      return;
    }
    const matches = state.items.filter(
      (item) => item.listen === props.item.listen,
    );
    if (
      matches.length === 1 &&
      sourceFrame(matches[0]!) === sourceFrame(props.item)
    ) {
      readbacks.value.delete(props.item);
      clear();
    }
  } catch (e) {
    if (current() && e instanceof APIError && e.code === "unauthorized")
      emit("unauthorized");
  } finally {
    if (current()) busy.value = false;
  }
}

function control(action: "preview" | "install" | "cancel" | "disable-auto") {
  const stamp = seq;
  const shown = review.value;
  return (event: Event) => {
    event.preventDefault();
    if (stamp === seq && shown === review.value) return command(action);
  };
}

async function command(
  action: "preview" | "install" | "cancel" | "disable-auto",
) {
  if (
    !globalThis.isSecureContext ||
    !attached ||
    !props.active ||
    props.blocked ||
    busy.value ||
    needsRead.value
  )
    return;
  const source =
    action === "disable-auto"
      ? (currentSource.value ?? "")
      : folder.value.trim();
  if (!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(source)) {
    problem.value = "invalid";
    return;
  }
  if ((action === "install" || action === "cancel") && !review.value) return;
  if (action === "disable-auto" && !currentAuto.value) return;
  const stamp = ++seq;
  const current = () =>
    attached && stamp === seq && props.active && !props.blocked;
  const origin = props.item,
    pending = readbacks.value;
  let submitted = false;
  const body = {
    action,
    listen: props.item.listen,
    version: props.version,
    source,
    ...(host.value ? { host: host.value } : {}),
    ...(action === "install" || action === "cancel"
      ? { review: review.value!.token }
      : {}),
    ...(action === "preview" ? { automatic: automatic.value } : {}),
    ...(action === "install"
      ? { automatic: !!review.value!.trustAnchor, confirm: true }
      : {}),
    ...(action === "disable-auto" ? { confirm: true } : {}),
  };
  busy.value = true;
  problem.value = "";
  try {
    const result = await authenticationTransaction(() => {
      if (!current()) throw Error("stale scope");
      submitted = action === "install" || action === "disable-auto";
      if (submitted) pending.set(origin, "writing");
      return api<{ review?: Review }>("http/tls/file-source", body);
    }, current);
    if (!current()) return;
    review.value = result.review;
  } catch (e) {
    if (!current()) return;
    if (e instanceof APIError && e.code === "unauthorized") {
      submitted = false;
      if (pending.get(origin) === "writing") pending.delete(origin);
      review.value = undefined;
      emit("unauthorized");
      return;
    }
    if (
      e instanceof APIError &&
      [
        "invalid_input",
        "approval_binding",
        "config_conflict",
        "frontend_tls_material_invalid",
        "frontend_tls_file_source_refused",
        "frontend_tls_file_trust_refused",
        "frontend_tls_hostname_mismatch",
        "frontend_tls_certificate_in_use",
        "certificate_invalid",
      ].includes(e.code)
    ) {
      problem.value = "invalid";
      if (e.code !== "config_conflict" && e.code !== "approval_binding") {
        submitted = false;
        if (pending.get(origin) === "writing") pending.delete(origin);
      }
    } else problem.value = "unknown";
    review.value = undefined;
  } finally {
    if (submitted) {
      pending.set(origin, "check");
      if (
        attached &&
        readbacks.value === pending &&
        props.item.listen === origin.listen
      ) {
        pending.set(props.item, "check");
        clear();
        if (props.active && !props.blocked) emit("changed");
      }
    }
    if (current()) busy.value = false;
  }
}
</script>

<template>
  <section
    aria-labelledby="frontend-file-source-heading"
    id="frontend-file-source"
  >
    <h3 id="frontend-file-source-heading">{{ t[0] }}</h3>
    <p>{{ t[1] }}</p>
    <div v-if="needsRead">
      <p v-if="!writing" role="status">
        <a href="#frontend-tls-refresh">{{ readbackCopy[locale] }}</a>
      </p>
      <button
        id="frontend-file-source-refresh"
        type="button"
        :disabled="blocked || busy || writing"
        @click="readSource"
      >
        {{ messages[locale].refresh }}
      </button>
    </div>
    <template v-else>
      <label v-if="item.fileSlots?.length" for="frontend-file-source-host">
        {{ scopeCopy[locale] }}
        <select
          id="frontend-file-source-host"
          v-model="host"
          :disabled="busy || blocked"
        >
          <option
            v-for="row in item.fileSlots"
            :key="row.host"
            :value="row.host"
          >
            {{ row.hosts.join(", ") }}
          </option>
        </select>
      </label>
      <p v-if="currentSource" id="frontend-file-source-current" role="status">
        {{ t[7] }}: <bdi>{{ currentSource }}</bdi>
      </p>
      <div
        v-if="currentAuto"
        id="frontend-file-source-auto-state"
        :data-automatic="paused ? 'paused' : 'active'"
      >
        <p role="status">{{ paused ? pauseCopy[locale] : a[3] }}</p>
        <button
          id="frontend-file-source-disable-auto"
          type="button"
          :disabled="blocked || busy"
          :onClick="control('disable-auto')"
        >
          {{ a[4] }}
        </button>
      </div>
      <p v-if="problem" id="frontend-file-source-error" role="alert">
        {{ problem === "invalid" ? t[6] : t[10] }}
      </p>
      <form v-if="!review" :onSubmit="control('preview')">
        <label for="frontend-file-source-name"
          >{{ t[2] }}
          <input
            id="frontend-file-source-name"
            v-model="folder"
            maxlength="48"
            autocomplete="off"
            spellcheck="false"
            required
            :disabled="blocked || busy"
          />
        </label>
        <label for="frontend-file-source-automatic">
          <input
            id="frontend-file-source-automatic"
            type="checkbox"
            v-model="automatic"
            :disabled="blocked || busy"
            aria-describedby="frontend-file-source-automatic-help"
          />
          {{ a[0] }}
        </label>
        <p id="frontend-file-source-automatic-help">{{ a[1] }}</p>
        <button
          id="frontend-file-source-preview"
          type="submit"
          :disabled="blocked || busy"
        >
          {{ t[3] }}
        </button>
      </form>
      <form
        v-else
        id="frontend-file-source-review"
        :onSubmit="control('install')"
      >
        <p class="technical-wrap">
          <bdi>{{ review.directory }}</bdi> · {{ review.hosts.join(", ") }}
        </p>
        <p class="technical-wrap">
          {{ t[8] }} SHA-256: <bdi>{{ review.previousLeaf }}</bdi>
        </p>
        <p class="technical-wrap">
          {{ t[9] }} SHA-256: <bdi>{{ review.nextLeaf }}</bdi>
        </p>
        <p
          v-if="review.trustAnchor"
          id="frontend-file-source-anchor"
          class="technical-wrap"
        >
          {{ a[2] }} SHA-256: <bdi>{{ review.trustAnchor }}</bdi>
        </p>
        <button
          id="frontend-file-source-confirm"
          type="submit"
          :disabled="blocked || busy"
        >
          {{ review.trustAnchor ? a[5] : t[4] }}
        </button>
        <button
          type="button"
          :disabled="blocked || busy"
          :onClick="control('cancel')"
        >
          {{ t[5] }}
        </button>
      </form>
    </template>
  </section>
</template>
