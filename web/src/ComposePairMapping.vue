<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { FrontendPairRenewal } from "./frontend-tls-model";
import { formatLocale, type Locale } from "./preferences";
import { messages } from "./locales";

const props = defineProps<{
  pair: FrontendPairRenewal;
  active: boolean;
  authority: string;
  blocked: boolean;
  locale: Locale;
}>();
const emit = defineEmits<{ changed: []; unauthorized: [] }>();
type Review = {
  token: string;
  expires: string;
  directory: string;
  remove: boolean;
  leafSHA256: string;
};
type Reply = { renewal: FrontendPairRenewal; review?: Review };
const labels = {
  "zh-Hans": [
    "证书输出目录",
    "在应用数据里创建专用目录。不要把整个应用数据卷交给其他服务。",
    "目录名称",
    "核对输出目录",
    "核对停用输出",
    "确认目录",
    "确认停用",
    "取消",
    "启用带输出的续签后，该目录会保存证书和私钥。只把此目录提供给受信任的服务。",
    "停用只阻止新的输出，不删除已写出的证书和私钥。",
    "未确认操作结果，请刷新后核对。目录必须是未使用过的小写名称。",
  ],
  "zh-Hant": [
    "憑證輸出目錄",
    "在應用程式資料中建立專用目錄。不要把整個資料卷交給其他服務。",
    "目錄名稱",
    "查核輸出目錄",
    "查核停止輸出",
    "確認目錄",
    "確認停止",
    "取消",
    "啟用含輸出的續簽後，該目錄會儲存憑證與私鑰。只把此目錄提供給受信任的服務。",
    "停止只阻止新的輸出，不刪除已寫出的憑證與私鑰。",
    "未確認操作結果，請重新整理查核。目錄必須是未使用過的小寫名稱。",
  ],
  "lzh-Hant": [
    "憑證輸出之目",
    "於程式資料內別立一目。勿以全卷付他務。",
    "目名",
    "覆核輸出之目",
    "覆核止輸",
    "確認此目",
    "確認止輸",
    "罷",
    "啟連輸之續簽，則此目貯憑證及私鑰。惟可信之務得存取。",
    "止其後輸，不除已輸之憑證及私鑰。",
    "事未可確證，請重載。目名須小寫而未用。",
  ],
  en: [
    "Certificate output folder",
    "Creates a dedicated folder in application data. Do not share the whole application volume.",
    "Folder name",
    "Review output folder",
    "Review stopping export",
    "Confirm folder",
    "Stop exporting",
    "Cancel",
    "Once renewal with export is enabled, this folder holds the certificate and its private key. Share only this folder with a trusted service.",
    "Stopping export prevents new writes but does not delete certificates or private keys already written.",
    "Could not confirm the change. Refresh to check. Use an unused lowercase folder name.",
  ],
  fr: [
    "Dossier de sortie du certificat",
    "Crée un dossier dédié dans les données de l’application. Ne partagez pas le volume complet.",
    "Nom du dossier",
    "Vérifier le dossier",
    "Vérifier l’arrêt de l’export",
    "Confirmer le dossier",
    "Arrêter l’export",
    "Annuler",
    "Lorsque l’export est activé, ce dossier contient le certificat et la clé privée. Ne partagez que ce dossier avec un service de confiance.",
    "Arrêter l’export empêche les nouvelles écritures sans supprimer les certificats ou clés déjà écrits.",
    "Modification non confirmée. Actualisez. Choisissez un nom en minuscules inutilisé.",
  ],
  eo: [
    "Eliga dosierujo de atestilo",
    "Kreas apartan dosierujon en la aplikaĵaj datumoj. Ne dividu la tutan datumvolumon.",
    "Dosieruja nomo",
    "Kontroli la eligan dosierujon",
    "Kontroli ĉesigon de eksporto",
    "Konfirmi dosierujon",
    "Ĉesigi eksporton",
    "Nuligi",
    "Kiam renovigo kun eksporto aktivas, ĉi tiu dosierujo enhavas atestilon kaj ĝian privatan ŝlosilon. Dividu nur ĉi tiun dosierujon kun fidata servo.",
    "Ĉesigo malebligas novajn skribojn, sed ne forigas jam konservitajn atestilojn aŭ privatajn ŝlosilojn.",
    "Ŝanĝo ne konfirmita. Reŝargu por kontroli. Uzu neuzitan minusklan nomon.",
  ],
} satisfies Record<Locale, string[]>;
const t = computed(() => labels[props.locale]);
const name = ref("");
const review = ref<Review>();
const busy = ref(false);
const problem = ref(false);
const expired = ref(false);
let epoch = 0;
let attached = true;
// A separate renewal review can hold the form but cannot unsend a mapping.
// Keep only the dispatch identity; never retain the approval for reuse.
let installing:
  | { stamp: number; authority: string; binding: string }
  | undefined;
function clearLocal() {
  if (
    !attached ||
    !props.active ||
    !installing ||
    installing.authority !== props.authority ||
    installing.binding !== props.pair.binding
  )
    installing = undefined;
  ++epoch;
  busy.value = installing !== undefined;
  review.value = undefined;
  problem.value = expired.value = false;
  name.value = "";
}
const scope = computed(() =>
  JSON.stringify([
    props.authority,
    props.active,
    props.blocked,
    props.pair.listen,
    props.pair.hosts,
    props.pair.binding,
    props.pair.revision,
    props.pair.activeLeafSHA256,
    props.pair.mappingEditable,
    props.pair.mappingDirectory,
    props.pair.enabled,
    props.pair.phase,
  ]),
);
watch(scope, clearLocal, { flush: "sync" });
onUnmounted(() => {
  attached = false;
  clearLocal();
});
function usable() {
  const p = props.pair;
  return (
    attached &&
    !!props.authority &&
    props.active &&
    !props.blocked &&
    /^[0-9a-f]{64}$/.test(p.binding) &&
    Number.isSafeInteger(p.revision) &&
    p.revision >= 0 &&
    p.revision < Number.MAX_SAFE_INTEGER &&
    p.mappingEditable === true &&
    p.phase === "paused" &&
    p.enabled === false
  );
}
function withinWindow(value: Review) {
  return Date.parse(value.expires) > Date.now();
}
watch(
  review,
  (value, _, cleanup) => {
    if (!value) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    cleanup(() => clearTimeout(timer));
    const check = () => {
      if (review.value !== value) return;
      const remaining = Date.parse(value.expires) - Date.now();
      if (!(remaining > 0)) {
        review.value = undefined;
        expired.value = true;
        return;
      }
      timer = setTimeout(check, Math.min(remaining, 2147483647));
    };
    check();
  },
  { flush: "sync" },
);
function checkedPreview(reply: Reply, remove: boolean, folder: string) {
  const p = props.pair,
    r = reply.renewal,
    v = reply.review;
  if (
    !v ||
    !r ||
    r.enabled !== false ||
    r.phase !== "paused" ||
    !r.mappingEditable ||
    r.binding !== p.binding ||
    r.revision !== p.revision ||
    r.listen !== p.listen ||
    JSON.stringify(r.hosts) !== JSON.stringify(p.hosts) ||
    r.mappingDirectory !== p.mappingDirectory ||
    r.activeLeafSHA256 !== p.activeLeafSHA256 ||
    !/^[a-f0-9]{64}$/.test(p.activeLeafSHA256) ||
    v.leafSHA256 !== p.activeLeafSHA256 ||
    !/^[a-f0-9]{48}$/.test(v.token) ||
    v.remove !== remove ||
    typeof v.expires !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(
      v.expires,
    ) ||
    typeof v.directory !== "string" ||
    !v.directory.startsWith("/") ||
    v.directory
      .slice(1)
      .split("/")
      .some((part) => !part || part === "." || part === "..") ||
    (remove
      ? v.directory !== p.mappingDirectory
      : !!p.mappingDirectory ||
        !v.directory.endsWith("/certificate-exports/" + folder))
  )
    throw Error("mapping_review_mismatch");
  return v;
}
function reviewedAction(action: "install" | "cancel") {
  const shown = review.value;
  return () => {
    if (shown && shown === review.value) return command(action);
  };
}
async function command(
  action: "preview" | "preview-remove" | "install" | "cancel",
) {
  if (!usable() || busy.value) return;
  const approved = review.value;
  if ((action === "install" || action === "cancel") !== !!approved) return;
  const stamp = ++epoch;
  const current = () => stamp === epoch && usable();
  const dispatchable = () =>
    current() &&
    (!approved || (approved === review.value && withinWindow(approved)));
  const folder = name.value.trim();
  if (
    action === "preview" &&
    !/^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?$/.test(folder)
  ) {
    problem.value = true;
    return;
  }
  const body = {
    action,
    revision: props.pair.revision,
    binding: props.pair.binding,
    ...(action === "preview" ? { name: folder } : {}),
    ...(approved ? { review: approved.token } : {}),
    ...(action === "install" ? { confirm: true } : {}),
  };
  busy.value = true;
  problem.value = expired.value = false;
  let sent = false;
  try {
    const result = await authenticationTransaction(() => {
      sent = true;
      if (action === "install")
        installing = {
          stamp,
          authority: props.authority,
          binding: body.binding,
        };
      if (approved) review.value = undefined;
      return api<Reply>("http/tls/compose-pair-mapping", body);
    }, dispatchable);
    if (!current() || !sent || approved) return;
    review.value = checkedPreview(result, action === "preview-remove", folder);
  } catch (e) {
    if (!current()) return;
    review.value = undefined;
    if (e instanceof APIError && e.code === "unauthorized")
      emit("unauthorized");
    else if (!sent && approved && !withinWindow(approved)) expired.value = true;
    else problem.value = true;
  } finally {
    if (current()) {
      busy.value = false;
      if (!sent && approved && !withinWindow(approved)) {
        review.value = undefined;
        expired.value = true;
      }
    }
    // A missing response is not a retry authorization. Read the live mapping.
    if (installing?.stamp === stamp) {
      installing = undefined;
      busy.value = false;
      emit("changed");
    }
  }
}
</script>

<template>
  <section
    id="compose-pair-mapping"
    aria-labelledby="compose-pair-mapping-title"
  >
    <h4 id="compose-pair-mapping-title">{{ t[0] }}</h4>
    <p>{{ t[1] }}</p>
    <template v-if="review">
      <p id="compose-mapping-review" class="technical-wrap">
        {{ review.remove ? t[9] : t[8] }}
        <bdi>{{ review.directory }}</bdi
        ><br />
        TLS SHA-256: <code>{{ review.leafSHA256 }}</code
        ><br />
        {{ messages[locale].expires }}:
        <time :datetime="review.expires">{{
          new Date(review.expires).toLocaleString(formatLocale(locale))
        }}</time>
      </p>
      <button
        id="compose-mapping-install"
        type="button"
        :disabled="blocked || busy"
        :onClick="reviewedAction('install')"
      >
        {{ review.remove ? t[6] : t[5] }}
      </button>
      <button
        type="button"
        :disabled="blocked || busy"
        :onClick="reviewedAction('cancel')"
      >
        {{ t[7] }}
      </button>
    </template>
    <button
      v-else-if="pair.mappingDirectory"
      id="compose-mapping-remove"
      type="button"
      :disabled="blocked || busy"
      @click="command('preview-remove')"
    >
      {{ t[4] }}
    </button>
    <form v-else @submit.prevent="command('preview')">
      <fieldset :disabled="blocked || busy">
        <label for="compose-mapping-name">{{ t[2] }}</label>
        <input
          id="compose-mapping-name"
          v-model="name"
          required
          maxlength="48"
          pattern="[a-z0-9]([a-z0-9\-]{0,46}[a-z0-9])?"
          autocomplete="off"
        />
        <button id="compose-mapping-preview" type="submit">{{ t[3] }}</button>
      </fieldset>
    </form>
    <p v-if="expired" role="alert">{{ messages[locale].approval_expired }}</p>
    <p v-else-if="problem" role="alert">{{ t[10] }}</p>
  </section>
</template>
