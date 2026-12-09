<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { FrontendPairRenewal } from "./frontend-tls-model";
import type { Locale } from "./preferences";

const props = defineProps<{
  pair: FrontendPairRenewal;
  active: boolean;
  blocked: boolean;
  locale: Locale;
}>();
const emit = defineEmits<{ changed: []; unauthorized: [] }>();
type Review = {
  token: string;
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
let epoch = 0;
function clearLocal() {
  ++epoch;
  busy.value = false;
  review.value = undefined;
  problem.value = false;
}
watch(
  () => [
    props.pair.binding,
    props.pair.revision,
    props.pair.activeLeafSHA256,
    props.pair.mappingEditable,
    props.active,
    props.blocked,
  ],
  clearLocal,
  { flush: "sync" },
);
onUnmounted(clearLocal);
async function command(
  action: "preview" | "preview-remove" | "install" | "cancel",
) {
  if (
    !props.active ||
    props.blocked ||
    busy.value ||
    !props.pair.mappingEditable
  )
    return;
  const stamp = ++epoch;
  const current = () =>
    stamp === epoch &&
    props.active &&
    !props.blocked &&
    props.pair.mappingEditable === true;
  let body: Record<string, unknown> = {
    action,
    revision: props.pair.revision,
    binding: props.pair.binding,
  };
  if (action === "preview") body.name = name.value.trim();
  if (action === "install" || action === "cancel") {
    if (!review.value) return;
    body.review = review.value.token;
    if (action === "install") body.confirm = true;
  }
  busy.value = true;
  problem.value = false;
  try {
    const result = await authenticationTransaction(
      () => api<Reply>("http/tls/compose-pair-mapping", body),
      current,
    );
    if (!current()) return;
    review.value = result.review;
    if (action === "install") {
      name.value = "";
      emit("changed");
    }
  } catch (e) {
    if (!current()) return;
    review.value = undefined;
    if (e instanceof APIError && e.code === "unauthorized")
      emit("unauthorized");
    else problem.value = true;
  } finally {
    if (current()) busy.value = false;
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
        TLS SHA-256: <code>{{ review.leafSHA256 }}</code>
      </p>
      <button
        id="compose-mapping-install"
        type="button"
        :disabled="blocked || busy"
        @click="command('install')"
      >
        {{ review.remove ? t[6] : t[5] }}
      </button>
      <button
        type="button"
        :disabled="blocked || busy"
        @click="command('cancel')"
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
    <p v-if="problem" role="alert">{{ t[10] }}</p>
  </section>
</template>
