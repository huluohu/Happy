<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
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
  directory: string;
  hosts: string[];
  previousLeaf: string;
  nextLeaf: string;
};
const copy = {
  "zh-Hans": ["从本机目录导入证书","在应用数据的 certificate-sources 下准备专用目录，放入 fullchain.pem 和 privkey.pem。目录仅应用账户可访问，两个文件权限为 0600。每次换证都要在这里确认。","目录名","核对证书","确认替换","取消","目录或证书对未通过验证，未应用新证书。","已导入来源","当前证书","候选证书","未能确认替换结果，请刷新后核对在线证书。"],
  "zh-Hant": ["從本機目錄匯入憑證","在應用程式資料的 certificate-sources 下準備專用目錄，放入 fullchain.pem 與 privkey.pem。目錄僅供程式帳號存取，兩檔權限為 0600。每次換證都須在此確認。","目錄名","查核憑證","確認替換","取消","目錄或憑證配對未通過驗證，未套用新憑證。","已匯入來源","目前憑證","候選憑證","無法確認替換結果，請重新整理後查核線上憑證。"],
  "lzh-Hant": ["自本機目錄納憑","於程式資料 certificate-sources 下立私目，存 fullchain.pem 及 privkey.pem。惟程式帳可入，二檔權限 0600。每易憑須確認。","目名","覆核憑證","確認更易","罷","目錄或憑鑰未合，新憑未用。","所納之源","今憑","擬用之憑","易憑結果未明，請重載核今憑。"],
  en: ["Import a certificate from disk","In the application data directory, create a private folder under certificate-sources with fullchain.pem and privkey.pem. Give only the application account access and use 0600 file permissions. Confirm each replacement here.","Folder name","Review certificate","Confirm replacement","Cancel","The folder or certificate pair did not pass validation. The new certificate was not applied.","Imported source","Current certificate","Candidate certificate","Could not confirm the replacement. Refresh and check the live certificate."],
  fr: ["Importer un certificat local","Dans les données de l’application, créez un dossier privé sous certificate-sources avec fullchain.pem et privkey.pem. Réservez l’accès au compte de l’application et utilisez les permissions 0600. Confirmez chaque remplacement ici.","Nom du dossier","Vérifier le certificat","Confirmer le remplacement","Annuler","Le dossier ou la paire est invalide. Le nouveau certificat n’a pas été appliqué.","Source importée","Certificat actuel","Certificat candidat","Remplacement non confirmé. Actualisez et vérifiez le certificat actif."],
  eo: ["Importi atestilon el loka dosierujo","Sub certificate-sources en la aplikaĵaj datumoj kreu privatan dosierujon kun fullchain.pem kaj privkey.pem. Permesu aliron nur al la aplikaĵa konto kaj uzu dosierajn permesojn 0600. Konfirmu ĉiun anstataŭigon ĉi tie.","Dosieruja nomo","Kontroli atestilon","Konfirmi anstataŭigon","Nuligi","La dosierujo aŭ atestila paro ne validas. La nova atestilo ne estis aplikita.","Importita fonto","Nuna atestilo","Kandidata atestilo","Anstataŭigo ne konfirmita. Reŝargu kaj kontrolu la aktivan atestilon."],
} satisfies Record<Locale, string[]>;
const t = computed(() => copy[props.locale]);
const folder = ref(props.item.fileSource ?? "");
const busy = ref(false);
const problem = ref<"" | "invalid" | "unknown">("");
const review = ref<Review>();
let seq = 0;

function clear() {
  ++seq;
  folder.value = props.item.fileSource ?? "";
  review.value = undefined;
  problem.value = "";
  busy.value = false;
}
watch(() => [props.item.listen, props.version, props.active], clear);
onUnmounted(clear);

async function command(action: "preview" | "install" | "cancel") {
  if (!globalThis.isSecureContext || !props.active || props.blocked || busy.value) return;
  const source = folder.value.trim();
  if (!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(source)) {
    problem.value = "invalid";
    return;
  }
  const stamp = ++seq;
  const current = () => stamp === seq && props.active;
  if (action !== "preview" && !review.value) return;
  const body = { action, listen: props.item.listen, version: props.version, source,
    ...(action === "preview" ? {} : { review: review.value!.token }),
    ...(action === "install" ? { confirm: true } : {}),
  };
  busy.value = true;
  problem.value = "";
  try {
    const result = await authenticationTransaction(
      () => api<{ review?: Review }>("http/tls/file-source", body), current,
    );
    if (!current()) return;
    review.value = result.review;
    if (action === "install") emit("changed");
  } catch (e) {
    if (!current()) return;
    if (e instanceof APIError && e.code === "unauthorized") emit("unauthorized");
    if (e instanceof APIError && ["invalid_input","approval_binding","config_conflict","frontend_tls_material_invalid","frontend_tls_file_source_refused","frontend_tls_hostname_mismatch","frontend_tls_certificate_in_use","certificate_invalid"].includes(e.code))
      problem.value = "invalid";
    else
      problem.value = "unknown";
    review.value = undefined;
  } finally {
    if (current()) busy.value = false;
  }
}
</script>

<template>
  <section aria-labelledby="frontend-file-source-heading" id="frontend-file-source">
    <h3 id="frontend-file-source-heading">{{ t[0] }}</h3>
    <p>{{ t[1] }}</p>
    <p v-if="item.fileSource" id="frontend-file-source-current" role="status">
      {{ t[7] }}: <bdi>{{ item.fileSource }}</bdi>
    </p>
    <p v-if="problem" id="frontend-file-source-error" role="alert">{{ problem === "invalid" ? t[6] : t[10] }}</p>
    <form v-if="!review" @submit.prevent="command('preview')">
      <label for="frontend-file-source-name">{{ t[2] }}
        <input id="frontend-file-source-name" v-model="folder" maxlength="48"
          autocomplete="off" spellcheck="false" required :disabled="blocked || busy" />
      </label>
      <button id="frontend-file-source-preview" type="submit" :disabled="blocked || busy">{{ t[3] }}</button>
    </form>
    <form v-else id="frontend-file-source-review" @submit.prevent="command('install')">
      <p class="technical-wrap"><bdi>{{ review.directory }}</bdi> · {{ review.hosts.join(", ") }}</p>
      <p class="technical-wrap">{{ t[8] }} SHA-256: <bdi>{{ review.previousLeaf }}</bdi></p>
      <p class="technical-wrap">{{ t[9] }} SHA-256: <bdi>{{ review.nextLeaf }}</bdi></p>
      <button id="frontend-file-source-confirm" type="submit" :disabled="blocked || busy">{{ t[4] }}</button>
      <button type="button" :disabled="blocked || busy" @click="command('cancel')">{{ t[5] }}</button>
    </form>
  </section>
</template>
