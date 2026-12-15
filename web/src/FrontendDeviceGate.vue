<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { api, APIError, authenticationTransaction } from "./api";
import type { Locale } from "./preferences";

const props = defineProps<{
  active: boolean;
  blocked: boolean;
  locale: Locale;
  authority: string;
}>();
const emit = defineEmits<{ unauthorized: [] }>();
type CA = { fingerprint: string; expires: string };
type Device = {
  id: string;
  label: string;
  expires: string;
  revoked: boolean;
  ca?: string;
};
type Site = { host: string; listen: string; deviceIds: string[] };
type View = {
  revision: number;
  host?: string;
  listen?: string;
  devices: Device[];
  sites?: Site[];
  ca?: CA;
};
type Response = { state: View; pfx?: string; caReview?: CA };
const language: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "浏览器设备证书",
    "设备名称",
    "导出密码（至少 12 个字符）",
    "签发并下载 PFX",
    "保护的 HTTPS 站点",
    "监听地址",
    "启用设备验证",
    "已撤权",
    "撤销设备",
    "确认撤权",
    "停用站点验证",
    "确认停用",
    "操作没完成，请刷新后核对。",
    "明确授权本次更改",
    "妥善保存下载的 PFX 和密码；Happy 不保留设备私钥。",
    "刷新",
    "取消",
  ],
  "zh-Hant": [
    "瀏覽器裝置憑證",
    "裝置名稱",
    "匯出密碼（至少 12 個字元）",
    "簽發並下載 PFX",
    "受保護的 HTTPS 網站",
    "監聽位址",
    "啟用裝置驗證",
    "已撤權",
    "撤銷裝置",
    "確認撤權",
    "停用網站驗證",
    "確認停用",
    "操作未完成，請重新整理後查證。",
    "明確授權此次變更",
    "請妥善保存 PFX 與密碼；Happy 不保留裝置私鑰。",
    "重新整理",
    "取消",
  ],
  "lzh-Hant": [
    "瀏覽器器憑",
    "器之名",
    "匯出之密（至少十二字元）",
    "頒而取 PFX",
    "所護 HTTPS 之站",
    "監聽之址",
    "啟器驗",
    "許已撤",
    "撤其器許",
    "允撤其許",
    "止站驗",
    "允止",
    "事未成，請更而核之。",
    "明許此次之更",
    "善藏 PFX 與其密；Happy 不留器之私鑰。",
    "更新",
    "罷",
  ],
  en: [
    "Browser device certificates",
    "Device name",
    "Export password (at least 12 characters)",
    "Issue and download PFX",
    "Protected HTTPS hostname",
    "Listener address",
    "Require device certificates",
    "Revoked",
    "Revoke device",
    "Confirm revocation",
    "Turn off site protection",
    "Confirm turn off",
    "The change did not complete. Refresh to check.",
    "Authorize this change",
    "Keep the PFX and password safe. Happy does not retain the device private key.",
    "Refresh",
    "Cancel",
  ],
  fr: [
    "Certificats d’appareil",
    "Nom de l’appareil",
    "Mot de passe d’export (12 caractères min.)",
    "Émettre et télécharger le PFX",
    "Site HTTPS protégé",
    "Adresse d’écoute",
    "Exiger un certificat",
    "Révoqué",
    "Révoquer l’appareil",
    "Confirmer la révocation",
    "Désactiver la protection",
    "Confirmer la désactivation",
    "Modification inachevée. Actualisez pour vérifier.",
    "Autoriser la modification",
    "Gardez le PFX et son mot de passe. Happy ne conserve pas la clé privée.",
    "Actualiser",
    "Annuler",
  ],
  eo: [
    "Atestiloj de retumilaj aparatoj",
    "Nomo de aparato",
    "Eksporta pasvorto (almenaŭ 12 signoj)",
    "Eldoni kaj elŝuti PFX",
    "Protektita HTTPS-gastiganto",
    "Aŭskulta adreso",
    "Postuli aparatan atestilon",
    "Revokita",
    "Revoki aparaton",
    "Konfirmi revokon",
    "Malŝalti protekton",
    "Konfirmi malŝalton",
    "La ŝanĝo ne finiĝis. Refreŝigu por kontroli.",
    "Rajtigi la ŝanĝon",
    "Gardu la PFX kaj ĝian pasvorton. Happy ne konservas la privatan ŝlosilon.",
    "Refreŝigi",
    "Nuligi",
  ],
};
const replacement: Record<Locale, readonly [string, string, string]> = {
  "zh-Hans": [
    "重签证书",
    "新证书签发后，此设备的旧证书立即失效。",
    "确认重签并下载",
  ],
  "zh-Hant": [
    "重簽憑證",
    "新憑證簽發後，此裝置的舊憑證立即失效。",
    "確認重簽並下載",
  ],
  "lzh-Hant": ["更頒器憑", "新憑既頒，此器故憑即廢。", "允更頒而取之"],
  en: [
    "Replace certificate",
    "Issuing a replacement immediately invalidates this device’s old certificate.",
    "Confirm replacement and download",
  ],
  fr: [
    "Remplacer le certificat",
    "Le nouveau certificat invalide immédiatement l’ancien certificat de cet appareil.",
    "Confirmer le remplacement et télécharger",
  ],
  eo: [
    "Anstataŭigi la atestilon",
    "Eldono tuj nuligas la malnovan atestilon de ĉi tiu aparato.",
    "Konfirmi anstataŭigon kaj elŝuti",
  ],
};
const issuerLanguage: Record<
  Locale,
  readonly [
    string,
    string,
    string,
    string,
    string,
    string,
    string,
    string,
    string,
    string,
  ]
> = {
  "zh-Hans": [
    "私有设备 CA",
    "CA 证书（PEM）",
    "核对证书指纹",
    "CA 签名私钥（PEM）",
    "CA 解锁口令（至少 16 个字符）",
    "确认导入",
    "签发机构",
    "Happy 为此设备新建",
    "私钥加密保存。Happy 不保留解锁口令；每次使用此 CA 签发时都要重新输入。",
    "CA 解锁口令无效，或所选 CA 已不可用。",
  ],
  "zh-Hant": [
    "私有裝置 CA",
    "CA 憑證（PEM）",
    "核對憑證指紋",
    "CA 簽名私鑰（PEM）",
    "CA 解鎖密語（至少 16 個字元）",
    "確認匯入",
    "簽發機構",
    "Happy 為此裝置新建",
    "私鑰加密儲存，Happy 不保留解鎖密語。每次使用此 CA 簽發時都要重新輸入。",
    "CA 解鎖密語錯誤，或所選 CA 已不可用。",
  ],
  "lzh-Hant": [
    "私器 CA",
    "CA 之憑（PEM）",
    "核憑之識",
    "CA 簽署之私鑰（PEM）",
    "啟 CA 之密（至少十六字元）",
    "允匯入",
    "頒憑者",
    "Happy 為此器新建",
    "私鑰加密而藏。Happy 不留啟密；每用此 CA，須再輸之。",
    "啟密未合，或所擇 CA 已不可用。",
  ],
  en: [
    "Private device CA",
    "CA certificate (PEM)",
    "Review certificate fingerprint",
    "CA signing key (PEM)",
    "CA unlock passphrase (at least 16 characters)",
    "Confirm import",
    "Issuer",
    "New Happy issuer for this device",
    "The signing key is encrypted. Happy does not store the unlock passphrase; enter it each time you issue with this CA.",
    "The CA unlock passphrase is incorrect or the selected CA is unavailable.",
  ],
  fr: [
    "AC privée des appareils",
    "Certificat de l’AC (PEM)",
    "Vérifier l’empreinte",
    "Clé de signature de l’AC (PEM)",
    "Phrase secrète de l’AC (16 caractères min.)",
    "Confirmer l’importation",
    "Émetteur",
    "Nouvel émetteur Happy pour cet appareil",
    "La clé est chiffrée. Happy ne conserve pas la phrase secrète, à saisir à chaque émission avec cette AC.",
    "Phrase secrète incorrecte ou AC indisponible.",
  ],
  eo: [
    "Privata aparata CA",
    "Atestilo de la CA (PEM)",
    "Kontroli la fingrospuron",
    "Subskriba ŝlosilo de la CA (PEM)",
    "Malŝlosa pasfrazo (almenaŭ 16 signoj)",
    "Konfirmi importon",
    "Eldonanto",
    "Nova Happy-eldonanto por ĉi tiu aparato",
    "La ŝlosilo estas ĉifrita. Happy ne konservas la pasfrazon; enigu ĝin ĉe ĉiu eldono per ĉi tiu CA.",
    "La pasfrazo ne ĝustas aŭ la elektita CA ne disponeblas.",
  ],
};
const retirement: Record<Locale, readonly [string, string, string]> = {
  "zh-Hans": [
    "停用私有 CA",
    "移除保存的签名私钥，并撤销此 CA 已登记的所有设备。其他签发机构的设备不受影响。",
    "确认停用 CA",
  ],
  "zh-Hant": [
    "停用私有 CA",
    "移除儲存的簽名私鑰，並撤銷此 CA 已登記的所有裝置。其他簽發機構的裝置不受影響。",
    "確認停用 CA",
  ],
  "lzh-Hant": [
    "止私 CA",
    "除所藏私鑰，撤此 CA 所籍之器。餘頒者之器如故。",
    "允止 CA",
  ],
  en: [
    "Retire private CA",
    "Remove the saved signing key and revoke every enrolled device issued by this CA. Devices from other issuers are unchanged.",
    "Confirm CA retirement",
  ],
  fr: [
    "Retirer l’AC privée",
    "Supprime la clé privée enregistrée et révoque les appareils inscrits émis par cette AC. Les appareils d’autres émetteurs restent autorisés.",
    "Confirmer le retrait",
  ],
  eo: [
    "Retiri privatan CA",
    "Forigas la konservitan subskriban ŝlosilon kaj revokas ĉiujn registritajn aparatojn de ĉi tiu CA. Aliaj eldonantoj ne ŝanĝiĝas.",
    "Konfirmi la retiron",
  ],
};
const siteLanguage: Record<
  Locale,
  readonly [string, string, string, string, string, string, string]
> = {
  "zh-Hans": [
    "按站点授权设备",
    "选择可访问此站点的设备",
    "修改设备权限",
    "保存站点权限",
    "未选择设备时，站点仍受保护，但所有设备都无法访问。",
    "旧版规则：允许所有有效的已登记设备。",
    "停用后，访问此站点不再需要设备证书。",
  ],
  "zh-Hant": [
    "依網站授權裝置",
    "選擇可存取此網站的裝置",
    "修改裝置權限",
    "儲存網站權限",
    "未選取裝置時，網站仍受保護，但所有裝置皆無法存取。",
    "舊版規則：允許所有有效的已登記裝置。",
    "停用後，存取此網站不再需要裝置憑證。",
  ],
  "lzh-Hant": [
    "依站許器",
    "擇可入此站之器",
    "更其器許",
    "藏其站許",
    "未擇器，護仍在，諸器不得入。",
    "舊例：凡所籍之器，憑未廢者皆可入。",
    "止驗之後，入此站不復須器憑。",
  ],
  en: [
    "Device access by site",
    "Choose devices that can access this site",
    "Edit device access",
    "Save site access",
    "With no devices selected, the site stays protected and no device can access it.",
    "Legacy rule: all valid enrolled devices are allowed.",
    "Turning off protection removes the device certificate requirement for this site.",
  ],
  fr: [
    "Accès des appareils par site",
    "Choisir les appareils autorisés sur ce site",
    "Modifier les accès",
    "Enregistrer les accès",
    "Sans appareil sélectionné, le site reste protégé et aucun appareil ne peut y accéder.",
    "Règle héritée : tous les appareils inscrits et valides sont autorisés.",
    "Après désactivation, ce site n’exige plus de certificat d’appareil.",
  ],
  eo: [
    "Aparata aliro laŭ retejo",
    "Elektu aparatojn kun aliro al ĉi tiu retejo",
    "Redakti aparatan aliron",
    "Konservi retejan aliron",
    "Se neniu aparato estas elektita, la retejo restas protektita kaj neniu aparato povas aliri ĝin.",
    "Malnova regulo: ĉiuj validaj registritaj aparatoj rajtas aliri.",
    "Post malŝalto ĉi tiu retejo ne plu postulas aparatan atestilon.",
  ],
};
const siteCopy = computed(() => siteLanguage[props.locale]);
const retireCopy = computed(() => retirement[props.locale]);
const caCopy = computed(() => issuerLanguage[props.locale]);
const replaceCopy = computed(() => replacement[props.locale]);
const copy = computed(() => language[props.locale]);
const view = ref<View | null>(null);
const busy = ref(false),
  failed = ref(false);
const label = ref(""),
  password = ref(""),
  host = ref(""),
  listen = ref("");
const confirmIssue = ref(false),
  confirmProtect = ref(false);
const siteDevices = ref<string[]>([]),
  editing = ref("");
const eligibleDevices = computed(
  () =>
    view.value?.devices.filter(
      (d) => !d.revoked && Date.parse(d.expires) > Date.now(),
    ) ?? [],
);
const siteNeedsRefresh = ref(false);
const refreshSiteCopy: Record<Locale, string> = {
  "zh-Hans": "设备状态尚未核实，请先刷新再编辑站点权限。",
  "zh-Hant": "裝置狀態尚未核實，請先重新整理再編輯網站權限。",
  "lzh-Hant": "器狀未明，請重載而後更站許。",
  en: "Device status is unconfirmed. Refresh before editing site access.",
  fr: "État des appareils non confirmé. Actualisez avant de modifier les accès au site.",
  eo: "La stato de la aparatoj ne estas konfirmita. Refreŝigu antaŭ redakti la retejan aliron.",
};
function acceptDeviceChange(state: View) {
  view.value = state;
  // Never save an invisible, retired ID or silently replace it with a new one.
  if (
    siteDevices.value.some(
      (id) =>
        !state.devices.some((device) => device.id === id && !device.revoked),
    )
  )
    editSite();
}
function editSite(site?: Site) {
  editing.value = site?.host ?? "";
  host.value = site?.host ?? "";
  listen.value = site?.listen ?? "";
  siteDevices.value = eligibleDevices.value
    .filter((d) => site?.deviceIds.includes(d.id))
    .map((d) => d.id);
  confirmProtect.value = false;
  chooseReview();
}
function editLegacySite() {
  const d = view.value;
  if (d?.host && d.listen)
    editSite({
      host: d.host,
      listen: d.listen,
      deviceIds: eligibleDevices.value.map((x) => x.id),
    });
}
function deviceNames(site: Site) {
  return eligibleDevices.value
    .filter((d) => site.deviceIds.includes(d.id))
    .map((d) => d.label)
    .join(", ");
}
const review = ref("");
const reissuePassword = ref(""),
  approveReissue = ref(false),
  reissueUnlock = ref("");
const issuer = ref(""),
  issueUnlock = ref("");
const certPEM = ref(""),
  keyPEM = ref(""),
  caPassword = ref(""),
  approveCA = ref(false),
  caReview = ref<CA | null>(null);
const caUnlockFailed = ref(false);
function resetCAReview() {
  certPEM.value = "";
  keyPEM.value = "";
  caPassword.value = "";
  caReview.value = null;
  approveCA.value = false;
}
function chooseReview(value = "") {
  review.value = value;
  reissuePassword.value = "";
  reissueUnlock.value = "";
  approveReissue.value = false;
}
const downloads = new Set<() => void>();
let epoch = 0;
function requestCurrent(stamp: number) {
  const authority = props.authority;
  return () =>
    stamp === epoch &&
    props.active &&
    !props.blocked &&
    props.authority === authority;
}
function retire() {
  ++epoch;
  for (const revoke of downloads) revoke();
  busy.value = false;
  view.value = null;
  siteNeedsRefresh.value = false;
  label.value = "";
  password.value = "";
  issueUnlock.value = "";
  issuer.value = "";
  resetCAReview();
  chooseReview();
  editSite();
  confirmIssue.value = false;
  failed.value = false;
  caUnlockFailed.value = false;
}
const endpoint = "http/tls/device-gate";
function problem(e: unknown) {
  if (e instanceof APIError && e.code === "unauthorized") emit("unauthorized");
  else if (e instanceof APIError && e.code === "frontend_device_ca_unlock")
    caUnlockFailed.value = true;
  else failed.value = true;
}
async function load() {
  if (!props.active || props.blocked || busy.value) return;
  const stamp = ++epoch;
  const allowed = requestCurrent(stamp);
  busy.value = true;
  failed.value = false;
  caUnlockFailed.value = false;
  editSite();
  resetCAReview();
  issueUnlock.value = "";
  try {
    const data = await api<View>(endpoint);
    if (allowed()) {
      view.value = data;
      siteNeedsRefresh.value = false;
    }
  } catch (e) {
    if (allowed()) problem(e);
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
async function reviewCA() {
  const current = view.value;
  if (
    !current ||
    current.ca ||
    props.blocked ||
    !props.active ||
    busy.value ||
    !certPEM.value.trim()
  )
    return;
  const stamp = ++epoch,
    cert = certPEM.value.trim();
  const allowed = requestCurrent(stamp);
  busy.value = true;
  failed.value = false;
  caUnlockFailed.value = false;
  resetCAReview();
  try {
    const response = await authenticationTransaction(
      () =>
        api<Response>(endpoint, {
          action: "review-ca",
          revision: current.revision,
          confirm: false,
          certPEM: cert,
        }),
      allowed,
    );
    if (allowed() && response.caReview) {
      certPEM.value = cert;
      caReview.value = response.caReview;
    }
  } catch (e) {
    if (allowed()) problem(e);
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
async function importCA() {
  const current = view.value,
    inspection = caReview.value;
  if (
    !current ||
    current.ca ||
    !inspection ||
    props.blocked ||
    !props.active ||
    busy.value ||
    !approveCA.value ||
    !keyPEM.value.trim() ||
    caPassword.value.length < 16
  )
    return;
  const body = {
    action: "import-ca",
    revision: current.revision,
    confirm: true,
    certPEM: certPEM.value,
    keyPEM: keyPEM.value,
    caPassword: caPassword.value,
    caFingerprint: inspection.fingerprint,
  };
  const stamp = ++epoch;
  const allowed = requestCurrent(stamp);
  busy.value = true;
  failed.value = false;
  caUnlockFailed.value = false;
  resetCAReview();
  try {
    const result = await authenticationTransaction(
      () => api<Response>(endpoint, body),
      allowed,
    );
    if (allowed()) view.value = result.state;
  } catch (e) {
    if (allowed()) problem(e);
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
async function retireCA() {
  const current = view.value;
  if (
    !current?.ca ||
    review.value !== "retire-ca" ||
    props.blocked ||
    !props.active ||
    busy.value
  )
    return;
  const body = {
    action: "retire-ca",
    revision: current.revision,
    confirm: true,
    caFingerprint: current.ca.fingerprint,
  };
  const stamp = ++epoch;
  const allowed = requestCurrent(stamp);
  busy.value = true;
  failed.value = false;
  caUnlockFailed.value = false;
  chooseReview();
  issueUnlock.value = "";
  issuer.value = "";
  try {
    const result = await authenticationTransaction(
      () => api<Response>(endpoint, body),
      allowed,
    );
    if (allowed()) acceptDeviceChange(result.state);
  } catch (e) {
    if (allowed()) {
      siteNeedsRefresh.value = true;
      problem(e);
    }
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
function download(contents: string) {
  const data = Uint8Array.from(atob(contents), (x) => x.charCodeAt(0));
  let url: string;
  try {
    url = URL.createObjectURL(
      new Blob([data], { type: "application/x-pkcs12" }),
    );
  } finally {
    data.fill(0);
  }
  const revoke = () => {
    if (downloads.delete(revoke)) URL.revokeObjectURL(url);
  };
  downloads.add(revoke);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = "happy-device.p12";
    link.click();
    window.setTimeout(revoke, 3000);
  } catch (e) {
    revoke();
    throw e;
  }
}
async function mutate(
  action: "issue" | "save-site" | "clear-site" | "revoke" | "reissue" | "clear",
  id = "",
) {
  const d = view.value;
  if (!d || !props.active || props.blocked || busy.value) return;
  if (
    (action === "issue" && !confirmIssue.value) ||
    (action === "save-site" &&
      (siteNeedsRefresh.value ||
        !confirmProtect.value ||
        (!editing.value && !siteDevices.value.length))) ||
    (action === "revoke" && review.value !== id) ||
    (action === "reissue" &&
      (review.value !== "reissue:" + id ||
        !approveReissue.value ||
        reissuePassword.value.length < 12)) ||
    (action === "clear" && review.value !== "clear")
  )
    return;
  const site =
    action === "clear-site" ? d.sites?.find((x) => x.host === id) : undefined;
  if (action === "clear-site" && (!site || review.value !== "clear:" + id))
    return;
  const deviceCA =
    action === "reissue" ? d.devices.find((x) => x.id === id)?.ca : undefined;
  if (
    (action === "issue" && issuer.value && issueUnlock.value.length < 16) ||
    (action === "reissue" && deviceCA && reissueUnlock.value.length < 16)
  )
    return;
  const body = {
    action,
    revision: d.revision,
    confirm: true,
    ...(action === "issue"
      ? {
          label: label.value.trim(),
          password: password.value,
          ...(issuer.value
            ? { caFingerprint: issuer.value, caPassword: issueUnlock.value }
            : {}),
        }
      : action === "save-site"
        ? {
            host: host.value.trim(),
            listen: listen.value.trim(),
            deviceIds: [...siteDevices.value],
          }
        : site
          ? { host: site.host, listen: site.listen }
          : action === "revoke"
            ? { id }
            : action === "reissue"
              ? {
                  id,
                  password: reissuePassword.value,
                  ...(deviceCA
                    ? {
                        caFingerprint: deviceCA,
                        caPassword: reissueUnlock.value,
                      }
                    : {}),
                }
              : { host: d.host, listen: d.listen }),
  };
  const stamp = ++epoch;
  const allowed = requestCurrent(stamp);
  busy.value = true;
  failed.value = false;
  caUnlockFailed.value = false;
  chooseReview();
  password.value = "";
  issueUnlock.value = "";
  confirmIssue.value = false;
  confirmProtect.value = false;
  try {
    const result = await authenticationTransaction(
      () => api<Response>(endpoint, body),
      allowed,
    );
    if (!allowed()) return;
    if (action === "revoke" || action === "reissue")
      acceptDeviceChange(result.state);
    else view.value = result.state;
    if (action === "save-site" || action === "clear-site") editSite();
    if ((action === "issue" || action === "reissue") && result.pfx) {
      download(result.pfx);
      if (action === "issue") {
        label.value = "";
        issuer.value = "";
      }
    }
  } catch (e) {
    if (allowed()) {
      if (
        (action === "revoke" || action === "reissue") &&
        !(e instanceof APIError && e.code === "frontend_device_ca_unlock")
      )
        siteNeedsRefresh.value = true;
      problem(e);
    }
  } finally {
    if (stamp === epoch) busy.value = false;
  }
}
watch(
  () => [props.active, props.blocked, props.authority],
  () => {
    retire();
    if (props.active && !props.blocked) void load();
  },
  { immediate: true },
);
onUnmounted(retire);
</script>

<template>
  <section
    v-if="active"
    id="frontend-devices"
    aria-labelledby="frontend-devices-heading"
  >
    <h3 id="frontend-devices-heading">{{ copy[0] }}</h3>
    <p>{{ copy[14] }}</p>
    <p v-if="siteNeedsRefresh" role="alert">{{ refreshSiteCopy[locale] }}</p>
    <p v-else-if="failed" role="alert">{{ copy[12] }}</p>
    <p v-if="caUnlockFailed" role="alert">{{ caCopy[9] }}</p>
    <button
      type="button"
      id="frontend-device-refresh"
      :disabled="blocked || busy"
      @click="load"
    >
      {{ copy[15] }}
    </button>
    <template v-if="view">
      <h4>{{ caCopy[0] }}</h4>
      <p>{{ caCopy[8] }}</p>
      <template v-if="view.ca">
        <p id="frontend-device-ca-status" role="status">
          <code>{{ view.ca.fingerprint }}</code>
          <time :datetime="view.ca.expires">{{
            view.ca.expires.slice(0, 10)
          }}</time>
        </p>
        <template v-if="review === 'retire-ca'">
          <p>{{ retireCopy[1] }}</p>
          <button
            id="frontend-device-ca-retire-confirm"
            type="button"
            :disabled="blocked || busy"
            @click="retireCA"
          >
            {{ retireCopy[2] }}
          </button>
          <button type="button" @click="chooseReview()">{{ copy[16] }}</button>
        </template>
        <button
          v-else
          id="frontend-device-ca-retire"
          type="button"
          :disabled="blocked || busy"
          @click="chooseReview('retire-ca')"
        >
          {{ retireCopy[0] }}
        </button>
      </template>
      <form
        v-else-if="caReview"
        id="frontend-device-ca-review"
        @submit.prevent="importCA"
      >
        <p>
          <code>{{ caReview.fingerprint }}</code>
          <time :datetime="caReview.expires">{{
            caReview.expires.slice(0, 10)
          }}</time>
        </p>
        <label
          >{{ caCopy[3]
          }}<textarea
            id="frontend-device-ca-key"
            v-model="keyPEM"
            maxlength="6144"
            autocomplete="off"
            spellcheck="false"
            required
          />
        </label>
        <label
          >{{ caCopy[4]
          }}<input
            id="frontend-device-ca-password"
            v-model="caPassword"
            type="password"
            minlength="16"
            maxlength="96"
            autocomplete="new-password"
            required
        /></label>
        <label
          ><input
            id="frontend-device-ca-approve"
            v-model="approveCA"
            type="checkbox"
          />{{ copy[13] }}</label
        >
        <button
          id="frontend-device-ca-import"
          type="submit"
          :disabled="
            blocked ||
            busy ||
            !approveCA ||
            !keyPEM.trim() ||
            caPassword.length < 16
          "
        >
          {{ caCopy[5] }}
        </button>
        <button type="button" :disabled="busy" @click="resetCAReview">
          {{ copy[16] }}
        </button>
      </form>
      <form v-else @submit.prevent="reviewCA">
        <label
          >{{ caCopy[1]
          }}<textarea
            id="frontend-device-ca-cert"
            v-model="certPEM"
            maxlength="6144"
            spellcheck="false"
            required
          />
        </label>
        <button
          id="frontend-device-ca-preview"
          type="submit"
          :disabled="blocked || busy || !certPEM.trim()"
        >
          {{ caCopy[2] }}
        </button>
      </form>
      <form @submit.prevent="mutate('issue')">
        <label
          >{{ copy[1]
          }}<input
            id="frontend-device-label"
            v-model="label"
            maxlength="40"
            required
        /></label>
        <label
          >{{ copy[2]
          }}<input
            id="frontend-device-password"
            v-model="password"
            type="password"
            minlength="12"
            maxlength="96"
            autocomplete="new-password"
            required
        /></label>
        <label v-if="view.ca"
          >{{ caCopy[6]
          }}<select
            id="frontend-device-issuer"
            v-model="issuer"
            @change="issueUnlock = ''"
          >
            <option value="">{{ caCopy[7] }}</option>
            <option :value="view.ca.fingerprint">
              {{ view.ca.fingerprint.slice(-12) }}
            </option>
          </select></label
        >
        <label v-if="issuer"
          >{{ caCopy[4]
          }}<input
            id="frontend-device-ca-unlock"
            v-model="issueUnlock"
            type="password"
            minlength="16"
            maxlength="96"
            autocomplete="off"
            required
        /></label>
        <label
          ><input
            id="frontend-device-approve-issue"
            v-model="confirmIssue"
            type="checkbox"
          />{{ copy[13] }}</label
        >
        <button
          id="frontend-device-issue"
          type="submit"
          :disabled="blocked || busy || !confirmIssue"
        >
          {{ copy[3] }}
        </button>
      </form>
      <ul id="frontend-device-list">
        <li v-for="device in view.devices" :key="device.id">
          <strong>{{ device.label }}</strong>
          <code :title="device.id">{{ device.id.slice(-12) }}</code>
          <time :datetime="device.expires">{{
            device.expires.slice(0, 10)
          }}</time>
          <span v-if="device.revoked" role="status">{{ copy[7] }}</span>
          <form
            v-else-if="review === 'reissue:' + device.id"
            @submit.prevent="mutate('reissue', device.id)"
          >
            <p>{{ replaceCopy[1] }}</p>
            <label
              >{{ copy[2]
              }}<input
                id="frontend-device-reissue-password"
                v-model="reissuePassword"
                type="password"
                minlength="12"
                maxlength="96"
                autocomplete="new-password"
                required
            /></label>
            <label v-if="device.ca"
              >{{ caCopy[4]
              }}<input
                id="frontend-device-ca-reissue-unlock"
                v-model="reissueUnlock"
                type="password"
                minlength="16"
                maxlength="96"
                autocomplete="off"
                required
            /></label>
            <label
              ><input
                id="frontend-device-approve-reissue"
                v-model="approveReissue"
                type="checkbox"
              />{{ copy[13] }}</label
            >
            <button
              type="submit"
              class="frontend-device-confirm-reissue"
              :disabled="
                blocked ||
                busy ||
                !approveReissue ||
                reissuePassword.length < 12 ||
                (!!device.ca && reissueUnlock.length < 16)
              "
            >
              {{ replaceCopy[2] }}
            </button>
            <button type="button" @click="chooseReview()">
              {{ copy[16] }}
            </button>
          </form>
          <template v-else-if="review === device.id">
            <button
              type="button"
              class="frontend-device-confirm-revoke"
              :disabled="blocked || busy"
              @click="mutate('revoke', device.id)"
            >
              {{ copy[9] }}
            </button>
            <button type="button" @click="chooseReview()">
              {{ copy[16] }}
            </button>
          </template>
          <template v-else>
            <button
              type="button"
              class="frontend-device-review-reissue"
              :disabled="blocked || busy"
              @click="chooseReview('reissue:' + device.id)"
            >
              {{ replaceCopy[0] }}
            </button>
            <button
              type="button"
              class="frontend-device-review-revoke"
              :disabled="blocked || busy"
              @click="chooseReview(device.id)"
            >
              {{ copy[8] }}
            </button>
          </template>
        </li>
      </ul>
      <p v-if="view.host" id="frontend-device-protected" role="status">
        {{ copy[4] }}： <code>{{ view.host }}</code>
        <small>{{ view.listen }}</small>
      </p>
      <template v-if="view.host">
        <p>{{ siteCopy[5] }}</p>
        <button
          id="frontend-device-convert-legacy"
          type="button"
          :disabled="blocked || busy"
          @click="editLegacySite"
        >
          {{ siteCopy[2] }}
        </button>
        <button
          v-if="review !== 'clear'"
          type="button"
          :disabled="blocked || busy"
          @click="chooseReview('clear')"
        >
          {{ copy[10] }}
        </button>
        <template v-else>
          <p>{{ siteCopy[6] }}</p>
          <button
            type="button"
            :disabled="blocked || busy"
            @click="mutate('clear')"
          >
            {{ copy[11] }}
          </button>
          <button type="button" @click="chooseReview()">{{ copy[16] }}</button>
        </template>
      </template>
      <h4>{{ siteCopy[0] }}</h4>
      <ul v-if="view.sites?.length" id="frontend-device-site-list">
        <li v-for="site in view.sites" :key="site.host">
          <strong>{{ site.host }}</strong> <small>{{ site.listen }}</small>
          <span>{{ deviceNames(site) || siteCopy[4] }}</span>
          <template v-if="review === 'clear:' + site.host">
            <p>{{ siteCopy[6] }}</p>
            <button
              type="button"
              :disabled="blocked || busy"
              @click="mutate('clear-site', site.host)"
            >
              {{ copy[11] }}
            </button>
            <button type="button" @click="chooseReview()">
              {{ copy[16] }}
            </button>
          </template>
          <template v-else>
            <button
              type="button"
              :disabled="blocked || busy"
              @click="editSite(site)"
            >
              {{ siteCopy[2] }}
            </button>
            <button
              type="button"
              :disabled="blocked || busy"
              @click="chooseReview('clear:' + site.host)"
            >
              {{ copy[10] }}
            </button>
          </template>
        </li>
      </ul>
      <form @submit.prevent="mutate('save-site')">
        <label
          >{{ copy[4]
          }}<input
            id="frontend-device-host"
            v-model="host"
            :readonly="!!editing"
            @input="confirmProtect = false"
            placeholder="example.test"
            required
        /></label>
        <label
          >{{ copy[5]
          }}<input
            id="frontend-device-listen"
            v-model="listen"
            :readonly="!!editing"
            @input="confirmProtect = false"
            placeholder="127.0.0.1:18443"
            required
        /></label>
        <fieldset>
          <legend>{{ siteCopy[1] }}</legend>
          <label v-for="(device, index) in eligibleDevices" :key="device.id">
            <input
              :id="'frontend-device-site-device-' + (index + 1)"
              v-model="siteDevices"
              type="checkbox"
              :value="device.id"
              @change="confirmProtect = false"
            />
            {{ device.label }} <code>{{ device.id.slice(-12) }}</code>
          </label>
          <p v-if="editing && !siteDevices.length">{{ siteCopy[4] }}</p>
        </fieldset>
        <label
          ><input
            id="frontend-device-approve-protect"
            v-model="confirmProtect"
            type="checkbox"
          />{{ copy[13] }}</label
        >
        <button
          id="frontend-device-protect"
          type="submit"
          :disabled="
            blocked ||
            busy ||
            siteNeedsRefresh ||
            !confirmProtect ||
            (!editing && !siteDevices.length)
          "
        >
          {{ editing ? siteCopy[3] : copy[6] }}
        </button>
        <button v-if="editing" type="button" @click="editSite()">
          {{ copy[16] }}
        </button>
      </form>
    </template>
  </section>
</template>

<style scoped>
section {
  display: grid;
  gap: 0.65rem;
  padding: 1rem;
  border: 1px solid var(--border);
  border-radius: 0.9rem;
}
form,
li {
  display: flex;
  gap: 0.6rem;
  align-items: end;
  flex-wrap: wrap;
}
label {
  display: grid;
  gap: 0.2rem;
}
label:has(input[type="checkbox"]) {
  display: flex;
  align-items: center;
}
ul {
  margin: 0;
  padding-left: 1.25rem;
}
li {
  margin: 0.25rem 0;
}
h3,
h4,
p {
  margin: 0;
}
code {
  overflow-wrap: anywhere;
}
button {
  justify-self: start;
}
</style>
