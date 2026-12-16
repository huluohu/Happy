<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { matchesPlannedCertificate, selectClientPlan } from "./frp-client-plan";
import { managementHeaders } from "./api";
import { messages } from "./locales";
import { frpPeerCopy } from "./frp-peer-locales";
import {
  frpOutstanding,
  FRPValidationRejection,
  readFRPValidationRejection,
  readFRPRoleUnavailable,
  type FRPManagedRole,
  type FRPOperatorAction,
  type FRPValidationCode,
} from "./frp-operator-outcome";
import type { FRPDashboardStatus } from "./frp-dashboard";
import type { Locale } from "./preferences";

const props = defineProps<{
  owner: string;
  session: string;
  locale: Locale;
  role?: FRPManagedRole;
}>();
const emit = defineEmits<{ status: [FRPDashboardStatus] }>();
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
    "操作未确认。请核对当前状态后再决定是否重试。",
    "此 FRP 角色当前不可用。",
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
    "操作未確認。請核對目前狀態後再決定是否重試。",
    "此 FRP 角色目前無法使用。",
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
    "事未定；察其實況，而後議再行。",
    "此 FRP 役暫不可用。",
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
    "The change was not confirmed. Check the current state before retrying.",
    "This FRP role is unavailable.",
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
    "Action non confirmée. Vérifiez l’état actuel avant de réessayer.",
    "Ce rôle FRP est indisponible.",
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
    "Ago ne konfirmita. Kontrolu la aktualan staton antaŭ reprovo.",
    "Ĉi tiu FRP-rolo ne disponeblas.",
  ],
};
const runtimeHelp: Record<Locale, string> = {
  "zh-Hans":
    "Linux 原生版请核对上面的程序、同名 .sha256 文件和权限。Docker 发布镜像应自带该程序。请检查管理 HTTPS 和角色配置，修正后重启大喜并刷新。",
  "zh-Hant":
    "Linux 原生版請核對上述程式、同名 .sha256 檔案及權限。Docker 發行映像應內含該程式。請檢查管理 HTTPS 和角色設定，修正後重新啟動大喜並重新整理。",
  "lzh-Hant":
    "Linux 原生版當核上列程式、同名 .sha256 檔及權限。Docker 發行映像當備此程式。察管理 HTTPS 與此役之設，正之，重啟大喜而刷新。",
  en: "On native Linux, check this program, its .sha256 file and their permissions. Docker release images should include the program. Check management HTTPS and role settings. After corrections, restart Happy and refresh.",
  fr: "Sous Linux natif, vérifiez ce programme, son fichier .sha256 et leurs permissions. Les images Docker de publication devraient contenir le programme. Vérifiez HTTPS pour l’administration et la configuration du rôle. Après correction, redémarrez Happy et actualisez.",
  eo: "En denaska Linux kontrolu ĉi tiun programon, ĝian dosieron .sha256 kaj iliajn permesojn. Eldonitaj Docker-bildoj devus enhavi la programon. Kontrolu administran HTTPS kaj la agordojn de la rolo. Post korektoj rekomencu Happy kaj reŝargu la paĝon.",
};
const connectorCopy: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "私有 FRP 连接端",
    "连接端只把这个本机服务接到私有中继，不会开放新监听端口。",
    "本机目标端口",
    "连接端证书",
    "连接端私钥",
    "访问授权密钥",
    "启动连接端",
  ],
  "zh-Hant": [
    "私有 FRP 連接端",
    "連接端只把這個本機服務接到私有中繼，不會開放新監聽埠。",
    "本機目標埠",
    "連接端憑證",
    "連接端私鑰",
    "存取授權金鑰",
    "啟動連接端",
  ],
  "lzh-Hant": [
    "私用 FRP 接端",
    "接端惟接此本機之用於私中繼，不別啟聽埠。",
    "本機所往之埠",
    "接端之憑",
    "接端私鑰",
    "往許之密",
    "啟接端",
  ],
  en: [
    "Private FRP connector",
    "The connector exposes only this local service through the private relay without opening a new listener.",
    "Local target port",
    "Connector certificate",
    "Connector private key",
    "Visitor access secret",
    "Start connector",
  ],
  fr: [
    "Connecteur FRP privé",
    "Le connecteur expose uniquement ce service local via le relais privé, sans ouvrir de nouveau port d’écoute.",
    "Port cible local",
    "Certificat du connecteur",
    "Clé privée du connecteur",
    "Secret d’accès du visiteur",
    "Démarrer le connecteur",
  ],
  eo: [
    "Privata FRP-konektilo",
    "La konektilo disponigas nur ĉi tiun lokan servon per la privata relajso sen malfermi novan aŭskultan pordon.",
    "Loka cela pordo",
    "Atestilo de konektilo",
    "Privata ŝlosilo de konektilo",
    "Alira sekreto de vizitanto",
    "Startigi konektilon",
  ],
};
const relayCopy: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "私有 FRP 中继",
    "中继只监听选定的私网地址，只接纳持有指定服务密钥的私有 STCP 服务。不新增宿主机端口映射。",
    "本机私网监听 IP",
    "监听端口",
    "中继证书",
    "中继私钥",
    "允许的服务密钥",
    "启动中继",
  ],
  "zh-Hant": [
    "私有 FRP 中繼",
    "中繼只監聽選定的私網位址，只允許持有指定服務金鑰的私有 STCP 服務。不新增主機連接埠映射。",
    "本機私網監聽 IP",
    "監聽連接埠",
    "中繼憑證",
    "中繼私鑰",
    "允許的服務金鑰",
    "啟動中繼",
  ],
  "lzh-Hant": [
    "私用 FRP 中繼",
    "惟聽所擇私址，許有指定之密的 STCP 服務。宿主不別增埠。",
    "本機私聽之址",
    "聽埠",
    "中繼之憑",
    "中繼私鑰",
    "所許服務之密",
    "啟中繼",
  ],
  en: [
    "Private FRP relay",
    "The relay listens only on the selected private address and admits only the private STCP service with the approved key. No host port is published.",
    "Local private listen IP",
    "Listen port",
    "Relay certificate",
    "Relay private key",
    "Approved service key",
    "Start relay",
  ],
  fr: [
    "Relais FRP privé",
    "Le relais écoute uniquement sur l’adresse privée choisie et n’admet que le service STCP privé muni de la clé approuvée. Aucun port hôte n’est publié.",
    "IP privée d’écoute locale",
    "Port d’écoute",
    "Certificat du relais",
    "Clé privée du relais",
    "Clé de service approuvée",
    "Démarrer le relais",
  ],
  eo: [
    "Privata FRP-relajso",
    "La relajso aŭskultas nur ĉe la elektita privata adreso kaj akceptas nur la privatan STCP-servon kun la aprobita ŝlosilo. Neniu gastiga pordo publikiĝas.",
    "Loka privata aŭskulta IP",
    "Aŭskulta pordo",
    "Atestilo de relajso",
    "Privata ŝlosilo de relajso",
    "Aprobita serva ŝlosilo",
    "Startigi relajson",
  ],
};
const relayBindCopy: Record<Locale, readonly [string, string, string]> = {
  "zh-Hans": [
    "此中继报告的可用本机监听地址：",
    "此中继未报告可用的本机监听地址。请核对部署是否提供本机地址列表，再刷新状态。",
    "无法确认已保存的监听 IP 仍属于此中继。恢复原地址后刷新，或编辑中继，选择本机地址并提供与新地址匹配的证书。",
  ],
  "zh-Hant": [
    "此中繼回報的可用本機監聽地址：",
    "此中繼未回報可用的本機監聽地址。請核對部署是否提供本機地址清單，再重新整理狀態。",
    "無法確認已儲存的監聽 IP 仍屬於此中繼。恢復原地址後重新整理，或編輯中繼，選擇本機地址並提供與新地址相符的憑證。",
  ],
  "lzh-Hant": [
    "中繼所報可聽之本址：",
    "中繼未報可聽之本址。請察所設能否列本址，而復讀其況。",
    "未能證所藏之聽址仍屬此中繼。復舊址而更讀，或更中繼之設，擇本址並具相符之憑。",
  ],
  en: [
    "Eligible local bind addresses reported by this relay:",
    "This relay reported no eligible local bind addresses. Check that the deployment provides its local address list, then refresh the role status.",
    "The saved bind IP could not be confirmed on this relay. Restore it and refresh, or edit the relay to use a local address and its matching certificate.",
  ],
  fr: [
    "Adresses locales d’écoute admissibles signalées par ce relais :",
    "Ce relais n’a signalé aucune adresse locale d’écoute admissible. Vérifiez que le déploiement fournit sa liste d’adresses locales, puis actualisez l’état du rôle.",
    "Impossible de confirmer l’adresse d’écoute enregistrée sur ce relais. Rétablissez-la et actualisez, ou modifiez le relais avec une adresse locale et son certificat correspondant.",
  ],
  eo: [
    "Elekteblaj lokaj aŭskultaj adresoj raportitaj de ĉi tiu relajso:",
    "Ĉi tiu relajso raportis neniun elekteblan lokan aŭskultan adreson. Kontrolu, ke la deplojo liveras sian lokan adresliston, kaj poste aktualigu la rolstaton.",
    "Ne eblis konfirmi la konservitan aŭskultan IP sur ĉi tiu relajso. Restarigu ĝin kaj aktualigu, aŭ redaktu la relajson kun loka adreso kaj ĝia kongrua atestilo.",
  ],
};
const revokeCopy: Record<Locale, readonly [string, string, string]> = {
  "zh-Hans": [
    "撤销此服务",
    "撤销会断开此服务的已有连接。重新启用必须更换中继令牌和服务密钥；另一个中继不受影响。",
    "撤销中继",
  ],
  "zh-Hant": [
    "撤銷此服務",
    "撤銷會中斷此服務的現有連線。重新啟用須更換中繼權杖和服務金鑰；另一個中繼不受影響。",
    "撤銷中繼",
  ],
  "lzh-Hant": [
    "罷此役之許",
    "罷許則此役既通者斷。復許須易符與鑰，他中繼如故。",
    "罷中繼之許",
  ],
  en: [
    "Revoke this service",
    "Revoking disconnects this service. A new relay token and service key are required to enable it again. The other relay is unaffected.",
    "Revoke relay",
  ],
  fr: [
    "Révoquer ce service",
    "La révocation coupe les connexions de ce service. Un nouveau jeton de relais et une nouvelle clé de service sont nécessaires pour le réactiver. L’autre relais n’est pas affecté.",
    "Révoquer le relais",
  ],
  eo: [
    "Revoki ĉi tiun servon",
    "Revoko interrompas la konektojn de ĉi tiu servo. Novaj relajsa ĵetono kaj serva ŝlosilo necesas por reŝalti ĝin. La alia relajso ne estas tuŝita.",
    "Revoki relajson",
  ],
};
const sharedRevokeCopy: Record<Locale, readonly [string, string]> = {
  "zh-Hans": [
    "撤销两个服务",
    "此操作会断开该中继上的两个服务，并撤销中继令牌和两个服务密钥。重新启用必须更换这些凭据。",
  ],
  "zh-Hant": [
    "撤銷兩個服務",
    "此操作會中斷該中繼上的兩個服務，並撤銷中繼權杖和兩個服務金鑰。重新啟用須更換這些憑證。",
  ],
  "lzh-Hant": [
    "罷二役之許",
    "此令斷中繼上之二役，罷其符及二鑰。復行須易其符鑰。",
  ],
  en: [
    "Revoke both services",
    "This disconnects both services on this relay and retires its token and both service keys. New credentials are required to enable them again.",
  ],
  fr: [
    "Révoquer les deux services",
    "Les deux services de ce relais sont déconnectés et le jeton du relais ainsi que leurs deux clés sont révoqués. De nouveaux identifiants sont nécessaires pour les réactiver.",
  ],
  eo: [
    "Revoki ambaŭ servojn",
    "Ambaŭ servoj de ĉi tiu relajso estas malkonektitaj kaj ĝia ĵetono kaj ambaŭ servaj ŝlosiloj estas revokitaj. Novaj akreditaĵoj necesas por reŝalti ilin.",
  ],
};
const sharedStopCopy: Record<Locale, string> = {
  "zh-Hans": "停止此中继会断开两个服务，但不会撤销已保存的凭据。",
  "zh-Hant": "停止此中繼會中斷兩個服務，但不會撤銷已儲存的憑證。",
  "lzh-Hant": "止此中繼，二務皆斷，所藏之符鑰不廢。",
  en: "Stopping this relay disconnects both services. It does not revoke the saved credentials.",
  fr: "Arrêter ce relais déconnecte les deux services sans révoquer les identifiants enregistrés.",
  eo: "Haltigi ĉi tiun relajson malkonektas ambaŭ servojn sen revoki la konservitajn akreditaĵojn.",
};
const namedCopy: Record<
  Locale,
  readonly [string, string, string, string, string, string]
> = {
  "zh-Hans": [
    "两个服务共用此中继端口",
    "服务标识（留空则使用独立端口模式）",
    "第二个服务标识",
    "第二个服务密钥",
    "停止或撤销这个中继会断开两个服务。",
    "第一个服务标识",
  ],
  "zh-Hant": [
    "兩個服務共用此中繼連接埠",
    "服務識別碼（留空則使用獨立連接埠模式）",
    "第二個服務識別碼",
    "第二個服務金鑰",
    "停止或撤銷此中繼會中斷兩個服務。",
    "第一個服務識別碼",
  ],
  "lzh-Hant": [
    "二務共用此轉接之埠",
    "務之識名（闕則獨用其埠）",
    "次務之識名",
    "次務之密鑰",
    "止或撤此轉接，二務皆斷。",
    "首務之識名",
  ],
  en: [
    "Share this relay port between two services",
    "Service identifier (blank for dedicated mode)",
    "Second service identifier",
    "Second service key",
    "Stopping or revoking this relay disconnects both services.",
    "First service identifier",
  ],
  fr: [
    "Partager ce port du relais entre deux services",
    "Identifiant du service (vide pour le mode dédié)",
    "Identifiant du second service",
    "Clé du second service",
    "Arrêter ou révoquer ce relais déconnecte les deux services.",
    "Identifiant du premier service",
  ],
  eo: [
    "Kunhavigi ĉi tiun relajsan pordon inter du servoj",
    "Serva identigilo (malplena por dediĉita reĝimo)",
    "Identigilo de la dua servo",
    "Ŝlosilo de la dua servo",
    "Haltigi aŭ nuligi ĉi tiun relajson malkonektas ambaŭ servojn.",
    "Identigilo de la unua servo",
  ],
};
const outcomeCopy: Record<Locale, readonly [string, string, string]> = {
  "zh-Hans": [
    "操作结果未核实",
    "读回的角色状态不能证明先前的操作已执行。请查询并核对当前状态，再继续操作。",
    "已核对当前状态",
  ],
  "zh-Hant": [
    "操作結果未核實",
    "讀回的角色狀態不能證明先前的操作已執行。請查詢並核對目前狀態，再繼續操作。",
    "已核對目前狀態",
  ],
  "lzh-Hant": [
    "前事未明",
    "此狀不足證前令已行。請察此位實況，核畢乃續。",
    "已察實況",
  ],
  en: [
    "Operation outcome not verified",
    "The role’s current state does not prove the previous action ran. Read and review the state before continuing.",
    "I reviewed the current state",
  ],
  fr: [
    "Résultat de l’action non vérifié",
    "L’état du rôle ne prouve pas que l’action précédente a été exécutée. Lisez et vérifiez l’état actuel avant de continuer.",
    "J’ai vérifié l’état actuel",
  ],
  eo: [
    "Ago-rezulto ne kontrolita",
    "La aktuala stato de la rolo ne pruvas plenumon de la antaŭa ago. Legu kaj kontrolu la staton antaŭ ol daŭrigi.",
    "Mi kontrolis la aktualan staton",
  ],
};
const validationCopy: Record<
  Locale,
  readonly [string, string, string, string]
> = {
  "zh-Hans": [
    "已拒绝：请检查此角色的地址、端口和配置。",
    "已拒绝：请检查此角色的证书和密钥。",
    "已拒绝：已撤销的凭据不能再用。请提供新的中继令牌和服务密钥。",
    "已拒绝：无法使用该端口。请检查端口是否被占用，或选择其他端口。",
  ],
  "zh-Hant": [
    "已拒絕：請檢查此角色的地址、連接埠和設定。",
    "已拒絕：請檢查此角色的憑證和金鑰。",
    "已拒絕：已撤銷的憑據不能再用。請提供新的中繼權杖和服務金鑰。",
    "已拒絕：無法使用該連接埠。請檢查是否已被占用，或選擇其他連接埠。",
  ],
  "lzh-Hant": [
    "此令不受；請察此位之址、埠及所設。",
    "此令不受；請察此位之憑與鑰。",
    "此令不受；已罷之符鑰不可復用，請易中繼之符與役鑰。",
    "此令不受；此埠不可用，請察有無所占，或另擇一埠。",
  ],
  en: [
    "Rejected: check this role’s address, port and configuration.",
    "Rejected: check this role’s certificates and keys.",
    "Rejected: retired credentials cannot be reused. Use a new relay token and service key.",
    "Rejected: this port cannot be used. Check whether it is occupied, or choose a different port.",
  ],
  fr: [
    "Refusé : vérifiez l’adresse, le port et la configuration de ce rôle.",
    "Refusé : vérifiez les certificats et les clés de ce rôle.",
    "Refusé : les identifiants révoqués ne sont pas réutilisables. Utilisez un nouveau jeton de relais et une nouvelle clé de service.",
    "Refusé : ce port ne peut pas être utilisé. Vérifiez s’il est occupé ou choisissez un autre port.",
  ],
  eo: [
    "Malakceptita: kontrolu la adreson, pordon kaj agordon de ĉi tiu rolo.",
    "Malakceptita: kontrolu la atestilojn kaj ŝlosilojn de ĉi tiu rolo.",
    "Malakceptita: revokitaj akreditaĵoj ne estas reuzeblaj. Uzu novajn relajsilan ĵetonon kaj servan ŝlosilon.",
    "Malakceptita: ĉi tiu pordo ne estas uzebla. Kontrolu ĉu ĝi estas okupita, aŭ elektu alian pordon.",
  ],
};
const connectorStopConflictCopy: Record<Locale, string> = {
  "zh-Hans": "本次停止未执行：连接端状态已变化。请读取当前状态后再操作。",
  "zh-Hant": "本次停止未執行：連接端狀態已改變。請讀取目前狀態後再操作。",
  "lzh-Hant": "此止未行，接端之狀已移。請察其今狀而後行。",
  en: "This stop did not run: the connector changed. Read its current state before trying again.",
  fr: "Cet arrêt n’a pas été exécuté : le connecteur a changé. Consultez son état actuel avant de réessayer.",
  eo: "Ĉi tiu haltigo ne okazis: la konektilo ŝanĝiĝis. Legu ĝian aktualan staton antaŭ reprovo.",
};
const validationIndex: Record<
  Exclude<FRPValidationCode, "frp_visitor_conflict">,
  0 | 1 | 2 | 3
> = {
  frp_visitor_invalid: 0,
  frp_visitor_credentials_invalid: 1,
  frp_visitor_retired_key: 2,
  frp_visitor_port_in_use: 3,
};
const role = computed(() => props.role ?? "visitor");
const isConnector = computed(() => role.value.startsWith("connector"));
const isRelay = computed(() => role.value.startsWith("relay"));
const isSecondary = computed(() => role.value.endsWith("-secondary"));
const defaultRelayPort = computed(() => (isSecondary.value ? 17442 : 17441));
const defaultLocalPort = computed(() =>
  isConnector.value
    ? isSecondary.value
      ? 17446
      : 17443
    : isSecondary.value
      ? 17447
      : 17444,
);
const prefix = computed(() =>
  role.value === "visitor" ? "frp-managed" : "frp-" + role.value,
);
const t = computed(() => {
  const base = [...copy[props.locale]];
  if (isConnector.value)
    [0, 1, 4, 6, 7, 9, 11].forEach((slot, i) => {
      base[slot] = connectorCopy[props.locale][i];
    });
  if (isRelay.value)
    [0, 1, 2, 3, 6, 7, 9, 11].forEach((slot, i) => {
      base[slot] = relayCopy[props.locale][i];
    });
  base[0] += isSecondary.value ? " B" : " A";
  return base;
});
const route = computed(() => "frp-peer/" + role.value);
const isVisitor = computed(() => !isRelay.value && !isConnector.value);
const readinessCopy: Record<Locale, readonly [string, string, string, string]> =
  {
    "zh-Hans": [
      "访客连通状态",
      "预期响应的 SHA-256（可选）",
      "仅检查此访客回环端口上的固定路径 /.well-known/happy-frp-readiness。留空仅确认本机监听，不请求远端。",
      "本机监听已确认；未检查远端服务。",
    ],
    "zh-Hant": [
      "訪客連通狀態",
      "預期回應的 SHA-256（選填）",
      "僅檢查此訪客回環連接埠上的固定路徑 /.well-known/happy-frp-readiness。留空僅確認本機監聽，不請求遠端。",
      "本機監聽已確認；未檢查遠端服務。",
    ],
    "lzh-Hant": [
      "訪端通否",
      "預期之應 SHA-256（可闕）",
      "惟驗此訪端回環之固定路徑 /.well-known/happy-frp-readiness。闕則惟察本機之聽，不求遠端。",
      "本機之聽已驗；遠端未驗。",
    ],
    en: [
      "Visitor connectivity",
      "Expected response SHA-256 (optional)",
      "Checks only /.well-known/happy-frp-readiness on this visitor’s loopback port. Leave blank to check just the local listener, without contacting the remote service.",
      "Local listener verified; remote service not checked.",
    ],
    fr: [
      "Connectivité du visiteur",
      "SHA-256 de la réponse attendue (facultatif)",
      "Vérifie uniquement /.well-known/happy-frp-readiness sur le port de boucle locale de ce visiteur. Laisser vide pour vérifier uniquement l’écoute locale sans contacter le service distant.",
      "Écoute locale vérifiée ; service distant non vérifié.",
    ],
    eo: [
      "Konekteblo de la vizitanto",
      "SHA-256 de la atendata respondo (nedeviga)",
      "Kontrolas nur /.well-known/happy-frp-readiness sur la loka buklopordo de ĉi tiu vizitanto. Lasu malplena por kontroli nur la lokan aŭskulton sen kontakti la foran servon.",
      "Loka aŭskulto kontrolita; fora servo ne kontrolita.",
    ],
  };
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
  stoppedFromRevision?: string;
  relayIP?: string;
  relayPort?: number;
  visitorPort?: number;
  targetPort?: number;
  bindAddresses?: string[];
  bindAddressUnavailable?: boolean;
  serviceName?: string;
  secondServiceName?: string;
  probeSHA256?: string;
  namedTLSHost?: string;
  readiness?: "unverified" | "listener-bound" | "probe-match" | "probe-failed";
  readinessValidForMS?: number;
};
type Action = Exclude<FRPOperatorAction, "save">;
const outcome = ref<FRPOperatorAction>();
const validationRejected = ref<FRPValidationCode>();
const reviewedView = ref<View>();
const actionLabel = (action: FRPOperatorAction) =>
  action === "revoke"
    ? revokeCopy[props.locale][2]
    : t.value[{ save: 10, start: 11, stop: 12, clear: 13 }[action]];
const view = ref<View>();
const readiness = ref<NonNullable<View["readiness"]>>("unverified");
const readinessDisplay = computed(() =>
  readiness.value === "probe-match"
    ? 10
    : readiness.value === "probe-failed"
      ? 11
      : 7,
);
const probeSHA256 = ref("");
const namedTLSHost = ref("");
const namedTLSCopy: Record<Locale, [string, string]> = {
  "zh-Hans": [
    "共享入口 TLS 名称（可选）",
    "仅用于本机 127.0.0.1。填写为该服务单独配置的证书 DNS 名称；留空保留旧模式。",
  ],
  "zh-Hant": [
    "共用入口 TLS 名稱（選填）",
    "僅限本機 127.0.0.1。請填該服務專用的憑證 DNS 名稱；留白維持舊模式。",
  ],
  "lzh-Hant": [
    "共門 TLS 之名（可闕）",
    "惟本機 127.0.0.1 可用。書其役專證之 DNS 名；闕則仍舊。",
  ],
  en: [
    "Shared ingress TLS name (optional)",
    "Only for local 127.0.0.1. Enter this service’s certificate DNS name. Leave blank to keep legacy mode.",
  ],
  fr: [
    "Nom TLS de l’entrée partagée (facultatif)",
    "Uniquement pour 127.0.0.1. Saisissez le nom DNS du certificat du service. Laissez vide pour conserver l’ancien mode.",
  ],
  eo: [
    "TLS-nomo de komuna enirejo (nedeviga)",
    "Nur por loka 127.0.0.1. Enigu la DNS-nomon de la serva atestilo. Lasu malplena por la malnova reĝimo.",
  ],
};
let readinessTimer: ReturnType<typeof setTimeout> | undefined;
function setReadiness(result?: View, elapsed = 0) {
  clearTimeout(readinessTimer);
  readiness.value = "unverified";
  if (!isVisitor.value || result?.state !== "running") return;
  const left = result.readinessValidForMS;
  if (
    (result.readiness !== "probe-match" &&
      result.readiness !== "probe-failed" &&
      result.readiness !== "listener-bound") ||
    typeof left !== "number" ||
    !Number.isInteger(left) ||
    left > 3000 ||
    left <= elapsed
  )
    return;
  readiness.value = result.readiness;
  readinessTimer = setTimeout(() => {
    readiness.value = "unverified";
  }, left - elapsed);
}
const sharedRelay = computed(
  () => isRelay.value && !!view.value?.secondServiceName,
);
const unavailable = ref(false);
const statusFailed = ref(false);
const observationFresh = ref(false);
const observationExpired = computed(
  () => !!view.value && !observationFresh.value,
);
const awaitingFirstObservation = ref(true);
let observationTimer: ReturnType<typeof setTimeout> | undefined;
const OBSERVATION_MS = 3000;
type LocalClock = { monotonic: number; wall: number };
let observationAt: LocalClock | undefined;

const readClocks = (): LocalClock => ({
  monotonic: performance.now(),
  wall: Date.now(),
});
function elapsedSince(start: LocalClock) {
  const current = readClocks();
  const monotonic = current.monotonic - start.monotonic;
  const wall = current.wall - start.wall;
  // A browser can suspend delivery of timers and a platform may pause
  // performance.now during sleep. Neither clock may extend authorization.
  return monotonic < 0 || wall < 0 ? Infinity : Math.max(monotonic, wall);
}
const pageHidden = () =>
  typeof document !== "undefined" && document.visibilityState === "hidden";

const readinessText = computed(() =>
  readiness.value === "listener-bound"
    ? readinessCopy[props.locale][3]
    : frpPeerCopy[props.locale][readinessDisplay.value],
);
function clearObservation() {
  clearTimeout(observationTimer);
  observationAt = undefined;
  observationFresh.value = false;
}
// Background polls can refresh the displayed worker, never the operator's
// explicit read of an unresolved operation. Keep its original two clocks.
let reviewedAt: LocalClock | undefined;
let reviewTimer: ReturnType<typeof setTimeout> | undefined;
function clearManualReview() {
  clearTimeout(reviewTimer);
  reviewedAt = undefined;
  reviewedView.value = undefined;
}
function manualReviewCurrent() {
  if (!reviewedAt || elapsedSince(reviewedAt) >= OBSERVATION_MS) {
    clearManualReview();
    return false;
  }
  return true;
}
function expireObservation() {
  clearObservation();
  clearManualReview();
  invalidateDecision();
}
function publishObservation(started: LocalClock) {
  const elapsed = elapsedSince(started);
  clearObservation();
  if (!pageHidden() && elapsed < OBSERVATION_MS) {
    observationAt = started;
    observationFresh.value = true;
    observationTimer = setTimeout(expireObservation, OBSERVATION_MS - elapsed);
  } else {
    expireObservation();
  }
}
function observationIsCurrent() {
  if (!observationAt || !observationFresh.value) return false;
  if (pageHidden() || elapsedSince(observationAt) >= OBSERVATION_MS) {
    expireObservation();
    return false;
  }
  return true;
}
// Show only saved public routing fields. Keep the role and its own local
// endpoint distinct even when two clients use the same relay IP and port.
function clientRoute(v: View) {
  const local = isConnector.value ? v.targetPort : v.visitorPort;
  const port = (n?: number) =>
    n !== undefined && Number.isInteger(n) && n >= 1024 && n <= 65535;
  if (
    isRelay.value ||
    v.state === "unconfigured" ||
    v.state === "revoked" ||
    v.secondServiceName !== undefined ||
    (isConnector.value ? v.visitorPort : v.targetPort) !== undefined ||
    typeof v.relayIP !== "string" ||
    !/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(v.relayIP) ||
    !v.relayIP.split(".").every((part) => Number(part) <= 255) ||
    !port(v.relayPort) ||
    !port(local) ||
    local === v.relayPort ||
    (v.serviceName !== undefined &&
      (typeof v.serviceName !== "string" ||
        !/^[a-z][a-z0-9-]{0,31}$/.test(v.serviceName))) ||
    (v.namedTLSHost !== undefined &&
      (typeof v.namedTLSHost !== "string" ||
        v.namedTLSHost.length > 253 ||
        !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
          v.namedTLSHost,
        ) ||
        v.relayIP !== "127.0.0.1"))
  )
    return;
  return [
    v.serviceName,
    v.namedTLSHost && "SNI: " + v.namedTLSHost,
    t.value[2] + ": " + v.relayIP + ":" + v.relayPort,
    t.value[4] + ": 127.0.0.1:" + local,
  ]
    .filter(Boolean)
    .join(" · ");
}
watch(
  () => {
    // A fresh GET can show the current role stopped without acknowledging a
    // previous Stop. Keep the detail panel's observation, not a success-looking
    // summary, until the owner explicitly reviews it.
    if (outcome.value)
      return {
        title: t.value[0],
        target: prefix.value + "-title",
        state: "unknown",
        label: outcomeCopy[props.locale][0] + ": " + actionLabel(outcome.value),
      };
    const reading = view.value;
    const current = reading && observationFresh.value;
    const { owner, session, role } = props;
    const observed = observationAt;
    const service = (name?: string) =>
      typeof name === "string" && /^[a-z][a-z0-9-]{0,31}$/.test(name);
    const shared =
      current &&
      isRelay.value &&
      !outcome.value &&
      reading.state !== "unconfigured" &&
      reading.state !== "revoked" &&
      reading.namedTLSHost === undefined &&
      service(reading.serviceName) &&
      service(reading.secondServiceName) &&
      reading.serviceName !== reading.secondServiceName;
    return {
      savedSharedRelay: shared
        ? (currentOwner: string, currentSession: string) =>
            owner === currentOwner &&
            session === currentSession &&
            props.owner === owner &&
            props.session === session &&
            props.role === role &&
            observed !== undefined &&
            observed === observationAt &&
            reading === view.value &&
            !outcome.value &&
            !pageHidden() &&
            elapsedSince(observed) < OBSERVATION_MS
        : undefined,
      title: t.value[0],
      target: prefix.value + "-title",
      state: current
        ? reading.state
        : unavailable.value
          ? "unavailable"
          : awaitingFirstObservation.value
            ? "pending"
            : "unknown",
      label: current
        ? t.value[16 + states.indexOf(reading.state)]
        : unavailable.value
          ? t.value[24]
          : awaitingFirstObservation.value
            ? messages[props.locale].pending
            : frpPeerCopy[props.locale][3],
      clientRoute: current && !outcome.value ? clientRoute(reading) : undefined,
      savedListener:
        current &&
        isRelay.value &&
        reading.state !== "unconfigured" &&
        reading.state !== "revoked" &&
        typeof reading.relayIP === "string" &&
        /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(reading.relayIP) &&
        reading.relayIP.split(".").every((part) => Number(part) <= 255) &&
        typeof reading.relayPort === "number" &&
        Number.isInteger(reading.relayPort) &&
        reading.relayPort >= 1024 &&
        reading.relayPort <= 65535
          ? `${reading.relayIP}:${reading.relayPort}`
          : undefined,
      detail:
        current && isVisitor.value && reading.state === "running"
          ? readinessText.value
          : undefined,
      readiness:
        current && isVisitor.value && reading.state === "running"
          ? readiness.value
          : undefined,
    };
  },
  (status) => emit("status", status),
  { immediate: true },
);
const failed = ref(false);
const busy = ref(false);
const pending = ref<Action>();
// Client A and B can share the same relay port without using named TLS.
// The role URL selects a worker; retain the reviewed service and local port too.
const sameEndpoint = (before: View, after: View) =>
  before.relayIP === after.relayIP &&
  before.relayPort === after.relayPort &&
  before.serviceName === after.serviceName &&
  before.secondServiceName === after.secondServiceName &&
  before.namedTLSHost === after.namedTLSHost &&
  before.targetPort === after.targetPort &&
  before.visitorPort === after.visitorPort;
const sameDecision = (before: View, after: View) =>
  before.state === after.state &&
  before.revision === after.revision &&
  sameEndpoint(before, after);
function invalidateDecision() {
  pending.value = undefined;
  resetSecrets();
}
const relayIP = ref(""),
  relayPort = ref(defaultRelayPort.value),
  visitorPort = ref(defaultLocalPort.value);
const ca = ref(""),
  certificate = ref(""),
  privateKey = ref(""),
  token = ref(""),
  visitorSecret = ref("");
const shared = ref(false);
const serviceName = ref("");
const secondServiceName = ref("");
const secondServiceSecret = ref("");
const servicePattern = String.raw`[a-z][a-z0-9\-]{0,31}`;
const approved = ref(false);
const editing = ref(false);
const showForm = computed(
  () => editing.value || view.value?.state === "unconfigured",
);
const active = computed(() =>
  ["starting", "running", "stopping"].includes(view.value?.state ?? ""),
);
const relayBindAddresses = computed(() => view.value?.bindAddresses ?? []);
const savedRelayBindUnavailable = computed(
  () => isRelay.value && view.value?.bindAddressUnavailable === true,
);
const missingRelayBindAddresses = computed(
  () =>
    isRelay.value &&
    !!view.value &&
    showForm.value &&
    !active.value &&
    relayBindAddresses.value.length === 0,
);
let life: AbortController | undefined;
let outstanding: ReturnType<typeof frpOutstanding> | undefined;
let sequence = 0;
let approvalEpoch = 0;
let timer: ReturnType<typeof setTimeout> | undefined;

function resetSecrets() {
  invalidate();
  ca.value = "";
  certificate.value = "";
  privateKey.value = "";
  token.value = "";
  visitorSecret.value = "";
  secondServiceSecret.value = "";
}
const planCopy: Record<Locale, readonly string[]> = {
  "zh-Hans": [
    "在此粘贴已核对的 --client-plan JSON，仅填本角色的本机中继与服务名。不要粘贴凭据。",
    "计划不匹配，未填入配置。",
    "客户端证书 SHA-256",
    "请填入匹配的客户端证书。",
    "清空导入及凭据草稿",
    "本机端口不能与中继端口相同。",
  ],
  "zh-Hant": [
    "在此貼上已核對的 --client-plan JSON，僅填本角色的本機中繼與服務名稱。勿貼上憑證資料。",
    "計畫不符，未填入設定。",
    "用戶端憑證 SHA-256",
    "請填入相符的用戶端憑證。",
    "清空匯入及憑證草稿",
    "本機連接埠不可與中繼相同。",
  ],
  "lzh-Hant": [
    "貼已核之 --client-plan JSON，惟錄本機中繼與此職之役名。勿貼密鑰。",
    "所錄不合，未填。",
    "客端憑證 SHA-256",
    "請錄相符之客端憑證。",
    "清所錄及憑證草稿",
    "本機之埠不得與中繼同。",
  ],
  en: [
    "Paste reviewed --client-plan JSON here. Only this role’s loopback relay and service name are filled. No credentials.",
    "Plan mismatch. No fields changed.",
    "Client certificate SHA-256",
    "Enter the matching client certificate.",
    "Clear imported settings and credential draft",
    "Choose a local port different from the relay port.",
  ],
  fr: [
    "Collez le JSON --client-plan vérifié, sans identifiants. Seuls le relais local et le nom du service de ce rôle seront saisis.",
    "Plan incompatible. Aucun champ modifié.",
    "SHA-256 du certificat client",
    "Saisissez le certificat client correspondant.",
    "Effacer l’import et les identifiants saisis",
    "Le port local doit être distinct de celui du relais.",
  ],
  eo: [
    "Algluu kontrolitan JSON de --client-plan sen sekretoj. Nur la loka relajso kaj servonomo de tiu rolo estos plenigitaj.",
    "La plano ne kongruas. Neniu ŝanĝo.",
    "SHA-256 de la klienta atestilo",
    "Enigu la kongruan klientan atestilon.",
    "Forigi importon kaj malneton de akreditaĵoj",
    "Elektu lokan pordon malsaman al tiu de la relajso.",
  ],
};
const imported = ref<
  NonNullable<ReturnType<typeof selectClientPlan>> & { revision: string }
>();
const planInvalid = ref(false);
const planCertMatches = ref(false);
const canPastePlan = computed(
  () =>
    !isRelay.value &&
    !editing.value &&
    !busy.value &&
    !outcome.value &&
    view.value?.state === "unconfigured" &&
    !imported.value &&
    !relayIP.value &&
    relayPort.value === defaultRelayPort.value &&
    visitorPort.value === defaultLocalPort.value &&
    !namedTLSHost.value &&
    !serviceName.value &&
    !probeSHA256.value &&
    !ca.value &&
    !certificate.value &&
    !privateKey.value &&
    !token.value &&
    !visitorSecret.value &&
    !approved.value,
);
function pasteClientPlan(event: ClipboardEvent) {
  if (!canPastePlan.value || !observationIsCurrent() || !view.value) return;
  const selected = selectClientPlan(
    event.clipboardData?.getData("text/plain") ?? "",
    role.value,
  );
  if (!selected) {
    planInvalid.value = true;
    return;
  }
  invalidateDecision();
  planInvalid.value = false;
  imported.value = { ...selected, revision: view.value.revision };
  relayIP.value = selected.relayIP;
  relayPort.value = selected.relayPort;
  serviceName.value = selected.serviceName;
}
watch(
  [imported, certificate],
  ([plan, pem], _, onCleanup) => {
    planCertMatches.value = false;
    if (!plan) return;
    invalidate();
    let current = true;
    onCleanup(() => {
      current = false;
    });
    void matchesPlannedCertificate(pem, plan.certificateSHA256).then((ok) => {
      if (current) planCertMatches.value = ok;
    });
  },
  { flush: "sync" },
);
const planReady = computed(() => {
  const p = imported.value;
  return (
    !p ||
    (planCertMatches.value &&
      view.value?.state === "unconfigured" &&
      view.value.revision === p.revision &&
      p.serviceName === serviceName.value &&
      p.relayIP === relayIP.value &&
      p.relayPort === relayPort.value &&
      p.relayPort !== visitorPort.value &&
      !namedTLSHost.value)
  );
});
// A retired relay slot keeps its ledger marker after a replacement profile
// is removed. Its current bind candidates are not a saved listener.
function clearedRole(v: View) {
  return (
    (v.state === "unconfigured" || (isRelay.value && v.state === "revoked")) &&
    Object.keys(v).every(
      (key) =>
        key === "state" ||
        key === "revision" ||
        (isRelay.value &&
          key === "bindAddresses" &&
          Array.isArray(v.bindAddresses)),
    )
  );
}
function resetProfileDraft() {
  imported.value = undefined;
  planInvalid.value = false;
  relayIP.value = "";
  relayPort.value = defaultRelayPort.value;
  visitorPort.value = defaultLocalPort.value;
  probeSHA256.value = "";
  namedTLSHost.value = "";
  editing.value = false;
  shared.value = false;
  serviceName.value = "";
  secondServiceName.value = "";
  resetSecrets();
}
// Keep only the current client profile's opaque revision across a failed
// read. Losing the snapshot alone does not turn an edited route into a new one.
let savedClientRevision: string | undefined;
function reset() {
  savedClientRevision = undefined;
  life?.abort();
  life = undefined;
  outstanding = undefined;
  outcome.value = undefined;
  validationRejected.value = undefined;
  clearManualReview();
  clearTimeout(timer);
  clearObservation();
  awaitingFirstObservation.value = true;
  view.value = undefined;
  setReadiness();
  pending.value = undefined;
  failed.value = false;
  statusFailed.value = false;
  busy.value = false;
  unavailable.value = false;
  resetProfileDraft();
}
async function request(
  operation: AbortController,
  command?: {
    action: FRPOperatorAction;
    revision: string;
    profile?: Pick<
      View,
      | "relayIP"
      | "relayPort"
      | "serviceName"
      | "namedTLSHost"
      | "visitorPort"
      | "targetPort"
      | "probeSHA256"
    >;
  },
) {
  const reviewed = view.value;
  // Freeze public fields from the submitted client command, not the mutable
  // draft. The role's AbortController fences a replaced owner, session or slot.
  const client =
    command?.action === "save" && !isRelay.value ? command.profile : undefined;
  const plan = client && imported.value;
  const plannedSave: View | undefined = command &&
    client && {
      revision: plan?.revision ?? command.revision,
      state: "stopped",
      relayIP: plan?.relayIP ?? client.relayIP,
      relayPort: plan?.relayPort ?? client.relayPort,
      serviceName: plan?.serviceName ?? (client.serviceName || undefined),
      namedTLSHost: client.namedTLSHost,
      targetPort: client.targetPort,
      visitorPort: client.visitorPort,
      probeSHA256: client.probeSHA256,
    };
  const ongoing = ++sequence;
  const started = readClocks();
  const headers = managementHeaders(route.value);
  if (
    !/^[a-f0-9]{64}$/.test(props.owner) ||
    props.session !== headers["X-Happy-Session"]
  )
    throw Error("unauthorized");
  const signal = AbortSignal.any([operation.signal, AbortSignal.timeout(7000)]);
  const res = await fetch("/api/" + route.value, {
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
    if (!(await readFRPRoleUnavailable(res)))
      throw Error("frp_visitor_unavailable");
    if (operation.signal.aborted || life !== operation || ongoing !== sequence)
      return;
    awaitingFirstObservation.value = false;
    unavailable.value = true;
    clearObservation();
    setReadiness();
    statusFailed.value = false;
    view.value = undefined;
    clearManualReview();
    invalidateDecision();
    return;
  }
  // The manager emits 200 for both a complete observation and an applied
  // command. A 202 body cannot acknowledge a stop or unlock a manual review.
  if (res.redirected) throw Error("frp_visitor_unavailable");
  if (!res.ok || res.status !== 200) {
    const rejection =
      command &&
      (await readFRPValidationRejection(
        res,
        command.action,
        isConnector.value,
      ));
    if (operation.signal.aborted || life !== operation || ongoing !== sequence)
      return;
    if (rejection) throw new FRPValidationRejection(rejection);
    throw Error("frp_visitor_unavailable");
  }
  const result = (await res.json()) as View;
  if (operation.signal.aborted || life !== operation || ongoing !== sequence)
    return;
  if (
    !result ||
    // A stop receipt belongs only to its POST, never to a fresh status GET.
    (!command && result.stoppedFromRevision !== undefined) ||
    !states.includes(result.state) ||
    !/^[a-f0-9]{32}$/.test(result.revision)
  )
    throw Error("frp_visitor_unavailable");
  if (
    plannedSave &&
    (command?.revision !== plannedSave.revision ||
      result.revision === plannedSave.revision ||
      result.state !== plannedSave.state ||
      result.stoppedFromRevision !== undefined ||
      !sameEndpoint(plannedSave, result) ||
      result.probeSHA256 !== plannedSave.probeSHA256)
  )
    throw Error("frp_client_save_unconfirmed");
  if (result.state === "unconfigured" && !clearedRole(result))
    throw Error("frp_client_scope_unconfirmed");
  if (
    command?.action === "clear" &&
    (!clearedRole(result) || result.revision === command.revision)
  )
    throw Error("frp_clear_receipt_unconfirmed");
  // A relay can report revoked while still masking an uncleared profile.
  // Only a completed retirement returns a fresh, empty revoked slot.
  if (
    command?.action === "revoke" &&
    (result.state !== "revoked" ||
      result.revision === command.revision ||
      !clearedRole(result))
  )
    throw Error("frp_revoke_receipt_unconfirmed");
  // Start and stop retain the saved profile. A shared relay receipt must
  // keep the ordered pair and listener, not just the lifecycle revision.
  if (command?.action === "start" || command?.action === "stop") {
    if (!reviewed || !sameEndpoint(reviewed, result))
      throw Error("frp_client_scope_unconfirmed");
    if (
      isRelay.value &&
      (reviewed.serviceName || reviewed.secondServiceName) &&
      (!reviewed.serviceName ||
        !reviewed.secondServiceName ||
        reviewed.serviceName === reviewed.secondServiceName ||
        !reviewed.relayIP ||
        !reviewed.relayPort)
    )
      throw Error("frp_relay_scope_unconfirmed");
  }
  // An admitted start advances the role revision and enters its own
  // starting lifecycle. A generic stopped snapshot cannot acknowledge it.
  if (
    command?.action === "start" &&
    ((result.state !== "starting" && result.state !== "running") ||
      result.revision === command.revision)
  )
    throw Error("frp_start_receipt_unconfirmed");
  // Current state is not proof of an earlier Stop. Do not publish an
  // inexact mutation reply; the existing unknown-outcome flow reads state.
  if (
    command?.action === "stop" &&
    (result.state !== "stopped" ||
      result.revision === command.revision ||
      result.stoppedFromRevision !== command.revision)
  )
    throw Error("frp_stop_receipt_unconfirmed");
  if (
    !isRelay.value &&
    result.state === "unconfigured" &&
    result.revision === savedClientRevision
  )
    throw Error("frp_client_scope_unconfirmed");
  if (view.value && !sameDecision(view.value, result)) invalidateDecision();
  if (
    imported.value &&
    (result.state !== "unconfigured" ||
      result.revision !== imported.value.revision)
  )
    resetProfileDraft();
  if (
    !outcome.value &&
    clearedRole(result) &&
    (command?.action === "clear" ||
      savedClientRevision ||
      (reviewed && !clearedRole(reviewed)))
  )
    resetProfileDraft();
  if (!isRelay.value && result.state !== "unconfigured")
    savedClientRevision = result.revision;
  else if (!outcome.value) savedClientRevision = undefined;
  if (reviewedView.value && !sameDecision(reviewedView.value, result))
    clearManualReview();
  unavailable.value = false;
  statusFailed.value = false;
  awaitingFirstObservation.value = false;
  view.value = result;
  if (savedRelayBindUnavailable.value && pending.value === "start")
    pending.value = undefined;
  setReadiness(result, elapsedSince(started));
  publishObservation(started);
  return result;
}
function scheduleStatusRefresh(operation: AbortController) {
  if (life !== operation || operation.signal.aborted) return;
  clearTimeout(timer);
  // A missing role is decided at server startup. Do not repeatedly query
  // each uninstalled slot; an explicit read can detect a replacement startup.
  if (!unavailable.value)
    timer = setTimeout(() => void refresh(operation), 1400);
}
async function refresh(operation: AbortController) {
  const expected = sequence + 1;
  try {
    if (!busy.value && validationRejected.value !== "frp_visitor_conflict")
      await request(operation);
  } catch {
    if (!operation.signal.aborted && !busy.value && sequence === expected) {
      view.value = undefined;
      clearObservation();
      setReadiness();
      clearManualReview();
      invalidateDecision();
      unavailable.value = false;
      statusFailed.value = true;
      awaitingFirstObservation.value = false;
    }
  } finally {
    scheduleStatusRefresh(operation);
  }
}
async function retryStatus() {
  const operation = life;
  if (!operation || busy.value) return;
  busy.value = true;
  try {
    const observed = await request(operation);
    if (
      life === operation &&
      observed &&
      observationIsCurrent() &&
      validationRejected.value === "frp_visitor_conflict"
    )
      validationRejected.value = undefined;
    if (
      life === operation &&
      outcome.value &&
      observed &&
      observationIsCurrent() &&
      observationAt
    ) {
      clearManualReview();
      const started = observationAt;
      const remaining = OBSERVATION_MS - elapsedSince(started);
      if (remaining > 0) {
        reviewedAt = started;
        reviewedView.value = observed;
        reviewTimer = setTimeout(() => {
          if (reviewedAt === started) clearManualReview();
        }, remaining);
      }
    }
  } catch {
    if (life === operation) {
      unavailable.value = false;
      statusFailed.value = true;
      awaitingFirstObservation.value = false;
      view.value = undefined;
      clearObservation();
      setReadiness();
      clearManualReview();
      invalidateDecision();
    }
  } finally {
    if (life === operation) {
      busy.value = false;
      scheduleStatusRefresh(operation);
    }
  }
}
watch(
  () => [props.owner, props.session, props.role],
  () => {
    reset();
    const scope = frpOutstanding(props.owner, props.session);
    if (!props.owner || !props.session) return;
    outstanding = scope;
    outcome.value = scope.get(role.value);
    life = new AbortController();
    void refresh(life);
  },
  { immediate: true, flush: "sync" },
);
function recheckVisibility() {
  observationIsCurrent();
}
onMounted(() => {
  if (typeof document !== "undefined")
    document.addEventListener("visibilitychange", recheckVisibility);
  if (typeof window !== "undefined")
    window.addEventListener("focus", recheckVisibility);
});
onUnmounted(() => {
  if (typeof document !== "undefined")
    document.removeEventListener("visibilitychange", recheckVisibility);
  if (typeof window !== "undefined")
    window.removeEventListener("focus", recheckVisibility);
  reset();
});

function acknowledgeOutcome() {
  if (
    !outcome.value ||
    busy.value ||
    !observationIsCurrent() ||
    !view.value ||
    !reviewedView.value ||
    !manualReviewCurrent() ||
    !sameDecision(view.value, reviewedView.value)
  )
    return;
  if (
    (outcome.value === "clear" || savedClientRevision) &&
    clearedRole(view.value)
  ) {
    resetProfileDraft();
    savedClientRevision = undefined;
  }
  outstanding?.delete(role.value);
  outcome.value = undefined;
  clearManualReview();
  failed.value = false;
}

function edit() {
  relayIP.value = view.value?.relayIP ?? "";
  serviceName.value = view.value?.serviceName ?? "";
  probeSHA256.value = view.value?.probeSHA256 ?? "";
  namedTLSHost.value = view.value?.namedTLSHost ?? "";
  secondServiceName.value = view.value?.secondServiceName ?? "";
  shared.value = Boolean(view.value?.secondServiceName);
  relayPort.value = view.value?.relayPort ?? defaultRelayPort.value;
  visitorPort.value = isConnector.value
    ? (view.value?.targetPort ?? defaultLocalPort.value)
    : (view.value?.visitorPort ?? defaultLocalPort.value);
  resetSecrets();
  pending.value = undefined;
  editing.value = true;
}
function invalidate() {
  approvalEpoch++;
  approved.value = false;
}
async function change(action: FRPOperatorAction) {
  const operation = life,
    current = view.value,
    scope = outstanding,
    slot = role.value;
  if (
    !operation ||
    !current ||
    !observationIsCurrent() ||
    !scope ||
    outcome.value ||
    busy.value ||
    (action === "start" && savedRelayBindUnavailable.value) ||
    (action === "save" && (!approved.value || !planReady.value)) ||
    (action !== "save" && pending.value !== action)
  )
    return;
  const approval = approvalEpoch;
  validationRejected.value = undefined;
  failed.value = false;
  busy.value = true;
  let sent = false;
  const reviewStarted = readClocks();
  try {
    // This read belongs to this exact role and session, not the external
    // peer-status monitor. Keep the server's revision check on the write.
    const fresh = await request(operation);
    if (life !== operation || operation.signal.aborted) return;
    if (!fresh || !observationIsCurrent() || !sameDecision(current, fresh)) {
      invalidateDecision();
      failed.value = true;
      return;
    }
    if (action === "start" && savedRelayBindUnavailable.value) return;
    if (
      action === "save" &&
      (approval !== approvalEpoch || !approved.value || !planReady.value)
    )
      return;
    if (action !== "save" && pending.value !== action) return;
    const command = {
      action,
      revision: current.revision,
      confirm: true,
      ...(action === "save"
        ? {
            profile: {
              relayIP: relayIP.value.trim(),
              relayPort: relayPort.value,
              ...(isRelay.value
                ? {}
                : isConnector.value
                  ? { targetPort: visitorPort.value }
                  : { visitorPort: visitorPort.value }),
              ...(isVisitor.value && probeSHA256.value
                ? { probeSHA256: probeSHA256.value }
                : {}),
              ...(!isRelay.value && namedTLSHost.value
                ? { namedTLSHost: namedTLSHost.value }
                : {}),
              ca: ca.value,
              certificate: certificate.value,
              privateKey: privateKey.value,
              token: token.value.trim(),
              visitorSecret: visitorSecret.value.trim(),
              ...(!isRelay.value || shared.value
                ? { serviceName: serviceName.value.trim() }
                : {}),
              ...(isRelay.value && shared.value
                ? {
                    secondServiceName: secondServiceName.value.trim(),
                    secondServiceSecret: secondServiceSecret.value.trim(),
                  }
                : {}),
            },
          }
        : {}),
    };
    invalidateDecision();
    clearObservation();
    if (action === "stop") setReadiness();
    sent = true;
    // Remember only the attempted action if a route change aborts the reply.
    scope.set(slot, action);
    const confirmed = await request(operation, command);
    if (life === operation && confirmed) {
      scope.delete(slot);
      editing.value = false;
    }
  } catch (err) {
    if (life === operation) {
      if (sent && err instanceof FRPValidationRejection) {
        scope.delete(slot);
        validationRejected.value = err.code;
        if (err.code === "frp_visitor_conflict") {
          // The exact refusal did not stop this connector. Its preceding
          // observation is stale; wait for an explicit read of current state.
          clearObservation();
          clearManualReview();
          setReadiness();
          view.value = undefined;
          return;
        }
        // Exact validation refusals are pre-mutation. Reuse only what
        // remains of the same role's immediately preceding read window.
        publishObservation(reviewStarted);
        return;
      }
      failed.value = true;
      view.value = undefined;
      invalidateDecision();
      if (sent) {
        outcome.value = action;
        try {
          await request(operation);
        } catch {
          /* status stays unconfirmed; never replay an ambiguous mutation */
        }
      }
    }
  } finally {
    if (life === operation) busy.value = false;
  }
}
</script>

<template>
  <section
    :id="prefix + '-visitor'"
    class="surface"
    :aria-labelledby="prefix + '-title'"
  >
    <h2 :id="prefix + '-title'" tabindex="-1">{{ t[0] }}</h2>
    <p>{{ t[1] }}</p>
    <div v-if="unavailable" :id="prefix + '-runtime-help'" role="status">
      <p>{{ t[24] }}</p>
      <code>/usr/local/libexec/happy/{{ isRelay ? "frps" : "frpc" }}</code>
      <p>{{ runtimeHelp[locale] }}</p>
    </div>
    <p
      v-if="statusFailed || (observationExpired && !busy)"
      :id="prefix + '-status-unavailable'"
      role="status"
    >
      {{ frpPeerCopy[locale][3] }}
    </p>
    <p
      v-if="failed && !outcome"
      :id="prefix + '-operation-warning'"
      role="alert"
    >
      {{ t[23] }}
    </p>
    <p
      v-if="validationRejected"
      :id="prefix + '-validation-rejected'"
      :data-code="validationRejected"
      role="alert"
    >
      {{
        validationRejected === "frp_visitor_conflict"
          ? connectorStopConflictCopy[locale]
          : validationCopy[locale][validationIndex[validationRejected]]
      }}
    </p>
    <div v-if="outcome" :id="prefix + '-outcome'" :data-action="outcome">
      <p role="alert">
        {{ outcomeCopy[locale][0] }}: {{ actionLabel(outcome) }}
      </p>
      <p>{{ outcomeCopy[locale][1] }}</p>
    </div>
    <button
      v-if="
        outcome ||
        validationRejected === 'frp_visitor_conflict' ||
        unavailable ||
        observationExpired ||
        savedRelayBindUnavailable ||
        missingRelayBindAddresses ||
        ((statusFailed || failed) && !view)
      "
      :id="prefix + '-retry-state'"
      type="button"
      :disabled="busy"
      @click="retryStatus"
    >
      {{ messages[locale].refresh }}
    </button>
    <button
      v-if="outcome"
      :id="prefix + '-review-outcome'"
      type="button"
      :disabled="busy || !observationFresh || !reviewedView"
      @click="acknowledgeOutcome"
    >
      {{ outcomeCopy[locale][2] }}
    </button>
    <template v-if="view && observationFresh">
      <p :id="prefix + '-state'" role="status" :data-state="view.state">
        {{ t[16 + states.indexOf(view.state)] }}
      </p>
      <p
        v-if="isVisitor && (view.probeSHA256 || view.readiness)"
        :id="prefix + '-readiness'"
        role="status"
        :data-readiness="readiness"
      >
        {{ readinessCopy[locale][0] }}:
        {{ readinessText }}
      </p>
      <p v-if="view.relayIP">
        <code>{{ view.relayIP }}:{{ view.relayPort }}</code>
        <code v-if="!isRelay">
          · 127.0.0.1:{{
            isConnector ? view.targetPort : view.visitorPort
          }}</code
        >
      </p>
      <p
        v-if="savedRelayBindUnavailable"
        :id="prefix + '-saved-bind-warning'"
        role="status"
      >
        {{ relayBindCopy[locale][2] }}
      </p>
      <p v-if="view.serviceName">
        <code>{{ view.serviceName }}</code
        ><code v-if="view.secondServiceName">
          · {{ view.secondServiceName }}</code
        >
      </p>
      <p v-if="!isRelay && view.namedTLSHost" :id="prefix + '-saved-tls-host'">
        {{ namedTLSCopy[locale][0] }}: <code>{{ view.namedTLSHost }}</code>
      </p>
      <p v-if="view.secondServiceName">{{ namedCopy[locale][4] }}</p>
      <form
        v-if="!outcome && showForm && !active"
        @submit.prevent="change('save')"
      >
        <label v-if="canPastePlan">
          {{ planCopy[locale][0] }}
          <input
            :id="prefix + '-plan'"
            autocomplete="off"
            spellcheck="false"
            @beforeinput.prevent
            @drop.prevent
            @paste.prevent="pasteClientPlan"
          />
          <span v-if="planInvalid" :id="prefix + '-plan-invalid'" role="alert">
            {{ planCopy[locale][1] }}
          </span>
        </label>
        <div v-if="imported">
          <p>
            {{ planCopy[locale][2] }}:
            <code class="client-pin">{{ imported.certificateSHA256 }}</code>
          </p>
          <p v-if="imported.relayPort === visitorPort" role="alert">
            {{ planCopy[locale][5] }}
          </p>
          <p v-if="!planCertMatches" role="status">{{ planCopy[locale][3] }}</p>
          <button
            :id="prefix + '-discard-plan'"
            type="button"
            :disabled="busy"
            @click="resetProfileDraft"
          >
            {{ planCopy[locale][4] }}
          </button>
        </div>
        <label
          >{{ t[2] }}
          <input
            :id="prefix + '-relay'"
            :readonly="!!imported"
            :list="isRelay ? prefix + '-addresses' : undefined"
            :aria-describedby="isRelay ? prefix + '-bind-guidance' : undefined"
            v-model="relayIP"
            maxlength="15"
            required
            @input="invalidate"
        /></label>
        <datalist v-if="isRelay" :id="prefix + '-addresses'">
          <option
            v-for="address in relayBindAddresses"
            :key="address"
            :value="address"
          />
        </datalist>
        <p v-if="isRelay" :id="prefix + '-bind-guidance'" role="status">
          {{ relayBindCopy[locale][relayBindAddresses.length ? 0 : 1] }}
          <template v-for="address in relayBindAddresses" :key="address">
            <code>{{ address }}</code
            >{{ " " }}
          </template>
        </p>
        <label
          >{{ t[3] }}
          <input
            :id="prefix + '-relay-port'"
            :readonly="!!imported"
            v-model.number="relayPort"
            type="number"
            min="1024"
            max="65535"
            required
            @input="invalidate"
        /></label>
        <label v-if="!isRelay"
          >{{ t[4] }}
          <input
            :id="prefix + '-local-port'"
            v-model.number="visitorPort"
            type="number"
            min="1024"
            max="65535"
            required
            @input="invalidate"
        /></label>
        <label v-if="!isRelay">
          {{ namedTLSCopy[locale][0] }}
          <input
            :id="prefix + '-named-tls-host'"
            :readonly="!!imported"
            v-model="namedTLSHost"
            maxlength="253"
            autocapitalize="none"
            spellcheck="false"
            autocomplete="off"
            :aria-describedby="prefix + '-named-tls-help'"
            @input="invalidate"
          />
        </label>
        <small v-if="!isRelay" :id="prefix + '-named-tls-help'">{{
          namedTLSCopy[locale][1]
        }}</small>
        <label v-if="isVisitor">
          {{ readinessCopy[locale][1] }}
          <input
            :id="prefix + '-probe-sha256'"
            v-model="probeSHA256"
            type="text"
            pattern="[a-f0-9]{64}"
            maxlength="64"
            spellcheck="false"
            autocomplete="off"
            :aria-describedby="prefix + '-probe-guidance'"
            @input="invalidate"
          />
        </label>
        <small v-if="isVisitor" :id="prefix + '-probe-guidance'">
          {{ readinessCopy[locale][2] }}
        </small>
        <label
          >{{ t[5] }}
          <textarea
            :id="prefix + '-ca'"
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
            :id="prefix + '-cert'"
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
            :id="prefix + '-key'"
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
            :id="prefix + '-token'"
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
            :id="prefix + '-secret'"
            v-model="visitorSecret"
            type="password"
            maxlength="64"
            minlength="64"
            autocomplete="off"
            required
            @input="invalidate"
        /></label>
        <label v-if="isRelay">
          <input
            :id="prefix + '-shared'"
            v-model="shared"
            type="checkbox"
            @change="invalidate"
          />
          {{ namedCopy[locale][0] }}
        </label>
        <label v-if="!isRelay || shared">
          {{ isRelay ? namedCopy[locale][5] : namedCopy[locale][1] }}
          <input
            :id="prefix + '-service'"
            :readonly="!!imported"
            v-model="serviceName"
            :pattern="servicePattern"
            maxlength="32"
            :required="isRelay && shared"
            autocomplete="off"
            spellcheck="false"
            @input="invalidate"
          />
        </label>
        <template v-if="isRelay && shared">
          <label
            >{{ namedCopy[locale][2] }}
            <input
              :id="prefix + '-second-service'"
              v-model="secondServiceName"
              :pattern="servicePattern"
              maxlength="32"
              required
              autocomplete="off"
              spellcheck="false"
              @input="invalidate"
            />
          </label>
          <label
            >{{ namedCopy[locale][3] }}
            <input
              :id="prefix + '-second-secret'"
              v-model="secondServiceSecret"
              type="password"
              minlength="64"
              maxlength="64"
              autocomplete="off"
              required
              @input="invalidate"
            />
          </label>
          <p>{{ namedCopy[locale][4] }}</p>
        </template>
        <label
          ><input
            :id="prefix + '-review'"
            v-model="approved"
            type="checkbox"
            :disabled="busy || !planReady"
          />
          {{ t[14] }}</label
        >
        <button
          :id="prefix + '-save'"
          type="submit"
          :disabled="busy || !approved || !planReady"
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
      <div v-else-if="!outcome && pending">
        <p v-if="pending === 'revoke'" :id="prefix + '-revoke-impact'">
          {{
            sharedRelay ? sharedRevokeCopy[locale][1] : revokeCopy[locale][1]
          }}
          <template v-if="sharedRelay">
            <code>{{ view.serviceName }}</code> ·
            <code>{{ view.secondServiceName }}</code>
          </template>
        </p>
        <p
          v-else-if="sharedRelay && pending === 'stop'"
          :id="prefix + '-stop-impact'"
        >
          {{ sharedStopCopy[locale] }}
          <code>{{ view.serviceName }}</code> ·
          <code>{{ view.secondServiceName }}</code>
        </p>
        <p
          v-else-if="
            isRelay &&
            !sharedRelay &&
            (pending === 'start' || pending === 'stop') &&
            view.relayIP &&
            view.relayPort
          "
          :id="prefix + '-action-scope'"
        >
          {{ t[pending === "start" ? 11 : 12] }}? {{ t[0] }} ·
          <code>{{ view.relayIP }}:{{ view.relayPort }}</code>
        </p>
        <p
          v-else-if="
            !isRelay &&
            (view.serviceName ||
              view.namedTLSHost ||
              (view.relayIP && view.relayPort)) &&
            (pending === 'start' || pending === 'stop')
          "
          :id="prefix + '-action-scope'"
        >
          {{ t[pending === "start" ? 11 : 12] }}? {{ t[0] }} ·
          <code>{{ view.relayIP }}:{{ view.relayPort }}</code>
          <code v-if="view.namedTLSHost"> · {{ view.namedTLSHost }}</code>
          <code v-if="view.serviceName"> · {{ view.serviceName }}</code>
          <template v-if="isConnector ? view.targetPort : view.visitorPort">
            · {{ t[4] }}
            <code
              >127.0.0.1:{{
                isConnector ? view.targetPort : view.visitorPort
              }}</code
            >
          </template>
        </p>
        <p v-else>
          {{ t[pending === "start" ? 11 : pending === "stop" ? 12 : 13] }}?
        </p>
        <button
          :id="prefix + '-confirm'"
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
      <div v-else-if="!outcome && view.state !== 'unconfigured'">
        <button
          v-if="
            isRelay && view.state !== 'revoked' && view.state !== 'stopping'
          "
          :id="prefix + '-revoke'"
          type="button"
          :disabled="busy"
          @click="pending = 'revoke'"
        >
          {{
            sharedRelay ? sharedRevokeCopy[locale][0] : revokeCopy[locale][0]
          }}
        </button>
        <button
          v-if="active"
          :id="prefix + '-stop'"
          type="button"
          :disabled="busy || view.state === 'stopping'"
          @click="pending = 'stop'"
        >
          {{ t[12] }}
        </button>
        <template v-else>
          <button
            v-if="!isRelay || view.state !== 'revoked'"
            :id="prefix + '-start'"
            type="button"
            :disabled="busy || savedRelayBindUnavailable"
            :aria-describedby="
              savedRelayBindUnavailable
                ? prefix + '-saved-bind-warning'
                : undefined
            "
            @click="pending = 'start'"
          >
            {{ t[11] }}
          </button>
          <button
            :id="prefix + '-edit'"
            type="button"
            :disabled="busy"
            @click="edit"
          >
            {{ t[10] }}
          </button>
          <button
            v-if="!isRelay || view.state !== 'revoked'"
            :id="prefix + '-clear'"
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
.client-pin {
  overflow-wrap: anywhere;
}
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
