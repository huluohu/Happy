import { computed, ref, shallowRef } from "vue";
import {
  confirmNativeSMBSetup,
  readNativeSMBSetup,
  reviewNativeSMBSetup,
  sameNativeSMBWorkspace,
  type NativeSMBSetupView,
} from "./smb-native-api.ts";
import type { Locale } from "./preferences.ts";

type Outcome =
  | "unavailable"
  | "conflict"
  | "unknown"
  | "confirmed"
  | "revoked"
  | "migrated";
type Approval = Awaited<ReturnType<typeof reviewNativeSMBSetup>>;

export function useNativeSMBFirstSave(
  identity: () => { owner: string; session: string },
  canUse: () => boolean,
) {
  const view = shallowRef<NativeSMBSetupView | null>();
  const approval = shallowRef<Approval>();
  const pending = ref(false);
  const outcome = ref<Outcome>();
  const readyRecheck = ref(false);
  let firstAttempt: Approval | undefined;
  const canReview = computed(
    () =>
      (view.value?.state === "ready" ||
        view.value?.state === "legacy" ||
        (view.value?.state === "saved" && !!view.value.workspace)) &&
      (!outcome.value || (outcome.value === "unknown" && readyRecheck.value)) &&
      !pending.value &&
      !approval.value,
  );
  let action:
    | { abort: AbortController; kind: "read" | "review" | "confirm" }
    | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;

  function clearApproval() {
    clearTimeout(timer);
    approval.value = undefined;
  }
  function invalidate(sameOwner = false) {
    const uncertain =
      sameOwner && (action?.kind === "confirm" || outcome.value === "unknown");
    if (action) {
      const current = action;
      action = undefined;
      current.abort.abort();
    }
    clearApproval();
    readyRecheck.value = false;
    if (!uncertain) firstAttempt = undefined;
    pending.value = false;
    view.value = undefined;
    outcome.value = uncertain ? "unknown" : undefined;
  }
  function begin(kind: NonNullable<typeof action>["kind"]) {
    if (action || !canUse()) return;
    const abort = new AbortController();
    const operation = { abort, kind };
    const authority = { ...identity() };
    action = operation;
    pending.value = true;
    return {
      authority,
      signal: abort.signal,
      live: () => {
        const latest = identity();
        return (
          action === operation &&
          canUse() &&
          latest.owner === authority.owner &&
          latest.session === authority.session
        );
      },
      finish: () => {
        if (action !== operation) return;
        action = undefined;
        pending.value = false;
      },
    };
  }

  async function read() {
    const op = begin("read");
    if (!op) return;
    clearApproval();
    const unknown = outcome.value === "unknown";
    readyRecheck.value = false;
    view.value = undefined;
    if (!unknown) outcome.value = undefined;
    try {
      const fresh = await readNativeSMBSetup(op.authority, op.signal);
      if (op.live()) {
        view.value = unknown && fresh === null ? undefined : fresh;
        // An exact old V2 readback proves no active migration. A new
        // review is allowed, never a replay of the lost execution.
        if (unknown && !firstAttempt && fresh?.state === "legacy")
          outcome.value = undefined;
        // A ready read describes the present, not the fate of a delayed POST.
        // A deliberate fresh review replaces the old token on the server.
        readyRecheck.value =
          unknown &&
          !!firstAttempt &&
          fresh?.state === "ready" &&
          fresh.port === firstAttempt.port &&
          fresh.revision === firstAttempt.revision &&
          sameNativeSMBWorkspace(fresh.workspace, firstAttempt.workspace);
      }
    } catch {
      if (op.live() && !unknown) outcome.value = "unavailable";
    } finally {
      op.finish();
    }
  }

  async function review() {
    const ready = view.value;
    if (
      !canReview.value ||
      !ready ||
      (ready.state !== "ready" &&
        ready.state !== "saved" &&
        ready.state !== "legacy")
    )
      return;
    const op = begin("review");
    if (!op) return;
    const reconcilingFirst = readyRecheck.value;
    readyRecheck.value = false;
    try {
      const reviewed = await reviewNativeSMBSetup(
        op.authority,
        op.signal,
        ready.revision,
      );
      if (!op.live()) return;
      const remaining = reviewed.deadline - Date.now();
      if (
        (reconcilingFirst && reviewed.reviewId === firstAttempt?.reviewId) ||
        reviewed.port !== ready.port ||
        !!reviewed.dedicatedMigration !== (ready.state === "legacy") ||
        !sameNativeSMBWorkspace(reviewed.workspace, ready.workspace) ||
        remaining <= 0 ||
        remaining > 120_000
      ) {
        view.value = undefined;
        if (!reconcilingFirst) outcome.value = "unavailable";
        return;
      }
      firstAttempt = undefined;
      outcome.value = undefined;
      approval.value = reviewed;
      timer = setTimeout(clearApproval, remaining);
    } catch {
      if (op.live()) {
        view.value = undefined;
        if (!reconcilingFirst) outcome.value = "unavailable";
      }
    } finally {
      op.finish();
    }
  }

  async function confirm(reviewed: Approval) {
    if (
      approval.value !== reviewed ||
      view.value?.state !==
        (reviewed.dedicatedMigration
          ? "legacy"
          : reviewed.revision === 1
            ? "saved"
            : "ready")
    )
      return;
    if (Date.now() >= reviewed.deadline) {
      clearApproval();
      return;
    }
    const op = begin("confirm");
    if (!op) return;
    if (reviewed.revision === 0) firstAttempt = reviewed;
    clearApproval();
    view.value = undefined;
    try {
      const result = await confirmNativeSMBSetup(
        op.authority,
        reviewed.reviewId,
        op.signal,
        reviewed.workspace,
        reviewed.revision,
        reviewed.dedicatedMigration,
      );
      if (!op.live()) return;
      if (result.state === "conflict") {
        firstAttempt = undefined;
        outcome.value = "conflict";
        return;
      }
      if (
        result.port !== reviewed.port ||
        !sameNativeSMBWorkspace(result.workspace, reviewed.workspace)
      ) {
        outcome.value = "unknown";
        return;
      }
      const fresh = await readNativeSMBSetup(op.authority, op.signal);
      if (!op.live()) return;
      if (
        fresh?.state === result.state &&
        fresh.revision === result.revision &&
        fresh.port === result.port &&
        sameNativeSMBWorkspace(fresh.workspace, result.workspace)
      ) {
        view.value = fresh;
        firstAttempt = undefined;
        outcome.value = reviewed.dedicatedMigration
          ? "migrated"
          : fresh.state === "revoked"
            ? "revoked"
            : "confirmed";
      } else outcome.value = "unknown";
    } catch {
      if (op.live()) outcome.value = "unknown";
    } finally {
      op.finish();
    }
  }
  return {
    view,
    approval,
    pending,
    outcome,
    canReview,
    read,
    review,
    confirm,
    reset: () => invalidate(),
    hide: () => invalidate(true),
  };
}

type Copy = {
  title: string;
  read: string;
  port: string;
  ready: string;
  blocked: string;
  saved: string;
  review: string;
  confirm: string;
  unavailable: string;
  conflict: string;
  unknown: string;
  confirmed: string;
};

export const smbFirstSaveCopy: Record<Locale, Copy> = {
  "zh-Hans": {
    title: "保存主机批准的 SMB 首次配置",
    read: "检查设置或重新读取",
    port: "已批准的本机端口：",
    ready: "主机已批准首次配置。这里只保存配置，不启动 SMB。",
    blocked: "当前不能保存。请由原生主机管理员检查首次设置授权。",
    saved: "主机报告已有保存的首次配置。这不表示 SMB 正在运行。",
    review: "查看待保存配置",
    confirm: "确认保存，不启动 SMB",
    unavailable: "无法读取或审核该配置。请重新读取。",
    conflict: "本次未保存。配置可能已变化，请重新读取。",
    unknown: "无法确认本次保存。请重新读取，不要重复提交。",
    confirmed: "已保存并核对本机配置。SMB 未由此操作启动，请沿用原生启动流程。",
  },
  "zh-Hant": {
    title: "儲存主機核准的 SMB 初次設定",
    read: "檢查設定或重新讀取",
    port: "已核准的本機連接埠：",
    ready: "主機已核准初次設定。這裡只儲存設定，不啟動 SMB。",
    blocked: "目前無法儲存。請由原生主機管理員檢查初次設定授權。",
    saved: "主機回報已有儲存的初次設定。這不代表 SMB 正在執行。",
    review: "查看待儲存設定",
    confirm: "確認儲存，不啟動 SMB",
    unavailable: "無法讀取或審核該設定。請重新讀取。",
    conflict: "本次未儲存。設定可能已變更，請重新讀取。",
    unknown: "無法確認本次儲存。請重新讀取，不要再次提交。",
    confirmed: "已儲存並核對本機設定。此操作未啟動 SMB，請沿用原生啟動流程。",
  },
  "lzh-Hant": {
    title: "存主機所許 SMB 初制",
    read: "核其制，或復讀之",
    port: "所許本機埠：",
    ready: "主機已許初制。惟存其制，不啟 SMB。",
    blocked: "今不可存，請主機之主核其權。",
    saved: "主機報已存初制，非謂 SMB 已啟。",
    review: "覽將存之制",
    confirm: "定存其制，不啟 SMB",
    unavailable: "未能讀審，請復讀。",
    conflict: "此次未存。制或已易，請復讀。",
    unknown: "此次存否未明，當復讀，勿重行。",
    confirmed: "本機之制已存且復驗。此舉未啟 SMB，仍循本機啟用之法。",
  },
  en: {
    title: "Save host-approved SMB settings for first use",
    read: "Check or reread settings",
    port: "Approved local port:",
    ready:
      "The host approved these first-use settings. Saving them does not start SMB.",
    blocked:
      "Saving is unavailable. Ask the native host administrator to check setup approval.",
    saved:
      "The host reports saved first-use settings. This does not mean SMB is running.",
    review: "Review settings to save",
    confirm: "Confirm save without starting SMB",
    unavailable:
      "These settings could not be read or reviewed. Read them again.",
    conflict:
      "This request did not save the settings. They may have changed. Read them again.",
    unknown:
      "This save could not be confirmed. Read the settings again; do not resubmit.",
    confirmed:
      "The local settings were saved and read back. SMB was not started; use the native startup procedure.",
  },
  fr: {
    title: "Enregistrer les premiers réglages SMB approuvés par l’hôte",
    read: "Vérifier ou relire les réglages",
    port: "Port local approuvé :",
    ready:
      "L’hôte a approuvé ces premiers réglages. L’enregistrement ne démarre pas SMB.",
    blocked:
      "Enregistrement indisponible. Demandez à l’administrateur de l’hôte de vérifier l’autorisation.",
    saved:
      "L’hôte signale des réglages enregistrés. Cela ne signifie pas que SMB fonctionne.",
    review: "Vérifier les réglages à enregistrer",
    confirm: "Confirmer sans démarrer SMB",
    unavailable: "Impossible de lire ou de vérifier ces réglages. Relisez-les.",
    conflict:
      "Cette demande n’a rien enregistré. Les réglages ont pu changer. Relisez-les.",
    unknown:
      "Enregistrement non confirmé. Relisez les réglages sans renvoyer la demande.",
    confirmed:
      "Réglages locaux enregistrés et relus. SMB n’a pas été démarré. Suivez la procédure native de démarrage.",
  },
  eo: {
    title: "Konservi la unuajn SMB-agordojn aprobitajn de la gastiganto",
    read: "Kontroli aŭ relegi la agordojn",
    port: "Aprobita loka pordo:",
    ready:
      "La gastiganto aprobis ĉi tiujn unuajn agordojn. Konservado ne startigas SMB.",
    blocked:
      "Konservado ne disponeblas. Petu la administranton de la gastiganto kontroli la aprobon.",
    saved:
      "La gastiganto raportas konservitajn agordojn. Tio ne signifas, ke SMB funkcias.",
    review: "Revizii la konservotajn agordojn",
    confirm: "Konfirmi sen startigi SMB",
    unavailable: "Ne eblis legi aŭ revizii la agordojn. Relegu ilin.",
    conflict:
      "Ĉi tiu peto ne konservis la agordojn. Ili eble ŝanĝiĝis. Relegu ilin.",
    unknown:
      "La konservado ne estas konfirmita. Relegu la agordojn kaj ne resendu la peton.",
    confirmed:
      "La lokaj agordoj estas konservitaj kaj relegitaj. SMB ne estis startigita; uzu la denaskan startproceduron.",
  },
};

// The primary share stays read-only; this wording applies only to a named,
// separately pinned host workspace and the listed writers.
export const smbFirstWorkspaceCopy: Record<
  Locale,
  readonly [string, string, string]
> = {
  "zh-Hans": [
    "持久工作区",
    "明确批准写入的账号",
    "授权以上账号写入此工作区；仅保存，不启动 SMB",
  ],
  "zh-Hant": [
    "持久工作區",
    "明確核准寫入的帳號",
    "授權上述帳號寫入此工作區；只儲存，不啟動 SMB",
  ],
  "lzh-Hant": [
    "久存工作區",
    "明許寫入之戶",
    "許上列諸戶寫此區；惟存，不啟 SMB",
  ],
  en: [
    "Persistent workspace",
    "Accounts authorized to write",
    "Allow these accounts to write to this workspace; save without starting SMB",
  ],
  fr: [
    "Espace persistant",
    "Comptes autorisés à écrire",
    "Autoriser ces comptes à écrire dans cet espace, sans démarrer SMB",
  ],
  eo: [
    "Daŭra laborejo",
    "Kontoj rajtigitaj skribi",
    "Permesi skribadon al ĉi tiuj kontoj; konservi sen startigi SMB",
  ],
};

// This action is offered only by the stopped setup-only controller.
export const smbWorkspaceRevokeCopy: Record<
  Locale,
  readonly [string, string, string, string]
> = {
  "zh-Hans": [
    "必须先停用 SMB，再进入此设置。撤销不会启动 SMB，也不会改动文件或账号权限。",
    "审核撤销工作区授权",
    "确认撤销此工作区授权",
    "已撤销该工作区授权。不会自动改用只读或启动 SMB。",
  ],
  "zh-Hant": [
    "須先停用 SMB，再進入此設定。撤銷不會啟動 SMB，也不會修改檔案或帳號權限。",
    "審核撤銷工作區授權",
    "確認撤銷此工作區授權",
    "已撤銷該工作區授權。不會自動改用唯讀或啟動 SMB。",
  ],
  "lzh-Hant": [
    "須先止 SMB 而後置此。撤權不啟服，亦不易檔與戶權。",
    "審撤工作區之權",
    "確認撤此工作區之權",
    "此區權已撤；不自易為唯讀，亦不啟 SMB。",
  ],
  en: [
    "Stop SMB before using these settings. Revoking this approval will not start SMB or change files or account permissions.",
    "Review revocation of the workspace approval",
    "Confirm revocation of this workspace approval",
    "The workspace approval is revoked. SMB will not start or fall back to read-only automatically.",
  ],
  fr: [
    "Arrêtez SMB avant d’utiliser ces réglages. La révocation ne démarre pas SMB et ne modifie ni les fichiers ni les droits des comptes.",
    "Examiner la révocation de l’autorisation de l’espace",
    "Confirmer la révocation de cette autorisation",
    "L’autorisation de l’espace est révoquée. Aucun démarrage ni passage automatique en lecture seule.",
  ],
  eo: [
    "Haltigu SMB antaŭ ol uzi ĉi tiujn agordojn. Revoko ne startigas SMB kaj ne ŝanĝas dosierojn aŭ kontajn rajtojn.",
    "Revizii revokon de la laboreja permeso",
    "Konfirmi revokon de tiu laboreja permeso",
    "La laboreja permeso estas revokita. SMB nek startos nek aŭtomate ŝanĝiĝos al nurlega reĝimo.",
  ],
};

export const smbDedicatedMigrationCopy: Record<
  Locale,
  readonly [string, string, string, string, string]
> = {
  "zh-Hans": [
    "此旧配置仍使用共用连接。可改为每账号专属连接，原只读范围、账号和端口不变。请先私密备份，不会自动启动。",
    "审阅改为专属连接",
    "确认改为专属连接（保持停止）",
    "已保存专属连接模式。SMB 未启动，请按原参数单独启用。",
    "上次转换未完成，当前仍是旧连接模式。若要继续，必须重新审核并确认。",
  ],
  "zh-Hant": [
    "舊設定仍使用共用連線。可改為每帳號專屬連線，原唯讀範圍、帳號及連接埠不變。請先私密備份，不會自動啟動。",
    "審閱改為專屬連線",
    "確認改為專屬連線（保持停止）",
    "已儲存專屬連線模式。SMB 未啟動，請按原參數另行啟用。",
    "上次轉換未完成，目前仍是舊連線模式。若要繼續，須重新審閱並確認。",
  ],
  "lzh-Hant": [
    "舊設仍共一連線。可令各帳專用其線，舊唯讀之域、帳及埠不易。宜先私備，不自行啟。",
    "審轉專線",
    "確允轉專線，仍止",
    "專線之設已存；SMB 未行，請依原參另啟。",
    "前轉未成，仍從舊線；欲續，須再審而允。",
  ],
  en: [
    "This old setting still shares connections. You can dedicate connections to each account without changing read-only scope, the account, or the port. Back it up privately first; SMB will not start.",
    "Review switch to dedicated connections",
    "Confirm dedicated connections (leave SMB stopped)",
    "Dedicated connection mode saved. SMB did not start; enable it separately with the original startup settings.",
    "The earlier switch did not finish. The original saved connection mode is unchanged. To continue, review and confirm again.",
  ],
  fr: [
    "Cet ancien réglage partage encore les connexions. Vous pouvez dédier les connexions à chaque compte sans modifier le périmètre en lecture seule, le compte ni le port. Faites d’abord une sauvegarde privée ; SMB ne démarrera pas.",
    "Examiner le passage aux connexions dédiées",
    "Confirmer les connexions dédiées (laisser SMB arrêté)",
    "Mode de connexion dédié enregistré. SMB n’a pas démarré ; activez-le séparément avec les réglages d’origine.",
    "Le changement précédent n’a pas abouti. L’ancien mode reste enregistré. Pour poursuivre, examinez et confirmez de nouveau.",
  ],
  eo: [
    "Ĉi tiu malnova agordo ankoraŭ komunigas konektojn. Vi povas dediĉi konektojn al ĉiu konto sen ŝanĝi la nurlegan atingon, konton aŭ pordon. Unue faru privatan sekurkopion; SMB ne startos.",
    "Revizii ŝanĝon al dediĉitaj konektoj",
    "Konfirmi dediĉitajn konektojn (teni SMB haltigita)",
    "Dediĉita konektoreĝimo konservita. SMB ne startis; aparte ebligu ĝin per la antaŭaj agordoj.",
    "La antaŭa ŝanĝo ne finiĝis. La antaŭa reĝimo restas konservita. Reviziu kaj konfirmu denove por daŭrigi.",
  ],
};
