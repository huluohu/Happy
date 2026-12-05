import type { Locale } from "./preferences.ts";
export const assistantEventText: Record<
  Locale,
  Record<
    | "title"
    | "help"
    | "reading"
    | "failed"
    | "empty"
    | "idle"
    | "inspect"
    | "change"
    | "restore"
    | "remove"
    | "otherOperation"
    | "running"
    | "succeeded"
    | "failedStatus"
    | "unknown"
    | "cancelled"
    | "conflict"
    | "unconfirmed"
    | "rejected"
    | "otherCode",
    string
  >
> = {
  en: {
    title: "Recently read records",
    help: "Up to 20 records from the last 256 candidates in the authorized snapshot; not the complete history or live status.",
    reading: "Reading records; previous snapshot hidden.",
    failed: "Could not read records; previous snapshot hidden.",
    empty: "No records in this snapshot.",
    idle: "Read current state to see records.",
    inspect: "Inspect record",
    change: "Configuration change",
    restore: "Restore",
    remove: "Remove",
    otherOperation: "Other operation",
    running: "Running",
    succeeded: "Succeeded",
    failedStatus: "Failed",
    unknown: "Outcome unknown",
    cancelled: "Cancelled",
    conflict: "Configuration conflict",
    unconfirmed: "Outcome not confirmed",
    rejected: "Request rejected",
    otherCode: "Other recorded outcome",
  },
  "zh-Hans": {
    title: "最近读取的记录",
    help: "仅从授权快照尾部256条候选中显示最多20条，并非完整历史或实时状态。",
    reading: "正在读取记录，已隐藏旧快照。",
    failed: "读取失败，已隐藏旧快照。",
    empty: "此快照没有记录。",
    idle: "读取当前状态后可查看记录。",
    inspect: "查看记录",
    change: "配置变更",
    restore: "恢复",
    remove: "移除",
    otherOperation: "其他操作",
    running: "执行中",
    succeeded: "已成功",
    failedStatus: "已失败",
    unknown: "结果不明",
    cancelled: "已取消",
    conflict: "配置冲突",
    unconfirmed: "结果尚未确认",
    rejected: "请求被拒绝",
    otherCode: "其他已记录结果",
  },
  "zh-Hant": {
    title: "最近讀取的記錄",
    help: "僅從授權快照尾部256筆候選中顯示最多20筆，並非完整歷史或即時狀態。",
    reading: "正在讀取記錄，已隱藏舊快照。",
    failed: "讀取失敗，已隱藏舊快照。",
    empty: "此快照沒有記錄。",
    idle: "讀取目前狀態後可查看記錄。",
    inspect: "查看記錄",
    change: "設定變更",
    restore: "還原",
    remove: "移除",
    otherOperation: "其他操作",
    running: "執行中",
    succeeded: "已成功",
    failedStatus: "已失敗",
    unknown: "結果不明",
    cancelled: "已取消",
    conflict: "設定衝突",
    unconfirmed: "結果尚未確認",
    rejected: "請求遭拒",
    otherCode: "其他已記錄結果",
  },
  "lzh-Hant": {
    title: "近讀之錄",
    help: "取獲授權快照末256候選，列至多20則；非全史，亦非即時之況。",
    reading: "方讀記錄，舊錄暫隱。",
    failed: "讀取未成，舊錄暫隱。",
    empty: "此快照無錄。",
    idle: "讀取今況，乃可觀錄。",
    inspect: "觀此錄",
    change: "更易配置",
    restore: "復原",
    remove: "移除",
    otherOperation: "他務",
    running: "方行",
    succeeded: "已成",
    failedStatus: "未成",
    unknown: "成否未明",
    cancelled: "已罷",
    conflict: "配置相牴",
    unconfirmed: "成否待證",
    rejected: "請求遭拒",
    otherCode: "他項所錄之果",
  },
  fr: {
    title: "Derniers relevés lus",
    help: "Au plus 20 relevés parmi les 256 derniers candidats de l’instantané autorisé ; ni historique complet ni état en direct.",
    reading: "Lecture en cours ; ancien instantané masqué.",
    failed: "Lecture impossible ; ancien instantané masqué.",
    empty: "Aucun relevé dans cet instantané.",
    idle: "Lisez l’état actuel pour voir les relevés.",
    inspect: "Consulter le relevé",
    change: "Modification de configuration",
    restore: "Restauration",
    remove: "Suppression",
    otherOperation: "Autre opération",
    running: "En cours",
    succeeded: "Réussi",
    failedStatus: "Échoué",
    unknown: "Résultat inconnu",
    cancelled: "Annulé",
    conflict: "Conflit de configuration",
    unconfirmed: "Résultat non confirmé",
    rejected: "Demande refusée",
    otherCode: "Autre résultat enregistré",
  },
  eo: {
    title: "Laste legitaj registroj",
    help: "Ĝis 20 registroj el la lastaj 256 kandidatoj de la rajtigita momentfoto; nek kompleta historio nek realtempa stato.",
    reading: "Legado daŭras; antaŭa momentfoto estas kaŝita.",
    failed: "Legado malsukcesis; antaŭa momentfoto estas kaŝita.",
    empty: "Neniuj registroj en ĉi tiu momentfoto.",
    idle: "Legu la aktualan staton por vidi registrojn.",
    inspect: "Inspekti registron",
    change: "Agorda ŝanĝo",
    restore: "Restarigo",
    remove: "Forigo",
    otherOperation: "Alia operacio",
    running: "Rulanta",
    succeeded: "Sukcesis",
    failedStatus: "Malsukcesis",
    unknown: "Rezulto nekonata",
    cancelled: "Nuligita",
    conflict: "Agorda konflikto",
    unconfirmed: "Rezulto ne konfirmita",
    rejected: "Peto rifuzita",
    otherCode: "Alia registrita rezulto",
  },
};
