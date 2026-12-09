import type { Locale } from "./preferences";

export const accountEditReceiptCopy = {
  "zh-Hans": {
    hint: "在「作业与审计」的「作业 ID 前缀」中查找此编号。只会搜索当前载入且获准查看的作业；下方审计记录使用不同的脱敏编号。",
    copy: "复制作业编号",
    copied: "作业编号已复制。",
    manual: "无法访问剪贴板。请选中上方的作业编号手动复制。",
  },
  "zh-Hant": {
    hint: "在「作業與稽核」的「作業 ID 前綴」中查找此編號。只會搜尋目前載入且獲准檢視的作業；下方稽核紀錄使用不同的去識別編號。",
    copy: "複製作業編號",
    copied: "已複製作業編號。",
    manual: "無法存取剪貼簿。請選取上方的作業編號手動複製。",
  },
  "lzh-Hant": {
    hint: "於「作業與稽察」以「作業 ID 字首」尋此號。惟查已載且獲准觀之作業；稽察之錄另用隱名之號。",
    copy: "複作業之號",
    copied: "作業之號已複。",
    manual: "未能取用剪貼簿，請手選上列作業之號而複之。",
  },
  en: {
    hint: "Find this ID in Jobs & audit using the Job ID prefix filter. It searches only loaded jobs you can view. Audit records use a different, pseudonymous ID.",
    copy: "Copy job ID",
    copied: "Job ID copied.",
    manual: "Clipboard unavailable. Select and copy the job ID above.",
  },
  fr: {
    hint: "Recherchez cet identifiant dans « Tâches et audit » avec le filtre « Préfixe de l’ID de tâche ». Seules les tâches chargées que vous êtes autorisé à consulter sont parcourues. Le journal d’audit utilise un identifiant pseudonymisé différent.",
    copy: "Copier l’identifiant de tâche",
    copied: "Identifiant de tâche copié.",
    manual:
      "Presse-papiers indisponible. Sélectionnez et copiez l’identifiant ci-dessus.",
  },
  eo: {
    hint: "Serĉu ĉi tiun ID en « Taskoj kaj revizio » per « Prefikso de taska ID ». La filtrilo serĉas nur ŝargitajn taskojn, kiujn vi rajtas vidi. Reviziaj protokoloj uzas alian, pseŭdoniman ID.",
    copy: "Kopii taskan ID",
    copied: "Taska ID kopiita.",
    manual: "La tondujo ne disponeblas. Elektu kaj kopiu la supran taskan ID.",
  },
} satisfies Record<
  Locale,
  { hint: string; copy: string; copied: string; manual: string }
>;
