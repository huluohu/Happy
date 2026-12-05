import type { Locale } from "./preferences.ts";

interface FolderReadCopy {
  readonly idle: string;
  readonly loading: string;
  readonly ready: string;
  readonly stale: string;
  readonly invalid: string;
  readonly error: string;
  readonly empty: string;
  readonly revision: string;
  readonly name: string;
  readonly bytes: string;
}

export const folderReadCopy: Readonly<Record<Locale, FolderReadCopy>> = {
  "zh-Hans": {
    idle: "选择要查看的目录。",
    loading: "正在读取目录…",
    ready: "已读取目录。",
    stale: "结果已过期，未显示。",
    invalid: "无法验证目录结果。",
    error: "无法读取目录。",
    empty: "此目录没有文件。",
    revision: "修订版本",
    name: "文件名",
    bytes: "字节数",
  },
  "zh-Hant": {
    idle: "選擇要查看的資料夾。",
    loading: "正在讀取資料夾…",
    ready: "已讀取資料夾。",
    stale: "結果已過期，未顯示。",
    invalid: "無法驗證資料夾結果。",
    error: "無法讀取資料夾。",
    empty: "此資料夾沒有檔案。",
    revision: "修訂版本",
    name: "檔名",
    bytes: "位元組數",
  },
  "lzh-Hant": {
    idle: "擇目而覽。",
    loading: "方讀其目…",
    ready: "其目已讀。",
    stale: "所得已逾時，不示。",
    invalid: "所得之目不可驗。",
    error: "其目不可讀。",
    empty: "此目無檔。",
    revision: "修次",
    name: "檔名",
    bytes: "位元組數",
  },
  en: {
    idle: "Select a folder to view.",
    loading: "Reading folder…",
    ready: "Folder loaded.",
    stale: "Outdated folder data was not shown.",
    invalid: "Folder data could not be verified.",
    error: "The folder could not be read.",
    empty: "This folder has no files.",
    revision: "Revision",
    name: "File name",
    bytes: "Bytes",
  },
  fr: {
    idle: "Sélectionnez un dossier à consulter.",
    loading: "Lecture du dossier…",
    ready: "Dossier chargé.",
    stale: "Les données périmées du dossier ne sont pas affichées.",
    invalid: "Impossible de vérifier les données du dossier.",
    error: "Impossible de lire le dossier.",
    empty: "Ce dossier ne contient aucun fichier.",
    revision: "Révision",
    name: "Nom du fichier",
    bytes: "Octets",
  },
  eo: {
    idle: "Elektu dosierujon por vidi.",
    loading: "Legante dosierujon…",
    ready: "Dosierujo ŝargita.",
    stale: "La malnovaj dosierujaj datumoj ne montriĝis.",
    invalid: "Ne eblis kontroli la dosierujajn datumojn.",
    error: "Ne eblis legi la dosierujon.",
    empty: "Ĉi tiu dosierujo ne enhavas dosierojn.",
    revision: "Revizio",
    name: "Dosiernomo",
    bytes: "Bajtoj",
  },
};
