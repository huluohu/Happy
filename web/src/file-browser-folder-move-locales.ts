import type { Locale } from "./preferences.ts";

interface MoveCopy {
  choose: string;
  confirm: string;
  heading: string;
  folder: string;
  source: string;
  destination: string;
  loading: string;
  pending: string;
  invalid: string;
  unknown: string;
  done: string;
}
export const folderMoveCopy: Readonly<Record<Locale, Readonly<MoveCopy>>> = {
  "zh-Hans": {
    choose: "预览移动",
    confirm: "确认移动目录",
    heading: "移动单个目录",
    folder: "目录",
    source: "原位置",
    destination: "目标位置",
    loading: "正在准备预览…",
    pending: "正在等待移动结果…",
    invalid: "无法验证移动预览。",
    unknown: "移动结果尚未确认。不要重试。",
    done: "移动已确认。",
  },
  "zh-Hant": {
    choose: "預覽移動",
    confirm: "確認移動資料夾",
    heading: "移動單一資料夾",
    folder: "資料夾",
    source: "原位置",
    destination: "目標位置",
    loading: "正在準備預覽…",
    pending: "正在等待移動結果…",
    invalid: "無法驗證移動預覽。",
    unknown: "移動結果尚未確認。請勿重試。",
    done: "移動已確認。",
  },
  "lzh-Hant": {
    choose: "先覽遷移",
    confirm: "確認遷目",
    heading: "遷一目",
    folder: "目",
    source: "舊處",
    destination: "所往",
    loading: "方備所覽…",
    pending: "方候遷移之果…",
    invalid: "所覽不可驗。",
    unknown: "遷移之果未明。勿復試。",
    done: "遷移已確認。",
  },
  en: {
    choose: "Preview move",
    confirm: "Confirm folder move",
    heading: "Move one folder",
    folder: "Folder",
    source: "Current location",
    destination: "Destination",
    loading: "Preparing move preview…",
    pending: "Waiting for the move result…",
    invalid: "The move preview could not be verified.",
    unknown: "The move result is unconfirmed. Do not retry.",
    done: "Move confirmed.",
  },
  fr: {
    choose: "Aperçu du déplacement",
    confirm: "Confirmer le déplacement",
    heading: "Déplacer un dossier",
    folder: "Dossier",
    source: "Emplacement actuel",
    destination: "Destination",
    loading: "Préparation de l’aperçu…",
    pending: "En attente du résultat…",
    invalid: "Impossible de vérifier l’aperçu.",
    unknown: "Le résultat du déplacement n’est pas confirmé. Ne réessayez pas.",
    done: "Déplacement confirmé.",
  },
  eo: {
    choose: "Antaŭrigardi movon",
    confirm: "Konfirmi dosierujan movon",
    heading: "Movi unu dosierujon",
    folder: "Dosierujo",
    source: "Nuna loko",
    destination: "Celo",
    loading: "Preparante antaŭrigardon…",
    pending: "Atendante la rezulton…",
    invalid: "Ne eblis kontroli la antaŭrigardon.",
    unknown: "La movrezulto ne estas konfirmita. Ne reprovu.",
    done: "Movo konfirmita.",
  },
};
