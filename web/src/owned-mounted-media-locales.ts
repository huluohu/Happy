import type { Locale } from "./preferences.ts";

const en = {
  title: "Add larger DLNA media",
  pick: "Choose a WAV or MP4 (over 16 MiB, up to 32 MiB)",
  review: "Review upload",
  cancel: "Cancel",
  confirm: "Upload this file",
  folder: "Destination",
  file: "File",
  hashing: "Checking the selected file…",
  writing: "Uploading the reviewed file…",
  canceling: "Closing the review…",
  invalid: "Choose a WAV or MP4 over 16 MiB and up to 32 MiB.",
  unavailable:
    "The upload cannot be reviewed. Refresh the folder or check the mounted storage.",
  unknown:
    "The upload result is not confirmed. Refresh the folder before trying again.",
  cancelOnly:
    "Upload approval withdrawn. Cancel this review or wait for it to expire before choosing again.",
  expired: "Review expired. Choose the file again.",
  compare: "Compare with this folder only",
  matches:
    "Name, size and SHA-256 match the current catalog. This does not confirm an earlier upload or recheck disk contents.",
  unverified:
    "No match verified. Refresh the folder and check again. This does not mean the upload failed.",
  recordMatches:
    "The new catalog entry matches the reviewed file and SHA-256. The original upload is still unconfirmed.",
  recordDiffers:
    "The catalog cannot confirm the reviewed file and SHA-256. The original upload is still unconfirmed.",
  preserveExtension: "Keep the original .wav or .mp4 extension.",
};
export const mountedMediaCopy: Record<Locale, typeof en> = {
  en,
  "zh-Hans": {
    title: "添加 DLNA 大文件",
    pick: "选择 WAV 或 MP4（大于 16 MiB，不超过 32 MiB）",
    review: "核对上传",
    cancel: "取消",
    confirm: "上传此文件",
    folder: "目标目录",
    file: "文件",
    hashing: "正在校验所选文件…",
    writing: "正在上传已确认的文件…",
    canceling: "正在取消确认…",
    invalid: "请选择大于 16 MiB 且不超过 32 MiB 的 WAV 或 MP4。",
    unavailable: "无法核对上传。请刷新目录或检查挂载存储。",
    unknown: "上传结果未确认。请先刷新目录，不要直接重试。",
    cancelOnly: "上传确认已失效。请取消本次核对或等它过期，再重新选文件。",
    expired: "确认已过期，请重新选择文件。",
    compare: "仅核对当前目录",
    matches:
      "文件名、大小和 SHA-256 与当前目录登记一致。未复检磁盘，也不能据此确认之前的上传。",
    unverified: "未能核实一致。请刷新目录后再核对，这不代表上传失败。",
    recordMatches: "新登记的文件和 SHA-256 与审核时一致。原上传结果仍未确认。",
    recordDiffers: "无法从登记记录核实原文件和 SHA-256。原上传结果仍未确认。",
    preserveExtension: "保留原来的 .wav 或 .mp4 扩展名。",
  },
  "zh-Hant": {
    title: "新增 DLNA 大檔案",
    pick: "選擇 WAV 或 MP4（大於 16 MiB，不超過 32 MiB）",
    review: "核對上傳",
    cancel: "取消",
    confirm: "上傳此檔案",
    folder: "目標目錄",
    file: "檔案",
    hashing: "正在檢查所選檔案…",
    writing: "正在上傳已確認的檔案…",
    canceling: "正在取消確認…",
    invalid: "請選擇大於 16 MiB 且不超過 32 MiB 的 WAV 或 MP4。",
    unavailable: "無法核對上傳。請重新整理目錄或檢查掛載儲存。",
    unknown: "未確認上傳結果。請先重新整理目錄，不要直接重試。",
    cancelOnly: "上傳確認已失效。請取消本次核對或等候逾期，再重新選擇檔案。",
    expired: "確認已過期，請再選擇檔案。",
    compare: "僅核對目前目錄",
    matches:
      "檔名、大小與 SHA-256 符合目前目錄登記。未複查磁碟，亦不能據此確認先前的上傳。",
    unverified: "未能核實相符。請重新整理目錄後再核對，這不代表上傳失敗。",
    recordMatches: "新登記的檔案與 SHA-256 符合審核內容。原上傳結果仍未確認。",
    recordDiffers: "無法從登記紀錄核實原檔案與 SHA-256。原上傳結果仍未確認。",
    preserveExtension: "請保留原來的 .wav 或 .mp4 副檔名。",
  },
  "lzh-Hant": {
    title: "納大媒檔",
    pick: "擇 WAV 或 MP4（逾 16 MiB 而不逾 32 MiB）",
    review: "勘驗",
    cancel: "罷",
    confirm: "納此檔",
    folder: "所納之目",
    file: "檔",
    hashing: "方勘其檔…",
    writing: "方納其檔…",
    canceling: "方罷勘驗…",
    invalid: "當擇逾 16 MiB 而不逾 32 MiB 之 WAV 或 MP4。",
    unavailable: "未能勘驗，請更閱其目或察所掛之儲。",
    unknown: "納否未明，先更閱其目，勿遽重行。",
    cancelOnly: "上傳之允已止。請罷此驗，或俟期滿，再擇檔。",
    expired: "勘驗逾期，請復擇。",
    compare: "惟核此目",
    matches: "名、量及 SHA-256 皆合今錄。未覆驗磁碟，亦不足證前傳已成。",
    unverified: "未能驗合。請重讀此目再核，未可斷前傳有失。",
    recordMatches: "新錄之檔與 SHA-256 合於所審。前傳之果未明。",
    recordDiffers: "未能據錄核實原檔與 SHA-256。前傳之果未明。",
    preserveExtension: "留原 .wav 或 .mp4 之尾綴。",
  },
  fr: {
    title: "Ajouter un média DLNA volumineux",
    pick: "Choisir un WAV ou MP4 (plus de 16 Mio, jusqu’à 32 Mio)",
    review: "Vérifier l’envoi",
    cancel: "Annuler",
    confirm: "Envoyer ce fichier",
    folder: "Dossier cible",
    file: "Fichier",
    hashing: "Vérification du fichier…",
    writing: "Envoi du fichier confirmé…",
    canceling: "Annulation de la vérification…",
    invalid:
      "Choisissez un WAV ou MP4 de plus de 16 Mio et de 32 Mio au maximum.",
    unavailable:
      "Vérification impossible. Actualisez le dossier ou vérifiez le volume monté.",
    unknown: "Envoi non confirmé. Actualisez le dossier avant de réessayer.",
    cancelOnly:
      "Confirmation d’envoi invalidée. Annulez cette vérification ou attendez son expiration avant de choisir à nouveau.",
    expired: "Vérification expirée. Choisissez à nouveau le fichier.",
    compare: "Comparer uniquement avec ce dossier",
    matches:
      "Nom, taille et SHA-256 conformes au catalogue actuel. Aucun contrôle du disque ni confirmation d’un envoi antérieur.",
    unverified:
      "Correspondance non vérifiée. Actualisez le dossier et comparez à nouveau. Cela ne signifie pas que l’envoi a échoué.",
    recordMatches:
      "Le fichier inscrit et son SHA-256 correspondent au fichier approuvé. L’envoi initial reste non confirmé.",
    recordDiffers:
      "Le registre ne confirme pas le fichier approuvé et son SHA-256. L’envoi initial reste non confirmé.",
    preserveExtension: "Conservez l’extension d’origine .wav ou .mp4.",
  },
  eo: {
    title: "Aldoni pli grandan DLNA-aŭdvidaĵon",
    pick: "Elektu WAV aŭ MP4 (pli ol 16 MiB, ĝis 32 MiB)",
    review: "Kontroli alŝuton",
    cancel: "Nuligi",
    confirm: "Alŝuti ĉi tiun dosieron",
    folder: "Cela dosierujo",
    file: "Dosiero",
    hashing: "Kontrolado de la dosiero…",
    writing: "Alŝutado de la konfirmita dosiero…",
    canceling: "Nuligado de la kontrolo…",
    invalid: "Elektu WAV aŭ MP4 de pli ol 16 MiB kaj ĝis 32 MiB.",
    unavailable:
      "La kontrolo ne eblas. Reŝargu la dosierujon aŭ kontrolu la muntitan datumportilon.",
    unknown: "Alŝuto ne konfirmita. Reŝargu la dosierujon antaŭ ol reprovi.",
    cancelOnly:
      "La konfirmo de alŝuto ne plu validas. Nuligu la kontrolon aŭ atendu ĝian eksvalidiĝon antaŭ ol reelekti.",
    expired: "La kontrolo eksvalidiĝis. Reelektu la dosieron.",
    compare: "Kompari nur kun ĉi tiu dosierujo",
    matches:
      "Nomo, grando kaj SHA-256 kongruas kun la nuna katalogo. Tio ne kontrolas la diskon nek konfirmas antaŭan alŝuton.",
    unverified:
      "Kongruo ne konfirmita. Refreŝigu la dosierujon kaj komparu denove. Tio ne signifas, ke alŝuto malsukcesis.",
    recordMatches:
      "La nova registraĵo kaj ĝia SHA-256 kongruas kun la aprobita dosiero. La origina alŝuto restas nekonfirmita.",
    recordDiffers:
      "La registro ne konfirmas la aprobitan dosieron kaj ĝian SHA-256. La origina alŝuto restas nekonfirmita.",
    preserveExtension: "Konservu la originalan sufikson .wav aŭ .mp4.",
  },
};
