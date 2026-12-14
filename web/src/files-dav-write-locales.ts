import type { Locale } from "./preferences";

export const davMkdirCopy: Record<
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
  ]
> = {
  "zh-Hans": [
    "新建目录",
    "目录名称",
    "确认新建",
    "取消",
    "目录已创建",
    "当前来源未启用目录写入。",
    "目录已存在或服务器拒绝创建。",
    "结果未确认，请先刷新目录。",
    "当前目录",
  ],
  "zh-Hant": [
    "新增目錄",
    "目錄名稱",
    "確認新增",
    "取消",
    "目錄已新增",
    "目前來源未啟用目錄寫入。",
    "目錄已存在或伺服器拒絕新增。",
    "結果未確認，請先重新整理目錄。",
    "目前目錄",
  ],
  "lzh-Hant": [
    "新立目錄",
    "目錄之名",
    "確認立之",
    "罷",
    "目錄已立",
    "今源未許立目錄。",
    "目錄已存，或其伺服拒之。",
    "其事未明，宜先復閱目錄。",
    "今目錄",
  ],
  en: [
    "New directory",
    "Directory name",
    "Create directory",
    "Cancel",
    "Directory created",
    "Directory creation is disabled for this source.",
    "The directory exists or the server refused to create it.",
    "Creation was not confirmed. Refresh the directory before trying again.",
    "Current directory",
  ],
  fr: [
    "Nouveau dossier",
    "Nom du dossier",
    "Créer le dossier",
    "Annuler",
    "Dossier créé",
    "La création de dossiers est désactivée pour cette source.",
    "Le dossier existe déjà ou le serveur a refusé de le créer.",
    "Création non confirmée. Actualisez le dossier avant de réessayer.",
    "Dossier actuel",
  ],
  eo: [
    "Nova dosierujo",
    "Nomo de dosierujo",
    "Krei dosierujon",
    "Nuligi",
    "Dosierujo kreita",
    "Kreado de dosierujoj estas malŝaltita por ĉi tiu fonto.",
    "La dosierujo ekzistas aŭ la servilo rifuzis krei ĝin.",
    "Kreado ne konfirmiĝis. Aktualigu la dosierujon antaŭ nova provo.",
    "Aktuala dosierujo",
  ],
};

export const davUploadCopy: Record<
  Locale,
  readonly [string, string, string, string, string, string, string, string]
> = {
  "zh-Hans": [
    "上传文件",
    "选择一个文件",
    "确认上传",
    "文件已上传并核对",
    "当前来源未启用上传。",
    "文件超过上传大小限制。",
    "同名文件已存在，未覆盖。",
    "上传结果未确认。请先刷新当前目录核对。",
  ],
  "zh-Hant": [
    "上傳檔案",
    "選擇一個檔案",
    "確認上傳",
    "檔案已上傳並核對",
    "目前來源未啟用上傳。",
    "檔案超過上傳大小限制。",
    "同名檔案已存在，未覆寫。",
    "上傳結果未確認。請先重新整理目前目錄。",
  ],
  "lzh-Hant": [
    "上傳檔案",
    "擇一檔案",
    "確認傳之",
    "檔案已傳且驗",
    "今源未許傳檔。",
    "檔案逾限。",
    "同名者已存，未覆之。",
    "傳之成否未明，宜先復閱今目錄。",
  ],
  en: [
    "Upload file",
    "Choose one file",
    "Confirm upload",
    "File uploaded and verified",
    "Upload is disabled for this source.",
    "The file exceeds the upload limit.",
    "A file with this name already exists. It was not replaced.",
    "Upload was not confirmed. Refresh this folder and check before trying again.",
  ],
  fr: [
    "Téléverser",
    "Choisir un fichier",
    "Confirmer l’envoi",
    "Fichier envoyé et vérifié",
    "L’envoi est désactivé pour cette source.",
    "Le fichier dépasse la taille autorisée.",
    "Un fichier du même nom existe déjà. Il n’a pas été remplacé.",
    "Envoi non confirmé. Actualisez le dossier et vérifiez avant de réessayer.",
  ],
  eo: [
    "Alŝuti dosieron",
    "Elektu unu dosieron",
    "Konfirmi alŝuton",
    "Dosiero alŝutita kaj kontrolita",
    "Alŝuto estas malŝaltita por ĉi tiu fonto.",
    "La dosiero superas la alŝutan limon.",
    "Samnoma dosiero jam ekzistas. Ĝi ne estis anstataŭigita.",
    "Alŝuto ne konfirmiĝis. Aktualigu kaj kontrolu ĉi tiun dosierujon antaŭ nova provo.",
  ],
};

export const davRenameCopy: Record<
  Locale,
  readonly [string, string, string, string, string, string, string]
> = {
  "zh-Hans": [
    "改名",
    "新文件名",
    "确认改名",
    "文件已改名并核对",
    "当前来源未启用改名。",
    "目标已存在，或服务器拒绝改名。",
    "改名结果未确认，请先刷新目录核对新旧文件名。",
  ],
  "zh-Hant": [
    "重新命名",
    "新檔名",
    "確認重新命名",
    "檔案已重新命名並核對",
    "目前來源未啟用重新命名。",
    "目標已存在，或伺服器拒絕重新命名。",
    "重新命名結果未確認，請先重新整理目錄並核對新舊檔名。",
  ],
  "lzh-Hant": [
    "更名",
    "新檔之名",
    "確認更之",
    "檔名已更且驗",
    "今源未許更名。",
    "新名已存，或其伺服拒之。",
    "更名成否未明，宜復閱目錄，驗新舊二名。",
  ],
  en: [
    "Rename",
    "New file name",
    "Confirm rename",
    "File renamed and verified",
    "Renaming is disabled for this source.",
    "The destination exists or the server refused the rename.",
    "Rename was not confirmed. Refresh this folder and check both file names.",
  ],
  fr: [
    "Renommer",
    "Nouveau nom",
    "Confirmer le nouveau nom",
    "Fichier renommé et vérifié",
    "Le renommage est désactivé pour cette source.",
    "La destination existe ou le serveur a refusé le renommage.",
    "Renommage non confirmé. Actualisez le dossier et vérifiez les deux noms.",
  ],
  eo: [
    "Alinomi",
    "Nova dosiernomo",
    "Konfirmi alinomadon",
    "Dosiero alinomita kaj kontrolita",
    "Alinomado estas malŝaltita por ĉi tiu fonto.",
    "La celo ekzistas aŭ la servilo rifuzis la alinomadon.",
    "Alinomado ne konfirmiĝis. Aktualigu la dosierujon kaj kontrolu ambaŭ nomojn.",
  ],
};

export const davBrowseMoveCopy: Record<Locale, readonly [string, string]> = {
  "zh-Hans": ["浏览目标目录", "选择此目录"],
  "zh-Hant": ["瀏覽目標資料夾", "選擇此資料夾"],
  "lzh-Hant": ["覽所遷之目", "取此目"],
  en: ["Browse destination folders", "Choose this folder"],
  fr: ["Parcourir les dossiers de destination", "Choisir ce dossier"],
  eo: ["Foliumi celajn dosierujojn", "Elekti ĉi tiun dosierujon"],
};

export const davChooseChildCopy: Record<Locale, string> = {
  "zh-Hans": "选取已列出的子目录",
  "zh-Hant": "選取已列出的子目錄",
  "lzh-Hant": "擇所列子目",
  en: "Choose a listed subfolder",
  fr: "Choisir un sous-dossier de la liste",
  eo: "Elektu listigitan subdosierujon",
};

export const davMoveLimit: Record<Locale, string> = {
  "zh-Hans":
    "待核对的移动记录已满。请切回原来源，刷新原目录和目标目录，或等候最多 10 分钟。记录过期不代表移动成功。",
  "zh-Hant":
    "待核對的移動記錄已滿。請切回原來源，重新整理原目錄與目標目錄，或等候最多 10 分鐘。記錄過期不代表移動成功。",
  "lzh-Hant":
    "待核移檔之錄已滿。請返原源，重閱原處與所往，或候至多十分。錄逾時，非移成之證。",
  en: "The move review list is full. Return to the original source and refresh both folders, or wait up to 10 minutes. Expiry does not confirm a move.",
  fr: "La liste des déplacements à vérifier est pleine. Revenez à la source initiale et actualisez les deux dossiers, ou attendez au plus 10 minutes. L’expiration ne confirme pas le déplacement.",
  eo: "La listo de kontrolendaj movoj estas plena. Reiru al la origina fonto kaj aktualigu ambaŭ dosierujojn, aŭ atendu ĝis 10 minutoj. Eksvalidiĝo ne konfirmas movon.",
};

export const davMoveCopy: Record<
  Locale,
  readonly [string, string, string, string, string, string, string]
> = {
  "zh-Hans": [
    "移动或改名",
    "目标目录（可选）",
    "留空为当前目录；/ 为来源根目录。示例：/归档/季度",
    "确认移动",
    "文件已移动并核对",
    "打开目标目录",
    "移动结果未确认。请刷新原目录和目标目录，核对文件后再操作。",
  ],
  "zh-Hant": [
    "移動或重新命名",
    "目標目錄（選填）",
    "留空為目前目錄；/ 為來源根目錄。例如：/歸檔/季度",
    "確認移動",
    "檔案已移動並核對",
    "開啟目標目錄",
    "移動結果未確認。請重新整理原目錄和目標目錄，核對檔案後再操作。",
  ],
  "lzh-Hant": [
    "移檔或更名",
    "所往目錄（可闕）",
    "闕則仍此處；/ 乃此源之根。譬如：/歸檔/季度",
    "確認移之",
    "檔已移且驗",
    "啟所往目錄",
    "移檔成否未明，宜復閱原處與所往，核之而後行。",
  ],
  en: [
    "Move or rename",
    "Destination folder (optional)",
    "Leave blank to keep this folder. Use / for the source root, or enter a path such as /Archive/Quarterly.",
    "Confirm move",
    "File moved and verified",
    "Open destination folder",
    "Move was not confirmed. Refresh both folders and check the file before trying again.",
  ],
  fr: [
    "Déplacer ou renommer",
    "Dossier de destination (facultatif)",
    "Laissez vide pour garder ce dossier. Utilisez / pour la racine, ou un chemin tel que /Archives/Trimestre.",
    "Confirmer le déplacement",
    "Fichier déplacé et vérifié",
    "Ouvrir le dossier de destination",
    "Déplacement non confirmé. Actualisez les deux dossiers et vérifiez le fichier avant de réessayer.",
  ],
  eo: [
    "Movi aŭ alinomi",
    "Celdosierujo (nedeviga)",
    "Lasu malplena por resti ĉi tie. Uzu / por la fonta radiko, aŭ vojon kiel /Arkivo/Kvarono.",
    "Konfirmi movon",
    "Dosiero movita kaj kontrolita",
    "Malfermi la celdosierujon",
    "Movo ne konfirmiĝis. Aktualigu ambaŭ dosierujojn kaj kontrolu la dosieron antaŭ nova provo.",
  ],
};

export const davDeleteLimit: Record<Locale, string> = {
  "zh-Hans":
    "待核对的删除记录已满。请切回原来源刷新原目录，或等候最多 10 分钟。记录过期不代表删除成功。",
  "zh-Hant":
    "待核對的刪除記錄已滿。請切回原來源重新整理原目錄，或等候最多 10 分鐘。記錄過期不代表刪除成功。",
  "lzh-Hant":
    "待核刪檔之錄已滿。請返原源重閱原目錄，或候至多十分。錄逾時，非刪成之證。",
  en: "The deletion review list is full. Return to the original source and refresh the original folder, or wait up to 10 minutes. Expiry does not confirm deletion.",
  fr: "La liste des suppressions à vérifier est pleine. Revenez à la source initiale et actualisez le dossier d’origine, ou attendez au plus 10 minutes. L’expiration ne confirme pas la suppression.",
  eo: "La listo de kontrolendaj forigoj estas plena. Reiru al la origina fonto kaj aktualigu la originan dosierujon, aŭ atendu ĝis 10 minutoj. Eksvalidiĝo ne konfirmas forigon.",
};

export const davDeleteCopy: Record<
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
  ]
> = {
  "zh-Hans": [
    "删除",
    "删除前，大喜会将这个文件备份到服务器的私有恢复目录。",
    "我确认删除原位置的这个文件",
    "备份并删除",
    "文件已删除，恢复副本已保留。",
    "恢复编号",
    "删除结果未确认。请先刷新原目录核对，不要重复删除。",
    "当前来源未启用删除。",
    "未能保存恢复副本，文件未删除。",
  ],
  "zh-Hant": [
    "刪除",
    "刪除前，大喜會將這個檔案備份至伺服器的私有復原目錄。",
    "我確認刪除原位置的這個檔案",
    "備份並刪除",
    "檔案已刪除，已保留復原副本。",
    "復原編號",
    "刪除結果未確認。請先重新整理原目錄核對，不要重複刪除。",
    "目前來源未啟用刪除。",
    "無法儲存復原副本，檔案未刪除。",
  ],
  "lzh-Hant": [
    "刪檔",
    "刪前，大喜於伺服私目錄存其副本。",
    "吾確認刪原處此檔",
    "存副本而後刪",
    "原檔已刪，副本尚存。",
    "復原之號",
    "刪成與否未明。宜先復閱原目錄，勿遽再刪。",
    "今源未許刪檔。",
    "未能存副本，原檔未刪。",
  ],
  en: [
    "Delete",
    "Happy first saves a recovery copy in a private folder on the server.",
    "I confirm removal of this file from its original location.",
    "Back up and delete",
    "File deleted. The recovery copy was kept.",
    "Recovery ID",
    "Deletion was not confirmed. Refresh the original folder and check before retrying.",
    "Deletion is disabled for this source.",
    "The recovery copy could not be saved. The file was not deleted.",
  ],
  fr: [
    "Supprimer",
    "Happy conserve d’abord une copie dans un dossier privé sur le serveur.",
    "Je confirme la suppression de ce fichier de son emplacement d’origine.",
    "Sauvegarder et supprimer",
    "Fichier supprimé. La copie de récupération est conservée.",
    "Identifiant de récupération",
    "Suppression non confirmée. Actualisez le dossier d’origine avant de réessayer.",
    "La suppression est désactivée pour cette source.",
    "La copie n’a pas pu être enregistrée. Le fichier n’a pas été supprimé.",
  ],
  eo: [
    "Forigi",
    "Happy unue konservas reakiran kopion en privata dosierujo de la servilo.",
    "Mi konfirmas la forigon de ĉi tiu dosiero el ĝia origina loko.",
    "Sekurkopii kaj forigi",
    "Dosiero forigita. La reakira kopio konserviĝis.",
    "Reakira identigilo",
    "Forigo ne konfirmiĝis. Aktualigu kaj kontrolu la originan dosierujon antaŭ nova provo.",
    "Forigo estas malŝaltita por ĉi tiu fonto.",
    "Ne eblis konservi la reakiran kopion. La dosiero ne estis forigita.",
  ],
};

export const davRecoveryCopy: Record<
  Locale,
  {
    title: string;
    hint: string;
    id: string;
    preview: string;
    download: string;
    invalid: string;
    restore: string;
    restoreHint: string;
    restoreAck: string;
    restoreDone: string;
    restoreRejected: string;
    restoreUnknown: string;
    recent: string;
    pendingTargets: string;
    verifyAck: string;
    verify: string;
    match: string;
    different: string;
    unavailable: string;
    copyName: string;
    copyInvalid: string;
    copyAck: string;
    copyAction: string;
  }
> = {
  "zh-Hans": {
    copyName: "另存副本的文件名（留空则恢复到原位置）",
    copyInvalid: "请输入当前文件夹内与原文件不同的有效名称。",
    copyAck: "我确认恢复到当前文件夹中的新名称：",
    copyAction: "恢复为副本",
    title: "找回 WebDAV 文件",
    hint: "输入删除回执中的恢复编号。下载只取回备份，不会改动远端文件。",
    id: "恢复编号",
    preview: "查看副本",
    download: "下载核对过的副本",
    invalid: "找不到副本，或无法确认副本完整。未下载文件。",
    restore: "恢复到原位置",
    restoreHint:
      "可恢复到原位置，也可在同一文件夹另存副本。只写入空缺的目标，不覆盖文件，备份会保留。",
    restoreAck: "我确认将此副本恢复到预览的原位置",
    restoreDone: "已恢复并重新读取核对。备份仍保留。",
    restoreRejected: "恢复被拒绝。目标可能已有同名文件，或来源配置已变更。",
    recent: "本页最近 12 个备份（仅填入编号）",
    pendingTargets: "选择本页尚未确认的恢复目标（仅切换记录）",
    verifyAck: "我同意只读获取上述远端文件，核对长度和 SHA-256，不重新写入。",
    verify: "核对远端内容",
    match: "核对时内容与备份一致，不能据此确认上次恢复成功。",
    different: "核对时内容与备份不同。未修改文件。",
    unavailable: "无法核实目标内容，请检查来源和读取权限。",
    restoreUnknown: "恢复结果未确认。请先检查下列远端目标，不要重复提交。",
  },
  "zh-Hant": {
    copyName: "另存副本的檔名（留空則復原至原位置）",
    copyInvalid: "請輸入目前資料夾中與原檔不同的有效名稱。",
    copyAck: "我確認復原至目前資料夾中的新名稱：",
    copyAction: "復原為副本",
    title: "找回 WebDAV 檔案",
    hint: "輸入刪除回執中的復原編號。下載只取回复原副本，不會變更遠端檔案。",
    id: "復原編號",
    preview: "查看副本",
    download: "下載已核對的副本",
    invalid: "找不到副本，或無法確認副本完整。未下載檔案。",
    restore: "復原至原位置",
    restoreHint:
      "可復原至原位置，也可在同一資料夾另存副本。不覆寫任何檔案，並保留備份。",
    restoreAck: "我確認將此副本復原至預覽的原位置",
    restoreDone: "已復原並重新讀取核對。副本仍保留。",
    restoreRejected: "復原已拒絕。目標可能已有同名檔案，或來源設定已變更。",
    recent: "本頁最近 12 個備份（僅填入編號）",
    pendingTargets: "選取本頁尚未確認的復原目標（只切換紀錄）",
    verifyAck: "我同意唯讀取得上述遠端檔案，核對長度及 SHA-256，不重新寫入。",
    verify: "核對遠端內容",
    match: "核對時內容與備份相符，不能據此確認上次復原成功。",
    different: "核對時內容與備份不同，未修改檔案。",
    unavailable: "無法核實目標內容，請檢查來源與讀取權限。",
    restoreUnknown: "復原結果未確認。請先檢查下列遠端目標，不要重複送出。",
  },
  "lzh-Hant": {
    copyName: "別儲副本之名（空則復歸原所）",
    copyInvalid: "請於此目錄內擇異於原檔之合法名。",
    copyAck: "吾確認復取於此目錄之新名：",
    copyAction: "復取別本",
    title: "復取 WebDAV 檔",
    hint: "輸刪檔回執中之號。僅取副本，不易遠端之檔。",
    id: "復原之號",
    preview: "閱副本",
    download: "取已驗副本",
    invalid: "副本不存，或未能驗其完備。未取檔。",
    restore: "復歸原所",
    restoreHint: "可復歸原所，亦可別名存於同一目錄。目標空缺始寫，備本仍存。",
    restoreAck: "吾確認復此副本於所閱原所",
    restoreDone: "已復原並取讀驗之，副本尚存。",
    restoreRejected: "復原未許，或目標有同名檔，或來源已易。",
    recent: "本頁近十二備本（惟填其號）",
    pendingTargets: "擇此頁復原未明之項，惟易所覽",
    verifyAck: "允唯讀取前述遠檔，驗長度與 SHA-256，不復書。",
    verify: "核遠檔",
    match: "核時與備本合，非前次復原已成之證。",
    different: "核時與備本異，檔未改。",
    unavailable: "未能驗之，請察來源及讀權。",
    restoreUnknown: "復原成否未明，先閱下列遠端之所，勿遽重送。",
  },
  en: {
    copyName: "New copy name (blank restores the original path)",
    copyInvalid:
      "Enter a valid name in this folder different from the original.",
    copyAck: "I confirm restoration in this folder with the new name:",
    copyAction: "Restore as a copy",
    title: "Recover a WebDAV file",
    hint: "Enter the recovery ID from the deletion receipt. Downloading a copy does not change the remote file.",
    id: "Recovery ID",
    preview: "Review copy",
    download: "Download verified copy",
    invalid:
      "The copy is missing or could not be verified. No file was downloaded.",
    restore: "Restore to original location",
    restoreHint:
      "Restore the original path or save a copy in the same folder. Happy never overwrites a file and keeps the backup.",
    restoreAck: "I confirm restoration to the original location shown above",
    restoreDone:
      "Restored and verified by reading back the file. The backup was kept.",
    restoreRejected:
      "Restoration was refused. A file may already exist there or the source may have changed.",
    recent: "Last 12 backups on this page (fill ID only)",
    pendingTargets:
      "Select an unconfirmed restore on this page (no request sent)",
    verifyAck:
      "I agree to read the remote file above to check its size and SHA-256, without writing it again.",
    verify: "Compare remote file",
    match:
      "The content matched the backup at check time. This does not confirm the earlier restore.",
    different:
      "The content differed from the backup at check time. No file was changed.",
    unavailable:
      "Unable to compare the file. Check the source and read permissions.",
    restoreUnknown:
      "Restoration was not confirmed. Check the remote target shown here before trying again.",
  },
  fr: {
    copyName: "Nouveau nom de la copie (vide = emplacement d’origine)",
    copyInvalid: "Saisissez un nouveau nom valide dans ce dossier.",
    copyAck: "Je confirme la restauration dans ce dossier sous le nom :",
    copyAction: "Restaurer une copie",
    title: "Récupérer un fichier WebDAV",
    hint: "Saisissez l’identifiant du reçu de suppression. Le téléchargement ne modifie pas le fichier distant.",
    id: "Identifiant de récupération",
    preview: "Examiner la copie",
    download: "Télécharger la copie vérifiée",
    invalid:
      "La copie est introuvable ou non vérifiable. Aucun fichier n’a été téléchargé.",
    restore: "Restaurer à l’emplacement d’origine",
    restoreHint:
      "Restaurez le fichier à son emplacement d’origine ou créez une copie dans le même dossier. Aucun fichier n’est écrasé, et la sauvegarde est conservée.",
    restoreAck: "Je confirme la restauration à l’emplacement affiché",
    restoreDone:
      "Fichier restauré et vérifié par relecture. La copie est conservée.",
    restoreRejected:
      "Restauration refusée. Le chemin est peut-être occupé ou la source a changé.",
    recent:
      "12 dernières sauvegardes de cette page (renseigner l’identifiant uniquement)",
    pendingTargets:
      "Choisir une restauration non confirmée sur cette page, sans envoyer de requête",
    verifyAck:
      "J’autorise la lecture du fichier distant ci-dessus pour vérifier sa taille et son SHA-256, sans réécriture.",
    verify: "Comparer le fichier distant",
    match:
      "Le contenu correspondait à la sauvegarde lors du contrôle. Cela ne confirme pas la restauration précédente.",
    different:
      "Le contenu différait de la sauvegarde lors du contrôle. Aucun fichier modifié.",
    unavailable:
      "Comparaison impossible. Vérifiez la source et les droits de lecture.",
    restoreUnknown:
      "Restauration non confirmée. Vérifiez la cible distante affichée avant toute nouvelle tentative.",
  },
  eo: {
    copyName: "Nova kopinomo (malplena = origina loko)",
    copyInvalid: "Enigu validan malsaman nomon en la sama dosierujo.",
    copyAck: "Mi konfirmas restarigon en ĉi tiu dosierujo kun la nova nomo:",
    copyAction: "Restarigi kiel kopion",
    title: "Reakiri WebDAV-dosieron",
    hint: "Enigu la identigilon de la foriga kvitanco. Elŝuto de kopio ne ŝanĝas la foran dosieron.",
    id: "Reakira identigilo",
    preview: "Kontroli la kopion",
    download: "Elŝuti la kontrolitan kopion",
    invalid:
      "La kopio mankas aŭ ne estas kontrolebla. Neniu dosiero estis elŝutita.",
    restore: "Restarigi al la origina loko",
    restoreHint:
      "Restarigu al la origina loko aŭ konservu kopion en la sama dosierujo. Happy ne anstataŭigas dosieron kaj konservas la sekurkopion.",
    restoreAck: "Mi konfirmas restarigon al la montrita origina loko",
    restoreDone: "Restarigita kaj rekontrolita per legado. La kopio restas.",
    restoreRejected:
      "Restarigo rifuzita. La loko eble jam estas okupita aŭ la fonto ŝanĝiĝis.",
    recent:
      "Lastaj 12 sekurkopioj sur ĉi tiu paĝo (nur plenigi la identigilon)",
    pendingTargets:
      "Elektu nekonfirmitan restarigon en ĉi tiu paĝo sen sendi peton",
    verifyAck:
      "Mi konsentas nur legi la supran foran dosieron por kontroli ĝiajn grandon kaj SHA-256, sen reskribo.",
    verify: "Kompari la foran dosieron",
    match:
      "La enhavo kongruis kun la sekurkopio dum kontrolo. Tio ne konfirmas la antaŭan restarigon.",
    different:
      "La enhavo diferencis de la sekurkopio dum kontrolo. Neniu dosiero ŝanĝiĝis.",
    unavailable:
      "Ne eblis kompari la dosieron. Kontrolu la fonton kaj la legopermesojn.",
    restoreUnknown:
      "Restarigo ne konfirmiĝis. Kontrolu la montritan foran celon antaŭ nova provo.",
  },
};
