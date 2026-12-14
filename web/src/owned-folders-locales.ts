import type { Locale } from "./preferences.ts";

const en = {
  title: "Folder library",
  open: "Browse folders",
  close: "Close folder library",
  scope: "These folders are separate from your existing files.",
  root: "Folder library",
  up: "Parent folder",
  refresh: "Refresh folder",
  loading: "Reading folders…",
  empty: "No subfolders yet.",
  name: "New folder name",
  create: "Create folder",
  creating: "Creating folder…",
  created: "Folder created.",
  invalid: "Enter a valid folder name.",
  conflict:
    "The folder changed or the name is taken. Refresh before trying again.",
  unknown:
    "Creation could not be confirmed. Refresh to see whether the folder exists.",
  storageReadOnly:
    "The configured folder location has a read-only mount. Its identity was not verified. Check that the original volume is mounted and writable, then refresh.",
  storageUnavailable:
    "Folder storage is unavailable. If this library uses a separate volume, reconnect the original writable volume, then refresh.",
  localSetupTitle: "Check an existing library or set up a new one locally",
  localSetupRecover:
    "If this instance previously had a folder library or you are unsure, do not enroll. Keep the existing files and registration. Check the original writable volume; when it is available again, refresh here.",
  localSetupFirst:
    "Only if you know this instance has never been enrolled: on a native Linux installation with management HTTPS, stop Happy before setup. Use the local terminal as Happy’s existing OS user. The input is a private file for the existing Happy owner (file mode 0600, directory mode 0700). Never put a password in the browser, command, or log for this setup.",
  localSetupOpenWrt:
    "OpenWrt with two separate disks: verify that the original writable app and user-files mounts match the approved UUIDs. Use only this command. It creates an empty library without importing files already on the disk. The ordinary command below cannot be upgraded in place to this profile.",
  localSetupNew: "I confirm this instance has never had a folder library",
  localSetupOtherLinux:
    "Other native Linux installations: the ordinary separate mount is the default. For WAV or MP4 over 16 MiB and up to 32 MiB, choose the media profile now. It requires different file systems for app data and user files, not a bind mount on the same file system. You cannot switch an existing library in place.",
  localSetupMounted:
    "Use an independent media volume and request the first registration digest",
  localSetupReceipt:
    "Verify mediaRoot and mediaProfile in the local plan. Save registrationSHA256 from the first successful result privately. If the result is lost, do not enroll again.",
  localSetupReview:
    "Replace the placeholders with existing absolute paths. Review the separate writable mount and confirm the exact plan ID. This creates an empty library, not a migration. Resume the existing HTTPS startup and open Files again.",
  unavailable:
    "The folder library is unavailable. Verify it is enabled for this instance.",
};
export const ownedFolderCopy: Record<Locale, typeof en> = {
  en,
  "zh-Hans": {
    title: "文件夹库",
    open: "浏览文件夹",
    close: "关闭文件夹库",
    scope: "文件夹库和原有文件相互独立。",
    root: "文件夹库",
    up: "上一级",
    refresh: "刷新目录",
    loading: "正在读取目录…",
    empty: "还没有子目录。",
    name: "新文件夹名称",
    create: "新建文件夹",
    creating: "正在创建文件夹…",
    created: "文件夹已创建。",
    invalid: "请输入有效的文件夹名称。",
    conflict: "目录已变化或名称已占用。请刷新后再试。",
    unknown: "无法确认创建结果。请先刷新，查看文件夹是否存在。",
    storageReadOnly:
      "文件夹库的配置位置存在只读挂载，尚未核实该卷的身份。请确认挂载的是原卷且可写，再刷新。",
    storageUnavailable:
      "文件夹库的存储不可用。若使用独立卷，请重新挂载原可写卷后刷新。",
    localSetupTitle: "核对现有文件夹库或首次在本机设置",
    localSetupRecover:
      "如果这台实例以前有文件夹库，或你不确定，请勿重新登记。保留原文件与登记记录，核对原卷是否可写；恢复后在此刷新。",
    localSetupFirst:
      "仅在确认此实例从未登记文件夹库时使用：Linux 原生实例须已配置管理 HTTPS。设置前停止 Happy，在本机终端使用其原有系统运行用户。为现有 Happy 所有者准备私有输入文件（文件权限 0600，目录权限 0700），不要把密码放进网页、命令或日志。",
    localSetupOpenWrt:
      "OpenWrt 双盘安装：先核对原应用盘和原文件盘已挂载、可写，且 UUID 与批准记录一致。只用下面这条命令。它只建空库，不导入盘上已有的文件；再下方的普通命令创建的库不能原地切换到此模式。",
    localSetupNew: "我确认此实例从未登记过文件夹库",
    localSetupOtherLinux:
      "其他原生 Linux 默认使用普通独立挂载。如需上传大于 16 MiB、最大 32 MiB 的 WAV 或 MP4，请在首次登记时选择独立媒体盘。应用数据和用户文件必须分属不同文件系统，不能用同一文件系统的绑定挂载替代。已有库不能原地切换。",
    localSetupMounted: "选择独立媒体盘并获取首次登记摘要",
    localSetupReceipt:
      "请在本机计划中核对 mediaRoot 和 mediaProfile，首次成功后私下保存 registrationSHA256。如回执丢失，请勿重新登记。",
    localSetupReview:
      "用现有绝对路径替换占位符。核对独立可写挂载点，再确认准确的计划 ID。此操作创建空库，不迁移文件。按原 HTTPS 配置启动后，重新进入「文件」。",
    unavailable: "文件夹库不可用。请确认此实例已启用文件夹库。",
  },
  "zh-Hant": {
    title: "資料夾庫",
    open: "瀏覽資料夾",
    close: "關閉資料夾庫",
    scope: "資料夾庫與原有檔案相互獨立。",
    root: "資料夾庫",
    up: "上一層",
    refresh: "重新整理目錄",
    loading: "正在讀取目錄…",
    empty: "還沒有子資料夾。",
    name: "新資料夾名稱",
    create: "新增資料夾",
    creating: "正在建立資料夾…",
    created: "資料夾已建立。",
    invalid: "請輸入有效的資料夾名稱。",
    conflict: "目錄已變更或名稱已使用。請重新整理後再試。",
    unknown: "無法確認建立結果。請先重新整理，確認資料夾是否存在。",
    storageReadOnly:
      "資料夾庫的設定位置存在唯讀掛載，尚未核實該磁碟區的身分。請確認掛載的是原磁碟區且可寫入，再重新整理。",
    storageUnavailable:
      "資料夾庫的儲存空間無法使用。若使用獨立磁碟區，請重新掛載原可寫入的磁碟區，再重新整理。",
    localSetupTitle: "核對現有資料夾庫或首次在本機設定",
    localSetupRecover:
      "若此執行個體曾有資料夾庫，或你不確定，請勿重新登記。保留原檔案與登記記錄，核對原磁碟區是否可寫入；恢復後在此重新整理。",
    localSetupFirst:
      "僅在確認此執行個體從未登記資料夾庫時使用：Linux 原生執行個體須已設定管理 HTTPS。設定前停止 Happy，在本機終端機使用其原有系統執行帳號。為現有 Happy 擁有者準備私有輸入檔（檔案權限 0600，目錄權限 0700），請勿把密碼放進網頁、命令或記錄。",
    localSetupOpenWrt:
      "OpenWrt 雙碟安裝：先核對原應用磁碟與原檔案磁碟已掛載、可寫入，且 UUID 與核准記錄一致。只用下面這條指令。它只建立空庫，不匯入磁碟上已有的檔案；再下方的一般指令建立的庫不能就地切換至此模式。",
    localSetupNew: "我確認此實例從未登記過資料夾庫",
    localSetupOtherLinux:
      "其他原生 Linux 預設使用一般獨立掛載。如需上傳大於 16 MiB、最大 32 MiB 的 WAV 或 MP4，請在首次登記時選擇獨立媒體碟。應用資料和使用者檔案須分屬不同檔案系統，不能用同一檔案系統的繫結掛載替代。已有庫不能就地切換。",
    localSetupMounted: "選擇獨立媒體碟並取得首次登記摘要",
    localSetupReceipt:
      "請在本機計畫中核對 mediaRoot 與 mediaProfile，首次成功後私下保存 registrationSHA256。如遺失回執，請勿重新登記。",
    localSetupReview:
      "以現有絕對路徑替換佔位符。核對獨立可寫入的掛載點，再確認確切的計畫 ID。此操作建立空庫，不遷移檔案。依原 HTTPS 設定啟動後，重新開啟「檔案」。",
    unavailable: "資料夾庫無法使用。請確認此執行個體已啟用資料夾庫。",
  },
  "lzh-Hant": {
    title: "目庫",
    open: "覽目",
    close: "闔目庫",
    scope: "此庫與舊檔各立。",
    root: "目庫",
    up: "上目",
    refresh: "重覽此目",
    loading: "方覽諸目…",
    empty: "尚無子目。",
    name: "新目之名",
    create: "立新目",
    creating: "方立新目…",
    created: "新目已立。",
    invalid: "請題合式之名。",
    conflict: "此目有變，或名已有主。請重覽而後再試。",
    unknown: "未能驗其成。請重覽，察新目在否。",
    storageReadOnly:
      "所設庫址之卷惟可讀，未驗其歸屬。查明原卷已掛且可寫，乃重覽。",
    storageUnavailable: "目庫之藏不可用。若別置一卷，復其原可寫之卷，乃重覽。",
    localSetupTitle: "驗舊庫，或於本機初設",
    localSetupRecover:
      "素有目庫，或未能確知，毋復登記。留舊檔與登記，驗原卷可寫；復後於此重覽。",
    localSetupFirst:
      "惟確知此例從未登記始可為：Linux 原生之例須已具 HTTPS 管理。先停大喜，以其原有系統帳於本機終端施行。為原有主人備私檔，檔權 0600，所在目權 0700。密語毋入網頁、命令、日誌。",
    localSetupOpenWrt:
      "OpenWrt 分置雙卷者，先驗原應用卷與原檔卷皆已掛且可寫，UUID 合於所准。惟用此令，止立空庫，不納卷中舊檔；若用下列常令立庫，則不可就地改從此式。",
    localSetupNew: "確知此處未嘗立庫",
    localSetupOtherLinux:
      "餘 Linux 原生者，預用常式分掛。欲納逾 16 MiB 而不逾 32 MiB 之 WAV、MP4，必初立時選獨立媒卷。程式與用戶之檔各用異檔系，同系重掛不可代。既立則不可就地改之。",
    localSetupMounted: "擇獨立媒卷，取初登摘要",
    localSetupReceipt:
      "就本機驗 mediaRoot、mediaProfile。初成密存 registrationSHA256。回執若失，勿重登。",
    localSetupReview:
      "以實存之絕對路徑代其符。驗別卷可寫，核其計畫 ID。是立空庫，非移舊檔。依舊 HTTPS 之法啟行，再啟「檔案」。",
    unavailable: "此目庫不可用，請查其已啟否。",
  },
  fr: {
    title: "Bibliothèque de dossiers",
    open: "Parcourir les dossiers",
    close: "Fermer la bibliothèque",
    scope: "Ces dossiers sont distincts de vos fichiers existants.",
    root: "Bibliothèque de dossiers",
    up: "Dossier parent",
    refresh: "Actualiser le dossier",
    loading: "Lecture des dossiers…",
    empty: "Aucun sous-dossier.",
    name: "Nom du nouveau dossier",
    create: "Créer un dossier",
    creating: "Création du dossier…",
    created: "Dossier créé.",
    invalid: "Saisissez un nom de dossier valide.",
    conflict:
      "Le dossier a changé ou le nom existe déjà. Actualisez avant de réessayer.",
    unknown:
      "La création n’a pas pu être confirmée. Actualisez pour vérifier si le dossier existe.",
    storageReadOnly:
      "Un volume est monté en lecture seule à l’emplacement configuré. Son identité n’a pas été vérifiée. Vérifiez que le volume d’origine est monté et accessible en écriture, puis actualisez.",
    storageUnavailable:
      "Le stockage de la bibliothèque est indisponible. Si vous utilisez un volume séparé, reconnectez le volume d’origine accessible en écriture, puis actualisez.",
    localSetupTitle:
      "Vérifier une bibliothèque existante ou en créer une localement",
    localSetupRecover:
      "Si cette instance possédait déjà une bibliothèque ou si vous avez un doute, ne lancez pas d’inscription. Conservez les fichiers et l’inscription existants. Vérifiez le volume d’origine, puis actualisez ici une fois l’accès en écriture rétabli.",
    localSetupFirst:
      "Uniquement si vous savez que cette instance n’a jamais été inscrite : sur une installation Linux native déjà configurée en HTTPS pour la gestion, arrêtez Happy. Utilisez le terminal local avec le compte système habituel de Happy. Préparez un fichier privé pour le propriétaire Happy existant (fichier 0600, dossier 0700). Ne saisissez pas le mot de passe dans le navigateur, la commande ou les journaux.",
    localSetupOpenWrt:
      "OpenWrt avec deux disques distincts : vérifiez que les volumes d’origine, montés en écriture, correspondent aux UUID approuvés. Utilisez uniquement cette commande. Elle crée une bibliothèque vide sans importer les fichiers du disque. La commande ordinaire ci-dessous ne permet pas de passer ensuite à ce profil sur la même bibliothèque.",
    localSetupNew:
      "Je confirme que cette instance n’a jamais eu de bibliothèque de dossiers",
    localSetupOtherLinux:
      "Autres Linux natifs : montage séparé ordinaire par défaut. Pour les WAV ou MP4 de plus de 16 Mio et de 32 Mio au maximum, choisissez le profil multimédia dès l’inscription. Les données et les fichiers exigent deux systèmes de fichiers distincts, pas un montage bind sur le même système. Pas de conversion sur place.",
    localSetupMounted:
      "Utiliser un volume multimédia indépendant et obtenir l’empreinte initiale",
    localSetupReceipt:
      "Vérifiez mediaRoot et mediaProfile dans le plan local. Conservez en lieu sûr registrationSHA256 du premier succès. Ne recommencez pas si le reçu est perdu.",
    localSetupReview:
      "Remplacez les paramètres fictifs par des chemins absolus existants. Vérifiez le point de montage séparé accessible en écriture, puis confirmez l’identifiant exact du plan. Cela crée une bibliothèque vide, sans migration. Redémarrez avec la configuration HTTPS existante, puis rouvrez Fichiers.",
    unavailable:
      "La bibliothèque est indisponible. Vérifiez qu’elle est activée sur cette instance.",
  },
  eo: {
    title: "Dosieruja kolekto",
    open: "Foliumi dosierujojn",
    close: "Fermi la kolekton",
    scope: "Ĉi tiuj dosierujoj estas apartaj de viaj ekzistantaj dosieroj.",
    root: "Dosieruja kolekto",
    up: "Patra dosierujo",
    refresh: "Refreŝigi dosierujon",
    loading: "Legado de dosierujoj…",
    empty: "Ankoraŭ neniu subdosierujo.",
    name: "Nomo de la nova dosierujo",
    create: "Krei dosierujon",
    creating: "Kreado de dosierujo…",
    created: "Dosierujo kreita.",
    invalid: "Enigu validan dosierujan nomon.",
    conflict:
      "La dosierujo ŝanĝiĝis aŭ la nomo jam ekzistas. Refreŝigu antaŭ reprovo.",
    unknown:
      "Ne eblis konfirmi la kreadon. Refreŝigu por kontroli ĉu la dosierujo ekzistas.",
    storageReadOnly:
      "Volumo estas muntita nurlege ĉe la agordita dosieruja loko. Ĝia identeco ne estis kontrolita. Kontrolu, ke la originala volumo estas muntita kaj skribebla, poste refreŝigu.",
    storageUnavailable:
      "La dosieruja konservejo ne disponeblas. Se ĝi uzas apartan volumon, remuntu la originalan skribeblan volumon, poste refreŝigu.",
    localSetupTitle: "Kontroli ekzistantan kolekton aŭ agordi novan loke",
    localSetupRecover:
      "Se ĉi tiu instanco jam havis kolekton aŭ se vi ne certas, ne registru ĝin denove. Konservu la ekzistantajn dosierojn kaj registron. Kontrolu la originalan skribeblan volumon; kiam ĝi denove disponeblas, refreŝigu ĉi tie.",
    localSetupFirst:
      "Nur se vi certe scias, ke ĉi tiu instanco neniam estis registrita: ĉe denaska Linux-instalo jam agordita por HTTPS-administrado, haltigu Happy. Uzu la lokan terminalon kun la ekzistanta sistema konto de Happy. Preparu privatan enigdosieron por la ekzistanta posedanto de Happy (dosiero 0600, dosierujo 0700). Ne metu la pasvorton en la retumilon, komandon aŭ protokolon.",
    localSetupOpenWrt:
      "OpenWrt kun du apartaj diskoj: kontrolu, ke la originalaj skribeblaj aplika kaj dosiera volumoj estas muntitaj kaj kongruas kun la aprobitaj UUID-oj. Uzu nur ĉi tiun komandon. Ĝi kreas malplenan bibliotekon sen importi jamajn dosierojn. Biblioteko kreita per la ordinara komando sube ne povas esti ŝanĝita surloke al ĉi tiu profilo.",
    localSetupNew:
      "Mi konfirmas, ke ĉi tiu instanco neniam havis dosierujan bibliotekon",
    localSetupOtherLinux:
      "Aliaj denaskaj Linuksoj: ordinara aparta muntado defaŭlte. Por WAV aŭ MP4 pli grandaj ol 16 MiB ĝis 32 MiB elektu la aŭdvidan profilon ĉe la unua registrado. Aplikaj datumoj kaj dosieroj bezonas malsamajn dosiersistemojn, ne du muntadojn de la sama. Ne eblas poste ŝanĝi la profilon surloke.",
    localSetupMounted:
      "Uzi sendependan aŭdvidan volumon kaj ricevi la unuan registran haketaĵon",
    localSetupReceipt:
      "Kontrolu mediaRoot kaj mediaProfile en la loka plano. Konservu private registrationSHA256 post la unua sukceso. Se la kvitanco perdiĝas, ne registru denove.",
    localSetupReview:
      "Anstataŭigu la lokokupilojn per ekzistantaj absolutaj vojoj. Kontrolu la apartan skribeblan muntlokon kaj konfirmu la precizan planan identigilon. Tio kreas malplenan kolekton, sen migrado. Restartigu kun la ekzistanta HTTPS-agordo kaj remalfermu Dosierojn.",
    unavailable:
      "La dosieruja kolekto ne disponeblas. Kontrolu ĉu ĝi estas ŝaltita.",
  },
};

export const ownedMoveCopy: Record<
  Locale,
  Record<
    | "move"
    | "subject"
    | "from"
    | "to"
    | "choose"
    | "review"
    | "confirm"
    | "cancel"
    | "moved"
    | "moveUnknown"
    | "moveObserved"
    | "moving",
    string
  >
> = {
  en: {
    move: "Move folder",
    subject: "Folder",
    from: "From",
    to: "To",
    choose: "Open the destination folder.",
    review: "Use this destination",
    confirm: "Confirm move",
    cancel: "Cancel",
    moved: "Folder moved.",
    moveObserved:
      "Both folders match the requested move. No receipt was received. Nothing was resubmitted.",
    moveUnknown:
      "The move could not be confirmed. Refresh and check both folders before trying again.",
    moving: "Moving folder…",
  },
  "zh-Hans": {
    move: "移动文件夹",
    subject: "文件夹",
    from: "原目录",
    to: "目标目录",
    choose: "请打开目标目录。",
    review: "选为目标目录",
    confirm: "确认移动",
    cancel: "取消",
    moved: "文件夹已移动。",
    moveObserved:
      "原目录和目标目录都与预期一致。未收到移动回执，也未重新提交。",
    moveUnknown: "无法确认移动结果。请先刷新，核对原目录和目标目录。",
    moving: "正在移动文件夹…",
  },
  "zh-Hant": {
    move: "移動資料夾",
    subject: "資料夾",
    from: "原目錄",
    to: "目標目錄",
    choose: "請開啟目標目錄。",
    review: "選為目標目錄",
    confirm: "確認移動",
    cancel: "取消",
    moved: "資料夾已移動。",
    moveObserved: "原目錄和目標目錄均符合預期。未收到移動回執，也未重新提交。",
    moveUnknown: "無法確認移動結果。請先重新整理，核對原目錄和目標目錄。",
    moving: "正在移動資料夾…",
  },
  "lzh-Hant": {
    move: "徙目",
    subject: "其目",
    from: "所自",
    to: "所往",
    choose: "請啟所往之目。",
    review: "以此為所往",
    confirm: "定而徙之",
    cancel: "罷",
    moved: "目已徙。",
    moveObserved: "核其所自所往，皆如所期。未得徙報，未再呈。",
    moveUnknown: "未能驗其已徙。請重覽，核其所自所往。",
    moving: "方徙其目…",
  },
  fr: {
    move: "Déplacer le dossier",
    subject: "Dossier",
    from: "Source",
    to: "Destination",
    choose: "Ouvrez le dossier de destination.",
    review: "Choisir cette destination",
    confirm: "Confirmer le déplacement",
    cancel: "Annuler",
    moved: "Dossier déplacé.",
    moveObserved:
      "Les deux dossiers correspondent au déplacement demandé. Aucun reçu obtenu, aucun nouvel envoi.",
    moveUnknown:
      "Déplacement non confirmé. Actualisez et vérifiez les deux dossiers avant de réessayer.",
    moving: "Déplacement du dossier…",
  },
  eo: {
    move: "Movi dosierujon",
    subject: "Dosierujo",
    from: "Fonto",
    to: "Celo",
    choose: "Malfermu la celan dosierujon.",
    review: "Elekti ĉi tiun celon",
    confirm: "Konfirmi movon",
    cancel: "Nuligi",
    moved: "Dosierujo movita.",
    moveObserved:
      "Ambaŭ dosierujoj kongruas kun la petita movo. Neniu kvitanco ricevita. Nenio resendita.",
    moveUnknown:
      "Ne eblis konfirmi la movon. Refreŝigu kaj kontrolu ambaŭ dosierujojn antaŭ reprovo.",
    moving: "Movado de dosierujo…",
  },
};

export const ownedFileCopy: Record<
  Locale,
  Record<
    | "pickFile"
    | "clearSelection"
    | "upload"
    | "uploading"
    | "uploadConfirmed"
    | "cancelUpload"
    | "continueUpload"
    | "continueHint"
    | "uploadNoMatch"
    | "uploadStopping"
    | "uploadFinishing"
    | "uploadReleased"
    | "uploaded"
    | "requireMount"
    | "mountObserved"
    | "mountRoot"
    | "mountUnknown"
    | "mountReadOnly"
    | "mountUnavailable"
    | "mountUnverified"
    | "uploadLocalReadFailed"
    | "uploadUnknown"
    | "uploadInvalid"
    | "download"
    | "downloading"
    | "ready"
    | "downloadFailed"
    | "cancelDownload"
    | "downloadCancelled"
    | "saveFile",
    string
  >
> = {
  en: {
    pickFile: "Choose a file (up to 16 MiB)",
    clearSelection: "Clear selection",
    upload: "Upload to this folder",
    uploading: "Uploading…",
    uploadConfirmed: "Server received",
    continueHint:
      "Within 5 minutes, reselect the same file in the same folder and session. Continuing stops the upload on the old page.",
    continueUpload: "Continue interrupted upload",
    uploadNoMatch:
      "No matching unfinished upload was found. No new upload was started.",
    cancelUpload: "Cancel upload",
    uploadStopping: "Waiting for the current block before cancelling…",
    uploadFinishing: "Saving the file…",
    uploadReleased: "Upload cancelled. The server cleared the temporary data.",
    uploaded: "File uploaded.",
    requireMount:
      "Check for a separate file mount before each ordinary upload until this library closes",
    mountObserved:
      "At last read this folder used a separate filesystem from app data. This does not verify separate physical disks.",
    mountRoot:
      "The library root cannot confirm a separate mount. Open a subfolder in a library enrolled for mounted media.",
    mountUnknown:
      "This subfolder did not report a separate mount. This does not mean files share the app volume.",
    mountReadOnly:
      "The configured mount is read-only. No file was sent. Check the original volume and its write access, then refresh.",
    mountUnavailable:
      "Folder storage is unavailable. No file was sent. Check the original storage and refresh instead of enrolling again.",
    mountUnverified:
      "Destination or mount could not be confirmed. No file was sent. Refresh the folder.",
    uploadLocalReadFailed:
      "Could not read or verify the local file. Nothing was uploaded. Select the file again.",
    uploadUnknown:
      "Upload not confirmed. Refresh and check the folder before trying again.",
    uploadInvalid: "Choose a file with a valid name, up to 16 MiB.",
    download: "Download",
    downloading: "Verifying the download…",
    cancelDownload: "Cancel download",
    downloadCancelled: "Download cancelled. No file was prepared.",
    ready: "File verified and ready to save.",
    downloadFailed: "The file could not be verified. No file was prepared.",
    saveFile: "Save file",
  },
  "zh-Hans": {
    pickFile: "选择文件（不超过 16 MiB）",
    clearSelection: "移除所选文件",
    upload: "上传到此目录",
    uploading: "正在上传…",
    uploadConfirmed: "服务器已接收",
    continueHint:
      "5 分钟内，用原登录会话在原目录重选同一文件。续传后旧页面不能继续上传此文件。",
    continueUpload: "继续中断的上传",
    uploadNoMatch: "未找到匹配的未完成上传。未开始新上传。",
    cancelUpload: "取消上传",
    uploadStopping: "正在核对当前分块并取消上传…",
    uploadFinishing: "正在保存文件…",
    uploadReleased: "已取消上传，服务器已清除暂存数据。",
    uploaded: "文件已上传。",
    requireMount: "本次打开文件夹库期间，普通上传前必须核实独立文件挂载",
    mountObserved:
      "上次读取时，此目录与应用数据位于不同文件系统，不能据此确认是两块物理盘。",
    mountRoot:
      "根目录不提供独立挂载信息。请进入已登记挂载媒体模式的文件夹库子目录核对。",
    mountUnknown:
      "此子目录未返回独立挂载信息，不能据此认定文件与应用数据共用一个卷。",
    mountReadOnly:
      "配置的挂载点只读，未发送文件。请核对原存储卷和写入权限，再刷新目录。",
    mountUnavailable:
      "文件夹存储不可用，未发送文件。请检查原存储后刷新目录，不要重新登记。",
    mountUnverified: "无法核实目标目录或独立挂载。未发送文件，请刷新目录。",
    uploadLocalReadFailed: "无法读取或校验本地文件。未上传，请重新选择文件。",
    uploadUnknown: "无法确认上传结果。请先刷新并检查此目录。",
    uploadInvalid: "请选择名称有效且不超过 16 MiB 的文件。",
    download: "下载",
    downloading: "正在校验下载文件…",
    cancelDownload: "取消下载",
    downloadCancelled: "已取消下载，未生成保存链接。",
    ready: "文件已校验，可以保存。",
    downloadFailed: "文件校验未通过，未生成保存链接。",
    saveFile: "保存文件",
  },
  "zh-Hant": {
    pickFile: "選擇檔案（不超過 16 MiB）",
    clearSelection: "移除所選檔案",
    upload: "上傳到此目錄",
    uploading: "正在上傳…",
    uploadConfirmed: "伺服器已接收",
    continueHint:
      "5 分鐘內，在原登入階段的原目錄重選同一檔案。續傳後舊頁面無法繼續上傳此檔。",
    continueUpload: "繼續中斷的上傳",
    uploadNoMatch: "未找到符合的未完成上傳。未開始新上傳。",
    cancelUpload: "取消上傳",
    uploadStopping: "正在核對目前分塊並取消上傳…",
    uploadFinishing: "正在儲存檔案…",
    uploadReleased: "已取消上傳，伺服器已清除暫存資料。",
    uploaded: "檔案已上傳。",
    requireMount: "本次開啟資料夾庫期間，一般上傳前必須核實獨立檔案掛載",
    mountObserved:
      "上次讀取時，此目錄與應用程式資料位於不同檔案系統，無法據此確認為兩顆實體磁碟。",
    mountRoot:
      "根目錄不提供獨立掛載資訊。請進入已登記掛載媒體模式的資料夾庫子目錄核對。",
    mountUnknown:
      "此子目錄未回傳獨立掛載資訊，不能據此認定檔案與應用程式資料共用同一個磁碟區。",
    mountReadOnly:
      "設定的掛載點唯讀，未傳送檔案。請核對原磁碟區和寫入權限，再重新整理目錄。",
    mountUnavailable:
      "資料夾儲存空間無法使用，未傳送檔案。請檢查原儲存位置後重新整理，不要重新登記。",
    mountUnverified: "無法核實目標目錄或獨立掛載。未傳送檔案，請重新整理目錄。",
    uploadLocalReadFailed: "無法讀取或驗證本機檔案。未上傳，請重新選擇檔案。",
    uploadUnknown: "無法確認上傳結果。請先重新整理並檢查此目錄。",
    uploadInvalid: "請選擇名稱有效且不超過 16 MiB 的檔案。",
    download: "下載",
    downloading: "正在驗證下載檔案…",
    cancelDownload: "取消下載",
    downloadCancelled: "已取消下載，未建立儲存連結。",
    ready: "檔案已驗證，可以儲存。",
    downloadFailed: "檔案驗證未通過，未建立儲存連結。",
    saveFile: "儲存檔案",
  },
  "lzh-Hant": {
    pickFile: "擇檔（毋逾 16 MiB）",
    clearSelection: "撤所擇",
    upload: "納檔於此目",
    uploading: "方納檔…",
    uploadConfirmed: "主機已收",
    continueHint: "五分之內，毋登出，於舊目復選原檔。續納則前頁止。",
    continueUpload: "續納未竟之檔",
    uploadNoMatch: "未見相符之舊檔，未另起傳送。",
    cancelUpload: "止納",
    uploadStopping: "方核此段，將止納…",
    uploadFinishing: "方存檔…",
    uploadReleased: "已止納，主機已清暫存之物。",
    uploaded: "檔已納。",
    requireMount: "此番啟庫，凡常檔入庫，先驗別掛",
    mountObserved: "前閱此目與應用之資各屬異檔系，未可謂二實盤。",
    mountRoot: "根目不示別掛，請啟已登掛載媒體之子目核之。",
    mountUnknown: "此子目未示別掛，未可斷其與應用之資同卷。",
    mountReadOnly: "所設掛處唯讀，未送檔。請核原卷及書入之權，復覽之。",
    mountUnavailable: "檔庫不可用，未送檔。請核原處而重覽，勿復登之。",
    mountUnverified: "未能驗所往之目或別掛，未送檔。請重覽。",
    uploadLocalReadFailed: "本機之檔未能讀驗，未嘗送出。請重擇之。",
    uploadUnknown: "未能驗其已納。請重覽而核之。",
    uploadInvalid: "請擇名合式且不逾 16 MiB 之檔。",
    download: "取檔",
    downloading: "方驗所取之檔…",
    cancelDownload: "止取檔",
    downloadCancelled: "已止取檔，無可存之鏈。",
    ready: "檔已驗，可存。",
    downloadFailed: "檔未能驗，無可存之鏈。",
    saveFile: "存檔",
  },
  fr: {
    pickFile: "Choisir un fichier (16 Mio maximum)",
    clearSelection: "Retirer le fichier sélectionné",
    upload: "Téléverser dans ce dossier",
    uploading: "Téléversement…",
    uploadConfirmed: "Reçu par le serveur",
    continueHint:
      "Dans les 5 minutes, resélectionnez le même fichier dans le même dossier et la même session. La reprise désactive l’envoi depuis la page précédente.",
    continueUpload: "Reprendre l’envoi interrompu",
    uploadNoMatch:
      "Aucun envoi interrompu correspondant. Aucun nouvel envoi lancé.",
    cancelUpload: "Annuler le téléversement",
    uploadStopping: "Vérification du bloc en cours avant annulation…",
    uploadFinishing: "Enregistrement du fichier…",
    uploadReleased:
      "Téléversement annulé. Le serveur a effacé les données temporaires.",
    uploaded: "Fichier téléversé.",
    requireMount:
      "Vérifier un montage distinct avant chaque envoi ordinaire jusqu’à la fermeture de la bibliothèque",
    mountObserved:
      "Lors du dernier contrôle, ce dossier et les données de l’application utilisaient des systèmes de fichiers distincts, sans preuve de disques physiques distincts.",
    mountRoot:
      "La racine ne confirme pas le montage. Ouvrez un sous-dossier d’une bibliothèque enregistrée pour les médias montés.",
    mountUnknown:
      "Ce sous-dossier ne signale pas de montage distinct. Cela ne signifie pas que les fichiers partagent le volume de l’application.",
    mountReadOnly:
      "Le montage configuré est en lecture seule. Aucun fichier envoyé. Vérifiez le volume d’origine et les droits d’écriture, puis actualisez.",
    mountUnavailable:
      "Stockage indisponible. Aucun fichier envoyé. Vérifiez le stockage d’origine et actualisez sans réinscrire la bibliothèque.",
    mountUnverified:
      "Dossier ou montage non vérifié. Aucun fichier envoyé. Actualisez le dossier.",
    uploadLocalReadFailed:
      "Impossible de lire ou de vérifier le fichier local. Aucun envoi effectué. Sélectionnez à nouveau le fichier.",
    uploadUnknown:
      "Téléversement non confirmé. Actualisez et vérifiez le dossier avant de réessayer.",
    uploadInvalid:
      "Choisissez un fichier de 16 Mio maximum avec un nom valide.",
    download: "Télécharger",
    downloading: "Vérification du téléchargement…",
    cancelDownload: "Annuler le téléchargement",
    downloadCancelled: "Téléchargement annulé. Aucun fichier n’a été préparé.",
    ready: "Fichier vérifié, prêt à enregistrer.",
    downloadFailed: "La vérification a échoué. Aucun fichier n’a été préparé.",
    saveFile: "Enregistrer le fichier",
  },
  eo: {
    pickFile: "Elekti dosieron (ĝis 16 MiB)",
    clearSelection: "Forigi la elekton",
    upload: "Alŝuti al ĉi tiu dosierujo",
    uploading: "Alŝutado…",
    uploadConfirmed: "Ricevita de la servilo",
    continueHint:
      "Ene de 5 minutoj reelektu la saman dosieron en la sama dosierujo kaj sesio. Daŭrigo ĉesigas la antaŭan alŝuton.",
    continueUpload: "Daŭrigi interrompitan alŝuton",
    uploadNoMatch:
      "Neniu kongrua nefinita alŝuto trovita. Neniu nova alŝuto komencita.",
    cancelUpload: "Nuligi alŝuton",
    uploadStopping: "Kontrolante la nunan blokon antaŭ nuligo…",
    uploadFinishing: "Konservante la dosieron…",
    uploadReleased:
      "Alŝuto nuligita. La servilo forigis la provizorajn datumojn.",
    uploaded: "Dosiero alŝutita.",
    requireMount:
      "Kontroli apartan dosiermuntadon antaŭ ĉiu ordinara alŝuto ĝis fermo de la biblioteko",
    mountObserved:
      "Ĉe la lasta legado ĉi tiu dosierujo kaj la programdatumoj uzis apartajn dosiersistemojn. Tio ne pruvas apartajn fizikajn diskojn.",
    mountRoot:
      "La radiko ne montras apartan muntadon. Malfermu subdosierujon en biblioteko registrita por muntita datumportilo.",
    mountUnknown:
      "Ĉi tiu subdosierujo ne raportis apartan muntadon. Tio ne signifas, ke la dosieroj kaj la programo uzas la saman volumon.",
    mountReadOnly:
      "La agordita muntejo estas nurlega. Neniu dosiero estis sendita. Kontrolu la originan volumon kaj la skribrajton, poste refreŝigu.",
    mountUnavailable:
      "La dosierujo ne estas disponebla. Neniu dosiero estis sendita. Kontrolu la originan konservejon kaj refreŝigu sen nova registrado.",
    mountUnverified:
      "Ne eblis kontroli la celon aŭ muntadon. Neniu dosiero estis sendita. Aktualigu la dosierujon.",
    uploadLocalReadFailed:
      "Ne eblis legi aŭ kontroli la lokan dosieron. Nenio estis alŝutita. Reelektu la dosieron.",
    uploadUnknown:
      "Alŝuto ne konfirmita. Refreŝigu kaj kontrolu la dosierujon antaŭ reprovo.",
    uploadInvalid: "Elektu dosieron kun valida nomo, ĝis 16 MiB.",
    download: "Elŝuti",
    downloading: "Kontrolado de la elŝuto…",
    cancelDownload: "Nuligi elŝuton",
    downloadCancelled: "Elŝuto nuligita. Neniu dosiero estas preta.",
    ready: "Dosiero kontrolita kaj preta por konservi.",
    downloadFailed: "La kontrolo malsukcesis. Neniu dosiero estas preta.",
    saveFile: "Konservi dosieron",
  },
};

export const ownedSingleMoveCopy: Record<
  Locale,
  Record<
    "moveFile" | "fileSubject" | "fileMoving" | "fileMoved" | "fileMoveReceipt",
    string
  >
> = {
  en: {
    moveFile: "Move file",
    fileSubject: "File",
    fileMoving: "Moving file…",
    fileMoved: "File moved.",
    fileMoveReceipt: "Happy acknowledged the original file move.",
  },
  "zh-Hans": {
    moveFile: "移动文件",
    fileSubject: "文件",
    fileMoving: "正在移动文件…",
    fileMoved: "文件已移动。",
    fileMoveReceipt: "已收到原文件移动的成功回执。",
  },
  "zh-Hant": {
    moveFile: "移動檔案",
    fileSubject: "檔案",
    fileMoving: "正在移動檔案…",
    fileMoved: "檔案已移動。",
    fileMoveReceipt: "已收到原檔案移動的成功回執。",
  },
  "lzh-Hant": {
    moveFile: "徙檔",
    fileSubject: "其檔",
    fileMoving: "方徙其檔…",
    fileMoved: "檔已徙。",
    fileMoveReceipt: "已得前徙檔之成報。",
  },
  fr: {
    moveFile: "Déplacer le fichier",
    fileSubject: "Fichier",
    fileMoving: "Déplacement du fichier…",
    fileMoved: "Fichier déplacé.",
    fileMoveReceipt: "Happy a confirmé le déplacement initial du fichier.",
  },
  eo: {
    moveFile: "Movi dosieron",
    fileSubject: "Dosiero",
    fileMoving: "Movado de dosiero…",
    fileMoved: "Dosiero movita.",
    fileMoveReceipt: "Happy konfirmis la originan movon de la dosiero.",
  },
};

export const ownedRenameCopy: Record<
  Locale,
  Record<
    | "renameFile"
    | "renameName"
    | "renameConfirm"
    | "renameInvalid"
    | "renaming"
    | "renamed"
    | "renameObserved"
    | "renameUnknown",
    string
  >
> = {
  en: {
    renameFile: "Rename file",
    renameName: "New file name",
    renameConfirm: "Confirm rename",
    renameInvalid: "Enter a different, valid file name.",
    renaming: "Renaming file…",
    renamed: "File renamed.",
    renameObserved:
      "The original item now has the requested name. No receipt was received. Nothing was resubmitted.",
    renameUnknown:
      "Rename not confirmed. Refresh and check the file before trying again.",
  },
  "zh-Hans": {
    renameFile: "重命名文件",
    renameName: "新文件名",
    renameConfirm: "确认重命名",
    renameInvalid: "请输入与原名不同的有效文件名。",
    renaming: "正在重命名文件…",
    renamed: "文件已重命名。",
    renameObserved:
      "已核对，原条目现在使用新名称。未收到改名回执，也未重新提交。",
    renameUnknown: "无法确认重命名结果。请刷新并检查文件后再试。",
  },
  "zh-Hant": {
    renameFile: "重新命名檔案",
    renameName: "新檔案名稱",
    renameConfirm: "確認重新命名",
    renameInvalid: "請輸入與原名不同的有效檔案名稱。",
    renaming: "正在重新命名檔案…",
    renamed: "檔案已重新命名。",
    renameObserved:
      "已核對，原項目現已使用新名稱。未收到更名回執，也未重新提交。",
    renameUnknown: "無法確認重新命名結果。請先重新整理並檢查檔案。",
  },
  "lzh-Hant": {
    renameFile: "易檔名",
    renameName: "新檔之名",
    renameConfirm: "定其新名",
    renameInvalid: "請題異於舊名且合式之新名。",
    renaming: "方易其名…",
    renamed: "檔名已易。",
    renameObserved: "已核原項，今用新名。未得更名之報，未再呈。",
    renameUnknown: "未能驗其更名。請重覽而核之。",
  },
  fr: {
    renameFile: "Renommer le fichier",
    renameName: "Nouveau nom du fichier",
    renameConfirm: "Confirmer le nouveau nom",
    renameInvalid: "Saisissez un nom valide différent du nom actuel.",
    renaming: "Renommage du fichier…",
    renamed: "Fichier renommé.",
    renameObserved:
      "L’élément d’origine porte le nom demandé. Aucun reçu obtenu, aucun nouvel envoi.",
    renameUnknown:
      "Renommage non confirmé. Actualisez et vérifiez le fichier avant de réessayer.",
  },
  eo: {
    renameFile: "Alinomi dosieron",
    renameName: "Nova dosiernomo",
    renameConfirm: "Konfirmi alinomadon",
    renameInvalid: "Enigu validan nomon malsaman ol la nuna.",
    renaming: "Alinomado de la dosiero…",
    renamed: "Dosiero alinomita.",
    renameObserved:
      "La origina ero nun havas la petitan nomon. Neniu kvitanco ricevita. Nenio resendita.",
    renameUnknown:
      "Alinomado ne konfirmita. Refreŝigu kaj kontrolu la dosieron antaŭ reprovo.",
  },
};

const trashKeys = (
  trashTitle: string,
  trashFile: string,
  restoreFile: string,
  trashed: string,
  restored: string,
  trashNotApplied: string,
  trashUnknown: string,
  foundInFolder: string,
  foundInTrash: string,
  trashMismatch: string,
  trashReadPending: string,
  trashReadMismatch: string,
) => ({
  trashTitle,
  trashFile,
  restoreFile,
  trashed,
  restored,
  trashNotApplied,
  trashUnknown,
  foundInFolder,
  foundInTrash,
  trashMismatch,
  trashReadPending,
  trashReadMismatch,
});
export const ownedTrashCopy: Record<Locale, ReturnType<typeof trashKeys>> = {
  en: trashKeys(
    "Recycle bin",
    "Move to recycle bin",
    "Restore file",
    "File moved to the recycle bin.",
    "File restored.",
    "This change was not applied. Refresh the folder and review it again.",
    "Change could not be confirmed. Refresh the folder to check the result.",
    "The refreshed listing shows the original file in this folder.",
    "The refreshed listing shows the original file in the recycle bin.",
    "Change not confirmed. The current listing differs from the expected record. Nothing was sent again.",
    "Happy confirmed the change. Reopen the library to check the original folder.",
    "Happy confirmed the change, but the current listing differs. Nothing was sent again.",
  ),
  "zh-Hans": trashKeys(
    "回收站",
    "移入回收站",
    "恢复文件",
    "文件已移入回收站。",
    "文件已恢复。",
    "本次更改未执行。请刷新目录后重新核对。",
    "无法确认操作结果。请刷新目录查看。",
    "已核对目录记录：原文件现位于此目录。",
    "已核对目录记录：原文件现位于回收站。",
    "当前目录记录与预期不符，无法确认原操作。未重复提交。",
    "已收到更改成功回执。重新展开文件夹库，核对原目录。",
    "已收到更改成功回执，但当前目录与预期不符。未重复提交。",
  ),
  "zh-Hant": trashKeys(
    "資源回收筒",
    "移至資源回收筒",
    "還原檔案",
    "檔案已移至資源回收筒。",
    "檔案已還原。",
    "這次變更未執行。請重新整理資料夾後再核對。",
    "無法確認操作結果。請重新整理資料夾查看。",
    "已核對目錄記錄：原檔案現位於此資料夾。",
    "已核對目錄記錄：原檔案現位於資源回收筒。",
    "目前目錄記錄與預期不符，無法確認原操作。未重複提交。",
    "已收到變更成功回執。重新展開資料夾庫，核對原目錄。",
    "已收到變更成功回執，但目前目錄與預期不符。未重複提交。",
  ),
  "lzh-Hant": trashKeys(
    "藏廢匣",
    "移入廢匣",
    "復其檔",
    "檔已入匣。",
    "檔已復。",
    "此改未行。請重覽其目而後覆核。",
    "未能驗其果，請重覽而核之。",
    "據新錄，原檔今在此目。",
    "據新錄，原檔今在廢匣。",
    "新錄與所期異，原事未明，未重行。",
    "已得更改成報。重展檔匣，覆核原目。",
    "已得更改成報，今目與所期異，未重行。",
  ),
  fr: trashKeys(
    "Corbeille",
    "Mettre à la corbeille",
    "Restaurer le fichier",
    "Fichier mis à la corbeille.",
    "Fichier restauré.",
    "Cette modification n’a pas été appliquée. Actualisez le dossier et vérifiez à nouveau.",
    "Modification non confirmée. Actualisez le dossier pour vérifier.",
    "La liste actualisée indique que le fichier d’origine est dans ce dossier.",
    "La liste actualisée indique que le fichier d’origine est dans la corbeille.",
    "Modification non confirmée. La liste diffère du résultat attendu. Aucun nouvel envoi.",
    "Modification confirmée. Rouvrez la bibliothèque pour vérifier le dossier d’origine.",
    "Modification confirmée, mais la liste actuelle diffère du résultat attendu. Aucun nouvel envoi.",
  ),
  eo: trashKeys(
    "Rubujo",
    "Movi al rubujo",
    "Restarigi dosieron",
    "Dosiero movita al rubujo.",
    "Dosiero restarigita.",
    "La ŝanĝo ne estis aplikita. Refreŝigu la dosierujon kaj rekontrolu.",
    "Ŝanĝo ne konfirmita. Refreŝigu la dosierujon por kontroli.",
    "La freŝigita listo montras la originalan dosieron en ĉi tiu dosierujo.",
    "La freŝigita listo montras la originalan dosieron en la rubujo.",
    "Ŝanĝo ne konfirmita. La listo ne kongruas kun la atendita rezulto. Neniu nova peto pri ŝanĝo.",
    "Ŝanĝo konfirmita. Remalfermu la bibliotekon por kontroli la originan dosierujon.",
    "Ŝanĝo konfirmita, sed la nuna listo malsamas ol atendite. Neniu nova peto pri ŝanĝo.",
  ),
};

export const ownedDirectoryRenameCopy: Record<
  Locale,
  Record<
    | "renameFolder"
    | "renameFolderName"
    | "folderRenameInvalid"
    | "folderRenaming"
    | "folderRenamed"
    | "folderRenameUnknown",
    string
  >
> = {
  en: {
    renameFolder: "Rename folder",
    renameFolderName: "New folder name",
    folderRenameInvalid: "Enter a different, valid folder name.",
    folderRenaming: "Renaming folder…",
    folderRenamed: "Folder renamed.",
    folderRenameUnknown:
      "Rename not confirmed. Refresh and check the folder before trying again.",
  },
  "zh-Hans": {
    renameFolder: "重命名文件夹",
    renameFolderName: "新文件夹名称",
    folderRenameInvalid: "请输入与原名不同的有效文件夹名称。",
    folderRenaming: "正在重命名文件夹…",
    folderRenamed: "文件夹已重命名。",
    folderRenameUnknown: "无法确认重命名结果。请刷新并检查文件夹后再试。",
  },
  "zh-Hant": {
    renameFolder: "重新命名資料夾",
    renameFolderName: "新資料夾名稱",
    folderRenameInvalid: "請輸入與原名不同的有效資料夾名稱。",
    folderRenaming: "正在重新命名資料夾…",
    folderRenamed: "資料夾已重新命名。",
    folderRenameUnknown: "無法確認重新命名結果。請先重新整理並檢查資料夾。",
  },
  "lzh-Hant": {
    renameFolder: "易目錄之名",
    renameFolderName: "目錄新名",
    folderRenameInvalid: "請題異於舊名且合式之目錄名。",
    folderRenaming: "方易目錄之名…",
    folderRenamed: "目錄之名已易。",
    folderRenameUnknown: "未能驗目錄更名。請重覽而核之。",
  },
  fr: {
    renameFolder: "Renommer le dossier",
    renameFolderName: "Nouveau nom du dossier",
    folderRenameInvalid:
      "Saisissez un nom de dossier valide, différent du nom actuel.",
    folderRenaming: "Renommage du dossier…",
    folderRenamed: "Dossier renommé.",
    folderRenameUnknown:
      "Renommage non confirmé. Actualisez et vérifiez le dossier avant de réessayer.",
  },
  eo: {
    renameFolder: "Alinomi dosierujon",
    renameFolderName: "Nova dosieruja nomo",
    folderRenameInvalid: "Enigu validan dosierujan nomon malsaman ol la nuna.",
    folderRenaming: "Alinomado de la dosierujo…",
    folderRenamed: "Dosierujo alinomita.",
    folderRenameUnknown:
      "Alinomado ne konfirmita. Refreŝigu kaj kontrolu la dosierujon antaŭ reprovo.",
  },
};

export const ownedSavedCopy: Record<
  Locale,
  { help: string; mismatch: string }
> = {
  en: {
    help: "Choose your saved copy to check its size and SHA-256 against this download. The check stays on this device and does not reread the server.",
    mismatch: "The selected copy differs from this download.",
  },
  "zh-Hans": {
    help: "选择已保存的副本，核对大小和 SHA-256 是否与本次下载一致。只在本机核对，不上传副本，也不重新读取服务器文件。",
    mismatch: "所选副本与本次下载不一致。",
  },
  "zh-Hant": {
    help: "選取已儲存的副本，比對大小與 SHA-256 是否與這次下載一致。只在本機比對，不上傳副本，也不重新讀取伺服器檔案。",
    mismatch: "所選副本與這次下載不一致。",
  },
  "lzh-Hant": {
    help: "請擇已存副本，與此次所取之檔比其大小及 SHA-256。惟於本機核之，既不上傳，亦不重讀遠檔。",
    mismatch: "所擇副本與此次所取之檔不合。",
  },
  fr: {
    help: "Choisissez la copie enregistrée pour comparer sa taille et son SHA-256 à ce téléchargement. Tout reste sur cet appareil, sans nouvel accès au serveur.",
    mismatch: "La copie choisie diffère de ce téléchargement.",
  },
  eo: {
    help: "Elektu la konservitan kopion por kompari ĝian grandon kaj SHA-256 kun ĉi tiu elŝuto. La kontrolo okazas nur sur ĉi tiu aparato, sen relego de la servilo.",
    mismatch: "La elektita kopio diferencas de ĉi tiu elŝuto.",
  },
};
