import type { Locale } from "./preferences.ts";
export const davSyncCopy: Record<
  Locale,
  Record<
    | "inspect"
    | "inspectFailed"
    | "bytesDifferent"
    | "originalBytes"
    | "bytesMatch"
    | "unresolved"
    | "title"
    | "hint"
    | "both"
    | "bothHint"
    | "recursive"
    | "recursiveHint"
    | "recursiveBothHint"
    | "directories"
    | "treeApply"
    | "treeStopped"
    | "intoSource"
    | "intoTarget"
    | "reload"
    | "choose"
    | "previous"
    | "two"
    | "from"
    | "sourceFolder"
    | "to"
    | "targetFolder"
    | "preview"
    | "missing"
    | "occupied"
    | "subdirectories"
    | "nothing"
    | "apply"
    | "cancel"
    | "busy"
    | "completed"
    | "stopped"
    | "unconfirmed"
    | "disabled"
    | "changed"
    | "denied",
    string
  >
> = {
  "zh-Hans": {
    inspect: "只读核对上次复制（10 分钟内）",
    inspectFailed: "无法核对原范围，结果仍未确认。",
    originalBytes: "原复制内容",
    bytesMatch: "现有副本与原复制内容一致，不代表本次写入成功",
    bytesDifferent: "现有副本与原复制的内容不同",
    unresolved: "未核实",
    recursiveBothHint:
      "两边按原路径补齐子目录、空目录和缺失文件。保留两边同名文件，不覆盖、不删除。",
    recursive: "包含子目录",
    recursiveHint: "按原路径补齐缺失文件和空目录。只写目标，不覆盖、不删除。",
    directories: "待创建目录",
    treeApply: "确认补齐目录和文件",
    treeStopped: "操作已停止。仅列出已确认的目录和文件。",
    intoSource: "写回来源目录",
    intoTarget: "写入目标目录",
    both: "双向补齐",
    bothHint:
      "两边只补缺失文件，保留双方的同名文件，不删除、不覆盖，也不进入子目录。",
    title: "在 WebDAV 来源之间复制缺失文件",
    hint: "仅复制本层缺失文件，不会修改来源、覆盖目标或遍历子目录。先预览，再确认。",
    reload: "重新读取来源并重置选择",
    choose: "请选择来源",
    previous: "上次复制结果",
    two: "选择两个不同的已登记来源。",
    from: "来源",
    sourceFolder: "源目录（留空为根目录）",
    to: "目标",
    targetFolder: "目标目录（须已存在）",
    preview: "预览复制",
    missing: "待复制",
    occupied: "已有同名项，保留",
    subdirectories: "不进入的子目录",
    nothing: "没有缺失文件，不需要写入。",
    apply: "确认复制缺失文件",
    cancel: "取消",
    busy: "正在处理，请勿重复提交。",
    completed: "已验证复制完成。",
    stopped: "复制已停止。下方只列出已核验的文件。",
    unconfirmed: "结果未完全确认。请核对目标，不要直接重试。",
    disabled: "未启用跨来源复制。",
    changed: "来源或目标目录已变化，请重新预览。",
    denied: "无法核对目录或凭据。没有有效的预览。",
  },
  "zh-Hant": {
    inspect: "唯讀核對上次複製（10 分鐘內）",
    inspectFailed: "無法核對原範圍，結果仍未確認。",
    originalBytes: "原複製內容",
    bytesMatch: "現有副本與原複製內容一致，不代表此次寫入成功",
    bytesDifferent: "現有副本與原複製內容不同",
    unresolved: "未核實",
    recursiveBothHint:
      "兩邊按原路徑補齊子資料夾、空資料夾及缺少的檔案。保留同名檔案，不覆蓋、不刪除。",
    recursive: "包含子資料夾",
    recursiveHint:
      "按原路徑補齊缺少的檔案和空資料夾。只寫入目標，不覆蓋、不刪除。",
    directories: "待建立的資料夾",
    treeApply: "確認補齊資料夾和檔案",
    treeStopped: "操作已停止。僅列出已確認的資料夾和檔案。",
    intoSource: "寫回來源資料夾",
    intoTarget: "寫入目標資料夾",
    both: "雙向補齊",
    bothHint:
      "僅補兩側缺少的檔案；保留既有同名項目，不刪除、不覆蓋，也不進入子資料夾。",
    title: "在 WebDAV 來源之間複製缺少的檔案",
    hint: "只複製這一層的缺少檔案，不修改來源、不覆蓋目標，也不進入子資料夾。",
    reload: "重新讀取來源並重設選擇",
    choose: "請選擇來源",
    previous: "上次複製結果",
    two: "請選擇兩個不同的已登記來源。",
    from: "來源",
    sourceFolder: "來源資料夾（留空為根目錄）",
    to: "目標",
    targetFolder: "目標資料夾（須已存在）",
    preview: "預覽複製",
    missing: "待複製",
    occupied: "保留既有同名項目",
    subdirectories: "略過的子資料夾",
    nothing: "沒有缺少的檔案，無須寫入。",
    apply: "確認複製缺少的檔案",
    cancel: "取消",
    busy: "處理中，請勿重複提交。",
    completed: "已驗證複製完成。",
    stopped: "複製已停止。下方只列出驗證過的檔案。",
    unconfirmed: "無法完整確認結果。請核對目標，再決定是否重試。",
    disabled: "未啟用跨來源複製。",
    changed: "來源或目標資料夾已變更，請重新預覽。",
    denied: "無法核對資料夾或憑證，未產生有效預覽。",
  },
  "lzh-Hant": {
    inspect: "覆勘前次所複（十分鐘內，惟讀）",
    inspectFailed: "舊域未可勘，成否未詳。",
    originalBytes: "所複之文",
    bytesMatch: "副本與所複者同，未可斷此次已寫",
    bytesDifferent: "副本與所複者異",
    unresolved: "未核",
    recursiveBothHint:
      "循原徑交補二源之下目、空目與所缺之檔。同名者並存，不覆不刪。",
    recursive: "兼及下目",
    recursiveHint: "循原徑補檔及空目，惟入所擇之目，不覆不刪。",
    directories: "待立之目",
    treeApply: "允補諸目與檔",
    treeStopped: "其行已止，下列惟已驗之目與檔。",
    intoSource: "入所取之目",
    intoTarget: "入所入之目",
    both: "兩向校補",
    bothHint: "惟補二目所缺，同名者並存，不刪、不覆、不入下目。",
    title: "校補 WebDAV 二源之檔",
    hint: "惟補此目所缺，不易其源，不覆成檔，不入下目。先覽而後行。",
    reload: "重覽諸源，清前選",
    choose: "請擇源",
    previous: "前次抄錄之果",
    two: "須擇已錄之異源二所。",
    from: "所取之源",
    sourceFolder: "所取之目（虛之則根目）",
    to: "所入之源",
    targetFolder: "所入之成目",
    preview: "預覽所補",
    missing: "待補",
    occupied: "已有同名，存之",
    subdirectories: "所略下目",
    nothing: "無所缺，毋庸更易。",
    apply: "允其補檔",
    cancel: "止",
    busy: "事方行，勿重發。",
    completed: "已補而驗之。",
    stopped: "其行已止，下列惟已驗者。",
    unconfirmed: "其果未盡可驗，請先核所入之目。",
    disabled: "尚未啟跨源之補。",
    changed: "二目或有更易，請復覽。",
    denied: "目或憑驗未可核，覽未成。",
  },
  en: {
    inspect: "Recheck last copy without writing (within 10 minutes)",
    inspectFailed:
      "Could not recheck the original scope. The result is still uncertain.",
    originalBytes: "Original copy",
    bytesMatch: "Matches the original copy bytes, not proof of this write",
    bytesDifferent: "Different content",
    unresolved: "Not verified",
    recursiveBothHint:
      "Fill missing nested files and empty folders on both sides. Existing same-name files are kept and nothing is overwritten or deleted.",
    recursive: "Include subfolders",
    recursiveHint:
      "Add missing files and empty folders at their original paths. Only the destination is changed; nothing is overwritten or deleted.",
    directories: "Folders to create",
    treeApply: "Confirm folders and files",
    treeStopped: "Copy stopped. Only verified folders and files are listed.",
    intoSource: "Write to source folder",
    intoTarget: "Write to destination folder",
    both: "Fill missing files both ways",
    bothHint:
      "Add missing files on both sides. Keep same-name items and skip subfolders. Nothing is deleted or overwritten.",
    title: "Copy missing files between WebDAV sources",
    hint: "Only direct missing files are copied. The source and existing destination items stay unchanged. Subfolders are excluded.",
    reload: "Reload sources and reset selections",
    choose: "Choose a source",
    previous: "Last copy result",
    two: "Choose two different registered sources.",
    from: "Source",
    sourceFolder: "Source folder (blank for root)",
    to: "Destination",
    targetFolder: "Destination folder (must exist)",
    preview: "Preview copy",
    missing: "To copy",
    occupied: "Existing names kept",
    subdirectories: "Subfolders skipped",
    nothing: "No missing files to copy.",
    apply: "Confirm copy of missing files",
    cancel: "Cancel",
    busy: "Working. Do not submit again.",
    completed: "Copy verified.",
    stopped: "Copy stopped. Only verified files are listed below.",
    unconfirmed:
      "Could not confirm the full result. Check the destination before retrying.",
    disabled: "Copy between sources is not enabled.",
    changed: "A directory or source changed. Run a new preview.",
    denied:
      "Could not verify the directories or credentials. No usable preview.",
  },
  fr: {
    inspect: "Revérifier la dernière copie en lecture seule (sous 10 min)",
    inspectFailed:
      "Vérification initiale impossible. Le résultat reste incertain.",
    originalBytes: "Copie initiale",
    bytesMatch: "Contenu identique, sans preuve de cette écriture",
    bytesDifferent: "Contenu différent",
    unresolved: "Non vérifié",
    recursiveBothHint:
      "Complète les fichiers et dossiers vides des deux côtés. Les fichiers de même nom sont conservés, sans remplacement ni suppression.",
    recursive: "Inclure les sous-dossiers",
    recursiveHint:
      "Ajoute les fichiers manquants et les dossiers vides aux chemins d’origine. Rien n’est remplacé ni supprimé.",
    directories: "Dossiers à créer",
    treeApply: "Confirmer les dossiers et fichiers",
    treeStopped:
      "Copie arrêtée. Seuls les dossiers et fichiers vérifiés sont listés.",
    intoSource: "Vers le dossier source",
    intoTarget: "Vers le dossier de destination",
    both: "Compléter les deux dossiers",
    bothHint:
      "Copie seulement les fichiers manquants des deux côtés. Aucun remplacement ni suppression ; les sous-dossiers sont ignorés.",
    title: "Copier les fichiers manquants entre sources WebDAV",
    hint: "Seuls les fichiers manquants de ce dossier sont copiés, sans modifier la source ni remplacer les éléments existants. Les sous-dossiers sont exclus.",
    reload: "Recharger les sources et réinitialiser la sélection",
    choose: "Choisir une source",
    previous: "Résultat de la dernière copie",
    two: "Choisissez deux sources enregistrées différentes.",
    from: "Source",
    sourceFolder: "Dossier source (vide pour la racine)",
    to: "Destination",
    targetFolder: "Dossier de destination (doit exister)",
    preview: "Prévisualiser la copie",
    missing: "À copier",
    occupied: "Noms existants conservés",
    subdirectories: "Sous-dossiers ignorés",
    nothing: "Aucun fichier manquant à copier.",
    apply: "Confirmer la copie des fichiers manquants",
    cancel: "Annuler",
    busy: "Opération en cours. Ne l’envoyez pas de nouveau.",
    completed: "Copie vérifiée.",
    stopped: "Copie arrêtée. Seuls les fichiers vérifiés sont listés.",
    unconfirmed:
      "Résultat incomplet. Vérifiez la destination avant de réessayer.",
    disabled: "La copie entre sources est désactivée.",
    changed: "Une source ou un dossier a changé. Relancez l’aperçu.",
    denied: "Dossiers ou identifiants non vérifiés. Aucun aperçu utilisable.",
  },
  eo: {
    inspect: "Rekontroli la lastan kopion sen skribo (ene de 10 minutoj)",
    inspectFailed:
      "Ne eblas rekontroli la originan amplekson. La rezulto restas necerta.",
    originalBytes: "Origina kopio",
    bytesMatch: "Sama enhavo, ne pruvo de ĉi tiu skribo",
    bytesDifferent: "Malsama enhavo",
    unresolved: "Nekontrolita",
    recursiveBothHint:
      "Kompletigas mankantajn dosierojn kaj malplenajn subdosierujojn ambaŭflanke. Samnomaj dosieroj restas; nenio estas anstataŭigita aŭ forigita.",
    recursive: "Inkluzivi subdosierujojn",
    recursiveHint:
      "Aldonu mankantajn dosierojn kaj malplenajn dosierujojn ĉe la originaj vojoj. Nenio estas anstataŭigita aŭ forigita.",
    directories: "Kreotaj dosierujoj",
    treeApply: "Konfirmi dosierujojn kaj dosierojn",
    treeStopped:
      "Kopiado haltis. Listiĝas nur kontrolitaj dosierujoj kaj dosieroj.",
    intoSource: "Al la fonta dosierujo",
    intoTarget: "Al la cela dosierujo",
    both: "Dudirekte kompletigi",
    bothHint:
      "Kopiu nur mankantajn dosierojn ambaŭflanke. Nenio estas forigita aŭ anstataŭigita; subdosierujoj estas preterlasitaj.",
    title: "Kopii mankantajn dosierojn inter WebDAV-fontoj",
    hint: "Nur rektaj mankantaj dosieroj estas kopiitaj. La fonto kaj ekzistantaj celeroj restas senŝanĝaj. Subdosierujoj ne estas inkluzivitaj.",
    reload: "Relegi fontojn kaj nuligi elektojn",
    choose: "Elektu fonton",
    previous: "Rezulto de la lasta kopio",
    two: "Elektu du malsamajn registritajn fontojn.",
    from: "Fonto",
    sourceFolder: "Fonta dosierujo (malplena por radiko)",
    to: "Celo",
    targetFolder: "Cela dosierujo (devas ekzisti)",
    preview: "Antaŭrigardi kopiadon",
    missing: "Kopiotaj",
    occupied: "Konservitaj ekzistantaj nomoj",
    subdirectories: "Preterlasitaj subdosierujoj",
    nothing: "Neniuj mankantaj dosieroj por kopii.",
    apply: "Konfirmi kopiadon de mankantaj dosieroj",
    cancel: "Nuligi",
    busy: "Prilaborado. Ne resendu.",
    completed: "Kopio kontrolita.",
    stopped: "Kopiado haltis. Listiĝas nur kontrolitaj dosieroj.",
    unconfirmed:
      "La tuta rezulto ne estas konfirmita. Kontrolu la celon antaŭ reprovo.",
    disabled: "Kopiado inter fontoj ne estas ebligita.",
    changed: "Dosierujo aŭ fonto ŝanĝiĝis. Denove antaŭrigardu.",
    denied:
      "Ne eblis kontroli dosierujojn aŭ ensalutilojn. Neniu uzebla antaŭrigardo.",
  },
};

export const davConflictCopy: Record<
  Locale,
  Record<
    | "mode"
    | "hint"
    | "name"
    | "intoTarget"
    | "intoSource"
    | "preview"
    | "apply"
    | "nothing"
    | "denied",
    string
  >
> = {
  "zh-Hans": {
    mode: "保全一对同名文件",
    hint: "选择两个已有目录中的一个同名文件。核对双方版本后，用两个新名字互存副本。不改原件，也不同步其他文件。",
    name: "同名原件的文件名",
    intoTarget: "来源版本在目标目录的副本名",
    intoSource: "目标版本在来源目录的副本名",
    preview: "核对两个版本和副本名",
    apply: "确认保全两个版本",
    nothing: "双方副本的内容均已核对，无需写入。",
    denied:
      "无法保全：请确认双方均有此文件、版本不同、凭据有效，且副本名没有被其他内容占用。",
  },
  "zh-Hant": {
    mode: "保全一對同名檔案",
    hint: "選擇兩個既有資料夾中的一個同名檔案。核對雙方版本後，用兩個新名稱互存副本。不改原檔，也不同步其他檔案。",
    name: "同名原檔的名稱",
    intoTarget: "來源版本在目標資料夾的副本名稱",
    intoSource: "目標版本在來源資料夾的副本名稱",
    preview: "核對兩個版本及副本名稱",
    apply: "確認保全兩個版本",
    nothing: "已核對兩側副本內容，無須寫入。",
    denied:
      "無法保全：請確認兩側皆有此檔案、版本不同、憑證有效，且副本名稱未被其他內容占用。",
  },
  "lzh-Hant": {
    mode: "全存二本同名之檔",
    hint: "擇兩既有目錄之同名檔。驗其異本，各別署新名互存其副。原本不易，餘檔不動。",
    name: "兩原本之同名",
    intoTarget: "源本寄於彼處之副名",
    intoSource: "彼本寄於源處之副名",
    preview: "驗兩本及其副名",
    apply: "允存兩本",
    nothing: "兩副本皆驗明，毋庸書入。",
    denied:
      "未能保全。請驗兩處皆有其檔、兩本相異、憑據有效、副名未為異物所據。",
  },
  en: {
    mode: "Preserve both versions of one same-name file",
    hint: "Choose a same-name file in two existing folders. Review both versions, then store a renamed copy on each opposite side. No originals or unrelated files are changed.",
    name: "Original filename on both sides",
    intoTarget: "Copy of the source version in the target folder",
    intoSource: "Copy of the target version in the source folder",
    preview: "Review versions and copy names",
    apply: "Confirm preservation of both versions",
    nothing: "Both copies were verified. Nothing needs to be written.",
    denied:
      "Unable to preserve both versions. Check that both files exist, their contents differ, your credentials work, and no different content is using either copy name.",
  },
  fr: {
    mode: "Conserver les deux versions d’un fichier de même nom",
    hint: "Choisissez un fichier de même nom dans deux dossiers existants. Vérifiez les versions, puis copiez chacune dans l’autre dossier sous un nouveau nom. Aucun original ni autre fichier n’est modifié.",
    name: "Nom du fichier original des deux côtés",
    intoTarget: "Nom de la copie de la version source dans le dossier cible",
    intoSource: "Nom de la copie de la version cible dans le dossier source",
    preview: "Vérifier les versions et les noms des copies",
    apply: "Confirmer la conservation des deux versions",
    nothing: "Les deux copies ont été vérifiées. Aucune écriture nécessaire.",
    denied:
      "Impossible de conserver les deux versions. Vérifiez l’existence des deux fichiers, la différence de contenu, les identifiants et la disponibilité des noms pour ces copies.",
  },
  eo: {
    mode: "Konservi ambaŭ versiojn de samnoma dosiero",
    hint: "Elektu samnoman dosieron en du ekzistantaj dosierujoj. Kontrolu ambaŭ versiojn kaj kopiu ĉiun kun nova nomo al la alia dosierujo. La originaloj kaj aliaj dosieroj restas senŝanĝaj.",
    name: "Originala dosiernomo ĉe ambaŭ flankoj",
    intoTarget: "Nomo de la kopio de la fonta versio en la cela dosierujo",
    intoSource: "Nomo de la kopio de la cela versio en la fonta dosierujo",
    preview: "Kontroli versiojn kaj kopinomojn",
    apply: "Konfirmi konservadon de ambaŭ versioj",
    nothing: "Ambaŭ kopioj estas kontrolitaj. Ne necesas skribi.",
    denied:
      "Ne eblas konservi ambaŭ versiojn. Kontrolu la ekziston de la dosieroj, malsaman enhavon, viajn ensalutilojn kaj la disponeblecon de la kopinomoj por ĉi tiuj kopioj.",
  },
};

export const davBatchCopy: Record<
  Locale,
  Record<
    | "row"
    | "hint"
    | "add"
    | "remove"
    | "preview"
    | "apply"
    | "nothing"
    | "denied",
    string
  >
> = {
  "zh-Hans": {
    row: "同名文件",
    hint: "在这两个目录间一次保全最多四个同名冲突。每个原件保留不变，副本只写入尚未被占用的名称。",
    add: "再添加一个同名文件",
    remove: "移除此项",
    preview: "核对整批版本与副本名",
    apply: "确认保全整批版本",
    nothing: "整批副本均已核验，无需再次写入。",
    denied:
      "无法核对整批。请检查每项原件、凭据与副本名；每个原件最多 8 MiB，两边合计最多 32 MiB。",
  },
  "zh-Hant": {
    row: "同名檔案",
    hint: "在兩個資料夾間一次保全最多四個同名衝突。保留所有原檔，只寫入尚未被占用的副本名稱。",
    add: "再加入一個同名檔案",
    remove: "移除此項",
    preview: "核對整批版本與副本名稱",
    apply: "確認保全整批版本",
    nothing: "整批副本均已核對，無須再次寫入。",
    denied:
      "無法核對整批。請檢查各項原檔、憑證及副本名稱；每個原檔最多 8 MiB，兩側合計最多 32 MiB。",
  },
  "lzh-Hant": {
    row: "同名之檔",
    hint: "兩目錄間，至多全存四組同名異本。原本不易，唯於空名寫副。",
    add: "更添一同名檔",
    remove: "去此項",
    preview: "總驗異本與諸副名",
    apply: "允全存諸本",
    nothing: "諸副本皆驗明，毋庸再錄。",
    denied:
      "未能總驗。請察諸原本、憑據與副名；每本不逾 8 MiB，兩處共不逾 32 MiB。",
  },
  en: {
    row: "Same-name file",
    hint: "Preserve up to four conflicts between these two folders in one batch. Originals stay untouched; copies are written only to unused names.",
    add: "Add another same-name file",
    remove: "Remove this file",
    preview: "Review all versions and copy names",
    apply: "Confirm preservation of all versions",
    nothing: "All copies were verified. Nothing needs to be written.",
    denied:
      "Unable to verify the batch. Check the originals, credentials, and copy names. Each original can be up to 8 MiB, with up to 32 MiB across both folders.",
  },
  fr: {
    row: "Fichier de même nom",
    hint: "Conservez jusqu’à quatre conflits entre ces dossiers en une fois. Les originaux restent intacts ; seules les copies portant des noms libres sont écrites.",
    add: "Ajouter un fichier de même nom",
    remove: "Retirer ce fichier",
    preview: "Vérifier toutes les versions et tous les noms",
    apply: "Confirmer la conservation de toutes les versions",
    nothing: "Toutes les copies ont été vérifiées. Aucune écriture nécessaire.",
    denied:
      "Lot non vérifié. Vérifiez les originaux, les identifiants et les noms des copies. Limite : 8 Mio par original, 32 Mio au total.",
  },
  eo: {
    row: "Samnoma dosiero",
    hint: "Konservu ĝis kvar konfliktojn inter ĉi tiuj dosierujoj kune. Originaloj restas senŝanĝaj; kopioj ricevas nur liberajn nomojn.",
    add: "Aldoni plian samnoman dosieron",
    remove: "Forigi ĉi tiun eron",
    preview: "Kontroli ĉiujn versiojn kaj kopinomojn",
    apply: "Konfirmi konservadon de ĉiuj versioj",
    nothing: "Ĉiuj kopioj estis kontrolitaj. Neniu skribo necesas.",
    denied:
      "La aro ne estas kontrolebla. Kontrolu originalojn, akreditaĵojn kaj kopinomojn. Maksimume 8 MiB por originalo kaj 32 MiB entute.",
  },
};
