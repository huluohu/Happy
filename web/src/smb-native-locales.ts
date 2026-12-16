import type { Locale } from "./preferences.ts";
type Copy = readonly [
  title: string,
  read: string,
  listening: string,
  stopped: string,
  disabled: string,
  scope: string,
  unavailable: string,
  requires: string,
  privateScope: string,
  workspaceScope: string,
  privateWorkspaceScope: string,
];
export const smbNativeCopy: Record<Locale, Copy> = {
  "zh-Hans": [
    "本机 SMB 共享",
    "查看监听状态",
    "正在监听",
    "监听已停止，当前不接受连接。下方共享和读写权限仅为配置记录。",
    "本机共享未开启。",
    "只读、强制 SMB 签名、不允许访客。仅本机可连接。",
    "无法读取本机共享状态。",
    "此模式仅在原生 Linux HTTPS 部署上配置。",
    "只读、强制签名和加密，不允许访客。仅允许配置中指定的一台内网客户端。",
    "独立持久工作区：指定账号可写，其他获准账号只读。仅本机可连接，强制 SMB 签名。",
    "独立目录共享：仅指定内网客户端可连接，强制签名和加密。写入账号可改文件，只读账号不能修改。",
  ],
  "zh-Hant": [
    "本機 SMB 共用",
    "查看接聽狀態",
    "正在接聽",
    "接聽已停止，目前不接受連線。下方共用和讀寫權限僅為設定記錄。",
    "本機共用未啟用。",
    "唯讀、強制 SMB 簽署、不允許訪客。僅本機可連線。",
    "無法讀取本機共用狀態。",
    "此模式僅在原生 Linux HTTPS 部署上設定。",
    "唯讀、強制簽署及加密，禁止訪客。只允許設定中指定的一台區網用戶端。",
    "獨立持久工作區：指定帳號可寫，其餘獲准帳號唯讀。僅本機可連線，強制 SMB 簽署。",
    "獨立目錄共用：僅指定區網用戶端可連線，強制簽署及加密。寫入帳號可改檔案，唯讀帳號不可修改。",
  ],
  "lzh-Hant": [
    "本機 SMB 共用",
    "察其聽候",
    "正聽候",
    "聽候已止，今不納連。下列共享與讀寫之權，僅記其所置。",
    "本機共用未啟。",
    "惟可讀，須簽，不許賓客，惟本機可通。",
    "未能察本機共用之狀。",
    "惟原生 Linux HTTPS 可置此式。",
    "惟可讀，須簽且加密，禁賓客；僅所指定之一內網客機可通。",
    "另置久存之區：惟指定之帳號可書，其餘獲准者惟讀。僅本機可通，須簽。",
    "另置目錄：惟指定之內網客機可通，須簽且加密。准書者可更易其檔，唯讀者不可。",
  ],
  en: [
    "Local SMB share",
    "Check listener status",
    "Listening",
    "Listener stopped: not accepting connections. The listed shares and permissions are configuration only.",
    "The local share is not enabled.",
    "Read only, SMB signing required, no guests. Available on this computer only.",
    "Could not read local share status.",
    "This mode is configured only on native Linux HTTPS installations.",
    "Read only, signing and encryption required, no guests. Only one configured private-network client may connect.",
    "Separate persistent workspace: designated writer accounts can write; other approved accounts can only read. Local access with mandatory SMB signing.",
    "Separate directory share: only the configured private-network client may connect, with mandatory signing and encryption. Writer accounts can change files; approved readers cannot.",
  ],
  fr: [
    "Partage SMB local",
    "Vérifier l’écoute",
    "En écoute",
    "Écoute arrêtée : aucune connexion n’est acceptée. Les partages et droits affichés relèvent uniquement de la configuration.",
    "Le partage local n’est pas activé.",
    "Lecture seule, signature SMB obligatoire, aucun invité. Accessible uniquement sur cet ordinateur.",
    "Impossible de lire l’état du partage local.",
    "Ce mode se configure uniquement sur une installation Linux native avec HTTPS.",
    "Lecture seule, signature et chiffrement obligatoires, aucun invité. Un seul client du réseau privé est autorisé.",
    "Espace de travail persistant distinct : seuls les comptes désignés peuvent écrire. Les autres comptes autorisés sont en lecture seule. Accès local et signature SMB obligatoire.",
    "Partage de dossier distinct : seul le client du réseau privé désigné peut se connecter, avec signature et chiffrement obligatoires. Les comptes d’écriture peuvent modifier les fichiers, les lecteurs non.",
  ],
  eo: [
    "Loka SMB-kunhavigo",
    "Kontroli la aŭskultadon",
    "Aŭskultas",
    "Aŭskultado ĉesis: konektoj ne estas akceptataj. La montritaj kunhavigoj kaj permesoj estas nur agordoj.",
    "La loka kunhavigo ne estas ŝaltita.",
    "Nurlege, deviga SMB-subskribo, neniu gasto. Alirebla nur en ĉi tiu komputilo.",
    "Ne eblis legi la staton de la loka kunhavigo.",
    "Ĉi tiun reĝimon oni agordas nur en denaska Linukso kun HTTPS.",
    "Nurlege, devigaj subskribo kaj ĉifrado, neniu gasto. Nur unu agordita privat-reta kliento rajtas konektiĝi.",
    "Aparta persista laborejo: nur la asignitaj skribantaj kontoj povas skribi; la aliaj aprobitaj kontoj povas nur legi. Nur loka aliro kun deviga SMB-subskribo.",
    "Aparta dosieruja kunhavigo: nur la agordita privat-reta kliento povas konektiĝi, kun devigaj subskribo kaj ĉifrado. Skribantoj povas ŝanĝi dosierojn; legantoj ne povas.",
  ],
};

export const smbLocalEncryptedScope: Record<Locale, string> = {
  "zh-Hans": "只读、强制签名和加密，不允许访客。仅本机可连接。",
  "zh-Hant": "唯讀、強制簽署及加密，禁止訪客。僅本機可連線。",
  "lzh-Hant": "惟可讀，須簽且加密，不許賓客，惟本機可通。",
  en: "Read only, signing and encryption required, no guests. Available on this computer only.",
  fr: "Lecture seule, signature et chiffrement obligatoires, aucun invité. Accessible uniquement sur cet ordinateur.",
  eo: "Nurlege, devigaj subskribo kaj ĉifrado, neniu gasto. Alirebla nur en ĉi tiu komputilo.",
};

type RecoveryCopy = {
  impact: string;
  title: string;
  consequence: string;
  sharedConnection: string;
  revise: string;
  checkBefore: string;
  checkAfter: string;
  restart: string;
  recheck: string;
  expired: string;
  lastObservation: string;
};
export const smbNativeRecovery: Record<Locale, RecoveryCopy> = {
  "zh-Hans": {
    title: "安全恢复 SMB",
    impact:
      "凭据变更或无法读取，SMB 已停止。此监听器上配置的 {count} 个账号均暂时无法连接。",
    sharedConnection:
      "此监听器未提供按账号强制断开。暂停数据访问不会拆分共享连接，也不表示任何账号已断开。",
    consequence:
      "若宿主机上正在使用的凭据发生变化或无法读取，整个 SMB 监听器会停止，所有共享都会断开。放回原凭据也不会自动恢复。",
    revise:
      "若因撤销账号而停服，请在宿主机的私有启动配置中删掉该账号的凭据引用，不要恢复已撤销的凭据。如果该账号还在 suspendedAccounts，只从名单中删掉它，保留其他账号的停用状态。若名单为空，删除该字段并将 version 改为 1。",
    checkBefore: "在宿主机运行 ",
    checkAfter:
      " 检查修订后的配置；此步骤不启动服务。如果启动参数固定了原配置的 SHA-256，审核后为新配置另存摘要，不沿用旧值。",
    restart:
      "检查通过后，才在宿主机重启 Happy，再回到此页核对 SMB 是否恢复监听。",
    recheck: "重新检查监听状态",
    expired: "先前的监听状态已过期，请重新检查。",
    lastObservation: "上次手动检查：{time}。仅为当时状态，并非实时监控。",
  },
  "zh-Hant": {
    title: "安全恢復 SMB",
    impact:
      "憑證變更或無法讀取，SMB 已停止。此接聽器上設定的 {count} 個帳號均暫時無法連線。",
    sharedConnection:
      "此接聽端未提供按帳號強制中斷。暫停資料存取不會拆分共用連線，也不表示任何帳號已中斷。",
    consequence:
      "若主機使用中的憑證變更或無法讀取，整個 SMB 接聽器會停止，所有共用都會中斷。放回原憑證也不會自動恢復。",
    revise:
      "若因撤銷帳號而停用，請從主機的私有啟動設定移除該帳號的憑證參照，不要恢復已撤銷的憑證。若該帳號仍在 suspendedAccounts，只從清單移除它，保留其他帳號的停用狀態。若清單已空，刪除此欄位並將 version 改為 1。",
    checkBefore: "在主機執行 ",
    checkAfter:
      " 檢查修訂後的設定；這個步驟不會啟動服務。若啟動參數已固定原設定的 SHA-256，審核後為新設定另存摘要，不沿用舊值。",
    restart:
      "檢查通過後，才在主機重啟 Happy，再回到此頁確認 SMB 是否恢復接聽。",
    recheck: "重新檢查接聽狀態",
    expired: "先前的接聽狀態已過期，請重新檢查。",
    lastObservation: "上次手動檢查：{time}。此為當時狀態，並非即時監控。",
  },
  "lzh-Hant": {
    title: "安復 SMB",
    impact: "憑據有異或不可讀，SMB 遂止。此聽候所置之 {count} 號，皆暫不得連。",
    sharedConnection:
      "此處不可按戶強斷。暫停存取不析共用之連，亦非謂已有戶斷。",
    consequence:
      "主機所用憑據有異或不可讀，則 SMB 之聽候止，諸共用皆斷。還其舊憑，亦不自復。",
    revise:
      "若因撤號而止，當於主機私置之啟動設定去其憑據之引，勿還已撤之憑。若其戶仍見於 suspendedAccounts，惟削其戶，餘戶之停用如故。若冊空，去此欄，改 version 為 1。",
    checkBefore: "於主機行 ",
    checkAfter:
      " 以驗新置，此舉不啟其役。若啟時已定舊檔 SHA-256，核新檔而另錄其摘要，勿循舊值。",
    restart: "驗既可，乃於主機重啟 Happy，復來察 SMB 聽候。",
    recheck: "復察聽候",
    expired: "前所察之狀已逾期，請復察。",
    lastObservation: "上回手察於 {time}，所示乃當時之狀，非即時偵候。",
  },
  en: {
    title: "Recover SMB safely",
    impact:
      "SMB stopped because a credential changed or became unreadable. The {count} configured accounts on this listener cannot connect.",
    sharedConnection:
      "Forced disconnect by account is unavailable here. Pausing data access does not split a shared connection or mean that any account disconnected.",
    consequence:
      "Changing a credential in use or making it unreadable on the host disconnects every share on this listener. Restoring the credential does not restart SMB.",
    revise:
      "If this shutdown followed a revocation, remove that account’s credential reference from the private startup profile on the host. Do not restore the revoked credential. Remove only that account from suspendedAccounts if listed. Keep the other suspended accounts. If the list is empty, remove the field and set version to 1.",
    checkBefore: "Run ",
    checkAfter:
      " on the host to validate the revised profile without starting the service. If startup uses a pinned digest, record a new SHA-256 for the reviewed profile; do not reuse the old one.",
    restart:
      "Restart Happy on the host only after the check passes, then return here to verify that SMB is listening again.",
    recheck: "Recheck listener status",
    expired: "The last listener status has expired. Check again.",
    lastObservation:
      "Last manual check: {time}. This was an observation, not live monitoring.",
  },
  fr: {
    title: "Rétablir SMB en toute sécurité",
    impact:
      "SMB s’est arrêté après la modification d’un identifiant ou l’impossibilité de le lire. Les {count} comptes configurés sur ce service ne peuvent pas se connecter.",
    sharedConnection:
      "La déconnexion forcée par compte est indisponible ici. Suspendre l’accès aux données ne sépare pas une connexion partagée et ne signifie pas qu’un compte a été déconnecté.",
    consequence:
      "Si un identifiant utilisé sur l’hôte change ou devient illisible, tous les partages de ce service SMB sont déconnectés. Le rétablir ne relance pas le service.",
    revise:
      "Si l’arrêt suit une révocation, retirez du profil de démarrage privé sur l’hôte la référence aux identifiants de ce compte. Ne rétablissez pas les identifiants révoqués. Si ce compte figure dans suspendedAccounts, retirez-le seul de la liste. Laissez les autres comptes suspendus. Si la liste est vide, supprimez le champ et réglez version sur 1.",
    checkBefore: "Exécutez ",
    checkAfter:
      " sur l’hôte pour valider le profil modifié sans démarrer le service. Si le démarrage utilise une empreinte fixée, enregistrez un nouveau SHA-256 après examen du profil modifié. Ne réutilisez pas l’ancien.",
    restart:
      "Ne redémarrez Happy sur l’hôte qu’après un contrôle réussi, puis revenez ici confirmer que SMB écoute de nouveau.",
    recheck: "Vérifier à nouveau l’écoute",
    expired: "Le dernier état de l’écoute a expiré. Vérifiez à nouveau.",
    lastObservation:
      "Dernière vérification manuelle : {time}. Il s’agit d’une observation, pas d’un suivi en direct.",
  },
  eo: {
    title: "Sekure restarigi SMB",
    impact:
      "SMB ĉesis, ĉar akreditaĵo ŝanĝiĝis aŭ ne plu legeblis. La {count} agorditaj kontoj de ĉi tiu aŭskultilo ne povas konektiĝi.",
    sharedConnection:
      "Deviga malkonekto laŭ konto ne disponeblas ĉi tie. Paŭzigi datumaliron ne disigas komunan konekton kaj ne signifas, ke iu konto malkonektiĝis.",
    consequence:
      "Se uzata akreditaĵo ĉe la gastiganto ŝanĝiĝas aŭ fariĝas nelegebla, ĉiuj kunhavigoj de ĉi tiu aŭskultilo malkonektiĝas. Remeto de la akreditaĵo ne rekomencas SMB.",
    revise:
      "Se la ĉesigo sekvis revokon, forigu la referencon al la akreditaĵo de tiu konto el la privata startprofilo ĉe la gastiganto. Ne restarigu la revokitan akreditaĵon. Se la konto troviĝas en suspendedAccounts, forigu nur ĝin el la listo. Lasu la aliajn kontojn suspenditaj. Se la listo malplenas, forigu la kampon kaj agordu version al 1.",
    checkBefore: "Rulu ",
    checkAfter:
      " ĉe la gastiganto por kontroli la reviziitan profilon sen startigi la servon. Se la lanĉo uzas fiksitan haketon, konservu novan SHA-256 por la reviziita profilo post kontrolo. Ne reuzu la malnovan.",
    restart:
      "Restartigu Happy ĉe la gastiganto nur post sukcesa kontrolo, kaj poste revenu ĉi tien por konfirmi ke SMB denove aŭskultas.",
    recheck: "Rekontroli la aŭskultadon",
    expired: "La lasta stato de la aŭskultado eksvalidiĝis. Kontrolu denove.",
    lastObservation:
      "Lasta mana kontrolo: {time}. Tio estis observo, ne viva monitorado.",
  },
};

type RetireCopy = readonly [
  open: string,
  scope: string,
  account: string,
  review: string,
  confirm: string,
  close: string,
  pending: string,
  retry: string,
  settled: string,
  unknown: string,
  receipt: string,
  noReview: string,
];
export const smbRetirementCopy: Record<Locale, RetireCopy> = {
  "zh-Hans": [
    "临时断开账号",
    "断开该账号的全部 SMB 会话并阻止新登录，直到服务重启。不会删除账号或修改凭据。",
    "SMB 账号",
    "核对账号",
    "确认临时断开",
    "关闭",
    "已阻止新登录，正在等待旧会话结束。请查询断开结果。",
    "仍有连接未收到清退请求，请重新核对后确认重试。",
    "核对时，该账号的会话已全部断开。重启后按启动配置决定能否登录。",
    "本次运行中未能核实结果。请查询断开结果，不要重复提交。",
    "查询断开结果",
    "核对失败，未发送断开请求。请检查账号后重试。",
  ],
  "zh-Hant": [
    "暫時中斷帳號",
    "中斷此帳號的所有 SMB 工作階段，並阻止新登入，直到服務重新啟動。不刪除帳號或修改憑證。",
    "SMB 帳號",
    "核對帳號",
    "確認暫時中斷",
    "關閉",
    "已阻止新登入，等待舊工作階段結束。請查詢中斷結果。",
    "尚有連線未收到要求，請重新核對後確認重試。",
    "工作階段已全部中斷。重新啟動後依原設定恢復。",
    "本次執行中未能核實結果。查詢不會再次中斷帳號。",
    "查詢中斷結果",
    "核對失敗，未送出中斷要求。請檢查帳號後重試。",
  ],
  "lzh-Hant": [
    "暫斷此戶",
    "盡斷此戶 SMB 之連，禁其復入，至服務重啟乃止。戶籍與憑據皆不更。",
    "SMB 戶名",
    "覆核戶名",
    "確斷此戶",
    "閉",
    "已禁新入，尚待舊連盡止。可查其果。",
    "尚有未達，請覆核而後再試。",
    "諸連已斷。重啟則依舊制。",
    "未得其果。查而不再斷。",
    "查斷戶之果",
    "戶名未核，暫斷之請未發。請核名再試。",
  ],
  en: [
    "Disconnect an account temporarily",
    "End all SMB sessions for this account and block new logins until the service restarts. Credentials stay unchanged.",
    "SMB account",
    "Review account",
    "Confirm temporary disconnect",
    "Close",
    "New logins blocked. Waiting for sessions to end. Check the result without resending.",
    "Some connections have not received the request. Review and confirm to retry.",
    "At last check, all sessions for this account had ended. The startup profile controls access after restart.",
    "No verified result for this run. Checking never disconnects an account.",
    "Check disconnect result",
    "Review failed. No disconnect request was sent. Check the account and try again.",
  ],
  fr: [
    "Déconnecter temporairement un compte",
    "Ferme toutes les sessions SMB de ce compte et bloque les connexions jusqu’au redémarrage du service. Les identifiants restent inchangés.",
    "Compte SMB",
    "Vérifier le compte",
    "Confirmer la déconnexion temporaire",
    "Fermer",
    "Connexions bloquées. Fermeture en cours. Consultez le résultat sans renvoyer la demande.",
    "Certaines connexions n’ont pas reçu la demande. Vérifiez puis confirmez pour réessayer.",
    "Sessions fermées. La configuration initiale s’appliquera au redémarrage.",
    "Aucun résultat vérifié pour cette exécution. La consultation ne déconnecte personne.",
    "Consulter le résultat",
    "Échec de la vérification. Aucune demande de déconnexion envoyée. Vérifiez le compte et réessayez.",
  ],
  eo: [
    "Provizore malkonekti konton",
    "Finu ĉiujn SMB-seancojn de ĉi tiu konto kaj bloku novajn ensalutojn ĝis rekomenco de la servo. La akreditaĵoj restas senŝanĝaj.",
    "SMB-konto",
    "Kontroli konton",
    "Konfirmi provizoran malkonekton",
    "Fermi",
    "Ensalutoj blokitaj. Atendante la finon de seancoj. Kontrolu la rezulton sen resendo.",
    "Kelkaj konektoj ne ricevis la peton. Reviziu kaj konfirmu por reprovi.",
    "Ĉiuj seancoj finiĝis. Post rekomenco validos la origina agordo.",
    "Neniu kontrolita rezulto por ĉi tiu rulo. Kontrolo ne malkonektas konton.",
    "Kontroli la rezulton",
    "La kontrolo malsukcesis. Neniu malkonekta peto estis sendita. Kontrolu la konton kaj reprovu.",
  ],
};

export const smbReceiptHistory: Record<Locale, string> = {
  "zh-Hans":
    "本面板中确认过请求或查到回执的账号，不代表已断开。选择账号仅查询结果，关闭面板即清空列表。",
  "zh-Hant":
    "本面板中確認過要求或查到回執的帳號，不代表已中斷。選擇帳號只查詢結果，關閉面板即清空清單。",
  "lzh-Hant": "此處曾請斷或曾得報之戶，非謂皆已斷。擇戶惟查其果，閉則清其列。",
  en: "Requests confirmed or receipts found in this dialog. This list does not prove disconnection. Choose an account to check only its result. Closing clears the list.",
  fr: "Demandes confirmées ou reçus trouvés ici, sans garantie de déconnexion. Choisissez un compte pour consulter son résultat uniquement. La fermeture efface la liste.",
  eo: "Petoj konfirmitaj aŭ kvitancoj trovitaj ĉi tie ne pruvas malkonekton. Elektu konton por nur kontroli ĝian rezulton. Fermo forigas la liston.",
};

export const smbAccountFormat: Record<Locale, string> = {
  "zh-Hans":
    "账号为 1–32 位，以 a–z 或 _ 开头，之后还可用 0–9 和 -。不能使用 root、nobody、guest。",
  "zh-Hant":
    "帳號為 1–32 字元，首字用 a–z 或 _，其後亦可用 0–9 和 -。不可使用 root、nobody、guest。",
  "lzh-Hant":
    "戶名一至三十二字，始以 a–z 或 _，其後亦可用 0–9 及 -。勿用 root、nobody、guest。",
  en: "Use 1–32 characters. Start with a–z or _; digits and - are also allowed after that. Exclude root, nobody and guest.",
  fr: "De 1 à 32 caractères. Commencez par a–z ou _ ; les chiffres et - sont ensuite permis. Sauf root, nobody et guest.",
  eo: "Uzu 1–32 signojn. Komencu per a–z aŭ _; poste ankaŭ ciferoj kaj - estas permesataj. Ne uzu root, nobody aŭ guest.",
};

export const smbLastCheck: Record<
  Locale,
  {
    heading: string;
    pending: string;
    settled: string;
    retry: string;
    unknown: string;
  }
> = {
  "zh-Hans": {
    heading: "各账号上次手动查询的回执，非实时状态。",
    pending: "仍在等待",
    settled: "会话已结束",
    retry: "需要重试",
    unknown: "未核实",
  },
  "zh-Hant": {
    heading: "各帳號上次手動查詢的回執，非即時狀態。",
    pending: "仍在等待",
    settled: "工作階段已結束",
    retry: "需要重試",
    unknown: "未核實",
  },
  "lzh-Hant": {
    heading: "各戶之報，乃前次手查所得，非即時之狀。",
    pending: "尚待",
    settled: "連已斷",
    retry: "須再試",
    unknown: "未核",
  },
  en: {
    heading: "Last manual receipt check per account, not live status.",
    pending: "Pending",
    settled: "Sessions ended",
    retry: "Retry required",
    unknown: "Unverified",
  },
  fr: {
    heading:
      "Dernier reçu vérifié manuellement par compte, sans suivi en direct.",
    pending: "En attente",
    settled: "Sessions terminées",
    retry: "Nouvel essai requis",
    unknown: "Non vérifié",
  },
  eo: {
    heading: "Lasta mana kontrolo de kvitanco por ĉiu konto, ne nuna stato.",
    pending: "Atendata",
    settled: "Seancoj finiĝis",
    retry: "Reprovo necesas",
    unknown: "Nekontrolita",
  },
};

export const smbDataAccessCopy: Record<Locale, RetireCopy> = {
  "zh-Hans": [
    "暂停账号的数据访问",
    "阻止该账号新的 SMB 数据操作和登录，直到 Happy 进程重启。不会主动断开共享连接上的其他账号。",
    "SMB 账号",
    "核对账号",
    "确认暂停数据访问",
    "关闭",
    "仍在处理。请查询暂停结果，不要重复提交。",
    "尚未完成。请重新核对账号，确认后再试。",
    "核对时已阻止该账号的新数据操作和登录，直至 Happy 重启。并不表示会话已断开。",
    "未能核实是否已暂停。请查询结果，不要重复提交。",
    "查询暂停结果",
    "未取得确认信息，未发送暂停请求。",
  ],
  "zh-Hant": [
    "暫停帳號的資料存取",
    "阻止此帳號新的 SMB 資料操作與登入，直到 Happy 程序重新啟動。不會主動中斷共用連線上的其他帳號。",
    "SMB 帳號",
    "核對帳號",
    "確認暫停資料存取",
    "關閉",
    "仍在處理。請查詢暫停結果，勿重複送出。",
    "尚未完成。請重新核對帳號，確認後再試。",
    "核對時已阻止此帳號的新資料操作與登入，直至 Happy 重新啟動。不代表工作階段已中斷。",
    "無法核實是否已暫停。請查詢結果，勿重複送出。",
    "查詢暫停結果",
    "未能核對，未送出暫停要求。",
  ],
  "lzh-Hant": [
    "暫禁此戶存取",
    "禁此戶新行 SMB 存取、登入，迄 Happy 重啟而止。同連之他戶，不因是而強斷。",
    "SMB 戶名",
    "核戶名",
    "確禁存取",
    "闔之",
    "尚在辦理，宜查其果，勿再請。",
    "未竟。請重核戶名，確認再試。",
    "核時已禁此戶新行存取、登入，至 Happy 重啟而止。非謂舊連已斷。",
    "未明所禁，宜查其果，勿再請。",
    "查禁令之果",
    "未能核實，未發禁令。",
  ],
  en: [
    "Pause data access for an account",
    "Block new SMB data operations and logins for this account until the Happy process restarts. Other accounts on the same connection are not forcibly disconnected.",
    "SMB account",
    "Review account",
    "Confirm pause of data access",
    "Close",
    "Still pending. Check the result without resending.",
    "Not complete. Review the account and confirm again to retry.",
    "At last check, new data operations and logins were blocked until Happy restarts. This does not mean sessions ended.",
    "The pause is unverified. Check the result without resending.",
    "Check pause result",
    "Review failed. No pause request was sent.",
  ],
  fr: [
    "Suspendre l’accès aux données d’un compte",
    "Bloquer les nouvelles opérations SMB sur les données et les nouvelles connexions de ce compte jusqu’au redémarrage du processus Happy. Les autres comptes sur la même connexion ne sont pas déconnectés de force.",
    "Compte SMB",
    "Vérifier le compte",
    "Confirmer la suspension de l’accès",
    "Fermer",
    "Traitement en cours. Consultez le résultat sans renvoyer la demande.",
    "Opération inachevée. Vérifiez le compte et confirmez à nouveau pour réessayer.",
    "Au dernier contrôle, les nouvelles opérations et connexions étaient bloquées jusqu’au redémarrage de Happy. Les sessions ne sont pas nécessairement fermées.",
    "Suspension non vérifiée. Consultez le résultat sans renvoyer la demande.",
    "Vérifier la suspension",
    "Échec de la vérification. Aucune demande de suspension envoyée.",
  ],
  eo: [
    "Paŭzigi datumaliron de konto",
    "Bloku novajn SMB-datumoperaciojn kaj ensalutojn de ĉi tiu konto ĝis rekomenco de la procezo Happy. Aliaj kontoj sur la sama konekto ne estos devige malkonektitaj.",
    "SMB-konto",
    "Kontroli konton",
    "Konfirmi paŭzigon de datumaliro",
    "Fermi",
    "Ankoraŭ pritraktata. Kontrolu la rezulton sen resendo.",
    "Nefinita. Rekontrolu la konton kaj konfirmu por reprovi.",
    "Je la lasta kontrolo, novaj datumoperacioj kaj ensalutoj estis blokitaj ĝis rekomenco de Happy. Tio ne signifas, ke seancoj finiĝis.",
    "Paŭzo ne konfirmita. Kontrolu la rezulton sen resendo.",
    "Kontroli paŭzigon",
    "Kontrolo malsukcesis. Neniu paŭziga peto sendita.",
  ],
};
export const smbDataAccessImpact: Record<Locale, string> = {
  "zh-Hans":
    "已放行的操作仍可能完成。此操作不会强制断开会话，回执也不能证明客户端已收到通知。",
  "zh-Hant":
    "已放行的操作仍可能完成。此操作不強制中斷工作階段，回執也不能證明用戶端已收到通知。",
  "lzh-Hant": "先允之事猶可成，不強斷舊連。雖得回報，未足證彼端已聞。",
  en: "Operations already allowed may finish. Sessions are not forcibly closed, and a receipt does not prove client notification.",
  fr: "Les opérations déjà autorisées peuvent aboutir. La fermeture des sessions n’est pas forcée. Le reçu ne prouve pas que le client a été averti.",
  eo: "Jam permesitaj operacioj povas finiĝi. Seancoj ne estas devige fermitaj. Kvitanco ne pruvas, ke la kliento ricevis sciigon.",
};

export const smbDedicatedImpact: Record<Locale, string> = {
  "zh-Hans":
    "每个账号都要单独建立 TCP 连接。已有共享连接不会被拆分。断开回执只核对所选账号在本机的会话，不代表其他账号已断开或客户端已收到通知。",
  "zh-Hant":
    "每個帳號都須各自建立 TCP 連線。既有共用連線不會被拆分。中斷回執只核對所選帳號在本機的工作階段，不表示其他帳號已中斷或用戶端已收到通知。",
  "lzh-Hant":
    "各戶須各建 TCP 連線，舊有共用之連不析。回報惟核所選之戶於本機之會話，非謂他戶已斷，亦非謂彼端已聞。",
  en: "Use a separate TCP connection for each account. Existing shared connections are not split. A disconnect receipt covers only the selected account’s local sessions. It does not show that other accounts disconnected or that the client was notified.",
  fr: "Utilisez une connexion TCP distincte par compte. Les connexions partagées existantes ne sont pas scindées. Le reçu ne concerne que les sessions locales du compte choisi. Il ne confirme ni la déconnexion des autres comptes ni la notification du client.",
  eo: "Uzu apartan TCP-konekton por ĉiu konto. Jamaj komunaj konektoj ne estas disigataj. La kvitanco rilatas nur al la lokaj seancoj de la elektita konto. Ĝi ne pruvas, ke aliaj kontoj malkonektiĝis aŭ ke la kliento ricevis sciigon.",
};

export const smbAfterPause: Record<Locale, string> = {
  "zh-Hans": "读写已暂停，确认断开此账号的全部专属连接",
  "zh-Hant": "讀寫已暫停，確認中斷此帳號的所有專屬連線",
  "lzh-Hant": "讀寫已止，確斷此戶之專線",
  en: "Already paused. Confirm disconnecting all dedicated connections for this account",
  fr: "Accès déjà suspendu. Confirmer la fermeture de toutes les connexions dédiées à ce compte",
  eo: "Aliro jam paŭzigita. Konfirmu malkonekton de ĉiuj dediĉitaj konektoj de ĉi tiu konto",
};

export const smbPauseReviewRequired: Record<Locale, string> = {
  "zh-Hans": "核对后该账号的读写已暂停。本次未执行断开，请重新核对后再确认。",
  "zh-Hant": "核對後此帳號的讀寫已暫停。本次未中斷連線，請重新核對後再確認。",
  "lzh-Hant": "核後讀寫已止，此請未斷其連。當重核而後定。",
  en: "Data access was paused after review. This request did not disconnect the account. Review again before confirming.",
  fr: "Accès suspendu après la vérification. Cette demande n’a pas déconnecté le compte. Vérifiez à nouveau avant de confirmer.",
  eo: "Aliro estis paŭzigita post la kontrolo. Ĉi tiu peto ne malkonektis la konton. Kontrolu denove antaŭ konfirmo.",
};

type SuspensionHelp = readonly [title: string, edit: string, check: string];
export const smbSuspensionHelp: Record<Locale, SuspensionHelp> = {
  "zh-Hans": [
    "重启后仍停用这个账号（Linux 主机）",
    "临时断开没有修改启动配置。请先保存步骤。仅限配置所有者核实本次运行所用的专属配置绝对路径 SMB_ACTIVE_PROFILE 和当时固定的摘要 SMB_ACTIVE_SHA256；无法确认就停止，不要现场重算。SMB_NEW_CANDIDATE 填未占用的新文件名，如 next.candidate.json，不含目录。停服后，用原非 root 服务用户在主机 Bash 中运行，输入上方账号原名，不输入密码。",
    "仅当命令成功、返回下列回执且显示 suspended_account_verified=true 时，才审核同目录的新副本。核对 suspendedAccounts 只新增此账号，至少保留一个可登录账号。结果不明时不要覆盖或重试。网页无法核验主机；请为副本另定新摘要，手动选择副本并重启。",
  ],
  "zh-Hant": [
    "重新啟動後仍停用此帳號（Linux 主機）",
    "暫時中斷不會修改啟動設定。請先儲存步驟。僅限設定擁有者核對本次執行使用的專屬設定絕對路徑 SMB_ACTIVE_PROFILE 及當時固定的摘要 SMB_ACTIVE_SHA256；無法確認就停止，勿當場重算。SMB_NEW_CANDIDATE 填未使用的新檔名，如 next.candidate.json，不含目錄。停機後，以原非 root 服務使用者在主機 Bash 執行，輸入上方帳號原名，勿輸入密碼。",
    "命令成功且傳回下列回執並顯示 suspended_account_verified=true 後，才審核同目錄的新副本。核對 suspendedAccounts 僅新增此帳號，至少保留一個可登入帳號。結果不明時勿覆寫或重試。網頁無法驗證主機；請為副本另訂新摘要，手動選用副本並重新啟動。",
  ],
  "lzh-Hant": [
    "再啟仍禁此戶（Linux 主機）",
    "暫斷未更啟用之制。先錄其法。惟檔主得核今次所用專線檔全徑 SMB_ACTIVE_PROFILE 及啟時所定摘要 SMB_ACTIVE_SHA256；若疑則止，勿臨時計之。以 SMB_NEW_CANDIDATE 名新本，如 next.candidate.json，毋重名，毋附目。停役後，以原役戶（非 root）於主機 Bash 行令，輸上示戶名，勿輸密語。",
    "令成且得下示回執與 suspended_account_verified=true，始審同目新本。核 suspendedAccounts 惟增此戶，至少留一戶可入。有疑勿覆勿再試。此頁不能驗主機；另定新本摘要，親選新本重啟。",
  ],
  en: [
    "Keep this account suspended after restart (Linux host)",
    "The disconnect did not change startup settings. Save these steps. The profile owner must verify the absolute path of the dedicated profile used for this run (SMB_ACTIVE_PROFILE) and its previously pinned startup digest (SMB_ACTIVE_SHA256). If unsure, stop. Do not recalculate it. Set SMB_NEW_CANDIDATE to an unused filename such as next.candidate.json, without a directory. Stop Happy, then run in Bash as the original non-root service user. Enter the exact account above, not a password.",
    "Only after success with the receipt below and suspended_account_verified=true, review the sibling copy. Check that suspendedAccounts adds only this account and leaves at least one active. If uncertain, do not overwrite or retry. This page cannot verify the host. Pin the copy’s new digest, select the copy and restart manually.",
  ],
  fr: [
    "Maintenir la suspension après redémarrage (hôte Linux)",
    "La déconnexion ne modifie pas le démarrage. Conservez ces étapes. Le propriétaire doit vérifier le chemin absolu du profil dédié utilisé pour cette exécution (SMB_ACTIVE_PROFILE) et son empreinte fixée au démarrage (SMB_ACTIVE_SHA256). En cas de doute, arrêtez-vous. Ne la recalculez pas. Indiquez dans SMB_NEW_CANDIDATE un nom libre sans dossier, par exemple next.candidate.json. Arrêtez Happy, puis lancez la commande dans Bash avec le compte du service, hors root. Saisissez le nom exact ci-dessus, sans mot de passe.",
    "Uniquement après succès avec le reçu ci-dessous et suspended_account_verified=true, contrôlez la copie dans le même dossier. Vérifiez que suspendedAccounts ajoute uniquement ce compte et en laisse au moins un actif. En cas de doute, ne réessayez pas et n’écrasez rien. Cette page ne vérifie pas l’hôte. Fixez la nouvelle empreinte, sélectionnez la copie et redémarrez manuellement.",
  ],
  eo: [
    "Konservi la suspendon post restartigo (Linukso)",
    "La malkonekto ne ŝanĝis la startan profilon. Konservu la paŝojn. La posedanto kontrolu la absolutan vojon al la apartkonekta profilo uzata por ĉi tiu rulo (SMB_ACTIVE_PROFILE) kaj ĝian antaŭe fiksitan startan haketon (SMB_ACTIVE_SHA256). Se necerta, haltu. Ne rekalkulu ĝin. Elektu por SMB_NEW_CANDIDATE novan neuzatan dosiernomon sen vojo, ekzemple next.candidate.json. Haltigu Happy kaj rulu en Bash kiel la origina servouzanto, ne root. Enigu la precizan supran kontonomon, ne pasvorton.",
    "Nur post sukceso kun la suba kvitanco kaj suspended_account_verified=true, reviziu la kopion en la sama dosierujo. Kontrolu, ke suspendedAccounts aldonas nur ĉi tiun konton kaj lasas almenaŭ unu aktiva. Se necerta, nek superskribu nek reprovu. Ĉi tiu paĝo ne kontrolas la gastiganton. Fiksu la novan haketon, elektu la kopion kaj restartigu permane.",
  ],
};
