import type { Locale } from "./preferences.ts";

type Copy = readonly [
  title: string,
  hint: string,
  status: string,
  list: string,
  disconnect: string,
  revoke: string,
  disconnected: string,
  refreshPending: string,
  disabled: string,
  empty: string,
  limited: string,
  accepted: string,
  unconfirmed: string,
  localOnly: string,
  revokeImpact: string,
  listImpact: string,
  expired: string,
  failed: string,
  call: string,
  callImpact: string,
  callResult: string,
];

export const mcpExternalCopy: Record<Locale, Copy> = {
  "zh-Hans": [
    "外部 MCP",
    "连接由本机管理员配置。查看工具名称不调用工具；调用已配置工具需要单独确认。",
    "查看连接",
    "查看工具名称",
    "断开本机连接",
    "向来源请求撤销令牌",
    "本机已断开。",
    "上次令牌刷新未确认，请在本机检查连接。",
    "此部署没有启用外部 MCP。",
    "来源没有返回可显示的工具名称。",
    "只显示一页，部分名称可能未列出。",
    "本机已断开，来源已接受撤销请求。未验证令牌在来源端的状态。",
    "结果未确认。先查看连接状态，不要重复提交。",
    "仅停用本机凭据，不联系来源。",
    "先断开本机，再向下列地址发出一次令牌撤销请求。",
    "只读取这一来源的一页工具名称，不调用工具或刷新令牌。",
    "令牌已过期，请在本机刷新或重新授权。",
    "操作未完成。请核对连接和权限。",
    "调用已配置工具",
    "不传参数，审核后只发送一次。来源宣称只读，不代表已验证其行为。",
    "工具返回的原文",
  ],
  "zh-Hant": [
    "外部 MCP",
    "連線由本機管理員設定。查看工具名稱不會呼叫工具；呼叫已設定工具需個別確認。",
    "查看連線",
    "查看工具名稱",
    "中斷本機連線",
    "向來源請求撤銷權杖",
    "本機已中斷連線。",
    "上次權杖更新尚未確認，請在本機檢查連線。",
    "此部署未啟用外部 MCP。",
    "來源沒有回傳可顯示的工具名稱。",
    "只顯示一頁，部分名稱可能未列出。",
    "本機已中斷連線，來源已接受撤銷請求，尚未驗證權杖在來源端的狀態。",
    "結果未確認。先查看連線狀態，請勿重複送出。",
    "僅停用本機憑證，不聯絡來源。",
    "先中斷本機連線，再向下列位址送出一次權杖撤銷請求。",
    "只讀取此來源的一頁工具名稱，不呼叫工具或更新權杖。",
    "權杖已到期，請在本機更新或重新授權。",
    "操作未完成。請檢查連線和權限。",
    "呼叫已設定工具",
    "不傳送參數，確認後只送出一次。來源宣稱唯讀，不代表已驗證其行為。",
    "工具傳回的原文",
  ],
  "lzh-Hant": [
    "外接 MCP",
    "其聯由本機之主所置。列名不用其器；欲用所置之器，須另允之。",
    "察其聯",
    "列器名",
    "絕本機之聯",
    "請其源撤憑",
    "本機之聯已絕。",
    "前次易憑未明，請於本機察其聯。",
    "此處未啟外接 MCP。",
    "其源未回可列之器名。",
    "所列一頁，容有未列之名。",
    "本機之聯已絕，其源已受撤憑之請；彼端之憑尚未驗。",
    "其果未明。先察其聯，勿復送之。",
    "惟停本機之憑，不通其源。",
    "先絕本機之聯，後向下址請撤其憑一次。",
    "惟閱此源一頁器名，不用其器，不易其憑。",
    "其憑已逾期，請於本機易憑或復授。",
    "其事未成，請察其聯與所授之權。",
    "用所置之器",
    "無所傳參，允後僅用一次。其源自稱惟讀，未驗其行。",
    "其器所返原文",
  ],
  en: [
    "External MCP",
    "The local operator sets the connection. Listing does not run tools. A configured tool needs separate approval.",
    "Check connection",
    "List tool names",
    "Disconnect locally",
    "Request token revocation",
    "Locally disconnected.",
    "The last token refresh is unconfirmed. Check the connection on this machine.",
    "External MCP is not enabled on this installation.",
    "The provider reported no displayable tool names.",
    "One page only. Some tool names may be omitted.",
    "Disconnected locally. The provider accepted the request; the token’s provider-side state was not verified.",
    "The result is unconfirmed. Check the connection before doing anything else; do not resend.",
    "Disable the local credential without contacting the provider.",
    "Disconnect locally, then send one token revocation request to the address below.",
    "Read one page of names from this provider. No tool call or token refresh.",
    "The token expired. Refresh it or authorize again on this machine.",
    "The operation did not complete. Check the connection and permissions.",
    "Run configured tool",
    "Send once with no arguments. The provider declares it read-only; its behavior has not been independently verified.",
    "Literal tool output",
  ],
  fr: [
    "MCP externe",
    "L’administrateur local configure la connexion. Lister les outils ne les exécute pas. L’outil configuré exige un accord distinct.",
    "Vérifier la connexion",
    "Lister les noms d’outils",
    "Déconnecter localement",
    "Demander la révocation du jeton",
    "Connexion locale interrompue.",
    "Le dernier renouvellement n’est pas confirmé. Vérifiez la connexion sur cette machine.",
    "MCP externe n’est pas activé sur cette installation.",
    "Le fournisseur n’a renvoyé aucun nom d’outil affichable.",
    "Une seule page. Certains noms peuvent manquer.",
    "Déconnexion locale effectuée. Le fournisseur a accepté la demande, mais l’état du jeton chez lui n’a pas été vérifié.",
    "Résultat non confirmé. Vérifiez la connexion sans renvoyer la demande.",
    "Désactiver le jeton local sans contacter le fournisseur.",
    "Déconnecter localement, puis envoyer une demande de révocation à l’adresse ci-dessous.",
    "Lire une seule page de noms. Aucun appel d’outil ni renouvellement du jeton.",
    "Le jeton a expiré. Renouvelez-le ou autorisez de nouveau sur cette machine.",
    "L’opération n’a pas abouti. Vérifiez la connexion et les droits.",
    "Exécuter l’outil configuré",
    "Un seul appel sans argument. Le fournisseur déclare l’outil en lecture seule ; son comportement n’a pas été vérifié indépendamment.",
    "Texte renvoyé par l’outil",
  ],
  eo: [
    "Ekstera MCP",
    "La loka administranto agordas la konekton. Listigi ilnomojn ne rulas ilojn. Agordita ilo bezonas apartan aprobon.",
    "Kontroli la konekton",
    "Listigi ilnomojn",
    "Malkonekti loke",
    "Peti nuligon de la ĵetono",
    "Loke malkonektita.",
    "La lasta renovigo ne estas konfirmita. Kontrolu la konekton ĉi-maŝine.",
    "Ekstera MCP ne estas ŝaltita en ĉi tiu instalaĵo.",
    "La provizanto ne liveris montreblajn ilnomojn.",
    "Nur unu paĝo. Iuj ilnomoj povas manki.",
    "Loke malkonektita. La provizanto akceptis la peton, sed la fora stato de la ĵetono ne estis kontrolita.",
    "La rezulto ne estas konfirmita. Kontrolu la konekton; ne resendu.",
    "Malŝalti la lokan akreditaĵon sen kontakti la provizanton.",
    "Malkonekti loke kaj sendi unu nuligan peton al la suba adreso.",
    "Legi unu paĝon da nomoj. Neniu ilvoko nek renovigo de ĵetono.",
    "La ĵetono eksvalidiĝis. Renovigu ĝin aŭ rajtigu denove ĉi-maŝine.",
    "La operacio ne finiĝis. Kontrolu konekton kaj permesojn.",
    "Ruli la agorditan ilon",
    "Unu voko sen argumentoj. La provizanto deklaras ĝin nurlega; ĝia konduto ne estas sendepende kontrolita.",
    "Laŭvorta ila eligo",
  ],
};

type ResourceCopy = readonly [
  action: string,
  impact: string,
  heading: string,
  limited: string,
  empty: string,
];

export const mcpResourceCopy: Record<Locale, ResourceCopy> = {
  "zh-Hans": [
    "查看资源名称",
    "仅向此来源读取一页名称，不打开资源、不调用工具，也不续期令牌。",
    "来源返回的资源名称",
    "结果不完整。只读取一页，不显示不符合要求的名称。",
    "来源没有返回可显示的资源名称。",
  ],
  "zh-Hant": [
    "查看資源名稱",
    "僅向此來源讀取一頁名稱，不開啟資源、不呼叫工具，也不續期權杖。",
    "來源傳回的資源名稱",
    "結果不完整。只讀取一頁，不顯示不符要求的名稱。",
    "來源未傳回可顯示的資源名稱。",
  ],
  "lzh-Hant": [
    "閱資源之名",
    "惟閱此源一頁之名；不啟其資、不調其器、不續其憑。",
    "其源所示資源之名",
    "所閱未全；惟閱一頁，不列不合者。",
    "其源未示可列之名。",
  ],
  en: [
    "List resource names",
    "Read one page of names from this provider. No resources are opened, no tools called, and no token refreshed.",
    "Resource names from the provider",
    "Partial list. Only one page is read and invalid names are omitted.",
    "The provider returned no displayable resource names.",
  ],
  fr: [
    "Lister les noms des ressources",
    "Lire une page de noms chez ce fournisseur, sans ouvrir de ressource, appeler d’outil ni renouveler le jeton.",
    "Noms des ressources renvoyés par le fournisseur",
    "Liste partielle : une seule page est lue et les noms non valides sont omis.",
    "Le fournisseur n’a renvoyé aucun nom de ressource affichable.",
  ],
  eo: [
    "Listigi rimednomojn",
    "Legi unu paĝon da nomoj de ĉi tiu provizanto, sen malfermi rimedojn, voki ilojn aŭ renovigi la ĵetonon.",
    "Rimednomoj de la provizanto",
    "Parta listo: nur unu paĝo estas legata kaj nevalidaj nomoj estas preterlasitaj.",
    "La provizanto liveris neniun montreblan rimednomon.",
  ],
};

type ResourceReadCopy = readonly [
  identify: string,
  discoveryImpact: string,
  read: string,
  readImpact: string,
  heading: string,
];

export const mcpResourceReadCopy: Record<Locale, ResourceReadCopy> = {
  "zh-Hans": [
    "核对资源",
    "向此来源核对所选资源的标识，不读取正文。",
    "读取此资源",
    "只读取这一条纯文本，不打开链接、不调用工具，也不传给瑞兽。",
    "资源正文（来源提供）",
  ],
  "zh-Hant": [
    "核對資源",
    "向此來源核對所選資源的識別碼，不讀取正文。",
    "讀取此資源",
    "只讀取這一筆純文字，不開啟連結、不呼叫工具，也不傳給瑞獸。",
    "資源正文（來源提供）",
  ],
  "lzh-Hant": [
    "核資源",
    "向其源核此資之識，未閱正文。",
    "閱此資源",
    "惟閱此一正文；不循其鏈、不調其器、不授瑞獸。",
    "其源所示正文",
  ],
  en: [
    "Identify resource",
    "Check the selected resource identifier with this provider without opening its contents.",
    "Read this resource",
    "Read one plain-text resource. Do not open links, call tools, or send contents to the assistant.",
    "Resource text (from the provider)",
  ],
  fr: [
    "Identifier la ressource",
    "Vérifier l’identifiant de la ressource sélectionnée auprès de ce fournisseur sans lire son contenu.",
    "Lire cette ressource",
    "Lire une seule ressource en texte brut, sans ouvrir de liens, appeler d’outils ni transmettre le contenu à l’assistant.",
    "Texte de la ressource (fourni par le serveur)",
  ],
  eo: [
    "Identigi la rimedon",
    "Kontroli la identigilon de la elektita rimedo ĉe ĉi tiu provizanto sen legi la enhavon.",
    "Legi ĉi tiun rimedon",
    "Legi unu plattekstan rimedon, sen malfermi ligilojn, voki ilojn aŭ sendi enhavon al la asistanto.",
    "Rimedteksto (de la provizanto)",
  ],
};

export const mcpResourceApprovalExpiredCopy: Record<Locale, string> = {
  "zh-Hans": "读取授权已过期，未发送读取请求。请重新核对资源。",
  "zh-Hant": "讀取授權已過期，未送出讀取請求。請重新核對資源。",
  "lzh-Hant": "讀許已逾期，未發讀請；請復核其資。",
  en: "Resource approval expired. No read was sent. Identify the resource again.",
  fr: "L’autorisation de lecture a expiré. Aucune lecture n’a été envoyée. Identifiez de nouveau la ressource.",
  eo: "La aprobo por legado eksvalidiĝis. Neniu legopeto estis sendita. Identigu la rimedon denove.",
};

export const mcpProviderCredentialsRejectedCopy: Record<Locale, string> = {
  "zh-Hans": "服务商拒绝了当前凭据。请核对该连接的授权；大喜没有自动重试。",
  "zh-Hant":
    "服務供應商拒絕了目前的憑證。請核對此連線的授權；大喜沒有自動重試。",
  "lzh-Hant": "其源拒今所執之憑，宜核其授；大喜未自復試。",
  en: "The provider rejected the current credentials. Check this connection’s authorization. Happy did not retry.",
  fr: "Le fournisseur a rejeté les identifiants actuels. Vérifiez l’autorisation de cette connexion. Happy n’a pas réessayé.",
  eo: "La provizanto malakceptis la nunajn akreditaĵojn. Kontrolu la rajtigon de ĉi tiu konekto. Happy ne reprovis.",
};

export const mcpAssistantCopy: Record<
  Locale,
  readonly [string, string, string]
> = {
  "zh-Hans": [
    "调用已登记的 MCP 工具",
    "此入口只读一个已登记工具。来源返回的数据不会交给模型。",
    "暂不能打开。请先处理现有审阅、未确认结果或草稿，并核对管理员权限。",
  ],
  "zh-Hant": [
    "呼叫已登記的 MCP 工具",
    "此入口只讀一個已登記工具。來源傳回的資料不會交給模型。",
    "暫不能開啟。請先處理現有審閱、未確認結果或草稿，並核對管理員權限。",
  ],
  "lzh-Hant": [
    "用已登之 MCP 器",
    "此門唯讀一已登之器。其源所返，不付模型。",
    "今不可啟。請先理舊審、未明之果、舊稿，並核主權。",
  ],
  en: [
    "Run the registered MCP tool",
    "Only one registered read-only tool can run here. Its output is not sent to a model.",
    "Cannot open yet. Resolve any pending review, unknown result or draft, and check administrator access.",
  ],
  fr: [
    "Exécuter l’outil MCP enregistré",
    "Un seul outil enregistré en lecture seule est disponible ici. Son résultat n’est pas transmis à un modèle.",
    "Ouverture impossible. Traitez la demande, le résultat incertain ou le brouillon en cours et vérifiez les droits d’administration.",
  ],
  eo: [
    "Ruli la registritan MCP-ilon",
    "Ĉi tie eblas ruli unu registritan nurlegan ilon. Ĝia rezulto ne estas sendata al modelo.",
    "Ne eblas malfermi. Prizorgu la nunan revizion, nekonfirmitan rezulton aŭ malneton kaj kontrolu administran rajton.",
  ],
};

export const mcpAssistantResourceCopy: Record<
  Locale,
  readonly [string, string]
> = {
  "zh-Hans": [
    "读取已登记的 MCP 资源",
    "选择并确认一条资源。正文只在这里显示，不交给模型。",
  ],
  "zh-Hant": [
    "讀取已登記的 MCP 資源",
    "選擇並確認一項資源。正文只在此顯示，不會傳給模型。",
  ],
  "lzh-Hant": ["閱已登之 MCP 資", "擇一資而審之，其文唯示於此，不付模型。"],
  en: [
    "Read a registered MCP resource",
    "Choose and confirm one resource. Its text is shown here, not sent to a model.",
  ],
  fr: [
    "Lire une ressource MCP enregistrée",
    "Choisissez et confirmez une ressource. Son texte est affiché ici sans être transmis à un modèle.",
  ],
  eo: [
    "Legi registritan MCP-rimedon",
    "Elektu kaj konfirmu unu rimedon. Ĝia teksto aperas ĉi tie kaj ne estas sendata al modelo.",
  ],
};

export const mcpAssistantDisconnectCopy: Record<
  Locale,
  readonly [string, string]
> = {
  "zh-Hans": [
    "断开本机的外部 MCP 连接",
    "确认后，大喜将移除本机保存的凭据，不联系来源，也不会撤销来源端的令牌。",
  ],
  "zh-Hant": [
    "中斷本機的外部 MCP 連線",
    "確認後，大喜會移除本機儲存的憑證，不聯絡來源，也不會撤銷來源端的權杖。",
  ],
  "lzh-Hant": [
    "斷本機之外 MCP 聯",
    "審可則除本機所存之憑，不通其源，亦不撤源之符。",
  ],
  en: [
    "Disconnect external MCP locally",
    "After confirmation, Happy removes the saved local credential. It does not contact the source or revoke the token there.",
  ],
  fr: [
    "Déconnecter localement le MCP externe",
    "Après confirmation, Happy supprime les identifiants locaux enregistrés, sans contacter la source ni révoquer son jeton.",
  ],
  eo: [
    "Malkonekti eksteran MCP loke",
    "Post konfirmo Happy forigas la konservitan lokan akreditaĵon. Ĝi nek kontaktas la fonton nek revokas ĝian ĵetonon.",
  ],
};

export const mcpOwnerActivationCopy: Record<
  Locale,
  readonly [string, string, string]
> = {
  "zh-Hans": [
    "需要在 Happy 中授权",
    "授权此来源",
    "仅为当前登录授权这个来源。不联系提供方；读取或调用仍须单独确认。",
  ],
  "zh-Hant": [
    "須在 Happy 授權",
    "授權此來源",
    "僅為目前登入授權此來源。不聯繫提供方；讀取或呼叫仍須另行確認。",
  ],
  "lzh-Hant": [
    "須於大喜授許",
    "許此所自",
    "僅許今次登入；不通其源。閱取或呼用，仍各須確認。",
  ],
  en: [
    "Approval in Happy is required",
    "Authorize this provider",
    "Authorize only this provider for the current sign-in. No request is sent to it. Reads and calls still require separate confirmation.",
  ],
  fr: [
    "Autorisation dans Happy requise",
    "Autoriser ce fournisseur",
    "Autorise uniquement cette source pour la connexion actuelle. Aucune requête ne lui est envoyée. Les lectures et appels restent à confirmer.",
  ],
  eo: [
    "Necesas rajtigo en Happy",
    "Rajtigi ĉi tiun provizanton",
    "Rajtigas nur ĉi tiun fonton por la nuna ensaluto. Neniu peto estas sendata al ĝi. Legoj kaj alvokoj ankoraŭ bezonas konfirmon.",
  ],
};

export const mcpResourceChangedCopy: Record<Locale, string> = {
  "zh-Hans": "无法再次核对所选资源，未读取正文。请重新列出资源并确认。",
  "zh-Hant": "無法再次核對所選資源，未讀取正文。請重新列出資源並確認。",
  "lzh-Hant": "所選資源未克再驗，未讀其文。請復列其目而確認。",
  en: "The selected resource could not be verified again. No content was read. List the resources and confirm again.",
  fr: "La ressource choisie n’a pas pu être vérifiée à nouveau. Aucun contenu n’a été lu. Relistez les ressources et confirmez à nouveau.",
  eo: "La elektita rimedo ne povis esti rekontrolita. Neniu enhavo estis legita. Listigu la rimedojn kaj konfirmu denove.",
};

export const mcpUnconfirmedReviewCopy: Record<
  Locale,
  readonly [string, string]
> = {
  "zh-Hans": [
    "已查看本机连接。连接状态不能确认上一次操作的结果。请勿重复提交。",
    "确认结果仍未知",
  ],
  "zh-Hant": [
    "已查看本機連線。連線狀態無法確認上一次操作的結果。請勿重複送出。",
    "確認結果仍未知",
  ],
  "lzh-Hant": ["本機之聯已察，不足證前事之果。勿再送。", "知其果未明"],
  en: [
    "The local connection status does not verify the previous operation. Its outcome is still unconfirmed. Do not repeat it.",
    "Acknowledge that the outcome is unknown",
  ],
  fr: [
    "L’état de la connexion locale ne confirme pas le résultat de l’opération précédente. Ne la répétez pas.",
    "Reconnaître que le résultat est inconnu",
  ],
  eo: [
    "La loka konektostato ne konfirmas la rezulton de la antaŭa operacio. Ne ripetu ĝin.",
    "Agnoski, ke la rezulto estas nekonata",
  ],
};

export const mcpClearOutputCopy: Record<Locale, string> = {
  "zh-Hans": "清除页面上的来源结果",
  "zh-Hant": "清除頁面上的來源結果",
  "lzh-Hant": "清此頁所示之果",
  en: "Clear provider results from this view",
  fr: "Effacer les résultats du fournisseur de cette vue",
  eo: "Forigi la rezultojn de la provizanto el ĉi tiu vido",
};

export const mcpResourcePagesCopy: Record<
  Locale,
  readonly [string, string, string]
> = {
  "zh-Hans": [
    "查看多页资源名称",
    "从同一来源最多读取 4 页、检查 32 条，仅显示名称。不会读取正文、调用工具或续期令牌。",
    "结果不完整，已达到上限或省略了无法显示的名称。",
  ],
  "zh-Hant": [
    "查看多頁資源名稱",
    "從同一來源最多讀取 4 頁、檢查 32 筆，只顯示名稱。不讀取正文、呼叫工具或續期權杖。",
    "結果不完整，已達上限或省略了無法顯示的名稱。",
  ],
  "lzh-Hant": [
    "閱數頁資源之名",
    "於同源至多閱四頁、核三十二條，惟示其名；不取正文、不調其器、不續其憑。",
    "所閱未全，或已至限，或略不可示之名。",
  ],
  en: [
    "List multiple pages of resource names",
    "Read up to 4 pages and inspect at most 32 entries from this provider. Names only; no content, tool calls, or token refresh.",
    "Partial list. A limit was reached or some names could not be shown.",
  ],
  fr: [
    "Lister plusieurs pages de noms de ressources",
    "Lire au plus 4 pages et examiner 32 entrées chez ce fournisseur. Aucun contenu, appel d’outil ou renouvellement du jeton.",
    "Liste partielle : une limite a été atteinte ou certains noms ne sont pas affichables.",
  ],
  eo: [
    "Listigi plurajn paĝojn de rimednomoj",
    "Legi ĝis 4 paĝojn kaj kontroli ĝis 32 erojn ĉe la sama provizanto. Nur nomoj, sen enhavo, ilvokoj aŭ ĵetonrenovigo.",
    "Parta listo: limo estis atingita aŭ iuj nomoj ne estas montreblaj.",
  ],
};
