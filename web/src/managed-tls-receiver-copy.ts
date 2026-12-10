import type { Locale } from "./preferences";

type Copy = {
  title: string;
  intro: string;
  refresh: string;
  endpoint: string;
  label: string;
  senderCA: string;
  senderCertificate: string;
  review: string;
  compare: string;
  fingerprint: string;
  service: string;
  validity: string;
  previous: string;
  pairedLeaf: string;
  listeningBoundary: string;
  expiredBoundary: string;
  enable: string;
  revoke: string;
  revokeReview: string;
  export: string;
  invitation: string;
  invitationHint: string;
  cancel: string;
  error: string;
  phases: readonly [string, string, string, string, string];
};
export const receiverCopy: Record<Locale, Copy> = {
  "zh-Hans": {
    title: "接收远端续签证书",
    intro: "仅接收已核对的发送端所同步的公开证书链，沿用本机私钥。",
    refresh: "刷新接收状态",
    endpoint: "接收地址（本机内网 IPv4 和端口）",
    label: "本机在发送端显示的名称",
    senderCA: "发送端的公开传输 CA 证书",
    senderCertificate: "发送端的公开客户端证书",
    review: "核对接收配对",
    compare: "请和发送端核对传输证书指纹。确认前不会开启接收。",
    fingerprint: "发送端身份指纹",
    service: "本机 HTTPS 服务",
    validity: "授权到期",
    previous: "当前在线证书指纹",
    pairedLeaf: "配对时的证书指纹",
    listeningBoundary: "正在监听续签请求，不代表新证书已生效。",
    expiredBoundary:
      "这次配对已到期，不会更换本机正在使用的 HTTPS 证书。如需继续同步，请刷新状态、撤销旧授权，再核对并确认发送端。",
    enable: "确认并开启接收",
    revoke: "撤销接收授权",
    revokeReview: "撤销后旧发送端不能再连接，本机保留已经启用的证书。",
    export: "显示配对资料",
    invitation: "配对资料",
    invitationHint: "仅交给已核对的发送端管理员。资料包含授权，不含私钥。",
    cancel: "取消",
    error: "未能确认操作。请刷新状态后再试，不要重复确认。",
    phases: ["未开启", "正在接收", "已撤销", "授权已过期", "接收状态不可确认"],
  },
  "zh-Hant": {
    title: "接收遠端續簽憑證",
    intro: "僅接收已核對的傳送端同步的公開憑證鏈，沿用本機私鑰。",
    refresh: "重新整理接收狀態",
    endpoint: "接收位址（本機內網 IPv4 與連接埠）",
    label: "本機在傳送端顯示的名稱",
    senderCA: "傳送端的公開傳輸 CA 憑證",
    senderCertificate: "傳送端的公開用戶端憑證",
    review: "核對接收配對",
    compare: "請與傳送端核對傳輸憑證指紋。確認前不會開啟接收。",
    fingerprint: "傳送端身分指紋",
    service: "本機 HTTPS 服務",
    validity: "授權到期",
    previous: "目前線上憑證指紋",
    pairedLeaf: "配對時的憑證指紋",
    listeningBoundary: "正在監聽續簽請求，不代表新憑證已生效。",
    expiredBoundary:
      "這次配對已到期，不會更換本機正在使用的 HTTPS 憑證。如需繼續同步，請重新整理狀態、撤銷舊授權，再核對並確認傳送端。",
    enable: "確認並啟用接收",
    revoke: "撤銷接收授權",
    revokeReview: "撤銷後舊傳送端無法連線，本機仍保有已啟用的憑證。",
    export: "顯示配對資料",
    invitation: "配對資料",
    invitationHint: "僅交給已核對的傳送端管理員。資料含授權，不含私鑰。",
    cancel: "取消",
    error: "無法確認操作。請重新整理狀態後再試，不要重複確認。",
    phases: ["未啟用", "正在接收", "已撤銷", "授權已過期", "接收狀態無法確認"],
  },
  "lzh-Hant": {
    title: "納彼端續簽之憑證",
    intro: "惟納已核之授方所遣公憑證鏈，仍用本機私鑰。",
    refresh: "再察受證之狀",
    endpoint: "受證處（本機內網 IPv4 及埠）",
    label: "授端所見本機之名",
    senderCA: "授端傳輸之公 CA 憑證",
    senderCertificate: "授端之公客端憑證",
    review: "核受證之配",
    compare: "與授端核其傳輸憑證指紋；未允，不啟。",
    fingerprint: "授端之指紋",
    service: "本機 HTTPS 之用",
    validity: "所許之限",
    previous: "今用憑證之指紋",
    pairedLeaf: "配時憑證之指紋",
    listeningBoundary: "正在候納續證，未可據此謂新證已用。",
    expiredBoundary:
      "配期既終，本機在用之 HTTPS 憑證不易。欲續受者，宜再察其狀，撤故許，而核允授端。",
    enable: "允而啟受",
    revoke: "撤受證之許",
    revokeReview: "許既撤，舊授端不得通；本機仍用所啟之憑證。",
    export: "示配對之據",
    invitation: "配對之據",
    invitationHint: "惟授已核之管理者。據有授權，無私鑰。",
    cancel: "止",
    error: "舉措未明，宜先再察，勿重允。",
    phases: ["未啟", "受證中", "已撤", "所許已逾期", "受證之狀未明"],
  },
  en: {
    title: "Receive renewed certificates",
    intro:
      "Accept public certificate chains only from a verified sender. This Happy keeps its own private key.",
    refresh: "Refresh receiver status",
    endpoint: "Receiver address (local private IPv4 and port)",
    label: "This instance’s name on the sender",
    senderCA: "Sender’s public transport CA certificate",
    senderCertificate: "Sender’s public client certificate",
    review: "Review receiving pair",
    compare:
      "Compare the transport certificate fingerprint with the sender. The receiver stays off until you confirm.",
    fingerprint: "Sender identity fingerprint",
    service: "Local HTTPS service",
    validity: "Authorization expires",
    previous: "Current live certificate fingerprint",
    pairedLeaf: "Certificate fingerprint at pairing",
    listeningBoundary:
      "Listening for renewals does not confirm that a new certificate is in use.",
    expiredBoundary:
      "Expiry does not change the HTTPS certificate in use. To resume syncing, refresh the receiver status, revoke the old pairing, and review and confirm the sender again.",
    enable: "Confirm and enable receiver",
    revoke: "Revoke receiver authorization",
    revokeReview:
      "The old sender will no longer connect. This Happy keeps the certificate already in use.",
    export: "Show pairing details",
    invitation: "Pairing details",
    invitationHint:
      "Share only with the verified sending administrator. It contains a grant, not a private key.",
    cancel: "Cancel",
    error:
      "The action could not be confirmed. Refresh the status before trying again.",
    phases: [
      "Off",
      "Listening",
      "Revoked",
      "Authorization expired",
      "Receiver status unconfirmed",
    ],
  },
  fr: {
    title: "Recevoir les certificats renouvelés",
    intro:
      "Acceptez uniquement la chaîne publique d’un expéditeur vérifié. Cette instance conserve sa clé privée.",
    refresh: "Actualiser le statut",
    endpoint: "Adresse de réception (IPv4 privée locale et port)",
    label: "Nom de cette instance côté expéditeur",
    senderCA: "Certificat public de l’AC de transport de l’expéditeur",
    senderCertificate: "Certificat client public de l’expéditeur",
    review: "Vérifier l’association",
    compare:
      "Comparez l’empreinte avec l’expéditeur. La réception ne démarre qu’après confirmation.",
    fingerprint: "Empreinte de l’expéditeur",
    service: "Service HTTPS local",
    validity: "Expiration de l’autorisation",
    previous: "Empreinte du certificat en service",
    pairedLeaf: "Empreinte du certificat lors de l’association",
    listeningBoundary:
      "Le récepteur écoute les renouvellements, sans confirmer qu’un nouveau certificat est en service.",
    expiredBoundary:
      "L’expiration ne change pas le certificat HTTPS en service. Pour reprendre la synchronisation, actualisez le statut, révoquez l’ancienne association, puis vérifiez et confirmez à nouveau l’expéditeur.",
    enable: "Confirmer et activer la réception",
    revoke: "Révoquer l’autorisation de réception",
    revokeReview:
      "L’ancien expéditeur ne pourra plus se connecter. Le certificat en service reste actif.",
    export: "Afficher les données d’association",
    invitation: "Données d’association",
    invitationHint:
      "Réservées à l’administrateur vérifié de l’expéditeur. Contient une autorisation, pas de clé privée.",
    cancel: "Annuler",
    error: "Action non confirmée. Actualisez le statut avant de réessayer.",
    phases: [
      "Désactivée",
      "À l’écoute",
      "Révoquée",
      "Autorisation expirée",
      "Statut non confirmé",
    ],
  },
  eo: {
    title: "Ricevi renovigitajn atestilojn",
    intro:
      "Akceptu nur publikan atestilĉenon de kontrolita sendanto. Ĉi tiu Happy konservas sian privatan ŝlosilon.",
    refresh: "Aktualigi la ricevan staton",
    endpoint: "Riceva adreso (loka privata IPv4 kaj pordo)",
    label: "Nomo de ĉi tiu instanco ĉe la sendanto",
    senderCA: "Publika CA-atestilo de la transporto de la sendanto",
    senderCertificate: "Publika klienta atestilo de la sendanto",
    review: "Kontroli la ricevan parigon",
    compare:
      "Komparu la fingrospuron kun la sendanto. Ricevado komenciĝas nur post konfirmo.",
    fingerprint: "Fingrospuro de la sendanto",
    service: "Loka HTTPS-servo",
    validity: "Fino de la rajtigo",
    previous: "Fingrospuro de la aktiva atestilo",
    pairedLeaf: "Atestila fingrospuro dum parigo",
    listeningBoundary:
      "Aŭskultado de renovigoj ne konfirmas, ke nova atestilo estas uzata.",
    expiredBoundary:
      "Eksvalidiĝo ne ŝanĝas la aktivan HTTPS-atestilon. Por rekomenci sinkronigon, aktualigu la staton, revoku la malnovan parigon, kaj kontrolu kaj konfirmu la sendanton denove.",
    enable: "Konfirmi kaj aktivigi ricevado",
    revoke: "Revoki la ricevan rajtigon",
    revokeReview:
      "La antaŭa sendanto ne plu konektiĝos. La aktiva atestilo restas.",
    export: "Montri la parigajn detalojn",
    invitation: "Parigaj detaloj",
    invitationHint:
      "Dividu nur kun la kontrolita sendanta administranto. Enhavas rajtigon, ne privatan ŝlosilon.",
    cancel: "Nuligi",
    error: "La ago ne estis konfirmita. Aktualigu la staton antaŭ reprovo.",
    phases: [
      "Malŝaltita",
      "Aŭskultas",
      "Revokita",
      "Rajtigo eksvalidiĝis",
      "Stato ne konfirmita",
    ],
  },
};
