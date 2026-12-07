import type { Locale } from "./preferences";

type Labels = readonly [string, string, string, string, string, string];
export const frontendPairMappingCopy: Record<Locale, Labels> = {
  "zh-Hans": [
    "证书同步目录",
    "确认后，大喜会将证书及配套私钥同步到此目录。暂停续签也会停止同步。",
    "等待同步",
    "已同步",
    "未切换，保留原证书",
    "同步结果未确认",
  ],
  "zh-Hant": [
    "憑證同步目錄",
    "確認後，大喜會將憑證及配套私鑰同步至此目錄。暫停續簽也會停止同步。",
    "等待同步",
    "已同步",
    "未切換，保留原憑證",
    "同步結果未確認",
  ],
  "lzh-Hant": [
    "憑證同步之目錄",
    "許之後，大喜以憑證及其私鑰同步於此。止續簽，亦止同步。",
    "俟同步",
    "已同步",
    "未更易，仍用舊憑證",
    "同步之果未明",
  ],
  en: [
    "Certificate sync directory",
    "Confirm to sync the certificate and matching private key to this directory. Pausing renewal also stops sync.",
    "Waiting to sync",
    "Synced",
    "Not switched; previous certificate kept",
    "Sync outcome unconfirmed",
  ],
  fr: [
    "Dossier de synchronisation du certificat",
    "Confirmez pour synchroniser le certificat et sa clé privée dans ce dossier. Suspendre le renouvellement suspend aussi la synchronisation.",
    "Synchronisation en attente",
    "Synchronisé",
    "Pas de bascule, ancien certificat conservé",
    "Résultat de la synchronisation non confirmé",
  ],
  eo: [
    "Dosierujo por sinkronigi la atestilon",
    "Konfirmu por sinkronigi la atestilon kaj ĝian privatan ŝlosilon al ĉi tiu dosierujo. Paŭzigo de renovigo ankaŭ haltigas sinkronigon.",
    "Atendante sinkronigon",
    "Sinkronigita",
    "Sen ŝanĝo; la antaŭa atestilo restas",
    "La sinkroniga rezulto ne estas konfirmita",
  ],
};

export const frontendPairHandoffCopy: Record<Locale, Labels> = {
  "zh-Hans": [
    "接收端 Happy",
    "确认仅在这次续签后向此实例同步公开证书链；不传输私钥。",
    "等待本次续签",
    "新证书已生效",
    "未发送证书",
    "远端生效未确认，不会自动重发",
  ],
  "zh-Hant": [
    "接收端 Happy",
    "確認僅在本次續簽後向此實例同步公開憑證鏈；不傳輸私鑰。",
    "等候本次續簽",
    "新憑證已生效",
    "未傳送憑證",
    "遠端生效未確認，不會自動重送",
  ],
  "lzh-Hant": [
    "受憑證之大喜",
    "許此番續簽後以公憑證鏈授此端，不傳私鑰。",
    "俟此番續簽",
    "新憑證已用",
    "未遣憑證",
    "彼端用否未明，不自重遣",
  ],
  en: [
    "Receiving Happy instance",
    "Confirm that only the public certificate chain is sent to this instance after this renewal. No private key is transferred.",
    "Waiting for this renewal",
    "New certificate live",
    "Certificate not sent",
    "Remote activation unconfirmed; no automatic resend",
  ],
  fr: [
    "Instance Happy destinataire",
    "Confirmez l’envoi de la seule chaîne publique à cette instance après ce renouvellement. Aucune clé privée ne sera transmise.",
    "En attente de ce renouvellement",
    "Nouveau certificat en service",
    "Certificat non envoyé",
    "Activation distante non confirmée, aucun renvoi automatique",
  ],
  eo: [
    "Ricevanta instanco de Happy",
    "Konfirmu sendon de nur la publika atestilĉeno al ĉi tiu instanco post ĉi tiu renovigo. Neniu privata ŝlosilo estas sendata.",
    "Atendante ĉi tiun renovigon",
    "La nova atestilo estas aktiva",
    "Atestilo ne sendita",
    "Fora aktivigo ne konfirmita; neniu aŭtomata resendo",
  ],
};
