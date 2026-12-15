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

export const frontendPairHandoffSeriesCopy: Record<
  Locale,
  readonly [string, string]
> = {
  "zh-Hans": [
    "确认后，连续两轮续签都向此实例同步公开证书链，不传输私钥。暂停续签会停止后续同步。",
    "前一轮未确认，未发送本轮证书。请先核对接收端在线证书，再恢复同步。",
  ],
  "zh-Hant": [
    "確認後，連續兩輪續簽都向此執行個體同步公開憑證鏈，不傳送私鑰。暫停續簽會停止後續同步。",
    "前一輪未確認，未傳送本輪憑證。請先核對接收端線上憑證，再恢復同步。",
  ],
  "lzh-Hant": [
    "許則連續二番續簽皆授此端公憑證鏈，不傳私鑰。止續簽，亦止後續之傳。",
    "前番未明，未遣今番之憑證。宜先校彼端所用憑證，而後復傳。",
  ],
  en: [
    "Send the public certificate chain to this instance after each of the next two renewals. No private key is transferred. Pausing stops future sync.",
    "Previous renewal unconfirmed; this certificate was not sent. Check the certificate the receiver is serving before resuming sync.",
  ],
  fr: [
    "Envoyez la chaîne publique à cette instance après chacun des deux prochains renouvellements, sans transférer de clé privée. Une pause arrête les synchronisations suivantes.",
    "Renouvellement précédent non confirmé ; ce certificat n’a pas été envoyé. Vérifiez le certificat en service côté destinataire avant de reprendre.",
  ],
  eo: [
    "Sendu la publikan atestilĉenon al ĉi tiu instanco post ĉiu el la venontaj du renovigoj, sen privata ŝlosilo. Paŭzo haltigas postan sinkronigon.",
    "Antaŭa renovigo ne konfirmita; ĉi tiu atestilo ne estis sendita. Kontrolu la aktivan atestilon ĉe la ricevanto antaŭ rekomenco.",
  ],
};

export const frontendPairHandoffRevokeCopy: Record<
  Locale,
  readonly [string, string, string]
> = {
  "zh-Hans": [
    "撤销远端同步",
    "只撤销以下接收端的同步授权。本机照常续签，远端保留当前证书。已经发出的请求不能撤回。",
    "同步已撤销",
  ],
  "zh-Hant": [
    "撤銷遠端同步",
    "只撤銷以下接收端的同步授權。本機照常續簽，遠端保留目前憑證。已送出的請求無法撤回。",
    "同步已撤銷",
  ],
  "lzh-Hant": [
    "撤彼端之同步",
    "惟撤此端之同步許可。本機仍續簽，彼端仍用現憑證。已遣者不可追。",
    "同步已撤",
  ],
  en: [
    "Revoke remote sync",
    "Revoke sync only for this receiver. Local renewal continues and the receiver keeps its current certificate. Requests already sent cannot be recalled.",
    "Sync revoked",
  ],
  fr: [
    "Révoquer la synchronisation distante",
    "Révoquez la synchronisation de ce seul destinataire. Le renouvellement local continue et le destinataire conserve son certificat actuel. Les demandes envoyées ne peuvent pas être rappelées.",
    "Synchronisation révoquée",
  ],
  eo: [
    "Revoki foran sinkronigon",
    "Revoku sinkronigon nur por ĉi tiu ricevanto. Loka renovigo daŭras kaj la ricevanto konservas sian nunan atestilon. Jam senditaj petoj ne povas esti revokitaj.",
    "Sinkronigo revokita",
  ],
};

export const frontendPairHandoffRecoveryCopy = {
  "zh-Hans": {
    "waiting-link": "证书尚未发送，等待接收端恢复。",
    "catch-up-expired": "已超过补发截止时间，不会再发送这张证书。",
    "catch-up-blocked":
      "补发已停止：当前证书、前一张证书或同步授权不再符合条件。",
    "dispatch-unknown": "已进入发送阶段，但尚未确认接收结果。只核对，不重发。",
  },
  "zh-Hant": {
    "waiting-link": "憑證尚未傳送，等待接收端恢復。",
    "catch-up-expired": "已超過補傳截止時間，不會再傳送這張憑證。",
    "catch-up-blocked":
      "補傳已停止：目前憑證、上一張憑證或同步授權不再符合條件。",
    "dispatch-unknown": "已進入傳送階段，但尚未確認接收結果。只查證，不重傳。",
  },
  "lzh-Hant": {
    "waiting-link": "憑證未傳，俟受端復通。",
    "catch-up-expired": "補傳之期已逾，此憑證不復遣。",
    "catch-up-blocked": "憑證或受端之許已異，止補傳。",
    "dispatch-unknown": "已入傳程，受證未明。惟核之，不再傳。",
  },
  en: {
    "waiting-link": "Not sent. Waiting for the receiver to become ready.",
    "catch-up-expired":
      "The catch-up deadline has expired. This certificate will not be sent.",
    "catch-up-blocked":
      "Catch-up blocked: the certificate, its predecessor, or the permission is no longer eligible.",
    "dispatch-unknown":
      "Dispatch started but receipt is unconfirmed. Happy checks only and will not resend.",
  },
  fr: {
    "waiting-link": "Non envoyé. En attente du destinataire.",
    "catch-up-expired":
      "Le délai de rattrapage a expiré. Ce certificat ne sera pas envoyé.",
    "catch-up-blocked":
      "Rattrapage bloqué : le certificat, son prédécesseur ou l’autorisation n’est plus valable.",
    "dispatch-unknown":
      "Envoi engagé, réception non confirmée. Vérification seule, sans renvoi.",
  },
  eo: {
    "waiting-link": "Ne sendita. Atendante la ricevilon.",
    "catch-up-expired":
      "La limtempo de rekapto pasis. Ĉi tiu atestilo ne estos sendita.",
    "catch-up-blocked":
      "Rekapto blokita: la atestilo, ĝia antaŭulo aŭ la permeso ne plu taŭgas.",
    "dispatch-unknown":
      "Sendo komenciĝis, sed ricevo ne estas konfirmita. Nur kontrolo, sen resendo.",
  },
} as const;
