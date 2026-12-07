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
