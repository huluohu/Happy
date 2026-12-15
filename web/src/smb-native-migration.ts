import type { NativeSMBStatus } from "./smb-native-api.ts";
import { fileSHA256 } from "./file-browser-model.ts";
import type { Locale } from "./preferences.ts";

// Input is the closed, decoded /smb-local/status view. The transition changes
// transport and control capabilities, so compare those separately. The prefix
// keeps this public comparison code distinct from a native profile SHA-256.
export async function listenerCode(status: NativeSMBStatus) {
  const scope = JSON.stringify([
    "happy-smb-listener-v1",
    status.address,
    status.share,
    [...(status.additionalShares ?? [])].sort(),
    status.writableWorkspace ?? null,
    status.readOnly,
    status.signingRequired,
    status.encryptionRequired === true,
  ]);
  return "HAPPY-SMB-1-" + (await fileSHA256(new TextEncoder().encode(scope)));
}

export function validListenerCode(code: string) {
  return /^HAPPY-SMB-1-[0-9a-f]{64}$/.test(code);
}

type MigrationLabels = {
  title: string;
  limit: string;
  capture: string;
  original: string;
  verify: string;
  notShared: string;
  different: string;
  unavailable: string;
  matched: string;
};

export const migrationLabels: Record<Locale, MigrationLabels> = {
  "zh-Hans": {
    title: "核对现有 SMB 共享改用专属连接",
    limit:
      "停服前复制比较码（最多显示 3 秒）。重启并重新登录后，再输入原码核对地址、共享名、可写工作区、签名和加密要求。此码不是配置摘要，不验证目录、账号、权限或实际断开结果。",
    capture: "读取原共享模式并生成比较码",
    original: "迁移前的比较码（HAPPY-SMB-1-）",
    verify: "重新读取并核对专属连接",
    notShared: "未读到可暂停账号的旧共享模式，无法生成原比较码。",
    different: "监听范围或共享策略与原记录不同，未确认迁移一致。",
    unavailable: "未报告可按账号断开的专属监听，无法确认切换。",
    matched: "监听范围和共享策略一致，已提供按账号断开功能。未执行断开。",
  },
  "zh-Hant": {
    title: "核對現有 SMB 共用改用專屬連線",
    limit:
      "停服前複製比對碼（最多顯示 3 秒）。重新啟動並登入後，輸入原碼核對位址、共用名稱、可寫工作區、簽章和加密要求。此碼不是設定摘要，不驗證目錄、帳號、權限或實際中斷結果。",
    capture: "讀取原共用模式並產生比對碼",
    original: "移轉前的比對碼（HAPPY-SMB-1-）",
    verify: "重新讀取並核對專屬連線",
    notShared: "未讀到可暫停帳號的原共用模式，無法產生比對碼。",
    different: "監聽範圍或共用原則與原紀錄不同，未確認移轉一致。",
    unavailable: "未回報可按帳號中斷的專屬監聽，無法確認切換。",
    matched: "監聽範圍和共用原則相符，可按帳號中斷連線。未執行中斷。",
  },
  "lzh-Hant": {
    title: "驗 SMB 舊享改用分連",
    limit:
      "停服前錄比對碼（示不逾三秒）。重啟復登入，納舊碼以核址、共享之名、可寫之區、署名與加密。此非設定之摘要，不驗目錄、帳戶、權限及實斷與否。",
    capture: "讀舊共連之制，取比對碼",
    original: "改制前比對碼（HAPPY-SMB-1-）",
    verify: "重讀以核分連",
    notShared: "未見可暫停各戶之舊共連，不得取碼。",
    different: "監聽或共享之制異於舊錄，未可言合。",
    unavailable: "未報得逐戶斷連，未可言已易。",
    matched: "監聽與共享之制合舊錄，可逐戶斷連。未嘗實斷。",
  },
  en: {
    title: "Check a switch from shared to dedicated SMB connections",
    limit:
      "Record the comparison code before stopping Happy. It appears for up to 3 seconds. After restart and sign-in, enter it to compare the address, shares, writable workspace, signing and encryption. This is not a profile hash. It does not check directories, accounts, permissions or actual disconnections.",
    capture: "Read the shared listener and generate code",
    original: "Pre-migration code (HAPPY-SMB-1-)",
    verify: "Read again and check dedicated connections",
    notShared:
      "No shared listener with account pause was reported. No code generated.",
    different: "The listener or share settings differ from the original.",
    unavailable:
      "No dedicated listener with per-account disconnect was reported.",
    matched:
      "Listener and share settings match. Per-account disconnect is available. No disconnect was performed.",
  },
  fr: {
    title: "Vérifier le passage aux connexions SMB dédiées",
    limit:
      "Notez le code avant l’arrêt. Il reste visible au maximum 3 secondes. Après redémarrage et reconnexion, saisissez-le pour comparer l’adresse, les partages, l’espace accessible en écriture, la signature et le chiffrement. Ce code n’est pas l’empreinte du profil. Aucun contrôle des répertoires, comptes, droits ou déconnexions réelles.",
    capture: "Lire le mode partagé et générer un code",
    original: "Code avant migration (HAPPY-SMB-1-)",
    verify: "Relire et vérifier les connexions dédiées",
    notShared:
      "Aucune écoute partagée avec suspension par compte signalée. Aucun code généré.",
    different: "Les paramètres d’écoute ou de partage ont changé.",
    unavailable: "Aucune écoute dédiée avec déconnexion par compte signalée.",
    matched:
      "Paramètres d’écoute et de partage identiques. Déconnexion par compte disponible. Aucune déconnexion effectuée.",
  },
  eo: {
    title: "Kontroli transiron al apartaj SMB-konektoj",
    limit:
      "Notu la kodon antaŭ haltigo. Ĝi aperas dum maksimume 3 sekundoj. Post restartigo kaj ensaluto enigu ĝin por kompari adreson, komunaĵojn, skribeblan laborspacon, subskribon kaj ĉifradon. Tio ne estas haketo de la profilo. Dosierujoj, kontoj, rajtoj kaj efektivaj malkonektoj ne estas kontrolataj.",
    capture: "Legi la komunan reĝimon kaj generi kodon",
    original: "Kodo antaŭ transiro (HAPPY-SMB-1-)",
    verify: "Relegi kaj kontroli apartajn konektojn",
    notShared:
      "Neniu komuna aŭskultanto kun paŭzigo laŭ konto raportita. Neniu kodo generita.",
    different: "La agordoj pri aŭskultado aŭ komunigo ŝanĝiĝis.",
    unavailable: "Neniu aparta aŭskultanto kun malkonekto laŭ konto raportita.",
    matched:
      "La agordoj kongruas. Malkonekto laŭ konto disponeblas. Neniu malkonekto okazis.",
  },
};
