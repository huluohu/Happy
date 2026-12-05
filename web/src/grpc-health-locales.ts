import type { Locale } from "./preferences.ts";
import type { GRPCHealth } from "./grpc-health-api.ts";

export const grpcHealthCopy: Record<
  Locale,
  Record<GRPCHealth | "check" | "checking" | "failed", string>
> = {
  "zh-Hans": {
    check: "检查上游健康",
    checking: "正在检查上游",
    serving: "上游报告正常服务",
    not_serving: "上游报告不提供服务",
    unknown: "上游报告状态未知",
    unimplemented: "上游未实现标准健康检查",
    unavailable: "未收到有效的上游健康结果",
    failed: "未能执行检查，请确认当前配置和登录状态",
  },
  "zh-Hant": {
    check: "檢查上游健康",
    checking: "正在檢查上游",
    serving: "上游回報正常服務",
    not_serving: "上游回報不提供服務",
    unknown: "上游回報狀態不明",
    unimplemented: "上游未實作標準健康檢查",
    unavailable: "未收到有效的上游健康結果",
    failed: "未能執行檢查，請確認目前設定與登入狀態",
  },
  "lzh-Hant": {
    check: "驗上游康否",
    checking: "方驗上游",
    serving: "彼報可應",
    not_serving: "彼報不應",
    unknown: "彼報未明",
    unimplemented: "彼未具通用驗法",
    unavailable: "未獲可驗之報",
    failed: "驗未行，請核現設與所登入者",
  },
  en: {
    check: "Check upstream health",
    checking: "Checking upstream",
    serving: "Upstream reports serving",
    not_serving: "Upstream reports not serving",
    unknown: "Upstream reports unknown status",
    unimplemented: "Upstream does not implement standard health checking",
    unavailable: "No valid upstream health result",
    failed: "Check did not run. Verify the current configuration and session.",
  },
  fr: {
    check: "Vérifier l’état du serveur en amont",
    checking: "Vérification en cours",
    serving: "Le serveur se déclare disponible",
    not_serving: "Le serveur se déclare indisponible",
    unknown: "Le serveur indique un état inconnu",
    unimplemented: "Le serveur ne fournit pas la vérification standard",
    unavailable: "Aucun résultat de santé valide",
    failed:
      "Vérification impossible. Contrôlez la configuration et la session.",
  },
  eo: {
    check: "Kontroli sanstaton de la servilo",
    checking: "Kontrolante la servilon",
    serving: "La servilo raportas pretecon",
    not_serving: "La servilo raportas nepretecon",
    unknown: "La servilo raportas nekonatan staton",
    unimplemented: "La servilo ne disponigas norman sankontrolon",
    unavailable: "Neniu valida sanstato",
    failed: "La kontrolo ne okazis. Kontrolu la agordon kaj la seancon.",
  },
};
