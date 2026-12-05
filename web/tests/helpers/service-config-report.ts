import { readFileSync } from "node:fs";
export function reportDocument(names = ["alpha"], version = 7) {
  return {
    format: "happy-authorized-service-config",
    formatVersion: 1,
    generatedAt: "2026-11-16T12:00:00Z",
    version,
    names,
    services: names.map((name) => ({
      name,
      listen: "127.0.0.1:80",
      target: "",
      enabled: false,
    })),
    purpose: "review-and-migration-preparation",
    restorable: false,
    dependenciesIncluded: false,
  };
}
export const goReportText = readFileSync(
  new URL(
    "../fixtures/service-config-projection.json.fixture",
    import.meta.url,
  ),
  "utf8",
);
