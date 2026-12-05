import { textBodyBytes } from "./http-text-model.ts";
import type {
  Spec,
  State,
  CertificateReport,
  CertificateInventoryReport,
} from "./api.ts";
export interface CertificateDownloadToken {
  name: string;
  version: number;
  sha256: string;
  expiresAt: number;
}
export function certificateDownloadCurrent(
  token: CertificateDownloadToken,
  state: Pick<State, "version" | "services">,
  now: number,
  active: boolean,
) {
  return (
    active &&
    now < token.expiresAt &&
    token.version === state.version &&
    state.services.some(
      (s) =>
        s.kind === "certificate" &&
        s.name === token.name &&
        s.certificateSHA256 === token.sha256,
    )
  );
}
export function configurationEvidence(spec: Spec) {
  const { httpText, ...rest } = spec;
  const result = {
    ...rest,
    ...(httpText
      ? {
          httpText: {
            version: httpText.version,
            status: httpText.status,
            bodyBytes: textBodyBytes(httpText.body),
          },
        }
      : {}),
  };
  delete result.certificatePEM;
  return result;
}
export function certificateHistory(
  state: Pick<State, "version" | "services" | "snapshots">,
  name: string,
) {
  if (!state.services.some((s) => s.kind === "certificate" && s.name === name))
    return [];
  const versions = new Map<number, { version: number; spec: Spec }[]>();
  for (const snapshot of state.snapshots) {
    if (
      !Number.isSafeInteger(snapshot.version) ||
      snapshot.version < 0 ||
      snapshot.version >= state.version
    )
      continue;
    for (const spec of snapshot.services) {
      if (
        spec.name !== name ||
        spec.kind !== "certificate" ||
        !spec.certificatePEM
      )
        continue;
      const entries = versions.get(snapshot.version) ?? [];
      entries.push({ version: snapshot.version, spec });
      versions.set(snapshot.version, entries);
    }
  }
  return [...versions.values()]
    .filter((v) => v.length === 1)
    .map((v) => v[0])
    .sort((a, b) => b.version - a.version);
}

export type CertificateInspection =
  | { source: "file"; filename: string; report: CertificateReport }
  | ({ source: "inventory" } & CertificateInventoryReport);
