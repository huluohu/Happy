import type { Spec } from "./api.ts";

type PublicRow = Pick<Spec, "name" | "kind" | "enabled" | "certificateSHA256">;
const hash = /^[a-f0-9]{64}$/;
export type CertificateCompareRef = {
  name: string;
  enabled: boolean;
  bundleSHA256: string;
};
export type CertificateCompareSide = CertificateCompareRef & {
  firstSHA256: string;
  notBefore: string;
  notAfter: string;
  names: string[];
};
export function compareCertificateRef(
  row: PublicRow,
): CertificateCompareRef | null {
  if (
    row.kind !== "certificate" ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(row.name) ||
    typeof row.enabled !== "boolean" ||
    typeof row.certificateSHA256 !== "string" ||
    !hash.test(row.certificateSHA256)
  )
    return null;
  return {
    name: row.name,
    enabled: row.enabled,
    bundleSHA256: row.certificateSHA256,
  };
}
const object = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null;
const stamp = (v: unknown): v is string =>
  typeof v === "string" &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(v) &&
  Number.isFinite(Date.parse(v));
function names(v: unknown, max: number): v is string[] {
  return (
    Array.isArray(v) &&
    v.length <= 128 &&
    v.every((s) => typeof s === "string" && s.length <= max)
  );
}
export function pairedCertificateRow(
  row: PublicRow,
  revision: number,
  value: unknown,
): CertificateCompareSide | null {
  const expected = compareCertificateRef(row),
    response = object(value);
  if (
    !expected ||
    !response ||
    !Number.isSafeInteger(revision) ||
    revision < 0 ||
    response.version !== revision ||
    response.name !== expected.name ||
    response.enabled !== expected.enabled
  )
    return null;
  const report = object(response.report);
  if (
    !report ||
    report.sha256 !== expected.bundleSHA256 ||
    !Array.isArray(report.certificates) ||
    report.certificates.length < 1 ||
    report.certificates.length > 8
  )
    return null;
  const first = object(report.certificates[0]);
  if (
    !first ||
    typeof first.sha256 !== "string" ||
    !hash.test(first.sha256) ||
    !stamp(first.notBefore) ||
    !stamp(first.notAfter) ||
    Date.parse(first.notBefore) > Date.parse(first.notAfter) ||
    !names(first.dnsNames, 253) ||
    !names(first.ipAddresses, 64)
  )
    return null;
  return {
    ...expected,
    firstSHA256: first.sha256,
    notBefore: first.notBefore,
    notAfter: first.notAfter,
    names: [...first.dnsNames, ...first.ipAddresses],
  };
}
