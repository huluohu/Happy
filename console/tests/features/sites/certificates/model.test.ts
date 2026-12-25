import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  certificates,
  certificateProblem,
  exportCertificate,
  inspectCertificate,
  parseCertificateReport,
  previewCertificate,
} from "../../../../src/features/sites/certificates/model";
import type { StoredSpec } from "../../../../src/features/services/model";

afterEach(() => vi.unstubAllGlobals());

const json = (value: unknown, headers: Record<string, string> = {}) =>
  vi.fn(
    async () => new Response(JSON.stringify(value), { status: 200, headers }),
  );

describe("the inventory", () => {
  it("is the certificate-kind services, and nothing else", () => {
    const list = certificates({
      services: [
        {
          kind: "certificate",
          name: "nas",
          enabled: true,
          certificateSHA256: "a".repeat(64),
        },
        {
          kind: "http",
          name: "site",
          listen: "127.0.0.1:18080",
          target: "127.0.0.1:19090",
          enabled: false,
        },
        {
          name: "old",
          listen: "127.0.0.1:18110",
          target: "127.0.0.1:19110",
          enabled: false,
        },
      ] as unknown as StoredSpec[],
    });
    expect(list.map((entry) => entry.name)).toEqual(["nas"]);
    expect(list[0]).toMatchObject({ enabled: true, sha256: "a".repeat(64) });
    expect(() =>
      certificates({
        services: [
          { kind: "certificate", name: "x", enabled: false },
        ] as unknown as StoredSpec[],
      }),
    ).toThrow("certificate_invalid");
  });
});

describe("the report", () => {
  const report = {
    sha256: "a".repeat(64),
    observedAt: "2026-12-25T00:00:00Z",
    certificates: [
      {
        sha256: "b".repeat(64),
        subject: "CN=nas.example.com",
        issuer: "CN=Happy",
        serial: "01",
        dnsNames: ["nas.example.com"],
        ipAddresses: [],
        signatureAlgorithm: "sha256WithRSAEncryption",
        publicKeyAlgorithm: "RSA",
        isCA: false,
        notBefore: "2026-01-01T00:00:00Z",
        notAfter: "2027-01-01T00:00:00Z",
        timeStatus: "valid",
      },
    ],
    hostnameStatus: "matched",
    chainStatus: "linked",
    currentlyValid: true,
    renewalWindow: { startsAt: "2026-11-01T00:00:00Z", status: "inside" },
  };
  it("is read strictly, every field the server sends", () => {
    expect(parseCertificateReport(report)).toMatchObject({
      chainStatus: "linked",
      hostnameStatus: "matched",
      currentlyValid: true,
    });
    expect(parseCertificateReport(report).renewalWindow).toMatchObject({
      status: "inside",
    });
    const broken = { ...report, certificates: [] } as Record<string, unknown>;
    delete broken.hostnameStatus;
    expect(() => parseCertificateReport(broken)).toThrow("certificate_invalid");
  });
  it("is asked with one material and an optional hostname", async () => {
    const fetchMock = vi.fn(
      async () => new Response(JSON.stringify(report), { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await inspectCertificate({ pem: "PEM", hostname: "nas.example.com" });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({ pem: "PEM", hostname: "nas.example.com" });
    await inspectCertificate({ der: "QUJD" });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({ der: "QUJD" });
  });
});

describe("the import preview", () => {
  it("sends the material and the deployment switch, and reads the plan back", async () => {
    const fetchMock = json({
      id: "p-1",
      version: 4,
      before: null,
      after: {
        kind: "certificate",
        name: "nas",
        enabled: true,
        certificatePEM: "PEM",
        certificateSHA256: "a".repeat(64),
      },
      expires: "2026-12-25T10:10:00Z",
    });
    vi.stubGlobal("fetch", fetchMock);
    const plan = await previewCertificate({
      name: "nas",
      pem: "PEM",
      enabled: true,
    });
    expect(plan).toMatchObject({ id: "p-1" });
    expect(plan.after).toMatchObject({ kind: "certificate", name: "nas" });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({ name: "nas", pem: "PEM", enabled: true });
  });
});

describe("the export", () => {
  it("brings the PEM file back with the server's own name", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response("-----BEGIN CERTIFICATE-----", {
            status: 200,
            headers: {
              "Content-Type": "application/x-pem-file",
              "Content-Disposition":
                'attachment; filename="happy-nas-v4-abcdef123456.pem"',
            },
          }),
      ),
    );
    const file = await exportCertificate({
      name: "nas",
      sha256: "a".repeat(64),
      version: 4,
    });
    expect(file.filename).toBe("happy-nas-v4-abcdef123456.pem");
    expect(file.content).toContain("BEGIN CERTIFICATE");
  });
});

describe("what a refusal says", () => {
  it("names the codes the interface has words for", () => {
    expect(certificateProblem(new ApiError(429, "certificate_busy"))).toBe(
      "common.error.busy",
    );
    expect(certificateProblem(new ApiError(400, "certificate_chain"))).toBe(
      "sites.certificates.error.chain",
    );
    expect(certificateProblem(new ApiError(409, "config_conflict"))).toBe(
      "services.error.plan_expired",
    );
    expect(certificateProblem(new Error("x"))).toBe("common.error.generic");
  });
});
