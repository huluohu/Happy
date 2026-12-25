import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  fetchStorageCapacity,
  formatBytes,
  parseStorageReport,
  storageProblem,
} from "../../../../src/features/files/storage/model";

afterEach(() => vi.unstubAllGlobals());

const report = {
  schema: 1,
  target: "management_data",
  status: "observed",
  sampledAt: "2026-12-25T00:00:00Z",
  capacity: {
    totalBytes: "2000398934016",
    freeBytes: "1800398934016",
    availableBytes: "1800398934016",
    readOnly: false,
  },
  securityAssessment: "not_performed",
};

describe("the capacity report", () => {
  it("is read strictly, bytes as decimal strings", () => {
    expect(parseStorageReport(report)).toMatchObject({
      target: "management_data",
      status: "observed",
    });
    expect(parseStorageReport(report).capacity?.totalBytes).toBe(
      "2000398934016",
    );
    const broken = {
      ...report,
      capacity: { ...report.capacity, totalBytes: 2 },
    };
    expect(() => parseStorageReport(broken)).toThrow("storage_invalid");
  });

  it("is fetched with the session's stamps", async () => {
    const fetchMock = vi.fn(
      async () => new Response(JSON.stringify(report), { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await fetchStorageCapacity();
    const [path, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(path).toBe("/api/storage/capacity");
    expect(init.method).toBe("GET");
  });

  it("formats decimal byte counts for people", () => {
    expect(formatBytes("512")).toBe("512 B");
    expect(formatBytes("4096")).toBe("4.10 KB");
    expect(formatBytes("2000398934016")).toBe("2.00 TB");
  });

  it("says what a refusal means", () => {
    expect(storageProblem(new ApiError(429, "storage_capacity_busy"))).toBe(
      "common.error.busy",
    );
    expect(storageProblem(new ApiError(403, "forbidden"))).toBe(
      "files.storage.error.forbidden",
    );
  });
});
