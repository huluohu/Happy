// Frozen read-only wire contract. No paths, device identity or custody assessment.
interface BaseReport {
  schema: 1;
  target: "management_data";
  sampledAt: string;
  securityAssessment: "not_performed";
}
export type StorageCapacityReport = BaseReport &
  (
    | {
        status: "observed";
        capacity: {
          totalBytes: string;
          freeBytes: string;
          availableBytes: string;
          readOnly: boolean;
        };
      }
    | {
        status: "unsupported";
        reason: "platform_unsupported" | "filesystem_unsupported";
      }
    | {
        status: "unavailable";
        reason: "observation_failed" | "invalid_observation";
      }
  );
const maxUint64 = 18446744073709551615n;
function invalid(): never {
  throw new Error("invalid_storage_capacity");
}
function uint64(value: unknown): bigint {
  if (
    typeof value !== "string" ||
    value.length > 20 ||
    !/^(0|[1-9][0-9]*)$/.test(value)
  )
    return invalid();
  const parsed = BigInt(value);
  if (parsed > maxUint64) return invalid();
  return parsed;
}
function record(value: unknown, keys: string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    return invalid();
  const own = Reflect.ownKeys(value);
  if (
    own.length !== keys.length ||
    own.some((key) => typeof key !== "string" || !keys.includes(key))
  )
    return invalid();
  return value as Record<string, unknown>;
}
export function decodeStorageCapacity(value: unknown): StorageCapacityReport {
  if (!value || typeof value !== "object" || Array.isArray(value))
    return invalid();
  const status = (value as Record<string, unknown>).status;
  const data = record(value, [
    "schema",
    "target",
    "status",
    "sampledAt",
    "securityAssessment",
    status === "observed" ? "capacity" : "reason",
  ]);
  if (
    data.schema !== 1 ||
    data.target !== "management_data" ||
    data.securityAssessment !== "not_performed"
  )
    return invalid();
  const stamp = data.sampledAt;
  if (
    typeof stamp !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(stamp)
  )
    return invalid();
  const time = new Date(stamp);
  if (
    !Number.isFinite(time.getTime()) ||
    time.toISOString().slice(0, 19) !== stamp.slice(0, 19)
  )
    return invalid();
  const base: BaseReport = {
    schema: 1,
    target: "management_data",
    sampledAt: stamp,
    securityAssessment: "not_performed",
  };
  if (status === "observed") {
    const c = record(data.capacity, [
      "totalBytes",
      "freeBytes",
      "availableBytes",
      "readOnly",
    ]);
    const total = uint64(c.totalBytes),
      free = uint64(c.freeBytes),
      available = uint64(c.availableBytes);
    if (
      total === 0n ||
      free > total ||
      available > free ||
      typeof c.readOnly !== "boolean"
    )
      return invalid();
    return {
      ...base,
      status,
      capacity: {
        totalBytes: c.totalBytes as string,
        freeBytes: c.freeBytes as string,
        availableBytes: c.availableBytes as string,
        readOnly: c.readOnly,
      },
    };
  }
  if (
    status === "unsupported" &&
    (data.reason === "platform_unsupported" ||
      data.reason === "filesystem_unsupported")
  )
    return { ...base, status, reason: data.reason };
  if (
    status === "unavailable" &&
    (data.reason === "observation_failed" ||
      data.reason === "invalid_observation")
  )
    return { ...base, status, reason: data.reason };
  return invalid();
}
export function formatStorageBytes(value: string): string {
  const bytes = uint64(value),
    units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let divisor = 1n,
    unit = 0;
  while (unit < units.length - 1 && bytes >= divisor * 1024n) {
    divisor *= 1024n;
    unit++;
  }
  const hundredths = (bytes * 100n) / divisor;
  const decimal = (hundredths % 100n)
    .toString()
    .padStart(2, "0")
    .replace(/0+$/, "");
  return `${hundredths / 100n}${decimal ? "." + decimal : ""} ${units[unit]}`;
}
export function filesystemOccupancyPercent(
  totalBytes: string,
  freeBytes: string,
): number {
  const total = uint64(totalBytes),
    free = uint64(freeBytes);
  if (!total || free > total) return invalid();
  // Only the bounded [0,10000] display integer crosses into Number.
  return Number(((total - free) * 10000n) / total) / 100;
}
