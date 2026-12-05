import test from "node:test";
import assert from "node:assert/strict";
import {
  decodeStorageCapacity,
  formatStorageBytes,
  filesystemOccupancyPercent,
} from "../src/storage-capacity-model.ts";
const sample = () => ({
  schema: 1,
  target: "management_data",
  status: "observed",
  sampledAt: "2026-11-17T12:34:56.123456789Z",
  capacity: {
    totalBytes: "18446744073709551615",
    freeBytes: "9223372036854775808",
    availableBytes: "0",
    readOnly: false,
  },
  securityAssessment: "not_performed",
});
test("strict detached uint64 sample, exact maximum and bounded occupancy", () => {
  const source = sample(),
    copy = decodeStorageCapacity(source);
  assert.deepEqual(copy, source);
  source.capacity.totalBytes = "1";
  assert.equal(
    copy.status === "observed" && copy.capacity.totalBytes,
    "18446744073709551615",
  );
  assert.equal(
    filesystemOccupancyPercent("18446744073709551615", "9223372036854775808"),
    49.99,
  );
  assert.equal(filesystemOccupancyPercent("1", "0"), 100);
  assert.equal(filesystemOccupancyPercent("1", "1"), 0);
});
test("reject missing, extra, aliased, null, arrays and wrong fixed contract", () => {
  for (const bad of [
    null,
    [],
    {},
    { ...sample(), Schema: 1 },
    { ...sample(), path: "/private" },
    { ...sample(), schema: "1" },
    { ...sample(), schema: 2 },
    { ...sample(), target: "other" },
    { ...sample(), securityAssessment: "verified" },
  ])
    assert.throws(() => decodeStorageCapacity(bad));
  for (const key of Object.keys(sample())) {
    const bad: Record<string, unknown> = sample();
    delete bad[key];
    assert.throws(() => decodeStorageCapacity(bad), key);
  }
  for (const bad of [
    null,
    [],
    {},
    { ...sample().capacity, extra: 1 },
    { ...sample().capacity, ReadOnly: false },
    { ...sample().capacity, readOnly: 0 },
  ])
    assert.throws(() => decodeStorageCapacity({ ...sample(), capacity: bad }));
});
test("canonical nonzero ordered uint64 only, never coerce JSON numbers", () => {
  for (const value of [
    0,
    1,
    9007199254740992,
    null,
    "",
    "-1",
    "+1",
    "01",
    "1.0",
    "1e3",
    " 1",
    "1 ",
    "18446744073709551616",
    "9".repeat(1000),
  ]) {
    for (const key of ["totalBytes", "freeBytes", "availableBytes"])
      assert.throws(() =>
        decodeStorageCapacity({
          ...sample(),
          capacity: { ...sample().capacity, [key]: value },
        }),
      );
    assert.throws(() => formatStorageBytes(value as string));
  }
  for (const capacity of [
    { totalBytes: "0", freeBytes: "0", availableBytes: "0", readOnly: false },
    { totalBytes: "1", freeBytes: "2", availableBytes: "0", readOnly: false },
    { totalBytes: "2", freeBytes: "1", availableBytes: "2", readOnly: false },
  ])
    assert.throws(() => decodeStorageCapacity({ ...sample(), capacity }));
});
test("valid UTC calendar timestamps only", () => {
  for (const sampledAt of [
    "",
    123,
    "2026-02-30T00:00:00Z",
    "2026-11-17",
    "2026-11-17T25:00:00Z",
    "2026-11-17T00:00:00+00:00",
    "2026-11-17T00:00:00.1234567890Z",
    "2026-11-17t00:00:00z",
  ])
    assert.throws(() => decodeStorageCapacity({ ...sample(), sampledAt }));
  decodeStorageCapacity({ ...sample(), sampledAt: "2024-02-29T00:00:00Z" });
});
test("closed status/reason union has no unsupported capacity or fabricated metrics", () => {
  const base: Record<string, unknown> = sample();
  delete base.capacity;
  for (const [status, reasons] of [
    ["unsupported", ["platform_unsupported", "filesystem_unsupported"]],
    ["unavailable", ["observation_failed", "invalid_observation"]],
  ] as const) {
    for (const reason of reasons) {
      const parsed = decodeStorageCapacity({ ...base, status, reason });
      assert.ok(!("capacity" in parsed));
    }
    for (const reason of [
      undefined,
      "unknown",
      status === "unsupported" ? "observation_failed" : "platform_unsupported",
    ])
      assert.throws(() => decodeStorageCapacity({ ...base, status, reason }));
    assert.throws(() =>
      decodeStorageCapacity({ ...sample(), status, reason: reasons[0] }),
    );
  }
  assert.throws(() =>
    decodeStorageCapacity({ ...sample(), reason: "observation_failed" }),
  );
  assert.throws(() => decodeStorageCapacity({ ...sample(), status: "busy" }));
});
test("BigInt byte formatter pins units without Number rounding", () => {
  for (const [value, display] of [
    ["0", "0 B"],
    ["1", "1 B"],
    ["1023", "1023 B"],
    ["1024", "1 KiB"],
    ["1536", "1.5 KiB"],
    ["1048576", "1 MiB"],
    ["1073741824", "1 GiB"],
    ["1099511627776", "1 TiB"],
    ["18446744073709551615", "16777215.99 TiB"],
  ])
    assert.equal(formatStorageBytes(value!), display);
});
