import assert from "node:assert/strict";
import test from "node:test";
import { decodeDockerResourceSample } from "../src/docker-model.ts";

const sample = {
  target: "approved",
  containerId: "a".repeat(64),
  stateSHA256: "b".repeat(64),
  sampledAt: "2026-11-27T17:55:00Z",
};

test("resource sample keeps missing metrics distinct from zero and rejects raw metadata", () => {
  assert.deepEqual(decodeDockerResourceSample(sample), sample);
  assert.deepEqual(
    decodeDockerResourceSample({
      ...sample,
      memoryUsageBytes: 0,
      memoryLimitBytes: 50,
      pids: 0,
    }),
    { ...sample, memoryUsageBytes: 0, memoryLimitBytes: 50, pids: 0 },
  );
  for (const invalid of [
    { ...sample, pids: -1 },
    { ...sample, memoryLimitBytes: Number.MAX_SAFE_INTEGER + 1 },
    { ...sample, networks: {} },
    { ...sample, sampledAt: "latest" },
  ])
    assert.throws(() => decodeDockerResourceSample(invalid));
});

test("Docker CPU projection allows zero and over one core but rejects unbounded values", () => {
  for (const cpuPercentHundredths of [0, 15000])
    assert.equal(
      decodeDockerResourceSample({ ...sample, cpuPercentHundredths })
        .cpuPercentHundredths,
      cpuPercentHundredths,
    );
  for (const cpuPercentHundredths of [-1, 1.25, 40960001, null])
    assert.throws(() =>
      decodeDockerResourceSample({ ...sample, cpuPercentHundredths }),
    );
});

test("Engine health reports only starting, healthy or unhealthy", () => {
  assert.equal(decodeDockerResourceSample(sample).healthStatus, undefined);
  for (const healthStatus of ["starting", "healthy", "unhealthy"])
    assert.equal(
      decodeDockerResourceSample({ ...sample, healthStatus }).healthStatus,
      healthStatus,
    );
  for (const healthStatus of ["none", "up", { status: "healthy" }, null])
    assert.throws(() =>
      decodeDockerResourceSample({ ...sample, healthStatus }),
    );
});

test("Docker network totals retain a complete measured pair but never an interface map", () => {
  const valid = { ...sample, networkRxBytes: 750, networkTxBytes: 0 };
  assert.deepEqual(decodeDockerResourceSample(valid), valid);
  for (const invalid of [
    { ...sample, networkRxBytes: 750 },
    { ...sample, networkTxBytes: 0 },
    { ...valid, networkRxBytes: -1 },
    { ...valid, networkTxBytes: Number.MAX_SAFE_INTEGER + 1 },
    { ...valid, networkRxBytes: null },
    { ...valid, networks: { eth0: {} } },
  ])
    assert.throws(() => decodeDockerResourceSample(invalid));
});

test("block I/O totals are optional, paired, and cannot reveal host devices", () => {
  const valid = { ...sample, blockReadBytes: 524288, blockWriteBytes: 0 };
  assert.deepEqual(decodeDockerResourceSample(valid), valid);
  for (const malformed of [
    { ...sample, blockReadBytes: 0 },
    { ...sample, blockWriteBytes: 0 },
    { ...valid, blockReadBytes: Number.MAX_SAFE_INTEGER + 1 },
    { ...valid, blockWriteBytes: -1 },
    { ...valid, blockWriteBytes: "0" },
    { ...valid, major: 8 },
  ]) {
    assert.throws(() => decodeDockerResourceSample(malformed));
  }
});
