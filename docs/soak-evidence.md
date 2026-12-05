# Offline soak evidence continuity check

This standalone operator tool only reads two explicit immutable UTF-8 JSON exports. It does not start Happy, contact or inspect a runtime, sample or attest actual measurements, launch a workload, change defaults, or pass the 72-hour/no-unbounded-growth acceptance requirement. Feed it clean synthetic or separately collected approved evidence, never raw logs, credentials, request bodies or production state.

```sh
python3 scripts/verify_soak_evidence.py --expected owned-expectation.json --trace owned-trace.json
```

The expectation is written independently of the collector by the authorized operator. It pins `schema: 1`, a fresh opaque `runId` (32 lowercase hex), `revision` (40 lowercase hex), `artifactSha256` (64 lowercase hex, executable or selected archive), `mode` (`native` or `compose`), `imageId` (null for native, exact `sha256:<64-hex>` for Compose), and `cadenceMs`/`maxGapMs` (integers). The checker compares declared evidence to the expectation; it does not hash or attest the deployed process. That binding is a separate collector responsibility. The expectation is at most 4 KiB, trace at most 16 MiB/12,000 rows, both regular finite files with no final-path symlink. The format permits cadence 30–300 s, gaps no greater than twice cadence and never >300 s; measured intervals must be at least half the declared cadence. These are validator input limits, not production load or capacity claims.

The trace's only keys are `schema: 1` and `samples`. Each row must contain precisely:

- `sequence` starting at 0 without skips and `elapsedMs` starting at 0, from one monotonic observation clock.
- The same `runId`, `revision`, `artifactSha256`, `mode` and `imageId` as the trusted expectation.
- An `identity` object with one fixed `bootId` (canonical lowercase UUID), positive `pid` and `processStartTicks` from OS process birth; `containerId` (64 lowercase hex) and positive `containerStartUnixMs` in Compose, both null in native mode. These are continuity markers, not cryptographic proof against forged telemetry.
- `health: "ready"` and a `workloads` object with `authenticated_state`, `file_byte_match`, `scheduled_observation` and `public_assets`, each exactly `"ok"` for that sample window. Missing, unhealthy, interrupted or failed evidence is never counted.
- A `metrics` object with integers `postGcHeapBytes`, `fdCount`, `childCount` and `diskBytes`, each nonnegative and no greater than 2^63−1. `postGcHeapBytes` is the observed post-GC live heap, not RSS. Retain collector provenance separately; the checker does not derive or independently verify these measurements.

A well-formed contiguous span of at least 259,200,000 ms yields `status: "continuity-well-formed"` and always `growth: "not-assessed"`. Growth/redlines, process/runner custody, workload authenticity, exact artifact deployment, browser/device coverage and release acceptance are reviewed separately. A reported restart, changed run/process identity, missing sequence, or gap larger than the independently declared bound is rejected. This does not prove continuity between samples or detect fabricated or stitched records that claim the same identities and otherwise satisfy the schema. The tests use fabricated traces and do not run a soak or measure a device.
