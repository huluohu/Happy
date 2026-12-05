# Inspector projection fixture provenance

The three JSON files are source-aligned static projections, not captured native executions. They pin the actual `RecoveryInspection` / `StateInspection` JSON fields and blocker ordering in `internal/core/recovery_inspection.go` at BASE 2889600881c8683418a6ba7ba8fe383e44e0ab1e.

Source SHA256: 58434e80370940dca5322acfc0aed867d60928c401485500e782dcbcd6ef7590

For enrolled Schema17 source=candidate with two services (one enabled), a single historical unknown job, an interrupted running job, or a retained unknown plus a later succeeded job each projects to unresolvedJobs=1. Only running and unknown contribute to that count; successful later history does not erase unknown. Thus the safe projections are intentionally identical. Synthetic private job data is not reconstructed, altered, deleted or fed to the product. Actual native inspector execution remains pending target authorization; the adapter does not import product core.
