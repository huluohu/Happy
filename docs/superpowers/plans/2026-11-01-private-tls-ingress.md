# Private TLS/WebSocket and loopback ingress qualification

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Qualify the existing verified upstream HTTPS and bounded WebSocket implementation with private-v1 and document/test explicit safe Docker ingress.
**Architecture:** Extend the existing disposable peer and actual authenticated Compose lifecycle. Synthetic ephemeral TLS private keys stay inside the test peer; only public certificates enter Happy. No production TLS listener, real credential provisioning, host firewall or public binding.
**Tech Stack:** Go standard library, Python lifecycle driver, existing Docker/Compose, existing locked images.
**Spec:** 2026-11-01-business-network-design.md and 2026-10-29-happy-tls-websocket.md; latest delegated scope authorizes isolated implementation/verification without another design approval.

## Global Constraints
- Keep all actual host publication bound127.0.0.1, no public network or production config changes.
- Do not operate the three old D-state peers or restart OrbStack/MySQL/Redis.
- No private key in product state, logs, archive or public TLS root input. Production listener TLS remains pending.
- Keep43High open; no repetitive scanning without relevant image change.

## Review Focus
- TLS roots/name/expiry negative paths after approval cannot create a successful listener.
- A private preview does not contact the target; approval/unknown result semantics survive failed TLS preflight.
- WebSocket origin/Host/source checks, secret header filtering, stop and deadline close both directions.
- Docker publication selects an interface/NAT source; do not widen management policy or assume original client identity.
- ARM64 and AMD64 emulation evidence must be separate from native x86/NAS qualification.

### Task1: Private HTTPS/WebSocket integration
- [x] Extend actual lifecycle assertions first for public root acquisition, no-contact preview, approved TLS trust/name/expired rejection, HTTPS bytes and secure-upstream WebSocket frames/source/origin refusal/stop/restart.
- [x] Run and observe the missing fixture capability failure before implementing the synthetic TLS/WS peer helpers.
- [x] Implement only fixture functions needed by these assertions; fix product behavior only after a reproducing failure.
- [x] Run full relevant native Go race and actual ARM64 Compose lifecycle; record result and commit.

### Task2: Explicit loopback-published business ingress
- [x] Read official Docker behavior and inspect actual disposable network NAT/interface selection. Use only loopback ephemeral host ports and isolated test resources.
- [x] Preserve management isolation. If direct multiple-network publication cannot meet the typed policy, document the concrete platform limit rather than permit management sources or wildcard service listeners.
- [ ] Add a usable operator-reviewed opt-in example only after actual positive/negative/source/stop/restart tests prove it; publication must be explicit and separate from the default Compose.
- [x] Keep platform-specific NAT and stronger remote publication pending when not verified.

### Task3: AMD64 and closure
- [x] Build current exact Dockerfile for linux/amd64; run initialization/persistence/network integration via existing emulation if available, state distinction.
- [x] Update CI to run the new integration assertion path, docs and all-module ledger; use existing independent final reviewer.
- [ ] Full relevant quality gates, clean-source archive build and versioned supported Library delivery if files change. No public push/release.

Ruling: reuse isolated feat/business-network worktree; it contains the complete delivered baseline and no uncommitted work. No separate code implementation agents. Existing core TLS/WS is implemented; this milestone tests its private-network composition, not a claim of downstream TLS/ACME completion.

## Checkpoint rulings

- Reused current isolated branch, not stable/visual worktrees. TLS/WS product code existed already; no production behavior was written to manufacture a RED. New fixture capability first failed with unsupported root mode; after fixture support actual integration passed. Initial post-fixture test wrongly assumed failed work must return non200; corrected to the existing typed200 failed job receipt contract, including spent approval/new-key and same receipt assertions.
- Native sandbox race command was rejected at loopback bind (operation not permitted), then the same authorized isolated test ran with correct execution permission and passed; the initial failure log remains. No automatic-review rejection or host configuration change.
- Explicit host127 publication yielded no valid route to the private listener under the current disjoint management/internal-business design. This remains a product deployment gap, not a passed positive feature. Do not weaken management/source policy, ship a nonfunctional ports example, or infer cross-platform route behavior from one engine. Next design must deliberately introduce a separate restricted ingress adapter/profile and independently verify source/NAT and management separation.
- Classic engine cannot overwrite the same runtime index digest with a second architecture. Official anonymous registry metadata was content-hash verified, proving AMD64 child1e1a2217 belongs to the shipped f6b08b09 index; test-only Dockerfile replaces only that index reference with its exact child. Default shipped Dockerfile unchanged; qualification will disclose this engine workaround.

Task1 complete:5875a74 plus final review fix pass; native race/actual ARM64 and AMD64 emulation positive/negative/stop/restart passed. Task2 remains partially complete: explicit loopback mapping characterization passed as a negative observation, positive ingress is a real unresolved feature gap; no safe production example fabricated. Task3 AMD exact-index attempt failed as recorded, verified-child equivalent source build and final emulation passed; source archive/versioned delivery is next bounded closure. No omitted review finding/minor.
