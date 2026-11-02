# Restricted loopback ingress implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Actual loopback host access through a fixed ingress adapter into an approved Happy private service.
**Architecture:** Optional HAProxy TCP profile on a separate ingress bridge and existing business bridge; immutable target, exact source ACL, no management bridge; existing owner gateway retains backend authority.
**Tech Stack:** Existing Go/Vue core unchanged, official supported HAProxy LTS, Docker Compose, Python real socket tests.
**Spec:** docs/superpowers/specs/2026-11-01-loopback-ingress-design.md

## Global Constraints
- Host binds127.0.0.1 only; no public/VPN/firewall/daemon change or real credentials.
- Never operate old3peers/MySQL/Redis/OrbStack. Only own disposable resources.
- No dynamic targets, admin sockets, PROXY/XFF trust, state volume or private key in adapter.
- All business service activation remains existing typed preview/execute; default Compose unchanged.

## Review Focus
- NAT identity and multi-interface routing cannot accidentally admit a peer or management endpoint.
- Header/body/path/absolute URI/CONNECT cannot select another target or leak management secrets.
- Expiry/stop/target change/restart close real tunneled streams without approval replay.
- Queue/retry/log/container defaults cannot create unbounded state or expose data.
- A new C component needs truthful package-scan/license/version scope, not a reused ARM Happy report.

### Task1: Profile and positive typed business chain
- [x] Write actual host integration assertions before profile implementation; prove missing adapter path, then implement fixed official image/config/profile.
- [x] Real host TCP and HTTP/verified-TLS/WS success only after Happy approval, before/cancel refusal and unauthorized source/headers/path/management denial.
- [x] Check config/sources/locks/profile-merging and Happy stop/restart/WS lifetime, scoped fixture cleanup; commit.

### Task2: Qualification and delivery
- [x] Independent final review and single fix pass with regression evidence; full relevant native tests and existing CI Docker step updated.
- [x] Version/license/provenance and new adapter OS-package scan, preserve existing43High separately.
- [x] Update MD guide/table; dry clean ZIP build and actual profile smoke; versioned Library source/docs/new profile/config evidence.

Self-review: no product core authority changes required, interface is the existing Spec network/httpAuthority and TCP socket. Source/NAT ACL applies at both adapter and Happy; data alone cannot authorize backend startup. The fixed profile is opt-in and adds one optional runtime component, not a mandatory increase to the lightweight default. Generic UDP is explicitly retained as a subsequent adapter/protocol requirement.

Final review fixes: preflight13unsafe variants first failed to reject, then fixed with explicit service-field/build-context/no-image/privilege checks; actual fixture frame2 timed out RED then repeated-frame fixture GREEN. Final complete host127 lifecycle passed with2.2s live proof and total stop bound<8s; fixture natural60s and Happy30s. Actual prior default masquerade unsafe route remains as red evidence, source-preserving network replay and all post-restart negatives green. Full Go race and fixture race passed; new component scan24OSpackages/0findings has narrowly stated scope. No deferred minors or denied actions. Clean archive/profile build and Library writeback remain next closure.

Delivery closed: source7fe3c638 complete ZIP clean-builds both exact qualified image IDs and passes the complete clean-source profile smoke; helper artifact-directory assumption reproduced RED and fixed before final delivery. Library sourcev3 and associated documents/configs saved with confirmed IDs; no public release. All next work stays business-module focused.
