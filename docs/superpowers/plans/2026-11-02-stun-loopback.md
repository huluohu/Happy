# M04 loopback STUN Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans or subagent-driven-development, task-by-task TDD and independent review.

**Goal:** Real bounded local Binding query and actual GUI/config/job lifecycle without external NAT actions.
**Architecture:** Narrow standard-Go codec+connected-loopback transport; passive coreSpec and typed async approval/job executor; existing main persistence/ACL/canonicalUI.
**Tech Stack:** Go1.27.3 net/netip/binary/crc32/context; existingVue/TS, no new dependency.
**Spec:** docs/superpowers/specs/2026-11-02-stun-loopback-design.md

## Global Constraints

- Own synthetic loopback/container peers only; no externalSTUN/router/NAT/UPnP/firewall/hostconfiguration/usercredentials/oldservices/upload/push/publication.
- Passive profile only; explicit single Binding approval; no backgroundkeepalive, serverReported observation not reachability/authentication evidence.
-2048bytes/32attributes/16invalidpackets,96bittransaction,500msinitialRTO,1..3attempts/deadline500..3000ms,max4global/1profile,exactloopback/managementport exclusion.
- Fourthemes/sixlocales/all27scope and existing OS/platform qualifications retained.

## Review Focus

- Length/type/TLV/fingerprint/MI/requiredattribute ambiguity and independent vector rather than mutual client/server bugs.
- Wrong transaction/source/flood/oversize/bare/error packets never become success or trigger redirect/auth/external request.
- Async claim durability/single approval/cancel/revoke/reconfigure/close lock lifetime and no packet after accepted cancel guard.
- Core schema/capacity/passive restore/MCP-safe projection/namespace/copy transitions cannot bypass authorization.
- UI running/unknown and same-owner session renewal preserve read-only result checking without replay, never label NAT success.

### Task1 protocol and local transport
- [ ] RED codec strict request/independentRFC5769v4+v6/fingerprint/padding/duplicate/malformed/error/unknownattrs.
- [ ] Implement bounded codec; document/retain RFC vector notices.
- [ ] RED actual owned UDPv4/v6 peer, wrong transaction/source, loss retry/sameID, timeout/cancel/flood/oversize/auth/redirect reject and no external resolution.
- [ ] Implement pinned transport/context/guarded writes, run race+bounded fuzz corpus/fuzzcampaign.

### Task2 gateway/API and real UI
- [ ] RED passive Spec validation/no-contact config/preview, version/session/ACL/singleuse/idempotency/unknown, async cancel/stop/revoke/restart/close/capacity/projection.
- [ ] Implement coreSpec/config hooks/typed async executor/jobs/audit/mainstore and strict routes; preserve generic operation boundaries.
- [ ] Frontend TDD model and actual StunView config/probe/result/cancel/history, sixlocales/4tokens/canonical controls+unknown ownership.
- [ ] Actual browser ownedpeer success/retry/error/cancel/lostreply/readback/scopedviewer/24preferences/focus/narrow and restart-no-contact.

### Task3 qualification
- [ ] Independent Go/security and UI review, reproduce substantive findings RED→GREEN.
- [ ] Final check.sh/fullrace/frontend,10repeatSTUN,6compiletargets/actionlint/scans/modules/npm/strictaudit.
- [ ] Clean committed-sourceARM64 fullDockerfile and actual container-localSTUN+previousfullnetwork/log/scheduler smoke, clean only own resources.
- [ ] Internal progress/27modules updated; lab proof not realNAT, no artifacts delivery. Report checkpoint/evidence/gaps/next.

## Ledger
Plan self-review: client/runtime and core interfaces explicit; RFCsubset selected to avoid unnecessary dependency for bounded unauthBinding, full interoperability still planned. Existing action pipeline reused; no background runtime or external endpoint permission inferred. Parent/user already authorized routine implementation and no repeated design questions. Native/root core plus one isolated frontend implementer, independent final reviewers; retain all remaining scope.
