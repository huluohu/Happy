# M02 sequential actual frontend HTTPS/WSS workflow

Only active module M02. M05 contributes required certificate/key material only. No parallel module/worker implementation. Existing M04 uncommitted state is stash bb5792fc08dc5b0769ec9c822642439102c057a9, verified backup bin/m04-freeze-20261101; never pop/mix into this branch. Baseline4c717a7 has passed full native gates and clean ARM64 lifecycle; no unrelated setup repeated.

## Complete authorized workflow

Certificate inventory + explicitly selected short-term synthetic key -> bounded owner/session-bound staging -> public review/all-sibling listener approval -> actual HTTPS + WSS -> replacement validates before atomic publish and preserves confirmed old key on failure -> cancel/duplicate/unknown handling -> disable/lock -> restart remains locked without source, never HTTP fallback -> fresh explicit import/unlock/reapproval. Real GUI and real socket/client/container tests must close the whole sequence before moving to another M02 group. M02 is not complete by closing this workflow.

## Material design

Implement an actual short-term in-process sealed material provider, not a fake success adapter. AES256GCM fresh random nonce, independent process-RAM sealing key, exact certificate/SPKI/reference/revision associated data, bounded records/input and expiry; no plaintext private material in main state/snapshots/plans/jobs/logs/tools/JSON. Parse supported PEM key only in bounded staging/lease scope and verify matches existing public inventory and server usage/time. Preserve immutable signer leases for active handshake with revocation checks and explicit cleanup; Go heap clearing is best effort, OS/process-memory compromise is outside this protection. No key/passphrase/master factor persisted or generated for the user. On process restart provider empty; persisted nonsecret binding remains unavailable and must not silently listen HTTP. Production persistent provider/custody/recovery/trust qualification remains open; no fake productionReady claim.

Gateway owns authorization and staging TTL/session/config/identity binding. Provider handles aren't grants. Only a complete administrator initially may change listener-wide security; approval binds all affected rules/cert/provider generation. An unconfigured/missing/locked/stale provider refuses activation. Real production private-key input, continuous unlock, ACME, trust store or external listening is not executed by this task.

## Sequential implementation and verification

1. TDD actual sealed provider: pair/expiry/algorithm/input bounds, tamper/context binding, no diagnostics leakage, locked/closed/lease lifecycle and concurrency. Only synthetic temporary material.
2. TDD nonsecret listener policy persistence + typed stage/preview/commit/cancel/read routes, exact all-sibling approval, unknown durability and restart locked state. Reuse existing gateway/atomic store; no new deployment mount.
3. Actual shared listener TLS and trusted r.TLS scheme, HTTPS upstream/plain upstream, WSS Origin/header behavior, bounded connections; validate candidate before publish and preserve old on failed replacement. Existing HTTP/CORS/streaming/manager separation regressions remain.
4. Four-theme/six-language GUI inventory selection, protected synthetic file handoff, exact review/locked/error/unknown/cancel/replace/stop/reimport flow. Read frontend skills and DESIGN/UX contract before UI edits. No raw material in drafts/recovery/browser storage or tool outputs.
5. Sequential independent review after implementation (no concurrent development), final native/web gates, actual browser and exact committed clean-source owned ARM64 Docker full lifecycle. Record platform/production limitations and M02 remaining matrix. No upload/package/push/release or old-service operation.

## Design self-check

Short-term provider is a concrete usable mechanism for the authorized synthetic workflow, not production persistence. Actual network listener and GUI are required, not another net.Pipe/model milestone. Listener policy must not be lost by unrelated snapshots/migration or cause downgrade. Same-port HTTP/TLS and full SNI remain explicit M02 later requirements, not permanently removed by initial listener consistency rules. Missing reference build/expert fields stay tracked in m02-completion.md.

## Implementation checkpoint (not workflow completion)

Concrete provider sealed RAM material and strict-input tests green; actual shared HTTP server now accepts a TLSConfig and uses ServeTLS. Real loopback WSS initially failed403 because Origin assumedhttp; fixed to derivehttps exclusively from actualr.TLS. Actual encrypted WebSocket echo plus wrongname/untrusted-root refusal and existing sharedHTTP regressions passed race4.915s. No gateway/API/GUI binding yet, no production listener started.

Persistence design: nonsecret listener-policy records in existing mainstore, format/schema4 so older binaries refuse rather than drop TLS enforcement. No extra mount/keyfactor. Ordinary config snapshots do not remove a listener's encryption policy. Enrolled identity load/inspection must retain schema4 and never downgrade during account operations. Restart providerempty -> TLS policylocked/noTCP business listener, never plaintext fallback. Normalsignin must stillwork; independent recovery remains existingfailclosed. Dedicated listener-wide typed approval bindsallcurrentlyaffectedrules/cert/providerstage/config/session; validatecandidate before replacing, keepconfirmedoldTLS on preparation failure. Materialregistration/stop/read are separate boundedroutes, allfullowner initially; no genericExecutor bypass.
