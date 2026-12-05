# Native DescribeRefs implementation and scope

Base: reviewed central 1c2a9b1522e964ea69257d566715e44a7f5bc495, including Store 921 and native HTTP preview. The exact supplied contract is preserved in DESCRIBE-REFS-CONTRACT.md (its historical f6 reference means the final reviewed Store prerequisite, not a return to old f6 code).

1. Real native compatibility RED: enrolled Close/Open with valid original refs previously failed OpenACMEInstallation (`acme_installation_invalid`).
2. Missing API/type RED: strict metadata and lifecycle tests did not compile before DescribeRefs existed.
3. Read-only API added with native binding/installation/full-ref checks, canonical public DER, detached arrays and redacted value/pointer formatting and JSON. No Signer, key, file path, store handle or write/unlock operation is returned.
4. Existing lifecycle lease/mutex guard all reads. Fixed key/history/master identities are sampled around complete checkStore and decryption; late replacement, unsafe custody, missing/pending state, closure and cancellation withhold the whole result. This is a finite observation, not continuous same-UID or rollback protection.
5. OpenACMEInstallation now uses this metadata API instead of ordinary Lease.Public. It captures the description privately. All formal owner/session/book/source/expiry approvals and nonexecutable preview behavior remain unchanged; it adds no I/O under Gateway.mu. A native snapshot is not fresh custody or execution authority.
6. Existing decrypt's temporary P256 validation object has its scalar reset after public-key validation; DescribeRefs resets its own parsed scalar too. Original PKCS8/plaintext buffers use existing clear routines. This is not a Go heap/GC/forensic erasure guarantee.

Store signing/mutation gates are untouched. Valid enrolled restart_locked metadata is readable, but ordinary Stage/Lease/Sign, old signer handles and reopened CAS remain denied. No purpose writer/signer, recoveryActive change, new protocol call, external CA or schema/UI change is part of this batch.

Evidence in acme-describe-refs-evidence records actual expanded sparse inputs. 01 is the real compatibility RED; 02 is the missing API compilation RED. 03: 29 roots / 137 nodes race PASS (38.042s package), core vet exit 0 (52.977s), no failed/skipped tests or resource interruption, inventories unchanged. Final old Vault/native HTTP regression and additional unavailable-state coverage are recorded separately; no full-product qualification is implied.
