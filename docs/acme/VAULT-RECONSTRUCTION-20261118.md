# Native Vault reconstruction

Baseline: ed6e99641d6bd96b7967377cf336feeb3f784bcc, recovered v85 + verified v9 files.
Starting Vault source: genuine v85 ref ef91e49e46bca94b072892b57d4903cbd958a021.
Missing original dd2870 blob is NOT recovered. New work is a reconstruction.

Observed compile baseline 01: build fails before tests in protocol, missing Controller.issue.
Compatibility-only baseline adds RecoveryInstallation header field and recoveryRaw,
recoveryActive, recoverySeals data fields. No behavior GREEN claimed.
Temporary protocol combination: bf4936c655f43123ec275bec5563212981fdfedb issuer.go + transport.go.
Observed compile baseline 02: core build fails before tests on absent management types/helpers.

New regressions written before behavioral fixes:
* post-sign same-bytes object, journal, master inode replacement must suppress signature and fence;
* final key commit ACK must suppress ref/fence if object/journal/master replaced;
* Revoke begun while sign is in flight must not lose durable revocation to concurrent Close;
* existing native identity replacement must not preserve signing authority.

Hypotheses from actual source:
* ef91 compares bytes for key files/master, but does not preserve inode identity;
* atomic() checks directory custody only after ACK hook, never final target identity/content;
* Revoke and Close both wait then race on mu, allowing Close to destroy root before revoke writes;
* old v1 only source has no enrollment/restart gate, while recovered Store tests require v2 and denial.

Use actual original tests plus new tests; do not edit recovered tests. No external CA/network
provider, restart writes, generic enrollment signer, permissions bypass or expanded budgets.

Checkpoint is explicitly unaccepted: compile baseline 03 failed on a management bool interface mismatch, before any behavior test. Safety regressions are pending RED, not passing.

## Safety reconstruction candidate

05 actual race RED ran after a compiler-only GOGC=20 wrapper (runtime GOGC and
GOMAXPROCS unset, -race/-p1/core -c1/90s unchanged). 22 roots: 19 failed, 3 passed;
72 nodes: 69 failed, 3 passed. All four new Vault regressions failed for the
intended native behavior, including durable Revoke losing to simultaneous Close.
The previous 04 compile was killed before tests; OOM is not established.

Candidate replaces unsafe bytes-only identity checks with fixed native inode
pins, validates the final atomic destination's inode/content before ACK, and
serializes Close/Revoke through joining and closure. It restores v2 enrollment
and authenticated history checks. Enrolled ordinary Stage/Lease/Sign are denied;
reopen remains read-only and cannot regain recoveryActive. Existing Store GCM
Seal accounting and ledger logic are unchanged. Temporary P256 scalars are
cleared best-effort; this is not a memory-forensics zeroization guarantee.

06 broad core ACME/independent Describe+Recovery race verification is running
against this frozen candidate. This checkpoint is NOT an accepted GREEN or an
original missing-blob recovery. Pending independent review and final test result.
No external CA, generic signer exception, restart unlock, or deployment is added.

## Independent transaction review and second candidate

83e961 was BLOCKED by independent native evidence (review test c712192):
- pending/object phase could erase an earlier same-bytes inode replacement;
- first enrollment could overwrite an unexpectedly created recovery object;
- a later rename could erase same-inode content mutation.
All five scenarios failed on the prior candidate. The independent test was
copied unchanged (SHA256 5e35f7f77b2733d5783e7def65bb56b372de974e38e39619de313592552dd266).

The second candidate pins absence as well as identity for four fixed files,
and checks the expected inode/content hash of all prior files before each
rename. An owned rename updates its expected phase immediately, while final
ACK still validates the exact newly written inode and bytes. This preserves
legitimate owned transaction progress and the existing authenticated-revoked
journal fault injection without allowing an unrelated change to be rebased.

Actual results (all race, original 90-second timeout, runtime environment unchanged):
- 06 broad combined run: TIMEOUT at 90.097 seconds, 32 roots/146 nodes passed,
  no assertion failure before timeout. This remains a failed combined gate.
- 07 prior-candidate Vault/Describe: 22 roots/99 nodes passed, 23.845 seconds.
- 08 second-candidate independent transaction regressions, Vault regressions,
  original recovery ACK and native enrollment/reopen: 9 roots/30 nodes passed,
  14.355 seconds. Source SHA256 3a0e1b29469b7e7d4a63c2d9a0074dc059971262b7dc434a2a403e21c1ac7b73.

08 is targeted acceptance only. Remaining Store fault/lifecycle groups and
independent rereview are pending. No claim that the complete combination,
whole Go suite, Docker image/container, or full Happy delivery passed.

The reviewer subsequently provided formatting-only test commit 2c71ba8. Its
SHA256 is 140b639514c40437088f25e9c8582245116fc478885bd40a891fda5e09ad07ba.
This exactly matches gofmt output of the unchanged c712192 test, verified before
copying. 08 results remain qualified to their recorded original test bytes;
subsequent validation uses the formatted, semantically identical test.

## Final bounded verification at product SHA 3a0e1b29…

No further product changes were made after the second candidate. Current
production SHA256 remains
`3a0e1b29469b7e7d4a63c2d9a0074dc059971262b7dc434a2a403e21c1ac7b73`.

| Evidence | Current-source scope | Result |
| --- | --- | --- |
| 08-review-fix | Independent transaction counterexamples, original new Vault regressions, Store final ACK and enrollment/reopen | 9 roots / 30 nodes PASS; 14.355 s |
| 09-store-remainder | Store fault matrix, exclusive CAS, Close/Revoke joining, native subprocess lock/reopen, custody/binding, history loss | 6 roots / 36 nodes PASS; 11.209 s |
| 10-budget-lifecycle | Five original Seal budget tests, Describe three-state permission gates, original Vault revoke/sign joining | 7 roots / 7 nodes PASS; 3.197 s |
| 11-vet | Core package vet | exit 0 |
| 12-ledger-union | Actual reservation/journal/history/result/reopen, Describe union and restart gate, final read Close/Revoke, unknown ACK | 4 roots / 19 nodes PASS; 22.803 s |
| 13-ledger-lifecycle-vault-faults | Original ledger read admission cancellation/Close/Revoke; key-vault fault matrix | 2 roots / 36 nodes PASS; 25.872 s |
| 14-ledger-conflict-rollback | Original stale-read classification, whole-map reservation guard, exact history/head, origin/record rollback | 4 roots / 19 nodes PASS; 10.548 s |
| 15-final-remaining | Exactly eight remaining original Describe safety roots | 8 roots / 47 nodes PASS; 9.650 s |
| 16-final-remaining | Exactly eleven remaining original native custody/recovery roots | 11 roots / 25 nodes PASS; 4.486 s |

All test groups retained race, count=1 and the original 90-second timeout. The
compiler-only memory setting did not change test GOGC/GOMAXPROCS or assertions.
The author's current-source groups cover 51 distinct roots and 219 nodes.

The separate independent reviewer accepted the custody fix for integration
within its tested scope: 16 roots plus 23 child tests, no failures/skips,
11.685 seconds, independent core vet exit 0. That selection additionally proves
native ciphertext persistence and actual key-only reopen signing at this final
product SHA. Its borrowed protocol/management hashes are recorded separately;
this is not a claim of complete latest-product composition acceptance.

### Remaining boundaries

[Exact coverage manifest](VAULT-RECONSTRUCTION-COVERAGE-20261118.json) lists all
current-source author/independent roots. Together they now cover all 52 roots
(and 220 unique test nodes) in the Vault/Store/Describe/Ledger-specific files.
The former 19 unrerun roots were selected exactly, without repeating the other
33, in groups 15 and 16. Actual run roots matched both selection files exactly;
product SHA before and after remained identical. Both groups exited 0 with no
failures or skips. The manifest's unrerun list is now empty. This is combined
coverage across bounded groups, not a single full-combination run.

The original 06 broad combination timed out at 90 seconds and remains a failed
gate. Grouped passes do not supersede it. This work does not establish whole-core,
whole-Go-suite, latest production-runner integration, Docker runtime, or complete
Happy qualification. No further broad run is claimed. Recovery provenance is
still reconstruction from genuine v85 plus verified v9 files, not recovery of
the missing historical Vault source blob.
