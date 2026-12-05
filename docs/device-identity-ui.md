# M18 logical-device UI candidate

Base central d228af6; frontend protocol/model0c18b76, detached screens7daf63c,
App assemblydad9d7a, original independent probesdcee355, fixes71a9ebe,
additional independent probes8744cc2. Product bytes were frozen at8744cc2 for
independent re-review; subsequent DESIGN/UX/report changes are documentation only.

## Delivered surface

- Separate anonymous candidate registration and independent possession assertion,
  explicit comparison code/key digest, manual status and cancellation, a fixed
  original two-minute deadline. Polling cannot replace comparison metadata or
  extend the original timer. Approval is not login; existing M17 fresh proof is
  still explicitly required. Confirmed cancellation allows an explicit new form;
  a late cancellation reporting approved does not claim revocation.
- Current unrestricted-owner approval/revocation through shared ApprovalReview,
  exact-account complete grant review and exact-version bounded inventory pages.
  Grants are independent, not a delegation tree; expiry cannot exceed a
  device-source approver's expiry. Revocation does not cascade to other grants.
- Canonical bounded raw transport, actual-dispatch evidence, one authentication
  transaction per request, immutable original session/owner headers and request
  snapshot, a closed signed-safe public WebAuthn grammar and dedicated DTOs.
- Only fresh original receipt settles one complete owner-bound tuple. Lost
  execute, generic Jobs, empty arrays, absent receipts and foreign/stale events
  cannot clear unknown records. Same-owner new-session/higher-book recovery
  remains read-only without an executable review or idempotency key.
- Schema32 explicitly installed with known earlier protocols. 13–15,28–30,33+
  remain closed in this M18 freeze. Private device state is never adopted as
  public State. Other protocol screens retain schema32 compatibility.

## Evidence

`device-identity-ui-evidence` is outside the clone:

-01/03/08/16/24: original feature-absent REDs.
-11→12: absolute request expiry starts during the first browser ceremony.
-31: independent status-coercion and polling-binding probes reproduced3/3 RED;
  38: original3 individually GREEN within17/17.32 was an intermediate15/16 run
  before the strict-string patch matched; it is not a claimed passing gate.
-30→38: successful original receipt invalidates/re-reads the list snapshot.
-33→38: confirmed cancellation returns to explicit new form.
-36→38: request expiry is labeled separately from grant expiry.
-27: former schema32-negative assertions become stale once32 is installed;
  moved only that future negative to33 and added positive32 closed-proof and WAF
  mounted tests. Unknown28–30/33 stayed refused.
-41: final focused matrix137/137,0fail,0skip. Includes real App M18 flows,
  independent original and additional probes, M16 authority/privacy/socket cases,
  existing four-module App/FTP/Passkey/OIDC/WAF and strict transport regressions.
-42/43/44/45: complete typecheck/lint/format/build each exit0. Build retains the
  existing large-chunk warning. Full frontend unit suite was deliberately not
  rerun here; it remains scheduled centrally after multi-module integration.
-46: whole-site premium strict audit exit1: existing FTPManagement.vue:1098 and
  RcloneManagement.vue:805 textarea resize evidence findings. Neither was changed
  here.47: only the new M18 components/model/locales scoped strict audit exit0.

## Qualification and remaining gaps

The public fixture is from a genuine owned CA-verified HTTPS, dual-cookie-jar
ES256 flow. Its actual origin is recorded as fixture metadata. Only matching
ready/review comparison codes were masked; all public options, original times,
versions, actor/digest bindings were retained, with semantic JSON re-encoding
explicitly disclosed. Passwords, cookies, private keys and complete proof bodies
were not exported. The canonical adapter/closed decoders consume that public
fixture. Mounted tests use synthetic browser adapters and do not themselves
verify ES256 signatures or hardware. Native backend cryptography/lifecycle
qualification belongs to its separately reported actual HTTP/process tests.

No actual browser WebAuthn/permission/AX/IME/geometry, physical-device uniqueness,
synced-key/cross-device UX, target-OS matrix, Lucky compatibility, public deployment
or complete M18/27-feature release qualification is claimed. Device credentials
are logical keys and can be synced. There is no app-owned private-key persistence.

A dispatched execute which is rejected before acceptance can still remain unknown
when its receipt is absent/conflicting: this batch has no branded not-accepted
proof or implicit recovery bypass. This conservative usability gap is explicit;
errors or receipt absence are never fabricated success or non-execution proof.
Independent final review is a separate gate, not inferred from these self-tests.
