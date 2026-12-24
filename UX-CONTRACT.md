# Happy interaction contract

> **Scope (2026-12-24).** This contract records the legacy console in `web/`, which now serves at `/legacy/`. The console that owns `/` is being rebuilt in `console/`; its interaction rules are in [the rebuild design](docs/superpowers/specs/2026-12-23-frontend-redesign-design.md) and the reasons behind each page in [the stage-1 plan](docs/superpowers/plans/2026-12-23-console-stage1.md). Where the two disagree, that design wins. Accounts and first run already differ product-wide: a fresh instance opens a setup page that creates the first administrator over plain HTTP, with no token, setup code or terminal step; sign-in is its own page with a sliding session and a「保持登录」option; and a forgotten password is reset on the machine, not in the browser.

Canonical owners: API transport `web/src/api.ts`; form and preview `App.vue`; native select (OS popup accepted) for locale/theme/candidate/edge; scrollbar `style.css`; feedback one live-region status; preferences `preferences.ts`; locale keys `locales.ts`; assets `assets.ts`. Audit time filters use native datetime-local inputs; no custom calendar widget.

Create: retain fields → preflight → explicit before/after/impact/recovery preview → apply once → show server job and readback. Errors preserve input. Unknown results query state; never auto-retry writes. Closing a panel is not cancellation. Gateway approval is bound to authenticated session and exact server plan; reopening expired preview requires new preview.

M02 path/diagnostics extends this owner: the optional decoded segment-prefix and strip flag participate in the exact typed approval/digest, persistence and tool summary. Invalid rule submission associates the help text and focuses http-path; editing the rule invalidates the old review through the existing draft watcher. Running rule changes require an approved stop, including simultaneous listener edits. HTTP targets allow standard80/443 in addition to high ports; all listeners, Host authorities and TCP/UDP/DDNS retain high ports and existing source/target/management restrictions. Per-service native details reads only object-authorized process-memory observations in the existing state refresh; no automatic target probe, raw URL/header/error, success/health inference or browser persistence. Counts reset when a listener is rebuilt. State read failure keeps existing stale display under the existing visible error; old-session reads cannot update a new workspace. Unknown writes reconcile original receipts rather than replaying, and cancel retains the existing focus lease.

The exact-domain HTTP variant shares that form/review/receipt owner. `httpHost` is an explicit canonical domain:listenerPort; no resolver, wildcard or management-host admission. Legacy private literal Host stays a detached draft and is disabled/omitted when a business domain is chosen. PreserveHost and strip/socket-v1 modes are separately visible before approval; incoming proxy headers never authorize a source or a target. All three new fields need approved stop before active mutation, including simultaneous listener change. The typed payload and tool summary retain actual policy. `serviceDraft`/`replaceServiceDraft` in service-payload.ts is the sole complete-default/load/logout owner, deleting old optional keys before restoring the reactive object: a Go omitempty legacy service must show empty Host/path, false flags and strip mode, never another object's values. Native controls and first-invalid http-host focus share existing help/error association. Protected new-credential entry is not involved.

Assistant is a nonmodal persistent drawer. Open/second click/outside/Escape close; focus returns to trigger. Hiding orb is a distinct preference, restored from settings. Submitted system operations retain their original receipts; local AI follows the explicit cancellation and private-text clearing contract below. Drag snaps to either edge; native position select offers equivalent keyboard action. Regular service view retains job history and errors.

Locale/theme switching does not reconstruct form or execute requests. All product copy uses message keys, technical values/codes remain exact. Theme owner is supplied `themes.json` adapted to CSS variables. Locale formatting fallback for lzh-Hant is zh-TW. WCAG 2.2 AA is target, not certification.

## Canonical UI Map

| Capability | Canonical owner | Source of truth | Allowed variants | Verification |
|---|---|---|---|---|
| Select/Listbox | App.vue native select | UX-CONTRACT.md | OS native popup accepted | CUA theme/locale/position checks |
| Date | native datetime-local | UX-CONTRACT.md and AuditQuery | device-local input, UTC wire; inclusive start/exclusive end | browser filters + API boundary tests |
| Form | App.vue typed service form | core Spec and gateway | inline create/edit | browser API flow + gateway tests |
| Scrollbar | style.css global baseline | DESIGN.md and themes.json | internal table/assistant geometry | browser narrow viewport |
| Toast | App.vue live status and persistent inline error | UX-CONTRACT.md | success/error/unknown | API + browser result checks |
| CRUD | App.vue preview/apply/readback | core Gateway | configure/disable; deletion unavailable | docs/verification.md |

Audit query/pagination owner is audit-model.ts, with committed filters separate from editable drafts. Opaque current-page and next-page cursors preserve the same snapshot for previous/next/export; new appends require explicit refresh. Stale responses and logout invalidate pending results. Native controls, persistent inline errors/empty/loading states and table-local overflow reuse shared owners. Export supports current-page Markdown (default) and CSV using the existing authenticated server projection. App owns one labeled native format select and generation state; the validated artifact owns format-specific preview/download copy, filename and Blob MIME. CSV uses fixed English column IDs, one snapshot metadata row and UTC timestamps. Keep previews escaped text and never infer that a file was saved. Format/locale changes, audit search/page/refresh, leaving the audit subview or history, session/identity changes and unmount synchronously discard pending export generations and revoke prepared BlobArtifact URLs. Stale success/error/finally callbacks cannot affect a newer context. Theme-only changes preserve artifacts. Session/identity transitions clear pages and reads; identity-context changes require explicit new search. Empty pages remain exportable, failures stay inline, and duplicate generation while busy is held. This is one partial M08 addition; full raw-log ingestion, other formats and rotation remain unavailable.

Audit also has a view-only actor selector over redacted labels already displayed
on the current authorized page. It neither looks up users nor requests data.
The page-local match count is separate from snapshot/export scope. Changing the
selector does not change either export or any submitted query; page replacement,
route/subview exit and authority changes clear it.

Job history shares the existing audit history subview but not AuditPager state. App owns transient RAM-only service/status/ID-prefix criteria and page; job-history-model.ts owns detached projection/options, and navigation-model.ts pageSlice retains 20-row bounds/range/count. Exact case-sensitive service/status and a trimmed literal case-sensitive ID prefix combine with AND before copied reverse append-order paging. Only job.id is searched; missing service matches only All. Raw criteria exceeding 48/64/128 UTF-16 code units respectively fail closed to no matches before trimming, never silently truncate. Canonical state.jobs is never replaced or mutated. Native status options derive from all currently authorized loaded jobs and retain an absent selected value, which continues to produce no matches rather than broaden the view.

Every committed criterion change synchronously resets page one. Vue text v-model retains composition semantics; there is no remote search, debounce or timer. Ordinary same-session refresh preserves criteria/valid pages and synchronously stores clamps, including empty→growth; membership is not a frozen cursor snapshot. One resetJobHistory helper clears criteria/page from resetSessionViews and the existing sessionViewKey/identity watcher. Normal route/subview, locale and theme changes preserve them, without URL, analytics or browser storage. Native field clears act immediately and focus only their owned still-mounted input in the active history subview. Always-mounted Clear filters retains native disabled semantics/style when all criteria are empty. Its user-action handler synchronously clears criteria/page and focuses the surviving service input before the button disables; authenticated/active-history/audit, nonempty-criteria and still-current live-input guards make stale/inactive actions inert. Authority resets remain focus-free.

The job-history-previous/next native buttons reuse inventory-pagination, layoutPrevious/layoutNext/layoutPage, disabled bounds and existing focus/style/scroll owners. Loaded-data scope and matching range/count are explicit; empty history remains noJobs with 0–0/0, while no matches has separate recovery text and clear controls. Paging/filter/clear actions dispatch no API/approval/write/receipt and may only revoke their own prepared job-page artifact; they neither reset AuditPager nor change its committed query/cursor or pending/prepared audit artifact. Existing audit navigation/refresh/session/locale invalidations remain unchanged. Service drafts, selected snapshots and module/mutation owners remain independent; latest-ten configuration snapshots stay separately bounded. Receipt reconciliation and unknown warnings inspect all authorized jobs, including off-page and filter-excluded records. This adds no authorization, server search/pagination, payload/capacity reduction or archive. Pure-model tests passed; authored actual-App scenarios remain blocked by missing Vue/compiler dependencies. Static and mounted-host checks do not qualify real browser/AX/IME/native-popup/narrow layout.


Job-page CSV is a deliberate loaded-display variant, separate from the audit server snapshot/export. App's generateJobHistoryExport synchronously captures current jobHistory once and renderJobPageCSV copies only the first12 UTF-16 ID units, status, optional code, nonnegative version and exact original timestamp of at most20 visible rows. A fixed English13-column CSV has one UTC local-capture/page/range/count metadata row, then job rows; empty pages retain metadata/headers. No criteria, full IDs, service, actor, plan/digest/operation, nested module or recovery data are exported. Prefixes are not unique identifiers or pseudonyms. The renderer bounds raw strings and final UTF-8 bytes, rejects the entire artifact on invalid/oversized input, escapes CSV and neutralizes spreadsheet formulas. It does not certify current server freshness or export every matching job.

A separate App-owned BlobArtifact publishes preview and explicit native download together only after complete rendering and URL creation. Failure clears old bytes/link and has a dedicated localized inline alert; stable status text says generated, never saved. Generation preserves focus, sends no request and requires authenticated active history/audit, an active component and the adopted loaded session/owner. Read-only viewers and a still-authorized loaded page during a refresh remain eligible; canWrite and read-pending state are not export authority. Refresh initiation and every authorized state publication clear synchronously, as do job criteria/page/clear, job-array replacement, route/subview departure, session/owner/identity/logout/unmount and locale changes. Theme-only changes preserve the artifact. Criteria/session cleanup keeps its existing focus policy. Audit queries, pending/prepared exports and receipt reconciliation remain independent; audit generation cannot replace the job URL. This is a partial M08 addition only. Executable actual-body tests model refs/DOM/watch delivery; authored mounted cases remain dependency-blocked and do not qualify browser scheduling, geometry, AX, native save, spreadsheet import or professional translation.

M09 shares ConfigurationReview.vue for both network and IPDB before/after, expiry, approval, cancel and unknown states. IPDatabaseView owns file selection and literal IP read requests; App owns the shared cross-view mutation pending/unknown gate, including sign-out. The IPDB view remains mounted while authenticated so navigation preserves its frozen plan/receipt; logout destroys local file/result state. Native file input is accepted as the OS file-picker owner. Queries do not send addresses externally. Source/license are operator declarations. Literal query input changes invalidate stale results/errors; configuration-version changes clear displayed results.

Ordered IPDB lookup is an approved per-family policy (0 excludes a DB from automatic lookup;1–4 rank enabled DBs uniquely). Query UI displays empty/disabled/matched trace without treating corruption as empty. Historical restore selects a same-object configuration snapshot, then uses the same review, apply/cancel, original receipt and uncertainty owners. Configuration-version changes invalidate asynchronous preview identity and remove settled old reviews; unknown receipts remain blocked/readable. History buttons for IPDB navigate to its screen instead of filling the network form. Native select ownership includes priority and historical-version selectors.

M05 owns CertificateView's public-file draft and read report; ConfigurationReview remains the approval owner and certificate-model projects only the bound fingerprint, never PEM, into review text. The shared request-gate invalidates old input/config responses for both IPDB and certificates. App's MutationRegistry owns per-module receipts/pending/unknown state; one module cannot erase another's receipt. Logout clears draft/report but retains unresolved receipts for authenticated reconciliation. Inventory activation does not mean TLS deployment or trust. Native file/select ownership and document/table scrolling remain unchanged. Pure local preferences are the only stored browser data; certificate material, domains and receipts are never put in URL/localStorage. Capacity admission covers all three prospective durable phases and recovery headroom before any write; storage_limit is a known non-execution, while actual uncertain I/O stays fenced.

Public download URL ownership is shared BlobArtifact (download-artifact.ts), used by audit and certificate exports. Audit retains its current-page/navigation policy; certificate links additionally bind name/version/SHA256, expire locally after60s, validate received bytes before preparation, and revoke on configuration change/navigation/logout. Prepared public bytes are versioned snapshots, not a live-trust or revocable authorization claim. Pre-import file reports and saved inventory reports share CertificateReport.vue with distinct source metadata; file inspection creates no inventory/approval/job. Inventory refresh and visible stale-read conflict recovery reuse the existing readback owner.


Public DER file input shares the current certificate owners. Native encoding select is explicit (PEM or DER), never inferred from extension. certificate-input.ts reads bounded bytes without binary Unicode decoding;16KiB DER is base64 on wire,64KiB PEM is exact UTF8 with BOM retained for server rejection. DER is one exact certificate, normalized server-side to public PEM. Read-only file reports distinguish original DER SHA256 from converted PEM SHA256; preview, inventory and public export bind the converted PEM only. Format changes invalidate read/preview through the existing gates, retain unresolved receipts and never execute changes. Keys, PKCS7/PFX and automatic trust remain unavailable.

M01 DDNSView shares PreviewGate, ConfigurationReview, API transport and per-module MutationRegistry. A single mounted root permits v-show navigation without losing drafts. Configuration save/enable/restart performs no provider I/O; ddns.fixture_sync has distinct impact and readback recovery text. HTTP200 with an unknown job remains unknown. Fresh state projects pending fixture jobs even without browser memory, and verify reads the original job only. No automatic retry, background update, credentials or public DNS is implied. The manual synthetic harness is scripts/ddns-fixture, excluded from cmd/happy.

AccountMenu.vue is the canonical header account popover owner. Server account/me is the authority for actual label/role/bootstrap mode/expiry; private schema3 identities and typed profile/access/credential/scope/session modules now supply only capability-authorized links. API transport/ReadEpoch and mounted authenticated lifecycle discard stale reads, expiry/401 clears identity and profile never enters storage. Native menu buttons have authored Arrow/Home/End/Enter/Esc behavior; focus returns on Escape, outside pointer/focus closes without stealing target focus. Current-session details are a nonmodal anchored panel, with heading focus and no trap/inert claim. Preferences uses App's existing settings destination/focus; App retains signOut and mutation/unknown guard, with its disabled reason visible. No fake management/profile links appear. Account lifecycle/security work is tracked in the account-entry design rather than inferred from this menu.

Enrolled-account login owner is App.vue + login-model.ts, server auth/mode/login/account/me. Auth mode failure/recovery cannot fall back to token. Passwords clear after attempts and on account transitions, never enter preferences/URLs. Browser auth/mode reads and the complete mode→login→readback or logout chain share an origin-wide Web Lock; queued work rechecks its generation after lock acquisition. Missing Web Locks explicitly disables GUI login. Server intent versions guarantee only one shared intent, not identification of cookie-less native clients; native clients must serialize their cookie jar. Locks coordinate requests and grant no authority.

*Superseded 2026-12-23.* The token no longer exists. Auth mode is `setup`, `local-account` or `recovery`; `setup` shows the setup page, which posts to `/api/setup` and closes for good once an owner exists.

SessionWorkspace owns mounted account state. State/session profile carry opaque per-server HMAC correlation stamps, never raw session tokens. X-Happy-Session is a failclosed client correlation check on authorized requests. A session change clears forms, files, audit exports and assistant output; per-authority unknown receipt metadata alone survives in bounded RAM for authorized reconciliation after relogin. Old callbacks cannot publish into a new session. BroadcastChannel carries only a literal change signal and re-reads the real shared cookie; absent-session restoration is silent, while submitted credential failure has its generic error. Viewer read actions remain available and mutation controls are disabled; server ACL remains authoritative. Cookies remain absolute30minute RAM sessions. Typed account writes and account-wide session revocation follow the contracts below. First initialization/intact-owner recovery are local CLI-only; persistent login and general backup restoration remain open; selective revocation follows the bounded contract below.

*Superseded 2026-12-23.* First initialization is the setup page; sessions slide (30 minutes idle, 12 hours at most) and「保持登录」extends them to 30 days; a forgotten password is reset with `happy account reset-password` on the machine. Identity recovery and general backup restoration remain open.

ApprovalReview.vue now owns the shared review frame, expiry/config/identity version presentation, unknown-result state and explicit cancel/apply controls. ConfigurationReview supplies existing service-specific safe evidence/impact/recovery; ProfileView supplies only verified display-name differences and cannot smuggle role/scope changes into that review. Pure own display-name updates retain authentication version/session validity while advancing identity/config-approval context; root and module preview gates invalidate on the exact config/identity tuple, not on an unchanged refresh.

ProfileView owns account/profile reads and exact reauthenticated profile-preview→confirm→execute/cancel→readback. Unsubmitted passwords and their visibility clear on route leave, every completed attempt, session transition and unmount; only normal name draft and unresolved receipt ownership may survive navigation. An unknown execute never retries automatically; actual permitted state or original recent receipts resolve it. Current-password failure keeps an otherwise valid session; revoked-session responses clear it. Known401 non-execution clears the local receipt before session reset. Own history is capped20 and links to actual scoped/paged audit. Callback generations and input/config/identity gates reject late replies. Cancel/success restore editing/heading focus only when the review owned it and no intervening focus destination was chosen. The actual current-session panel explicitly states30minute process-memory lifetime and restart sign-in; no persistent-login toggle is offered.

AccountAccessView owns the existing-account access editor. Only actual enrolled unrestricted-owner capability exposes it. account-access-model owns bounded metadata parsing, exact role/disabled review validation and capability-aware route fallback. Native selects/checkboxes preserve scope/verifier; one current-password verification and explicit review cover each sensitive change. ApprovalReview remains the shared frame owner. Password/show state clears on requests, route leave and teardown; unknown writes reconcile original jobs without replay. Self authority changes end the old session. Deleted tombstones are excluded from this no-delete editor; effective scope reflects role and authorized service names.

AccountCredentialView owns create/password secret ingress and safe metadata review; AccountAccessView owns list/selection/mode and combines child pending/unknown/awaiting state. Both have single DOM roots for route/mode v-show and reject inactive mutations. Secret edits invalidate the exact preview epoch; programmatic clearing is synchronous and does not destroy a newly bound review. All three secret inputs and visibility clear after bounded requests, mode/route/version changes and teardown. Forms use application-owned validation with novalidate; passwords never enter a draft key. Native role/scope controls are metadata only. A missing local policy disables credential buttons without disabling current login; provenance is declaration, not certification. Opening a credential mode focuses its heading; review cancel/success use the shared focus lease. Protected new-credential browser submission remains manual acceptance.

Account scope editing reuses AccountAccessView and account-access-model, with separate scope payload/review parsing and typed routes. Modes invalidate outstanding review/drafts and clear current-password visibility; the shared form locks metadata while a plan exists. The final review shows both restriction mode and actual service names before and after. Empty selected scope grants no service access. Existing disabled services may be selected; unknown names never become implicit future grants. Native core permission checks own the effective role/scope semantics. Cancel captures its operation-specific focus target before awaiting the response: scope returns to access-scoped, role/status to access-role. The existing focus lease prevents late callbacks from stealing a new destination.

AccountSessionsView owns bounded session metadata and explicit ALL-existing-session revocation, with account-sessions-model owning safe DTO/review parsing. The root mutation registry owns pending/unknown receipts as for other modules. Viewer/scoped users manage self only; owner target changes clear loaded data immediately. Separate selector and mutation holds keep failed target loads recoverable while disallowing stale-account previews; loaded ID must equal the chosen target. Reauthentication secret/visibility clear after requests, route changes and teardown. Review states target, all-existing-session impact, unchanged password/permissions, reads already started and committed-job semantics. Self success returns to sign-in; unknown never repeats the mutation and recent authorized receipts after sign-in permit diagnosis. Cancel returns to the password input through the shared focus lease. RAM30minute/restart semantics stay explicit; no individual-session toggle pretends to work.

LocalIdentityGuide.vue owns a native login-page disclosure driven only by the actual auth/mode result. Unknown/read-error hides it; bootstrap shows initialization, enrolled/fenced shows intact-owner recovery. It contains no write action, password field, data path or account record. It explains same-OS-owner custody, stopping Happy, exact0700/0600/ACL restrictions, private JSON/policy files,3minute exact terminal confirmation, service disabling, unknown journal resume and the absence of a recovery web listener after startup failure. App retains login/auth-mode ownership. Native details/summary owns keyboard focus/open state; six keyed languages, shared four-theme tokens and wrapping technical commands preserve narrow-screen reading. No soft-pilot/global navigation redesign is implied. Protected browser credential entry remains human acceptance.

*Superseded 2026-12-23.* The product has no bootstrap mode: initialization is the setup page, and password reset is the on-machine command.

Selective session contract source: docs/superpowers/specs/2026-10-30-selective-sessions-design.md and core/account_session_selection.go. AccountSessionsView/account-sessions-model remain the single management owner, with native mode select and single-row radio ownership (one selected public label; no all-pages/matching-results claim). RAM-only private selection is deliberately not URL/preference-persisted. The core owns issued session metadata and opaque30minute authority; server owns cookies and exact intent replacement. Single and self-other-only use separate selective routes from ALL; exact listed IDs/target/current-impact are reviewed. Account metadata/authVersion remain unchanged; only aggregate identity version advances. Others-set membership changes require a new preview; unrelated membership cannot broaden single. Reauthentication does not renew login. Normal selective success ends only listed authority; current signs out only when selected. Uncertain storage and restart can invalidate ALL RAM sessions, so exclusion from scope is not a durability guarantee. Recent receipts show original safe selection without replaying retirement. Native scope/target/row changes clear password/visibility and invalidate preview. Failed reads remove usable old data. Cancel returns focus to the chosen row or scope select; known execution failure restores that same logical control, success to heading, subject to existing no-focus-theft lease. Four-theme/six-locale and narrow/open-native-select checks remain required before stage completion; browser new credential handoff stays separate.


## Isolated reference-layout pilot

NavigationShell.vue owns seven-group disclosure, collapsed rail, narrow modal navigation and the account-footer slot. The catalog is navigation-model.ts. Presentation preferences only are allowlisted in happy.reference-navigation; no route, identity or query is persisted. Navigation uses native buttons to preserve existing App tab/state ownership. Unimplemented destinations show explicit boundary text; partial module placeholders link to the delivered overview flow without claiming completion. Account and session destinations retain server capability gates and existing accountRoute reconciliation.

IPDatabaseView.vue owns transient local name filtering with an explicit clear/focus action and ten-row clamped paging over the already bounded server list. Summary counts derive only from state.services and state.version. Native semantic table owns horizontal overflow; document owns vertical forms/history/approval scrolling. Priority and enabled-state actions retain every existing blocked/canWrite/unknown/approval check. Query input, version invalidation, stale response cancellation and actual literal-only lookup owners are unchanged. Hidden module views remain mounted for existing receipts.

Canonical native select ownership extends to topbar locale/theme and table priority; OS popup accepted. Footer AccountMenu keeps its existing fixed popover placement and keyboard owner. Mobile navigation temporarily inerts sibling shell surfaces, restores prior inert/overflow state, traps Tab and restores trigger focus on Escape. No new credential-entry/change automation is part of visual validation.


## Detail-refinement presentation owner

The paired-reference refinement changes presentation only. console.css owns the isolated shell/table typography, semantic surface adapters, fixed table column geometry, hover/focus/disabled appearance and responsive layout. style.css remains baseline scrollbar/form/overlay owner; themes.json remains sole color owner. IPDB priority/enabled-state calls, root mutation fencing, account menu authority and review/cancel/apply/session semantics are unchanged. The table owns its440px maximum scroll region and940px minimum width; forms/history remain document-scrolling. Browser keyboard checks on the actual last of four rows confirm Tab exposes the focused action inside both table and viewport; narrow view automatically scrolls horizontally while the document itself stays within379px. Native select OS popup ownership remains accepted; no authored popup or new keyboard handler is introduced.

## Orb safe-placement contract

The single App orb stores requested edge/y only. Shared orb-layout/use-orb-avoidance resolve defaults, restored values, keyboard movement and drag release against the current visual viewport, visible actionable controls/protected regions and internal scrollbars, with8px separation. No unsafe initial style is exposed before measuring. Scroll, resize, font/layout/DOM changes, locale/theme/route and focus trigger bounded coalesced remeasurement; listeners/observers are cleaned on unmount. Explicit custom critical regions may declare data-orb-avoid; noncanonical scroll surfaces may declare data-orb-scroll. Native select OS popups remain browser-owned above page content.

If no safe edge exists, the same button docks at document end in normal flow below overlay layers, retaining normal Tab/activation and settings hide/reopen. Passive scroll/own-layout changes keep this dock stable; actual layout changes or explicit movement/enable/viewport changes can resume floating. Passive resolution never overwrites stored intent. Keyboard movement starts from resolved coordinates, skips obstacles in its direction and tries the opposite edge before moving backwards. Active pointer capture may follow the pointer; a docked drag retains its flow placeholder, then resolves safely on release; cancel preserves prior intent. This does not stop an already approved job, grant tool authority or change session/domain behavior. Real rendered/control-hit verification and full device/AX qualification remain distinct evidence.

## Four-theme visual evidence boundary

## Controlled private-service variant

The existing App service form owns the loopback/private draft and shares the same preview/approve/cancel/mutation/session gates. Only the server capability exposes an editable private mode; the backend rechecks enrolled unrestricted ownership. It is never a saved global network permission. Private changes show actual CIDRs/addresses in the shared before/after evidence plus NAT/identity/reach warnings. No preapproval target contact, and existing live private endpoints require an approved stop before policy/target/protocol/listen changes. Draft edits discard old review; preference changes preserve drafts and never execute. Native fields are retained; invalid private precheck focuses the source policy field, server errors remain in the shared alert. Successful cancellation restores preview-launch focus after busy clears without crossing session boundaries. Unknown execution uses the existing enrolled write fence and original receipt resolution, never an automatic retry. No new overlay/scroll owner.


The four named themes must each have actual rendered IPDB visual evidence for surface/text/boundary/action/selection and keyboard focus, with same data/viewport comparison. Functional24-combination theme/locale tests alone do not fulfill this criterion. New cangqiu/yaolu screenshots preserve original brand roles, canonical shared interactions and real synthetic data; no per-theme behavior forks. Current evidence and limits are recorded in docs/evidence/four-theme-visual/README.md; user review and full accessibility/platform qualification remain separate gates.


## Independently approved HTTP rules on one listener

Source: docs/superpowers/specs/2026-11-01-shared-http-design.md and core sealed-Spec/ACL contract. App owns native new/copy/load actions; service-payload owns full replacement/reset, detached networkDraft owns network fields. Copy is a stopped client draft with empty new identity, not a granted write. Existing/successfully saved identity remains fixed, including success reconciled from an unknown receipt for the same sealed plan and current draft. During pending/unknown, new/copy/load network-editor changes are blocked; passive module navigation retains its prior owner. Draft replacement invalidates the old preview. Cancel restores preview focus; fresh/copy places focus on name. Each sibling has its own preview/approval/stop. UI/review explains stopped match reservation and stricter whole-authority canonical paths when any non-root prefix exists. No hidden sibling identity/count is projected. Native selects and current four-theme tokens/shared review/live feedback remain canonical.


## Fixed-target redirect variant

Source: docs/superpowers/specs/2026-11-01-fixed-redirect-design.md. Existing service form/review/receipt lifecycle remains canonical. Action is HTTP proxy or fixed redirect; native status/query controls and source endpoint remain explicit. Configured URL is fixed, no variable/template/request authority expansion. service-payload strips inactive action fields; complete load/new/copy reset keeps old omitted fields from another rule. Copy remains stopped/new identity; action edits invalidate preview and live policy requires an approved stop. Unknown submission blocks replacement/retry; success from original-job reconciliation fixes saved identity. URL/client errors focus associated input and disclose correction; shared review displays exact policy and limits. Redirect/source-realm validation is server-authoritative; client uses actual window hostname only for corresponding field feedback. Production CLI derives immutable management cookie realm from canonical listen; source-loopback test fixture uses a genuinely different localhost realm, not an account bypass. No API can alter it. All credentials/bodies receive no Location. Browser destination credentials beyond known source policy are not controlled by the server; do not imply total client secret suppression or destination TLS/reach qualification. Global semantic controls/tokens, cancel focus and narrow document scrolling are unchanged. Redirect-specific diagnostic labels/statuses have no false upstream success.


## Redirect path variables

Source: docs/superpowers/specs/2026-11-01-redirect-path-design.md. Existing sealed URL is canonical state. Native derived selector delegates to one pure transform; invalid URI transformation is a no-op and selection is reset from the URL (no phantom mode). Switching to fixed preserves literal prefix/trailing slash. No hidden second field is serialized. Config edits invalidate previews; shared review exposes raw template and full request path including match-prefix transfer risk, query independence and output bound. Existing manager realm/target/source/body/credentials/method/cache/stop/unknown/reconciliation semantics remain. No client-authority variable. Output URLs are serialized from approved structured origin/Path, never URL-resolved against incoming data. Summary excludes query/userinfo/fragment defensively even before normal validation.

## Fixed proxy response header rows

App native rows + service-response-headers.ts own editor validation; server remains authoritative. Up to8 unique case-insensitive names; ASCII public fixed strings, no implicit trimming or multi-value joins. Unsupported/reserved/protocol/cookie/auth/CORS fields reject. Final upstream non101 response only: replace configured name with one value, suppress same-name trailers; no request, local-error or101 rewriting. No secret values in read-tool summaries. Ordinary upstream cookies remain, management-cookie trailers are filtered even with no fixed headers.

service-payload.ts detaches rows on load/copy/payload/reset and excludes hidden redirect/nonHTTP policy. Enabled effective changes require an approved stop, then a separately approved update/re-enable; equivalent name case/order does not create a policy change. Unknown outcome retains original rule identity and disables inputs/add/remove through existing fieldset. Per-field errors + indexed labels, remove→remaining row/add, add→new name, cancel→preview; narrow columns stack. Full exact-value review remains shared ConfigurationReview; concise public warning and expandable limits share six-language message keys. Native select popup/arrow selection and other-platform qualification remain separately unverified.

## Approved exact-Origin proxy CORS

Source docs/superpowers/specs/2026-11-02-cors-design.md. One optional typed policy belongs to each proxy rule; nil retains upstream CORS, enabled policy scrubs final upstream CORS/trailer values and shares only approved public responses. Origins exactly match canonical scheme/host/port; methods and public request headers bounded. No credentials/wildcards, local preflight/no-store/Max-Age0, Vary merged including no-Origin responses. Origin-bearing HTTP also requires explicit same-Origin listing; WebSocket remains its prior own-Origin contract. Neither CORS nor lack of Origin grants object/source/management access or replaces authentication/CSRF defenses. Unsupported IDN A-labels/mappedIPv6 are explicit remaining interoperability, not implied canonical support.

App owns one CORSDraft (checkbox/raw lines/raw comma lists), service-cors.ts parsing/validation/copy and service-payload.ts serialization; clear/load/copy/logout reset that owner with existing service/network reset. Watcher invalidates preview on draft changes, hidden action/kind excludes policy. Inherited pending/unknown fieldset locks cover every control; no new execute/retry path. First invalid origin/method/header gets focus+described inline error; cancellation and receipt identity use existing owners. Shared review shows exact policy/risk, no new modal. Existing token/narrow/document scroll/keyboard conventions remain. No production configuration changed by development tests.

## Explicit CORS response-header reading

HTTPCORSPolicy.exposeHeaders is part of the same sealed per-rule policy and stop-first lifecycle. Server/TS allow only bounded explicit public metadata/nonreserved X-* and reject wildcard, Cookie/auth/management/framing/protocol/security or common secret-name components. Raw ASCII validation precedes lower/sort, and copies detach the new list at Spec/plan/runtime/raw-draft boundaries. Empty/nil equal; browser-safelisted fields cannot be withdrawn with this list. Selected fixed public response fields retain the same Header.Set values; selected upstream values are not rewritten or automatically classified as nonsecret.

Only approved actual final non101 responses emit one stored Expose list; preflight/noOrigin/denial/localerror none, upstream/trailer exposure never widens it. Existing Vary and upstream cache policy remain; prior delivered/cacheable public values cannot be retroactively revoked, so tests use fresh/no-store fetches for policy transition assertions. CORS off preserves upstream Expose behavior. App's single CORSDraft and existing unknown/preview/reconciliation/cancel/focus owner are reused; new input gets indexed field feedback and participates in native narrow Tab order. No new execute/authorization/cache purge or production configuration path.

## Opt-in Web access metadata

Source: docs/superpowers/plans/2026-11-01-web-access-log.md. AccessLogView owns the history access subview; App's native history selector preserves the audit sibling. AuditPager is the shared snapshot/cursor and stale-response owner with typed access/audit variants. Transient filters and opaque cursors stay in mounted RAM, never URLs or persistent preferences. Native select/datetime-local behavior remains OS-owned. Main document scrolls, table owns horizontal overflow; no new style owner.

Only actual canManageAccessLog grants policy/status UI; server authorization remains authoritative. Collection defaults off, review binds policy/config versions and exact before/after values. ApprovalReview owns explicit execute/cancel; per-plan key persists through uncertain execution. MutationRegistry and SessionWorkspace bind pending/unknown/logout/session events. Known expiry/conflict requires a fresh preview; unknown permits only original-receipt checking and blocks new execution. Receipt missing remains unknown; blocked storage requires preserving data and checking/reopening, never blind retry. Cancel restores preview focus through the shared no-focus-theft lease. Reads invalidate on navigation/config/identity/unmount. Query errors preserve the displayed snapshot until an explicit new search; cursor expiry directs fresh search. No access export/delete/archive action is implied. Retention compacts only the separate opt-in access store; existing audit history is unaffected. Queue overflow and pre-flush loss limits remain explicit. Four-theme/six-locale source checks supplement, rather than replace, actual browser/linguistic qualification.

Access recovery retains one detached bounded plan/key per owner in SessionWorkspace's existing bounded RAM context map, emitted before execute dispatch and captured before session reset. Same-owner reauthentication restores only unknown read-only receipt checking; it never restores execution authority, even while the original plan is unexpired. Other owners receive a separate empty context, and stale child events cannot alter the new owner. No client persistence is used. Only a matched nonempty receipt ID with exact plan ID, succeeded status and successor policy version clears evidence, or a known pre-write rejection clears it before an unauthorized transition. Unknown/unmount retain it. Successful receipt checking restores focus from the disappearing check button to the preview launcher through the existing lease.

## Typed service-status schedules

Source: docs/superpowers/specs/2026-11-02-typed-scheduler-design.md. ScheduleView + schedule-model own the M06 mounted list/editor and bounded recent runs. Only actual canManageSchedules exposes the editor; readers receive server-scoped tasks/runs without editor controls. New/copy starts disabled; copy clears the task identity, existing selected identity stays read-only, and replacement actions visibly warn about unsaved draft replacement. Existing native controls, noValidate/first-invalid focus and shared feedback/ApprovalReview remain canonical. Interval10–86400seconds starts relative to approval in UTC; dailyHH:MM uses an explicit IANA zone. DST missing times skip that date, repeated times run earliest once; late beyond5seconds, overlap or capacity skips never catch up/retry. Grant expiry is entered in device-local time and converted to UTC, at most7days; enabled requires future expiry, disabled updates may retain past expiry. Preview next time is advisory; list next time is durable server state. Run history is at most128, paged10, with runtime/configVersion/observedAt only; it grants no execution authority. There is no run-now action. History distinguishes scheduled occurrence from observed status time. Both display the exact returned RFC3339 timestamp, including offset and fractional seconds when present; an absent observation is labeled, never inferred from the due time. Optional history filters apply to already authorized retained rows before paging; task instance and legacy groups remain distinct, and filtering sends no request.

API transport + ReadEpoch own stale reads, while App's MutationRegistry and SessionWorkspace own cross-module mutation fencing and opaque-owner RAM evidence. One detached bounded plan/key is emitted before execute dispatch and captured during session reset; same-owner reauthentication restores original receipt checking only. Strict nonempty receipt ID, exact plan ID, succeeded status and exact successor version are required to clear unknown evidence. Missing receipt or uncertain transport retains evidence and never retries execution. Other owners receive empty context, and stale child callbacks cannot alter a new session. Review cancellation/known execution completion/check success restore the corresponding launcher through the shared no-focus-theft lease after busy controls unlock. Navigation/config/identity invalidate ordinary previews and reads; unmount invalidates all callbacks. No browser persistence, generic task runner or network probe is added. Actual browser flow, narrow viewport, keyboard/native popup, locale/theme state and platform/linguistic qualification remain separately required.

Schedule expiry draft metadata preserves the exact stored RFC3339 instant, including seconds/fractions and a later DST-fold offset, while the device-local minute field is untouched. Only editing that expiry control clears the preserved instant and uses native local-time conversion. Copy retains the same expiry but always starts disabled; no draft metadata enters the API or persistent browser storage.

## M04 passive configuration and explicit Binding

Source: docs/superpowers/specs/2026-11-02-stun-loopback-design.md. StunView/stun-model own exact passive config payload, canonical loopback client feedback, disabled new/copy and immutable existing identity. App routes passive load/copy away from the forwarding editor and excludes STUN from forwarder inventory. Native fields/noValidate/IME suppression, first-invalid described error, ConfigurationReview/ApprovalReview, live status and existing focus lease remain canonical. Main document owns scrolling; bounded history shows the most recent20 authorized Binding jobs; a bound current receipt outside that range replaces the twentieth row so original-result checking and acknowledgement remain reachable. Scope and remaining external/auth/transport/keepalive/NAT work stay visible; configured means no server contacted.

Binding uses distinct preview/execute/result/cancel routes. A single plan/key becomes read-only immediately before dispatch; strict original plan/job identity and recognized operation are required for terminal reconciliation. Config success additionally requires the exact successor version. Running polls only authorized result reads, every500ms while active. Unknown or missing receipts never cause replay. Generic state can recover an accepted job after a lost execute reply. SessionWorkspace retains one detached original approval/key/job ID per opaque owner in RAM and restores read-only checking only; no browser persistence or execution authority survives restoration. App's MutationRegistry fences pending/unknown work across modules. Cancellation acknowledgement is followed by result checks and cannot recall sent packets. Viewers receive no editor/probe/cancel controls. Successful loopback-only observations explicitly remain unauthenticated ephemeral UDP socket reports; fingerprint CRC is framing evidence only. Actual browser, four-theme/narrow/focus and linguistic qualification remain separate from SSR/model checks.

For a loopback Binding profile, omitted transport is the historical UDP format. The canonical STUN form offers a native UDP/TCP selector, binds the selected protocol into the exact preview, and displays the protocol in the durable result. TCP fixes the maximum sends to one. This does not create a listener, keepalive, public STUN target or proof of NAT reachability.

A current/recovered submitted Binding may release its local fence only after an authenticated original-result read matches nonempty job ID, plan ID, service and operation, with canonical unknown/interrupted in both current state and readback. Missing/running/persistence-uncertain evidence cannot qualify. The explicit localized `stun-acknowledge-<jobId>` action makes no request and changes no historical status; it clears only this component's own receipt/approval. Actual owner authority, active view, unchanged identity/config and all other module/storage fences remain required. Bounded128 acknowledgement identities remain in the existing per-owner RAM context; verification itself never survives reauthentication. Old plan IDs cannot be reused in the component; the next transaction needs a fresh plan/key/review/confirmation. Unrelated historical unknown records are read-only history and do not create new mutation authority or fences.

## Approved shared frontend HTTPS

Source: docs/superpowers/plans/2026-11-02-m02-frontend-tls-workflow.md and typed frontend_tls gateway/API. FrontendTLSView/frontend-tls-model own the all-listener business variant; ApprovalReview, API/authenticationTransaction, ReadEpoch, App MutationRegistry and SessionWorkspace remain canonical. Only actual unrestricted enrolled admin capability exposes settings; server ACL independently enforces it. Scoped services still show persisted HTTPS intent without granting listener-wide management.

Explicit native file handoff is secure-context-only, UTF8PEM<=4096bytes. Selection alone sends nothing; bytes/string refs drop after staging and native file clears. Public metadata only in bounded owner RAM; no key/Src reference in recovery, URL, browser storage, review, job or log. Staged materials/approvals bind session/config/identity and expire in2minutes; confirmed provider is process-only, not persistent custody or a trust assertion. Restart locks persisted HTTPS/no plaintext fallback and requires new material+approval. Same-version state refresh preserves input/read validity; actual version/identity, navigation, owner or other-mutation changes invalidate unsubmitted evidence. A separate read-retry remains usable after initial failure.

Submitted approval becomes read-only before dispatch. Opaque-owner recovery restores checking only, never execution. Only exact nonempty original job/plan/operation/digest/service/successor-version terminal receipt clears the fence; generic job reconciliation cannot do so. Unknown remains visible and never replays a write. Cancel is preview-only; known cancel/terminal completion/check restores launcher only through the existing no-focus-theft lease after controls unlock. HTTP-rule new/copy/load preserve declared HTTPS intent and cannot silently move to plaintext. Stop affects all listed rules/connections and remains distinct from destroying the process key cache. Native OS popup/AX/production trust and real credential handoff remain separate acceptance boundaries.

## Exact SNI certificate sets

Source: docs/superpowers/specs/2026-11-02-m02-sni-design.md. FrontendTLSView/frontend-tls-model extend their existing native/control/ApprovalReview owners. One explicit set covers every configured host exactly once, one row per certificate; complete before/after groups are reviewed, never implicitly prioritized/defaulted. Legacy single-field replacement cannot erase an existing multi-cert group. Add/remove rows affect only a draft and return focus to new select/add; load explicitly replaces the public mapping draft. Host fields accept comma/newline separators and bind exact existing lowercase domains, without ports/wildcards or hidden normalization.

One shared certificate/file handoff stages each matching key separately. Switching the picker clears the native file, preserves only other current-config public stage IDs until expiry, and never retries private bytes; identity/config/listener/navigation/session reset discards all stage metadata. Public staged metadata is not persisted or put into recovery. Submitted/unknown recovery keeps the complete detached public reviewed set, original key/job only, permits original-result checking and never execution. Preference changes preserve the set. Schema5/no downgrade, unknown SNI/no default and SNI/HTTP Host identity refusal are core authority; frontend checks are feedback. Listener-wide missing material affects all listed rules and is visibly disclosed; ordinary per-rule stop is independent. No native NAS/router compatibility is inferred from this UI or Docker tests.

M02 explicit mixed transport: FrontendTLSView/frontend-tls-model remain the complete-listener variant owners. Native checkbox + resize-none textarea choose an exact plaintext domain subset, default empty; no inferred downgrade or TLS-failure retry. Public previous/current/new permission and unencrypted HTTP/WS warning are part of the same ApprovalReview, detached owner RAM history and receipt-only recovery. Listener change resets draft, success/check fills only the original listener, config/identity/navigation invalidate ordinary work, and unknown evidence is preserved without replay. Field validation focuses the domain control; disable and restart lock close both protocols. Generic service drafts cannot grant plaintext.

The mixed transport help and confirmation warning declare data-orb-avoid on the existing shared geometry owner. Actual scroll alignment reproduced occlusion before the marker; final four-theme browser geometry checks verify separation. Requested/saved orb placement and keyboard movement still use the canonical owner; no screenshot-only manual relocation.


M02 HTTPS-upgrade variant: same canonical TLS/service/review owners, native controls and current-vs-draft separation. Exact domain upgrade and path inherit/deny/redirect compose under a deny upper bound; no automatic plaintext enable, credential forwarding or WS downgrade. Query policy and all sibling effects appear in review. Failed receipt requires authoritative same-version current reload before preview; unknown result only checks its original receipt. Cancel retains draft and restores launching control. New risk help participates in shared orb avoidance. Short-term material never survives restart; actual listener remains locked until fresh pairing and approval. No production custody or platform qualification is implied.


M02 exact-IDNA variant reuses App native authority input, generic ConfigurationReview and FrontendTLSView. The original draft remains visible; adjacent ASCII estimate explicitly defers to server approval, whose canonical authority is separately labeled. Unsupported wildcard/IP/IPv6/mapped forms and visual-homograph/strict canonical WS-Origin limits are explicit, not hidden behind an ASCII-only error. TLS domain lists normalize before subset/duplicate/binding checks without mutating the entered list until confirmed. Existing legacy exact token can stay unchanged but is never presented as newly IDNA-validated. Same four-theme surfaces/type/spacing and six keyed languages; all new safety text uses shared data-orb-avoid, no new overlay/palette/nav/Logo owner. Advisory browser tables can differ from authoritative Go profile; disagreement must fail visibly, never silently change an approved target. Accessibility/native-popup/glyph/language/physical-device qualification remains pending.

## M02 wildcard domain interaction

Reuse service draft/approval and full TLS group owners. Client pattern ASCII is advisory; raw original tokens are submitted and server authority is bound before approval. Pattern matching must never replace concrete SNI/Host equality or explicit expression membership for HTTP/redirect permission. Exact host wins before path, including stopped/path-miss scope; no wildcard fallback. Scope changes invalidate pending and attached leases on that listener; canceling a preview does not. One-label scope, full wildcard SAN, concrete canonical redirect/upstream authority, sibling reconnect cost and Schema8 backup/rollback limits remain visible in localized help and review. No new production custody/trust permission is implied.

## Backend DNS owner and state

Spec.backendDNS owns explicit resolver plus server-observed approved addresses; target is original canonical hostname:port. Client draft keeps raw target, detached loaded pins and resolver; outbound draft pins are empty and never authority. Server observation/plan.After pins are review evidence, resolver/query is not a backend TCP health probe. TTL renewal cannot authorize a changed set. Visible row status explains checked/pending/blocked and how to stop/repreview/reapprove; no arbitrary packet/error text. Critical DNS failure is outside collapsed diagnostics. Unknown operations use existing original-receipt state read, not a second execute button. Restart distinguishes confirmed persisted success (fresh same-set verification) from unresolved jobs (closed until explicit stop/reapproval). TLS RAM-material lock remains independent; unlocking frontend cannot bypass backend DNS. Schema9/backup and current IPv4/mixed limits are disclosed, not hidden compatibility assumptions.

Final DNS safety clarification: frontend TLS source activation is not DNS business activation. Service-level failure/unknown fence survives transport replacement and remains visible when no forward exists; healthy literal siblings can still use approved TLS. An outstanding service approval cannot heal a later DNS latch, and a failed DNS approval is single-use even on loopback. NODATA needs supported SOA/TTL proof; missing proof is a clear rejection, not an invented cache lifetime. Full compatibility remains an explicit M02 gap.

CNAME chain is detached evidence on load and discarded on outbound draft, then rendered from server observation. Up to8 canonical aliases and pins are approval-bound; A/AAAA disagreement is visible failure. TC uses same-server bounded TCP. Alias-only changes revoke old leases even if IPs match; stop/repreview is the existing recovery action.

Alias-bound current or retained historical configuration requires Schema10; direct DNS remains9. Older9 silently ignores unknown nested fields, so only the higher format floor prevents loss of alias authority; old versions must reject10, never delete fields to downgrade.

M02 backend family defaultIPv4 is omitted on wire; explicitIPv6/dual and dual-only preference persist in detached drafts, server approval and selectiveSchema11. Family changes never send requests. Outbound pins/chains empty; additionalIPv6CIDR only emitted for dualHTTP, hidden drafts do not grant scope. IPv4frontend/source contract unchanged; literalHTTP[::1] target requires full-owner capability. Shared review shows complete set, server selected IP/no automatic fallback and format/backup scope. Same original-receipt uncertainty and stop-first policy apply.

The root service form uses one networkErrorField computation for field error, valid() and preview admission. Family/range arguments cannot diverge between three separate invocations. Invalid IPv6-range placeholders stay neutral and never redirect focus from the real CIDR error or become outbound targets.

## Reconstructed private icon library (M10)

Sources: `internal/iconlibrary/{asset,store,http}.go`, `internal/core/icon_library.go` and the captured-source provenance in `docs/evidence/mac-rebuild-20261107/icon-library.md`. The standalone catalog owns bounded assets, plans and durable receipts; the management view consumes that contract, not an additional authorization system.

Canonical owners: App/SessionWorkspace for identity and receipt isolation; ApprovalReview for approval presentation; existing global form/buttons/focus tokens for controls. IconLibraryView adds only a responsive geometry grid using the four existing themes. The native filter select intentionally uses the OS popup. Search/filter are transient within this private session, not persisted in URLs/storage. Lists render the bounded catalog rather than introducing pagination.

One current own nontrashed normalized PNG may be explicitly read at the existing same-origin asset route and prepared as a verified bounded Blob. Only exact PNG signature and catalog SHA bytes qualify; the operator explicitly downloads after preparation. Loss of route, session, owner, visible exact revision/hash or read availability clears and revokes the link; no SVG or bulk/raw export. Only unrestricted owners may mutate. All writes require preview and explicit approval. Local discard stays enabled without server authority and never removes an unknown receipt. Unknown outcomes are reconciled, never replayed; logout retains only opaque receipt metadata in the canonical owner context. Inline discard confirmation is nonmodal, never claims focus trapping. Navigation hides but retains local draft; page unload and signout protect unsaved input. Session identity changes clear draft and isolate receipt context.

## Reconstructed business authentication and static-site policy (P4)

App remains the service draft and approval owner. BusinessAuthEditor owns only transient username/password refs and the stage lease; its public policy uses Spec.httpAuth. StaticSitePolicyEditor owns the native policy controls and Spec.staticPolicy. No new theme, type scale, select, modal, approval or notification owner is introduced. Six language keys and the four canonical semantic themes are retained.

Static services expose frontend Host/path/strip, HTTPS/plaintext permission, listener TLS state, source/listen network policy, authentication and immutable-site policy. They have no upstream target/pool/DNS/TLS/CORS/header/WebSocket controls. Their payload omits upstream and HTTPAction/Host-preservation/forward-header policy. Copy detaches public policy, disables the copy and carries no runtime, stage or credential. Review shows the configured cache policy alongside the authenticated effective no-store policy. Schema16 rebuild-v1 is a new format; historical Schema13–15 execution/migration is unsupported, not an asserted exact restoration.

Passwords never enter App/Spec/SessionWorkspace/preferences/storage/query/review/log. Usernames also stay out of those owners; the sole exception is the editor-local immutable username-only list rendered for its exact current preview, never a current credential inventory. Enabled authentication requires local stage then its dedicated preview. Disabled policy-only saves use ordinary preview. Local consume authority binds original owner/session, service, config/identity context and draft generation. Cleanup authority is deliberately narrower: obsolete stages may be best-effort discarded only in their original management session. New/load/copy/kind/route/cancel/logout/unmount, public edits and secret edits clear local secrets and invalidate unsubmitted approval immediately; failure to discard remotely cannot restore execution rights. Programmatic clearing during successful staging does not revoke the newly bound approval. Management logout does not stop committed business listeners. Restart requires fresh business credentials/unlock.

Before root busy disables the fieldset, the editor's shared validator exposes the local error and focuses the first invalid native control. Public-policy errors share that validator and aria-describedby/error state. Root composition events prevent IME submit, and cancel restores focus only when the original review still owns it. Static site/policy errors precede later frontend fields in visible order. Retained authentication drafts follow the same active-frontend boundary as the editor and payload: TCP/UDP/default-TCP preview skips hidden public-auth and credential-editor checks without deleting the draft. Switching back to HTTP/static restores both checks; HTTP redirect still exposes and rejects an incompatible authentication policy. Source: App.preview, service-payload.ts and internal/core/business_auth_model.go; offline regression evidence: docs/evidence/static-kind-preview.md.

Pending/unknown is sealed before Execute. Navigation and management-session changes never reopen its approval; only detached original receipt evidence is retained for the original opaque owner. State readback must have one matching plan/service/digest/version/operation/restoreVersion and valid job shape. First-observed job ID and creation timestamp become immutable evidence; status/code may advance. Malformed, contradictory terminal codes, missing/duplicate/foreign or nonterminal records stay unknown. Real failed codes use safe localized messages, never arbitrary remote text. No stage, new preview or second Execute is a receipt recovery action.

Mounted tests cover actual Vue state/events and delayed callbacks. The host renderer does not establish browser geometry, accessibility-tree/native-popup behavior or real IME correctness; 390px/four-theme browser validation and final integrated backend flows remain separate QA gates.

## Visitor authentication feedback variant

The isolated server-rendered visitor page owner is `internal/core/business_auth_page.go` with its `business_auth_ui` resources; it does not use management identity, preferences or the Vue form owner. The anonymous native POST form keeps `required` constraints without `novalidate` in delivered HTML so no-JS or script-failure visits retain browser-owned required-field validation. Only after the enhancement initializes does it set `noValidate` and own localized missing-field text, `aria-invalid`, conditional error descriptions and first-invalid focus. This is an explicit no-JS fallback exception to the usual enhanced-form contract. It checks emptiness only and never changes server credential validation, Origin/CSRF checks or submissions into scripted requests.

Error documents use an alert region with a focusable heading linked to the error explanation. Their initial native/JS focus is distinct from preference changes, which preserve current focus and typed input. No-JS validation UI follows the browser's language; enhanced feedback has all six product locales. Synthetic DOM and template assertions do not qualify real screenreader announcements, native validation behavior or browser focus; those require separate browser/assistive-technology evidence. At the task1 checkpoint this owner was deliberately unconnected to the production gate; task2 integration is described below.

The task2 visitor integration now calls that owner from the existing session-auth gate. HTML is a status-preserving representation, never a redirect or200 replacement for unauthorized traffic. The same read-only cookie check drives protected access and the signed-in page without renewal. Logout remains an explicit POST, successful login/logout discard all display/return parameters at the fixed mount root, and errors require an explicit fresh form. Basic/API semantics, strict Origin/CSRF, RAM ownership, TLS-first policy, management/business session separation and server limits remain authoritative. Existing Vary tokens survive the final writer. This protocol checkpoint still requires independent security and actual synthetic-TLS workflow qualification.


Visitor presentation preferences are an isolated named variant: six supported locale enums and four canonical theme enums plus system. The preference GET form is separate from the credential POST form; it cannot carry username, password or CSRF. Only validated lang/theme values survive into fixed auth action/recovery URLs. A successful native login or logout always returns 303 to the fixed business mount and drops those values. Enhanced preference changes preserve input-node identity, values and focus without network/storage access. No-JS preference navigation clears input and explicitly discloses this exception. The sole generated token/name sources are documented in DESIGN.md; no visitor-local palette or preference persistence is permitted.

Task 2's 3959e44 protocol checkpoint received independent scoped review without an open Critical/Important/Minor finding. Task 3 adds actual synthetic trusted-root Go TLS tests against the real proxy/static handlers, raw connection HEAD framing and native-form-derived slow-stream logout. These establish server protocol behavior, not browser-created Origin/Referer, browser UI or screenreader behavior. The reviewed 92f4a70 resources separately passed the Chromium HTTP renderer fixture; final candidate full gates and any required source rerun remain separate acceptance steps. Full product and strict HTTPS-browser qualification are not claimed.


## Bounded ordinary HTTP transfer workflow

Source: docs/superpowers/specs/2026-11-07-proxy-transfer-policy-design.md, sections4/7/8. App owns exactly one HTTPTransferDraft; http-transfer-model.ts owns raw-string defaults/strict validation/replacement/serialization. HTTPTransferEditor is a named native fieldset, not a parallel form, policy store or execution endpoint. Total/upload/header values remain raw strings through invalid input and locale/theme changes. Off retains local draft values but sends nil; non-HTTP and redirect actions never serialize hidden transfer policy. Non-UI servicePayload calls preserve a detached Spec policy. serviceDraft deep-copies public loaded/copy policy; new/load/copy/logout/owner/session transitions replace the active raw owner without sharing source references.

The existing service form owns noValidate, composition suppression, first-visible-invalid focus and synchronous duplicate admission. Fixed control IDs are http-transfer-enabled, http-transfer-total, http-transfer-upload and http-transfer-header. Each labeled raw input references live limits/error text and exposes aria-invalid; first-error focus occurs before request dispatch/fieldset busy. Every transfer edit invalidates the original preview through rootPreviewGate. ConfigurationReview shows explicit nil or complete version/total/upload/header before and after, with stop-first/Schema17 and connection/early-final costs. Cancellation, pending/unknown locking, MutationRegistry, SessionWorkspace and exact original-receipt checking retain their existing owners. No new retry or execution key is created for diagnostic observations.

http_transfer_completion_unverified is a neutral business observation, not failure or configuration save unknown/receiptUnknown. Its six-language title is followed by the section8.2 explanation, including normal Connection: close cost. Response counts and HTTP status including200 mean only upstream headers arrived; StateIdle is not proof of client application receipt or consumption. It neither holds editing nor exposes receipt recovery/replay. Existing genuine configuration unknown still fences controls and only exact original evidence releases it; neutral observations cannot clear that fence. Four canonical themes use unchanged neutral caption/text tokens. Tests use the existing mounted Vue host renderer with synthetic state/API responses; they do not establish transport behavior, real browser layout, accessibility-tree/native-popup or professional translation qualification.


### P4 complete-set replacement and staging cancellation

BusinessAuthEditor owns stable keyed one-to-eight native rows and ordered first-invalid feedback. Exact-byte case-sensitive usernames preserve spaces and Unicode spelling; passwords retain NFC/admission byte bounds. Add focuses the new username; Remove releases that row's references and focuses the next surviving username or previous one. One-row Remove/eight-row Add are disabled with visible explanation. Local validation preserves all input. A request snapshot is serialized once; input/request secret references clear on dispatch or cancellation before queued dispatch. Server failure requires full re-entry. Locale/theme and visibility toggles neither invalidate nor submit rows. IME admission remains blocked.

The existing preview/validate/reset/submitted methods remain; `reviewPlanId?: string` binds display to the parent's exact Plan. Additional exposed readonly `staging: boolean` and `cancelStaging(): boolean` carry no names/passwords/stageID. App places a native staging-only cancel button outside its outer disabled fieldset. Cancellation invalidates/aborts only this editor's current stage request and releases only its corresponding root preview busy owner; it cannot cancel Execute/unknown or another module. Both levels use per-operation owners/generations so stale completion cannot publish review or clear newer busy state. Cancel restores the preview launcher after enabling, only under the existing session/no-focus-theft conditions. API external abort retains the eight-second timeout/error mapping and cleans its listener/timer; only staging supplies a signal.

Review names come from the same detached request snapshot, remain only inside the editor and require exact service/policy/count/plan/generation/context/authority binding. All edits/add/remove/public fields/navigation/cancel/session changes invalidate them; submitted clears them before Execute. Count is server preview metadata only. ConfigurationReview labels ordinary staged count separately from original approved count during unknown recovery and warns that applying replaces every credential, signs out all visitors and stops active authorized transfers. ServiceReceipt/SessionWorkspace remain count/name/stage-free; recovered receipts and current-state say unavailable and never infer zero/one or replay stage/preview/Execute. Critical row-limit and credential-bound help uses the canonical data-orb-avoid geometry owner; narrow-screen overlap must be checked in a real browser. Mounted-host coverage is not browser geometry/AX/linguistic evidence.

Recovered root receipts retain no operation-specific credential metadata. Their shared banner uses conditional visitor-authentication guidance in all six locales; current draft fields never establish what the original operation involved. BusinessAuthEditor and ConfigurationReview keep their authentication-specific unavailable-count copy. No receipt or SessionWorkspace expansion.

## Controlled WoL workflow and recovery

Business authority: docs/superpowers/specs/2026-11-09-controlled-wake-on-lan.md §§3–4,6–7,9. WOLView/wol-model own the bounded native form, typed result admission and read-only context. Shared API transport, ConfigurationReview/ApprovalReview, SessionWorkspace, MutationRegistry, locale provider and style/theme/scrollbar owners remain canonical. Mode/port/interface use native selects with accepted OS geometry; no parallel dialog, toast, palette or persistence owner is introduced.

- Save/enable: validate passive WoL-only fields → generic configuration preview → shared before/after/impact/recovery → explicit generic Execute → exact configuration receipt. Saving, enabling and loading do not enumerate interfaces or send. Names stay immutable after creation. MAC normalization is limited to hex case/delimiter; other inputs are not trimmed or repaired. Offline interface configuration can be saved.
- Refresh: explicit owner button → bounded validated interface response → configured native selection, unavailable reason or inline error. No automatic refresh/poll/fallback. Server endpoint remains the capability authority; UI gating uses enrolled auth mode and real server account-management capability, never identity labels.
- Send: enabled saved profile → typed send preview → exact config/interfaceIndex/102-byte/one-datagram/full frontier/prior-unknown evidence and expiry → explicit single-use Execute. Positive safe identityVersion must match current management state; missing/zero/unsafe/mismatched current or preview versions cannot create executable approval. This coordinator ruling narrows WoL only, not old Plan compatibility.
- Receipt: seal detached original plan/service/version/digest/review before request; retain no execution key in recovery. Direct Execute response and typed send-result must match full review/frontier/next ordinal and immutable first job ID/time plus closed status/code mapping. PlanID/status alone in state never resolves a send. Lost response finds exactly one authorized original PlanID+operation, then performs typed send-result. All results remain device-unverified.
- Any Execute failure without a trusted result keeps the original PlanID and a result-to-be-checked state. Ordinary HTTP errors or a temporarily absent job do not prove non-admission or reopen approval. An explicit live-owner “Cancel original approval and check” action now uses the coordinator-approved cancel-then-complete-state proof recorded in the controlled-WoL ledger and task-2-report.md. Exact cancel success must precede a complete authorized unfenced state with no retained original-plan intent; an existing Job uses the original sealed typed read. Owner/session/identity, capability and route-generation guards reject stale callbacks. Only this proof releases the original local pending context, preserves draft, and requires a new explicit preview and approval. It creates no receipt or automatic request and is not restored from historical recovery. There is no error-code retry whitelist.
- Fresh unknown typed read → separate explicit acknowledgment → new preview → separate explicit Execute. Neither acknowledgment nor a historical read resolves old unknown records or clears a global persistence fence. Review/ack IDs and plans are RAM-only, expire, and are discarded on authority/config/version/route changes. They never enter storage, URLs or recovery snapshots.
- Cancel before admission uses generic cancel and restores its launch control only if focus/route still belong to that action. Admitted cancel is only a request: it cannot retract an accepted write and never means definitely not sent. Navigation hides/discards unsubmitted review while preserving draft; theme/locale only relabel, never request/send. Session change unmounts the view and restores only owner-keyed RAM read evidence, never executable approval.
- Read-only historical inspection remains possible while another original receipt is unresolved, using a separate display result. It cannot overwrite that original context or mint usable new-packet authority. Full reload can inspect valid authorized history without reconstructing an old Plan. Known persistence fences explain verified-reopen recovery and explicitly make no promise that signing in clears them.
- Running send history, separate read-only inspection, and the original typed receipt share the same result labels. A recorded send intent stays pending, not unknown; socket acceptance is not a wake or delivery claim. The history section explicitly says device state is unverified for every row.

Generic App reconciliation excludes wol.send alongside frontend TLS. The typed owner alone releases its mutation fence after a matching result; retained unknown history and backend frontier remain authoritative. Invalid/malformed/duplicate/foreign/nonterminal results do not become terminal. New WoL response paths alone use bounded16KiB, fatal-UTF8, duplicate-key/invalid-Unicode/trailing-input rejection; unrelated API parsing stays unchanged.

Evidence: web/tests/wol-model.test.ts and wol-workflow.test.ts exercise pure contracts and mounted Vue hosts with synthetic identities, never NIC enumeration, real credentials or LAN sends. The24 locale/theme attribute cases do not qualify computed CSS, real theme contrast or OS popup/AX/keyboard/native behavior. Actual task5 cases and limits are in .superpowers/sdd/2026-11-09-controlled-wake-on-lan/task-3-report.md.


Task4 adds only the existing native button/inline status variant for explicit non-admission reconciliation. API proof reads use bounded duplicate-safe response parsing and validate the actual complete state envelope and owner stamps; normal inherited API reads retain their parsing behavior. Source-owned synthetic server responses plus mounted-host negatives establish this bounded contract, not browser geometry, real NIC behavior or device wake. Full aggregate and browser acceptance remain Task5.


## Shared narrow navigation header

NavigationShell and console.css own the mobile trigger and modal drawer across all routes. At widths up to760px the trigger is anchored to the shell's reserved status-bar space and scrolls with that header in the main document. No viewport-floating trigger or view-specific review offset may cover scrolled headings/controls. Focusing the trigger brings the header back into view; drawer open traps focus and makes the background inert, Escape/close restores the trigger and document scrolling. Inline review cancellation retains its existing launcher focus lease. The actual owned browser matrix checks scrolled before/after headings, approval/cancel controls, Tab order and drawer restoration for all six locales/four themes. Native AX/popup/IME/true zoom and physical devices remain separate qualification.


## Private file application/session wiring

Business authority: docs/superpowers/specs/2026-11-09-private-file-browser.md §§3,7–9. Canonical ownership map:

| Capability | Canonical owner | Source and variant | Verification |
|---|---|---|---|
| File route and draft departure | App + existing FileBrowserView inline discard group | One bounded intent bound to workspace generation and identity. Explicit discard/keep result; newer navigation/session invalidates it. No second modal. | file-browser-integration.test.ts mounted App/view |
| Identity and retained recovery | SessionWorkspace + App | Opaque owner-keyed, detached RAM initializer/mutation evidence only. No filename/File/body/Plan/key/credentials in recovery. New session unmounts and aborts old work; stable display changes do not invent another owner. | Same-owner return, cross-owner blank, stale events and transports |
| Cross-module mutation gate | MutationRegistry | File receipt kind excluded from generic core-Job reconciliation, including initializer receipts. Pending/unknown/awaiting blocks sibling writes and root preview. Typed controller alone accepts matching original results. | Mounted icon/schedule/WoL/root gates; typed receipt tests |
| File API and payload lifecycle | api.ts managementHeaders/fileManagementRequest + existing file-browser-api/model | Literal /api/ only, slice(5) then the existing exact relative whitelist. Shared tracked session headers only; old workspace adapters cannot dispatch under a replacement owner. Existing bounded JSON/binary cancellation remains canonical. | Real shared transport with synthetic fetch, pending cancel and late response tests |
| Capability and complete-state proof | login-model fileBrowserCapability + wol-model wolCancellationJobs | Exact three booleans; supported historical schemas may omit capability, schema19 cannot. Initialized requires19. No file flag proves WoL non-admission; all prior complete-state/authority/job checks remain. | schema19/legacy/malformed/unknown-field/retained-job negatives |
| Locale, main version and feedback | App preferences/state + FileBrowserView/ApprovalReview | mainVersion is state.version, independent of file snapshot version. Initialization recovery retains original admitted V across later main changes. Successful initializer still requires fresh initialized capability. Locale/theme relabel only. | All six locales × four themes in mounted host |

Route hiding preserves only truly unuploaded same-session local drafts; staged/uploaded/review payloads are released, and cancellation never implies an unknown mutation was not admitted. Restored evidence can check only the original receipt, never automatically preview, upload, execute or retry. beforeunload extends App's existing dirty protection to files. Search, filtering and sorting remain private transient state outside URLs/storage. Sorting acts only on the already loaded visible subset: default catalog order, browser-language natural name order or size in bytes (ascending or descending). Equal keys keep the catalog order. The active table column exposes its sort direction; row actions remain bound to their unchanged original item. Existing 390px token-based layout and native controls are unchanged.

Private file local-copy verification is optional and in-browser only. One explicitly picked device-local file is compared to the exact currently visible authorized row size and SHA-256, subject to the existing file-size cap and a single browser operation. No upload, preview, save or new request. Route, authority, row/revision or current-observation loss withdraws the result; dismissing never publishes a late result. Existing download verification is unchanged.

Verification limits: mounted-host tests and static audits do not qualify browser geometry, native chooser/save bytes, AX/IME, actual account/backend integration or restart. Task8 owns real combined workflow qualification and module accounting. Navigation's M25 status remains unchanged until that evidence exists.


### Private-file final review corrections
Source: docs/superpowers/specs/2026-11-09-private-file-browser.md §§7–9 and the final review repair brief. An explicit stage-only cancel404 may release the current known-uncommitted reservation only while its request generation/session/identity still belongs to this view. The retained local selection can then be replaced, discarded or explicitly uploaded. The notice states only that the reservation is absent. This never clears initializer/catalog unknown, interprets a missing mutation receipt as non-admission, or automatically repeats an upload/execute. Other cancel failures preserve the discard context.

Retained history is a read-only native table/disclosure showing localized operation, recorded time using the existing locale formatter (including lzh-Hant fallback), approval-plan SHA-256 and original receipt/plan IDs. It restores no execution key or approval. NavigationShell remains the single owner for separate wrapped label/status rows on desktop and open narrow drawer; document/table/drawer scrolling and existing focus ownership remain unchanged.

### Ordinary configuration request deadlines

The shared ordinary JSON transport owns one 8-second wall/monotonic deadline across headers and body, including abort-insensitive waits. Late success or business errors cannot publish after that deadline. Native JSON decoding and existing request/header/error policy remain unchanged; file and WoL/proof transports keep their separate policies. Cancellation stops client waiting, not server execution. A sent apply with unknown outcome retains its original plan/digest/version receipt and never retries automatically. Its one automatic state read has its own deadline; if that also fails, App releases busy while retaining the mutation lock for an explicit receipt check. Only matching original final evidence can unlock it. Preview/cancel also release busy on transport timeout without claiming success. This changes no controls, layout, locale, theme or backend authority. Evidence uses actual extracted App controls and real api() with modeled DOM/session/server, not mounted/browser/backend qualification.

## Bounded HTTP text editor and compatibility

Business authority: the approved HTTP text design, §§3,7–8, and core HTTPTextResponse validation/schema20. App remains the single service editor/form/preview owner. Positive isHTTPProxy/isHTTPTextAction predicates separate proxy controls, validation and observations from explicit text; omitted HTTP action remains proxy. Static and text share targetless validation. Backend DNS/pool/TLS/WebSocket/transfer/CORS/preserveHost/forwarded/strip-prefix controls do not apply to text. Public fixed response headers, Host/path/frontend transport/source policy and business authentication retain their existing owners and bounds.

http-text-model.ts owns HTTPTextDraft status/body in RAM. Defaults200/empty belong only to fresh local drafts. Only ten exact status strings and0–8192 UTF-8 bytes are valid; HT/LF are allowed, CR/CRLF, forbidden controls/bidi and lone surrogates are refused without coercion, truncation or newline repair. Invalid externally loaded bodies never bind an editable textarea; native pre shows JSON-escaped read-only content and an explicit empty-body replacement action. Native textarea editing uses its actual browser value; original clipboard line-ending bytes are outside the accepted LF-only preservation promise. Invalid submit keeps input, associates error/help/byte IDs and focuses the first visible invalid control before busy admission. Composition/duplicate-submit and all existing focus leases remain canonical.

service-payload.ts is the sole serialization boundary. Explicit text emits empty target, selected detached constant-v1 policy and shared safe fields, omitting hidden backend/redirect/CORS/transfer/static policy. An invalid selected text draft cannot serialize. Non-UI callers without a raw text draft preserve only a valid detached loaded policy for explicit text. Proxy/redirect/other kinds omit httpText. Same-service action switches preserve local edits; new/load/copy/logout/session/owner replacement replaces text through the same draft owner. Copied services remain stopped. Every actual body/status edit synchronously invalidates preview; locale/theme changes relabel without replacing values or sending requests.

HTTPTextReview is read-only native details/pre inside ConfigurationReview/ApprovalReview, with exact before/after status, UTF-8 bytes and escaped body. Generic JSON evidence contains text metadata only and never duplicates the body. No raw body, key or executable Plan enters ServiceReceipt/SessionWorkspace/persistent browser storage. Lost Execute and failed follow-up state keep the original receipt fence after busy releases; only exact original final evidence releases it, with no replay or new key. Existing canonical source/auth/private custody and complete-tree recovery boundaries are unchanged.

Schema20 is explicitly supported by login-model fileBrowserCapability and wol-model complete-state proof. Like19,20 requires the exact three-boolean file capability even without current files; initialized is accepted only for19/20. Unknown schemas and every existing complete-envelope/owner/job/guard requirement remain refused. Private initialization wording specifies a minimum schema19 and never promises a downgrade from20. These are frontend capability/proof checks, not private-store or restart qualification. Evidence is in http-text-model/app/review tests plus compatibility regressions; actual browser layout/AX/native-select/IME and combined runtime/private lifecycle acceptance remain separate gates.

HTTP text review correction: null/missing/non-string loaded bodies and missing explicit-text policies retain model-owned invalid-body state across status-only edits, copy and locale/theme changes. Only explicit empty-body replacement or full owner replacement clears it; fresh drafts still default to200/empty. No invalid marker serializes into response policy. The read-only disclosure uses visible escapes for forbidden control code points, including Unicode escapes for bidi/C1 characters without modifying the draft, so malformed content cannot visually reorder its own inspection text.

### Private-file rename presentation

Business authority: docs/superpowers/specs/2026-11-13-private-file-rename.md. FileBrowserView consumes the existing controller's startRename/setRenameName/previewRename/discardRename, original receipt and catalog refresh owners. One schema2/current active-row action opens an exact independent RAM rename draft and inline labelled form below the table; schema1 hides that action. All competing upload/trash/restore/download entry controls are disabled and mutation handlers remain guarded. No filename is put into a URL, persistent draft or recovery record.

Preview is IME-safe, preserves exact names and associates client validation and server name-conflict feedback with the field. Stale source refresh labels the mismatch and does not rebase the draft. Shared ApprovalReview renders exact before/after and four explicit operation labels; review Cancel returns to the editor, editor Cancel to the row launcher or Refresh. An authoritative result is followed by the controller's real catalog read, never an optimistic row edit. Search survives; a newly hidden renamed row falls back to Refresh. Focus restoration requires the same live context and focus destination; newer focus, route/identity/session or later UI actions win. Composition cannot consume approval.

App's existing explicit discard/keep departure protocol applies to the rename draft without another navigation owner. The controller's local-discard predicate permits abandoning an unsent rename after storage becomes blocked, while retaining pending/cancelling/review/staging/unknown/recovery guards; Cancel stays outside the mutation-disabled fieldset. Draft exit clears validation/composition, field errors belong only to a live editor, and unrelated global failures remain visible. Unknown execution exposes only original receipt checking and blocks new writes. Read-only rename history names both original before and proposed after, with the existing original IDs/digest/time fields. All six locales and four themes relabel without requests or value/digest changes. Copy distinguishes unchanged bytes, first durable rename evidence's new private metadata format, older-reader refusal and revision-sensitive transfer interruption without claiming browser save success. Real browser/native custody/restart/AX/IME/language qualification remains separate from the mounted and static gates.

## Restored service workspace ownership (2026-11-16)

App remains the service draft, generic preview/execute/cancel, session publication and exact ServiceReceipt owner. service-inventory.ts owns pure ten-row loaded-authorized filtering and a nested allowlist read-only projection of transport/site Spec fields. No new network read or write route, public reachability probe, automatic state reconciliation, retry, operator protocol or batch/migration operation is introduced. The existing Overview route remains canonical. Native list/disclosure, search and native OS select filters are presentation-only; search/filter/page are RAM-only under the existing no-query-persistence contract. Results clamp after filtering or changed loaded state. Search clear is immediate and restores input focus. Desired state and runtime are separate text labels, not a single health badge.

All configuration changes still use the complete existing form and ConfigurationReview. New/copy drafts start disabled. Prepare enable/disable only loads the current published named service and changes the draft flag. It never dispatches preview or execute, bypasses credential staging, or promises TLS/DNS/credential activation. Existing server validation and exact stop admission own policy preservation. Known stop-before-policy-change requirements remain visible. Unsupported modules stay on their own screens.

Replacing a dirty service form or unsubmitted preview requires the app-owned inline discard variant already used by IconLibraryView. Keep is first and focused; Keep restores the still-current launcher after controls unlock. Metadata fingerprints stay in RAM and exclude credential refs; BusinessAuthEditor exposes only a dirty boolean. Discard re-resolves the named target from current authorized loaded state, checks the exact config/identity/session tuple and applies no external mutation. Unknown/pending execution fences include all editor-intent actions, and a submitted receipt cannot be discarded. Config/identity changes or session reset invalidate the replacement intent rather than replacing the user's draft with stale state. Preference changes preserve configuration input and never execute. Existing tab-navigation secret clearing and root receipt recovery remain unchanged.

Functional evidence: web/tests/service-inventory.test.ts and web/tests/service-workspace-app.test.ts. Actual rendered geometry, OS popup/keyboard/AX, professional translation and browser E2E remain separate, explicitly unqualified boundaries.

New/copy identities are create-only in the UI: loaded duplicate names fail at the name field; a generic upsert preview returning a non-null before image is canceled and never shown as executable. Input is preserved. Current unauthorized retirement responses flow through App.onError and clear the session; failed cancellation otherwise cannot grant execution authority. The two-minute server preview expiry remains authoritative. This is a UI safety invariant, not a new backend create endpoint.

Starting a valid fresh root preflight clears the older unsubmitted local plan/key before dispatch. A failed/rejected newer preview cannot leave a stale executable review. Submitted/unknown original receipts remain fenced by the existing admission guard.

## Real M02/M03 service workspace routes (2026-11-16)

Business sources remain core Gateway.Snapshot/scopeState, generic Preview/Execute/Cancel and exact-stop validation. App is still the only form, credential, preview/cancel/execute, SessionWorkspace, MutationRegistry and ServiceReceipt owner. service-workspace.ts owns only pure protocol-route classification/default kind and projection of an exact original receipt result. Web/Forwarding are real allowed navigation destinations; Overview now renders authorized summary/entry actions only. Module catalog status remains partial. No service delete/batch/operator route, probe or production data action is added.

The two inventories apply their protocol scope before existing literal filtering and ten-row paging. Current selected saved detail is one visible loaded row, falling back to the first visible row after filter/page changes. Selection changes no editor state or network authority. Every original public configuration/diagnostic and complete editor field remains; cross-kind editing still uses explicit full before/after review. Entry-specific new defaults are disabled HTTP/TCP. Filter state resets on changing task route, remains RAM-only, and is not a credential/policy persistence mechanism.

The editor's pinned route is independent from the inspected route. Internal workspace navigation preserves the same editor instance and dirty credential/input/review context; the other view shows a Continue editor banner. A hidden editor/review is non-executable by handler admission and disabled review actions. Clean draft defaults can switch without loss. New/edit/copy/enable preparation still use the existing exact Keep/Discard owner. Any task-route change invalidates an unsubmitted local replacement choice, and focus leases reject callbacks targeting a different current route or newer chosen focus. Leaving the family clears secrets/stages/ordinary approvals through the established owner while retaining metadata; no approval is revived after external navigation or session change.

Configuration-result evidence comes only from the original root receipt and exact matcher, or an explicitly labeled known request rejection. Pending dispatch is not labeled unknown. Unknown only checks readback and never replays. The result names service/plan/job and bound successor version, separate from actual state.version and runtime/business observations. Missing reasons remain missing, not derived from old jobs. Saved-service and filtered loaded-job navigation use only current authorized state. Terminal result evidence is RAM-only and clears on session reset; unresolved original receipt custody/reconciliation is unchanged. FrontendTLSView is active on Web, retains its typed owner and permission/mutation gates, and is not a second service editor.

Evidence: service-workspace-routes.test.ts and actual mounted service-workspace-routes-app.test.ts, plus the explicitly recorded affected regression manifest. Original auth/text/transfer/session assertions are retained while their fixtures explicitly enter real routes. Browser geometry/keyboard/AX/OS popup, live backend and release qualification remain separate unverified boundaries.

Historical service buttons now name their snapshot version and service identity explicitly and re-resolve that pair from current authorized loaded snapshots. This repairs the previously inert current-name-only lookup while preserving the old draft-loading intent. It reuses the same lease/Keep-Discard/editor/approval owner and marks the source version. Historical enabled intent is preserved as draft input, never automatically applied; secrets/keys are not restored. Invalid or missing snapshot context cannot prepare a draft, and pending/unknown/readonly mutation holds disable transport draft-loading actions. No restore endpoint or automatic rollback exists.


## Passive TCP/UDP forwarding observations

Business authority: `internal/core/forwarding_diagnostics.go` and current Gateway.Snapshot/scopeState projection of optional `State.forwardingDiagnostics` version1. App remains the sole state/session publication, saved-service selection, editor/approval/receipt owner. `ForwardingDiagnostics.vue` is fetch-free presentation inside the current selected TCP/UDP saved detail; `forwarding-diagnostics.ts` validates and copies only that service's supported protocol,48-lowercase-hex observation generation, valid server UTC timestamps and complete nonnegative safe-integer counters. Unknown reason codes become generic localized unknown help, never raw error text. Unsupported/missing/malformed data is unavailable, not zero; an allocated map without that service is no current instance. No previous entry is cached, merged or revived across selection, newer state, generation, scope or session changes. No endpoint/client/payload/raw-error data is projected or persisted.

Manual Refresh and initial restore use the unchanged SessionReadGate request/publication authority. A root display-only status marks reading, accepted current state or accepted failure; it resets with session views, and only accepted callbacks can publish success/failure. Loading/failed reads explicitly hide retained old counts rather than implying freshness. No new request epoch, timer, poll, mutation admission or owner is added. A passive read does not alter or normalize dirty drafts, credentials, local replacement choices, review/unknown receipts, selection or focus. Existing Edit/Prepare enable-or-disable still use the single full draft, Keep/Discard, original preview/execute/cancel and exact receipt flow.

Each observation belongs only to its current generation and resets on recreation/restart/new generation. TCP active counts admitted workers including dialing, not socket count or old-generation sessions. Established means actual target dial, not application success. TCP bytes are successful writes recorded when each copy direction ends, not live throughput; transfer failures are unexpected direction exits (up to two per connection), not failed-connection totals. UDP received includes later rejects; forwarded/replied mean full local socket writes only, never remote delivery. UDP active counts association sockets; unexpected read exits are not a dropped-datagram total. Normal TCP EOF/half-close, UDP idle expiry and administrative close are neutral. Last reason can change after later traffic while cumulative counters remain. No inferred drop total, throughput, reachable URL, application health, active probe, retry or latest-job inference is displayed.

The native `service-published` disclosure, `proxy-observations` definition-list geometry, shared wrapping/theme/scrollbar and locale/number-format owners are reused. UTC source timestamps remain explicit exact technical evidence, and local number formatting follows the current locale. Evidence: explicit pure `forwarding-diagnostics.test.ts`, actual mounted `forwarding-diagnostics-app.test.ts` and the recorded affected regression manifest. Synthetic UI responses prove display/publication only, not backend instrumentation, real traffic, browser geometry/native AX/IME, full module or release qualification.

The existing closed WoL complete-state non-admission proof explicitly permits optional `forwardingDiagnostics` object metadata at the same boundary as optional HTTP observations. It never reads these counters as proof of admission, cancellation, sending or device status. Wrong metadata container types, unknown envelope fields, missing required state, owner/session/identity mismatches and every existing original-job/guard check remain refused. This compatibility extension is required because the current backend returns an allocated forwarding map even when empty; it does not relax cancellation authority.


## M20 dedicated bounded local gRPC variant — 2026-11-16

Business source: `docs/superpowers/specs/2026-11-16-grpc-local-proxy-design.md`; Task4 public schema20 management projection. Dedicated GrpcView and grpc-model use the existing App/SessionWorkspace/MutationRegistry/PreviewGate read and approval owners. ConfigurationReview/ApprovalReview remain the sole approval surface. No tokens, CSS, navigation framework, ordinary export/comparison or BulkStop kinds are extended. Forms and bounded 20-row inventory/history use native controls, existing technical wrapping, document scrolling and six feature-locales under all four themes. Technical field identifiers remain literal protocol labels.

Creation is disabled by default (60 seconds / 8 calls); enabled services require an independently approved exact stop before editing. Full public policy is reviewed as literal JSON. Other local processes can access the loopback listener; OS-user authentication and upstream health are not implied. TLS+h2 upstream and identity-only limits are explicit, including structured details removal and SDK undeclared-trailer limitations. No probes are generated.

App checks current and historical gRPC before workspace adoption. Stale reads prohibit writes. A live-root callback rechecks route, session, identity, config version and other mutation owners before preview and at queued execution. Submitted detached original service receipts are excluded by exact planId from generic reconciliation; only exact original-job readback releases them. Recovery is bounded owner-scoped RAM evidence, never a plan/key/PEM/session credential or execution retry. Ordinary editor and global historical application refuse gRPC; history remains read-only.

Mounted App/Vue tests are synthetic management-boundary evidence, not native enrollment, enabled access logging, actual RPC/browser/AX/native IME, professional translation, cross-platform or whole-feature qualification. Existing environment gates remain unresolved.

M20 review focus recovery is a review-owned lease captured before cancel/execute removes the shared review. It binds launcher, operation generation, session, owner and identity, not configuration object identity or the transient reading state. Exact terminal readback can arrive before execute settles: restoration retries after busy clears, and a now-disabled exact-stop launcher falls back to the usable new/preview control. Route/session/identity changes, unmount or subsequent foreign focus revoke the lease, even if that foreign control later blurs to body. Current authorization, route, read freshness, visibility and target usability are rechecked before focus restoration. This is mounted synthetic evidence, not native browser/AX qualification.

## M12 fixed filesystem capacity observation — 2026-11-17

Business authority: `docs/superpowers/specs/2026-11-17-storage-capacity-design.md`, `/api/state`'s independent boolean canReadStorageCapacity and owner/unscoped enforcement on `GET /api/storage/capacity`. App owns authenticated current state/session/owner/identity and read transport; StorageCapacityView owns only the detached strict report and SessionReadGate. `storage-capacity-model.ts` validates the closed status/reason union, UTC timestamps, exact canonical uint64 strings and ordered counters with BigInt; no numeric coercion or inferred permission is allowed. Optional/nonboolean capability never grants a read. WoL's existing closed complete-state proof permits only optional boolean metadata for this capability, never as cancellation/admission authority.

Operation: allowed entry → one read → polite inline current observation or honest busy/unsupported/unavailable/error → explicit Refresh. No timer, retry, parallel Refresh, query/body, mutation, initialization, mount or arbitrary-target input. Denied roles see a permission paragraph without metrics. The same native Refresh button retains its label/node/focus and is disabled while reading. Previous successful observation is marked historical only during replacement; failed/malformed reads discard metrics. Fixed target and UTC sample remain explicit; filesystem occupancy is total minus free, not Happy usage. Read-only flag does not promise future write success or ACL/custody safety.

Session/owner/identity/capability replacement and route/unmount invalidate and clear the report. App also checks the originating tuple and active route at transport settlement and auth-failure handling, preventing a stale 401 from signing out a new context before child props update. A synchronous ReadEpoch invalidates even a transient route/authority departure that returns to the same tuple before render. No sample enters preferences, URL, browser persistence or mutation registry. Six feature-locales and four unchanged themes reuse existing semantic/layout/wrapping/scroll/focus owners. Navigation status remains unimplemented until Task3 acceptance. Mounted host-renderer/static evidence does not qualify real browser geometry/keyboard/native IME/AX, native storage custody, translation, full M12 or whole-release behavior; existing account/log/download/Go blockers remain unchanged.

## M07 approved OIDC account links and anonymous sign-in

Canonical owners: core/oidc_* owns durable owner/password/session-bound approval and exact issuer+sub→existing-account authority; server/oidc.go owns Host/Origin, one-use login leases and the callback bridge; web/src/api.ts + authenticationTransaction owns all transport/single-flight; OIDCManagement owns actual provider and account-link forms; OIDCLogin owns anonymous provider selection/Begin/Continue/Cancel; App owns the only route, session workspace, capability gates and location navigation. No new fetch, callback implementation, secret store or identity inference is introduced.

Only an authenticated enrolled unrestricted-owner capability shows the auth destination, loads the existing authorized account list and mounts management. Root currentContext fences the render-to-child delivery window as well as child session/identity/read epochs. Late success or401 cannot publish across route/session/owner changes. Metadata edits invalidate an unsent preview; secrets/visibility clear after bounded requests, inactive route/context changes and teardown. Locale/theme changes preserve draft metadata and do not submit requests. Native selects retain accepted OS-owned popup behavior. Provider/link mutations enter the existing module mutation registry; an OIDC review fences competing writes.

Provider review includes the entire exact Config/IP-pin/enabled payload. Existing provider IDs cannot silently change issuer. Account selection is an explicit current existing account; sub is case-sensitive, never inferred from email or a provider role. Resolver availability reports installation only; enabled confidential clients require it, but no credential verification is inferred. Explicit shared review confirmation precedes one execute with the retained plan/key. Cancel targets that exact approval. Unknown responses preserve original receipt evidence, use read-only authorized jobs and never auto-execute again.

Anonymous OIDC appears only in known local-account mode, preserving the password sign-in UX. Begin validates the server-issued state/expiry/PKCE/callback URL. A separate Continue action alone permits App to navigate. Active/unmount/intent changes abort and generation-fence pending starts; a late known state is explicitly cancelled through the same queue. Failed cancellation remains unconfirmed and a new authorization deliberately supersedes the old lease. No authorization URL, code, nonce, binding or password is stored in preferences/URL by Vue or rendered as raw JSON. The separate server callback page clears returned URL parameters and owns completion.

Explicit known schema floors21/22/23/24 retain existing file capability and closed WoL proof envelopes; unknown25 remains rejected. OIDC plain job receipts have a closed typed grammar. DLNA/rclone/WebDAV typed receipt families remain fail-closed in this isolated parser pending their central cross-module decoder integration, never silently ignored as absence. Real-provider interoperability, actual browser Strict-cookie redirect/back/multi-tab, native selectors, screenreader/IME/zoom, protected production credentials and full M07/module qualification remain separate gates.

## Detached multi-module receipt evidence

MutationRegistry owns bounded public evidence arrays, not executable approval state. New typed receipts are identified by module+plan+digest+operation+configuration version and original ownerStamp/book version; same-owner reauthentication can read-only reconcile them without restoring a key. Only one complete matching receipt removes that entry. Contradictory, duplicate, absent, foreign-owner/epoch or unrecognized typed evidence remains unknown. Generic legacy job readback cannot resolve typed receipts. Explicit module decoder ownership is mandatory; server public-actor pseudonyms are not raw account IDs. The existing auth queue wraps each bounded request, never a background job wait.

OIDC ordinary inactive navigation preserves its same-session approval and any late known preview. It does not auto-execute or discard the server ID. Execution first publishes detached evidence; direct validated result, definite pre-commit rejection or strict later readback settles only that tuple. Unknown and context-lost execution are never retried automatically. Existing visual themes, controls, document/table scrolling and shared ApprovalReview remain unchanged.

## M14 approved private WebDAV controls — 2026-11-17

Business sources are core/webdav_* and the bounded /api/webdav namespace. Dedicated WebDAVManagement/webdav-model own resource initialization and a stopped-first loopback HTTPS service editor. API transport remains api.ts: exact WebDAV routes opt into mandatory owner correlation, bounded duplicate-safe JSON and the existing eight-second complete-response deadline. Server separately requires exact Host/Origin, mandatory live management session/owner stamps, unrestricted ownership, a four-KiB/five-second control bound and nonwaiting budget. No password or OS path exists in these DTOs.

ApprovalReview is the shared inline review owner. Initialization binds service, owner account epoch, exact approved random business subjects, limits and schema minimum22. Preview cannot create a directory; execution requires explicit confirm. Accepted durable initialization can finish after logout without reviving authority. Native failure becomes retained unknown, not a permanently running worker. No fresh same-service initialization or implicit adoption/deletion is a recovery action.

The dedicated Spec keeps kind/resourceID/Host/mount/HTTPS/request budgets exact and starts disabled. BusinessAuthEditor alone owns transient names/passwords, validation, staging cancellation and approved username-only review; Basic/no-exclusion is a named WebDAV restriction, with existing HTTP/static behavior unchanged. Enabled review uses the existing credential stage/preview, then generic explicit Execute; stopped credentials are not restored from saved state. Existing FrontendTLSView owns certificate/key pairing for the actual shared listener. A running WebDAV service prepares only its exact stopped Spec before edits. Ordinary serviceDraft/servicePayload reject dedicated WebDAV rather than silently dropping its policy. No new listener, proxy upstream, implicit credential reuse or ordinary configuration export/import support is implied.

Every queued write rechecks live root authority and cross-module/read/write fences after the shared auth lock. Before actual API dispatch, busy seals the view; only actual dispatch publishes immutable receipt evidence and consumes the executable plan/key. A locally superseded queued callback makes no request and creates no submitted receipt. Any uncertain dispatched result retains its exact module/planId/digest/operation/version/service/ownerStamp/identityVersion; initialization version0 is valid, generic configuration binds successor version and the existing empty operation. Only one closed-shape matching original terminal Job can remove that exact item. Initializers additionally require a fresh exact-owner initialize/receipt read, even after a direct Execute success; public state jobs can never settle initialization. Generic configuration readback requires the current permitted owner context and the unique original service/full tuple. Raw account Actor and actor-24hex are different public projections, never authority or an inferred owner binding. Duplicate, wrong digest, malformed, missing, running or unknown records never clear it. Recovery input is a strict closed eight-field array of at most64 unique plan IDs; null optional Job fields and duplicate/contradictory recovery identities are rejected, never spread into capability. A malformed recovery source preserves a write fence. Recovery emits complete arrays; empty arrays never authorize a global module clear. Settled events carry the complete original evidence and strict matched Job. Same-owner new-session recovery is read-only and restores no Plan/key/stage/secret. Different owner/session publication and pre-prop root fences cannot expose or consume old private resource data.

Ordinary inactive initialization previews retain their exact review, including a known late response, and cannot execute while hidden. Expired or changed-context reviews require cancellation and a new preview. Locale changes relabel without requests or draft reconstruction. Resources re-read after actual main/identity changes so old subject-retirement status is never represented as current. Forms use novalidate/IME/duplicate guards, associated errors and the existing no-focus-theft lease; document owns vertical scrolling and bounded native details own evidence overflow. New UI CSS/tokens/overlays are prohibited. Host-renderer tests are not browser/AX/native-popup/IME, private-network UI, OS WebDAV mount, litmus or target-device acceptance.

## Four-module App assembly and typed-state boundary

App is the sole route/session/queue owner for OIDC, DLNA, rclone and WebDAV. Dedicated storage/media routes are hidden from non-owner audiences and root navigation refuses them when the authoritative capability is absent. The existing local login, File Browser navigation and shared frontend TLS view remain their original owners. New views mount with the session-generation key and live root context; stale child props alone cannot authorize a queued operation or sign out a replacement session.

Each rclone request or File Browser catalog request acquires the existing authentication transaction independently. The four-argument execute adapter forwards the actual-dispatch hook unchanged; no queue is held while waiting for a background process. Root context is rechecked before and after each bounded request, and stale unauthorized errors cannot end a new session. Detached metadata is published only immediately before actual dispatch; queue cancellation is not an unknown submission. Other modules' approvals/pending/unknown receipts continue to hold fresh writes.

Root recovery arrays are closed decoded public metadata, never keys, plans, credential stages, passwords or native paths. Arrays merge by original immutable identity and keep independent unknowns; missing entries and empty array events do not authorize deletions. Only a complete original settled tuple plus strict expected-matched result removes one item. DLNA, rclone and WebDAV initialization require a fresh exact-owner original receipt read, including fast execute success. Public state may discover a unique rclone job ID but cannot settle it. WebDAV generic service configuration retains its existing empty operation and successor version, with exact service/full tuple validation; this exception is not generalized to other operations. Known later job ID/actor metadata may refine a record but cannot replace an already pinned conflicting value. Old book version is never rebased to the new session's version.

The complete-state WoL proof explicitly admits only installed typed operation shapes through their owner decoders: OIDC, DLNA, rclone, WebDAV initialization and schema25 http.waf. WAF public and raw actors are not interchangeable. Future namespaces, unexpected typed fields, duplicate IDs and impossible future job versions remain a failed proof. Typed families are excluded from legacy plan/status-only reconciliation, including reused-ID inputs. This dispatch is not a WAF management UI or a reason to accept unknown schema26.

## M13 bounded private FTPS management

FTPManagement consumes required injected strict FTP transport and the existing authenticationTransaction/ApprovalReview/session/mutation owners. It never calls legacy HTTP credential stages, fetch, storage or App navigation directly. Every source/network/budget/public certificate and stable private resource/subject set is visible in the exact shared review. Initializing uncertainty cannot be adopted; process restart is locked, not stopped-success or automatically resumed. Saved enabled intent and actual runtime remain separate. Only explicit confirmed Apply can start/stop; plain metadata refresh sends no protocol probe.

Secret rows reuse the business validator and native visual variant. Existing usernames/subject IDs cannot be reassigned. Passwords remain masked by default and clear on staging/cancel/context teardown; key selection is protected-context-only, bounded fatal UTF8 and never rendered or retained in recovery. Selection sends nothing. Queued execution captures detached owner/book-bound evidence immediately before actual dispatch, not before queue admission. A queued cancellation cannot create an unfindable receipt. After dispatch, unknown is read-only and cannot replay. Multiple original receipts remain complete arrays; only the exact original owner endpoint and full closed Job removes one. Invalid recovery is locked rather than overwritten with empty evidence.

Current and live-root guards fence stale replies across route/session/identity/read-version changes. Actual failed reads retain visibly historical metadata and disable mutation, never infer stopped/empty. Native noValidate/IME-safe form admission, first-invalid focus, shared review focus lease and no foreign-focus theft remain canonical. Locale/theme changes relabel without requests or secret transmission. Mounted synthetic tests do not certify real browser/native key handoff/AX/IME/translation or broad FTPS clients. App/API/schema26/27 integration is a separate centrally owned gate.
## M16 controlled-terminal component (central integration pending)

`TerminalManagement.vue` follows the fixed-profile authority contract in
`docs/terminal/README.md`, not arbitrary-shell semantics. It reuses ApprovalReview,
shared tokens/native select and persistent inline status. The injected central
transport owns queued auth/session checks; App owns unknown original receipts
across remounts. PTY output is rendered only by pinned xterm, with clipboard/link
actions disabled, no transcript storage, bounded buffers and disposal on
navigation/authority loss. Locale changes preserve review/input; theme prop
updates renderer colors. Real browser renderer/IME/AX, central entry wiring and
ConPTY/Docker remain unqualified. Native dimensions/select popup are deliberately
OS-owned; this does not introduce an alternate form/overlay/theme system.

## M18 logical-device authorization

`DeviceAuthorizationRequest` is an anonymous candidate ceremony, not a sign-in
surface. It reuses M17 browser serialization for registration and a distinct
candidate-only assertion. The original two-minute request expiry and proved
comparison code/key digest are immutable across manual status checks. A status
poll never issues client authentication, submits a login proof or copies an owner
session. Approved means the person must explicitly use the existing M17 sign-in
with fresh proof. Cancel may report an approval which already won; it never
implies revocation. A confirmed cancellation returns to an explicit new-request
form. No automatic polling, reconnect, execute retry, key/proof/cookie logging or
browser persistence is introduced. Only the authenticator owns its private key.
Browser prompts begin only after the person's explicit request action.

`DeviceIdentityManagement` owns exact-account, unrestricted-owner list,
approval and revocation controls. This is not the self-service Passkey permission.
Native forms, the shared ApprovalReview, semantic surfaces, inline feedback,
document scrolling, technical wrapping and all six locales/four unchanged themes
are canonical. UTC expiry is a literal protocol field, not a new date-picker
implementation. The request deadline is labeled separately from the grant expiry.
Each grant is independent, not a delegation tree. Revoking one does not revoke
other grants it approved; a device-source approver cannot exceed its own expiry.
The exact account/label/key digest/code/role/scope/grant expiry and operation are
shown before confirmation. Inventory is an exact-version page of at most50
records including inactive/revoked entries, with total and explicit next/first
controls. Successful original receipt invalidates that snapshot for fresh read.

App is the only session, route and authentication-queue owner. Each bounded
HTTP request is independently queued, original headers and serialized body are
captured before the actual-dispatch hook, and the root current context is checked
again at dispatch/settlement. Anonymous correlation carries no management stamps.
A candidate in progress fences competing login-intent flows without feeding its
own busy state back as an external block. Base owner/session/book/configuration
and permission changes clear private data even if freshness was already null.
Pure same-authority reading may retain metadata/review but cannot authorize a new
write. Non-sensitive detached original evidence remains read-only and owner-bound.

Only actual execute dispatch publishes one of at most64 safe receipt records;
these contain no idempotency key, executable review, code, label, browser proof,
private key or output. Full arrays merge; empty/missing input is not deletion.
Execute response only pins. Only a fresh dedicated original receipt with the
complete immutable tuple and pinned Job fields removes its exact entry. Generic
state Jobs, errors, 404/absence and stale/foreign-owner responses cannot settle it.
Same-owner historical book/session readback does not rebase the record. This
batch deliberately lacks a branded not-accepted proof: dispatched precommit
refusals can remain unknown instead of being falsely declared absent.

Schema32 is explicitly installed alongside known older schemas; 13–15,28–30 and
unknown33+ remain closed. M18 Jobs have their own public closed decoder, and
private device registry fields never enter public State adoption. The captured
public HTTPS fixture contains real ES256 protocol output, with only matching
comparison codes masked and the semantic re-encoding disclosed. Mounted browser
adapters and synthetic sockets do not qualify actual WebAuthn hardware, browser
prompts/geometry/AX/IME, physical-device uniqueness, synced-key behavior,
cross-device UX, OS matrices or full M18/27-feature release readiness.

## M27 controlled Docker App assembly

DockerManagement uses only opaque operator-approved existing targets, explicit
status/inspect and separate start/stop reviews. Native endpoint, TLS keys, create,
pull, exec, shell, arbitrary container IDs and daemon configuration are not
browser inputs. A successful protocol fixture is not a real-daemon or sandbox
claim. Status says configured, not observed; explicit inspect is required before
preview. Default-off/restart-locked and unknown remain distinct from running.

App alone owns route/session/queue authority. An unrestricted formal owner is
required, not SELF Passkey capability. Each bounded HTTP request is independently
queued and checks the original workspace/session/owner/book/configuration at
actual dispatch and settlement. Only the actual hook publishes safe detached
metadata. Root handles only current-context401, preserving any dispatched original
record before session teardown. Same-authority reading may retain private display
but never admit a new control request. Owner, session, book, configuration,
permission, route and failed read changes independently invalidate private state.

Direct execute only pins. A fresh dedicated original **complete Receipt** is the
settled event: root double-decodes it and binds original plan/digest/op/target,
config version, Docker module version+1, before binding/security/state hashes and
known Job ID before extracting its raw-actor Job for registry reconciliation.
Generic public Jobs, execute-only success, absent/malformed/unknown/wrong-wrapper
receipts and empty recovery arrays cannot clear it. Same-owner historical
readback keeps the old immutable tuple and cannot replay or invert the action.
Endpoint64hex and public actor-24hex projections remain separate.

Docker module revision and global configuration version are different counters.
Shared ApprovalReview displays global configVersion; a separately named six-locale
Docker module version shows the ledger revision. Genuine stop module1/config0
cases verify that they are not silently interchanged. Presentation-only navigation
hides owner management destinations consistently while SELF passkeys/profile/
sessions remain accessible under their original independent root/server checks.

Only explicitly installed schema33 is added in this batch; schema28 waits for the
M22 reader,29/30 and34+ remain unknown. Private Docker state is never adopted as
public State. Existing M18/M16/WAF/FTP and typed complete-state proof boundaries
remain installed. This host-rendered and owned mTLS Engine-protocol qualification
is not actual Docker daemon/browser/AX/IME/translation/target-platform or complete
M27/27-module release qualification. No automatic retry, polling or inverse stop.

## M22 root Cloudflared management — 2026-11-17

The partial `cloudflare` owner route uses the dedicated source-bound component
and shared auth queue per HTTP request. Root observes exact preview metadata and
recognizes new read-only Evidence only at actual execute dispatch. Immediately
before dispatch it independently projects the latest eligible source; preparation
may use a stopped eligible service, while live start/stop require current ready
source and unchanged origin/Host. Execute may pin but never settle. Root accepts
settlement only against the previously retained full Evidence and its own fresh
namespaced canonical receipt observation, not generic public Jobs or an arbitrary
component event. Scope changes invalidate observation authority, never erase
unknown Evidence. Historical same-owner receipt checks keep original tuples.

Schema28 is now explicitly installed beside31/32/33 and earlier installed schemas;
unknown29/30/34 and private Cloudflared State pointers stay closed. No native
credential, binary path, full Review or execute key enters recovery storage.
`not_connected` is connectivity unverified, never a provider success claim.

## M06 disabled definition removal — 2026-11-18 candidate

Canonical owners remain ScheduleView, schedule-model, shared ApprovalReview,
ReadEpoch/authenticationTransaction and the existing owner/session RAM workspace.
Save approval/receipt schemas do not change. Removal has its own operation-bound
plan and discriminated recovery record: original plan ID, key, name, revision and
nullable instance. A removal request must explicitly carry instanceId null for
legacy; inventory/history instead omit legacy instanceId. Explicit list null,
malformed/non-lowercase 48-hex identity, extra DTO keys and unsafe numbers are
rejected. ScheduleResult uses the actual lowercase runtime/configVersion/
observedAt wire fields; no uppercase alias or backend wire migration is implied.
Legal optional history timestamps/results remain supported.

Only actual canManageSchedules exposes removal. Enabled definitions have no
remove action; same-name-and-instance running/unknown evidence prevents the
disabled action. Legacy history cannot be attributed to a modern same-name
instance. The server remains authority for runtime workers, revision, identity,
permissions and transaction outcome. Missing referenced service does not itself
prevent cleanup. Definition removal neither deletes history nor stops a service;
a historical succeeded receipt cannot act on a same-name replacement.

A separate removal lifecycle captures context before preview/cancel/execute and
fences late callbacks on route, identity, session or configuration changes.
Privilege/write-fence changes invalidate ordinary review. The authentication
queue rechecks current context before dispatch; queued cancellation produces no
write and no phantom unknown evidence. Only at actual execute dispatch does the
component retain the detached original removal tuple. After dispatch, a context
change cannot publish stale success or unauthorized into the replacement session,
and does not erase that submitted evidence.

HTTP 200 with receipt.status unknown is still unknown. Receipt lookup always uses
the original remove-receipt planId/key; it cannot call execute. Missing receipt,
invalid key, authentication failure, blocked/503 or transport failure cannot
prove a prior write did not occur and never clear retained unknown. Only the
first execution's typed APIError codes verified by core to precede clone/save
(plan_expired, config_conflict, schedule_not_removable, schedule_missing,
schedule_capacity, invalid_input) may discard that ordinary approval. Neither a
generic string/HTTP 400 nor a temporary backend stub belongs to this list. A
receipt can settle only matching operation/name/instance/revision/plan and exact
successor version; recovery remains checking-only even if its approval expired.

Shared review retains Cancel first, explicit localized Remove schedule label and
existing semantic danger intent without changing default callers. Focus leases
protect review entry and cancel/success restoration; an absent original trigger
falls back to schedule-heading, never a replacement task or destructive button.
No browser persistence, URL tuple, polling, auto-retry, global theme change or
new dependency is introduced. Frozen author evidence covers model, synthetic
mounted queue/context/focus/unknown/legacy and existing save/clock/SSR tests plus
type/lint/format/build. It is not complete frontend, browser/AX/translation,
real-server integration, platform parity or complete M06 qualification.

M06 review correction: App's ScheduleView blocked projection excludes only the
schedule module's own pending/unknown aggregate. The component's own busy and
unknown state still fences all save/removal writes; every other module's pending/
unknown, existing explicit sibling-awaiting condition, root busy/uncertain and
WAF/FTP dirty condition remains in the external block. Thus the watcher does not
misread its own event feedback as revocation, yet still rejects true external
changes during preview or authentication-queued execution. Tests evaluate the
actual App template expression with MutationRegistry and the mounted component;
this is not an entire browser-mounted App claim. Strict wire spec validation also
requires string name, service and zone before any regex/Intl validation, rejecting
numeric coercion rather than normalizing it into a valid identity. Old save
validation behavior itself is not broadened or rewritten.


## Floating assistant: deterministic operations, local inference, and events

The existing nonmodal drawer remains the single floating assistant surface. It
uses current brand/theme/mascot preferences and the shared ApprovalReview and
ConfigurationReview, not a second action executor or a new modal system.
User-only anchored command templates support single TCP/UDP enable/disable and
local assistant name/mascot/theme changes. Names use the existing safeName final
value. Confirming an exact theme change rechecks the reviewed storage baseline
and reads back the exact snapshot before changing the live theme or reporting
success. If verification fails, the page and entered text stay unchanged, with
no rollback that might overwrite newer storage. Other assistant preferences
retain their guarded page-only fallback when saving fails. These are
browser-local changes, not server receipts. Model replies never enter those
templates or become receipts.

A successful service toggle offers one secondary “Review reversal” action inside
the same drawer. It requires the same live session, identity, exact last
confirmed service specification and applied configuration version, and a matching
successful job in fresh state. On click, App rechecks those boundaries and opens
the normal fresh inverse preview; only another explicit confirmation can apply.
It neither replays the old request nor overwrites later edits. Close, uncertain
receipt or changed authority/configuration removes the action. It preserves the
typed question and uses six locale strings, shared controls and no new theme.

LocalAIConversation owns only ephemeral question/input/output and original
inference tuple RAM. The actual App owns the existing authentication queue and
current issued account context. The fixed native model is opt-in; unavailable
stays unavailable, without test-answer/cloud fallback or Docker qualification.
Optional evidence is an explicit zero-to-eight selection of current authorized
service names, default empty; the review displays exact status-only composed
input, fixed model limits, and remaining budget before one confirmation.

Validation and preview failures retain the editable local question for correction.
Editing that draft invalidates an old unsubmitted review, but never changes an
already confirmed tuple. The original approved input, including its selected
status context, is separately labeled beside the old job/answer; it is never
reconstructed from a newer draft. Lifecycle retirement clears both draft and
approved private text; metadata-only unknown recovery cannot reattach a new
question or republish retired output.

An admitted 202 is not completion. Bounded status checks concern the same known
job; the original still-open/authorized succeeded question automatically reads
its result once. Lost responses keep the original plan/key and require explicit
same-tuple recovery, never automatic new inference. Closing, navigation, config
or authority changes clear private text and invalidate unsubmitted reviews;
known original jobs receive explicit cancellation when still authorized.
Cancellation requested/unknown is not proof of join. Closed or replacement
contexts cannot receive late private text or authentication failures. UI hiding
cannot guarantee backend termination, and unknown tuples do not freeze unrelated
system operation receipts. Disappearing owned approval focus returns to the AI
heading only under the original context/focus lease; foreign focus is not moved.

AssistantEvents uses only a safe projection of currently authorized jobs. It
shows at most20 events from the tail256 loaded candidates, not full history or
live status. RFC3339Nano offsets and nanosecond sorting preserve actual event
timestamps. No actor, digest, private grant, question, or output enters the feed.
Reading/failed/session-replacement states suppress stale rows. Inspect reuses the
existing authorized Job history, sets the complete original Job ID filter only
after successful original navigation, and neither opens a second history page nor
widens audit permissions. A rejected dirty-navigation attempt does not queue an
invisible follow-up inspection.

The contract is intentionally scoped to these supported operations; arbitrary
system command execution and model-generated tool actions are not implemented.
Controlled compiled-App and replayed native DTO tests are not browser, visual,
translation, live backend integration or Docker model acceptance evidence.

## Cloudflare passive configuration editor

Task1 uses a separate native form on DDNS, never the simulated-provider editor. It collects only public typed fields and a server-configured credential reference, not a token. New configurations default disabled; existing names are fixed. Explicit dirty replacement requires discard/keep, while normal navigation retains the non-secret draft but retires review authority. Session/owner stamp changes recreate the form. Invalid inputs are preserved with field focus that cannot cross newer navigation or foreign focus.

App owns this business-named extension of the existing root generic configuration preview/plan/key/execute/receipt. Only current formal owner projection, exact original typed Spec, proposed diff, config/identity/session/owner and workspace ticket can publish/execute. No arbitrary service-kind admission or Task2 provider API is added. Root pending/unknown remains sealed and receipt-bound. ConfigurationReview shows passive-saving boundary and exact before/after; saving or enabling does not mean provider GET/PATCH or synchronized DNS. Legacy fixture controls still cannot overwrite typed configs. Scope is compiled UI plus core DTO compatibility, not native/browser/provider qualification.

Cloudflare configuration uses the existing `surface`, `fields` and `check` native-form layout, with compositionstart/end state plus event `isComposing` guards. Root review cancellation now has an operation owner and generation tied to navigation/authentication/configuration authority. Retired cancellation responses cannot log out a newer view, including leaving and returning to the same route. A real unauthorized response for the same still-current cancellation remains subject to the established sign-out rule. This rule applies to existing web/forwarding reviews as well as Cloudflare; submitted execute/receipt uncertainty is unchanged.

## Cloudflare external DNS operation
The provider operation is separate from passive typed configuration. Only a current formal unscoped owner can inspect installed credential references, explicitly authorize one provider GET, review the original before/after record and approve one PATCH. The shared ApprovalReview owns confirmation; dedicated transport is bounded and same-origin. Configuration and intent digests bind the original strict Spec and every receipt. Saving/enabling config is never described as DNS synchronization or periodic automation. Unknown retains its original tuple in bounded owner-scoped App RAM, with explicit receipt recovery; current-DNS observation never proves historical success or clears a target fence. There is no persistent browser-storage recovery. Global backend write-block invalidates issued authority, including receipt access. New session/identity/navigation must not resurrect late UI or 401 side effects. Native select is the canonical choice; explicit composition-state retirement, localized empty/unavailable states, novalidate and focus leases apply to the provider form. All six product locales cover the complete operation vocabulary.

### Enrolled folder library in Files

This owner-only panel sits after the existing flat-file workspace and makes no request until opened. It uses the dedicated ordinary HTTPS list/create entry points, not the isolated proof routes. Folder names use plain escaped text and existing theme controls. Navigation focuses the new directory heading; the disclosure returns focus when closed. Creation is explicit and carries the displayed parent revision/generation; errors preserve the draft, and conflicts or uncertain outcomes require a fresh read before another write. Navigation or authority replacement retires in-flight content. No auto-retry, storage migration, folder movement, or upload into nested folders is implied.

Enrolled Files uses one in-page folder-move review. Picking a child and navigating are read-only; show the exact folder and source, then the selected destination before explicit confirmation. Reading a different version invalidates selection; moving and creating share the same mutation lane. Unknown outcomes never replay. Scope retirement clears pending UI. Source, destination and names are escaped plain text, with localized controls using the existing theme roles.

Enrolled folder payloads: an in-folder file chooser is only a draft; the explicit upload button writes against the displayed folder revision, version and generation. A successful response must match the selected name/length/hash and be present on re-read. Unknown uploads never replay or retain an executable write. Download uses the verified body transport and a separate save link; a refused or mismatched body produces no link. Existing blob-artifact ownership revokes the link on navigation, refresh, authority change, close and unmount. The 4 MiB bound is shown before selection. The old flat-file surface is unchanged.

Individual enrolled files reuse the existing directory navigation and in-page move review, but retain their own file ID/revision. Confirmation cannot be replayed automatically. Show a moved result only when the destination read includes the same name, ID, length, digest and new revision. Closing or navigating revokes old save links. Folder and legacy-flat move semantics remain separate.

Enrolled files use a local rename draft and an explicit confirm button. Show the original name, bind the request to the current folder and item revision, and require the same file with the new name and revision on readback. Invalid input does not dispatch; conflicts/unknown outcomes require refresh, and no request is automatically replayed. Cancel/navigation/session changes clear the unsubmitted draft and stale save links.

The WebDAV Files disclosure does not contact the source on entry or locale change. Refresh operates on the fixed independently configured collection, distinct from local storage. Empty, unavailable, not configured, busy and unauthorised remain distinct; failure never displays an empty directory. Read and download cancel on scope or session retirement and ignore late results. Download accepts only a safe visible file name, validates the bounded complete octet-stream response, and reports browser handoff, never a verified save. This does not expose a remote host URL or registry in the browser.

### WebDAV first-source registration
The Private Files WebDAV disclosure owns the optional native owner settings panel.
It loads status only on user request; registration requires a read-only endpoint
preflight and an exact same-session review. Drafts are not saved in browser
storage. Edits discard old approval. Register/update uncertainty blocks replay
and resolves through the saved-source read. A successful registration activates
that one source without contacting it; listing still requires Refresh. The
existent source cannot be replaced, and provider credentials retain their
separate native, owner-private input path. No new scroll or theme variant.

### Native HTTPS external MCP

ExternalMCPPanel owns a single owner-only connection already configured on the host and no automatic fetch. `mcp-external-api.ts` checks both authority stamps, exact response shapes and a bounded text projection. Status, preview and execution remain distinct; list does not call tools or refresh credentials. A preview is bound to operation, exact destination, session, and the exact private profile snapshot, and is consumed once regardless of result. External labels or tool descriptions never enter a prompt or create another action. Unconfirmed revocation offers local status only; it does not replay the request or relabel a local disconnect as proven provider-side invalidation. Changing identity, session, or leaving the tab aborts local work and clears presentation. Desktop/mobile browser and independent-provider acceptance are separate.

The optional operator-provisioned external tool adds one exact name to that review. The browser never chooses a provider or supplies arguments. Before invoking, the protected client checks the provider's current zero-argument schema and read-only claim, then calls it at most once. The result is a bounded plain-text block with data-only rendering. An unconfirmed result is not an instruction or retry authorization.

An opt-in named private provider displays its fixed IPv4 alongside the HTTPS
authority in both status and exact approval, using the shared six-locale
address label. It never resolves the name for transport. A changed,
omitted or malformed pin cannot reuse an earlier visible status as approval.
The native profile digest still fences changes after review. Manual bearer
only in this mode; no new UI for OAuth or background reads.

For an expired MCP credential, the same offline status exposes only an
expiry marker and shows the existing localized notice. Read/call approval
is unavailable; an explicitly confirmed local disconnect or configured
same-authority revocation remains available. The web flow never refreshes.
A token expiring during approval returns to the cleanup controls, never
to a repeated tool action.

### Native WebDAV source inventory
DAVCatalogPanel presents the exact active registration and bounded inventory. It introduces no background read. Add is separate from selecting and forgetting an inactive source. Owner stamps, identity-bound pending review and monotonic registry revision bind one approved change. HTTP readers are canceled by source retirement and label responses with the current source ID; the browser discards changes to a stale binding rather than accepting a successful response from a different source. No retry after uncertain publication. The status read is offline and can reconcile. A paired native client test uses two same-path files with different bytes before/after restart and cold restoration; independent host and physical browser proof are separate. The existing Files disclosure may explicitly read quota for the selected source and current path without changing either. The same access and source-stamp owners fence the reply; changing directory, source or session clears stale values. Exact decimal byte values, provider-not-reported, unknown and unlimited are distinct; no quota is automatically fetched, summed, or interpreted as folder size.

### Native SMB read-only status

The SMB destination stays partial. SMBNativePanel is available to an enrolled unrestricted owner and fetches only on explicit request through a bounded status DTO. It distinguishes disabled, listening, stopped, and unavailable; no profile paths, credentials, guest permission, remote address or mutable action are rendered. Route, session or owner change aborts and clears reads. The native listener itself is configured only by OS-owner startup input and has a separately verified signed client witness.

### Docker on-demand resource snapshot

DockerManagement displays a bounded sample only on an explicit action after an
approved running target was inspected. The sample must match the same target,
container ID and exact state stamp. Selection, scope and refreshed observation
retire old output; missing counters are distinct from zero in six locales. It
does not poll automatically or render raw Engine metadata.

The Docker resource snapshot shows a localized CPU percentage derived from
two adjacent readings (100% = one logical CPU, so it may exceed 100%).
Unavailable or reset counters display the existing “Not reported” state,
not zero; no new button, polling, permission, or raw metadata is introduced.

M27 resource sampling optionally includes a finite Engine health state alongside
CPU and memory. It uses the same owner-initiated single sample and its existing
container/state match; no auto-refresh, new control, CSS or persisted receipt.
Lifecycle “running” never implies healthy. Missing/unknown states read as “not
reported”, and probe logs are not visible. Existing live-region behavior stays
with the resource read across all six locales.

The same resource description list can show aggregate cumulative received and
sent network bytes. Display the existing localized missing state for both when
the pair is not reported; measured zero remains zero. Do not display interface
names, rates, packets, errors, or add a separate sampling action.

Native SMB owner status may list up to three additional read-only snapshot shares
below the existing default share name. Every label uses the same technical-wrap
presentation, and the same manual read, cancellation and owner-bound result.
No host path, extra action, network expansion, live reload or per-share
permissions are implied by this view.
