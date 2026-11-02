---
version: alpha
typography:
  body:
    fontFamily: '-apple-system, BlinkMacSystemFont, Segoe UI, Noto Sans CJK SC, PingFang SC, system-ui, sans-serif'
    fontSize: 14px
    lineHeight: 1.5
  display:
    fontFamily: 'Noto Serif, Georgia, serif'
    fontSize: 20px
  technical:
    fontFamily: 'SFMono-Regular, Consolas, Noto Sans Mono, ui-monospace, monospace'
    fontSize: 13px
omitted:
  - section: colors
    reason: 'Canonical values are in web/src/themes.json, from approved brand v0.2; duplicated color definitions are prohibited.'
  - section: spacing
    reason: 'Canonical shared scale is web/src/themes.json shared.space; CSS consumes that scale as fixed application geometry.'
  - section: rounded
    reason: 'Baseline values are shared.radius in web/src/themes.json; console.css owns the named console panel variant 8px while controls remain 6px and orb stays circular.'
  - section: components
    reason: 'Runtime component ownership is documented in UX-CONTRACT.md; console.css is the canonical isolated console presentation owner, imported after the baseline style.css.'
---

# Happy / 大喜

## Overview

Product/admin register for household network-service owners. Service state and safe configuration are the main task. The quiet geometric beast symbol is the single brand signature; no marketing hero, decorative charts, glass or large gradients. Source design remains intact in docs/reference/brand-v0.2; this root file describes the current implementation.

The user has approved the four-theme direction and resumed development. Qilin and Baize remain replaceable candidates, selectable in settings; the default is a preview, not a final trademark choice. Symbols are original geometric SVG; wordmarks retain SVG text and have not been outlined. No trademark/similarity clearance or font guarantee is claimed.

## Colors

`web/src/themes.json` is the sole semantic color owner. It preserves the supplied v0.2 values: molin 墨麟 (#171B1C / #A7C4B6), jize 霁泽 (#F3F6F5 / #416A5B), cangqiu 苍虬 (#142C39 / #8BCBD2), yaolu 瑶鹿 (#F4F6ED / #536D42). These are brand-original poetic names, not asserted classical citations.

App.vue adapts all theme roles directly into root CSS custom properties; style.css and shared application controls consume those variables. There are no page-specific alternative palettes. Border, focus, disabled and semantic colors preserve meaning across themes. The only nonsemantic fixed color is a low-opacity black overlay shadow. Theme-name localization comes directly from the supplied theme-names data. Tests verify all roles and declared text/control/focus contrast pairs; this is not full WCAG certification.

## Typography

Display serif is restricted to the Happy wordmark. UI uses system-capable Noto/PingFang/sans fallbacks and technical values use monospace. Font binaries are not bundled. Traditional interfaces should receive native TC glyphs when the host font supports them; actual cross-platform glyph/linguistic review is pending. The isolated console uses 14px/1.5 system UI text, 13px table IDs and controls, 12px headings/utility text, and 11px subordinate technical metadata; page titles are22px, wordmark20px and tabular summary values24px. The baseline stylesheet outside this named console variant retains its original15px/1.65 scale. All supported languages permit wrapping and control growth.

Languages: zh-Hans, zh-Hant, lzh-Hant, en, fr, eo. All current product copy is keyed in locales.ts. lzh-Hant uses an explicit zh-TW Intl fallback. Technical protocol/field/error identifiers remain exact. Language changes preserve entered form values and never submit a configuration.

## Layout

### Controlled business-network form

App owns the existing service editor and its native selects. `service-network-model.ts` owns the detached private draft and canonical client feedback; core validation remains authoritative. The default stays loopback. Server `canConfigurePrivateNetwork` enables the private choice only for enrolled unrestricted owners. Existing private service fields are read-only if that capability is absent. One named fieldset uses the shared 20px section /8px label rhythm, original four-theme semantic controls and no new palette or shadow. Its default and private help texts differ; exact source/target/Host policy is present in the shared ConfigurationReview diff and private-risk paragraph. Editing the draft invalidates a pending preview. Cancellation restores the launching preview button after the async busy state clears, with session guards. OS-owned native select popup remains accepted; no custom listbox introduced.


This isolated reference-layout pilot uses a 215px sidebar (72px collapsed rail), 48px compact status/preferences bar and 24px content inset. Below 760px navigation becomes a modal drawer with inert background, trapped focus and Escape/trigger restoration; forms become one column. Main document scrolls; only tables/evidence/drawer own bounded overflow. Service state has text alongside color. No fabricated metrics or externally probed public health state appears.

Use shared source spacing scale 4/8/12/16/20/24/32/40/48/64. Controls have at least 44px touch targets, 6px radius; panels 10px radius. Orb is 56px, 24px edge inset and viewport-clamped position. Pointer movement has keyboard and native position-select alternatives.

## Elevation & Depth

Panels remain flat with borders. Only the floating nonmodal assistant has a modest overlay shadow. No opaque ambient effects. Reduced-motion media preference disables transitions; forced-colors preserves visible borders/scrollbars.

## Shapes

The geometric beast remains a small signature in navigation/login/drawer. Dark themes use supplied reverse symbol/wordmark variants, and 16px favicons use the dedicated simplified asset. Theme motifs appear only in sidebar whitespace; no texture behind data.

## Components

Canonical owners and behavior are in UX-CONTRACT.md. The shared TCP/HTTP flow is inline form→preflight→before/after/impact/recovery→explicit apply→server job→readback. Unknown results have a distinct state and block a fresh apply until checked. No browser confirm/alert UI. Native selects intentionally accept OS popup geometry.

Orb states use the nine supplied resources through assets.ts, with an accessible state label. The assistant drawer is explicitly nonmodal. Second click, outside pointer and Escape close it; closing restores focus. Hiding/restoring is independent from job cancellation. There are no real model calls or AI write actions; the test-readonly adapter says so visibly.

## Do's and Don'ts

Preserve user input on errors and theme/locale changes. Show current state only when it comes from the API; label unverified public access. Keep source tokens, mapping, component consumers and tests together. Do not claim the 27 modules are complete, unknown operations succeeded, the logo is selected, translations reviewed or a development package released.

Full keyboard/screenreader/200% zoom/reduced-motion/cross-device validation and qualified language review remain release gates. Source-only/static audits cannot prove them.

Service management defaults to loopback; the explicitly approved private-v1 variant adds scoped private IPv4 service sockets with an isolated management plane. TCP/UDP, verified HTTPS upstreams, bounded WebSocket and managed static snapshots share the form/approval and six locales. Short-term frontend TLS follows the shared workflow below; persistent custody, full SNI/mixed transport and advanced rules remain pending; uncertain persistence fences new previews.

The M02 single-path variant extends this same native service form and ConfigurationReview. `service-http-model.ts` owns frontend rule feedback and allowlisted observation messages; core remains authoritative. Path input, strip checkbox and explanatory text use existing field/type/spacing tokens. Native per-service details owns passive diagnostics; no health badge, new overlay, palette or auto probe. Actual request counters and UTC observation time stay subordinate to service identity. Empty/stopped/unknown observations are distinct. Live rule changes require an approved stop even when changing the listener. Six-language copy and four-theme controls preserve drafts and approval state.

Exact business Host extends that same owner with one optional domain:port input, validated upstream-Host checkbox and native strip/socket-metadata select. Essential explanations use the existing orb-avoid region; no new surface/token system. The inventory shows a plain match rule, not a fabricated reachable URL. `service-payload.ts` owns complete defaults and replacement for initial, logout and cross-service loads; missing optional fields from older configurations cannot inherit another service's authority/path. Domain matching is not DNS setup or an account permission. Socket identity is visibly distinguished from the original person behind an adapter. Origin remains the explicit canonical http://authority for the current HTTP listener, even when Host comparison tolerates ASCII case.

Audit history uses the same surfaces, native filters and table scrollbar. Local time inputs have inclusive start/exclusive end labels. Read-only server-projected records have explicit pseudonyms and legacy-unattributed labels. Pagination/export are tied to the displayed encrypted snapshot, with visible loading/empty/error states. Markdown previews remain escaped text, use bounded overflow and do not introduce a new theme or custom date-picker owner.

M09 IP database management reuses shared surfaces, native file/select controls, messages, configuration review and mutation guard. Long checksum/provenance text wraps inside the content column. No independent palette or custom file picker is introduced.

M09 priority/history controls use existing native selects and shared review/error/focus surfaces. Snapshot enabled flags are labeled as saved configuration, not asserted historical runtime health. Automatic lookup presents a compact ordered text trace and the matched content hash/configuration version; no decorative chart or new palette.

M05 public-certificate inventory uses the same surfaces and native file/select controls. Fingerprint evidence replaces raw PEM in the shared review; identity/SAN/time fields use a wrapping definition list. No trust badge or deployed-state styling is inferred from inventory activation.

Public export and pre-import inspection reuse the certificate surfaces/report and shared download-link style. Long public identifiers wrap in free-flow download/report text; the data table retains independent horizontal scrolling and its original minimum-content behavior. Unsaved file reports explicitly say not imported, and no trust/deployment badge is synthesized.

M01 simulated DDNS uses the existing fields grid, surfaces and ConfigurationReview. The page labels the loopback-only fixture and separates passive configuration from one approved simulated update. It does not promote the pending soft-navigation visual pilot or claim public DNS status. Unknown receipts expose a read-only original-job verification action and block new submissions.

Account entry is a shared header component: initials, actual identity and subordinate role lead; signout lives in a restrained anchored popover. AccountMenu owns its semantic-token surface, original outline action SVGs,44px targets and compact overlays; small shadow is a named account-overlay depth variant alongside the existing assistant. Bootstrap identity is explicit. No external avatar request, new palette or global pending navigation promotion is introduced.

Enrolled login is a focused shared semantic-surface form: actual username/password, explicit visibility toggle, loading/retry/recovery and generic credential errors. Bootstrap uses its actual token mode only before enrollment. The actual account menu renders display name, subordinate username and role; it does not infer capabilities from a display label. This functional branch retains the existing navigation baseline; the separate softer grouped-navigation pilot is not promoted by this work.

Own-profile editing is a functional account-menu destination, available only when the actual API reports the delivered capability. It uses restrained existing surfaces/fields and the same review frame as configuration changes. Username is read-only, only display name is editable, and current-password reauthentication is separate from the safe before/after review. No owner account-list/password/session-management action is implied. The softer grouped-navigation pilot remains separate.

The account-access slice uses the functional baseline and shared semantic tokens; it does not merge the separate soft grouped-navigation pilot. Actual account metadata, effective scope and immediate session-loss warning precede approval. Viewers without authorized service names are never labelled all-service. Application-owned validation uses novalidate; secret fields clear on route leave.

Credential forms use the existing functional visual baseline, shared field layout/tokens and one shared review frame. Policy provenance/hash stays in a collapsed detail; ordinary access fields and secret operations have explicit modes. Unrestricted-owner creation has a specific high-impact warning. No secret is shown in a review, result or screenshot. The separate soft grouped-navigation pilot remains unmerged.

Existing-account service scope is a named variant of AccountAccessView, using the same tokens, list, native controls and ApprovalReview. Role/status and scope are separate reviewable operations; the scope variant preserves the other authority fields. Both review columns expose restricted/unrestricted state and effective services. No visual-pilot styles are promoted by this feature.

AccountSessionsView is the canonical session-management owner, reached from the real current-session menu detail. It uses the existing table, native target select and shared ApprovalReview; no new palette or visual-pilot promotion. Public session labels are shortened technical metadata; identity, action scope and expiry carry the hierarchy.

Local lifecycle guidance uses LocalIdentityGuide.vue as the single native disclosure owner beneath the actual login/auth-mode state. It consumes existing text/line/focus/theme geometry, without a new card system or change to the unapproved soft/navigation pilot. Local credential operations stay in the custody-checked terminal, with public plan review and no password in browser/argv/env/output; the disclosure is explanatory, not a remote recovery wizard. Unknown auth mode hides instructions rather than guessing a bootstrap state.

Selective session management extends the existing AccountSessionsView, not the pending visual pilot. Native scope select precedes a bounded native table with single radio selection and expanded full public-label disclosure. Other-only and ALL are separate named actions. Exact reviewed labels and explicit authorizing-session impact carry the security hierarchy; historical receipts state their original target/scope without pretending that an old session is the current one. Shared tokens/ApprovalReview/document scrolling are retained. No palette/type/brand token changes.

## Reference-layout pilot — 2026-10-30

This branch is an unapproved visual sample, independent from the functional account branch and stable checkout. Exact Library input libfile_67a0a090d95c8191806cf4c7922459ba was downloaded with current helpers and visually inspected. It contributes grouped hierarchy, compact alignment, identity footer, quiet statistics, filters, native list and pagination. Its corporate identity, business labels and data are not reused.

The single signature remains the original Happy geometric beast; semantic colors remain solely in themes.json (molin, jize, cangqiu, yaolu). Navigation/status/table geometry is owned by style.css under reference-shell; no parallel color token source. Existing Noto/PingFang UI and restrained serif wordmark remain. Seven groups cover M01–M27; unfinished entries say unfinished and partial entries expose their boundary. API-derived IPDB counts reflect configurations and address families, never public-network health. The IPDB list is bounded by the gateway's four-config limit and locally paged at ten; local name filtering is transient and never stored in URLs.

AccountMenu remains the actual identity/capability/session source, now in the footer. Its fixed anchored overlay retains existing viewport collision, keyboard, expiry, signout guard and restoration logic. The account list is still a real authorized destination. All newer selective-session/security behavior remains in canonical owners, not reimplemented in this pilot.

### Drift decision

| Prior contract | Pilot decision | Runtime owner |
|---|---|---|
| 224px sidebar / wrapping mobile buttons | Explicit new reference request: 215px / collapsed rail / mobile drawer | NavigationShell.vue + style.css |
| Header identity entry | Footer actual identity requested by reference | AccountMenu.vue unchanged; slot placement only |
| IPDB stacked service cards | Native inventory table, literal query and local name filter | IPDatabaseView.vue; unchanged API/review actions |

No Japanese locale or Japan-market workflow is introduced. Six existing locales remain the language policy; qualified linguistic review remains a release gate.


## Paired-reference detail refinement — 2026-10-30

The user explicitly requested typography, palette, border, background, shadow, spacing and alignment refinement after the layout sample. Both exact new Library references were locally materialized through refreshed official helpers and actually viewed: dark libfile_83115f6dfbf081918db93bc4e9183312 and light libfile_24858d96ea30819199c51f4677ee6290. Their useful common language is close surface luminance, quiet1px decorative rules, restrained weight, aligned tabular data, semantic green selection/blue objects/amber caution and shadows reserved for floating tools. Their map layout and company branding are not imported.

The console.css variant is the single owner of this pilot's presentation, imported after the existing baseline stylesheet by main.ts. Its typography variables are --font-ui and --font-data; it replaces the former670line overlapping pilot tail in style.css. The original four base brand palettes, theme names, semantic success/warning/danger/info and focus values remain unchanged. Three additional canonical color roles live only in themes.json and are adapted by App's existing theme-role loop:

| Theme | surfaceSubtle | hairline | fieldBorder |
|---|---|---|---|
| molin | #1C2220 | #33403A | #65776E |
| jize | #F8FAF9 | #DDE5E0 | #81958B |
| cangqiu | #193340 | #385361 | #728D99 |
| yaolu | #F8FAF2 | #DFE5D6 | #85967A |

surfaceSubtle feeds --console-panel, hairline feeds --console-divider, and fieldBorder is used by editable native controls. Decorative hairlines intentionally have lower contrast than interactive boundaries; field boundaries retain at least3:1 against their surface, semantic normal text at least4.5:1 on the new panel surface. Focus keeps the separate original2px focus token and3px offset. Source colors are not duplicated into CSS; hover and blue object tint are derived color-mix roles. Numeric and identifier text uses tabular monospace rather than arbitrarily bold body text. This is numerical contrast evidence, not whole-product certification.

Summary counts now share one82px band with internal rules, avoiding four equally heavy cards and redundant subtitles. Format, source/license and configuration version remain visible in the inventory. The real native table has an independent visible priority column and fixed26/8/24/8/10/24percent column ownership; long identifiers/source text wrap without taking space from actions. Semantic blue family tags and plain green ready text have different jobs. Main controls retain44px height, original native selects, shared approvals and document-scrolling forms. Disabled pagination is readable transparent text, not a bright filled block. Flat panels have8px corners and no shadows; only existing account/assistant overlays retain their named depth. The assistant orb is exempt from generic button padding so its original56px circular geometry remains intact.

Final comparison uses the same actual four-config stage limit, long metadata, version4 and1280×900 viewport, with before/after data JSON byte-identical. Initial two-record and v1/misclipped detail images are development evidence only; final deliverables are the six images named in docs/evidence/detail-refinement/README.md. Root independently viewed the paired references, before, after and final detail pixels and found no sample-delivery blocker. This authorizes presentation to the user for review; it does not constitute user approval or global promotion.

## Product orb collision ownership

App.vue remains the single orb/panel owner. orb-layout.ts owns56px footprint/24px edge/8px separation and pure safe-slot selection; use-orb-avoidance.ts adapts current DOM/visual viewport geometry. Saved edge/y are presentation intent only, never directly rendered before measurement or rewritten by passive reflow. Visible controls, toolbar, protected headings/menus/alerts and canonical internal scrollbars are reserved. If neither edge fits, the same56px button occupies normal document flow; it is not shrunk or hidden. Its88px row is retained while an explicit captured gesture temporarily floats; on release/cancel the safe resolver resumes. Existing theme tokens/color assets and user hide/reopen controls are unchanged. This named behavior repairs a demonstrated key-control interception, not a new visual skin or global promotion.

## Four-theme visual review requirement — 2026-10-30

All four original brand palettes require real same-page pixel review, not merely functional locale/theme switching. The added cangqiu and yaolu review uses the same four real synthetic CC0 IPDB configurations/version4 and1280×900 as the existing molin/jize currentv1 images. Cangqiu retains cold blue ink/cyan, yaolu warm jade-bamboo/olive; shared console geometry and semantic blue/success/amber roles resolve from each canonical theme. Actual focus/error/account/approval examples and token-pair contrast are archived in docs/evidence/four-theme-visual. Both worker and coordinator viewed actual new pixels; no substantive defect warranted a token change. Existing molin/jize files remain unchanged. A bounded native background drag over actual blank TD padding additionally verifies real :hover pixels in cangqiu/yaolu without DOM mutation; a standalone warning widget is absent, so warning-token contrast and real approval copy are recorded without fabricating it. User review remains pending.


## Shared-listener service-editor variant

The existing App editor and service-payload defaults/replacement remain canonical. New service and copy-as-new are native secondary actions on existing surfaces; the named service-editor-heading variant keeps its heading left and fresh action right with the existing12/16 spacing scale; copy clears identity and defaults stopped without an approval. Loaded or confirmed-saved identifiers are read-only; fresh drafts remain editable. Pending/unknown writes disable editor replacement. Shared-listener help and ConfigurationReview disclose longest segment-prefix matching, stopped reservations, all-authority canonical-path impact and binding-scope requirements in all six languages. No theme/font/token/asset system changes or hidden sibling counts are introduced. Four-theme preference checks are behavioral evidence, not renewed visual approval of the separate logo/layout pilots.


## Fixed redirect editor variant

Existing App editor, native action/status/query selects, URL input and shared ConfigurationReview own the redirect variant; service-payload owns hidden-field removal/full reset. No new palette, geometry or overlay owner. Source endpoint and fixed URL are explicit and must agree. Redirect hides proxy-only TLS/WS/header/strip controls while retaining their local drafts; those values never enter redirect approval. Field-local URL/status/query errors preserve input and focus the invalid native control. Six-language help/review states GET/HEAD/body/credential/query/cache/client-reach limits and explicit same-management-cookie-host prohibition. Default127 management cannot redirect to same-host loopback; private container business addresses remain available. Diagnostics label redirect responses as local responses, never upstream health/contact; neutral help does not imply prior traffic. Trusted startup realm and approved-target rules are specified in the fixed-redirect design; this UI does not expose a runtime realm override. Current themes/Logo candidate status remain unchanged.


## Controlled redirect path variant

The existing URL string remains the only redirect-path state owner. A native derived mode select edits one terminal{PATH}/{path} through service-redirect-model; unknown/invalid drafts remain invalid and the DOM select immediately resets to the real URL-derived mode. Returning to fixed mode removes only the token and preserves the literal prefix/root/trailing separator. Review shows the exact template and six-language full-path data-transfer/encoding/8192byte warning. No scheme/host/port variable, additional grant, palette or token is introduced. Native keyboard order is URL→path mode→status→query; native Arrow popup qualification stays manual. Existing full defaults/copy/load, busy/unknown and saved-name owners are unchanged.

## Fixed proxy response headers

Canonical App service form owns bounded native header rows; service-payload.ts deep-clones defaults/load/copy/reset and excludes hidden non-proxy policies. Keep a short always-visible public-value / stop-first warning, expandable localized supported names and byte limits, and full shared ConfigurationReview impact text with exact approved before/after values. No second editor or bespoke overlay. Name/value labels are indexed, errors focus the first invalid field, add/remove return focus deterministically, inherited approval/unknown locks disable every row. Existing semantic surfaces/hairline and 44px controls adapt through all four themes; columns stack at700px and long translated text wraps. No palette/logo decision changes. Functional24-preference checks are not a claim of exhaustive visual/state qualification.

## Exact-origin business CORS

App/native fieldset is the only CORS editor; service-cors.ts owns the detached raw-text draft and first-field client feedback, service-payload.ts binds it only for the selected proxy action. Default unchecked preserves upstream behavior, visibly disclosed; enabling explicitly takes over for public credential-free sharing. Checkbox, URL lines, comma-separated methods/headers and expandable limits reuse existing semantic fields, panels, focus and44px geometry with no palette/Logo changes. Six message-key translations and exact shared before/after review remain canonical. No-Origin is not authentication, no arbitrary reflection or wildcard credentials. Invalid origins—including unsupported IDN A-labels—remain visible invalid input rather than silently normalized. Functional24preferences is not full visual qualification.

## Additional public response-header reads

The existing CORS fieldset adds one comma-list native input and public-value/cache help; service-cors.ts still owns all detached raw CORS text/default/load/copy/reset and first-field feedback. Empty adds no reads beyond browser-safelisted headers, off explicitly restores upstream CORS. Six-language shared review shows exact names and warns that dynamic business values need operator public-data judgment and delivered/cached values cannot be recalled. Native controls/tokens/wrapping and existing document scrolling stay canonical; no new visual primitive. Real browser visibility is the acceptance signal, not wire-header text or theme-switching alone.

M08 access metadata is a named subview of history, selected by the existing native control family. AccessLogView reuses the canonical semantic surfaces, fields, table overflow, AuditPager and ApprovalReview with no palette/type changes. Owner policy review precedes activation or retention compaction; scoped viewers see query controls only. The default-off collection, omitted identifying request fields, nondurable bounded queue and access-only retention boundary remain visible in six locales. Unknown receipts retain their original plan/key and expose read-only checking; blocked storage explains reopen/check recovery.

Access receipt recovery uses the same review surface and focus lease after same-owner reauthentication. Retained RAM evidence enables checking only; it cannot reactivate an expired or unexpired approval. No new styling, persistent preference or authority source is introduced.

## Typed service-status scheduling

M06 ScheduleView is a named product form/list variant using the existing console surfaces, shared four-theme tokens, native inputs/select/time/datetime-local controls and ApprovalReview. Its single job is configuring passive snapshots of Happy's known runtime, with no network-health claim. Service identity, durable next occurrence and recent outcomes carry the visual hierarchy; no new palette, overlay, font or metric is introduced. Main document owns forms/review/history scrolling; bounded native tables own horizontal overflow, with ten-row local paging of at most128 runs. Six-language explanatory copy covers default-off tasks, narrow expiring grants, UTC interval anchoring, explicit IANA daily time and DST/missed/overlap behavior. Device-local grant expiry is separately labeled from the schedule's IANA zone. Theme/locale changes preserve drafts and approvals.

## M04 one-shot loopback STUN

StunView extends the existing native fields, surfaces, technical wrapping and ConfigurationReview/ApprovalReview; themes.json remains the sole palette source. Its signature information is the explicit loopback laboratory boundary beside the actual server-reported socket observation. No new visual token or overlay owner is introduced. Native number fields accept bounded timeout/attempt values, and checkbox text distinguishes enabled configuration from server contact. New/copy profiles start disabled. Read-only scopes receive inventory/history without editor controls. Six keyed locales preserve drafts and approvals across preferences; no Japanese locale or Japan-market scope is introduced.

## Shared frontend HTTPS workflow

FrontendTLSView is a named Services & access subview using existing native selectors/file input, semantic surfaces,44px controls, document scrolling and ApprovalReview. No theme/font/Logo or navigation redesign. All siblings, exact previous/current certificate fingerprint, operation and process-only lifetime lead the review. Public inventory is prerequisite; key bytes are never rendered, previewed or restored. Native file is cleared after handoff/navigation and errors require explicit re-selection. This deliberate secret-handling variant overrides ordinary recoverable file-draft preservation. Locked, ready-but-stopped, active, stopped, failed and unknown have distinct six-language text; pairing is never a trust/public-reach badge. Four-theme/locale preservation checks supplement real browser/native-select/platform qualification.

## Exact SNI certificate-set variant

FrontendTLSView remains the canonical TLS form owner. Reuse its single protected file handoff for each chosen certificate; only public stage metadata is retained per certificate, never a new multi-file/private-content draft. A following explicit mapping fieldset uses native selects and two-line host textareas; rows use shared fields/12px separation and one quiet canonical divider, not nested full-weight cards. Add/remove/load remain native natural-width actions with deterministic focus. Current multi-cert metadata uses native disclosure; ApprovalReview shows complete public before/after name/domain/fingerprint groups without duplicating the primary fingerprint. Same theme tokens/fonts/six locales/document scrolling and existing owner receipt/focus gates; no Docker/device-specific palette/path or new navigation owner.

M02 mixed-transport variant reuses the existing TLS settings surface: one explicit checkbox and canonical nonresizable two-line exact-domain field, followed by the existing single primary preview action. Current/previous/approved plaintext permission is always written out (including the deny-all state), and a plain-language warning states unencrypted HTTP/WS and whole-domain rule impact. Existing typography/themes/semantic feedback/focus/spacing remain owners; no new colors, logo, nested cards or navigation system.


### M02 same-port HTTPS upgrade and route permission

Existing TLS view owns two disjoint exact-domain native checkbox/textarea lists: plaintext business and HTTPS-upgrade-only. Their reviewed effects include every shared rule (before/after mode and query handling); domain deny remains the upper bound. App service editor owns optional native inherit/deny/redirect and preserve/drop selects. Legacy untouched drafts remain omitted; explicit policies are detached and approval-bound. Critical help regions use shared orb avoidance and existing four-theme semantic surfaces, without new geometry or colors. The TLS current binding and review draft have separate labels. A known failed original receipt blocks another preview until a version-matching authoritative read has replaced the candidate; read failure leaves an explicit retry message. Unknown receipts retain original-job check-only recovery. WS refusal directs the operator to WSS rather than suggesting automatic reconnect. UI uses six keyed languages; cross-platform glyph and native select-popup review remain unqualified.


M02 exact-IDNA variant reuses App native authority input, generic ConfigurationReview and FrontendTLSView. The original draft remains visible; adjacent ASCII estimate explicitly defers to server approval, whose canonical authority is separately labeled. Unsupported wildcard/IP/IPv6/mapped forms and visual-homograph/strict canonical WS-Origin limits are explicit, not hidden behind an ASCII-only error. TLS domain lists normalize before subset/duplicate/binding checks without mutating the entered list until confirmed. Existing legacy exact token can stay unchanged but is never presented as newly IDNA-validated. Same four-theme surfaces/type/spacing and six keyed languages; all new safety text uses shared data-orb-avoid, no new overlay/palette/nav/Logo owner. Advisory browser tables can differ from authoritative Go profile; disagreement must fail visibly, never silently change an approved target. Accessibility/native-popup/glyph/language/physical-device qualification remains pending.

## M02 single-label wildcard variant

Existing domain inputs, review cards and TLS group controls own wildcard interaction; no new visual page or palette. `http-wildcard-help`, `review-wildcard-impact` and `frontend-wildcard-help` are conditional semantic descriptions with orb avoidance. Preserve raw Unicode/case/dot draft while the server shows canonical ASCII pattern. An expression is not a concrete connection name: exact names reserve their whole scope before paths, even stopped; one child label only, no apex/deep/PSL expansion. Certificate SAN must cover the whole expression, but SNI/Host are the same concrete name. Plaintext permissions belong to expressions independently. True match-scope edits cancel old listener requests/tunnels; ordinary independent stop keeps sibling connections. Schema8 rollback warning belongs in review/help before saving. All six message-key rows and four semantic themes share these controls. Browser preference switching is functional evidence, not translation/glyph/visual certification.

## M02 backend DNS variant

Backend DNS belongs to the existing service draft, approval and diagnostic owners. Native opt-in checkbox and explicit resolver follow the target field; no new page/palette/navigation. Target spelling stays raw through preview, server canonical target and approved pins/TTL appear before approval. DNS status stays visible in each service row (not hidden in the generic diagnostic disclosure); recovery guidance appears for failure, with pins/TTL as technical metadata. Never present the network-form validation placeholder as an answer or permission. CanConfigureBackendDNS is a dedicated display capability backed by enrolled full-owner checks, including removal of a saved policy. Four themes and six message-key languages share the layout; TLS public roots remain public diff evidence, no private key is rendered. Match existing console 8px native control spacing. Actual browser preferences/narrow/focus and failure recovery are functional qualification, not full translation/AX/visual sign-off.

CNAME/TCP extends the same DNS owner: approved alias chain is technical metadata beside pins/TTL in review and row diagnostics, wrapping in existing technical-wrap; no new palette/layout. The original target remains identity, aliases never substitute it. Shared six-language help explains same-server TCP and current IPv4 boundary.

Alias-chain review discloses selective Schema10/current-or-history and compatible-backup rollback; direct DNS stays9. This is an authorization preservation floor, not a silent field downgrade.

M02IPv6 backend variant extends native service controls: one family select, dual-only preference checkbox and additional IPv6CIDR input. Existing review/status owns complete pins and deterministic selected-IP metadata, never a fabricated reachability claim. Original target identity stays first; no palette/token/nav changes. Schema11/private target/IPv4frontend and nofailover explanation uses keyed help plus existing wrap/orbavoid.
