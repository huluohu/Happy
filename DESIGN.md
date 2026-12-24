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

> **Scope (2026-12-24).** This file records the legacy console in `web/`, which now serves at `/legacy/`. The console that owns `/` is being rebuilt in `console/`: its rules are in [the rebuild design](docs/superpowers/specs/2026-12-23-frontend-redesign-design.md), its tokens in `console/src/styles/tokens.css` and the reasons behind each page in [the stage-1 plan](docs/superpowers/plans/2026-12-23-console-stage1.md). Where the two disagree, that design wins. Accounts and first run already differ product-wide: a fresh instance opens a setup page that creates the first administrator over plain HTTP, with no token, setup code or terminal step; sign-in is its own page; sessions slide (30 minutes idle, 12 hours at most, 30 days with「保持登录」); the built-in password policy applies unless a file replaces it; and a container's mounted file directory becomes the first owner's folder library.

## Overview

Product/admin register for household network-service owners. Service state and safe configuration are the main task. The quiet geometric beast symbol is the single brand signature; no marketing hero, decorative charts, glass or large gradients. Source design remains intact in docs/reference/brand-v0.2; this root file describes the legacy console.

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


This isolated reference-layout pilot uses a 215px sidebar (72px collapsed rail), 48px compact status/preferences bar and 24px content inset. Below 760px navigation becomes a modal drawer with inert background, trapped focus and Escape/trigger restoration; forms become one column. The mobile trigger stays in the status bar's reserved left space and scrolls with the document, so it cannot float over scrolled review headings or controls. Keyboard focus returns the trigger to view when opening or closing the drawer. Main document scrolls; only tables/evidence/drawer own bounded overflow. Existing icon-bearing navigation groups remain manually expandable. In the full sidebar or open narrow drawer, the group containing a visible current route stays open and its focused disclosure explains why it cannot collapse. Hidden routes pin no group; rail behavior is unchanged. Service state has text alongside color. No fabricated metrics or externally probed public health state appears.

Use shared source spacing scale 4/8/12/16/20/24/32/40/48/64. Controls have at least 44px touch targets, 6px radius; panels 10px radius. Orb is 56px, 24px edge inset and viewport-clamped position. Pointer movement has keyboard and native position-select alternatives.

## Elevation & Depth

Panels remain flat with borders. Only the floating nonmodal assistant has a modest overlay shadow. No opaque ambient effects. Reduced-motion media preference disables transitions; forced-colors preserves visible borders/scrollbars.

## Shapes

The geometric beast remains a small signature in navigation/login/drawer. Dark themes use supplied reverse symbol/wordmark variants, and 16px favicons use the dedicated simplified asset. Theme motifs appear only in sidebar whitespace; no texture behind data.

## Components

Canonical owners and behavior are in UX-CONTRACT.md. The shared TCP/HTTP flow is inline form→preflight→before/after/impact/recovery→explicit apply→server job→readback. Unknown results have a distinct state and block a fresh apply until checked. No browser confirm/alert UI. Native selects intentionally accept OS popup geometry.

Orb states use the nine supplied resources through assets.ts, with an accessible state label. The assistant drawer is explicitly nonmodal. A supported read-only service status question uses only a fresh service snapshot available to the current session. This shows configured enablement, not live connectivity; no model or request is invoked. The result clears with query, snapshot or authority changes. An eligible service reversal appears as a secondary action below its confirmed receipt. It opens the same review, never an immediate undo. No new palette, modal or layout owner. Second click, outside pointer and Escape close it; closing restores focus. Hiding/restoring is independent from job cancellation. There are no real model calls or AI write actions; the test-readonly adapter says so visibly.

## Do's and Don'ts

Preserve user input on errors and theme/locale changes. Show current state only when it comes from the API; label unverified public access. Keep source tokens, mapping, component consumers and tests together. Do not claim the 27 modules are complete, unknown operations succeeded, the logo is selected, translations reviewed or a development package released.

Full keyboard/screenreader/200% zoom/reduced-motion/cross-device validation and qualified language review remain release gates. Source-only/static audits cannot prove them.

Service management defaults to loopback; the explicitly approved private-v1 variant adds scoped private IPv4 service sockets with an isolated management plane. TCP/UDP, verified HTTPS upstreams, bounded WebSocket and managed static snapshots share the form/approval and six locales. Short-term frontend TLS follows the shared workflow below; persistent custody, full SNI/mixed transport and advanced rules remain pending; uncertain persistence fences new previews.

The M02 single-path variant extends this same native service form and ConfigurationReview. `service-http-model.ts` owns frontend rule feedback and allowlisted observation messages; core remains authoritative. Path input, strip checkbox and explanatory text use existing field/type/spacing tokens. Native per-service details owns passive diagnostics; no health badge, new overlay, palette or auto probe. Actual request counters and UTC observation time stay subordinate to service identity. Empty/stopped/unknown observations are distinct. Live rule changes require an approved stop even when changing the listener. Six-language copy and four-theme controls preserve drafts and approval state.

Exact business Host extends that same owner with one optional domain:port input, validated upstream-Host checkbox and native strip/socket-metadata select. Essential explanations use the existing orb-avoid region; no new surface/token system. The inventory shows a plain match rule, not a fabricated reachable URL. `service-payload.ts` owns complete defaults and replacement for initial, logout and cross-service loads; missing optional fields from older configurations cannot inherit another service's authority/path. Domain matching is not DNS setup or an account permission. Socket identity is visibly distinguished from the original person behind an adapter. Origin remains the explicit canonical http://authority for the current HTTP listener, even when Host comparison tolerates ASCII case.

Audit history uses the same surfaces, native filters and table scrollbar. Local time inputs have inclusive start/exclusive end labels. Read-only server-projected records have explicit pseudonyms and legacy-unattributed labels. Pagination/export are tied to the displayed encrypted snapshot, with visible loading/empty/error states. Markdown and CSV previews remain escaped text, use bounded overflow and do not introduce a new theme or custom date-picker owner. App owns one native, labeled RAM-only format select beside generation, defaulting to Markdown; the validated artifact owns preview/download format, filename and Blob MIME. CSV help explains fixed English column IDs, one snapshot row and UTC times in all six locales. Format/locale, audit page/search/refresh, history-subview/navigation and session/identity changes invalidate pending generations and prepared URLs; theme-only changes preserve them. Identity-context changes also clear pages and require explicit new search. AuditPager and shared BlobArtifact retain their existing ownership. This is one partial M08 addition, not raw-log ingestion, retention or a general export framework.

Job history is a read-only loaded-data filtering and 20-row local page variant in that same existing audit subview. App owns native labeled exact service-ID and literal case-sensitive job-ID-prefix inputs, a native status select and explicit clear actions; job-history-model.ts projects only the already loaded authorized jobs before navigation-model.ts pageSlice. Status options use the full loaded set and retain an absent selected value. The existing fields/actions and WoL/IPDB inventory-pagination pattern, six keyed locales and four unchanged semantic themes remain canonical. Matching row range/count and explicit loaded-data scope distinguish no jobs from no matches. Main document and table-local horizontal overflow retain their existing ownership; no new CSS, palette, route or selection owner. Local criteria/page changes preserve audit query/export artifacts; refreshed job membership is distinct from frozen audit snapshots. Session/identity reset and persisted clamp behavior are specified in UX-CONTRACT.md. Pure-model evidence is recorded in docs/evidence/job-history-filtering.md; mounted, browser/AX/IME/native-popup and translation/pixel qualification remain separate.


The bounded job-page CSV variant adds one native generate button, six-language scope/help, stable inline status/error, escaped pre text and the existing explicit download-link style to that job table. It copies at most the visible20 rows synchronously, including an empty metadata-only page. Only the displayed ID prefix/status/code/version/time boundary is exported; prefixes are not unique or pseudonymized. App owns a separate BlobArtifact and local artifact/error, never AuditPager or a network/pending owner. Criteria/page/clear, refresh/publication, navigation/session/identity/unmount and locale changes discard only this job artifact; theme-only changes preserve it. Existing four-theme tokens, typography, native controls, document/table scrolling and criteria focus recovery remain unchanged. This extends partial M08 only; actual browser/native-save/AX/translation/spreadsheet qualification is unrun. Evidence: docs/evidence/job-page-csv.md.

M09 IP database management reuses shared surfaces, native file/select controls, messages, configuration review and mutation guard. Long checksum/provenance text wraps inside the content column. No independent palette or custom file picker is introduced.

M09 priority/history controls use existing native selects and shared review/error/focus surfaces. Snapshot enabled flags are labeled as saved configuration, not asserted historical runtime health. Automatic lookup presents a compact ordered text trace and the matched content hash/configuration version; no decorative chart or new palette.

M05 public-certificate inventory uses the same surfaces and native file/select controls. Fingerprint evidence replaces raw PEM in the shared review; identity/SAN/time fields use a wrapping definition list. No trust badge or deployed-state styling is inferred from inventory activation.

Public export and pre-import inspection reuse the certificate surfaces/report and shared download-link style. Long public identifiers wrap in free-flow download/report text; the data table retains independent horizontal scrolling and its original minimum-content behavior. Unsaved file reports explicitly say not imported, and no trust/deployment badge is synthesized.

M01 simulated DDNS uses the existing fields grid, surfaces and ConfigurationReview. The page labels the loopback-only fixture and separates passive configuration from one approved simulated update. It does not promote the pending soft-navigation visual pilot or claim public DNS status. Unknown receipts expose a read-only original-job verification action and block new submissions.

Account entry is a shared header component: initials, actual identity and subordinate role lead; signout lives in a restrained anchored popover. AccountMenu owns its semantic-token surface, original outline action SVGs,44px targets and compact overlays; small shadow is a named account-overlay depth variant alongside the existing assistant. Bootstrap identity is explicit. No external avatar request, new palette or global pending navigation promotion is introduced.

Enrolled login is a focused shared semantic-surface form: actual username/password, explicit visibility toggle, loading/retry/recovery and generic credential errors. Bootstrap uses its actual token mode only before enrollment. The actual account menu renders display name, subordinate username and role; it does not infer capabilities from a display label. This functional branch retains the existing navigation baseline; the separate softer grouped-navigation pilot is not promoted by this work.

*Superseded 2026-12-23.* There is no bootstrap-token mode and no access-token file. Before an owner exists the page is the setup form; afterwards it is the standalone sign-in page.

Own-profile editing is a functional account-menu destination, available only when the actual API reports the delivered capability. It uses restrained existing surfaces/fields and the same review frame as configuration changes. Username is read-only, only display name is editable, and current-password reauthentication is separate from the safe before/after review. No owner account-list/password/session-management action is implied. The softer grouped-navigation pilot remains separate.

The account-access slice uses the functional baseline and shared semantic tokens; it does not merge the separate soft grouped-navigation pilot. Actual account metadata, effective scope and immediate session-loss warning precede approval. Viewers without authorized service names are never labelled all-service. Application-owned validation uses novalidate; secret fields clear on route leave.

Credential forms use the existing functional visual baseline, shared field layout/tokens and one shared review frame. Policy provenance/hash stays in a collapsed detail; ordinary access fields and secret operations have explicit modes. Unrestricted-owner creation has a specific high-impact warning. No secret is shown in a review, result or screenshot. The separate soft grouped-navigation pilot remains unmerged.

Existing-account service scope is a named variant of AccountAccessView, using the same tokens, list, native controls and ApprovalReview. Role/status and scope are separate reviewable operations; the scope variant preserves the other authority fields. Both review columns expose restricted/unrestricted state and effective services. No visual-pilot styles are promoted by this feature.

AccountSessionsView is the canonical session-management owner, reached from the real current-session menu detail. It uses the existing table, native target select and shared ApprovalReview; no new palette or visual-pilot promotion. Public session labels are shortened technical metadata; identity, action scope and expiry carry the hierarchy.

Local lifecycle guidance uses LocalIdentityGuide.vue as the single native disclosure owner beneath the actual login/auth-mode state. It consumes existing text/line/focus/theme geometry, without a new card system or change to the unapproved soft/navigation pilot. Local credential operations stay in the custody-checked terminal, with public plan review and no password in browser/argv/env/output; the disclosure is explanatory, not a remote recovery wizard. Unknown auth mode hides instructions rather than guessing a bootstrap state.

*Superseded 2026-12-23.* Initialization is the setup page, and a forgotten password is reset with `happy account reset-password` on the machine; the sign-in page shows that command under「忘记密码？」.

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

STUN transport selection extends the same native form and preserved approval flow: UDP remains the default on existing profiles; choosing TCP fixes the attempt count at one. Protocol is visible in the inventory, exact approval and result. The laboratory boundary still says loopback only, with no new colors or brand treatment.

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

## Visitor authentication variant

The visitor login, signed-in, recovery and locked documents are a named server-rendered variant owned by `internal/core/business_auth_page.go` and `internal/core/business_auth_ui`. They are separate from the management shell, identity, navigation, preferences and bundle. The layout is one narrow column with natural document scrolling, a modest Happy wordmark, native labeled selectors, visible focus and controls at least 44px high. Technical status text and explanation do not rely on color. Forced colors retain usable boundaries and focus; the page has no required animation or external font/asset dependency.

`web/src/themes.json` remains the only color/geometry source. `scripts/generate-business-auth-theme.mjs` produces the embedded CSS and derives localized names from `web/src/theme-names.json`; `--check` verifies both outputs without writing. Four explicit themes remain molin, jize, cangqiu and yaolu. System maps to jize in light appearance and molin in dark appearance, not a fifth palette. No hand-copied fallback palette or management CSS import is introduced.

The independent six-language catalog lives in `business_auth_ui/messages.json`. Only allowlisted lang/theme values may enter fixed auth URLs. Preferences have no cookie or persistent storage; enhanced changes update existing nodes and retain typed values/focus without a request. Native no-JS preferences intentionally navigate and clear entered credentials, explained adjacent to the controls. Delivered login HTML retains required-field validation; the optional initialized enhancement adds localized first-error feedback. Error documents expose an alert and initial heading focus; locked documents never imply that visitor login unlocks the service.

Both real HTTP status and the fixed mount destination remain part of the visual contract. The login and signed-in documents use native POST forms with strict-origin Referrer-Policy, while documents without POST forms keep no-referrer. Go TLS protocol evidence and the separately recorded Chromium renderer evidence have different scopes; neither establishes full linguistic, assistive-technology, physical-device or trusted-business-HTTPS browser qualification.


## Bounded HTTP transfer editor variant

Source: docs/superpowers/specs/2026-11-07-proxy-transfer-policy-design.md, sections4/7/8. HTTPTransferEditor.vue is a named native fieldset within App's existing service form. http-transfer-model.ts owns the detached raw string draft and integer feedback; App alone owns replacement/load/copy/new/session lifecycle. The editor uses the same mutable-model convention as BackendPoolForm, without a second policy store or execution API. Disabled draft values stay in RAM but are omitted from hidden/non-proxy payloads. ConfigurationReview explicitly renders legacy nil and each full before/after budget beside the existing safe evidence.

The fieldset, labels, raw numeric-keyboard text inputs, first-error correction, critical orb-avoid help and neutral observation paragraphs consume existing semantic controls/44px geometry and document scrolling. themes.json remains the only palette/token owner; no new CSS, navigation, font or theme variant is introduced. Transfer completion unverified uses the ordinary caption/text surface in molin/jize/cangqiu/yaolu, never failure/success styling or configuration-receipt recovery. HTTP200 and StateIdle do not imply complete application consumption. Six keyed locales describe absolute budgets, stop-first, retained-history Schema17, fresh-upstream connection cost and incomplete-upload early-final disconnect. Qualified language/AX/physical-device and actual browser geometry review remain separate from mounted host-renderer tests.


## Complete visitor credential replacement

BusinessAuthEditor extends the existing inline native fieldset with one to eight stable local rows, the SNI sibling's quiet 12px row rhythm, canonical hairline and existing fields/actions classes. Critical row-limit and credential-bound guidance participates in canonical orb avoidance, verified with real narrow-screen geometry. No palette, type, scroll, modal or notification owner changes. The functional signature is a wrapping read-only username list for this exact preview only; names stay component-local and passwords are never rendered in review. App's staging-only cancellation/status sits outside its disabled outer fieldset so the native button remains usable. ConfigurationReview independently labels server-staged count and whole-set replacement/sign-out/active-transfer consequences; an unknown original Plan labels its original approved count, never current inventory. Recovered receipts/current-state have unavailable names/count. Four semantic themes and all six keyed locales preserve row input and show/hide on preference changes; professional language/AX/device qualification remains separate.

Recovered root receipts retain no operation-specific credential metadata. Their shared banner uses conditional visitor-authentication guidance in all six locales; current draft fields never establish what the original operation involved. BusinessAuthEditor and ConfigurationReview keep their authentication-specific unavailable-count copy. No receipt or SessionWorkspace expansion.

## Controlled one-packet WoL (M15 subset)

Source: docs/superpowers/specs/2026-11-09-controlled-wake-on-lan.md sections3,4,6,7,9. WOLView is the native device-form owner; ConfigurationReview/ApprovalReview remain the review/focus presentation owners. The subject is saved household devices, the audience is an enrolled unrestricted owner, and the single job is reviewing one exact packet before one explicit send. The approved existing direction is retained: system UI for controls, technical monospace for exact MAC/interface/frontier/receipt identifiers, quiet semantic surfaces and the original Happy beast signature. No new colors, fonts, geometry system or visual risk is justified for this safety-critical extension. All four canonical themes come unchanged through App → themes.json → existing style.css/console.css/shared controls. No page-local stylesheet is added.

The saved-profile list is bounded by the server's32-profile limit; recent history shows the latest20 authorized rows. Original pending context remains visible separately even if older than that window. Native mode/port/interface selects accept OS popup behavior. Document owns vertical scrolling; technical values wrap with the existing technical-wrap owner. Safety explanations use data-orb-avoid. The interface refresh is explicit, never a mount effect/poll. Configured/enabled is not online, and socket acceptance is never a wake badge. Six keyed languages share these states without reconstructing input or submitting.

This checkpoint supplies contract/mock-response model and Vue-host evidence only. Browser geometry, native select popup, true theme contrast, keyboard/AX/IME/zoom, qualified translation, integrated backend behavior and LAN/device qualification remain separate gates.


Controlled WoL non-admission reconciliation reuses the existing native button, inline help/status, focus and semantic-token owners. Its explicit cancellation-and-check action does not introduce a dialog, palette, authority store or automatic send. Live-owner proof and new-preview requirements are specified in UX-CONTRACT.md and the controlled-WoL integration ledger.


## Private file application integration

Business source: docs/superpowers/specs/2026-11-09-private-file-browser.md §8. App connects the existing FileBrowserView at the files destination without changing its layout. The four semantic themes, system typography, shared native controls, table-local overflow and document scrolling remain the only presentation owners. prefs.locale supplies all six languages; locale/theme changes do not remount the file view or initiate a request. Native file selection and select popup geometry remain OS-owned. Files are opaque downloads, never rendered media.

FileBrowserView reuses its existing inline discard group for a requested departure with an unuploaded local draft. App owns one session/identity/generation-bound destination; only an explicit discard result continues it, never a generic dirty-state change. Keep/cancel/new navigation invalidates the pending destination. Active upload/stage/review hiding instead invokes the existing model cancellation and drops uploaded payload/name references. ApprovalReview, existing focus guards and inline live feedback remain canonical. No new dialog, toast, scrollbar, palette or layout owner is introduced. This wiring is not M25 completion or live-browser qualification.


### Shared destination status separation
NavigationShell and console.css keep the destination icon/label on the first grid row and the implementation status below the label. Both rows wrap within the shared sidebar or open narrow drawer; status remains visible and unchanged. No route-specific override, palette or scroll owner is added.

## Bounded HTTP text response variant

The existing App native action select owns explicit text selection. HTTPTextEditor is its named targetless fieldset variant, with a native status select, eight-row nonresizable textarea, stable inline validation/UTF-8 byte count and localized safety/help. The existing native OS popup, four themes, typography, semantic tokens and document scroll owner remain unchanged. Only bounded body disclosures own local overflow. No new palette, page, dialog, brand or persistence owner is introduced.

http-text-model.ts owns the detached raw status/body draft and exact LF-only0–8192 UTF-8-byte admission. Loaded invalid CR/control/Unicode bodies remain JSON-escaped, read-only and blocked until explicit replacement, never silently repaired in an editable textarea. ConfigurationReview/ApprovalReview retain approval, expiry, focus and unknown-receipt ownership; HTTPTextReview supplies bounded native before/after details with escaped exact content and byte counts. Generic configurationEvidence projects version/status/bodyBytes only. Service rows show status/byte count, never snippets or an empty backend arrow. Six keyed locales explain enrollment, public source/auth scope, fixed MIME/no-store/no variables, history, schema20, complete compatible backup and stop-first/shared-listener interruption. Mounted-host preference checks are behavioral evidence, not browser pixels, native popup, AX or IME qualification.

Malformed non-string or absent loaded text bodies retain a detached invalid-body display snapshot, independent of status selection. They stay read-only until explicit body replacement; new/full-draft replacement alone restores local defaults. Invalid-body disclosures render every forbidden code point as a visible escape, including Unicode escapes for bidi/C1 controls, without altering retained content or adding presentation tokens.

### Private-file rename variant

Source: docs/superpowers/specs/2026-11-13-private-file-rename.md. The active-row native Rename button opens one labelled inline form immediately below the table, before shared ApprovalReview and the existing uploader. This keeps the editor reachable when local filtering hides its source row. System UI text, wrapping technical before/after names and SHA-256, existing surface/actions/fieldset geometry, document scrolling and table-only overflow remain unchanged. themes.json → App → existing style.css/console.css remains the sole four-theme token path; no new palette, font, scrollbar or overlay owner is introduced. All six locales relabel the same draft/review. Mounted and static evidence does not qualify browser geometry, native controls/IME/AX, translation or real private-storage custody.

## Restored service inventory workspace (2026-11-16)

The current restored App service/editor owner is retained. The service inventory adds literal local search, native protocol/desired-state filters and ten-row clamped pagination. Its RAM-only query is not a URL or preference because the existing navigation contract stores presentation only and endpoints may be private. Current desired enabled intent and actual runtime are separately labeled. Native details/summary reveals a schema-allowlisted complete public transport/site configuration; unknown fields, business credentials and process keys are not projected. Existing diagnostics stay authoritative and no reachability probe is added. Read-only viewers retain inspection/filtering while mutations are disabled.

New and copied drafts start disabled. Prepare enable/disable is a draft handoff, not a second mutation implementation: the complete existing form, ConfigurationReview, explicit apply/cancel and original exact-receipt fence remain the only owners. No operator/update/batch/migration route is invented. Dirty editor replacement uses a named inline confirmation with least-destructive Keep first, consistent with the icon library's canonical inline discard variant. Credential dirty state is boolean-only; no secret joins a fingerprint, URL or browser storage. Version/identity/session changes invalidate the replacement intent. All copy is six-locale keyed and the existing four-theme tokens, focus styles, native select popup ownership and document scrolling apply. Only the configuration evidence has a bounded scroll region. Mounted tests are functional evidence, not browser/AX/visual qualification.

Safe create additionally rejects loaded name collisions and cancels a generic preview with a non-null authoritative before image rather than publishing update authority. Current unauthorized cancellation responses use the existing session-ended owner. Ordinary failed preview retirement never grants execution authority; the server expiry remains the backstop.

## Real Web / Port forwarding workspaces (2026-11-16)

The two existing sidebar task names now open real protocol-scoped inventories: Web owns HTTP/static listing and TCP/UDP (including omitted-kind legacy TCP) belong to Port forwarding. Overview is read-only authorized counts and entry links, not an executable form. Both routes share the single App editor/review/receipt owner and all existing protocol/policy fields. Native ten-row filtering/paging, one selected saved-detail context, full public configuration and current diagnostics stay separate from the draft. New drafts start disabled HTTP or TCP according to the entry.

An explicit editor-route owner preserves dirty input, credentials and its original review across internal workspace inspection. A retained-editor banner returns to that owner; hidden handlers cannot preview/apply/cancel. Starting another edit/new/copy uses the existing Keep/Discard contract. Route changes invalidate a pending local replacement choice. Leaving this workspace family keeps the existing secret/stage/unsubmitted-review cleanup while metadata remains in RAM. Async selection, editor handoff, retirement and cancel focus leases check the actual destination, not a hardcoded Overview.

The persistent result panel names the latest original service receipt, separates pending/unknown/succeeded/failed/rejected states, and labels its bound successor version rather than claiming an applied state version. It never infers runtime failure from old jobs. Readback, saved-service location, the existing filtered job history and Web TLS anchor are read-only navigation; no new backend/operator API or automatic retry exists. Session reset clears terminal display evidence; original unknown receipt recovery remains unchanged. The same six locales, four theme tokens, native controls and document/evidence scroll owners apply. Mounted/pure/static evidence does not qualify real browser, backend, OS popup, AX or translations.

The existing history snapshot action is preserved as a labeled draft handoff, not a backend restore operation. Version/name are re-resolved from the current authorized loaded snapshots under the same session/config/identity lease. Historical enabled intent stays explicit in the checkbox; no password/key is recovered, no preview/apply runs automatically, and enabling authentication still needs fresh staged credentials. Full before/after review remains mandatory.


Forwarding passive observations extend the existing selected saved-service details with `ForwardingDiagnostics.vue`, a fetch-free native disclosure. It consumes only the current authorized `State.forwardingDiagnostics` through the strict detached `forwarding-diagnostics.ts` projection. Existing `service-published` and `proxy-observations` geometry, system/technical typography, wrapping, six keyed locales and four unchanged semantic themes remain canonical. No palette, chart, polling, export, probe or second editor appears. Counts and generation/server UTC times are subordinate evidence, never health badges. Native details retain their platform keyboard/expanded behavior. Loading and failed reads hide previous counters explicitly; the same gate-owned manual Refresh never moves focus or changes a draft. TCP active workers/copy-direction exits/end-of-copy bytes and UDP association/read-exit/full-local-write semantics are explained in the disclosure. Actual browser geometry/AX/IME and linguistic review remain separate release gates.

### TCP per-service resource policy

The existing App service editor owns two native numeric fields for ordinary TCP only, with associated first-error text/focus and existing fieldset, caption, technical text and orb-avoid surfaces. Effective defaults (64 connections, 60 seconds shared idle) are visible in the editor, saved-service summary and before/after review, separately from the exact approved JSON. Hidden protocol drafts are retained but never emitted for another protocol. Existing dirty replacement, history-as-draft, disabled create/copy, preview, explicit apply and receipt owners remain unchanged. Running effective-policy changes require a separately approved stop, not an automatic action or a combined stop/edit shortcut. Once stopped, a single subsequent approval may change the policy and enable the service. Six locales explain per-service vs global128 scope, shared positive-I/O idle renewal and possible older-reader rejection; no palette, layout, global budget, address permissions or schema/identity capability changes. Source: docs/superpowers/specs/2026-11-16-tcp-resource-policy-design.md (revised design). Mounted renderer evidence does not qualify real browser geometry, keyboards or native number-input behavior.

### All retained filtered audit export

The existing History audit panel retains its cursor-bound 64 KiB page export. A separate native action generates all currently authorized, still-retained audit records matching the applied filters through POST /api/audit/export-all. It explicitly uses a fresh snapshot, not the page cursor; excludes deleted/system/access logs; and is complete-or-error within 20,000 entries and 8 MiB. Unapplied filter edits disable the full action until Search commits them. The shared format selector remains native and six-language help distinguishes the two scopes.

App owns the full generation, AbortController, bounded-prefix preview and BlobArtifact URL using established surfaces, not a new workflow or palette. Only an explicit download link click saves the complete validated Blob; generation does not download/share automatically. Preview renders at most a 16 KiB UTF-8 prefix as literal text, never the entire file. Cancel, filter edits, search/page replacement, format/locale, refresh, route/subview, owner/session/identity changes and unmount abort outstanding transport and revoke stale artifacts; theme changes preserve them. Generation and owner checks prevent late callbacks from publishing an artifact, clearing a newer busy state or signing out a newer context. Current failures state that no full file is available and do not substitute a page export or infer zero records. No polling, authorization expansion, API fallback, new schema or third-party transmission. Mounted renderer/stream evidence does not qualify actual browser download completion or visual/AX geometry.

### Explicit current-page bulk stop

ServiceBulkStop is the service inventory's dedicated native-checkbox selection and exact-set review variant. It uses the existing surface/review/actions/technical-wrap owners, system type, document scrolling, six locales and four unchanged themes. Only explicitly selected enabled ordinary services on the current ten-row page are candidates; changing page/filter/workspace clears selection, and server preview checks the entire set's actual authority. Visibility does not imply permission. Bootstrap is explicitly unsupported without changing single-service operations. No default selection, cross-page expansion, sibling addition or front-end loop of individual approvals exists.

The single immutable safe review manifest binds the server's ordered names/kinds/child IDs/digests/base version/expiry. Review explains enabled-only changes, sequential partial completion, shared-listener interruption, no rollback and counts-only capacity precheck. A dedicated explicit approval submits this exact set once. Its registry owner blocks the ordinary editor and other mutation owners while pending, awaiting approval or unknown; dirty drafts and other outstanding approvals block starting a batch without discarding those drafts. Normal version increments from successful items do not discard or re-sign the manifest. Identity/session/owner changes clear it and reject stale replies.

Observation is a user-started, one-inflight, one-second bounded status loop, paused on hidden documents or departure and stopped on read uncertainty/terminal state. Eight-second request timeout never claims cancellation or failure of the batch. Cancel only requests stopping unstarted items; current work must settle, success is not rolled back, and a short acknowledgement is not terminal. Partial and unknown results retain each original item; missing read-only child evidence is unresolved, never unattempted. No automatic replay, new preview, continuation or approval occurs.

Only current-session RAM retains this association. Reauthentication, refresh or browser close loses it; server restart can invalidate that session and therefore does not imply batch recovery even if the page stayed open. Same-session connectivity loss or registry expiry can use retained child IDs for read-only checks. Without the manifest only ordinary job/service inspection remains, not reconstruction by name. No sessionStorage/localStorage or new schema is introduced. Host-renderer and synthetic-HTTP tests do not qualify browser geometry, native controls, AX, translations or real backend fault/restart behavior.

### Authorized all-matching service configuration export

ServiceConfigExport is a read-only inventory section immediately after the existing ten-row paginator. `matchingServices` is the sole local filter owner reused by both pagination and export; the export count and version-bound exact names span all pages of only the current Web/Port forwarding workspace. It adds no checkboxes, mutation owner or second editor. Viewers can generate while bulk jobs or unsaved drafts remain independently owned. Observed version changes still clear export evidence.

Existing surface/actions/download-link, native service-published details, service-configuration bounded text preview, system UI and technical typography remain canonical. The deliberate signature is explicit all-match scope beside an unchanged paginator, not a backup badge. Scope/limits/dependency copy lives in a native disclosure; review-before-sharing stays visible. Public body/header/endpoint values can contain user secrets. The file is non-restorable review/migration preparation, not a backup/import; dependency custody/content is excluded, and a downloaded file cannot be retracted by logout.

The immutable validated attachment retains exact original UTF-8 bytes. Only a separate at-most16KiB UTF-8 prefix is rendered as escaped literal text. Shared visibleControlDisclosure reveals hidden/bidirectional controls only in this preview; its expanded display is then UTF-8-safe bounded again to16KiB, never changing the attachment. Generation never copies, stores, downloads or shares automatically; the explicit native download link is shared BlobArtifact ownership. Replacement, cancel, failed/current-context reads, route/workspace/filter/version/session/owner/IdentityVersion/locale changes and unmount clear local artifacts and abort pending transport. Page/theme-only changes preserve the all-match artifact. A live root-context read also prevents a late child callback or stale download click from relying on not-yet-delivered props. No font/color/spacing/motion/scrollbar token or four-theme adapter changes. Six keyed languages retain existing language policy. Synthetic host-renderer/stream/Go-projection tests do not qualify real browser layout, native file saving, AX, OS controls or professional translation.

### Local configuration report comparison

Source: docs/superpowers/specs/2026-11-16-service-config-compare-design.md. ServiceConfigExport owns a read-only native file picker and inline clear/status/error/results inside its explicitly generated artifact. The picker’s native OS dialog is deliberate; the input is reset immediately after selection, so the local filename is neither retained in the control nor projected into results. Existing surface/actions/caption/technical-wrap, native labels, document scrolling, six keyed locales and the four canonical theme adapters remain the only presentation owners. No new CSS, palette, font, overlay, notification or mutation owner appears.

The union list is bounded to 256 services, grouped by honest aggregate counts and exact-name rows with report-membership labels and changed top-level field names only. It is a comparison of these two reports, not live inventory, runtime equivalence, source authentication, recovery or permission to add services. Local bytes never leave the browser. The independent bounded reader uses the shared strict wire decoder; local failures remain fixed local feedback, never an authentication event. Artifact identity/generation, selection generation and live root context fence every async publish; clear/regeneration/context/unmount abort without awaiting hostile cleanup. Page/theme changes preserve the artifact and comparison. Renderer and hostile-stream tests are behavioral evidence only; actual browser picker, responsive geometry, keyboard/AX/IME and qualified translations remain unverified.


## M20 dedicated bounded local gRPC variant — 2026-11-16

Business source: `docs/superpowers/specs/2026-11-16-grpc-local-proxy-design.md`; Task4 public schema20 management projection. Dedicated GrpcView and grpc-model use the existing App/SessionWorkspace/MutationRegistry/PreviewGate read and approval owners. ConfigurationReview/ApprovalReview remain the sole approval surface. No tokens, CSS, navigation framework, ordinary export/comparison or BulkStop kinds are extended. Forms and bounded 20-row inventory/history use native controls, existing technical wrapping, document scrolling and six feature-locales under all four themes. Technical field identifiers remain literal protocol labels.

Creation is disabled by default (60 seconds / 8 calls); enabled services require an independently approved exact stop before editing. Full public policy is reviewed as literal JSON. Other local processes can access the loopback listener; OS-user authentication and upstream health are not implied. TLS+h2 upstream and identity-only limits are explicit, including structured details removal and SDK undeclared-trailer limitations. No probes are generated.

App checks current and historical gRPC before workspace adoption. Stale reads prohibit writes. A live-root callback rechecks route, session, identity, config version and other mutation owners before preview and at queued execution. Submitted detached original service receipts are excluded by exact planId from generic reconciliation; only exact original-job readback releases them. Recovery is bounded owner-scoped RAM evidence, never a plan/key/PEM/session credential or execution retry. Ordinary editor and global historical application refuse gRPC; history remains read-only.

Mounted App/Vue tests are synthetic management-boundary evidence, not native enrollment, enabled access logging, actual RPC/browser/AX/native IME, professional translation, cross-platform or whole-feature qualification. Existing environment gates remain unresolved.

M20 shared-review cancel and exact terminal completion restore only review-owned focus through a session/identity-bound lease. The original launcher is preferred; an exact-stop launcher that became disabled uses the existing new/preview control. Foreign focus, navigation and session changes cannot be overridden by a late callback. This adds no visual or token variant.

## M12 fixed management-data filesystem capacity — 2026-11-17

Source: `docs/superpowers/specs/2026-11-17-storage-capacity-design.md`. StorageCapacityView is the dedicated read-only observation owner, reached through the existing Storage destination. The fixed target, UTC sample, total/free/unprivileged-available bytes, filesystem occupancy and read-only flag reuse the native surface/actions, `proxy-observations` definition list, technical wrapping and document scrolling. No chart, palette, font, token, modal, scrollbar or mutation owner is added. themes.json → App → style.css/console.css remains the sole four-theme path; six feature-locales follow existing language policy. No Japanese locale or Japan-market workflow is introduced.

One entry read and explicit Refresh use the existing transport and SessionReadGate. Refresh remains the same native button and does not move focus; a retained sample is explicitly historical while replacement is pending, and failures remove its metrics. Capability comes only from authenticated state.canReadStorageCapacity === true, independent of mutation/enrollment/write fences. Owner/session/identity and route removal clear evidence and fence late success/401, including the live-root window before child props update. Fixed help distinguishes filesystem capacity from Happy usage, ACL/custody, quotas/reservation and write-success guarantees. No paths/devices, initialization or mount actions appear. Navigation classification remains unimplemented pending final acceptance. Mounted/static tests are not browser pixels, native keyboard/AX/IME, cross-platform, professional translation or complete M12 qualification.

## Approved OIDC identity links — M07 candidate

OIDCManagement and OIDCLogin extend the existing account/control surfaces, not the visual identity. Existing themes.json colors, system/script-capable UI typography, native selects, ApprovalReview, document scrolling and table-local horizontal overflow remain canonical. The identity signature here is functional: exact issuer + case-sensitive subject is shown next to an existing account, never an email-derived identity or a fabricated provider badge. Technical endpoints and full account identifiers wrap in the existing safe surfaces; links are locally paged at20 over the bounded256-record aggregate.

Provider setup exposes actual issuer/client/callback/auth/token/JWK fields, three explicit IP lists, algorithms, public/confidential mode and enabled state. Resolver installation is a read-only server fact, not proof of configured/verified credentials; no client secret field, public secret DTO, new storage or fetch client exists. Current-password review remains masked by default and clears at request/context boundaries. Exact before/after configuration and network/session impact reuse ApprovalReview; unknown results retain original receipt evidence and never retry writes automatically.

Anonymous OIDC sits beside the unchanged local-account login, not in bootstrap or recovery modes. Happy starts the intent first; only a distinct user Continue action emits a validated HTTPS provider URL for App navigation. Cancel, intent replacement, inactivity and teardown fence late results. Cancellation failures are explicitly unconfirmed, never labelled cancelled. The server-owned Strict-cookie callback bridge is not reimplemented in Vue. Model/mounted and locale/theme tests do not establish real-browser cookie, native-popup, font, AX, professional translation or actual-provider qualification.

## M14 controlled private WebDAV variant — 2026-11-17

WebDAVManagement is a dedicated owner-approved resource and targetless HTTPS Spec form, not an ordinary proxy form or a directory picker. It reuses native controls, semantic surfaces/technical wrapping, document scrolling, bounded details, ApprovalReview, BusinessAuthEditor and the existing shared TLS destination. All six feature-locales inherit the same four theme tokens with no CSS, palette, type or asset changes. New resource approvals show exact random subjects, immutable limits and schema floor; new service drafts start stopped with a loopback listener. Private-network configuration UI and OS mount/litmus/device compatibility are not claimed by this bounded editor.

Initialization and service configuration have separate reviews. Only the existing credential editor accepts business passwords, and only its established stage/preview path can authorize enabled authentication. WebDAV restricts that editor to Basic without exclusions. A running source prepares an exact stopped copy before any policy edit. No native dialog, automatic initialization, key pairing or retry is introduced. Same-owner unknown recovery retains complete original receipt tuples only, never usernames, resource paths, passwords, keys or executable plans. Locale changes preserve metadata and make no requests; actual root/session fencing, mounted-host evidence and real HTTP/shared-TLS evidence remain distinct from browser pixels, native controls/AX/IME and professional translation qualification.

## Combined owner storage/media workspaces

App now mounts the dedicated WebDAV, rclone and DLNA controls alongside the existing OIDC owner destination. Navigation and live authority remain App-owned; each module keeps its own bounded form, review and readback. All use the established native controls, semantic surface/fields/actions classes, system typography and four themes. No palette, font, modal, overlay, token, scrollbar or viewport-scrolling owner is introduced. Technical resource identifiers and retained evidence wrap within existing surfaces; main document scrolling remains canonical.

The distinguishing workflow is exact detached evidence, not a simulated health badge: a queued command is not a submitted command, a public job row is not a fresh owner-qualified original receipt, and one terminal result cannot erase another unknown. Original owner/book/config/resource binding survives same-owner session replacement only as read-only evidence. Rclone names, WebDAV initialization subjects and DLNA approved resources remain separate domains. No cloud-remote credential UI, WebDAV private-network editor, real TV playback, real OIDC provider, WAF screen, browser-pixel or accessibility qualification is inferred from mounted tests.

## M13 private FTPS management candidate — 2026-11-17

FTPManagement/ftp-model/ftp-locales are the dedicated native service variant. Existing App/SessionWorkspace/MutationRegistry, API authentication queue, ApprovalReview, native file/select controls, semantic surfaces and technical wrapping remain canonical. No palette, CSS, font, navigation, global State or schema-whitelist owner is added. All six locale dictionaries preserve exact protocol labels and all four inherited theme adapters.

Strong TLS, exact IPv4 loopback/passive scope, per-control ticket reuse, private resource/subject isolation and unsupported LAN/active/IPv6/client scope are visible. Business credentials are separately staged at FTP endpoints, never through HTTP credential routes. Existing subject names/IDs and enabled policy stay immutable; locked restart needs fresh secret ingress and exact approval. Initialization unknown is not adoptable. Only detached original receipt metadata crosses into root RAM recovery, never a key/full plan/configuration/stage/password/PEM. Capture occurs inside the existing authentication queue immediately before dispatch; cancellation before dispatch creates no unknown. Native/compiled-host evidence is not real browser/AX/professional-language or full M13 qualification.

M18 logical-device authorization extends the existing login and security
workspace without a new theme, panel system, credential store or authentication
source. A compact anonymous form produces a deliberately compared code and key
digest; request expiry is distinct from the owner's independently chosen grant
expiry. The owner page uses native UTC text inputs, shared inline ApprovalReview
and bounded exact-version inventory. Independent grants and non-cascading
revocation are explained in all six feature locales. Unknown results have only
original-receipt checks, not replay controls. Real browser/hardware/translation
and cross-device qualification remain separate from host-rendered tests.

M27 controlled Docker reuses the existing semantic surface, native target select,
explicit inspect and shared inline ApprovalReview. Only an opaque pre-approved
container target and observed state are shown; no daemon editor or generic Docker
dashboard is introduced. Global configuration and Docker module counters receive
separate labels. Existing owner-only navigation is consistent without narrowing
SELF account routes. All themes/locales/scrolling/focus owners remain unchanged;
The existing explicit resource snapshot pairs cumulative disk read and write in
the same localized list, with missing distinct from zero and no device details or
new controls. Real daemon and browser qualification stay separate from
protocol/mounted proof.

M22 Cloudflared adds owner-only local tunnel management to the existing network
workspace. It inherits semantic surfaces, native controls, technical wrapping,
shared inline ApprovalReview and the same six locales/four themes, not a second
panel or authentication system. Source qualification is visible and independently
rechecked by root; save-only preparation is not a connected tunnel. Global and
module counters remain separately labeled. Unknown records offer original-receipt
readback, never replay. Mounted/owned-launcher evidence is not browser, provider
connectivity or all-platform qualification.

## M06 controlled disabled-schedule removal — 2026-11-18 candidate

ScheduleView and schedule-model remain the single owners of schedule editing,
review, removal and bounded run history. This increment adds a row-local action
for a disabled definition, including an orphan whose referenced service no longer
exists. It does not add arbitrary deletion, run-now, service stopping, a new
configuration surface or a second approval system. Existing four-theme semantic
tokens, typography, document/table scroll ownership and native controls remain
unchanged. ApprovalReview gains only optional destructive intent and action copy;
all other callers keep the existing primary Execute default.

The review states exactly what changes: one disabled definition and its narrow
grant are removed, one of the 32 configuration slots becomes reusable, and
existing bounded history and receipts remain. The first removal upgrades schedule
storage; backup/restore requires a matching release and downgrade is not offered.
Recreation under the same name produces a new instance. Full instance identities
wrap beside names in inventory and history; an omitted legacy identity has an
explicit legacy label, never an inferred association to a modern same-name task.
All six feature locales explain these consequences without new style tokens.

The destructive confirmation is never the default focus target. Preview focuses
the shared inline review only while its focus lease is current. Cancel returns to
the original row trigger, or the schedule heading if that row is gone. Successful
removal/receipt settlement returns to the heading after disappearance; intervening
focus is respected. Unknown outcomes expose only an original-receipt check, not a
second execution, a new approval or automatic retry. Locale changes preserve the
review and original identity. An unrelated unsaved editor draft is not erased.

Author qualification for product commit 0afd4aa: 94 schedule-focused tests and
full type/lint/format/build passed under Node 24.22.2 with identical source inputs.
The renderer/transport are synthetic owned fixtures, not browser geometry,
keyboard/AX/IME, professional language review, live HTTP/Docker or full M06
acceptance. Full frontend and independent review remain pending at this document
checkpoint; their eventual results must be recorded separately, not inferred.

Independent review subsequently blocked the initial 0afd4aa candidate on a real
parent-feedback defect and non-string identifier coercion. The correction keeps
all component-local pending/unknown holds, but makes the existing App ScheduleView
blocked binding represent only other modules' pending/unknown plus the unchanged
root and sibling-awaiting restrictions. Self-generated pending must not destroy
its own review. This is not a blanket exemption while busy: real external blockers
still invalidate ordinary removal work, including queued execution. Independent
model regressions and tests evaluating the actual App expression with the real
MutationRegistry now cover these boundaries. The initial author's passing set
was insufficient evidence for parent integration; final acceptance requires the
corrected frozen input and reviewer result.

### File and folder renaming
The File Browser shares one inline rename form for files and directories, with the original subject and localized action labels. The action keeps the folder identity, uses normal wrapping row controls and leaves all navigation paths intact. Cancel does not dispatch; a success message requires the updated listing to show the exact new name and revision. A stale or unconfirmed result calls for refresh rather than repeating the write. No new colors or theme states.

### Wake-on-LAN device groups
Optional groups are saved via the existing owner configuration review; the list groups are only a local view filter. The existing select and form-field geometry applies; localization has room to wrap. No background network check or group-level action is implied. The before/after review shows a group change explicitly.

The fixed read-only WebDAV source uses its own native disclosure inside Private Files, while local files keep their original scope and actions. Its heading and first-level label make it clear why directory rows cannot be opened. It uses all six file locales, normal surface/actions tokens and wrapping isolated filenames; no new palette, overlay, upload or registration controls.

WebDAV upstream access denial uses the existing inline alert in all six
locales. It is distinct from Happy sign-in or a temporarily unavailable
source. Clear an old remote listing on denial; keep the local Files view and
Happy session. Send no raw upstream authentication text to the browser. The
refresh action is the same recovery control and receives focus only if the
removed download button held it.

The native WebDAV registration panel uses the existing Private Files disclosure
and shared ApprovalReview. Existing themes, native controls and normal document
scrolling remain unchanged. Register one read-only source, with its exact HTTPS
address, scope and CA fingerprint visible before commitment. A potentially
committed response is checked with a read, never by resending the write. Inputs
and review are ephemeral, owner-only and cleared with the session. Credentials
are not entered in this panel.

### External MCP connection

The owner’s MCP page keeps inbound grants and the external connection visually separate. ExternalMCPPanel uses existing surfaces, controls, technical text wrapping, and the shared ApprovalReview. Provider identifiers are literal text, not links or instructions. The six localized interfaces distinguish a locally disabled credential, a provider that accepted a revocation request, and a result that has not been confirmed. A status read is explicit and never contacts the provider. No new palette, overlay, or icon is introduced.

### WebDAV source selection
The private Files pane keeps first registration separate from the inventory. The active source is shown with text, and selecting another source displays its exact HTTPS address, CA fingerprint, and network scope in the shared review. Removing a local record never implies remote deletion. Controls use the existing native forms, wrapping values and shared tones. Source changes clear the old list immediately rather than letting a result arrive under the wrong label.

### WebDAV 带域名证书的内网来源

沿用现有私有文件的审批与清单。固定 IPv4 只在显式选择内网时显示，不自动查 DNS，不把域名或 CA 指纹当作拨号目标。审批与保存回执需绑定相同的域名、CA、地址范围与固定地址。使用既有文本、表单、按键和四主题样式，六语言提供输入和复核标签。此入口的挂载测试不替代浏览器实机和来源跨机验收。


### WebDAV directory creation in private files

The owner starts from the current folder and asks for its write capability explicitly. Recovery, authorization and navigation stay shared with the existing source and session boundaries. A compact inline form shows the exact parent, uses native text and buttons, confirms separately, and refreshes only after a positive receipt. A changed session/source clears stale controls; an uncertain result directs the operator to refresh rather than retry. No separate scrolling surface, overlay, visual theme change or credential input. All six locales share the same state order. This does not qualify browser pixels, mobile touch, upstream write compatibility or the rest of the storage feature.

### 私有文件 · WebDAV 上传

与「新建目录」并列，仅所有者可发起，上传能力单独判断。面板先显示目标目录和大小限制，
文件选择后显示本地文件名和字节数，按确认才发送。成功回执经过摘要校验后刷新当前目录；
若结果未确认，保留目标目录和提示，直到该目录成功刷新前不开放重复提交。沿用现有主题表面、
操作按钮及 `bdi` 长路径样式，并提供六种界面语言。

### 私有文件 · WebDAV 同目录改名

仅对具备强版本标识的文件提供「改名」，与下载操作并列。确认面板展示目录及原文件名，
新名称输入框获得焦点。目标同名不覆盖；版本不符要求刷新。未确认时提示核对新旧文件名，
在原目录成功刷新前禁止重试。沿用六种语言及现有主题。

### 私有文件 · WebDAV 备份后删除

单个普通文件且有强版本标识才显示删除，目录不出现该操作。表单先展示目录、原始文件名和
服务器私有备份说明，必须额外勾选确认。确认按钮沿用危险操作样式。经核验的回执显示文件名与
恢复编号；无回执或结果不明确时保留原始目标和核对提示，直到该目录成功刷新前不开放重试。
恢复编号指向服务器本机的恢复记录，不等同于网页一键恢复。
