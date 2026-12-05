# Approved OIDC account bridge

This is the core half of an OIDC vertical slice. It is not an HTTP endpoint, browser flow, protected-secret store, or full M07 qualification. Protocol verification remains in `internal/oidcauth`; only Gateway-owned clients can enter this account bridge. No public API accepts `VerifiedIdentity`, claims, roles, account IDs or email as a login assertion.

## Management APIs

All require a currently enrolled, live unrestricted owner, not the bootstrap-token identity. Each preview verifies the owner's existing password outside the gateway lock and checks authority/book/config/OIDC versions again afterwards. Password input is never retained in a DTO or private state.

- `ReadOIDCConfiguration(p) (OIDCConfiguration,error)` returns owner-only provider and exact subject mappings. Public service state never includes these records.
- `PreviewOIDCProvider(p, OIDCProviderDraft, currentPassword) (OIDCPlan,error)` reviews the entire protocol Config, exact endpoint/IP pins and enabled state. Existing provider IDs have immutable issuer. Changing issuer requires a distinct provider ID and separately approved mappings. Confidential enabled providers require the trusted startup `OpenOptions.OIDCCredentials` resolver; there is no plaintext secret field or secret persistence.
- `PreviewOIDCMapping(p, OIDCMappingDraft, currentPassword) (OIDCPlan,error)` maps exact provider issuer + case-sensitive subject to an existing active account. `Revoke:true` revokes an existing mapping. Email, names, roles and provider claims never infer a link or create an owner.
- `ExecuteOIDCChange(p, planID, idempotencyKey) (Job,error)` and `CancelOIDCChange(p, planID) error` use the retained immutable plan. Session-grant incarnation, identity epoch/book version, service config version, OIDC aggregate version, scope and three-minute expiration are rechecked. One-use sealed proof, mutations, receipt, shared idempotency key and audit commit together via the existing stateWriter. Unknown persistence globally fences and cancels all OIDC work, never retries a code or write.

Provider records use `Config`, `Pins`, `Enabled`, `Revision`. Mapping records use `ID`, `ProviderID`, immutable `Issuer` and `Subject`, `AccountID`, `Enabled`, `Revision`. Rebinding an existing subject to a different account is a new explicit owner-approved mapping revision. Disabled or deleted target accounts always fail authentication.

## Login APIs and transport responsibilities

- `OIDCLoginProviders() []OIDCLoginProvider` returns enabled/runnable `ProviderID`, `Issuer`, `RedirectURI` only. The HTTP host must require exact `RedirectURI == its callback URL`, including after disk restore, before beginning a flow. No pins, secret references, accounts or subjects enter this public list.
- `BeginOIDC(ctx, providerID, browserBinding) (oidcauth.Authorization,error)` uses the approved immutable provider runtime. The host creates a fresh opaque login intent using a secure HttpOnly cookie and appropriate Origin/CSRF checks; it must not accept an asserted identity or arbitrary binding from a payload.
- `CompleteOIDC(ctx, providerID, browserBinding, freshSessionID, oidcauth.Callback) (Principal,error)` consumes the original matching intent through the Gateway-owned verifier. Under the final commit lock it rechecks provider runtime incarnation/revision, enabled state, OIDC mapping aggregate version, identity epoch/book version, exact issuer/subject mapping and target account eligibility/AuthVersion. It creates the existing authority with the account's current roles/scopes, never provider role claims. The host then uses existing `IssueManagementSession`, performs final lease checks and publishes the cookie. If lease/issue/publication fails, revoke the returned Principal instead of leaving a native grant unissued.
- `CancelOIDCLogin(providerID,browserBinding,state)` cancels one pending flow. `InvalidateOIDCBrowser(browserBinding)` cancels all matching starts/exchanges, including starts still discovering metadata. These cancel **pending authentication**, not already returned principals. Host logout must also revoke its issued account session.

All public login failures are `oidc_authentication_failed`, with no mapped-subject/account existence leak. Management validation uses `oidc_invalid`, `oidc_issuer_immutable`, `oidc_unchanged`, `oidc_credential_unavailable`, `oidc_conflict` and existing identity/config/approval/idempotency/capacity/unknown errors. Disabled provider configuration or a mapping update immediately retires existing OIDC-derived grants for that provider/mapping, while native password sessions remain independent. Any mapping/config mutation also cancels stale pending exchanges. `Gateway.Close` cancels clients and waits for admitted workers before resource cleanup.

## Private persistence and composition

OIDC uses canonical private `oidcData` with format1, identity epoch, OIDC version, at most16 providers and256 mappings. Schema21 is the minimum floor and blocks old binaries that would silently drop links. Validation uses `schema >=21` for present OIDC state, allowing the central merger to combine later supported schema floors such as WebDAV22. Schema21 without OIDC data is invalid. Unknown/case-aliased/duplicate private fields fail canonical decoding. Every ordinary state clone/save preserves the aggregate; no service Spec or public State field is added.

Existing file-browser private guard checks were widened from the old exact19/20 list to compatible supported higher floors, with schema21 still requiring OIDC data. The aggregate gate must combine all current/future feature guards rather than overwrite another worker's schema allocation.

## Evidence and open qualification

Owned loopback TLS issuer tests exercise actual discovery, HTTP302 authorization redirect, code+S256 exchange, Ed25519-signed ID token/JWKS, explicit viewer mapping despite an owner role claim, session issue, replay rejection, restart, mapping revoke, browser-intent invalidation, provider-disable incarnation change, account-version change and actual-writer unknown results. This is synthetic protocol + native-core qualification, not browser UI or real provider interoperability.

Remaining: centralized HTTP management/callback/login-lease and UI integration, protected credential provisioning/lifecycle, real providers, real browser multi-cookie/back/cancel flows, provider logout, and native/full-module qualification. Only the parent runs the integrated full Go/frontend gate; focused checks are not a whole-product pass.
