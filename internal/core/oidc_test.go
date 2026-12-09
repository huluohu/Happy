package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/oidcauth"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const oidcOwnerPassword = "synthetic persistent identity fixture"

type coreOIDCIssuer struct {
	server    *httptest.Server
	key       ed25519.PrivateKey
	mu        sync.Mutex
	nonce     map[string]string
	tokenHook func()
	subject   string
}

func coreOIDCFixture(t *testing.T, g *Gateway) (*coreOIDCIssuer, OIDCProviderDraft) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &coreOIDCIssuer{key: key, nonce: map[string]string{}, subject: "approved-external-subject"}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := f.server.URL
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"EdDSA"}, "token_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"}})
		case "/authorize":
			q := r.URL.Query()
			code := NewID()
			f.mu.Lock()
			f.nonce[code] = q.Get("nonce") + "|" + q.Get("code_challenge")
			f.mu.Unlock()
			u, _ := url.Parse(q.Get("redirect_uri"))
			u.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {base}}.Encode()
			http.Redirect(w, r, u.String(), 302)
		case "/token":
			f.mu.Lock()
			hook := f.tokenHook
			f.mu.Unlock()
			if hook != nil {
				hook()
			}
			r.ParseForm()
			f.mu.Lock()
			stored, ok := f.nonce[r.Form.Get("code")]
			delete(f.nonce, r.Form.Get("code"))
			sub := f.subject
			f.mu.Unlock()
			pair := strings.Split(stored, "|")
			h := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if !ok || len(pair) != 2 || pair[1] != base64.RawURLEncoding.EncodeToString(h[:]) {
				http.Error(w, "bad", 400)
				return
			}
			header, _ := json.Marshal(map[string]any{"alg": "EdDSA", "kid": "owned"})
			body, _ := json.Marshal(map[string]any{"iss": base, "sub": sub, "aud": "happy", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": pair[0], "email": "owner@example.invalid", "email_verified": true, "role": "owner"})
			enc := base64.RawURLEncoding.EncodeToString
			data := enc(header) + "." + enc(body)
			json.NewEncoder(w).Encode(map[string]any{"id_token": data + "." + enc(ed25519.Sign(f.key, []byte(data))), "token_type": "Bearer", "access_token": "discard"})
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "OKP", "kid": "owned", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey)), "alg": "EdDSA"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	g.oidcRoots = roots
	base := f.server.URL
	ip := netip.MustParseAddr("127.0.0.1")
	return f, OIDCProviderDraft{Config: oidcauth.Config{ProviderID: "owned", Issuer: base, ClientID: "happy", RedirectURI: "http://127.0.0.1:44321/oidc/callback", AuthorizationEndpoint: base + "/authorize", TokenEndpoint: base + "/token", JWKSURI: base + "/keys", Algorithms: []string{"EdDSA"}, RequireResponseIssuer: true}, Pins: map[string][]netip.Addr{base + "/.well-known/openid-configuration": {ip}, base + "/token": {ip}, base + "/keys": {ip}}, Enabled: true}
}
func approveCoreOIDC(t *testing.T, g *Gateway, p Principal, d OIDCProviderDraft) {
	t.Helper()
	plan, e := g.PreviewOIDCProvider(p, d, oidcOwnerPassword)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteOIDCChange(p, plan.ID, "provider-"+NewID()); e != nil {
		t.Fatal(e)
	}
}
func mapCoreOIDC(t *testing.T, g *Gateway, p Principal, sub, account string) OIDCPlan {
	t.Helper()
	plan, e := g.PreviewOIDCMapping(p, OIDCMappingDraft{ProviderID: "owned", Subject: sub, AccountID: account}, oidcOwnerPassword)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteOIDCChange(p, plan.ID, "mapping-"+NewID()); e != nil {
		t.Fatal(e)
	}
	return plan
}
func coreOIDCCallback(t *testing.T, g *Gateway, f *coreOIDCIssuer, binding string) oidcauth.Callback {
	t.Helper()
	a, e := g.BeginOIDC(context.Background(), "owned", binding)
	if e != nil {
		t.Fatal(e)
	}
	browser := f.server.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, e := browser.Get(a.URL)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	u, e := url.Parse(res.Header.Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	q := u.Query()
	return oidcauth.Callback{State: q.Get("state"), Code: q.Get("code"), Issuer: q.Get("iss")}
}
func oidcViewer(t *testing.T, g *Gateway, p Principal) identity.Account {
	t.Helper()
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic OIDC viewer password")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "oidc-viewer", DisplayName: "OIDC viewer", Role: "viewer"}, Verifier: v}); e != nil {
		t.Fatal(e)
	}
	for _, a := range g.state.Identity.Accounts() {
		if a.Username == "oidc-viewer" {
			return a
		}
	}
	t.Fatal("viewer missing")
	return identity.Account{}
}
func TestOIDCCoreApprovedMappingAuthenticationAndRestart(t *testing.T) {
	g, owner := profileGateway(t)
	viewer := oidcViewer(t, g, owner)
	f, d := coreOIDCFixture(t, g)
	if _, e := g.PreviewOIDCProvider(owner, d, "wrong synthetic password"); e == nil {
		t.Fatal("provider configured without owner password")
	}
	approveCoreOIDC(t, g, owner, d)
	cb := coreOIDCCallback(t, g, f, "unmapped-browser")
	if _, e := g.CompleteOIDC(context.Background(), "owned", "unmapped-browser", "new-session", cb); e == nil {
		t.Fatal("unmapped subject auto-enrolled")
	}
	plan := mapCoreOIDC(t, g, owner, f.subject, viewer.ID)
	cb = coreOIDCCallback(t, g, f, "mapped-browser")
	p, e := g.CompleteOIDC(context.Background(), "owned", "mapped-browser", "new-native-session", cb)
	if e != nil {
		t.Fatal(e)
	}
	if p.Actor != viewer.ID || p.Role != "viewer" {
		t.Fatal("claims elevated mapped viewer")
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	if _, e = g.CompleteOIDC(context.Background(), "owned", "mapped-browser", "replay-session", cb); e == nil {
		t.Fatal("core callback replay accepted")
	}
	raw, e := json.Marshal(g.state)
	if e != nil || !strings.Contains(string(raw), f.subject) || g.state.Schema != 21 {
		t.Fatal("mapping not durable schema21", e)
	}
	public, e := g.PublicState(owner)
	if e != nil {
		t.Fatal(e)
	}
	safe, _ := json.Marshal(public)
	if strings.Contains(string(safe), f.subject) || strings.Contains(string(safe), f.server.URL) {
		t.Fatal("private mapping/provider leaked public state")
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", oidcOwnerPassword, "reopened-owner")
	if e != nil {
		t.Fatal(e)
	}
	state, e := reopened.ReadOIDCConfiguration(fresh)
	if e != nil || len(state.Mappings) != 1 || state.Mappings[0].AccountID != viewer.ID {
		t.Fatal("durable mapping lost", e)
	}
	if e = reopened.CheckPrincipal(p); e == nil {
		t.Fatal("pre-restart OIDC authority survived")
	}
	if len(state.Providers) != 1 || plan.Operation != "identity.oidc.mapping" {
		t.Fatal("review metadata wrong")
	}
}
func TestOIDCCoreMappingRevokeCancelsLateResultAndIssuedSessions(t *testing.T) {
	g, owner := profileGateway(t)
	f, d := coreOIDCFixture(t, g)
	approveCoreOIDC(t, g, owner, d)
	mapCoreOIDC(t, g, owner, f.subject, owner.Actor)
	cb := coreOIDCCallback(t, g, f, "first")
	p, e := g.CompleteOIDC(context.Background(), "owned", "first", "issued", cb)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	cb = coreOIDCCallback(t, g, f, "late")
	entered, release := make(chan struct{}), make(chan struct{})
	f.mu.Lock()
	f.tokenHook = func() { close(entered); <-release }
	f.mu.Unlock()
	done := make(chan error, 1)
	go func() { _, e := g.CompleteOIDC(context.Background(), "owned", "late", "late-session", cb); done <- e }()
	<-entered
	plan, e := g.PreviewOIDCMapping(owner, OIDCMappingDraft{ProviderID: "owned", Subject: f.subject, Revoke: true}, oidcOwnerPassword)
	if e != nil {
		close(release)
		t.Fatal(e)
	}
	_, e = g.ExecuteOIDCChange(owner, plan.ID, "revoke-mapping")
	close(release)
	if e != nil {
		t.Fatal(e)
	}
	if e = <-done; e == nil {
		t.Fatal("late token restored revoked mapping")
	}
	if e = g.CheckPrincipal(p); e == nil {
		t.Fatal("mapping-revoked session remains authorized")
	}
	job, e := g.ExecuteOIDCChange(owner, plan.ID, "revoke-mapping")
	if e != nil || job.Status != "succeeded" {
		t.Fatal("idempotent revocation receipt failed", e)
	}
}
func TestOIDCCoreUnknownPersistenceFencesAndNeverReplays(t *testing.T) {
	g, owner := profileGateway(t)
	_, d := coreOIDCFixture(t, g)
	plan, e := g.PreviewOIDCProvider(owner, d, oidcOwnerPassword)
	if e != nil {
		t.Fatal(e)
	}
	writer := g.writer
	calls := 0
	g.writer = fileSaveFunc(func(s diskState) error {
		calls++
		if e := writer.Save(s); e != nil {
			return e
		}
		return errors.New("synthetic directory sync uncertainty")
	})
	if _, e = g.ExecuteOIDCChange(owner, plan.ID, "unknown-provider"); e == nil || e.Error() != "outcome_unknown" {
		t.Fatal("uncertain provider approved", e)
	}
	if !g.state.WriteBlocked || calls != 1 {
		t.Fatal("missing global unknown fence")
	}
	if _, e = g.BeginOIDC(context.Background(), "owned", "browser"); e == nil {
		t.Fatal("unknown provider was used")
	}
	if _, e = g.ExecuteOIDCChange(owner, plan.ID, "unknown-provider"); e == nil || calls != 1 {
		t.Fatal("unknown write replayed")
	}
	raw, _ := os.ReadFile(g.path)
	if !strings.Contains(string(raw), "oidcData") {
		t.Fatal("test did not reach actual durable provider write")
	}
}

func TestOIDCCoreApprovalCancellationBindingAndConfigImmutability(t *testing.T) {
	g, p := profileGateway(t)
	_, d := coreOIDCFixture(t, g)
	plan, e := g.PreviewOIDCProvider(p, d, oidcOwnerPassword)
	if e != nil {
		t.Fatal(e)
	}
	other, e := g.AuthenticateIdentity("fixture-owner", oidcOwnerPassword, "other-owner-cookie")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteOIDCChange(other, plan.ID, "foreign-approval"); e == nil || e.Error() != "approval_binding" {
		t.Fatal("foreign same-owner session accepted approval", e)
	}
	// Mutable review DTOs and caller drafts are detached from retained authority.
	plan.ProviderAfter.Config.ClientID = "attacker"
	d.Config.ClientID = "changed-after-review"
	if _, e = g.ExecuteOIDCChange(p, plan.ID, "original-config"); e != nil {
		t.Fatal(e)
	}
	state, e := g.ReadOIDCConfiguration(p)
	if e != nil || state.Providers[0].Config.ClientID != "happy" {
		t.Fatal("caller mutated reviewed provider", e)
	}
	changed := OIDCProviderDraft{Config: state.Providers[0].Config, Pins: state.Providers[0].Pins, Enabled: false}
	cancelled, e := g.PreviewOIDCProvider(p, changed, oidcOwnerPassword)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.CancelOIDCChange(p, cancelled.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteOIDCChange(p, cancelled.ID, "cancelled-disable"); e == nil || e.Error() != "cancelled" {
		t.Fatal("cancelled provider approval applied", e)
	}
	expired, e := g.PreviewOIDCProvider(p, changed, oidcOwnerPassword)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	now := g.now()
	g.now = func() time.Time { return now.Add(4 * time.Minute) }
	g.mu.Unlock()
	if _, e = g.ExecuteOIDCChange(p, expired.ID, "expired-disable"); e == nil || e.Error() != "approval_expired" {
		t.Fatal("expired approval applied", e)
	}
	g.mu.Lock()
	g.now = time.Now
	g.mu.Unlock()
	viewer := oidcViewer(t, g, p)
	vp, e := g.AuthenticateIdentity(viewer.Username, "synthetic OIDC viewer password", "viewer-cookie")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadOIDCConfiguration(vp); e == nil {
		t.Fatal("viewer read private provider mappings")
	}
	if _, e = g.PreviewOIDCMapping(vp, OIDCMappingDraft{ProviderID: "owned", Subject: "fake", AccountID: p.Actor}, "synthetic OIDC viewer password"); e == nil {
		t.Fatal("viewer linked external identity to owner")
	}
}
func TestOIDCCoreBrowserInvalidationAndIdentityChangeRejectLateToken(t *testing.T) {
	for _, kind := range []string{"browser-intent", "identity-book", "provider-generation"} {
		t.Run(kind, func(t *testing.T) {
			g, p := profileGateway(t)
			f, d := coreOIDCFixture(t, g)
			approveCoreOIDC(t, g, p, d)
			mapCoreOIDC(t, g, p, f.subject, p.Actor)
			cb := coreOIDCCallback(t, g, f, "browser")
			entered, release := make(chan struct{}), make(chan struct{})
			f.mu.Lock()
			f.tokenHook = func() { close(entered); <-release }
			f.mu.Unlock()
			done := make(chan error, 1)
			go func() {
				_, e := g.CompleteOIDC(context.Background(), "owned", "browser", "late-session", cb)
				done <- e
			}()
			<-entered
			switch kind {
			case "browser-intent":
				g.InvalidateOIDCBrowser("browser")
			case "identity-book":
				plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Changed during provider exchange"}, oidcOwnerPassword)
				if e != nil {
					close(release)
					t.Fatal(e)
				}
				if _, e = g.ExecuteAccountChange(p, plan.ID, "identity-during-exchange"); e != nil {
					close(release)
					t.Fatal(e)
				}
			case "provider-generation":
				d.Enabled = false
				approveCoreOIDC(t, g, p, d)
			}
			close(release)
			if e := <-done; e == nil {
				t.Fatal("stale token granted authority", kind)
			}
		})
	}
}
func TestOIDCCoreSchemaPrivateCanonicalAndFilesCoexist(t *testing.T) {
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	_, d := coreOIDCFixture(t, g)
	plan, e := g.PreviewOIDCProvider(p, d, oidcOwnerPassword)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteOIDCChange(p, plan.ID, "files-and-oidc"); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	var decoded diskState
	if e = json.Unmarshal(raw, &decoded); e != nil || decoded.PrivateFiles == nil || decoded.OIDC == nil || decoded.Schema != 21 {
		t.Fatal("combined schema lost guard", e)
	}
	if _, e = localDecodeState(raw); e != nil {
		t.Fatal("offline decoder lost combined state", e)
	}
	if got := inspectRecoveryState(raw); got.Format != "enrolled" {
		t.Fatal("recovery inspector lost schema21")
	}
	for _, bad := range []string{strings.Replace(string(raw), `"schema":21`, `"schema":20`, 1), strings.Replace(string(raw), `"oidcData":`, `"OIDCData":`, 1), strings.Replace(string(raw), `"format":1`, `"format":1,"format":1`, 1), strings.Replace(string(raw), `"clientID":"happy"`, `"ClientID":"happy"`, 1)} {
		var out diskState
		if json.Unmarshal([]byte(bad), &out) == nil {
			t.Fatal("ambiguous/downgraded OIDC state accepted")
		}
	}
}

func TestOIDCCoreSessionRevocationDestroysSealedApproval(t *testing.T) {
	g, p := profileGateway(t)
	_, d := coreOIDCFixture(t, g)
	plan, e := g.PreviewOIDCProvider(p, d, oidcOwnerPassword)
	if e != nil {
		t.Fatal(e)
	}
	approval := g.oidcPlans[plan.ID]
	g.RevokeAccountSession(p)
	proof, e := g.accountIntents.Take(approval.reference, approval.binding)
	defer clear(proof)
	if e == nil || len(proof) != 0 {
		t.Fatal("revoked session retained usable sealed OIDC approval")
	}
}

func TestOIDCCoreCredentialResolverAvailabilityIsReadOnlyCapability(t *testing.T) {
	g, p := profileGateway(t)
	for _, available := range []bool{false, true} {
		g.mu.Lock()
		if available {
			g.oidcCredentials = absentOIDCCredentials{}
		} else {
			g.oidcCredentials = nil
		}
		g.mu.Unlock()
		state, e := g.ReadOIDCConfiguration(p)
		if e != nil {
			t.Fatal(e)
		}
		raw, _ := json.Marshal(state)
		var projected map[string]any
		json.Unmarshal(raw, &projected)
		if v, ok := projected["credentialResolverAvailable"].(bool); !ok || v != available {
			t.Fatal("resolver installation status absent or guessed", string(raw))
		}
		if g.state.OIDC != nil {
			t.Fatal("capability read persisted process-local resolver state")
		}
	}
}

func TestOIDCCoreCancelledExchangeDoesNotReplayOrPoisonSibling(t *testing.T) {
	g, owner := profileGateway(t)
	f, d := coreOIDCFixture(t, g)
	approveCoreOIDC(t, g, owner, d)
	mapCoreOIDC(t, g, owner, f.subject, owner.Actor)
	first := coreOIDCCallback(t, g, f, "cancelled-browser")
	second := coreOIDCCallback(t, g, f, "sibling-browser")
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	defer close(release)
	f.mu.Lock()
	f.tokenHook = func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, e := g.CompleteOIDC(ctx, "owned", "cancelled-browser", "cancelled-session", first)
		done <- e
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("token exchange never reached issuer")
	}
	cancel()
	select {
	case e := <-done:
		if e == nil || e.Error() != "oidc_authentication_failed" {
			t.Fatalf("canceled exchange result = %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled exchange did not return")
	}
	f.mu.Lock()
	f.tokenHook = func() {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	f.mu.Unlock()
	if _, e := g.CompleteOIDC(context.Background(), "owned", "cancelled-browser", "replay-session", first); e == nil {
		t.Fatal("canceled callback replay issued authority")
	}
	select {
	case <-entered:
		t.Fatal("canceled callback retried token exchange")
	default:
	}
	if e := g.CheckPrincipal(owner); e != nil {
		t.Fatal("password authority was retired", e)
	}
	p, e := g.CompleteOIDC(context.Background(), "owned", "sibling-browser", "sibling-session", second)
	if e != nil || p.Actor != owner.Actor {
		t.Fatalf("independent callback failed: %+v, %v", p, e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal("sibling could not issue session", e)
	}
}
