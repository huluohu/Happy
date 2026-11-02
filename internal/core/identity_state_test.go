package core

import (
	"encoding/json"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/testfixture"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fixtureIdentity(t *testing.T) identity.Book {
	t.Helper()
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	b, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Fixture owner", Role: "owner"}, v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestIdentityPersistsPrivatelyWithoutConfigRollback(t *testing.T) {
	g := openTest(t)
	book := fixtureIdentity(t)
	if e := g.installIdentity(book); e != nil {
		t.Fatal(e)
	}
	if g.state.Version != 0 || g.state.Schema != 3 {
		t.Fatal("identity altered config version or schema missing")
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-state-session")
	if e != nil {
		t.Fatal(e)
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(public)
	if strings.Contains(string(raw), "argon2") || strings.Contains(string(raw), "fixture-owner") || strings.Contains(string(raw), "identity") {
		t.Fatal("private identity entered public state")
	}
	copy := clone(g.state)
	if copy.Identity == nil || copy.Identity.Accounts()[0].ID != book.Accounts()[0].ID {
		t.Fatal("ordinary config clone discarded identity")
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if reopened.state.Identity == nil || reopened.state.Identity.Version() != 1 || reopened.state.Identity.Accounts()[0].ID != book.Accounts()[0].ID {
		t.Fatal("identity not durable")
	}
}
func TestIdentityMarkerRejectsMissingLegacyOrCorruptState(t *testing.T) {
	for _, mode := range []string{"missing", "legacy", "corrupt", "null", "missing-marker", "duplicate-envelope", "case-envelope"} {
		t.Run(mode, func(t *testing.T) {
			g := openTest(t)
			if e := g.installIdentity(fixtureIdentity(t)); e != nil {
				t.Fatal(e)
			}
			path := g.path
			g.Close()
			switch mode {
			case "missing":
				os.Remove(path)
			case "legacy":
				os.WriteFile(path, []byte(`{"schema":2}`), 0600)
			case "corrupt":
				os.WriteFile(path, []byte(`{"schema":3,"identity":{"schema":1}}`), 0600)
			case "null":
				os.WriteFile(path, []byte(`{"schema":3,"identity":null}`), 0600)
			case "missing-marker":
				os.Remove(path + ".identity-required")
			case "duplicate-envelope":
				raw, _ := os.ReadFile(path)
				os.WriteFile(path, []byte(strings.Replace(string(raw), `"identity":`, `"identity":null,"identity":`, 1)), 0600)
			case "case-envelope":
				raw, _ := os.ReadFile(path)
				os.WriteFile(path, []byte(strings.Replace(string(raw), `"identity":`, `"Identity":`, 1)), 0600)
			}
			reopened, e := Open(path)
			if e == nil {
				reopened.Close()
				t.Fatal("initialized identity silently reset")
			}
		})
	}
}
func TestIdentitySaveFailureFencesAndReopenDiagnosesActualState(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[after], func(t *testing.T) {
			g := openTest(t)
			path := g.path
			g.writer = &failingWriter{path: path, at: 1, after: after}
			code(t, g.installIdentity(fixtureIdentity(t)), "outcome_unknown")
			if !g.state.WriteBlocked {
				t.Fatal("ambiguous identity remained writable")
			}
			code(t, g.installIdentity(fixtureIdentity(t)), "recovery_required")
			g.Close()
			reopened, e := Open(path)
			if after {
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				if reopened.state.Identity == nil {
					t.Fatal("durable identity discarded")
				}
			} else if e == nil {
				reopened.Close()
				t.Fatal("interrupted enrollment fell back to bootstrap")
			}
		})
	}
}
func TestIdentitySerializedConcurrentOwnerChanges(t *testing.T) {
	g := openTest(t)
	book := fixtureIdentity(t)
	first := book.Accounts()[0]
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic second persistent owner")
	if e != nil {
		t.Fatal(e)
	}
	book, e = book.Apply(first.ID, 1, identity.Change{Operation: "create", Account: identity.Account{Username: "second-owner", DisplayName: "Second", Role: "owner"}, Verifier: v})
	if e != nil {
		t.Fatal(e)
	}
	if e = g.installIdentity(book); e != nil {
		t.Fatal(e)
	}
	second := book.Accounts()[1]
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, pair := range [][2]string{{first.ID, second.ID}, {second.ID, first.ID}} {
		wg.Add(1)
		go func(pair [2]string) {
			defer wg.Done()
			results <- g.applyIdentity(pair[0], 2, identity.Change{Operation: "delete", TargetID: pair[1]})
		}(pair)
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatal("concurrent changes not serialized", success)
	}
	owners := 0
	for _, a := range g.state.Identity.Accounts() {
		if a.Role == "owner" && !a.Scoped && !a.Disabled && !a.Deleted {
			owners++
		}
	}
	if owners != 1 {
		t.Fatal("lost final owner")
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if reopened.state.Identity.Version() != 3 {
		t.Fatal("wrong durable CAS version")
	}
}
func TestIdentityMarkerIsNeverEnrollmentAuthority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if e := os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	g, e := Open(path)
	if e == nil {
		g.Close()
		t.Fatal("marker enabled a fresh administrator")
	}
}

func TestIdentityLegacyPrincipalCannotAccessEnrolledState(t *testing.T) {
	g := openTest(t)
	if e := g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	if _, e := g.PublicState(owner); e == nil {
		t.Fatal("legacy bootstrap authority remained active after enrollment")
	}
}

func TestIdentityAuthorityChangesInvalidateApprovals(t *testing.T) {
	for _, mode := range []string{"own-auth-version", "identity-version"} {
		t.Run(mode, func(t *testing.T) {
			g := openTest(t)
			book := fixtureIdentity(t)
			if e := g.installIdentity(book); e != nil {
				t.Fatal(e)
			}
			a := book.Accounts()[0]
			p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-bound-session")
			if e != nil {
				t.Fatal(e)
			}
			plan, e := g.Preview(p, Spec{Name: "synthetic-disabled", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", Enabled: false})
			if e != nil {
				t.Fatal(e)
			}
			if mode == "own-auth-version" {
				e = g.applyIdentity(a.ID, 1, identity.Change{Operation: "update", TargetID: a.ID, Account: identity.Account{Username: a.Username, DisplayName: "Changed", Role: "owner"}})
				if e != nil {
					t.Fatal(e)
				}
				if g.CheckPrincipal(p) == nil {
					t.Fatal("old session still valid")
				}
				p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-bound-session")
				if e != nil {
					t.Fatal(e)
				}
			} else {
				v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic additional identity")
				if e != nil {
					t.Fatal(e)
				}
				if e = g.applyIdentity(a.ID, 1, identity.Change{Operation: "create", Account: identity.Account{Username: "new-reader", DisplayName: "Reader", Role: "viewer"}, Verifier: v}); e != nil {
					t.Fatal(e)
				}
			}
			if g.CheckPrincipal(p) != nil {
				t.Fatal("fresh principal unexpectedly invalid")
			}
			if _, e = g.Execute(p, plan.ID, "stale-identity-approval"); e == nil || e.Error() != "approval_binding" {
				t.Fatal("old identity approval remained usable", e)
			}
		})
	}
}

func TestIdentityRevocationDuringDDNSVerificationDoesNotCommit(t *testing.T) {
	provider := testfixture.NewDDNSProvider()
	var gated atomic.Bool
	entered := make(chan struct{}, 1)
	released := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(released) }) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gated.Load() && strings.Contains(r.URL.Path, "/receipts/") {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-released
		}
		provider.ServeHTTP(w, r)
	}))
	defer server.Close()
	defer release()
	g := openTest(t)
	book := fixtureIdentity(t)
	if e := g.installIdentity(book); e != nil {
		t.Fatal(e)
	}
	a := book.Accounts()[0]
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-ddns-session")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.Preview(p, fixtureSpec(strings.TrimPrefix(server.URL, "http://")))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "identity-ddns-config"); e != nil {
		t.Fatal(e)
	}
	provider.Fault("lost")
	plan, e = g.PreviewDDNSFixture(p, "fixture-dns")
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.Execute(p, plan.ID, "identity-ddns-lost")
	if e != nil || job.Status != "unknown" {
		t.Fatal(job, e)
	}
	provider.Fault("")
	gated.Store(true)
	result := make(chan error, 1)
	beforeAudit := len(g.state.Audit)
	go func() { _, err := g.VerifyDDNSFixture(p, job.ID); result <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("verification did not reach gated provider")
	}
	if e = g.applyIdentity(a.ID, 1, identity.Change{Operation: "update", TargetID: a.ID, Account: identity.Account{Username: a.Username, DisplayName: "Changed authority", Role: "owner"}}); e != nil {
		t.Fatal(e)
	}
	release()
	select {
	case e = <-result:
	case <-time.After(5 * time.Second):
		t.Fatal("verification failed to return")
	}
	if e == nil || e.Error() != "unauthorized" {
		t.Fatal("revoked verification committed", e)
	}
	if len(g.state.Audit) != beforeAudit {
		t.Fatal("revoked verification wrote audit")
	}
	for _, j := range g.state.Jobs {
		if j.ID == job.ID && j.Status != "unknown" {
			t.Fatal("revoked verification changed receipt")
		}
	}
	p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-bound-session")
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.VerifyDDNSFixture(p, job.ID); e != nil || j.Status != "succeeded" || provider.Posts() != 1 {
		t.Fatal("fresh authority could not verify original without replay", j, e)
	}
}

func TestIdentityResourceAdmissionPrecedesAuthorizationQueue(t *testing.T) {
	for _, name := range []string{"ip-query", "ip-order", "ip-import", "certificate", "audit-export"} {
		t.Run(name, func(t *testing.T) {
			if name == "ip-import" && runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
				t.Skip("XDB import runtime is not yet supported on this platform")
			}
			g := openTest(t)
			var budget chan struct{}
			var invoke func() error
			want := "ipdb_busy"
			switch name {
			case "ip-query":
				budget = g.ipdbReadBudget
				invoke = func() error { _, e := g.QueryIPDatabase(owner, "fixture", "127.0.0.1"); return e }
			case "ip-order":
				budget = g.ipdbReadBudget
				invoke = func() error { _, e := g.QueryIPDatabases(owner, "127.0.0.1"); return e }
			case "ip-import":
				budget = g.ipdbBudget
				invoke = func() error { _, e := g.PreviewIPDatabase(owner, "fixture", "synthetic", "test", nil); return e }
			case "certificate":
				budget = g.certificateBudget
				want = "certificate_busy"
				invoke = func() error { _, e := g.InspectPublicCertificate(owner, nil, ""); return e }
			case "audit-export":
				budget = g.exportBudget
				want = "audit_busy"
				invoke = func() error { _, e := g.ExportAudit(owner, AuditQuery{}, "en"); return e }
			}
			for range cap(budget) {
				budget <- struct{}{}
			}
			defer func() {
				for range cap(budget) {
					<-budget
				}
			}()
			g.mu.Lock()
			result := make(chan error, 1)
			go func() { result <- invoke() }()
			var e error
			timedOut := false
			select {
			case e = <-result:
			case <-time.After(200 * time.Millisecond):
				timedOut = true
			}
			g.mu.Unlock()
			if timedOut {
				<-result
				t.Fatal("full budget queued behind authorization mutex")
			}
			if e == nil || e.Error() != want {
				t.Fatal("wrong admission result", e)
			}
		})
	}
}

func TestIdentityPreflightCapacityDoesNotCreatePermanentMarker(t *testing.T) {
	g := openTest(t)
	g.state.Keys["synthetic-padding"] = strings.Repeat("x", stateMaxBytes-(16<<10))
	if e := save(g.path, g.state); e != nil {
		t.Fatal(e)
	}
	e := g.installIdentity(fixtureIdentity(t))
	if e == nil || e.Error() != "storage_limit" {
		t.Fatal("capacity was not rejected before enrollment", e)
	}
	if g.state.WriteBlocked || g.state.Identity != nil {
		t.Fatal("preflight changed state")
	}
	if _, e := os.Lstat(g.path + ".identity-required"); !os.IsNotExist(e) {
		t.Fatal("permanent marker created by rejected preflight")
	}
}
