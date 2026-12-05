package core

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/testfixture"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func preparedDDNS(t *testing.T) (*Gateway, *testfixture.DDNSProvider, *httptest.Server) {
	t.Helper()
	provider := testfixture.NewDDNSProvider()
	server := httptest.NewServer(provider)
	t.Cleanup(server.Close)
	g := openTest(t)
	p, e := g.Preview(owner, fixtureSpec(strings.TrimPrefix(server.URL, "http://")))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "save-fixture"); e != nil {
		t.Fatal(e)
	}
	return g, provider, server
}
func TestDDNSFixtureSyncExactlyOnceAndReadbackNotConfiguration(t *testing.T) {
	g, provider, _ := preparedDDNS(t)
	p, e := g.PreviewDDNSFixture(owner, "fixture-dns")
	if e != nil || p.Operation != "ddns.fixture_sync" || provider.Calls() != 0 {
		t.Fatal(p, e, provider.Calls())
	}
	var wg sync.WaitGroup
	results := make(chan Job, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, e := g.Execute(owner, p.ID, "one-sync")
			if e != nil {
				t.Error(e)
			}
			results <- j
		}()
	}
	wg.Wait()
	close(results)
	var id string
	for j := range results {
		if id == "" {
			id = j.ID
		}
		if j.ID != id || j.Status != "succeeded" || j.Version != 1 {
			t.Fatal(j)
		}
	}
	if provider.Posts() != 1 || provider.Readbacks() != 1 || g.state.Version != 1 || len(g.state.Snapshots) != 1 || len(g.state.Jobs) != 2 {
		t.Fatal(provider.Posts(), provider.Readbacks(), g.state)
	}
	j, e := g.VerifyDDNSFixture(owner, id)
	if e != nil || j.Status != "succeeded" || provider.Posts() != 1 {
		t.Fatal(j, e)
	}
}
func TestDDNSFixtureUnknownCannotReplayAndVerifiesOriginalAfterRestart(t *testing.T) {
	g, provider, _ := preparedDDNS(t)
	provider.Fault("lost")
	p, e := g.PreviewDDNSFixture(owner, "fixture-dns")
	if e != nil {
		t.Fatal(e)
	}
	preapproved, e := g.PreviewDDNSFixture(owner, "fixture-dns")
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, p.ID, "lost-sync")
	if e != nil || j.Status != "unknown" || provider.Posts() != 1 {
		t.Fatal(j, e, provider.Posts())
	}
	_, e = g.Execute(owner, preapproved.ID, "no-second-post")
	code(t, e, "ddns_reconcile_required")
	retry, e := g.Execute(owner, p.ID, "lost-sync")
	if e != nil || retry.ID != j.ID || provider.Posts() != 1 {
		t.Fatal(retry, e)
	}
	_, e = g.PreviewDDNSFixture(owner, "fixture-dns")
	code(t, e, "ddns_reconcile_required")
	_, e = g.Preview(owner, fixtureSpec(g.state.Services[0].DDNS.Endpoint))
	code(t, e, "ddns_reconcile_required")
	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if provider.Posts() != 1 {
		t.Fatal("restart replay")
	}
	stranger := owner
	stranger.Actor = "other"
	_, e = g.VerifyDDNSFixture(stranger, j.ID)
	code(t, e, "forbidden")
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{}
	_, e = g.VerifyDDNSFixture(scoped, j.ID)
	code(t, e, "forbidden")
	unresolved, e := g.VerifyDDNSFixture(owner, j.ID)
	if e != nil || unresolved.Status != "unknown" {
		t.Fatal(unresolved, e)
	}
	provider.Fault("")
	recovered, e := g.VerifyDDNSFixture(owner, j.ID)
	if e != nil || recovered.ID != j.ID || recovered.Status != "succeeded" || provider.Posts() != 1 || g.state.Version != 1 {
		t.Fatal(recovered, e, provider.Posts())
	}
}
func TestDDNSFixtureReceiptAndStateMustBothVerify(t *testing.T) {
	for _, fault := range []string{"wrong-records", "wrong-receipt", "oversize", "redirect"} {
		t.Run(fault, func(t *testing.T) {
			g, provider, _ := preparedDDNS(t)
			provider.Fault(fault)
			p, _ := g.PreviewDDNSFixture(owner, "fixture-dns")
			j, e := g.Execute(owner, p.ID, "bad-receipt")
			if e != nil || j.Status != "unknown" || provider.Posts() != 1 {
				t.Fatal(j, e)
			}
			raw, _ := json.Marshal(j)
			if strings.Contains(string(raw), "PRIVATE-SENTINEL") {
				t.Fatal("provider text leaked")
			}
			provider.Fault("")
			j, e = g.VerifyDDNSFixture(owner, j.ID)
			if e != nil || j.Status != "succeeded" || provider.Posts() != 1 {
				t.Fatal(j, e)
			}
		})
	}
	g, provider, _ := preparedDDNS(t)
	provider.Fault("hello")
	p, _ := g.PreviewDDNSFixture(owner, "fixture-dns")
	j, e := g.Execute(owner, p.ID, "bad-hello")
	if e != nil || j.Status != "failed" || provider.Posts() != 0 {
		t.Fatal(j, e)
	}
}
func TestDDNSFixtureApprovalBindingsAndExpiry(t *testing.T) {
	g, provider, _ := preparedDDNS(t)
	p, _ := g.PreviewDDNSFixture(owner, "fixture-dns")
	other := owner
	other.Session = "other"
	_, e := g.Execute(other, p.ID, "wrong-session")
	code(t, e, "approval_binding")
	if e = g.Cancel(owner, p.ID); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, p.ID, "cancel-sync")
	code(t, e, "cancelled")
	p, _ = g.PreviewDDNSFixture(owner, "fixture-dns")
	oldNow := g.now
	g.now = func() time.Time { return time.Now().Add(time.Hour) }
	_, e = g.Execute(owner, p.ID, "expired-sync")
	code(t, e, "approval_expired")
	g.now = oldNow
	p, _ = g.PreviewDDNSFixture(owner, "fixture-dns")
	s := copySpec(g.state.Services[0])
	s.DDNS.TTL = 600
	q, _ := g.Preview(owner, s)
	if _, e = g.Execute(owner, q.ID, "update-fixture"); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, p.ID, "stale-sync")
	code(t, e, "config_conflict")
	viewer := owner
	viewer.Role = "viewer"
	_, e = g.PreviewDDNSFixture(viewer, "fixture-dns")
	code(t, e, "forbidden")
	if provider.Calls() != 0 {
		t.Fatal("unapproved provider I/O")
	}
}
func TestDDNSFixturePersistenceUncertaintyNeverReposts(t *testing.T) {
	for _, after := range []bool{false, true} {
		for at := 1; at <= 2; at++ {
			g, provider, _ := preparedDDNS(t)
			p, _ := g.PreviewDDNSFixture(owner, "fixture-dns")
			g.writer = &failingWriter{path: g.path, at: at, after: after}
			_, e := g.Execute(owner, p.ID, "save-fault")
			code(t, e, "outcome_unknown")
			want := int64(0)
			if at == 2 {
				want = 1
			}
			if provider.Posts() != want {
				t.Fatal(at, provider.Posts())
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			if provider.Posts() != want {
				t.Fatal("reopened posted")
			}
			reopened.Close()
		}
	}
}

func TestDDNSFixtureVerificationSaveFailureFencesOnlyOriginalJob(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			g, provider, _ := preparedDDNS(t)
			provider.Fault("lost")
			p, _ := g.PreviewDDNSFixture(owner, "fixture-dns")
			j, e := g.Execute(owner, p.ID, "verify-save-failure")
			if e != nil || j.Status != "unknown" {
				t.Fatal(j, e)
			}
			provider.Fault("")
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			_, e = g.VerifyDDNSFixture(owner, j.ID)
			code(t, e, "outcome_unknown")
			if !g.state.WriteBlocked || g.state.Jobs[0].Status != "succeeded" || g.state.Jobs[1].Status != "unknown" || provider.Posts() != 1 {
				t.Fatal(g.state)
			}
			_, e = g.VerifyDDNSFixture(owner, j.ID)
			code(t, e, "recovery_required")
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			recovered, e := reopened.VerifyDDNSFixture(owner, j.ID)
			if e != nil || recovered.Status != "succeeded" || provider.Posts() != 1 {
				t.Fatal(recovered, e)
			}
		})
	}
}
func TestDDNSFixtureExplicitRejectionAndReadAdmission(t *testing.T) {
	g, provider, _ := preparedDDNS(t)
	provider.Fault("reject")
	p, _ := g.PreviewDDNSFixture(owner, "fixture-dns")
	j, e := g.Execute(owner, p.ID, "rejected-once")
	if e != nil || j.Status != "failed" || j.Code != "ddns_fixture_rejected" || provider.Readbacks() != 0 {
		t.Fatal(j, e)
	}
	provider.Fault("lost")
	p, _ = g.PreviewDDNSFixture(owner, "fixture-dns")
	j, e = g.Execute(owner, p.ID, "unknown-next")
	if e != nil || j.Status != "unknown" {
		t.Fatal(j, e)
	}
	calls := provider.Calls()
	g.ddnsReadBudget <- struct{}{}
	g.ddnsReadBudget <- struct{}{}
	_, e = g.VerifyDDNSFixture(owner, j.ID)
	code(t, e, "ddns_busy")
	if calls != provider.Calls() {
		t.Fatal("overflow admission made request")
	}
	<-g.ddnsReadBudget
	<-g.ddnsReadBudget
}

func TestDDNSFixtureOneApprovalCannotDispatchWithFreshKeys(t *testing.T) {
	for _, fault := range []string{"", "reject", "lost"} {
		t.Run(fault, func(t *testing.T) {
			g, provider, _ := preparedDDNS(t)
			provider.Fault(fault)
			p, _ := g.PreviewDDNSFixture(owner, "fixture-dns")
			j, e := g.Execute(owner, p.ID, "first-key")
			if e != nil {
				t.Fatal(e)
			}
			if j.Status == "unknown" {
				provider.Fault("")
				j, e = g.VerifyDDNSFixture(owner, j.ID)
				if e != nil || j.Status != "succeeded" {
					t.Fatal(j, e)
				}
			}
			_, e = g.Execute(owner, p.ID, "fresh-key")
			code(t, e, "approval_consumed")
			old, e := g.Execute(owner, p.ID, "first-key")
			if e != nil || old.ID != j.ID || provider.Posts() != 1 {
				t.Fatal(old, e, provider.Posts())
			}
		})
	}
}

func TestDDNSFixtureSyncDoesNotSpendSnapshotCapacity(t *testing.T) {
	g, provider, _ := preparedDDNS(t)
	for i := 1; i < 128; i++ {
		s := copySpec(g.state.Services[0])
		s.DDNS.TTL = 300 + i
		p, e := g.Preview(owner, s)
		if e != nil {
			t.Fatal(i, e)
		}
		if _, e = g.Execute(owner, p.ID, fmt.Sprintf("config-%d", i)); e != nil {
			t.Fatal(i, e)
		}
	}
	p, e := g.PreviewDDNSFixture(owner, "fixture-dns")
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, p.ID, "sync-at-snapshot-limit")
	if e != nil || j.Status != "succeeded" || len(g.state.Snapshots) != 128 || g.state.Version != 128 || provider.Posts() != 1 {
		t.Fatal(j, e, len(g.state.Snapshots), provider.Posts())
	}
}

func TestDDNSFixtureReceiptFitsWhenAnotherConfigSnapshotDoesNot(t *testing.T) {
	g, provider, _ := preparedDDNS(t)
	leaf, _, _, _ := certificateFixture(t, false)
	material := string(leaf) + strings.Repeat(" ", 65536-len(leaf))
	limited := false
	for i := 0; i < 16; i++ {
		p, e := g.PreviewPublicCertificate(owner, fmt.Sprintf("budget-cert-%d", i), material, true)
		if e != nil {
			code(t, e, "storage_limit")
			limited = true
			break
		}
		if _, e = g.Execute(owner, p.ID, fmt.Sprintf("budget-save-%d", i)); e != nil {
			t.Fatal(e)
		}
	}
	if !limited {
		t.Fatal("did not reach snapshot byte boundary")
	}
	p, e := g.PreviewDDNSFixture(owner, "fixture-dns")
	if e != nil {
		t.Fatal("receipt-only preview rejected", e)
	}
	j, e := g.Execute(owner, p.ID, "receipt-byte-budget")
	if e != nil || j.Status != "succeeded" || provider.Posts() != 1 {
		t.Fatal(j, e)
	}
	path := g.path
	g.Close()
	restored, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if restored.state.WriteBlocked || restored.state.Jobs[len(restored.state.Jobs)-1].Status != "succeeded" {
		t.Fatal("receipt store not recoverable")
	}
}

func TestDDNSFixtureAAAAReadbackComparesCanonicalAddressIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ddnsRecords)
		want   string
	}{
		{"expanded uppercase equivalent", func(r *ddnsRecords) { r.IPv6 = "2001:0DB8:0000:0000:0000:0000:0000:0008" }, "succeeded"},
		{"different valid address", func(r *ddnsRecords) { r.IPv6 = "2001:db8::9" }, "unknown"},
		{"missing AAAA", func(r *ddnsRecords) { r.IPv6 = "" }, "unknown"},
		{"different TTL", func(r *ddnsRecords) { r.TTL++ }, "unknown"},
		{"different domain", func(r *ddnsRecords) { r.Domain = "different.example.test" }, "unknown"},
		{"different A", func(r *ddnsRecords) { r.IPv4 = "192.0.2.9" }, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := testfixture.NewDDNSProvider()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/happy-ddns-fixture/v1/records/") {
					provider.ServeHTTP(w, r)
					return
				}
				recorded := httptest.NewRecorder()
				provider.ServeHTTP(recorded, r)
				if recorded.Code != http.StatusOK {
					w.WriteHeader(recorded.Code)
					return
				}
				var records ddnsRecords
				if json.Unmarshal(recorded.Body.Bytes(), &records) != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				tc.change(&records)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(records)
			}))
			t.Cleanup(server.Close)
			g := openTest(t)
			p, err := g.Preview(owner, fixtureSpec(strings.TrimPrefix(server.URL, "http://")))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = g.Execute(owner, p.ID, "save-fixture"); err != nil {
				t.Fatal(err)
			}
			p, err = g.PreviewDDNSFixture(owner, "fixture-dns")
			if err != nil || provider.Calls() != 0 {
				t.Fatalf("preview did not remain passive: %v", err)
			}
			j, err := g.Execute(owner, p.ID, "once")
			if err != nil || j.Status != tc.want {
				t.Fatalf("got %q want %q: %v", j.Status, tc.want, err)
			}
			originalID := j.ID
			j, err = g.VerifyDDNSFixture(owner, originalID)
			if err != nil || j.ID != originalID || j.Status != tc.want || provider.Posts() != 1 {
				t.Fatalf("readback changed receipt identity/outcome or repeated update: %v", err)
			}
		})
	}
}
