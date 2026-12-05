package core

import (
	"errors"
	"fmt"
	"happy.local/happy/internal/identity"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type bulkStopAPI interface {
	PreviewBulkStop(Principal, []string, uint64) (BulkStopReview, error)
	StartBulkStop(Principal, string, string, bool) (BulkStopStatus, error)
	BulkStopStatus(Principal, string) (BulkStopStatus, error)
}

func bulkAPI(t *testing.T, g *Gateway) bulkStopAPI {
	t.Helper()
	a, ok := any(g).(bulkStopAPI)
	if !ok {
		t.Fatal("backend bulk stop missing")
	}
	return a
}
func bulkIssuedFixture(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g := openTest(t)
	book := fixtureIdentity(t)
	g.state.Identity = &book
	g.state.Schema = 3
	if e := save(g.path, g.state); e != nil {
		t.Fatal(e)
	}
	if e := writeIdentityMarker(g.path); e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	var openErr error
	g, openErr = Open(path)
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(g.Close)
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "bulk-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	return g, p
}
func TestBulkStopActualTwoServicesPrivateChildren(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	api := bulkAPI(t, g)
	streams := map[string]net.Conn{}
	for _, name := range []string{"alpha", "beta", "unselected"} {
		s := spec(t)
		s.Name = name
		capacityStopApply(t, g, p, s, "start-"+name)
		c, err := net.DialTimeout("tcp4", s.Listen, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		streams[name] = c
		c.SetDeadline(time.Now().Add(time.Second))
		if _, err = c.Write([]byte("before")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 6)
		if _, err = io.ReadFull(c, b); err != nil || string(b) != "before" {
			t.Fatal("initial live stream", err)
		}
	}
	version := g.state.Version
	review, e := api.PreviewBulkStop(p, []string{"beta", "alpha"}, version)
	if e != nil {
		t.Fatal(e)
	}
	if len(review.Items) != 2 || review.Items[0].Name != "alpha" {
		t.Fatal("manifest not fixed/sorted")
	}
	for _, item := range review.Items {
		_, e = g.Execute(p, item.ChildPlanID, "guess-child-key")
		code(t, e, "plan_missing")
	}
	_, e = api.StartBulkStop(p, review.BatchID, review.Digest, false)
	code(t, e, "confirmation_required")
	if _, e = api.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(5 * time.Second)
	var status BulkStopStatus
	for time.Now().Before(deadline) {
		status, e = api.BulkStopStatus(p, review.BatchID)
		if e != nil {
			t.Fatal(e)
		}
		if status.State != "running" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if status.State != "completed" || status.ExpectedVersion != version+2 {
		t.Fatal(status)
	}
	for name, c := range streams {
		c.SetDeadline(time.Now().Add(time.Second))
		if name == "unselected" {
			if _, err := c.Write([]byte("after")); err != nil {
				t.Fatal("unselected stream closed", err)
			}
			b := make([]byte, 5)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "after" {
				t.Fatal("unselected stream disrupted", err)
			}
		} else {
			var b [1]byte
			if _, err := c.Read(b[:]); err == nil {
				t.Fatal("selected stream remains open")
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("selected stream did not close")
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.state.Services {
		if s.Enabled != (s.Name == "unselected") {
			t.Fatal("selection crossed boundary", s.Name)
		}
	}
	if len(g.state.Snapshots) != int(version+2) {
		t.Fatal("not separate history images")
	}
}
func TestBulkStopRejectsBootstrapAndUnissued(t *testing.T) {
	g := openTest(t)
	_, e := bulkAPI(t, g).PreviewBulkStop(owner, []string{"alpha"}, 0)
	code(t, e, "bulk_stop_identity_required")
}

func TestBulkStopWireTimesAreUTCWithNonUTCClock(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	bulkSeed(t, g, p, 1)
	zone := time.FixedZone("owned UTC+8", 8*60*60)
	g.mu.Lock()
	g.now = func() time.Time { return time.Now().In(zone) }
	version := g.state.Version
	g.mu.Unlock()
	review, err := g.PreviewBulkStop(p, []string{"svc-000"}, version)
	if err != nil {
		t.Fatal(err)
	}
	if review.ExpiresAt.Location() != time.UTC {
		t.Fatalf("review expiry not canonical UTC: %s", review.ExpiresAt)
	}
	started, err := g.StartBulkStop(p, review.BatchID, review.Digest, true)
	if err != nil {
		t.Fatal(err)
	}
	finished := bulkTerminal(t, g, review.BatchID)
	if finished.State != "completed" {
		t.Fatal(finished)
	}
	for label, stamp := range map[string]*time.Time{"accepted": started.AcceptedAt, "deadline": started.DeadlineAt, "finished": finished.FinishedAt} {
		if stamp == nil || stamp.Location() != time.UTC {
			t.Fatalf("%s did not have a canonical UTC timestamp: %v", label, stamp)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	internals := g.bulkStops[review.BatchID]
	if internals.review.ExpiresAt.Location() != zone || !internals.review.ExpiresAt.Equal(review.ExpiresAt) {
		t.Fatal("copying wire timestamps changed the internal expiry")
	}
}

func TestBulkStopReturnedStatusIsDetached(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	s := spec(t)
	capacityStopApply(t, g, p, s, "detach-start")
	review, e := g.PreviewBulkStop(p, []string{s.Name}, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	status, e := g.StartBulkStop(p, review.BatchID, review.Digest, true)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	expected := *g.bulkStops[review.BatchID].status.DeadlineAt
	*status.DeadlineAt = time.Unix(0, 0)
	*status.AcceptedAt = time.Unix(0, 0)
	status.Items[0].Name = "changed"
	internal := g.bulkStops[review.BatchID].status
	if !internal.DeadlineAt.Equal(expected) || internal.AcceptedAt.Equal(time.Unix(0, 0)) || internal.Items[0].Name == "changed" {
		g.mu.Unlock()
		t.Fatal("returned DTO can mutate batch deadline or manifest")
	}
	g.mu.Unlock()
	terminal := bulkTerminal(t, g, review.BatchID)
	if terminal.FinishedAt == nil {
		t.Fatal("missing terminal time")
	}
	*terminal.FinishedAt = time.Unix(0, 0)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.bulkStops[review.BatchID].status.FinishedAt.Equal(time.Unix(0, 0)) {
		t.Fatal("returned DTO can mutate terminal time")
	}
}

func bulkTerminal(t *testing.T, g *Gateway, id string) BulkStopStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		s := copyBulkStatus(g.bulkStops[id].status)
		g.mu.Unlock()
		if s.State != "running" {
			return s
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("bulk worker did not settle")
	return BulkStopStatus{}
}
func bulkSeed(t *testing.T, g *Gateway, p Principal, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		s := spec(t)
		s.Name = fmt.Sprintf("svc-%03d", i)
		capacityStopApply(t, g, p, s, fmt.Sprintf("bulk-seed-%d", i))
	}
}
func TestBulkStopApprovalBindingsBoundsAndExpiry(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	bulkSeed(t, g, p, 1)
	v := g.state.Version
	for _, names := range [][]string{nil, {"svc-000", "svc-000"}, make([]string, 129)} {
		if _, e := g.PreviewBulkStop(p, names, v); e == nil {
			t.Fatal("invalid set accepted")
		}
	}
	_, e := g.PreviewBulkStop(p, []string{"svc-000"}, v+1)
	code(t, e, "config_conflict")
	q, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "unissued")
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.PreviewBulkStop(q, []string{"svc-000"}, v)
	code(t, e, "bulk_stop_identity_required")
	a, e := g.PreviewBulkStop(p, []string{"svc-000"}, v)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.PreviewBulkStop(p, []string{"svc-000"}, v)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.PreviewBulkStop(p, []string{"svc-000"}, v)
	code(t, e, "bulk_stop_busy")
	_, e = g.StartBulkStop(p, a.BatchID, "wrong", true)
	code(t, e, "bulk_stop_mismatch")
	if e = g.Cancel(p, a.Items[0].ChildPlanID); e == nil {
		t.Fatal("child public cancel accepted")
	}
	now := a.ExpiresAt
	g.mu.Lock()
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	state, e := g.StartBulkStop(p, a.BatchID, a.Digest, true)
	if e != nil || state.State != "expired" {
		t.Fatal(state, e)
	}
	if g.state.Version != v {
		t.Fatal("expired batch executed")
	}
}
func TestBulkStopFaultUnknownStopsFollowingAndNoRetry(t *testing.T) {
	for _, after := range []bool{false, true} {
		for _, phase := range []int{1, 2, 3, 4, 5, 6} {
			t.Run(fmt.Sprintf("phase%d-after%v", phase, after), func(t *testing.T) {
				g, p := bulkIssuedFixture(t)
				bulkSeed(t, g, p, 2)
				review, e := g.PreviewBulkStop(p, []string{"svc-000", "svc-001"}, g.state.Version)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: phase, after: after}
				if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
					t.Fatal(e)
				}
				status := bulkTerminal(t, g, review.BatchID)
				if status.State != "unknown" {
					t.Fatal("uncertainty lost", phase, after, status)
				}
				bulkFixture(t, g, fmt.Sprintf("unknown-phase-%d-after-%t", phase, after))
				expected := 0
				if phase > 3 {
					expected = 1
				}
				if status.Items[expected].State != "unknown" {
					t.Fatal(status)
				}
				if expected == 0 && status.Items[1].State != "not_attempted" {
					t.Fatal("continued after unknown", status)
				}
				g.mu.Lock()
				jobs := len(g.state.Jobs)
				g.mu.Unlock()
				_, _ = g.StartBulkStop(p, review.BatchID, review.Digest, true)
				g.mu.Lock()
				if len(g.state.Jobs) != jobs {
					t.Fatal("unknown retried")
				}
				g.mu.Unlock()
			})
		}
	}
}
func TestBulkStopFrozenIdentityVersionAndBeforeDigest(t *testing.T) {
	for _, mode := range []string{"identity", "version", "before"} {
		t.Run(mode, func(t *testing.T) {
			g, p := bulkIssuedFixture(t)
			bulkSeed(t, g, p, 1)
			review, e := g.PreviewBulkStop(p, []string{"svc-000"}, g.state.Version)
			if e != nil {
				t.Fatal(e)
			}
			g.mu.Lock()
			switch mode {
			case "identity":
				verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic other fixture password")
				if e != nil {
					g.mu.Unlock()
					t.Fatal(e)
				}
				book, e := g.state.Identity.Apply(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "other", DisplayName: "Other", Role: "viewer"}, Verifier: verifier})
				if e != nil {
					g.mu.Unlock()
					t.Fatal(e)
				}
				g.state.Identity = &book
			case "version":
				g.state.Version++
			case "before":
				g.state.Services[0].TCPIdleSeconds = 17
			}
			g.mu.Unlock()
			if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
				t.Fatal(e)
			}
			status := bulkTerminal(t, g, review.BatchID)
			if status.State != "halted" || status.Items[0].State != "not_attempted" {
				t.Fatal(status)
			}
		})
	}
}

func TestBulkStopReceiptProofCounterexamples(t *testing.T) {
	before := Spec{Name: "alpha", Kind: "tcp", Listen: "127.0.0.1:18001", Target: "127.0.0.1:18002", Enabled: true, TCPMaxConnections: 2, TCPIdleSeconds: 3}
	after := copySpec(before)
	after.Enabled = false
	for _, tc := range []struct {
		name string
		want bool
	}{{"success", true}, {"unknown", true}, {"running", true}, {"historical-after", true}, {"other-actor", false}, {"other-service", false}, {"other-plan", false}, {"no-permission", false}, {"failed-version-collision", false}, {"duplicate-plan", false}, {"missing-before", false}, {"missing-after", false}, {"duplicate-before", false}, {"duplicate-after", false}, {"version-gap", false}, {"order-gap", false}, {"edit-not-stop", false}, {"digest-mismatch", false}, {"multiple-services-changed", false}, {"restore", false}, {"typed", false}, {"current-disabled-alone", false}} {
		t.Run(tc.name, func(t *testing.T) {
			s := diskState{State: State{Version: 1, Services: []Spec{after}, Snapshots: []ConfigSnapshot{{Version: 0, Services: []Spec{before}}}, Jobs: []Job{{ID: "j", PlanID: "child", Actor: owner.Actor, Service: "alpha", Version: 1, Digest: digest(after), Status: "succeeded"}}}}
			p := owner
			name, id := "alpha", "child"
			switch tc.name {
			case "unknown", "running":
				s.Jobs[0].Status = tc.name
			case "historical-after":
				s.Snapshots = append(s.Snapshots, ConfigSnapshot{Version: 1, Services: []Spec{after}})
				s.Version = 2
			case "other-actor":
				p.Actor = "other"
			case "other-service":
				name = "other"
			case "other-plan":
				id = "other"
			case "no-permission":
				p.Role = "viewer"
				p.ServiceNames = nil
			case "failed-version-collision":
				s.Jobs = append(s.Jobs, Job{ID: "failed", Version: 1, Status: "failed"})
			case "duplicate-plan":
				s.Jobs = append(s.Jobs, s.Jobs[0])
			case "missing-before", "current-disabled-alone":
				s.Snapshots = nil
			case "missing-after":
				s.Version = 2
			case "duplicate-before":
				s.Snapshots = append(s.Snapshots, s.Snapshots[0])
			case "duplicate-after":
				s.Snapshots = append(s.Snapshots, ConfigSnapshot{Version: 1, Services: []Spec{after}})
			case "version-gap":
				s.Jobs[0].Version = 2
				s.Version = 2
			case "order-gap":
				s.Snapshots = append(s.Snapshots, ConfigSnapshot{Version: 9, Services: []Spec{before}})
			case "edit-not-stop":
				s.Services[0].TCPIdleSeconds = 5
				s.Jobs[0].Digest = digest(s.Services[0])
			case "digest-mismatch":
				s.Jobs[0].Digest = "wrong"
			case "multiple-services-changed":
				b := before
				b.Name = "beta"
				a := b
				a.Enabled = false
				s.Snapshots[0].Services = append(s.Snapshots[0].Services, b)
				s.Services = append(s.Services, a)
			case "restore":
				s.Jobs[0].RestoreVersion = 1
			case "typed":
				s.Jobs[0].Operation = "wol.configure"
			}
			j, ok := bulkStopReceiptProof(s, p, name, id)
			if ok != tc.want {
				t.Fatal("proof", ok, "want", tc.want)
			}
			if ok && j.Status != s.Jobs[0].Status {
				t.Fatal("status upgraded")
			}
		})
	}
}

func TestBulkStopCloseDuringUncertainSaveAndRepeatClose(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	bulkSeed(t, g, p, 2)
	review, e := g.PreviewBulkStop(p, []string{"svc-000", "svc-001"}, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	g.writer = fileSaveFunc(func(s diskState) error {
		once.Do(func() { close(entered) })
		<-release
		return errors.New("synthetic write failure")
	})
	if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
		t.Fatal(e)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("no admitted save")
	}
	done := make(chan struct{}, 2)
	ready := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() { ready <- struct{}{}; g.Close(); done <- struct{}{} }()
	}
	<-ready
	<-ready
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("Close deadlocked on worker")
		}
	}
	g.mu.Lock()
	status := copyBulkStatus(g.bulkStops[review.BatchID].status)
	g.mu.Unlock()
	if status.State != "unknown" || status.Items[0].State != "unknown" || status.Items[1].State != "not_attempted" {
		t.Fatal("Close overwrote unknown", status)
	}
	if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e == nil {
		t.Fatal("admitted after close")
	}
}
func TestBulkStopPerItemDeadlineAndAuthorityStop(t *testing.T) {
	for _, mode := range []string{"deadline", "retire", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			g, p := bulkIssuedFixture(t)
			bulkSeed(t, g, p, 2)
			review, e := g.PreviewBulkStop(p, []string{"svc-000", "svc-001"}, g.state.Version)
			if e != nil {
				t.Fatal(e)
			}
			writes := 0
			g.writer = fileSaveFunc(func(s diskState) error {
				if e := save(g.path, s); e != nil {
					return e
				}
				writes++
				if writes == 3 {
					b := g.bulkStops[review.BatchID]
					switch mode {
					case "deadline":
						now := *b.status.DeadlineAt
						g.now = func() time.Time { return now }
					case "retire":
						p.authority.retired = true
					case "cancel":
						b.status.CancelRequested = true
					}
				}
				return nil
			})
			if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
				t.Fatal(e)
			}
			status := bulkTerminal(t, g, review.BatchID)
			bulkFixture(t, g, "partial-"+mode)
			want := "halted"
			if mode == "cancel" {
				want = "cancelled"
			}
			if status.State != want || status.Items[0].State != "succeeded" || status.Items[1].State != "not_attempted" {
				t.Fatal(mode, status)
			}
		})
	}
}
func TestBulkStopPrivateKeyCollisionCannotExecute(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	bulkSeed(t, g, p, 1)
	review, e := g.PreviewBulkStop(p, []string{"svc-000"}, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	g.bulkStops[review.BatchID].items[0].key = "bulk-seed-0"
	version, jobs, key := g.state.Version, len(g.state.Jobs), g.state.Keys[p.Actor+":bulk-seed-0"]
	g.mu.Unlock()
	if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
		t.Fatal(e)
	}
	status := bulkTerminal(t, g, review.BatchID)
	g.mu.Lock()
	defer g.mu.Unlock()
	if status.State != "halted" || status.Items[0].State != "not_attempted" || g.state.Version != version || len(g.state.Jobs) != jobs || g.state.Keys[p.Actor+":bulk-seed-0"] != key {
		t.Fatal("private key collision executed or replaced durable key", status)
	}
}
func TestBulkStopCancelExpiredReturnsExistingTerminal(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	bulkSeed(t, g, p, 1)
	review, e := g.PreviewBulkStop(p, []string{"svc-000"}, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	now := review.ExpiresAt
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	out, e := g.CancelBulkStop(p, review.BatchID)
	if e != nil {
		t.Fatal(e)
	}
	status := out.(BulkStopStatus)
	if status.State != "expired" || status.CancelRequested {
		t.Fatal("cancel rewrote already expired terminal", status)
	}
}
func TestBulkStopSharedHTTPPreservesUnselectedRoute(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok"+r.URL.Path) }))
	defer target.Close()
	g, p := bulkIssuedFixture(t)
	listen := freeAddress(t)
	a := sharedSpec(t, "alpha", listen, "a.example.test", strings.TrimPrefix(target.URL, "http://"), "/app")
	b := sharedSpec(t, "beta", listen, "b.example.test", strings.TrimPrefix(target.URL, "http://"), "/app")
	applyShared(t, g, p, a, "shared-alpha")
	applyShared(t, g, p, b, "shared-beta")
	review, e := g.PreviewBulkStop(p, []string{"alpha"}, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
		t.Fatal(e)
	}
	if state := bulkTerminal(t, g, review.BatchID); state.State != "completed" {
		t.Fatal(state)
	}
	if status, _ := sharedGet(t, a, "/app/x"); status != 503 {
		t.Fatal("selected rule not stopped", status)
	}
	if status, body := sharedGet(t, b, "/app/x"); status != 200 || body != "ok/x" {
		t.Fatal("unselected route disturbed", status, body)
	}
}
func TestBulkStopReceiptRealWriterRestartAndMissing(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	bulkSeed(t, g, p, 3)
	review, e := g.PreviewBulkStop(p, []string{"svc-000", "svc-001"}, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
		t.Fatal(e)
	}
	if s := bulkTerminal(t, g, review.BatchID); s.State != "completed" {
		t.Fatal(s)
	}
	queries := []BulkStopReceiptQuery{}
	for _, item := range review.Items {
		queries = append(queries, BulkStopReceiptQuery{Name: item.Name, ChildPlanID: item.ChildPlanID})
	}
	receipts, e := g.QueryBulkStopReceipts(p, queries)
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range receipts {
		if r.Observation != "receipt" || r.Job.Status != "succeeded" {
			t.Fatal(r)
		}
	}
	bulkFixture(t, g, "success-current")
	g.mu.Lock()
	last := copySpec(g.state.Services[2])
	g.mu.Unlock()
	last.Enabled = false
	capacityStopApply(t, g, p, last, "after-batch-single-stop")
	bulkFixture(t, g, "success-history")
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh-receipt-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(fresh); e != nil {
		t.Fatal(e)
	}
	_, e = reopened.BulkStopStatus(fresh, review.BatchID)
	code(t, e, "bulk_stop_unavailable")
	receipts, e = reopened.QueryBulkStopReceipts(fresh, append(queries, BulkStopReceiptQuery{Name: "svc-002", ChildPlanID: NewID()}))
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range receipts[:2] {
		if r.Observation != "receipt" {
			t.Fatal("lost exact history proof", r)
		}
	}
	if receipts[2].Observation != "unresolved" {
		t.Fatal("missing child treated as action", receipts[2])
	}
}
func bulkFixture(t *testing.T, g *Gateway, name string) {
	t.Helper()
	dir := os.Getenv("HAPPY_BULK_STOP_FIXTURES")
	if dir == "" {
		return
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, name+".json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if marker, e := os.ReadFile(g.path + ".identity-required"); e == nil {
		if e = os.WriteFile(filepath.Join(dir, name+".json.identity-required"), marker, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestBulkStopRegistryBudgetsAndTerminalPayloadRelease(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	bulkSeed(t, g, p, 1)
	version := g.state.Version
	owners := []Principal{p}
	for i := 1; i < 4; i++ {
		q, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", fmt.Sprintf("registry-%d", i))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.IssueManagementSession(q); e != nil {
			t.Fatal(e)
		}
		owners = append(owners, q)
	}
	var prepared []BulkStopReview
	for _, q := range owners {
		for i := 0; i < 2; i++ {
			r, e := g.PreviewBulkStop(q, []string{"svc-000"}, version)
			if e != nil {
				t.Fatal(e)
			}
			prepared = append(prepared, r)
		}
	}
	if _, e := g.PreviewBulkStop(p, []string{"svc-000"}, version); e == nil {
		t.Fatal("global/session registry budget exceeded")
	}
	for i, r := range prepared {
		if _, e := g.CancelBulkStop(owners[i/2], r.BatchID); e != nil {
			t.Fatal(e)
		}
		g.mu.Lock()
		b := g.bulkStops[r.BatchID]
		if b.payloadBytes != 0 || b.items != nil {
			g.mu.Unlock()
			t.Fatal("terminal retained private specs")
		}
		g.mu.Unlock()
	}
	for i := 0; i < 8; i++ {
		r, e := g.PreviewBulkStop(p, []string{"svc-000"}, version)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.CancelBulkStop(p, r.BatchID); e != nil {
			t.Fatal(e)
		}
	}
	_, e := g.PreviewBulkStop(p, []string{"svc-000"}, version)
	code(t, e, "bulk_stop_busy")
	// Full bulk registry does not consume public single-stop approvals or reserve.
	g.mu.Lock()
	stop := copySpec(g.state.Services[0])
	g.mu.Unlock()
	stop.Enabled = false
	if _, e = g.Preview(p, stop); e != nil {
		t.Fatal("ordinary stop blocked by bulk registry", e)
	}
}

// Injected budget exhaustion exercises the real per-item admission guard. The
// injected oversized state is not claimed to be a normally loadable fixture.
func TestBulkStopPerItemCapacityBeforeWrite(t *testing.T) {
	for _, mode := range []string{"bytes", "jobs", "keys", "audit", "pending-audit"} {
		t.Run(mode, func(t *testing.T) {
			g, p := bulkIssuedFixture(t)
			s := spec(t)
			capacityStopApply(t, g, p, s, "capacity-start")
			reserveStopSeed(t, g)
			review, e := g.PreviewBulkStop(p, []string{s.Name}, g.state.Version)
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "bytes":
				g.state.Runtime = map[string]string{"padding": strings.Repeat("x", stateMaxBytes)}
			case "jobs":
				g.state.Jobs = make([]Job, 10000)
			case "keys":
				for len(g.state.Keys) < 10000 {
					g.state.Keys[fmt.Sprint(len(g.state.Keys))] = "x"
				}
			case "audit":
				g.state.Audit = make([]Audit, 20000)
			case "pending-audit":
				g.state.Audit = make([]Audit, 19999)
				g.state.Jobs = append(g.state.Jobs, Job{ID: "running-other", Status: "running"})
			}
			w := &reserveStopWriter{path: g.path}
			g.writer = w
			if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
				t.Fatal(e)
			}
			status := bulkTerminal(t, g, review.BatchID)
			if status.State != "halted" || status.Items[0].State != "not_attempted" || len(w.images) != 0 {
				t.Fatal("capacity escaped first write", status, len(w.images))
			}
			assertEcho(t, s.Listen)
		})
	}
}

func TestBulkStopConcurrentStartAndCloseAdmission(t *testing.T) {
	for i := 0; i < 12; i++ {
		g, p := bulkIssuedFixture(t)
		bulkSeed(t, g, p, 1)
		review, e := g.PreviewBulkStop(p, []string{"svc-000"}, g.state.Version)
		if e != nil {
			t.Fatal(e)
		}
		begin := make(chan struct{})
		done := make(chan struct{}, 3)
		go func() { <-begin; _, _ = g.StartBulkStop(p, review.BatchID, review.Digest, true); done <- struct{}{} }()
		for j := 0; j < 2; j++ {
			go func() { <-begin; g.Close(); done <- struct{}{} }()
		}
		close(begin)
		for j := 0; j < 3; j++ {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Close/Start admission failed to join")
			}
		}
		g.mu.Lock()
		b := g.bulkStops[review.BatchID]
		if !g.closed || g.bulkStopActive != "" || b.status.State == "running" {
			g.mu.Unlock()
			t.Fatal("worker admitted after shutdown")
		}
		g.mu.Unlock()
	}
}

func TestBulkStopClosePreservesCompletedObservation(t *testing.T) {
	g, p := bulkIssuedFixture(t)
	bulkSeed(t, g, p, 1)
	review, e := g.PreviewBulkStop(p, []string{"svc-000"}, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
		t.Fatal(e)
	}
	before := bulkTerminal(t, g, review.BatchID)
	if before.State != "completed" || before.CancelRequested {
		t.Fatal(before)
	}
	g.Close()
	g.mu.Lock()
	after := copyBulkStatus(g.bulkStops[review.BatchID].status)
	g.mu.Unlock()
	if after.CancelRequested || after.State != before.State || !after.FinishedAt.Equal(*before.FinishedAt) {
		t.Fatal("Close changed completed observation", before, after)
	}
}
