package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/identity"
)

const usersSecret = "correct horse synthetic business password"
const secondUsersSecret = "independent synthetic second password"

func userInputs(n int) []BusinessAuthUserInput {
	out := make([]BusinessAuthUserInput, n)
	for i := range out {
		out[i] = BusinessAuthUserInput{Username: fmt.Sprintf("guest-%d", i), Password: usersSecret}
	}
	return out
}
func userVerifier(t *testing.T) identity.Verifier {
	t.Helper()
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash(usersSecret)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func assertNoUserStage(t *testing.T, g *Gateway) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.businessAuthStages) != 0 || len(g.businessAuthStagePending) != 0 {
		t.Fatalf("stage/reservation leak: %d/%d", len(g.businessAuthStages), len(g.businessAuthStagePending))
	}
}
func userSpec(t *testing.T) Spec {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(up.Close)
	return Spec{Name: "business", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
}
func userPlan(t *testing.T, g *Gateway, p Principal, s Spec, users []BusinessAuthUserInput) Plan {
	t.Helper()
	stage, e := g.StageBusinessAuthUsers(context.Background(), p, s.Name, users)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	return plan
}

// A last-item error, duplicate, or out-of-bound set must never derive a prefix.
func TestBusinessAuthUsersAdmissionAllOrNothing(t *testing.T) {
	g, p := credentialGateway(t)
	v := userVerifier(t)
	for _, n := range []int{1, 8} {
		in := userInputs(n)
		calls := 0
		stage, e := g.stageBusinessAuthUsers(context.Background(), p, "site", in, func(*identity.Passwords, string) (identity.Verifier, error) { calls++; return v, nil })
		if e != nil || calls != n {
			t.Fatalf("cardinality %d: %d %v", n, calls, e)
		}
		in[0] = BusinessAuthUserInput{Username: "changed", Password: "changed"}
		saved := g.businessAuthStages[stage.ID]
		if len(saved.users) != n || saved.users[0].username != "guest-0" {
			t.Fatal("caller changed staged input")
		}
		if e = g.DiscardBusinessAuthStage(p, stage.ID); e != nil {
			t.Fatal(e)
		}
	}
	for _, tc := range []struct {
		name  string
		users []BusinessAuthUserInput
	}{
		{"empty", nil}, {"nine", userInputs(9)},
		{"duplicate", []BusinessAuthUserInput{{"guest", usersSecret}, {"guest", usersSecret}}},
		{"invalid-last-password", []BusinessAuthUserInput{{"first", usersSecret}, {"last", "short"}}},
		{"invalid-last-name", []BusinessAuthUserInput{{"first", usersSecret}, {"bad:name", usersSecret}}},
		{"control", []BusinessAuthUserInput{{"bad\nname", usersSecret}}},
		{"invalid-utf8", []BusinessAuthUserInput{{string([]byte{0xff}), usersSecret}}},
		{"long-name", []BusinessAuthUserInput{{strings.Repeat("界", 22), usersSecret}}},
		{"account-context", []BusinessAuthUserInput{{"first", usersSecret}, {"synthetic", usersSecret}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			_, e := g.stageBusinessAuthUsers(context.Background(), p, "site", tc.users, func(*identity.Passwords, string) (identity.Verifier, error) { calls++; return v, nil })
			if e == nil || calls != 0 {
				t.Fatalf("partial work: %d %v", calls, e)
			}
			assertNoUserStage(t, g)
		})
	}
	exact := []BusinessAuthUserInput{{"Alice", usersSecret}, {"alice", usersSecret}, {" alice", usersSecret}, {"alice ", usersSecret}, {"é", usersSecret}, {"e\u0301", usersSecret}, {strings.Repeat("界", 21) + "x", usersSecret}, {" ", usersSecret}}
	stage, e := g.StageBusinessAuthUsers(context.Background(), p, "site", exact)
	if e != nil {
		t.Fatal("exact-byte names rejected", e)
	}
	b := newBusinessAuthUsersRuntime(Spec{Name: "site"}, g.businessAuthStages[stage.ID].users, nil)
	t.Cleanup(b.close)
	for _, u := range exact {
		ok, e := b.verify(httptest.NewRequest("GET", "/", nil), u.Username, u.Password)
		if e != nil || !ok {
			t.Fatal("name semantics changed", e)
		}
	}
	if e = g.DiscardBusinessAuthStage(p, stage.ID); e != nil {
		t.Fatal(e)
	}
	for _, failAt := range []int{1, 2, 8} {
		calls := 0
		_, e := g.stageBusinessAuthUsers(context.Background(), p, "site", userInputs(8), func(*identity.Passwords, string) (identity.Verifier, error) {
			calls++
			if calls == failAt {
				return identity.Verifier{}, errors.New("password_entropy_failed")
			}
			return v, nil
		})
		if e == nil || calls != failAt {
			t.Fatalf("hash failure kept working: %d %v", calls, e)
		}
		assertNoUserStage(t, g)
	}
	g.mu.Lock()
	g.accountPolicy = nil
	g.mu.Unlock()
	calls := 0
	_, e = g.stageBusinessAuthUsers(context.Background(), p, "site", userInputs(1), func(*identity.Passwords, string) (identity.Verifier, error) { calls++; return v, nil })
	if e == nil || e.Error() != "password_policy_unavailable" || calls != 0 {
		t.Fatal("missing policy did not fail before derivation", e, calls)
	}
	assertNoUserStage(t, g)
	for _, format := range []string{"%v", "%+v", "%#v", "%q", "%x"} {
		text := fmt.Sprintf(format, exact)
		if strings.Contains(text, usersSecret) || strings.Contains(text, "Alice") {
			t.Fatal("input formatting leaked")
		}
	}
}

// Revocation at an active hash or at the final publication lock cannot install any prefix.
func TestBusinessAuthUsersPendingCapacityAndCancellation(t *testing.T) {
	for _, boundary := range []int{1, 3} {
		for _, change := range []string{"cancel", "logout", "config", "identity", "policy", "close"} {
			t.Run(fmt.Sprintf("%s-at-%d", change, boundary), func(t *testing.T) {
				g, p := credentialGateway(t)
				v := userVerifier(t)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				entered, release := make(chan struct{}), make(chan struct{})
				result := make(chan error, 1)
				var calls atomic.Int32
				go func() {
					_, e := g.stageBusinessAuthUsers(ctx, p, "site", userInputs(3), func(*identity.Passwords, string) (identity.Verifier, error) {
						if int(calls.Add(1)) == boundary {
							close(entered)
							<-release
						}
						return v, nil
					})
					result <- e
				}()
				<-entered
				switch change {
				case "cancel":
					cancel()
				case "logout":
					g.RevokeAccountSession(p)
				case "close":
					g.Close()
				default:
					g.mu.Lock()
					switch change {
					case "config":
						g.state.Version++
					case "policy":
						g.accountPolicy = nil
					case "identity":
						book, e := g.state.Identity.RecordSessionSelection(p.Actor, p.Actor, g.state.Identity.Version())
						if e != nil {
							t.Fatal(e)
						}
						g.state.Identity = &book
					}
					g.mu.Unlock()
				}
				close(release)
				e := <-result
				if e == nil || int(calls.Load()) != boundary {
					t.Fatalf("continued after change: %d %v", calls.Load(), e)
				}
				if change == "cancel" && e.Error() != "business_auth_cancelled" {
					t.Fatal(e)
				}
				assertNoUserStage(t, g)
			})
		}
	}
	t.Run("already-cancelled", func(t *testing.T) {
		g, p := credentialGateway(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		calls := 0
		_, e := g.stageBusinessAuthUsers(ctx, p, "site", userInputs(1), func(*identity.Passwords, string) (identity.Verifier, error) { calls++; return identity.Verifier{}, nil })
		if e == nil || e.Error() != "business_auth_cancelled" || calls != 0 {
			t.Fatal(e, calls)
		}
		assertNoUserStage(t, g)
	})
	t.Run("completed-and-pending-owner-cap", func(t *testing.T) {
		g, p := credentialGateway(t)
		v := userVerifier(t)
		for range 2 {
			if _, e := g.StageBusinessAuthUsers(context.Background(), p, "site", userInputs(1)); e != nil {
				t.Fatal(e)
			}
		}
		entered, release := make(chan struct{}, 2), make(chan struct{})
		result := make(chan error, 2)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		for range 2 {
			go func() {
				_, e := g.stageBusinessAuthUsers(ctx, p, "site", userInputs(1), func(*identity.Passwords, string) (identity.Verifier, error) {
					entered <- struct{}{}
					<-release
					return v, nil
				})
				result <- e
			}()
		}
		<-entered
		<-entered
		calls := 0
		_, e := g.stageBusinessAuthUsers(context.Background(), p, "site", userInputs(1), func(*identity.Passwords, string) (identity.Verifier, error) { calls++; return v, nil })
		if e == nil || e.Error() != "business_auth_capacity" || calls != 0 {
			t.Fatal("pending cap bypass", e, calls)
		}
		g.RevokeAccountSession(p)
		cancel()
		close(release)
		for range 2 {
			if <-result == nil {
				t.Fatal("revoked pending stage survived")
			}
		}
		assertNoUserStage(t, g)
	})
	t.Run("gateway-cap", func(t *testing.T) {
		g, p := credentialGateway(t)
		v := userVerifier(t)
		owners := make([]Principal, 17)
		owners[0] = p
		g.mu.Lock()
		for i := 1; i < len(owners); i++ {
			owners[i] = p
			owners[i].Session = fmt.Sprintf("synthetic-cap-%d", i)
			if e := g.mintAuthorityLocked(&owners[i]); e != nil {
				t.Fatal(e)
			}
		}
		g.mu.Unlock()
		derive := func(*identity.Passwords, string) (identity.Verifier, error) { return v, nil }
		for i := 0; i < 63; i++ {
			if _, e := g.stageBusinessAuthUsers(context.Background(), owners[i/4], "site", userInputs(1), derive); e != nil {
				t.Fatal(e)
			}
		}
		entered, release := make(chan struct{}), make(chan struct{})
		result := make(chan error, 1)
		go func() {
			_, e := g.stageBusinessAuthUsers(context.Background(), owners[15], "site", userInputs(1), func(*identity.Passwords, string) (identity.Verifier, error) { close(entered); <-release; return v, nil })
			result <- e
		}()
		<-entered
		calls := 0
		_, e := g.stageBusinessAuthUsers(context.Background(), owners[16], "site", userInputs(1), func(*identity.Passwords, string) (identity.Verifier, error) { calls++; return v, nil })
		if e == nil || e.Error() != "business_auth_capacity" || calls != 0 {
			t.Fatal("global pending cap bypass", e, calls)
		}
		close(release)
		if e = <-result; e != nil {
			t.Fatal(e)
		}
		g.mu.Lock()
		if len(g.businessAuthStages) != 64 || len(g.businessAuthStagePending) != 0 {
			t.Fatal("reservation conversion broke cap")
		}
		g.mu.Unlock()
	})
}

// Membership controls admission even when the fallback verifies; each selection performs one primitive call.
func TestBusinessAuthUsersSingleVerifierSelection(t *testing.T) {
	p := identity.NewPasswords(func(string) (bool, error) { return false, nil })
	a := userVerifier(t)
	z, e := p.Hash(secondUsersSecret)
	if e != nil {
		t.Fatal(e)
	}
	users := []businessAuthCredential{{username: "alpha", verifier: a}, {username: "omega", verifier: z}}
	b := newBusinessAuthUsersRuntime(Spec{Name: "site"}, users, nil)
	t.Cleanup(b.close)
	users[0] = businessAuthCredential{username: "mutated", verifier: z}
	for _, tc := range []struct {
		name, password string
		want           bool
	}{{"alpha", usersSecret, true}, {"omega", secondUsersSecret, true}, {"alpha", secondUsersSecret, false}, {"omega", usersSecret, false}, {"unknown", usersSecret, false}, {"unknown", secondUsersSecret, false}, {"ALPHA", usersSecret, false}, {"alpha ", usersSecret, false}, {"alpha", "wrong", false}} {
		calls := 0
		ok, e := b.verifyWith(httptest.NewRequest("GET", "/", nil), tc.name, tc.password, func(password string, v identity.Verifier) (bool, error) { calls++; return p.Verify(password, v) })
		if e != nil || ok != tc.want || calls != 1 {
			t.Fatalf("%s: got %v/%v calls=%d", tc.name, ok, e, calls)
		}
	}
	b.close()
	if len(b.users) != 0 {
		t.Fatal("closed runtime retained usernames")
	}
	if _, e = b.fallback.MarshalPrivate(); e == nil {
		t.Fatal("closed runtime retained fallback")
	}
}

// Counts bind to the exact staged set and remain absent from persisted/public inventory.
func TestBusinessAuthUsersApprovalBinding(t *testing.T) {
	for _, at := range []int{0, 1, 2, 3} {
		t.Run(fmt.Sprintf("count-at-%d", at), func(t *testing.T) {
			g, p := credentialGateway(t)
			s := userSpec(t)
			plan := userPlan(t, g, p, s, userInputs(2))
			if plan.BusinessAuthUserCount != 2 {
				t.Fatal("wrong approval count")
			}
			if at == 0 {
				stored := g.plans[plan.ID]
				stored.BusinessAuthUserCount = 1
				g.plans[plan.ID] = stored
			} else {
				g.writer = &authExpiryWriter{base: g.writer, expireAt: at, expire: func() { stage := g.businessAuthStages[plan.businessAuthStage]; stage.users = stage.users[:1] }}
			}
			before := len(g.state.Jobs)
			job, e := g.Execute(p, plan.ID, "count-tamper")
			if at == 0 && len(g.state.Jobs) != before {
				t.Fatal("invalid count wrote a job before rejection")
			}
			if e == nil && job.Status == "succeeded" {
				t.Fatal("count mismatch activated")
			}
			if len(g.businessAuthRuntimes) != 0 {
				t.Fatal("mismatch published runtime")
			}
		})
	}
	g, p := credentialGateway(t)
	s := userSpec(t)
	users := []BusinessAuthUserInput{{"private-first-name", usersSecret}, {"private-second-name", secondUsersSecret}}
	plan := userPlan(t, g, p, s, users)
	raw, e := json.Marshal(plan)
	if e != nil || !strings.Contains(string(raw), `"businessAuthUserCount":2`) {
		t.Fatal("preview omitted count", e)
	}
	job, e := g.Execute(p, plan.ID, "users-publish")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	saved, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	var reopened diskState
	if e = json.Unmarshal(saved, &reopened); e != nil {
		t.Fatal("strict state reopen", e)
	}
	for _, value := range []any{state, job, s, g.state.Audit} {
		encoded, _ := json.Marshal(value)
		for _, secret := range []string{usersSecret, secondUsersSecret, "private-first-name", "private-second-name", "businessAuthUserCount", "$argon2id$"} {
			if strings.Contains(string(encoded), secret) {
				t.Fatal("public projection exposed inventory")
			}
		}
	}
	for _, secret := range []string{usersSecret, secondUsersSecret, "private-first-name", "private-second-name", "businessAuthUserCount"} {
		if strings.Contains(string(saved), secret) {
			t.Fatal("saved inventory")
		}
	}
	for _, u := range users {
		ok, e := g.businessAuthRuntimes[s.Name].verify(httptest.NewRequest("GET", "/", nil), u.Username, u.Password)
		if e != nil || !ok {
			t.Fatal("committed set incomplete", e)
		}
	}
}

// The same digest is not the same credential approval; ordinary digest replay stays compatible.
func TestBusinessAuthUsersExactPlanIdempotency(t *testing.T) {
	g, p := credentialGateway(t)
	s := userSpec(t)
	a := userPlan(t, g, p, s, []BusinessAuthUserInput{{"alpha", usersSecret}})
	first, e := g.Execute(p, a.ID, "users-first-key")
	if e != nil || first.Status != "succeeded" {
		t.Fatal(first, e)
	}
	old := g.businessAuthRuntimes[s.Name]
	b := userPlan(t, g, p, s, []BusinessAuthUserInput{{"omega", secondUsersSecret}})
	if a.Digest != b.Digest || a.Operation != b.Operation || a.RestoreVersion != b.RestoreVersion {
		t.Fatal("not equivalent Spec fixture")
	}
	for _, remove := range []bool{false, true} {
		if remove {
			delete(g.plans, a.ID)
		}
		j, e := g.Execute(p, a.ID, "users-first-key")
		if e != nil || j.ID != first.ID {
			t.Fatal("original receipt lost", e)
		}
	}
	version, jobs := g.state.Version, len(g.state.Jobs)
	if _, e = g.Execute(p, b.ID, "users-first-key"); e == nil || e.Error() != "idempotency_conflict" {
		t.Fatal("different staged plan replayed old receipt", e)
	}
	if g.state.Version != version || len(g.state.Jobs) != jobs || g.businessAuthRuntimes[s.Name] != old || g.businessAuthStages[b.businessAuthStage] == nil || g.plans[b.ID].ID != b.ID {
		t.Fatal("conflict mutated authority")
	}
	j, e := g.Execute(p, b.ID, "users-second-key")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if old.valid() {
		t.Fatal("old runtime survived replacement")
	}
	next := g.businessAuthRuntimes[s.Name]
	for _, tc := range []struct {
		user, pw string
		want     bool
	}{{"alpha", usersSecret, false}, {"omega", secondUsersSecret, true}} {
		ok, e := next.verify(httptest.NewRequest("GET", "/", nil), tc.user, tc.pw)
		if e != nil || ok != tc.want {
			t.Fatal("whole-set replacement failed", e)
		}
	}
	singleton, e := g.StageBusinessAuth(p, s.Name, "single", usersSecret)
	if e != nil {
		t.Fatal(e)
	}
	one, e := g.PreviewBusinessAuth(p, s, singleton.ID)
	if e != nil || one.BusinessAuthUserCount != 1 {
		t.Fatal("singleton count", e)
	}
	if _, e = g.Execute(p, one.ID, "singleton-replacement"); e != nil {
		t.Fatal(e)
	}
	if next.valid() {
		t.Fatal("singleton retained multi-user generation")
	}
	runtime := g.businessAuthRuntimes[s.Name]
	for _, tc := range []struct {
		user, pw string
		want     bool
	}{{"omega", secondUsersSecret, false}, {"single", usersSecret, true}} {
		ok, e := runtime.verify(httptest.NewRequest("GET", "/", nil), tc.user, tc.pw)
		if e != nil || ok != tc.want {
			t.Fatal("singleton merged instead of replacing", e)
		}
	}
	ordinary := Spec{Name: "unstaged", Kind: "tcp", Listen: freeAddress(t), Target: "127.0.0.1:19090", Enabled: false}
	pa, e := g.Preview(p, ordinary)
	if e != nil {
		t.Fatal(e)
	}
	ja, e := g.Execute(p, pa.ID, "ordinary-key")
	if e != nil {
		t.Fatal(e)
	}
	pb, e := g.Preview(p, ordinary)
	if e != nil {
		t.Fatal(e)
	}
	jb, e := g.Execute(p, pb.ID, "ordinary-key")
	if e != nil || ja.ID != jb.ID {
		t.Fatal("unrelated digest replay changed", e)
	}
}

// The copy belongs to staging from admission onward, not only after return.
func TestBusinessAuthUsersCopiedBeforeDerivation(t *testing.T) {
	g, p := credentialGateway(t)
	v := userVerifier(t)
	in := userInputs(2)
	entered, release := make(chan struct{}), make(chan struct{})
	result := make(chan BusinessAuthStage, 1)
	errs := make(chan error, 1)
	calls := 0
	go func() {
		stage, e := g.stageBusinessAuthUsers(context.Background(), p, "site", in, func(_ *identity.Passwords, password string) (identity.Verifier, error) {
			calls++
			if calls == 1 {
				close(entered)
				<-release
			}
			if password != usersSecret {
				return identity.Verifier{}, errors.New("password_invalid")
			}
			return v, nil
		})
		result <- stage
		errs <- e
	}()
	<-entered
	in[1] = BusinessAuthUserInput{Username: "changed", Password: "short"}
	close(release)
	stage := <-result
	if e := <-errs; e != nil {
		t.Fatal(e)
	}
	if calls != 2 || g.businessAuthStages[stage.ID].users[1].username != "guest-1" {
		t.Fatal("caller changed pending set")
	}
}

// The last hash returns while the publication lock is held by the test. Every
// cancellation/version mutation must still win before the stage is installed.
func TestBusinessAuthUsersFinalPublicationBarrier(t *testing.T) {
	for _, change := range []string{"cancel", "logout", "config", "identity", "policy"} {
		t.Run(change, func(t *testing.T) {
			g, p := credentialGateway(t)
			v := userVerifier(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			held := make(chan struct{})
			result := make(chan error, 1)
			calls := 0
			go func() {
				_, e := g.stageBusinessAuthUsers(ctx, p, "site", userInputs(2), func(*identity.Passwords, string) (identity.Verifier, error) {
					calls++
					if calls == 2 {
						g.mu.Lock()
						close(held)
					}
					return v, nil
				})
				result <- e
			}()
			<-held
			switch change {
			case "cancel":
				cancel()
			case "logout":
				p.authority.retired = true
			case "config":
				g.state.Version++
			case "policy":
				g.accountPolicy = nil
			case "identity":
				book, e := g.state.Identity.RecordSessionSelection(p.Actor, p.Actor, g.state.Identity.Version())
				if e != nil {
					g.mu.Unlock()
					t.Fatal(e)
				}
				g.state.Identity = &book
			}
			g.mu.Unlock()
			if e := <-result; e == nil {
				t.Fatal("publication lost liveness race")
			}
			if calls != 2 {
				t.Fatal("unexpected hash count", calls)
			}
			assertNoUserStage(t, g)
		})
	}
}

func TestBusinessAuthUsersDeadlineBeforeWork(t *testing.T) {
	g, p := credentialGateway(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, e := g.StageBusinessAuthUsers(ctx, p, "site", userInputs(1))
	if e == nil || e.Error() != "business_auth_cancelled" {
		t.Fatal(e)
	}
	assertNoUserStage(t, g)
}

// Close racing with a selected proof must not return success or retain the map.
func TestBusinessAuthUsersVerificationCloseBarrier(t *testing.T) {
	v := userVerifier(t)
	b := newBusinessAuthUsersRuntime(Spec{Name: "site"}, []businessAuthCredential{{username: "alpha", verifier: v}}, nil)
	t.Cleanup(b.close)
	entered, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		ok, e := b.verifyWith(httptest.NewRequest("GET", "/", nil), "alpha", usersSecret, func(password string, v identity.Verifier) (bool, error) {
			close(entered)
			<-release
			return (*identity.Passwords)(nil).Verify(password, v)
		})
		if ok {
			result <- errors.New("closed proof succeeded")
		} else {
			result <- e
		}
	}()
	<-entered
	b.close()
	close(release)
	if e := <-result; e == nil || e.Error() != "business_auth_locked" {
		t.Fatal("closed proof did not fail locked", e)
	}
}

// Public Basic denials and retry/rate fences cannot distinguish membership.
func TestBusinessAuthUsersUnknownPublicDenial(t *testing.T) {
	v := userVerifier(t)
	s := Spec{Name: "site", Kind: "http", HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
	b := newBusinessAuthUsersRuntime(s, []businessAuthCredential{{username: "alpha", verifier: v}}, nil)
	t.Cleanup(b.close)
	var headers http.Header
	var body string
	for i, tc := range []struct{ user, password string }{{"alpha", "wrong synthetic password"}, {"unknown", usersSecret}, {"unknown", "wrong synthetic password"}} {
		r := httptest.NewRequest("GET", "/", nil)
		r.TLS = &tls.ConnectionState{}
		r.SetBasicAuth(tc.user, tc.password)
		w := httptest.NewRecorder()
		_, release, ok := b.gate(w, r, s)
		release()
		if ok || w.Code != 401 {
			t.Fatal("credential denial changed status", w.Code)
		}
		if i == 0 {
			headers = w.Header().Clone()
			body = w.Body.String()
		} else if !reflect.DeepEqual(headers, w.Header()) || body != w.Body.String() {
			t.Fatal("membership changed public denial")
		}
	}
}

// Count equality alone cannot replace the exact stage after a durable write.
func TestBusinessAuthUsersStagePointerBindingAfterSaves(t *testing.T) {
	for at := 1; at <= 3; at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p := credentialGateway(t)
			s := userSpec(t)
			plan := userPlan(t, g, p, s, userInputs(2))
			g.writer = &authExpiryWriter{base: g.writer, expireAt: at, expire: func() {
				old := g.businessAuthStages[plan.businessAuthStage]
				substitute := *old
				g.businessAuthStages[plan.businessAuthStage] = &substitute
			}}
			job, e := g.Execute(p, plan.ID, "substitute-stage")
			if e == nil && job.Status == "succeeded" {
				t.Fatal("substituted stage activated")
			}
			if len(g.businessAuthRuntimes) != 0 {
				t.Fatal("substituted stage published")
			}
		})
	}
}
