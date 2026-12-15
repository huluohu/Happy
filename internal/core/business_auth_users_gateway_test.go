package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/identity"
)

type usersOutstanding struct {
	client         *http.Client
	action, link   string
	form           url.Values
	continued      url.Values
	continueAction string
}

func usersTLSOutstanding(t *testing.T, v *visitorReturnGatewayFixture, clients []*http.Client) []usersOutstanding {
	t.Helper()
	out := make([]usersOutstanding, 2)
	for i, user := range usersTLSPair() {
		c := returnTrustedClient(t, v.cert, v.s.Listen)
		action, form, link := usersTLSForm(t, v, c, "/site/deep/report.txt?"+returnTLSQuery)
		form.Set("username", user.Username)
		form.Set("password", user.Password)
		res, body := visitorTLSCall(t, clients[i], v.s.HTTPHost, "GET", link, nil, nil)
		visitorTLSStatus(t, res, body, 200, "session")
		ca, cont := returnNativeForm(t, body, "session", "continue-form")
		out[i] = usersOutstanding{c, action, link, form, cont, ca}
	}
	return out
}
func usersTLSSessions(t *testing.T, v *visitorReturnGatewayFixture) []*http.Client {
	t.Helper()
	out := []*http.Client{returnTrustedClient(t, v.cert, v.s.Listen), returnTrustedClient(t, v.cert, v.s.Listen)}
	for i, user := range usersTLSPair() {
		usersTLSLogin(t, v, out[i], user, "")
	}
	return out
}
func usersTLSRejectProofs(t *testing.T, v *visitorReturnGatewayFixture, old []usersOutstanding, clients []*http.Client) {
	t.Helper()
	before := len(v.upstream.all())
	for i, proof := range old {
		for _, call := range []struct {
			client *http.Client
			action string
			form   url.Values
		}{{proof.client, proof.action, proof.form}, {clients[i], proof.continueAction, proof.continued}} {
			res, body := visitorTLSCall(t, call.client, v.s.HTTPHost, "POST", call.action, call.form, nil)
			visitorTLSStatus(t, res, body, 403, "forbidden")
			if len(res.Cookies()) != 0 || res.Header.Get("Location") != "" {
				t.Fatal("old proof minted or continued authority")
			}
		}
		res, body := visitorTLSCall(t, proof.client, v.s.HTTPHost, "GET", proof.link, nil, nil)
		visitorTLSStatus(t, res, body, 410, "return-unavailable")
	}
	if len(v.upstream.all()) != before {
		t.Fatal("old proof contacted target")
	}
}

// A real upstream holds both response bodies open. Read completion, upstream
// cancellation and actual product transfer leases are independent barriers.
func usersTLSActiveTransfers(t *testing.T, v *visitorReturnGatewayFixture, clients []*http.Client) func() {
	t.Helper()
	ended, _ := usersTLSActiveTransferLeases(t, v, clients)
	return ended
}

func usersTLSActiveTransferLeases(t *testing.T, v *visitorReturnGatewayFixture, clients []*http.Client) (func(), []*httpTransferLease) {
	t.Helper()
	entered, cancelled := make(chan struct{}, 2), make(chan struct{}, 2)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Length", "1048576")
			w.Write([]byte(strings.Repeat("s", 65536)))
			w.(http.Flusher).Flush()
			entered <- struct{}{}
			<-r.Context().Done()
			cancelled <- struct{}{}
			return
		}
		v.upstream.add(r, 7)
		io.WriteString(w, returnTLSAsset)
	}))
	t.Cleanup(up.Close)
	t.Cleanup(func() { v.g.Close() })
	stopped := copySpec(v.s)
	stopped.Enabled = false
	v.s = v.commit(t, stopped)
	v.s.Target = strings.TrimPrefix(up.URL, "http://")
	v.s = v.commit(t, v.s)
	v.s.Enabled = true
	usersTLSApprove(t, v, usersTLSPair())
	// The stop/setup revoked previous sessions; authenticate both new jars through
	// the real native forms after the final setup approval.
	for i, user := range usersTLSPair() {
		usersTLSLogin(t, v, clients[i], user, "")
	}
	readDone := make(chan error, 2)
	for _, c := range clients {
		c.Timeout = 20 * time.Second
		res, e := c.Get("https://" + v.s.HTTPHost + "/site/stream")
		if e != nil {
			t.Fatal(e)
		}
		usersTLSTrust(t, res)
		if res.StatusCode != 200 {
			t.Fatal("stream not admitted", res.StatusCode)
		}
		go func() { _, e := io.Copy(io.Discard, res.Body); res.Body.Close(); readDone <- e }()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("both active streams not reached")
		}
	}
	v.g.mu.Lock()
	f := v.g.forwards[v.s.Name]
	v.g.mu.Unlock()
	f.mu.Lock()
	leases := make([]*httpTransferLease, 0, 2)
	for lease := range f.httpTransfers {
		leases = append(leases, lease)
	}
	f.mu.Unlock()
	if len(leases) != 2 {
		t.Fatal("two real product transfer leases required", len(leases))
	}
	return func() {
		t.Helper()
		for _, lease := range leases {
			transferAssertRevoked(t, lease)
		}
		for i := 0; i < 2; i++ {
			select {
			case e := <-readDone:
				if e == nil {
					t.Fatal("truncated revoked stream reported success")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("old transfer read did not stop")
			}
			select {
			case <-cancelled:
			case <-time.After(2 * time.Second):
				t.Fatal("old upstream request was not cancelled")
			}
		}
	}, leases
}

// Removing one runtime-close call or keeping one old session/challenge/return
// map entry breaks the two-user replacement and live-transfer barriers here.
func TestBusinessAuthUsersReplacementRevokesAll(t *testing.T) {
	v := usersTLSFixture(t, "single", "session")
	clients := usersTLSSessions(t, v)
	stopped := usersTLSActiveTransfers(t, v, clients)
	oldProofs := usersTLSOutstanding(t, v, clients)
	oldRuntime := v.g.businessAuthRuntimes[v.s.Name]
	beforeSpec := copySpec(v.s)
	next := []BusinessAuthUserInput{{"replacement-first", usersSecret}, {"replacement-second", secondUsersSecret}}
	plan, job := usersTLSApprove(t, v, next)
	if !reflect.DeepEqual(beforeSpec, plan.After) || plan.BusinessAuthUserCount != 2 {
		t.Fatal("replacement changed public spec")
	}
	stopped()
	if oldRuntime.valid() {
		t.Fatal("old runtime remains live")
	}
	oldRuntime.mu.Lock()
	retained := len(oldRuntime.sessions) + len(oldRuntime.challenges) + len(oldRuntime.returns) + len(oldRuntime.users)
	oldRuntime.mu.Unlock()
	if retained != 0 {
		t.Fatal("closed authority retained private grants")
	}
	usersTLSRejectProofs(t, v, oldProofs, clients)
	for _, c := range clients {
		res, body := visitorTLSCall(t, c, v.s.HTTPHost, "GET", "/site/deep/report.txt", nil, nil)
		visitorTLSStatus(t, res, body, 401, "required")
	}
	for _, old := range usersTLSPair() {
		c := returnTrustedClient(t, v.cert, v.s.Listen)
		action, form, _ := usersTLSForm(t, v, c, "")
		form.Set("username", old.Username)
		form.Set("password", old.Password)
		res, body := visitorTLSCall(t, c, v.s.HTTPHost, "POST", action, form, nil)
		visitorTLSStatus(t, res, body, 401, "credentials")
		// Refresh the source limiter by an actual newly approved credential.
		usersTLSLogin(t, v, returnTrustedClient(t, v.cert, v.s.Listen), next[0], "")
	}
	for _, user := range next {
		c := returnTrustedClient(t, v.cert, v.s.Listen)
		usersTLSLogin(t, v, c, user, "")
		res, body := visitorTLSCall(t, c, v.s.HTTPHost, "GET", "/site/deep/report.txt?"+returnTLSQuery, nil, nil)
		if res.StatusCode != 200 || body != returnTLSAsset {
			t.Fatal("new complete set failed")
		}
	}
	recovered, e := v.g.Execute(v.p, plan.ID, job.Key)
	if e != nil || recovered.ID != job.ID || v.g.businessAuthRuntimes[v.s.Name] == oldRuntime {
		t.Fatal("original result replayed authority", e)
	}
	usersTLSPrivate(t, v, append(usersTLSPair(), next...))
	t.Log("unchanged-Spec replacement: two streams cancelled, two sessions rejected, two login/continue proofs and intents rejected, removed names denied, full replacement set accepted")
}
func usersTLSPrivate(t *testing.T, v *visitorReturnGatewayFixture, users []BusinessAuthUserInput) {
	t.Helper()
	state, e := v.g.PublicState(v.p)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(state)
	if e != nil {
		t.Fatal(e)
	}
	disk, e := os.ReadFile(v.g.path)
	if e != nil {
		t.Fatal(e)
	}
	for _, data := range [][]byte{raw, disk} {
		for _, user := range users {
			if strings.Contains(string(data), user.Username) || strings.Contains(string(data), user.Password) {
				t.Fatal("business credential persisted or disclosed")
			}
		}
		if strings.Contains(string(data), "businessAuthUserCount") {
			t.Fatal("approval count became current inventory")
		}
	}
	if state.Schema != 17 {
		t.Fatal("Schema17 not preserved", state.Schema)
	}
}
func usersTLSReopen(t *testing.T, v *visitorReturnGatewayFixture) {
	t.Helper()
	path := v.g.path
	v.g.Close()
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticAccountPolicy))
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "users-restart")
	if e != nil {
		t.Fatal(e)
	}
	v.g, v.p = g, p
	state, e := g.Snapshot(p)
	if e != nil || state.Schema != 17 {
		t.Fatal("strict Schema17 reopen", e)
	}
	if len(g.businessAuthRuntimes) != 0 || len(g.businessAuthStages) != 0 {
		t.Fatal("restart restored private credentials")
	}
	found := false
	for _, s := range state.Services {
		if s.Name == v.s.Name {
			found = true
			if !reflect.DeepEqual(s.HTTPAuth, v.s.HTTPAuth) {
				t.Fatal("restart changed public policy")
			}
			v.s = s
		}
	}
	if !found {
		t.Fatal("restart lost rule")
	}
	tlsView, e := g.ReadFrontendTLS(p)
	if e != nil || len(tlsView.Items) == 0 {
		t.Fatal("restart TLS policy missing", e)
	}
	for _, item := range tlsView.Items {
		if item.Status != "locked" {
			t.Fatal("restart restored TLS material")
		}
	}
	transferAssertListenerClosed(t, g, v.s.Listen)
}

// The fault writer fails before/after each real durable Save. The clock seam
// advances only the staging/approval deadline, never inserts fake grants.
func TestBusinessAuthUsersUnknownAndRestartLocks(t *testing.T) {
	for at := 1; at <= 3; at++ {
		for _, mode := range []string{"before", "after", "expiry"} {
			t.Run(fmt.Sprintf("%s-save-%d", mode, at), func(t *testing.T) {
				v := usersTLSFixture(t, "single", "session")
				independent := v.independent(t)
				independent()
				clients := usersTLSSessions(t, v)
				ended := usersTLSActiveTransfers(t, v, clients)
				proofs := usersTLSOutstanding(t, v, clients)
				old := v.g.businessAuthRuntimes[v.s.Name]
				next := []BusinessAuthUserInput{{"next-first", usersSecret}, {"next-second", secondUsersSecret}}
				plan := userPlan(t, v.g, v.p, v.s, next)
				if mode == "expiry" {
					now := v.g.now()
					v.g.writer = &authExpiryWriter{base: v.g.writer, expireAt: at, expire: func() { v.g.now = func() time.Time { return now.Add(3 * time.Minute) } }}
				} else {
					v.g.writer = &failingWriter{path: v.g.path, at: at, after: mode == "after"}
				}
				job, e := v.g.Execute(v.p, plan.ID, "uncertain-set")
				if e == nil && job.Status == "succeeded" {
					t.Fatal("uncertain/expired replacement succeeded")
				}
				// Wire probe precedes internal assertions: the old cookies cannot keep
				// reading a target after Execute has reported this failure.
				for _, c := range clients {
					res, e := c.Get("https://" + v.s.HTTPHost + "/site/deep/report.txt")
					if e == nil {
						io.Copy(io.Discard, res.Body)
						res.Body.Close()
						if res.StatusCode == 200 {
							t.Fatal("old session survived expiry or persistence failure")
						}
					}
				}
				if old.valid() {
					t.Fatal("old credential authority survived expiry during durable replacement")
				}
				transferAssertListenerClosed(t, v.g, v.s.Listen)
				ended()
				old.mu.Lock()
				retained := len(old.sessions) + len(old.users) + len(old.challenges) + len(old.returns)
				old.mu.Unlock()
				if retained != 0 {
					t.Fatal("failed replacement retained authority")
				}
				if _, e = v.g.Execute(v.p, plan.ID, "uncertain-set"); e == nil && mode != "expiry" {
					t.Fatal("writeblocked management retry accepted")
				}
				independent()
				// The durable key index, not Job.Key (json:"-"), owns receipt lookup.
				index := v.p.Actor + ":uncertain-set"
				originalID := v.g.state.Keys[index]
				if originalID == "" {
					t.Fatal("original intent identity missing")
				}
				persisted, e := load(v.g.path)
				if e != nil {
					t.Fatal(e)
				}
				missing := mode == "before" && at == 1
				var durable Job
				for _, candidate := range persisted.Jobs {
					if candidate.PlanID == plan.ID {
						if durable.ID != "" {
							t.Fatal("duplicate original durable job")
						}
						durable = candidate
					}
				}
				if missing {
					if durable.ID != "" || persisted.Keys[index] != "" {
						t.Fatal("before first Save unexpectedly persisted intent")
					}
				} else {
					if durable.ID != originalID || durable.PlanID != plan.ID || durable.Actor != v.p.Actor || persisted.Keys[index] != originalID {
						t.Fatal("lost original durable job or actor/key mapping")
					}
					wantStatus, wantCode := "running", ""
					if mode == "expiry" {
						wantStatus, wantCode = "failed", "approval_expired"
					} else if mode == "after" && at == 3 {
						wantStatus = "succeeded"
					}
					if durable.Status != wantStatus || durable.Code != wantCode {
						t.Fatalf("durable outcome = %s/%s, want %s/%s", durable.Status, durable.Code, wantStatus, wantCode)
					}
				}
				usersTLSReopen(t, v)
				before, e := os.ReadFile(v.g.path)
				if e != nil {
					t.Fatal(e)
				}
				recovered, recoveryError := v.g.Execute(v.p, plan.ID, "uncertain-set")
				after, e := os.ReadFile(v.g.path)
				if e != nil {
					t.Fatal(e)
				}
				if !reflect.DeepEqual(before, after) || len(v.g.businessAuthRuntimes) != 0 {
					t.Fatal("original result checking replayed a write or runtime")
				}
				if missing {
					if recoveryError == nil || recoveryError.Error() != "plan_missing" || recovered.ID != "" || v.g.state.Keys[index] != "" {
						t.Fatal("before first Save must have no recoverable receipt", recoveryError)
					}
				} else {
					if recoveryError != nil {
						t.Fatal("durable original receipt is required", recoveryError)
					}
					expected := durable
					if expected.Status == "running" {
						expected.Status, expected.Code = "unknown", "interrupted"
					}
					if !reflect.DeepEqual(recovered, expected) || recovered.ID != originalID || recovered.PlanID != plan.ID || v.g.state.Keys[index] != originalID {
						t.Fatalf("original receipt identity/outcome changed: got %s/%s, want %s/%s", recovered.Status, recovered.Code, expected.Status, expected.Code)
					}
					var unchanged diskState
					if e := json.Unmarshal(after, &unchanged); e != nil || unchanged.Keys[index] != originalID {
						t.Fatal("persisted actor/key mapping changed during recovery", e)
					}
				}
				// Explicitly reapprove material and the complete replacement after restart.
				v.s = v.installTLS(t, v.s)
				usersTLSApprove(t, v, next)
				usersTLSRejectProofs(t, v, proofs, clients)
				for _, user := range next {
					c := returnTrustedClient(t, v.cert, v.s.Listen)
					usersTLSLogin(t, v, c, user, "")
					res, body := visitorTLSCall(t, c, v.s.HTTPHost, "GET", "/site/deep/report.txt", nil, nil)
					if res.StatusCode != 200 || body != returnTLSAsset {
						t.Fatal("fresh full approval failed")
					}
				}
				usersTLSPrivate(t, v, append(usersTLSPair(), next...))
				t.Logf("%s Save%d: both active transfers and old authority fenced; strict Schema17 reopen locked; original result read-only; fresh material/full-set approval unlocks", mode, at)
			})
		}
	}
	t.Run("clean-restart", func(t *testing.T) {
		v := usersTLSFixture(t, "static", "session")
		clients := usersTLSSessions(t, v)
		proofs := usersTLSOutstanding(t, v, clients)
		usersTLSReopen(t, v)
		v.s = v.installTLS(t, v.s)
		usersTLSApprove(t, v, usersTLSPair())
		usersTLSRejectProofs(t, v, proofs, clients)
		for i, c := range clients {
			res, body := visitorTLSCall(t, c, v.s.HTTPHost, "GET", "/site/deep/report.txt", nil, nil)
			visitorTLSStatus(t, res, body, 401, "required")
			usersTLSLogin(t, v, c, usersTLSPair()[i], "")
			res, body = visitorTLSCall(t, c, v.s.HTTPHost, "GET", "/site/deep/report.txt", nil, nil)
			if res.StatusCode != 200 || body != returnTLSAsset {
				t.Fatal("fresh full approval failed")
			}
		}
		usersTLSPrivate(t, v, usersTLSPair())
	})
}

// Ordinary rejection before any durable write preserves the committed runtime,
// both sessions and active streams, rather than broadening the failure fence.
func TestBusinessAuthUsersReplacementPrewriteExpiryPreservesAuthority(t *testing.T) {
	v := usersTLSFixture(t, "single", "session")
	independent := v.independent(t)
	clients := usersTLSSessions(t, v)
	ended, leases := usersTLSActiveTransferLeases(t, v, clients)
	old := v.g.businessAuthRuntimes[v.s.Name]
	plan := userPlan(t, v.g, v.p, v.s, []BusinessAuthUserInput{{"next-first", usersSecret}, {"next-second", secondUsersSecret}})
	before, e := os.ReadFile(v.g.path)
	if e != nil {
		t.Fatal(e)
	}
	// Background scheduler/credential janitors read the injected clock under mu.
	// Keep this existing expiry scenario's clock replacement in that contract.
	v.g.mu.Lock()
	now := v.g.now()
	v.g.now = func() time.Time { return now.Add(3 * time.Minute) }
	v.g.mu.Unlock()
	if _, e = v.g.Execute(v.p, plan.ID, "prewrite-expired"); e == nil || e.Error() != "approval_expired" {
		t.Fatal("pre-write expiry", e)
	}
	after, e := os.ReadFile(v.g.path)
	if e != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("pre-write rejection wrote state", e)
	}
	if !old.valid() {
		t.Fatal("pre-write rejection revoked old runtime")
	}
	for _, c := range clients {
		res, body := visitorTLSCall(t, c, v.s.HTTPHost, "GET", "/site/deep/report.txt", nil, nil)
		if res.StatusCode != 200 || body != returnTLSAsset {
			t.Fatal("pre-write rejection revoked old sessions")
		}
	}
	v.g.mu.Lock()
	f := v.g.forwards[v.s.Name]
	v.g.mu.Unlock()
	f.mu.Lock()
	// The verification GETs above can still be retiring their own leases.
	// Check the two original blocked streams rather than counting all requests.
	live := true
	for _, lease := range leases {
		if _, present := f.httpTransfers[lease]; !present {
			live = false
		}
	}
	f.mu.Unlock()
	if !live {
		t.Fatal("pre-write rejection lost an original active transfer")
	}
	for _, lease := range leases {
		lease.connection.mu.Lock()
		active := lease.requestActive && !lease.ending && lease.parent.Err() == nil &&
			lease.reason == "" && !lease.connection.closed && lease.connection.current == lease
		lease.connection.mu.Unlock()
		if !active {
			t.Fatal("pre-write rejection cancelled an original active transfer")
		}
	}
	independent()
	v.g.Close()
	ended()
}
