package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-filesystems/smb"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestSMBRetirementOwnerReviewAndLocalReceipt(t *testing.T) {
	base := enrolledFixture(t, identity.Account{Username: "another-owner", DisplayName: "Other", Role: "owner"}, identity.Account{Username: "limited-owner", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: []string{"demo"}})
	ts := httptest.NewUnstartedServer(nil)
	s, err := NewWithOrigin(base.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	native := smb.NewDedicatedLocalServer()
	defer native.Close()
	native.AddUser("alice", "synthetic-a")
	native.AddUser("bob", "synthetic-b")
	if err = s.ConfigureNativeSMBStatus(func() core.NativeSMBStatus {
		return core.NativeSMBStatus{Enabled: true, Listening: true, DedicatedAccountTransports: true}
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureNativeSMBRetirement(native.RetireLocalAccount, native.LocalAccountRetirementStatus); err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = s
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f := &acmeHTTPFixture{fileServerFixture: &fileServerFixture{s: s, ts: ts}}
	f.login(t, "fixture-owner")
	const preview = `{"account":"alice"}`
	for _, body := range []string{preview, `{"account":"nonexistent"}`} {
		res := f.command(t, smbRetireReceipt, body, nil)
		if res.status != 409 || strings.Contains(string(res.body), "alice") {
			t.Fatal("undispatched account exposed", res.status)
		}
	}
	for _, edit := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("X-Happy-Owner") },
		func(r *http.Request) { r.Header.Del("X-Happy-Session") },
		func(r *http.Request) { r.Header.Del("Origin") },
	} {
		if res := f.command(t, smbRetirePreview, preview, edit); res.status != 403 {
			t.Fatal(res.status)
		}
	}
	var review struct {
		Review string `json:"review"`
	}
	previewReply := f.command(t, smbRetirePreview, preview, nil)
	if previewReply.status != 200 || json.Unmarshal(previewReply.body, &review) != nil || review.Review == "" || strings.Contains(string(previewReply.body), "alice") {
		t.Fatal("review unavailable")
	}
	input := func(name string, confirm bool) string {
		return fmt.Sprintf(`{"account":%q,"review":%q,"confirmUntilRestart":%t}`, name, review.Review, confirm)
	}
	for _, body := range []string{input("bob", true), input("alice", false), strings.Replace(input("alice", true), "{", `{"account":"alice",`, 1)} {
		if res := f.command(t, smbRetireExecute, body, nil); res.status != 400 {
			t.Fatal(res.status)
		}
	}
	for _, expected := range []struct {
		status int
		state  string
	}{{202, "pending"}, {200, "settled"}} {
		var res fileHTTPReply
		if expected.status == 202 {
			res = f.command(t, smbRetireExecute, input("alice", true), nil)
		} else {
			res = f.command(t, smbRetireReceipt, preview, nil)
		}
		if res.status != expected.status || string(res.body) != `{"state":"`+expected.state+`","untilRestart":true}` {
			t.Fatal(res.status, string(res.body))
		}
	}
	if state, err := native.RetireLocalAccount("bob"); err != nil || state != smb.LocalAccountRetirementPending {
		t.Fatal("sibling was fenced", state, err)
	}
	f.login(t, "fixture-owner")
	if res := f.command(t, smbRetireExecute, input("alice", true), nil); res.status != 400 {
		t.Fatal("stale review", res.status)
	}
	if res := f.command(t, smbRetireReceipt, preview, nil); res.status != 200 {
		t.Fatal("same owner lost receipt after login", res.status)
	}
	f.login(t, "another-owner")
	if res := f.command(t, smbRetireReceipt, preview, nil); res.status != 409 {
		t.Fatal("receipt leaked to another owner", res.status)
	}
	f.login(t, "limited-owner")
	if res := f.command(t, smbRetireReceipt, preview, nil); res.status != 403 {
		t.Fatal("scoped receipt", res.status)
	}
	if res := f.command(t, smbRetirePreview, preview, nil); res.status != 403 {
		t.Fatal("scoped owner", res.status)
	}
}

func TestSMBDataFreezeOwnerAndOperationBinding(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("configured-%t", enabled), func(t *testing.T) {
			base := enrolledFixture(t, identity.Account{Username: "second-owner", DisplayName: "Second", Role: "owner"}, identity.Account{Username: "limited-owner", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: []string{"demo"}})
			ts := httptest.NewUnstartedServer(nil)
			s, err := NewWithOrigin(base.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil)
			if err != nil {
				t.Fatal(err)
			}
			native := smb.NewDedicatedLocalServer()
			defer native.Close()
			native.AddUser("alice", "synthetic-a")
			native.AddUser("bob", "synthetic-b")
			if err = s.ConfigureNativeSMBStatus(func() core.NativeSMBStatus {
				return core.NativeSMBStatus{Enabled: true, Listening: true, DedicatedAccountTransports: true}
			}); err != nil {
				t.Fatal(err)
			}
			if err = s.ConfigureNativeSMBRetirement(native.RetireLocalAccount, native.LocalAccountRetirementStatus); err != nil {
				t.Fatal(err)
			}
			if enabled {
				if err = s.ConfigureNativeSMBDataFreeze(native.FreezeLocalAccountData, native.LocalAccountDataFreezeStatus); err != nil {
					t.Fatal(err)
				}
			}
			ts.Config.Handler = s
			ts.StartTLS()
			defer ts.Close()
			f := &acmeHTTPFixture{fileServerFixture: &fileServerFixture{s: s, ts: ts}}
			f.login(t, "fixture-owner")
			status := f.command(t, managedSMBStatusPath, "", func(r *http.Request) { r.Method = http.MethodGet })
			if status.status != 200 || strings.Contains(string(status.body), `"revokeDataAccess":true`) != enabled {
				t.Fatal("wrong advertised capabilities", status.status, string(status.body))
			}
			const body = `{"account":"alice"}`
			check := func(path, input string, code int) string {
				t.Helper()
				res := f.command(t, path, input, nil)
				if res.status != code || strings.Contains(string(res.body), "alice") {
					t.Fatal(path, code, res.status)
				}
				return string(res.body)
			}
			if !enabled {
				for _, path := range []string{smbDataPreview, smbDataExecute, smbDataReceipt} {
					check(path, body, 404)
				}
				return
			}
			preview := func(path string) string {
				var stamp struct {
					Review string `json:"review"`
				}
				if json.Unmarshal([]byte(check(path, body, 200)), &stamp) != nil || stamp.Review == "" {
					t.Fatal("review missing")
				}
				return stamp.Review
			}
			data := func(stamp string) string {
				return fmt.Sprintf(`{"account":"alice","review":%q,"confirmDataOnlyUntilRestart":true}`, stamp)
			}
			hard := func(stamp string) string {
				return fmt.Sprintf(`{"account":"alice","review":%q,"confirmUntilRestart":true}`, stamp)
			}
			check(smbDataReceipt, body, 409)
			token := preview(smbDataPreview)
			check(smbRetireExecute, hard(token), 400)
			check(smbDataExecute, data(preview(smbRetirePreview)), 400)
			check(smbDataExecute, hard(token), 400)
			check(smbDataExecute, strings.Replace(data(token), "alice", "bob", 1), 400)
			check(smbDataExecute, strings.Replace(data(token), "true", "false", 1), 400)
			f.login(t, "fixture-owner")
			check(smbDataExecute, data(token), 400)
			if got := check(smbDataExecute, data(preview(smbDataPreview)), 202); got != `{"state":"pending","untilRestart":true,"operation":"revoke-data-access"}` {
				t.Fatal(got)
			}
			check(smbRetireReceipt, body, 409)
			f.login(t, "fixture-owner")
			if got := check(smbDataReceipt, body, 200); got != `{"state":"settled","untilRestart":true,"operation":"revoke-data-access"}` {
				t.Fatal(got)
			}
			if _, err := native.RetireLocalAccount("bob"); err != nil {
				t.Fatal("unrelated account", err)
			}
			f.login(t, "second-owner")
			check(smbDataReceipt, body, 409)
			f.login(t, "limited-owner")
			check(smbDataReceipt, body, 403)
			check(smbDataPreview, body, 403)
		})
	}
}

func TestSMBSharedTransportOnlyAllowsDataFreeze(t *testing.T) {
	base := enrolledFixture(t)
	ts := httptest.NewUnstartedServer(nil)
	s, err := NewWithOrigin(base.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	native := smb.New()
	defer native.Close()
	native.AddUser("alice", "synthetic-a")
	if err = s.ConfigureNativeSMBStatus(func() core.NativeSMBStatus { return core.NativeSMBStatus{Enabled: true, Listening: true} }); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureNativeSMBRetirement(native.RetireLocalAccount, native.LocalAccountRetirementStatus); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureNativeSMBDataFreeze(native.FreezeLocalAccountData, native.LocalAccountDataFreezeStatus); err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = s
	ts.StartTLS()
	defer ts.Close()
	f := &acmeHTTPFixture{fileServerFixture: &fileServerFixture{s: s, ts: ts}}
	f.login(t, "fixture-owner")
	status := f.command(t, managedSMBStatusPath, "", func(r *http.Request) { r.Method = http.MethodGet })
	if status.status != 200 || strings.Contains(string(status.body), "dedicatedAccountTransports") || !strings.Contains(string(status.body), `"revokeDataAccess":true`) {
		t.Fatal("wrong shared status", status.status)
	}
	const body = `{"account":"alice"}`
	for _, path := range []string{smbRetirePreview, smbRetireReceipt, smbRetireExecute} {
		if got := f.command(t, path, body, nil); got.status != 409 {
			t.Fatal("shared hard path not gated", path, got.status)
		}
	}
	var stamp struct {
		Review string `json:"review"`
	}
	res := f.command(t, smbDataPreview, body, nil)
	if res.status != 200 || json.Unmarshal(res.body, &stamp) != nil || stamp.Review == "" {
		t.Fatal("shared data review", res.status)
	}
	execute := fmt.Sprintf(`{"account":"alice","review":%q,"confirmDataOnlyUntilRestart":true}`, stamp.Review)
	if res := f.command(t, smbDataExecute, execute, nil); res.status != 202 {
		t.Fatal("shared data freeze", res.status)
	}
	if res := f.command(t, smbDataReceipt, body, nil); res.status != 200 {
		t.Fatal("shared data status", res.status)
	}
}

func TestSMBExplicitDedicatedDisconnectAfterPause(t *testing.T) {
	base := enrolledFixture(t, identity.Account{Username: "second-owner", DisplayName: "Second", Role: "owner"})
	ts := httptest.NewUnstartedServer(nil)
	s, err := NewWithOrigin(base.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	native := smb.NewDedicatedLocalServer()
	defer native.Close()
	native.AddUser("alice", "synthetic-a")
	native.AddUser("bob", "synthetic-b")
	dedicated := true
	if err = s.ConfigureNativeSMBStatus(func() core.NativeSMBStatus {
		return core.NativeSMBStatus{Enabled: true, Listening: true, DedicatedAccountTransports: dedicated}
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureNativeSMBRetirement(native.RetireLocalAccount, native.LocalAccountRetirementStatus); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureNativeSMBDataFreeze(native.FreezeLocalAccountData, native.LocalAccountDataFreezeStatus); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureNativeSMBAfterPause(native.RetireFrozenDedicatedAccount); err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = s
	ts.StartTLS()
	defer ts.Close()
	f := &acmeHTTPFixture{fileServerFixture: &fileServerFixture{s: s, ts: ts}}
	f.login(t, "fixture-owner")
	const a = `{"account":"alice"}`
	call := func(path, input string, code int) string {
		t.Helper()
		reply := f.command(t, path, input, nil)
		if reply.status != code || strings.Contains(string(reply.body), "alice") {
			t.Fatal(path, code, reply.status)
		}
		return string(reply.body)
	}
	review := func(path string) string {
		t.Helper()
		var stamp struct {
			Review string `json:"review"`
		}
		if json.Unmarshal([]byte(call(path, a, 200)), &stamp) != nil || stamp.Review == "" {
			t.Fatal("no review")
		}
		return stamp.Review
	}
	submit := func(token, flag string) string {
		return fmt.Sprintf(`{"account":"alice","review":%q,%q:true}`, token, flag)
	}
	const ordinary = "confirmUntilRestart"
	const upgrade = "confirmAfterPauseUntilRestart"
	old := review(smbRetirePreview)
	pause := review(smbDataPreview)
	call(smbDataExecute, submit(pause, "confirmDataOnlyUntilRestart"), 202)
	const blocked = `{"code":"smb_retirement_pause_review_required"}`
	if got := call(smbRetireExecute, submit(old, ordinary), 409); got != blocked {
		t.Fatal("missing explicit non-submission", got)
	}
	call(smbRetireReceipt, a, 409)
	call(smbRetireExecute, submit(pause, upgrade), 400)
	before := call(smbDataReceipt, a, 200)
	promoted := review(smbRetirePreview)
	if !strings.HasPrefix(promoted, "after-pause.") {
		t.Fatal("missing explicit transition")
	}
	call(smbRetireExecute, submit(promoted, ordinary), 400)
	call(smbRetireExecute, submit(old, upgrade), 400)
	call(smbRetireExecute, strings.Replace(submit(promoted, upgrade), "alice", "bob", 1), 400)
	dedicated = false
	call(smbRetireExecute, submit(promoted, upgrade), 409)
	dedicated = true
	f.login(t, "second-owner")
	call(smbRetireExecute, submit(promoted, upgrade), 400)
	if strings.HasPrefix(review(smbRetirePreview), "after-pause.") {
		t.Fatal("foreign pause disclosed")
	}
	if got := call(smbRetireExecute, submit(review(smbRetirePreview), ordinary), 409); got == blocked {
		t.Fatal("foreign pause disclosed on submit")
	}
	call(smbDataReceipt, a, 409)
	f.login(t, "fixture-owner")
	call(smbRetireExecute, submit(promoted, upgrade), 400)
	call(smbRetireReceipt, a, 409)
	promoted = review(smbRetirePreview)
	if got := call(smbRetireExecute, submit(promoted, upgrade), 202); got != `{"state":"pending","untilRestart":true}` {
		t.Fatal(got)
	}
	if got := call(smbRetireReceipt, a, 200); got != `{"state":"settled","untilRestart":true}` {
		t.Fatal(got)
	}
	s.smbControl.mu.Lock()
	originalOwner := s.smbControl.owner["alice"]
	s.smbControl.mu.Unlock()
	if _, err := s.smbControl.submit("alice", originalOwner, false, func() bool { return true }); originalOwner == "" || err != smb.ErrLocalRetirementUnavailable {
		t.Fatal("previous hard receipt must not authorize another review", err)
	}
	if call(smbDataReceipt, a, 200) != before {
		t.Fatal("original pause receipt lost")
	}
	if _, e := native.RetireLocalAccount("bob"); e != nil {
		t.Fatal(e)
	}
}

func TestSMBQueuedOwnerConfirmationRequiresLiveSession(t *testing.T) {
	for _, operation := range []struct {
		name, preview, execute, confirm string
	}{
		{"hard retirement", smbRetirePreview, smbRetireExecute, "confirmUntilRestart"},
		{"data pause", smbDataPreview, smbDataExecute, "confirmDataOnlyUntilRestart"},
	} {
		t.Run(operation.name, func(t *testing.T) {
			base := enrolledFixture(t)
			ts := httptest.NewUnstartedServer(nil)
			s, err := NewWithOrigin(base.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil)
			if err != nil {
				t.Fatal(err)
			}
			native := smb.NewDedicatedLocalServer()
			defer native.Close()
			native.AddUser("alice", "synthetic-owner-fixture-a")
			var arm atomic.Bool
			reached := make(chan struct{})
			if err = s.ConfigureNativeSMBStatus(func() core.NativeSMBStatus {
				if arm.CompareAndSwap(true, false) {
					close(reached)
				}
				return core.NativeSMBStatus{Enabled: true, Listening: true, DedicatedAccountTransports: true}
			}); err != nil {
				t.Fatal(err)
			}
			if err = s.ConfigureNativeSMBRetirement(native.RetireLocalAccount, native.LocalAccountRetirementStatus); err != nil {
				t.Fatal(err)
			}
			if err = s.ConfigureNativeSMBDataFreeze(native.FreezeLocalAccountData, native.LocalAccountDataFreezeStatus); err != nil {
				t.Fatal(err)
			}
			ts.Config.Handler = s
			ts.StartTLS()
			defer ts.Close()
			f := &acmeHTTPFixture{fileServerFixture: &fileServerFixture{s: s, ts: ts}}
			f.login(t, "fixture-owner")
			const selected = `{"account":"alice"}`
			review := func() string {
				t.Helper()
				r := f.command(t, operation.preview, selected, nil)
				var stamp struct{ Review string }
				if r.status != 200 || json.Unmarshal(r.body, &stamp) != nil || stamp.Review == "" {
					t.Fatal("could not review ordinary SMB owner action", r.status)
				}
				return fmt.Sprintf(`{"account":"alice","review":%q,"%s":true}`, stamp.Review, operation.confirm)
			}
			body := review()
			var state struct{ OwnerStamp string }
			if r := f.call(t, http.MethodGet, "/api/state", nil, ""); r.status != 200 || json.Unmarshal(r.body, &state) != nil || state.OwnerStamp == "" {
				t.Fatal("missing authority on owned HTTPS fixture")
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+operation.execute, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Origin", ts.URL)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Happy-Session", f.stamp)
			req.Header.Set("X-Happy-Owner", state.OwnerStamp)
			req.AddCookie(f.cookie)
			client := &http.Client{Transport: ts.Client().Transport, Timeout: 5 * time.Second}
			type response struct {
				code int
				err  error
			}
			done := make(chan response, 1)
			s.smbControl.mu.Lock()
			locked := true
			defer func() {
				if locked {
					s.smbControl.mu.Unlock()
				}
			}()
			arm.Store(true)
			go func() {
				r, err := client.Do(req)
				if err != nil {
					done <- response{err: err}
					return
				}
				defer r.Body.Close()
				done <- response{code: r.StatusCode}
			}()
			select {
			case <-reached:
			case <-time.After(3 * time.Second):
				t.Fatal("confirmation did not reach the queue")
			}
			if r := f.json(t, "/api/logout", struct{}{}); r.status != 200 {
				t.Fatal("owner logout failed", r.status)
			}
			s.smbControl.mu.Unlock()
			locked = false
			select {
			case r := <-done:
				if r.err != nil || r.code != 409 {
					t.Fatalf("logout did not retire the queued review: %d %v", r.code, r.err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("queued confirmation stayed blocked")
			}
			if _, err := native.LocalAccountRetirementStatus("alice"); err == nil {
				t.Fatal("an expired owner action hard-retired the account")
			}
			if _, err := native.LocalAccountDataFreezeStatus("alice"); err == nil {
				t.Fatal("an expired owner action paused the account")
			}
			f.login(t, "fixture-owner")
			if r := f.command(t, operation.execute, review(), nil); r.status != 202 {
				t.Fatal("fresh explicit approval did not submit", r.status)
			}
		})
	}
}
