package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	native := smb.New()
	defer native.Close()
	native.AddUser("alice", "synthetic-a")
	native.AddUser("bob", "synthetic-b")
	if err = s.ConfigureNativeSMBStatus(func() core.NativeSMBStatus { return core.NativeSMBStatus{Enabled: true, Listening: true} }); err != nil {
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
