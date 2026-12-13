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
