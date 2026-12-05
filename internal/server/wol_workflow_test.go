package server

import (
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/wolwire"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type wolHTTPFixture struct {
	interfaces, prepares, writes atomic.Int32
	entered, release             chan struct{}
	target                       wolwire.Target
	packet                       [102]byte
}

func (f *wolHTTPFixture) Interfaces() (wolwire.InterfaceInventory, error) {
	f.interfaces.Add(1)
	return wolwire.InterfaceInventory{InterfaceCount: 1, AddressCount: 1, Addresses: []wolwire.InterfaceAddress{{Index: 7, Name: "fixture0", SourceIPv4: "192.168.44.2", SubnetCIDR: "192.168.44.0/24", Up: true, Broadcast: true}}, LocalIPv4: []string{"192.168.44.2"}}, nil
}
func (f *wolHTTPFixture) Prepare(_ context.Context, target wolwire.Target, packet [102]byte) (wolwire.PreparedSender, error) {
	f.prepares.Add(1)
	f.target = target
	f.packet = packet
	close(f.entered)
	<-f.release
	return f, nil
}
func (f *wolHTTPFixture) WriteOnce(time.Time) wolwire.SendResult {
	f.writes.Add(1)
	return wolwire.SendResult{Disposition: wolwire.Accepted102}
}
func (*wolHTTPFixture) Close() error { return nil }
func wolHTTPServer(t *testing.T) (*Server, *wolHTTPFixture) {
	t.Helper()
	f := &wolHTTPFixture{entered: make(chan struct{}), release: make(chan struct{})}
	path := filepath.Join(t.TempDir(), "state.json")
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic enrolled server fixture")
	if e != nil {
		t.Fatal(e)
	}
	book, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Fixture", Role: "owner"}, v)
	if e != nil {
		t.Fatal(e)
	}
	for _, account := range []identity.Account{{Username: "scoped-owner", DisplayName: "Scoped owner", Role: "owner", Scoped: true, ServiceNames: []string{"sleeping-device"}}, {Username: "scoped-viewer", DisplayName: "Scoped viewer", Role: "viewer", Scoped: true, ServiceNames: []string{"sleeping-device"}}} {
		book, e = book.Apply(book.Accounts()[0].ID, book.Version(), identity.Change{Operation: "create", Account: account, Verifier: v})
		if e != nil {
			t.Fatal(e)
		}
	}
	identityRaw, e := book.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(map[string]any{"schema": 3, "version": 0, "appliedVersion": 0, "writeBlocked": false, "services": []any{}, "snapshots": []any{}, "jobs": []any{}, "audit": []any{}, "runtime": map[string]string{}, "idempotencyKeys": map[string]string{}, "identity": json.RawMessage(identityRaw)})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	g, e := core.OpenWithWOLAdapter(path, core.OpenOptions{}, f)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	var once sync.Once
	t.Cleanup(func() {
		once.Do(func() {
			select {
			case <-f.release:
			default:
				close(f.release)
			}
		})
	})
	return New(g, "secret-local-token", "127.0.0.1:16666", nil), f
}

const wolHTTPConfig = `{"kind":"wol","name":"sleeping-device","enabled":true,"wol":{"mac":"02:11:22:33:44:55","interfaceName":"fixture0","sourceIPv4":"192.168.44.2","subnetCIDR":"192.168.44.0/24","mode":"unicast","destinationIPv4":"192.168.44.3","port":9}}`

func wolHTTPSave(t *testing.T, s *Server, cookie *http.Cookie) {
	t.Helper()
	w := request(s, "POST", "/api/preview", wolHTTPConfig, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan core.Plan
	if e := json.Unmarshal(w.Body.Bytes(), &plan); e != nil {
		t.Fatal(e)
	}
	w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"config-save","confirm":true}`, plan.ID), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}
func TestWOLHTTPActualDurableWorkflowAndDiscovery(t *testing.T) {
	s, f := wolHTTPServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	wolHTTPSave(t, s, cookie)
	if f.interfaces.Load() != 0 || f.prepares.Load() != 0 {
		t.Fatal("configuration touched transport")
	}
	for _, name := range []string{"scoped-owner", "scoped-viewer"} {
		c := namedProfileLogin(t, s, name)
		if w := request(s, "GET", "/api/wol/interfaces", "", c); w.Code != 403 {
			t.Fatal("non-owner inventory", w.Code, w.Body.String())
		}
		if name == "scoped-owner" {
			w := request(s, "POST", "/api/preview", `{"kind":"stun","name":"sleeping-device","enabled":false,"stun":{"server":"127.0.0.1:3478","timeoutMs":500,"attempts":1}}`, c)
			if w.Code != 403 || strings.TrimSpace(w.Body.String()) != `{"code":"wol_owner_required"}` || f.interfaces.Load() != 0 || f.prepares.Load() != 0 {
				t.Fatal("genuine scoped owner changed old WOL", w.Code, w.Body.String())
			}
		}
	}
	w := request(s, "GET", "/api/wol/interfaces", "", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"index":7`) {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/wol/send-preview", `{"name":"sleeping-device"}`, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan core.Plan
	if e := json.Unmarshal(w.Body.Bytes(), &plan); e != nil {
		t.Fatal(e)
	}
	if plan.WOL == nil || plan.IdentityVersion == 0 {
		t.Fatal("missing enrolled review metadata")
	}
	body := fmt.Sprintf(`{"planId":%q,"key":"approved-once","confirm":true}`, plan.ID)
	w = request(s, "POST", "/api/wol/send-execute", strings.Replace(body, `"confirm":true`, `"confirm":true,"port":7`, 1), cookie)
	if w.Code != 400 || f.prepares.Load() != 0 {
		t.Fatal("caller destination accepted")
	}
	w = request(s, "POST", "/api/wol/send-execute", body, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var j core.Job
	if e := json.Unmarshal(w.Body.Bytes(), &j); e != nil {
		t.Fatal(e)
	}
	if j.Status != "running" || j.PlanID != plan.ID || j.WOL == nil || j.WOL.Ordinal != 1 {
		t.Fatal(j)
	}
	<-f.entered
	if f.target.Config.DestinationIPv4 != "192.168.44.3" || f.target.InterfaceIndex != 7 || f.target.Config.Port != 9 {
		t.Fatal("approved target changed", f.target)
	}
	for i, b := range f.packet {
		want := byte(255)
		if i >= 6 {
			want = []byte{2, 17, 34, 51, 68, 85}[(i-6)%6]
		}
		if b != want {
			t.Fatal("packet intent mismatch", i)
		}
	}
	state := request(s, "GET", "/api/state", "", cookie)
	if state.Code != 200 || !strings.Contains(state.Body.String(), plan.ID) || !strings.Contains(state.Body.String(), `"operation":"wol.send"`) {
		t.Fatal("read-only discovery missing", state.Body.String())
	}
	before := f.prepares.Load()
	w = request(s, "POST", "/api/wol/send-result", fmt.Sprintf(`{"jobId":%q}`, j.ID), cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"deviceState":"unverified"`) || f.prepares.Load() != before {
		t.Fatal("typed discovery dispatched", w.Body.String())
	}
	close(f.release)
	deadline := time.Now().Add(3 * time.Second)
	for {
		w = request(s, "POST", "/api/wol/send-result", fmt.Sprintf(`{"jobId":%q}`, j.ID), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var receipt core.WOLReceiptRead
		if e := json.Unmarshal(w.Body.Bytes(), &receipt); e != nil {
			t.Fatal(e)
		}
		if receipt.Job.Status != "running" {
			if receipt.Job.Status != "succeeded" || receipt.Job.Code != "wol_socket_accepted" {
				t.Fatal(receipt)
			}
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("terminal receipt absent")
		}
		time.Sleep(time.Millisecond)
	}
	w = request(s, "POST", "/api/wol/send-execute", body, cookie)
	if w.Code != 200 || f.prepares.Load() != 1 || f.writes.Load() != 1 {
		t.Fatal("exact idempotency redispatched", w.Body.String())
	}
	if w = request(s, "POST", "/api/execute", body, cookie); w.Code != 400 || !strings.Contains(w.Body.String(), "typed_operation_required") {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/wol/send-cancel", fmt.Sprintf(`{"jobId":%q}`, j.ID), cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"cancelRequested":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
}
func TestWOLHTTPDefinitePreAdmissionCancellation(t *testing.T) {
	s, f := wolHTTPServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	wolHTTPSave(t, s, cookie)
	w := request(s, "POST", "/api/wol/send-preview", `{"name":"sleeping-device"}`, cookie)
	var plan core.Plan
	if e := json.Unmarshal(w.Body.Bytes(), &plan); w.Code != 200 || e != nil {
		t.Fatal(w.Code, e)
	}
	if w = request(s, "POST", "/api/cancel", fmt.Sprintf(`{"planId":%q}`, plan.ID), cookie); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	w = request(s, "POST", "/api/wol/send-execute", fmt.Sprintf(`{"planId":%q,"key":"cancelled-first-attempt","confirm":true}`, plan.ID), cookie)
	if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"code":"cancelled"}` {
		t.Fatal(w.Code, w.Body.String())
	}
	state := request(s, "GET", "/api/state", "", cookie)
	if state.Code != 200 || strings.Contains(state.Body.String(), plan.ID) || f.prepares.Load() != 0 {
		t.Fatal("cancelled request admitted an intent")
	}
}
func TestWOLHTTPBodyDeadlineAndResponseBound(t *testing.T) {
	s := setup(t)
	r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/wol/send-preview", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	w := &businessAuthDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	start := time.Now()
	s.wol(w, r, core.Principal{})
	if len(w.deadlines) != 2 || w.deadlines[0].Before(start.Add(5*time.Second)) || w.deadlines[0].After(time.Now().Add(5*time.Second)) || !w.deadlines[1].IsZero() {
		t.Fatal(w.deadlines)
	}
	boundary := httptest.NewRecorder()
	writeWOL(boundary, strings.Repeat("a", (16<<10)-2))
	if boundary.Code != 503 {
		t.Fatal("newline exceeded response ceiling", boundary.Code, boundary.Body.Len())
	}
	limited := httptest.NewRecorder()
	writeWOL(limited, strings.Repeat("<", 16000))
	if limited.Code != 503 || strings.TrimSpace(limited.Body.String()) != `{"code":"wol_receipt_invalid"}` {
		t.Fatal("partial oversized response", limited.Code)
	}
}

func TestWOLHTTPCancelThenCompleteStateContract(t *testing.T) {
	for _, first := range []string{"cancel-first", "admitted-first", "different-session"} {
		t.Run(first, func(t *testing.T) {
			s, f := wolHTTPServer(t)
			cookie := namedProfileLogin(t, s, "fixture-owner")
			wolHTTPSave(t, s, cookie)
			before := request(s, "GET", "/api/state", "", cookie)
			var original map[string]any
			if before.Code != 200 || json.Unmarshal(before.Body.Bytes(), &original) != nil {
				t.Fatal(before.Body.String())
			}
			w := request(s, "POST", "/api/wol/send-preview", `{"name":"sleeping-device"}`, cookie)
			var plan core.Plan
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
				t.Fatal(w.Body.String())
			}
			if first == "admitted-first" {
				w = request(s, "POST", "/api/wol/send-execute", fmt.Sprintf(`{"planId":%q,"key":"admit-before-cancel","confirm":true}`, plan.ID), cookie)
				if w.Code != 200 {
					t.Fatal(w.Body.String())
				}
				<-f.entered
			}
			if first == "different-session" {
				cookie = namedProfileLogin(t, s, "fixture-owner")
			}
			w = request(s, "POST", "/api/cancel", fmt.Sprintf(`{"planId":%q}`, plan.ID), cookie)
			if first == "different-session" {
				if w.Code != 403 || strings.TrimSpace(w.Body.String()) != `{"code":"approval_binding"}` {
					t.Fatal(w.Code, w.Body.String())
				}
				return
			}
			if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"status":"cancelled"}` {
				t.Fatal(w.Code, w.Body.String())
			}
			w = request(s, "GET", "/api/state", "", cookie)
			var state map[string]json.RawMessage
			if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &state) != nil {
				t.Fatal(w.Code, w.Body.String())
			}
			required := []string{"fileBrowser", "writeBlocked", "snapshots", "schema", "version", "appliedVersion", "services", "jobs", "audit", "runtime", "sessionStamp", "ownerStamp", "identityVersion", "canWrite", "canEditProfile", "canManageIcons", "canManageSchedules", "canManageAccessLog", "canManageAccounts", "canConfigurePrivateNetwork", "canConfigureBackendDNS", "privateNetworkBlocked"}
			for _, key := range required {
				if _, ok := state[key]; !ok {
					t.Fatal("incomplete state", key)
				}
			}
			var fileCapability map[string]bool
			if json.Unmarshal(state["fileBrowser"], &fileCapability) != nil || len(fileCapability) != 3 {
				t.Fatal("invalid file capability shape")
			}
			for _, key := range []string{"available", "initialized", "blocked"} {
				if _, ok := fileCapability[key]; !ok {
					t.Fatal("missing file capability", key)
				}
			}
			for _, key := range []string{"sessionStamp", "ownerStamp", "identityVersion"} {
				var value any
				json.Unmarshal(state[key], &value)
				if value != original[key] {
					t.Fatal("authority changed", key)
				}
			}
			if string(state["writeBlocked"]) != "false" || string(state["canManageAccounts"]) != "true" || string(state["canWrite"]) != "true" || string(state["audit"]) != "[]" {
				t.Fatal("not a complete unrestricted unfenced state")
			}
			var jobs []core.Job
			if e := json.Unmarshal(state["jobs"], &jobs); e != nil {
				t.Fatal(e)
			}
			matches := []core.Job{}
			for _, j := range jobs {
				if j.PlanID == plan.ID {
					matches = append(matches, j)
				}
			}
			if first == "cancel-first" {
				fixture, err := json.Marshal(struct {
					State json.RawMessage `json:"state"`
					Plan  core.Plan       `json:"plan"`
				}{w.Body.Bytes(), plan})
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("synthetic-cancel-state-fixture: %s", fixture)
				if len(matches) != 0 || f.prepares.Load() != 0 {
					t.Fatal("unexpected intent")
				}
				return
			}
			if len(matches) != 1 || matches[0].Operation != "wol.send" {
				t.Fatal("admitted intent missing", matches)
			}
			w = request(s, "POST", "/api/wol/send-result", fmt.Sprintf(`{"jobId":%q}`, matches[0].ID), cookie)
			var read core.WOLReceiptRead
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &read) != nil || read.Job.PlanID != plan.ID || read.Job.ID != matches[0].ID || read.DeviceState != "unverified" {
				t.Fatal(w.Body.String())
			}
		})
	}
}

// Mixed legacy/default-TCP and WoL state must keep the inherited omitted-kind
// representation. Both saved services are passive here; no listener is opened.
func TestWOLHTTPMixedLegacyTCPNonAdmissionState(t *testing.T) {
	s, f := wolHTTPServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	w := request(s, "POST", "/api/preview", `{"name":"legacy-tcp","listen":"127.0.0.1:28081","target":"127.0.0.1:28082","enabled":false}`, cookie)
	var tcp core.Plan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &tcp) != nil || tcp.After.Kind != "" {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"legacy-tcp-save","confirm":true}`, tcp.ID), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	wolHTTPSave(t, s, cookie)
	w = request(s, "POST", "/api/wol/send-preview", `{"name":"sleeping-device"}`, cookie)
	var plan core.Plan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/cancel", fmt.Sprintf(`{"planId":%q}`, plan.ID), cookie)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"status":"cancelled"}` {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "GET", "/api/state", "", cookie)
	var state struct {
		Services []map[string]json.RawMessage `json:"services"`
		Jobs     []core.Job                   `json:"jobs"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &state) != nil || len(state.Services) != 2 {
		t.Fatal(w.Code, w.Body.String())
	}
	legacy, wol := false, false
	for _, service := range state.Services {
		if string(service["name"]) == `"legacy-tcp"` {
			if _, present := service["kind"]; present {
				t.Fatal("legacy default kind was rewritten")
			}
			legacy = true
		}
		if string(service["name"]) == `"sleeping-device"` && string(service["kind"]) == `"wol"` {
			wol = true
		}
	}
	if !legacy || !wol {
		t.Fatal("mixed state missing a profile")
	}
	for _, job := range state.Jobs {
		if job.PlanID == plan.ID {
			t.Fatal("cancelled plan admitted")
		}
	}
	if f.prepares.Load() != 0 || f.writes.Load() != 0 {
		t.Fatal("passive fixture dispatched")
	}
	fixture, e := json.Marshal(struct {
		State json.RawMessage `json:"state"`
		Plan  core.Plan       `json:"plan"`
	}{w.Body.Bytes(), plan})
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("synthetic-mixed-cancel-state-fixture: %s", fixture)
}
