package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

// Existing synthetic enrolled identity image; this does not claim native ACL
// custody/enrollment. Login issues actual process-local management authority.
func TestGRPCManagementRoutes(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "viewer", DisplayName: "Viewer", Role: "viewer"}, identity.Account{Username: "scoped", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: []string{"other"}})
	cookie := namedProfileLogin(t, s, "fixture-owner")
	var calls atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Happy-Session") != "" {
			t.Error("management identity entered data plane")
		}
		if r.Header.Get("Authorization") != "Bearer synthetic-business" {
			t.Error("business metadata lost")
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		io.Copy(w, r.Body)
		w.Header().Set("Grpc-Status", "0")
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}))
	spec := core.Spec{Name: "allowed", Kind: "grpc", Listen: transferAPIAddress(t), Target: upstream.Listener.Addr().String(), GRPC: &core.GRPCPolicy{Version: "loopback-h2-v1", MaxRPCSeconds: 3, MaxConcurrentRPCs: 4, ServerName: upstream.Certificate().DNSNames[0], RootPEM: root}}
	raw, _ := json.Marshal(spec)
	if w := request(s, "POST", "/api/preview", string(raw), nil); w.Code != 401 {
		t.Fatal("unauthenticated preview", w.Code)
	}
	for _, name := range []string{"viewer", "scoped"} {
		c := namedProfileLogin(t, s, name)
		if w := request(s, "POST", "/api/preview", string(raw), c); w.Code != 403 {
			t.Fatal("role/scope", name, w.Code)
		}
	}
	plan := transferAPIPreview(t, s, cookie, spec)
	created := transferAPIExecute(t, s, cookie, plan, "grpc-route-create")
	if plan.Operation != "" || created.Operation != "" {
		t.Fatal("operation not ordinary")
	}
	for _, v := range []any{plan, created} {
		b, _ := json.Marshal(v)
		if bytes.Contains(b, []byte(`"operation"`)) {
			t.Fatal("operation must be omitted", string(b))
		}
	}
	spec.Enabled = true
	plan = transferAPIPreview(t, s, cookie, spec)
	job := transferAPIExecute(t, s, cookie, plan, "grpc-route-enable")
	state := textAPIState(t, s, cookie)
	if len(state.Services) != 1 || state.Services[0].GRPC == nil || state.Runtime[spec.Name] != "listening" || calls.Load() != 0 {
		t.Fatal("enabled projection/preflight", state.Runtime, calls.Load())
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: protocols}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, e := transport.NewClientConn(ctx, "http", spec.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer cc.Close()
	frame := []byte{0, 0, 0, 0, 3, 'r', 'p', 'c'}
	r, _ := http.NewRequestWithContext(ctx, "POST", "http://"+spec.Listen+"/S/M", bytes.NewReader(frame))
	r.Header.Set("Content-Type", "application/grpc")
	r.Header.Set("Te", "trailers")
	r.AddCookie(cookie)
	r.Header.Set("X-Happy-Session", cookie.Value)
	r.Header.Set("Authorization", "Bearer synthetic-business")
	resp, e := cc.RoundTrip(r)
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || !bytes.Equal(body, frame) || resp.Trailer.Get("Grpc-Status") != "0" || calls.Load() != 1 {
		t.Fatal("real RPC", e, resp.Trailer, calls.Load())
	}
	receipt := transferAPIExecute(t, s, cookie, plan, "grpc-route-enable")
	if receipt.ID != job.ID || receipt.Digest != job.Digest {
		t.Fatal("receipt replay changed")
	}
	changed := spec
	policy := *spec.GRPC
	changed.GRPC = &policy
	changed.GRPC.MaxRPCSeconds++
	raw, _ = json.Marshal(changed)
	w := request(s, "POST", "/api/preview", string(raw), cookie)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "grpc_change_requires_stop") {
		t.Fatal("live edit", w.Code, w.Body.String())
	}
	spec.Enabled = false
	stopped := transferAPIExecute(t, s, cookie, transferAPIPreview(t, s, cookie, spec), "grpc-route-stop")
	state = textAPIState(t, s, cookie)
	if state.Runtime[spec.Name] != "stopped" || stopped.Status != "succeeded" || state.Schema != 20 || len(state.Snapshots) != 3 {
		t.Fatal("stop/state", state.Runtime)
	}
	if len(state.Audit) != 0 {
		t.Fatal("public state unexpectedly exposed raw audit")
	}
	aw := request(s, "POST", "/api/audit/query", `{"action":"grpc.configure"}`, cookie)
	var audit core.AuditPage
	if aw.Code != 200 || json.Unmarshal(aw.Body.Bytes(), &audit) != nil || len(audit.Entries) != 3 || audit.Entries[0].Action != "grpc.configure" {
		t.Fatal("audit route", aw.Code, aw.Body.String())
	}
}

func TestGRPCManagementStrictJSON(t *testing.T) {
	s := enrolledFixture(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	policy := `{"version":"loopback-h2-v1","maxRPCSeconds":3,"maxConcurrentRPCs":4,"serverName":"fixture.local"}`
	base := fmt.Sprintf(`{"name":"allowed","kind":"grpc","listen":%q,"target":"127.0.0.1:21001","enabled":false,"grpc":%s}`, transferAPIAddress(t), policy)
	for _, body := range []string{strings.Replace(base, policy, "null", 1), strings.Replace(base, `"maxRPCSeconds":3`, `"maxRPCSeconds":3,"maxRPCSeconds":4`, 1), strings.Replace(base, `"enabled":false`, `"enabled":null`, 1), strings.TrimSuffix(base, "}") + `,"tcpIdleSeconds":0}`, strings.TrimSuffix(base, "}") + `,"httpAuth":null}`, strings.Replace(base, `"grpc":`, `"GRPC":`, 1)} {
		if w := request(s, "POST", "/api/preview", body, c); w.Code != 400 {
			t.Fatal("malformed accepted", w.Code, body)
		}
	}
	if len(textAPIState(t, s, c).Jobs) != 0 {
		t.Fatal("strict refusal wrote jobs")
	}
	bootstrap := setup(t)
	bc := login(t, bootstrap)
	textAPIError(t, request(bootstrap, "POST", "/api/preview", base, bc), 400, "identity_uninitialized")
}
