package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
)

const syntheticCloudflaredTunnel = "4e222215-c633-4a5e-83e4-a193c639c44f"

func cloudflaredManagementFixture(t *testing.T) (*webdavHTTPFixture, core.CloudflaredDraft) {
	t.Helper()
	artifact := os.Getenv("HAPPY_TEST_CLOUDFLARED_BINARY")
	if artifact == "" {
		t.Skip("explicit official connector fixture unavailable; not live qualification")
	}
	f := webdavManagementServer(t)
	executable := filepath.Join(f.directory, "cloudflared")
	in, e := os.Open(artifact)
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	out, e := os.OpenFile(executable, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.Copy(out, in); e != nil {
		out.Close()
		t.Fatal(e)
	}
	out.Close()
	component, e := core.OpenCloudflaredComponent(context.Background(), executable)
	if e != nil {
		t.Fatal(e)
	}
	credential := filepath.Join(f.directory, "synthetic-tunnel.json")
	raw := []byte(`{"AccountTag":"` + strings.Repeat("a", 32) + `","TunnelSecret":"` + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32))) + `","TunnelID":"` + syntheticCloudflaredTunnel + `"}`)
	if e = os.WriteFile(credential, raw, 0600); e != nil {
		t.Fatal(e)
	}
	resolver, e := core.LoadCloudflaredCredentials(credential)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.s.gateway.ConfigureCloudflared(context.Background(), component, resolver); e != nil {
		component.Close(context.Background())
		resolver.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { f.s.gateway.Close(); resolver.Close() })
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(address)
	source := core.Spec{Kind: "http", Name: "owned-origin", Listen: address, HTTPHost: "business.test:" + port, Enabled: true, HTTPAction: "text", HTTPText: &core.HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "owned Happy origin"}}
	response := f.json(t, "/api/preview", source)
	var plan core.Plan
	if response.status != 200 || json.Unmarshal(response.body, &plan) != nil {
		t.Fatal("source preview", response.status, string(response.body))
	}
	response = f.json(t, "/api/execute", map[string]any{"planId": plan.ID, "key": core.NewID(), "confirm": true})
	if response.status != 200 {
		t.Fatal("source execute", response.status, string(response.body))
	}
	request, _ := http.NewRequest("GET", "http://"+address+"/", nil)
	request.Host = source.HTTPHost
	actual, e := f.ts.Client().Do(request)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(actual.Body)
	actual.Body.Close()
	if actual.StatusCode != 200 || string(body) != "owned Happy origin" {
		t.Fatal("actual owned origin unavailable")
	}
	return f, core.CloudflaredDraft{Name: "prepared", Version: plan.Version + 1, SourceService: source.Name, TunnelID: syntheticCloudflaredTunnel, Hostname: "owned-fixture.example"}
}
func TestCloudflaredHTTPRealPrivatePreparationAndExactReceipt(t *testing.T) {
	f, draft := cloudflaredManagementFixture(t)
	response := f.command(t, "/api/cloudflared/prepare/preview", draft)
	var review core.CloudflaredReview
	if response.status != 200 || json.Unmarshal(response.body, &review) != nil || review.Operation != "cloudflared.prepare" || review.LiveAvailable {
		t.Fatal("preparation", response.status, string(response.body))
	}
	command := map[string]any{"planId": review.ID, "key": "k-" + strings.Repeat("a", 32), "confirm": false}
	if r := f.command(t, "/api/cloudflared/prepare/execute", command); r.status != 400 {
		t.Fatal("explicit Continue bypassed", r.status, string(r.body))
	}
	command["confirm"] = true
	response = f.command(t, "/api/cloudflared/prepare/execute", command)
	var job core.Job
	if response.status != 200 || json.Unmarshal(response.body, &job) != nil || job.Status != "succeeded" || job.Operation != "cloudflared.prepare" || job.Digest != review.Digest {
		t.Fatal("prepared receipt", response.status, string(response.body))
	}
	receipt := f.command(t, "/api/cloudflared/prepare/receipt", map[string]string{"planId": review.ID})
	if receipt.status != 200 || !bytes.Equal(receipt.body, response.body) {
		t.Fatal("exact receipt", receipt.status, string(receipt.body))
	}
	status := f.command(t, "/api/cloudflared/status", struct{}{})
	var state core.CloudflaredState
	if status.status != 200 || json.Unmarshal(status.body, &state) != nil || state.LiveAvailable || len(state.Services) != 1 || state.Services[0].Runtime != "unavailable" || state.BlockedReason != "remote_origin_scope_unproven" {
		t.Fatal("prepared shown live", status.status, string(status.body))
	}
	for _, r := range []fileHTTPReply{response, receipt, status} {
		if strings.Contains(string(r.body), "TunnelSecret") || strings.Contains(string(r.body), f.directory) || strings.Contains(string(r.body), strings.Repeat("a", 32)) {
			t.Fatal("credential/native path leaked")
		}
	}
}
func TestCloudflaredHTTPExactTransportAndClosedJSON(t *testing.T) {
	f := webdavManagementServer(t)
	for _, body := range []string{`{"name":"a","Version":0,"sourceService":"x","tunnelID":"x","hostname":"x"}`, `{"name":"a","version":0,"version":0,"sourceService":"x","tunnelID":"x","hostname":"x"}`, `{"name":"a","version":null,"sourceService":"x","tunnelID":"x","hostname":"x"}`, `{} {}`, `{"BinaryPath":"/tmp/x"}`, `{"TunnelSecret":"must-not-be-a-management-DTO"}`} {
		request, _ := http.NewRequest("POST", f.ts.URL+"/api/cloudflared/prepare/preview", strings.NewReader(body))
		request.AddCookie(f.cookie)
		request.Header.Set("Origin", f.ts.URL)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Happy-Session", f.stamp)
		request.Header.Set("X-Happy-Owner", f.owner)
		if r := f.send(t, request); r.status != 400 {
			t.Fatal("nonclosed JSON admitted", r.status, string(r.body))
		}
	}
	for _, omit := range []string{"Origin", "X-Happy-Session", "X-Happy-Owner", "Cookie"} {
		request, _ := http.NewRequest("POST", f.ts.URL+"/api/cloudflared/status", strings.NewReader(`{}`))
		request.AddCookie(f.cookie)
		request.Header.Set("Origin", f.ts.URL)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Happy-Session", f.stamp)
		request.Header.Set("X-Happy-Owner", f.owner)
		request.Header.Del(omit)
		if r := f.send(t, request); r.status != 401 && r.status != 403 {
			t.Fatal("missing authority accepted", omit, r.status, string(r.body))
		}
	}
}

func TestCloudflaredLiveRoutesNeverAcceptPlainManagementTransport(t *testing.T) {
	f := webdavManagementServer(t)
	for _, action := range []string{"preview", "execute", "cancel", "receipt"} {
		got := f.command(t, "/api/cloudflared/live/"+action, map[string]any{})
		if got.status != 403 || !bytes.Contains(got.body, []byte("cloudflared_https_required")) {
			t.Fatalf("%s %d %s", action, got.status, got.body)
		}
	}
}

func TestCloudflaredLiveHTTPSRoutesReachClosedCoreAdmission(t *testing.T) {
	f := webdavManagementServer(t)
	f.ts.Close()
	ts := httptest.NewUnstartedServer(nil)
	s, e := NewWithOrigin(f.s.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil)
	if e != nil {
		t.Fatal(e)
	}
	ts.Config.Handler = s
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f.s = s
	f.ts = ts
	f.login(t, "fixture-owner")
	state := f.call(t, "GET", "/api/state", nil, "")
	var owner struct {
		Owner string `json:"ownerStamp"`
	}
	if json.Unmarshal(state.body, &owner) != nil || owner.Owner == "" {
		t.Fatal("owner missing")
	}
	f.owner = owner.Owner
	for _, tc := range []struct {
		action string
		body   any
		want   int
	}{
		{"preview", map[string]any{"operation": "cloudflared.start", "name": "owned", "configVersion": 0}, 503},
		{"execute", map[string]any{"planId": strings.Repeat("a", 48), "key": "k-" + strings.Repeat("b", 32), "confirm": true}, 503},
		{"cancel", map[string]any{"planId": strings.Repeat("a", 48)}, 503},
		{"receipt", map[string]any{"planId": strings.Repeat("a", 48)}, 404},
		{"preview", map[string]any{"operation": "cloudflared.start", "name": "owned", "configVersion": 0, "credentials": "never accepted"}, 400},
	} {
		res := f.command(t, "/api/cloudflared/live/"+tc.action, tc.body)
		if res.status != tc.want {
			t.Fatalf("%s: %d %s", tc.action, res.status, res.body)
		}
	}
	for _, tc := range []struct {
		name   string
		want   int
		mutate func(*http.Request)
	}{
		{"host", 403, func(r *http.Request) { r.Host = "foreign.test:16666" }},
		{"origin", 403, func(r *http.Request) { r.Header.Set("Origin", "https://foreign.test") }},
		{"forwarded", 403, func(r *http.Request) {
			r.Header.Set("Origin", "http://"+r.URL.Host)
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("Forwarded", "proto=https")
		}},
		{"session", 401, func(r *http.Request) { r.Header.Del("X-Happy-Session") }},
		{"owner", 401, func(r *http.Request) { r.Header.Del("X-Happy-Owner") }},
	} {
		request, _ := http.NewRequest("POST", f.ts.URL+"/api/cloudflared/live/preview", strings.NewReader(`{"operation":"cloudflared.start","name":"owned","configVersion":0}`))
		request.Header.Set("Origin", f.ts.URL)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Happy-Session", f.stamp)
		request.Header.Set("X-Happy-Owner", f.owner)
		request.AddCookie(f.cookie)
		tc.mutate(request)
		got := f.send(t, request)
		if got.status != tc.want {
			t.Fatalf("%s: %d %s", tc.name, got.status, got.body)
		}
	}

}
