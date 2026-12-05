//go:build business_auth_users_browser

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

type usersBrowserEvent struct {
	RequestSHA256 string `json:"requestSHA256,omitempty"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Status        int    `json:"status"`
	Count         int    `json:"count,omitempty"`
	PlanID        string `json:"planId,omitempty"`
	JobID         string `json:"jobId,omitempty"`
	Outcome       string `json:"outcome,omitempty"`
	Fault         string `json:"fault,omitempty"`
}
type usersBrowserCommand struct {
	ID      int                          `json:"id"`
	Action  string                       `json:"action"`
	Mode    string                       `json:"mode"`
	Service string                       `json:"service"`
	Users   []core.BusinessAuthUserInput `json:"users"`
}

// Explicit opt-in test process. All control travels through inherited pipes,
// not a product route. It never reads a signed-in browser or changes trust.
func TestBusinessAuthUsersBrowserFixture(t *testing.T) {
	if os.Getenv("HAPPY_USERS_BROWSER_FIXTURE") != "1" {
		t.Skip("owned browser driver only")
	}
	assets := os.Getenv("HAPPY_USERS_BROWSER_ASSETS")
	if assets == "" {
		t.Fatal("fixture assets required")
	}
	control := os.NewFile(3, "fixture-observations")
	if control == nil {
		t.Fatal("private response pipe missing")
	}
	defer control.Close()
	send := func(v any) {
		if e := json.NewEncoder(control).Encode(v); e != nil {
			t.Fatal("fixture pipe", e)
		}
	}
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticServerPolicy))
	if e != nil {
		t.Fatal(e)
	}
	fixture := enrolledFixtureOptions(t, core.OpenOptions{PasswordPolicy: policy})
	g := fixture.gateway
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", "browser-fixture-setup")
	if e != nil {
		t.Fatal(e)
	}
	var mu sync.Mutex
	events := []usersBrowserEvent{}
	hits := []string{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if r.Header.Get("Authorization") != "" || strings.Contains(r.Header.Get("Cookie"), "__Secure-happy-business-") {
			t.Error("credential reached fixture target")
		}
		io.WriteString(w, "OWNED BUSINESS TARGET")
	}))
	defer up.Close()
	defer g.Close()
	leaf, key := usersBrowserMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "browser-owned-cert", string(leaf), true)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(p, cp.ID, core.NewID()); e != nil || j.Status != "succeeded" {
		t.Fatal("certificate approval", e)
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	businessListen := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(businessListen)
	specs := []core.Spec{}
	for _, name := range []string{"credentials-two", "credentials-eight", "credentials-journey"} {
		spec := core.Spec{Name: name, Kind: "http", Listen: businessListen, Target: strings.TrimPrefix(up.URL, "http://"), HTTPHost: net.JoinHostPort("business.test", port), HTTPPathPrefix: "/" + name, HTTPStripPrefix: true, HTTPTransfer: &core.HTTPTransferPolicy{Version: "bounded-v1", TotalSeconds: 120, UploadSeconds: 120, ResponseHeaderSeconds: 15}}
		plan, e := g.Preview(p, spec)
		if e != nil {
			t.Fatal(e)
		}
		if j, e := g.Execute(p, plan.ID, core.NewID()); e != nil || j.Status != "succeeded" {
			t.Fatal("disabled reservation", e)
		}
		specs = append(specs, plan.After)
	}
	// A disabled ordinary TCP rule gives recovered generic-receipt copy a real
	// non-auth operation without adding a listener or credential receiver.
	plainPlan, e := g.Preview(p, core.Spec{Name: "receipt-plain", Kind: "tcp", Listen: "127.0.0.1:18765", Target: strings.TrimPrefix(up.URL, "http://")})
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(p, plainPlan.ID, core.NewID()); e != nil || j.Status != "succeeded" {
		t.Fatal("plain receipt reservation", e)
	}
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	material, e := g.StageFrontendTLSMaterial(p, "browser-owned-cert", state.Version, key)
	clear(key)
	if e != nil {
		t.Fatal(e)
	}
	tlsPlan, e := g.PreviewFrontendTLS(p, core.FrontendTLSDraft{Listen: businessListen, Certificate: "browser-owned-cert", MaterialID: material.ID, Enabled: true, Version: state.Version})
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteFrontendTLS(p, tlsPlan.ID, core.NewID()); e != nil || j.Status != "succeeded" {
		t.Fatal("provider/material TLS approval", e)
	}
	management, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	actual := New(g, "unused-bootstrap-fixture", management.Addr().String(), os.DirFS(assets))
	mode := ""
	holdState := false
	heldStateRequests := 0
	heldStageResponses, releasedStageResponses, heldExecuteRequests := 0, 0, 0
	var release chan struct{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			actual.ServeHTTP(w, r)
			return
		}
		mu.Lock()
		stateGate := (<-chan struct{})(nil)
		if holdState && r.URL.Path == "/api/state" {
			stateGate = release
			heldStateRequests++
		}
		mu.Unlock()
		if stateGate != nil {
			<-stateGate
		}
		requestHash, requestPlan := "", ""
		if r.URL.Path == "/api/execute" || r.URL.Path == "/api/cancel" {
			raw, err := io.ReadAll(io.LimitReader(r.Body, 65537))
			if err != nil {
				t.Error("fixture execute observation", err)
				return
			}
			if r.URL.Path == "/api/execute" {
				sum := sha256.Sum256(raw)
				requestHash = hex.EncodeToString(sum[:])
			}
			var receipt struct {
				PlanID string `json:"planId"`
			}
			if json.Unmarshal(raw, &receipt) == nil {
				requestPlan = receipt.PlanID
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			defer clear(raw)
		}
		mu.Lock()
		fault := ""
		gate := (<-chan struct{})(nil)
		if r.URL.Path == "/api/http/auth/stage" && mode == "delay-stage-response" {
			fault = mode
			mode = ""
			gate = release
		}
		if r.URL.Path == "/api/execute" && (mode == "lose-execute-response" || mode == "truncate-execute-hold-state") {
			fault = mode
			mode = ""
		}
		if r.URL.Path == "/api/execute" && mode == "delay-execute-request" {
			fault, mode, gate = mode, "", release
			heldExecuteRequests++
		}
		mu.Unlock()
		if fault == "delay-execute-request" {
			<-gate
			gate = nil
			mu.Lock()
			heldExecuteRequests--
			mu.Unlock()
		}
		buffer := httptest.NewRecorder()
		actual.ServeHTTP(buffer, r)
		event := usersBrowserEvent{PlanID: requestPlan, RequestSHA256: requestHash, Method: r.Method, Path: r.URL.Path, Status: buffer.Code, Fault: fault}
		// Deliberate projection, never request bodies, cookies, password/stage values.
		if buffer.Code == 200 {
			switch r.URL.Path {
			case "/api/http/auth/preview":
				var plan core.Plan
				if json.Unmarshal(buffer.Body.Bytes(), &plan) == nil {
					event.PlanID = plan.ID
					event.Count = plan.BusinessAuthUserCount
				}
			case "/api/execute":
				var job core.Job
				if json.Unmarshal(buffer.Body.Bytes(), &job) == nil {
					event.JobID = job.ID
					event.PlanID = job.PlanID
					event.Outcome = job.Status
				}
			}
		}
		mu.Lock()
		events = append(events, event)
		if gate != nil {
			heldStageResponses++
		}
		mu.Unlock()
		if gate != nil {
			<-gate
		}
		if fault == "truncate-execute-hold-state" {
			mu.Lock()
			holdState = true
			mu.Unlock()
			conn, buffer, err := w.(http.Hijacker).Hijack()
			if err == nil {
				buffer.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n{\"id\":")
				buffer.Flush()
				conn.Close()
			}
			return
		}
		if fault == "lose-execute-response" {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				conn.Close()
			}
			return
		}
		for k, v := range buffer.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(buffer.Code)
		w.Write(buffer.Body.Bytes())
		if gate != nil {
			mu.Lock()
			heldStageResponses--
			releasedStageResponses++
			mu.Unlock()
		}
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second}
	go srv.Serve(management)
	defer func() {
		mu.Lock()
		if release != nil {
			close(release)
			release = nil
		}
		mu.Unlock()
		srv.Close()
	}()
	send(map[string]any{"ready": true, "origin": "http://" + management.Addr().String(), "username": "fixture-owner", "password": "synthetic enrolled server fixture", "businessListen": businessListen, "services": specs, "class": "actual-http-management-server-and-gateway"})
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 4096), 65536)
	for scan.Scan() {
		var command usersBrowserCommand
		if json.Unmarshal(scan.Bytes(), &command) != nil {
			t.Fatal("invalid fixture command")
		}
		switch command.Action {
		case "observe":
			snapshot, e := g.PublicState(p)
			if e != nil {
				t.Fatal(e)
			}
			mu.Lock()
			ev := append([]usersBrowserEvent{}, events...)
			hs := append([]string{}, hits...)
			held := heldStateRequests
			stageHeld, stageReleased, executeHeld := heldStageResponses, releasedStageResponses, heldExecuteRequests
			mu.Unlock()
			send(map[string]any{"id": command.ID, "state": snapshot, "events": ev, "targetRequests": hs, "heldStateRequests": held, "heldStageResponses": stageHeld, "releasedStageResponses": stageReleased, "heldExecuteRequests": executeHeld})
		case "fault":
			if command.Mode != "delay-stage-response" && command.Mode != "lose-execute-response" && command.Mode != "truncate-execute-hold-state" && command.Mode != "delay-execute-request" {
				t.Fatal("unsupported fault")
			}
			mu.Lock()
			if mode != "" || release != nil {
				mu.Unlock()
				t.Fatal("fault already pending")
			}
			mode = command.Mode
			if mode == "delay-stage-response" || mode == "truncate-execute-hold-state" || mode == "delay-execute-request" {
				release = make(chan struct{})
			}
			mu.Unlock()
			send(map[string]any{"id": command.ID, "armed": command.Mode})
		case "release":
			mu.Lock()
			holdState = false
			if release != nil {
				close(release)
				release = nil
			}
			mu.Unlock()
			send(map[string]any{"id": command.ID, "released": true})
		case "probe":
			snapshot, e := g.Snapshot(p)
			if e != nil {
				t.Fatal(e)
			}
			var spec core.Spec
			for _, s := range snapshot.Services {
				if s.Name == command.Service {
					spec = s
				}
			}
			if spec.Name == "" {
				t.Fatal("unknown probe service")
			}
			results := []map[string]any{}
			for _, user := range command.Users {
				results = append(results, usersBrowserProbe(t, leaf, spec, user))
			}
			clear(command.Users)
			send(map[string]any{"id": command.ID, "class": "trusted-go-tls-not-browser-auth", "results": results})
		case "stop":
			send(map[string]any{"id": command.ID, "stopped": true})
			return
		default:
			t.Fatal("unsupported fixture action")
		}
	}
	if scan.Err() != nil {
		t.Fatal(scan.Err())
	}
}
func usersBrowserMaterial(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "business.test"}, DNSNames: []string{"business.test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}
func usersBrowserProbe(t *testing.T, certificate []byte, s core.Spec, user core.BusinessAuthUserInput) map[string]any {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certificate) {
		t.Fatal("owned roots")
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listen)
	}}
	defer tr.CloseIdleConnections()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Transport: tr, Jar: jar, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin := "https://" + s.HTTPHost
	mount := s.HTTPPathPrefix
	login := 0
	verified := false
	if s.HTTPAuth != nil && s.HTTPAuth.Mode == "session" {
		res, e := client.Get(origin + mount + "/.happy-auth/login")
		if e != nil {
			t.Fatal("owned login TLS", e)
		}
		body, e := io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		csrf := regexp.MustCompile(`name="csrf" value="([a-f0-9]{48})"`).FindSubmatch(body)
		if len(csrf) != 2 {
			t.Fatal("actual login form missing")
		}
		form := url.Values{"csrf": {string(csrf[1])}, "username": {user.Username}, "password": {user.Password}}
		req, _ := http.NewRequest("POST", origin+mount+"/.happy-auth/login", strings.NewReader(form.Encode()))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, e = client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		login = res.StatusCode
	}
	req, _ := http.NewRequest("GET", origin+mount+"/deep/report?z=2&z=1&q=a+b&q=a%20b", nil)
	if s.HTTPAuth != nil && s.HTTPAuth.Mode == "basic" {
		req.SetBasicAuth(user.Username, user.Password)
	}
	res, e := client.Do(req)
	if e != nil {
		return map[string]any{"transportFenced": true, "loginStatus": login}
	}
	body, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil {
		t.Fatal(e)
	}
	verified = res.TLS != nil && len(res.TLS.VerifiedChains) > 0 && res.TLS.ServerName == "business.test"
	return map[string]any{"status": res.StatusCode, "loginStatus": login, "verifiedTLS": verified, "targetReached": string(body) == "OWNED BUSINESS TARGET"}
}
