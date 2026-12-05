package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This reaches real run() admission without ever opening a wildcard listener:
// the deliberately missing TLS file must stop startup before any net.Listen.
func TestDockerQualifiedContainerModeReachesPrivateTLSCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dir := t.TempDir()
	data := filepath.Join(dir, "not-created")
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--data="+data, "--listen=127.0.0.1:24431", "--container-bind=0.0.0.0:24431", "--container-management-network=172.30.0.0/24", "--management-origin=https://localhost:24431", "--management-tls-input="+filepath.Join(dir, "missing-tls.json"), "--docker-input="+filepath.Join(dir, "missing-docker.json"))
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	out, e := cmd.CombinedOutput()
	if e == nil || !strings.Contains(string(out), "management_tls_unavailable") {
		t.Fatal("qualified container rejected before private TLS custody", e, string(out))
	}
	if _, e = os.Lstat(data); !os.IsNotExist(e) {
		t.Fatal("failed admission created data")
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:24431")
	if e != nil {
		t.Fatal("admission touched listener", e)
	}
	listener.Close()
}

func TestDockerDeploymentAdmissionKeepsClosedNativeAndPrivateContainerModes(t *testing.T) {
	for _, c := range []struct {
		name, bind, network, origin, input string
		requested, ok                      bool
	}{{"native", "", "", "https://localhost:24431", "/private/tls", false, true}, {"container", "0.0.0.0:24431", "172.30.0.0/24", "https://localhost:24431", "/private/tls", true, true}, {"missing-network", "0.0.0.0:24431", "", "https://localhost:24431", "/private/tls", true, false}, {"empty-bind", "", "172.30.0.0/24", "https://localhost:24431", "/private/tls", true, false}, {"empty-flags", "", "", "https://localhost:24431", "/private/tls", true, false}, {"public-net", "0.0.0.0:24431", "8.8.8.0/24", "https://localhost:24431", "/private/tls", true, false}, {"all-net", "0.0.0.0:24431", "0.0.0.0/0", "https://localhost:24431", "/private/tls", true, false}, {"unmasked-net", "0.0.0.0:24431", "172.30.0.4/24", "https://localhost:24431", "/private/tls", true, false}, {"wrong-port", "0.0.0.0:24432", "172.30.0.0/24", "https://localhost:24431", "/private/tls", true, false}, {"plaintext", "0.0.0.0:24431", "172.30.0.0/24", "http://localhost:24431", "/private/tls", true, false}, {"no-tls-input", "0.0.0.0:24431", "172.30.0.0/24", "https://localhost:24431", "", true, false}, {"wrong-origin-port", "0.0.0.0:24431", "172.30.0.0/24", "https://localhost:24432", "/private/tls", true, false}} {
		t.Run(c.name, func(t *testing.T) {
			e := dockerDeploymentAdmission("127.0.0.1:24431", c.bind, c.network, c.origin, c.input, c.requested)
			if (e == nil) != c.ok {
				t.Fatal(c, e)
			}
		})
	}
	allow, e := managementNetworkAdmission("172.30.0.0/24")
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []struct {
		local, remote string
		ok            bool
	}{{"172.30.0.2:24431", "172.30.0.3:50123", true}, {"172.30.0.2:24431", "8.8.8.8:50123", false}, {"8.8.8.8:24431", "172.30.0.3:50123", false}, {"172.31.0.2:24431", "172.30.0.3:50123", false}, {"127.0.0.1:24431", "172.30.0.3:50123", false}, {"172.30.0.2:24431", "127.0.0.1:50123", false}, {"127.0.0.1:24431", "127.0.0.1:50123", true}} {
		local, _ := net.ResolveTCPAddr("tcp", v.local)
		remote, _ := net.ResolveTCPAddr("tcp", v.remote)
		if allow(local, remote) != v.ok {
			t.Fatal("socket endpoint admission", v)
		}
	}
}

type dockerContainerClient struct {
	client               *http.Client
	origin, stamp, owner string
}

func (c *dockerContainerClient) call(t *testing.T, path string, value any) (int, []byte) {
	t.Helper()
	method := "GET"
	var body io.Reader
	if value != nil {
		method = "POST"
		raw, _ := json.Marshal(value)
		body = bytes.NewReader(raw)
	}
	r, _ := http.NewRequest(method, c.origin+path, body)
	r.Header.Set("Origin", c.origin)
	if value != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.stamp != "" {
		r.Header.Set("X-Happy-Session", c.stamp)
		r.Header.Set("X-Happy-Owner", c.owner)
	}
	response, e := c.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if e != nil {
		t.Fatal(e)
	}
	return response.StatusCode, raw
}
func (c *dockerContainerClient) ok(t *testing.T, path string, value any) []byte {
	t.Helper()
	status, raw := c.call(t, path, value)
	if status != 200 {
		t.Fatal(path, status, string(raw))
	}
	return raw
}
func (c *dockerContainerClient) login(t *testing.T, user, password string) {
	t.Helper()
	c.ok(t, "/api/auth/mode", nil)
	c.ok(t, "/api/login", map[string]string{"username": user, "password": password})
	var me struct{ Session struct{ Stamp string } }
	if json.Unmarshal(c.ok(t, "/api/account/me", nil), &me) != nil || me.Session.Stamp == "" {
		t.Fatal("missing formal issued session")
	}
	c.stamp = me.Session.Stamp
	var scope struct {
		OwnerStamp string `json:"ownerStamp"`
	}
	if json.Unmarshal(c.ok(t, "/api/state", nil), &scope) != nil || scope.OwnerStamp == "" {
		t.Fatal("missing fresh owner scope")
	}
	c.owner = scope.OwnerStamp
}

// The production managementListener uses real accepted socket addresses here.
// Its underlying listener is owned loopback only; this is deliberately NOT an
// actual wildcard listener, Docker deployment or real Engine qualification.
func TestDockerQualifiedContainerPolicyOwnedTLSOwnerLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	owner := dockerNativeEnrolled(t, dir)
	engine := newDockerNativeProtocolFixture(t)
	engine.config.OwnerID = owner
	input := dockerNativeOperatorInput(t, dir, engine)
	manager, e := core.OpenDockerManager(input)
	if e != nil {
		t.Fatal(e)
	}
	defer manager.Close(context.Background())
	ts := httptest.NewUnstartedServer(nil)
	bind := ts.Listener.Addr().String()
	_, portText, _ := net.SplitHostPort(bind)
	port, _ := strconv.Atoi(portText)
	origin := "https://localhost:" + portText
	tlsInput, _, roots := nativeManagementTLSFixture(t, dir)
	if e = dockerDeploymentAdmission(bind, "0.0.0.0:"+portText, "172.30.0.0/24", origin, tlsInput, true); e != nil {
		ts.Listener.Close()
		t.Fatal(e)
	}
	material, e := core.LoadManagementTLS(tlsInput, origin)
	if e != nil {
		ts.Listener.Close()
		t.Fatal(e)
	}
	defer material.Close()
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned Docker fixture","license":"CC0 fixture","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	g, e := core.OpenWithOptions(filepath.Join(dir, "state.json"), core.OpenOptions{DockerManager: manager, ManagementPort: port, ManagementNetwork: "172.30.0.0/24", PasswordPolicy: policy})
	if e != nil {
		ts.Listener.Close()
		t.Fatal(e)
	}
	defer g.Close()
	p, e := g.AuthenticateIdentity("startup-owner", dockerNativePassword, "container-policy-owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	viewerPassword := "distinct synthetic viewer secret"
	account, e := g.PreviewAccountCredential(p, core.AccountDraft{Operation: "create", Username: "docker-viewer", DisplayName: "Docker viewer", Role: "viewer", Scoped: true, ServiceNames: []string{}}, dockerNativePassword, viewerPassword)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, account.ID, "create-container-viewer"); e != nil {
		t.Fatal(e)
	}
	allow, e := managementNetworkAdmission("172.30.0.0/24")
	if e != nil {
		t.Fatal(e)
	}
	ts.Listener = &managementListener{Listener: ts.Listener, allow: allow}
	h, e := server.NewWithOrigin(g, "unused", origin, nil)
	if e != nil {
		t.Fatal(e)
	}
	ts.Config.Handler = h
	ts.TLS = material.TLSConfig()
	ts.StartTLS()
	defer ts.Close()
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
	}}
	defer transport.CloseIdleConnections()
	newClient := func() *dockerContainerClient {
		jar, _ := cookiejar.New(nil)
		return &dockerContainerClient{client: &http.Client{Jar: jar, Transport: transport, Timeout: 4 * time.Second}, origin: origin}
	}
	primary := newClient()
	primary.login(t, "startup-owner", dockerNativePassword)
	viewer := newClient()
	viewer.login(t, "docker-viewer", viewerPassword)
	for _, path := range []string{"/api/docker/status", "/api/docker/inspect", "/api/docker/preview"} {
		value := map[string]any{}
		if strings.HasSuffix(path, "inspect") {
			value = map[string]any{"target": "owned-container"}
		}
		if strings.HasSuffix(path, "preview") {
			value = map[string]any{"operation": "docker.start", "target": "owned-container", "version": 0}
		}
		status, raw := viewer.call(t, path, value)
		if status != 403 {
			t.Fatal("container policy promoted non-owner", path, status, string(raw))
		}
	}
	var state core.DockerStatus
	if json.Unmarshal(primary.ok(t, "/api/docker/status", map[string]any{}), &state) != nil || !state.Available {
		t.Fatal(state)
	}
	engine.mu.Lock()
	paths := len(engine.paths)
	engine.mu.Unlock()
	if paths != 0 {
		t.Fatal("status/viewer requests reached Engine")
	}
	var snapshot map[string]any
	if json.Unmarshal(primary.ok(t, "/api/docker/inspect", map[string]string{"target": "owned-container"}), &snapshot) != nil || snapshot["target"] != "owned-container" {
		t.Fatal("pinned inspect")
	}
	for i, op := range []string{"docker.start", "docker.stop", "docker.start"} {
		if i == 2 {
			engine.mu.Lock()
			engine.post = func(w http.ResponseWriter, r *http.Request) {
				c, _, e := w.(http.Hijacker).Hijack()
				if e == nil {
					c.Close()
				}
			}
			engine.mu.Unlock()
		}
		var review core.DockerReview
		if json.Unmarshal(primary.ok(t, "/api/docker/preview", core.DockerDraft{Operation: op, Target: "owned-container", Version: uint64(i)}), &review) != nil || review.ID == "" {
			t.Fatal("container review")
		}
		var job core.Job
		if json.Unmarshal(primary.ok(t, "/api/docker/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "container-approval-" + strconv.Itoa(i), "confirm": true}), &job) != nil || job.ID == "" {
			t.Fatal("container execute")
		}
		until := time.Now().Add(3 * time.Second)
		done := false
		want := "succeeded"
		if i == 2 {
			want = "unknown"
		}
		for time.Now().Before(until) {
			var receipt core.DockerReceipt
			if json.Unmarshal(primary.ok(t, "/api/docker/receipt", map[string]string{"planId": review.ID, "digest": review.Digest}), &receipt) != nil {
				t.Fatal("container original receipt")
			}
			if receipt.Job.Status == want {
				if receipt.Job.ID != job.ID || receipt.Job.Key != "" {
					t.Fatal("receipt rebased", receipt)
				}
				done = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !done {
			t.Fatal("container receipt timeout")
		}
	}
	status, raw := primary.call(t, "/api/docker/preview", core.DockerDraft{Operation: "docker.stop", Target: "owned-container", Version: 3})
	if status != 503 || !bytes.Contains(raw, []byte("docker_recovery_required")) {
		t.Fatal("unknown fence lost", status, string(raw))
	}
	engine.mu.Lock()
	posts := engine.posts
	engine.mu.Unlock()
	if posts != 3 {
		t.Fatal("unauthorized/retried mutation", posts)
	}
	ts.Close()
	g.Close()
	listener, e := net.Listen("tcp4", bind)
	if e != nil {
		t.Fatal("owned policy listener retained", e)
	}
	listener.Close()
}
