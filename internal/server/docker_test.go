package server

import (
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
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/dockermanager"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func dockerHTTPInspectFixture(running bool) map[string]any {
	status := "exited"
	if running {
		status = "running"
	}
	return map[string]any{
		"Id": strings.Repeat("a", 64), "Image": "sha256:" + strings.Repeat("b", 64), "Platform": "linux", "AppArmorProfile": "docker-default", "ProcessLabel": "", "MountLabel": "", "Path": "/fixture", "Args": []string{}, "Mounts": []any{},
		"Config":          map[string]any{"User": "1000:1000", "Tty": false, "OpenStdin": false, "Volumes": nil, "StopSignal": "SIGTERM", "Env": []string{"PATH=/usr/bin"}, "Cmd": []string{"fixture"}, "Labels": map[string]string{"io.happy.control-scope": "owned-fixture"}},
		"HostConfig":      map[string]any{"Privileged": false, "ReadonlyRootfs": true, "NetworkMode": "none", "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": "", "CgroupnsMode": "private", "CapAdd": []string{}, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges"}, "Binds": nil, "Mounts": nil, "VolumesFrom": nil, "Devices": nil, "DeviceRequests": nil, "DeviceCgroupRules": nil, "PortBindings": map[string]any{}, "PublishAllPorts": false, "RestartPolicy": map[string]any{"Name": "no", "MaximumRetryCount": 0}, "Runtime": "runc", "AutoRemove": false, "Memory": int64(64 << 20), "MemorySwap": int64(64 << 20), "NanoCpus": int64(500000000), "PidsLimit": 64, "LogConfig": map[string]any{"Type": "none", "Config": map[string]string{}}, "ShmSize": int64(64 << 20), "MaskedPaths": []string{"/proc/kcore", "/proc/keys", "/sys/firmware"}, "ReadonlyPaths": []string{"/proc/sys", "/proc/sysrq-trigger"}},
		"NetworkSettings": map[string]any{"Networks": map[string]any{"none": map[string]any{}}}, "State": map[string]any{"Status": status, "Running": running, "Paused": false, "Restarting": false, "Dead": false}}
}
func dockerHTTPTLSFixture(t *testing.T) (tls.Certificate, *tls.Config, *x509.CertPool) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "owned test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	leaf := func(n int, usage x509.ExtKeyUsage) tls.Certificate {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(n)), Subject: pkix.Name{CommonName: "owned fixture"}, DNSNames: []string{"docker.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		b, e := x509.CreateCertificate(rand.Reader, c, parsed, &k.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{b, der}, PrivateKey: k}
	}
	return leaf(2, x509.ExtKeyUsageServerAuth), &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{leaf(3, x509.ExtKeyUsageClientAuth)}, ServerName: "docker.test", MinVersion: tls.VersionTLS12}, pool
}

type dockerHTTPProtocolFixture struct {
	server  *httptest.Server
	tls     *tls.Config
	config  dockermanager.Config
	mu      sync.Mutex
	running bool
	posts   int
	paths   []string
	inspect map[string]any
	post    func(http.ResponseWriter, *http.Request)
}

func newDockerHTTPProtocolFixture(t *testing.T) *dockerHTTPProtocolFixture {
	t.Helper()
	serverCert, clientTLS, pool := dockerHTTPTLSFixture(t)
	f := &dockerHTTPProtocolFixture{tls: clientTLS, inspect: dockerHTTPInspectFixture(false)}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.Method+" "+r.URL.RequestURI())
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1.53/info":
			_, _ = w.Write([]byte(`{"ID":"OWNED:FIXTURE:ENGINE","OSType":"linux","SecurityOptions":["name=seccomp,profile=builtin"],"ExtraNonSecurityMetadata":"ignored"}`))
		case "/v1.53/containers/" + strings.Repeat("a", 64) + "/json":
			f.mu.Lock()
			v := dockerHTTPInspectFixture(f.running)
			for k, x := range f.inspect {
				if k != "State" {
					v[k] = x
				}
			}
			raw, _ := json.Marshal(v)
			f.mu.Unlock()
			_, _ = w.Write(raw)
		case "/v1.53/containers/" + strings.Repeat("a", 64) + "/start", "/v1.53/containers/" + strings.Repeat("a", 64) + "/stop":
			f.mu.Lock()
			f.posts++
			f.running = strings.HasSuffix(r.URL.Path, "/start")
			p := f.post
			f.mu.Unlock()
			if p != nil {
				p(w, r)
				return
			}
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected API request %s %s", r.Method, r.URL)
			w.WriteHeader(404)
		}
	}))
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	raw, _ := json.Marshal(f.inspect)
	digest, e := dockermanager.SecurityDigest(raw)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(serverCert.Certificate[0])
	f.config = dockermanager.Config{Name: "owned-engine", OwnerID: strings.Repeat("c", 64), Address: netip.MustParseAddrPort(strings.TrimPrefix(f.server.URL, "https://")), ServerName: "docker.test", ServerSHA256: hex.EncodeToString(sum[:]), EngineID: "OWNED:FIXTURE:ENGINE", Targets: []dockermanager.Target{{Name: "owned-container", ContainerID: strings.Repeat("a", 64), ImageID: "sha256:" + strings.Repeat("b", 64), RequiredLabels: map[string]string{"io.happy.control-scope": "owned-fixture"}, SecuritySHA256: digest}}}
	return f
}

func dockerHTTPManagementFixture(t *testing.T) (*fileServerFixture, *dockerHTTPProtocolFixture, func(string, any) fileHTTPReply) {
	t.Helper()
	base, _ := wolHTTPServer(t)
	p, e := base.gateway.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", "docker-http-operator")
	if e != nil {
		t.Fatal(e)
	}
	engine := newDockerHTTPProtocolFixture(t)
	engine.config.OwnerID = p.Actor
	m, e := dockermanager.Open(engine.config, engine.tls)
	if e != nil {
		t.Fatal(e)
	}
	if e = base.gateway.ConfigureDocker(m); e != nil {
		m.Close(context.Background())
		t.Fatal(e)
	}
	ts := httptest.NewUnstartedServer(nil)
	s, e := NewWithOrigin(base.gateway, "unused", "https://"+ts.Listener.Addr().String(), nil)
	if e != nil {
		t.Fatal(e)
	}
	ts.Config.Handler = s
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f := &fileServerFixture{s: s, ts: ts}
	f.login(t, "fixture-owner")
	if !f.cookie.Secure {
		t.Fatal("insecure cookie")
	}
	state := f.call(t, "GET", "/api/state", nil, "")
	var scope struct {
		OwnerStamp string `json:"ownerStamp"`
	}
	if json.Unmarshal(state.body, &scope) != nil || scope.OwnerStamp == "" {
		t.Fatal("missing owner stamp")
	}
	call := func(path string, v any) fileHTTPReply {
		raw, _ := json.Marshal(v)
		r, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", ts.URL)
		r.Header.Set("X-Happy-Session", f.stamp)
		r.Header.Set("X-Happy-Owner", scope.OwnerStamp)
		r.AddCookie(f.cookie)
		return f.send(t, r)
	}
	return f, engine, call
}
func TestDockerHTTPSFormalApprovalFreshReceiptStartStop(t *testing.T) {
	_, engine, call := dockerHTTPManagementFixture(t)
	response := call("/api/docker/status", map[string]any{})
	var status core.DockerStatus
	if response.status != 200 || json.Unmarshal(response.body, &status) != nil || !status.Available {
		t.Fatal("status", response.status, string(response.body))
	}
	for i, op := range []string{"docker.start", "docker.stop"} {
		response = call("/api/docker/preview", core.DockerDraft{Operation: op, Target: "owned-container", Version: uint64(i)})
		var review core.DockerReview
		if response.status != 200 || json.Unmarshal(response.body, &review) != nil {
			t.Fatal("preview", response.status, string(response.body))
		}
		response = call("/api/docker/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "http-approval-" + op, "confirm": false})
		if response.status != 400 {
			t.Fatal("confirmation bypass", response.status, string(response.body))
		}
		response = call("/api/docker/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "http-approval-" + op, "confirm": true})
		var job core.Job
		if response.status != 200 || json.Unmarshal(response.body, &job) != nil || job.ID == "" || job.Key != "" {
			t.Fatal("execute", response.status, string(response.body))
		}
		until := time.Now().Add(3 * time.Second)
		settled := false
		for time.Now().Before(until) {
			response = call("/api/docker/receipt", map[string]any{"planId": review.ID, "digest": review.Digest})
			var receipt core.DockerReceipt
			if response.status != 200 || json.Unmarshal(response.body, &receipt) != nil {
				t.Fatal("original receipt", response.status, string(response.body))
			}
			if receipt.Job.Status == "succeeded" {
				if receipt.Job.ID != job.ID || receipt.After == nil || receipt.After.Running != (i == 0) {
					t.Fatal(receipt)
				}
				settled = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !settled {
			t.Fatal("original receipt never settled")
		}
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if engine.posts != 2 {
		t.Fatal("unexpected daemon mutations", engine.posts)
	}
}
func TestDockerHTTPSManagementRequiresClosedTransportAndCommands(t *testing.T) {
	f, engine, call := dockerHTTPManagementFixture(t)
	for _, path := range []string{"/api/docker/status?escape=1", "/api/docker/exec"} {
		r := call(path, map[string]any{})
		if r.status == 200 {
			t.Fatal("open route", path)
		}
	}
	for _, body := range []any{map[string]any{"operation": "docker.start", "target": "owned-container", "version": 0, "endpoint": "https://127.0.0.1:1"}, map[string]any{"operation": "docker.exec", "target": "owned-container", "version": 0}} {
		r := call("/api/docker/preview", body)
		if r.status == 200 {
			t.Fatal("open command")
		}
	}
	for _, mode := range []string{"origin", "owner", "session", "cookie", "range", "duplicate", "surrogate", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			raw := []byte(`{}`)
			if mode == "duplicate" {
				raw = []byte(`{"target":"owned-container","target":"foreign"}`)
			}
			if mode == "surrogate" {
				raw = []byte(`{"target":"\ud800"}`)
			}
			if mode == "oversize" {
				raw = []byte(strings.Repeat(" ", 4097))
			}
			r, _ := http.NewRequest("POST", f.ts.URL+"/api/docker/status", bytes.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", f.ts.URL)
			r.Header.Set("X-Happy-Session", f.stamp)
			r.AddCookie(f.cookie) // owner intentionally missing except test below
			if mode != "owner" {
				r.Header.Set("X-Happy-Owner", f.s.ownerStamp(f.s.sessions[f.cookie.Value].principal))
			}
			switch mode {
			case "origin":
				r.Header.Set("Origin", "https://foreign.invalid")
			case "session":
				r.Header.Del("X-Happy-Session")
			case "cookie":
				r.Header.Del("Cookie")
			case "range":
				r.Header.Set("Range", "bytes=0-1")
			}
			reply := f.send(t, r)
			if reply.status == 200 {
				t.Fatal("management boundary accepted", mode)
			}
		})
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if engine.posts != 0 {
		t.Fatal("invalid management command mutated")
	}
}
