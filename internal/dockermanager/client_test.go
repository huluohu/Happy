package dockermanager

import (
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
	"errors"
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

func fixtureInspect(running bool) map[string]any {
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
func fixtureTLS(t *testing.T) (tls.Certificate, *tls.Config, *x509.CertPool) {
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

type engineFixture struct {
	server  *httptest.Server
	tls     *tls.Config
	config  Config
	mu      sync.Mutex
	running bool
	posts   int
	paths   []string
	inspect map[string]any
	post    func(http.ResponseWriter, *http.Request)
	stats   func(http.ResponseWriter, *http.Request)
	health  any
}

func newEngineFixture(t *testing.T) *engineFixture {
	t.Helper()
	serverCert, clientTLS, pool := fixtureTLS(t)
	f := &engineFixture{tls: clientTLS, inspect: fixtureInspect(false)}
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
			v := fixtureInspect(f.running)
			for k, x := range f.inspect {
				if k != "State" {
					v[k] = x
				}
			}
			if f.health != nil {
				v["State"].(map[string]any)["Health"] = f.health
			}
			raw, _ := json.Marshal(v)
			f.mu.Unlock()
			_, _ = w.Write(raw)
		case "/v1.53/containers/" + strings.Repeat("a", 64) + "/stats":
			f.mu.Lock()
			read := f.stats
			f.mu.Unlock()
			if read == nil {
				t.Error("unexpected stats request")
				w.WriteHeader(400)
				return
			}
			read(w, r)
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
	digest, e := SecurityDigest(raw)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(serverCert.Certificate[0])
	f.config = Config{Name: "owned-engine", OwnerID: strings.Repeat("c", 64), Address: netip.MustParseAddrPort(strings.TrimPrefix(f.server.URL, "https://")), ServerName: "docker.test", ServerSHA256: hex.EncodeToString(sum[:]), EngineID: "OWNED:FIXTURE:ENGINE", Targets: []Target{{Name: "owned-container", ContainerID: strings.Repeat("a", 64), ImageID: "sha256:" + strings.Repeat("b", 64), RequiredLabels: map[string]string{"io.happy.control-scope": "owned-fixture"}, SecuritySHA256: digest}}}
	return f
}
func TestDockerManagerOwnedMTLSObserveStartStopAndNoBroadAPI(t *testing.T) {
	f := newEngineFixture(t)
	m, e := Open(f.config, f.tls)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close(context.Background())
	before, e := m.Observe(t.Context(), "owned-container")
	if e != nil {
		t.Fatal(e)
	}
	if before.Running {
		t.Fatal("invented running state")
	}
	admitted := 0
	out, e := m.Apply(t.Context(), before, "docker.start", func() error { admitted++; return nil })
	if e != nil || !out.Dispatched || !out.Verified || !out.After.Running {
		t.Fatal(out, e)
	}
	out, e = m.Apply(t.Context(), out.After, "docker.stop", func() error { admitted++; return nil })
	if e != nil || !out.Verified || out.After.Running {
		t.Fatal(out, e)
	}
	if f.posts != 2 || admitted != 2 {
		t.Fatal("wrong dispatch count", f.posts, admitted)
	}
	for _, p := range f.paths {
		if strings.Contains(p, "create") || strings.Contains(p, "exec") || strings.Contains(p, "images") {
			t.Fatal("broad API", p)
		}
	}
	if e = m.Close(t.Context()); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Observe(t.Context(), "owned-container"); e == nil {
		t.Fatal("closed manager reused")
	}
}
func TestDockerManagerUnsafeSecurityAndTargetDriftNeverDispatch(t *testing.T) {
	for _, mode := range []string{"privileged", "host-network", "mount", "caps", "unconfined", "unknown-security", "foreign-label", "root"} {
		t.Run(mode, func(t *testing.T) {
			f := newEngineFixture(t)
			m, e := Open(f.config, f.tls)
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close(context.Background())
			before, e := m.Observe(t.Context(), "owned-container")
			if e != nil {
				t.Fatal(e)
			}
			h := f.inspect["HostConfig"].(map[string]any)
			c := f.inspect["Config"].(map[string]any)
			switch mode {
			case "privileged":
				h["Privileged"] = true
			case "host-network":
				h["NetworkMode"] = "host"
			case "mount":
				h["Binds"] = []string{"/:/host"}
			case "caps":
				h["CapAdd"] = []string{"SYS_ADMIN"}
			case "unconfined":
				h["SecurityOpt"] = []string{"seccomp=unconfined"}
			case "unknown-security":
				h["NewUnreviewedSecurityFlag"] = false
			case "foreign-label":
				c["Labels"] = map[string]string{"io.happy.control-scope": "foreign"}
			case "root":
				c["User"] = "0:0"
			}
			out, e := m.Apply(t.Context(), before, "docker.start", func() error { return nil })
			if e == nil || out.Dispatched || f.posts != 0 {
				t.Fatal("unsafe dispatch", out, e, f.posts)
			}
		})
	}
}
func TestDockerManagerPostEOFIsUnknownAndNeverRetried(t *testing.T) {
	f := newEngineFixture(t)
	f.post = func(w http.ResponseWriter, r *http.Request) {
		conn, _, e := w.(http.Hijacker).Hijack()
		if e == nil {
			_ = conn.Close()
		}
	}
	m, e := Open(f.config, f.tls)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close(context.Background())
	before, e := m.Observe(t.Context(), "owned-container")
	if e != nil {
		t.Fatal(e)
	}
	out, e := m.Apply(t.Context(), before, "docker.start", func() error { return nil })
	if e == nil || !out.Dispatched || out.Verified || f.posts != 1 {
		t.Fatal("EOF misreported/retried", out, e, f.posts)
	}
}

func TestDockerManagerMalformedNetworkObjectDenied(t *testing.T) {
	v := fixtureInspect(false)
	v["NetworkSettings"] = map[string]any{"Networks": map[string]any{"none": "not-an-endpoint"}}
	raw, _ := json.Marshal(v)
	if _, e := SecurityDigest(raw); e == nil {
		t.Fatal("malformed security-bearing network object accepted")
	}
}
func TestDockerManagerNamespaceDevicePortRestartAndCommandDrift(t *testing.T) {
	cases := map[string]any{"PidMode": "host", "IpcMode": "host", "UTSMode": "host", "UsernsMode": "host", "CgroupnsMode": "host", "Devices": []any{map[string]any{"PathOnHost": "/dev/kvm"}}, "DeviceRequests": []any{map[string]any{"Count": -1}}, "Mounts": []any{map[string]any{"Source": "/"}}, "PortBindings": map[string]any{"80/tcp": []any{map[string]any{"HostPort": "8080"}}}, "RestartPolicy": map[string]any{"Name": "always", "MaximumRetryCount": 0}, "AutoRemove": true}
	for key, value := range cases {
		t.Run(key, func(t *testing.T) {
			v := fixtureInspect(false)
			v["HostConfig"].(map[string]any)[key] = value
			raw, _ := json.Marshal(v)
			if _, e := SecurityDigest(raw); e == nil {
				t.Fatal("unsafe host configuration accepted", key)
			}
		})
	}
	for _, key := range []string{"Cmd", "Entrypoint", "Env"} {
		t.Run(key, func(t *testing.T) {
			f := newEngineFixture(t)
			m, e := Open(f.config, f.tls)
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close(context.Background())
			before, e := m.Observe(t.Context(), "owned-container")
			if e != nil {
				t.Fatal(e)
			}
			f.inspect["Config"].(map[string]any)[key] = []string{"changed-after-approval"}
			out, e := m.Apply(t.Context(), before, "docker.start", func() error { return nil })
			if e == nil || out.Dispatched || f.posts != 0 {
				t.Fatal("immutable command drift dispatched", out, e)
			}
		})
	}
}
func TestDockerManagerPinEngineIdentityProxyAndRedirect(t *testing.T) {
	for _, mode := range []string{"leaf", "engine", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			f := newEngineFixture(t)
			switch mode {
			case "leaf":
				f.config.ServerSHA256 = strings.Repeat("0", 64)
			case "engine":
				f.config.EngineID = "not-the-approved-engine"
			case "redirect":
				f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Location", "https://127.0.0.1:1/escape")
					w.WriteHeader(307)
				})
			}
			m, e := Open(f.config, f.tls)
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close(context.Background())
			if m.transport.Proxy != nil {
				t.Fatal("environment proxy accepted")
			}
			if _, e = m.Observe(t.Context(), "owned-container"); e == nil {
				t.Fatal("replacement accepted", mode)
			}
			if f.posts != 0 {
				t.Fatal("denied observation mutated")
			}
		})
	}
}
func TestDockerManagerCloseCancelsAcceptedUncertainPostAndWaits(t *testing.T) {
	f := newEngineFixture(t)
	entered := make(chan struct{})
	finished := make(chan struct{})
	f.post = func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(finished) }
	m, e := Open(f.config, f.tls)
	if e != nil {
		t.Fatal(e)
	}
	before, e := m.Observe(t.Context(), "owned-container")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan Outcome, 1)
	go func() {
		out, _ := m.Apply(context.Background(), before, "docker.start", func() error { return nil })
		done <- out
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("POST not received")
	}
	if e = m.Close(t.Context()); e != nil {
		t.Fatal(e)
	}
	out := <-done
	if !out.Dispatched || out.Verified {
		t.Fatal("closed ambiguous POST claimed unexecuted", out)
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("connection not cancelled")
	}
	if f.posts != 1 {
		t.Fatal("mutation retried")
	}
}

func TestDockerManagerSecurityLabelsClosedProfile(t *testing.T) {
	for _, field := range []string{"ProcessLabel", "MountLabel"} {
		for _, value := range []any{nil, false, 2, map[string]any{}, []any{}, "system_u:system_r:spc_t:s0", strings.Repeat("x", 513)} {
			v := fixtureInspect(false)
			v[field] = value
			raw, _ := json.Marshal(v)
			if _, e := SecurityDigest(raw); e == nil {
				t.Fatal("unreviewed or malformed security context admitted", field, value)
			}
		}
		v := fixtureInspect(false)
		delete(v, field)
		raw, _ := json.Marshal(v)
		if _, e := SecurityDigest(raw); e == nil {
			t.Fatal("missing security label admitted", field)
		}
	}
}

func TestDockerEngineV153DefaultStopSignalMayBeAbsent(t *testing.T) {
	raw := fixtureInspect(false)
	cfg := raw["Config"].(map[string]any)
	check := func(want bool) string {
		t.Helper()
		body, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := SecurityDigest(body)
		if (err == nil) != want {
			t.Fatalf("stop signal %#v admission=%v, want %v", cfg["StopSignal"], err, want)
		}
		return digest
	}
	explicit := check(true)
	delete(cfg, "StopSignal")
	if check(true) == explicit {
		t.Fatal("omission must remain sealed as distinct actual configuration")
	}
	for _, signal := range []any{nil, 15, "SIGKILL", "9", "sigterm", "SIGUSR1"} {
		cfg["StopSignal"] = signal
		check(false)
	}
}

func TestDockerEngineV153RunningContainerKeepsDefaultOOMPolicyPin(t *testing.T) {
	raw := fixtureInspect(false)
	host := raw["HostConfig"].(map[string]any)
	check := func(v any, want bool) string {
		t.Helper()
		host["OomKillDisable"] = v
		body, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := SecurityDigest(body)
		if (err == nil) != want {
			t.Fatalf("OOM setting %#v: got %v", v, err)
		}
		return digest
	}
	start := check(false, true)
	if after := check(nil, true); after != start {
		t.Fatal("Engine 1.53 cgroup v2 default false and null should pin the same OOM policy")
	}
	for _, value := range []any{true, 0, "false", ""} {
		check(value, false)
	}
}
func TestDockerManagerStopReviewIgnoresOnlyHealthLogRotation(t *testing.T) {
	f := newEngineFixture(t)
	setHealth := func(status, at string, streak int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.running = true
		f.health = map[string]any{"Status": status, "FailingStreak": streak,
			"Log": []any{map[string]any{"Start": at, "End": at, "ExitCode": 0, "Output": "fixture probe"}}}
	}
	setHealth("healthy", "2026-12-09T08:00:00Z", 0)
	m, err := Open(f.config, f.tls)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	before, err := m.Observe(t.Context(), "owned-container")
	if err != nil || !before.Running {
		t.Fatal(before, err)
	}
	admits := 0
	admit := func() error { admits++; return nil }
	setHealth("unhealthy", "2026-12-09T08:00:05Z", 1)
	denied, err := m.Apply(t.Context(), before, "docker.stop", admit)
	if !errors.Is(err, ErrChanged) || denied.Dispatched || admits != 0 {
		t.Fatalf("changed health must invalidate the review without dispatch: %+v %v admits=%d", denied, err, admits)
	}
	setHealth("healthy", "2026-12-09T08:00:07Z", 1)
	denied, err = m.Apply(t.Context(), before, "docker.stop", admit)
	if !errors.Is(err, ErrChanged) || denied.Dispatched || admits != 0 {
		t.Fatalf("changed failing streak must invalidate the review: %+v %v admits=%d", denied, err, admits)
	}
	setHealth("healthy", "2026-12-09T08:00:10Z", 0)
	outcome, err := m.Apply(t.Context(), before, "docker.stop", admit)
	f.mu.Lock()
	posts := f.posts
	f.mu.Unlock()
	if err != nil || !outcome.Dispatched || !outcome.Verified || outcome.After.Running || admits != 1 || posts != 1 {
		t.Fatalf("health check log-only rotation must retain the exact stop approval: %+v %v admits=%d posts=%d", outcome, err, admits, posts)
	}
}
