package main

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
	"encoding/pem"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/dockermanager"
	"happy.local/happy/internal/identity"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func dockerNativeInspectFixture(running bool) map[string]any {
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
func dockerNativeTLSFixture(t *testing.T) (tls.Certificate, *tls.Config, *x509.CertPool) {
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

type dockerNativeProtocolFixture struct {
	server  *httptest.Server
	tls     *tls.Config
	config  dockermanager.Config
	mu      sync.Mutex
	running bool
	posts   int
	paths   []string
	inspect map[string]any
	post    func(http.ResponseWriter, *http.Request)
	health  any
}

func newDockerNativeProtocolFixture(t *testing.T) *dockerNativeProtocolFixture {
	t.Helper()
	serverCert, clientTLS, pool := dockerNativeTLSFixture(t)
	f := &dockerNativeProtocolFixture{tls: clientTLS, inspect: dockerNativeInspectFixture(false)}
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
			v := dockerNativeInspectFixture(f.running)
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
			if r.Method != "GET" || r.URL.RawQuery != "stream=false&one-shot=false" {
				t.Error("stats requested a wrong route")
				w.WriteHeader(400)
				return
			}
			now := time.Now().UTC()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": strings.Repeat("a", 64), "read": now, "preread": now.Add(-time.Second),
				"name": "raw-container-name",
				"networks": map[string]any{
					"private-interface": map[string]any{"rx_bytes": 500, "tx_bytes": 0, "tx_errors": 3},
					"second-interface":  map[string]any{"rx_bytes": 250, "tx_bytes": 0},
				},
				"blkio_stats": map[string]any{"io_service_bytes_recursive": []map[string]any{
					{"major": 8, "op": "Read", "value": 2048, "debug": "block-internal-only"},
					{"major": 8, "op": "Write", "value": 32},
					{"major": 8, "op": "Total", "value": 2080},
				}},
				"cpu_stats":    map[string]any{"cpu_usage": map[string]any{"total_usage": 1500}, "system_cpu_usage": 6000, "online_cpus": 4, "unknown_metric": "cpu-internal-only"},
				"precpu_stats": map[string]any{"cpu_usage": map[string]any{"total_usage": 1000}, "system_cpu_usage": 4000, "online_cpus": 4},
				"memory_stats": map[string]any{"usage": 1024, "limit": 67108864},
				"pids_stats":   map[string]any{"current": 3},
			})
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

// Tests normally invoke the exact production run() through the existing helper.
// A separately built candidate may be supplied to exercise the actual executable;
// this is a test harness control, never a production Docker endpoint selector.
func dockerNativeCommand(ctx context.Context, args ...string) *exec.Cmd {
	if binary := os.Getenv("HAPPY_DOCKER_NATIVE_BINARY"); binary != "" {
		return exec.CommandContext(ctx, binary, args...)
	}
	prefix := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}
	return exec.CommandContext(ctx, os.Args[0], append(prefix, args...)...)
}

const dockerNativePassword = "synthetic native Docker owner fixture"

func dockerNativeEnrolled(t *testing.T, dir string) string {
	t.Helper()
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned Docker fixture","license":"CC0 fixture","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Owned Docker fixture"}, dockerNativePassword)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	if _, e = local.Execute(plan.ID, true); e != nil {
		local.Close()
		t.Fatal(e)
	}
	local.Close()
	g, e := core.Open(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	p, e := g.AuthenticateIdentity("startup-owner", dockerNativePassword, "docker-native-operator")
	if e != nil {
		t.Fatal(e)
	}
	return p.Actor
}
func dockerNativeOperatorInput(t *testing.T, dir string, engine *dockerNativeProtocolFixture) string {
	t.Helper()
	cert := engine.tls.Certificates[0]
	key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	files := map[string]string{"caFile": filepath.Join(dir, "docker-ca.pem"), "clientCertFile": filepath.Join(dir, "docker-client.pem"), "clientKeyFile": filepath.Join(dir, "docker-client.key")}
	for path, raw := range map[string][]byte{files["caFile"]: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[1]}), files["clientCertFile"]: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), files["clientKeyFile"]: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})} {
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	raw, _ := json.Marshal(map[string]any{"config": engine.config, "caFile": files["caFile"], "clientCertFile": files["clientCertFile"], "clientKeyFile": files["clientKeyFile"]})
	path := filepath.Join(dir, "docker-operator.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return path
}
func dockerNativeBind(t *testing.T) (string, string) {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(bind)
	return bind, "https://localhost:" + port
}
func dockerNativeStart(t *testing.T, dir, input string) (func(string, any) []byte, func()) {
	t.Helper()
	bind, origin := dockerNativeBind(t)
	tlsInput, _, roots := nativeManagementTLSFixture(t, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	args := []string{"--data=" + dir, "--listen=" + bind, "--management-origin=" + origin, "--management-tls-input=" + tlsInput}
	if input != "" {
		args = append(args, "--docker-input="+input)
	}
	cmd := dockerNativeCommand(ctx, args...)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	log, e := os.Create(filepath.Join(t.TempDir(), "docker-startup.log"))
	if e != nil {
		t.Fatal(e)
	}
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		log.Close()
		cancel()
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case e := <-done:
				if e != nil {
					raw, _ := os.ReadFile(log.Name())
					t.Error("production run exit", e, string(raw))
				}
			case <-time.After(4 * time.Second):
				cancel()
				<-done
				t.Error("production run did not shut down")
			}
			cancel()
			log.Close()
			listener, e := net.Listen("tcp4", bind)
			if e != nil {
				t.Error("management listener retained", e)
			} else {
				listener.Close()
			}
		})
	}
	t.Cleanup(stop)
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Jar: jar, Transport: transport, Timeout: 3 * time.Second}
	ready := false
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		res, e := client.Get(origin + "/api/auth/mode")
		if e == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		raw, _ := os.ReadFile(log.Name())
		t.Fatal("production Docker startup unavailable", string(raw))
	}
	stamp, owner := "", ""
	call := func(path string, v any) []byte {
		t.Helper()
		method := "GET"
		var body io.Reader
		if v != nil {
			method = "POST"
			raw, _ := json.Marshal(v)
			body = bytes.NewReader(raw)
		}
		r, _ := http.NewRequest(method, origin+path, body)
		r.Header.Set("Origin", origin)
		if v != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if stamp != "" {
			r.Header.Set("X-Happy-Session", stamp)
			r.Header.Set("X-Happy-Owner", owner)
		}
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		for _, cookie := range res.Cookies() {
			if !cookie.Secure {
				t.Fatal("insecure production cookie")
			}
		}
		raw, e := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if e != nil || res.StatusCode != 200 {
			t.Fatal(path, res.StatusCode, e, string(raw))
		}
		return raw
	}
	call("/api/login", map[string]string{"username": "startup-owner", "password": dockerNativePassword})
	var me struct{ Session struct{ Stamp string } }
	if json.Unmarshal(call("/api/account/me", nil), &me) != nil || me.Session.Stamp == "" {
		t.Fatal("formal session missing")
	}
	stamp = me.Session.Stamp
	var state struct {
		OwnerStamp string `json:"ownerStamp"`
	}
	if json.Unmarshal(call("/api/state", nil), &state) != nil || state.OwnerStamp == "" {
		t.Fatal("owner stamp missing")
	}
	owner = state.OwnerStamp
	return call, stop
}
func TestDockerActualProductionRunFormalOwnerLifecycleAndRestartLocked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	owner := dockerNativeEnrolled(t, dir)
	engine := newDockerNativeProtocolFixture(t)
	engine.config.OwnerID = owner
	input := dockerNativeOperatorInput(t, dir, engine)
	call, stop := dockerNativeStart(t, dir, "")
	var status core.DockerStatus
	if json.Unmarshal(call("/api/docker/status", map[string]any{}), &status) != nil || status.Available {
		t.Fatal("default Docker not off", status)
	}
	stop()
	engine.mu.Lock()
	paths := len(engine.paths)
	engine.mu.Unlock()
	if paths != 0 {
		t.Fatal("default startup contacted Engine")
	}
	call, stop = dockerNativeStart(t, dir, input)
	if json.Unmarshal(call("/api/docker/status", map[string]any{}), &status) != nil || !status.Available {
		t.Fatal("explicit manager unavailable", status)
	}
	engine.mu.Lock()
	paths = len(engine.paths)
	engine.mu.Unlock()
	if paths != 0 {
		t.Fatal("startup/status connected without inspect or approval")
	}
	var reviews []core.DockerReview
	var jobs []core.Job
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
		if json.Unmarshal(call("/api/docker/preview", core.DockerDraft{Operation: op, Target: "owned-container", Version: uint64(i)}), &review) != nil || review.ID == "" {
			t.Fatal("production preview")
		}
		var job core.Job
		if json.Unmarshal(call("/api/docker/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "native-approval-" + op + string(rune('a'+i)), "confirm": true}), &job) != nil || job.ID == "" {
			t.Fatal("production dispatch")
		}
		want := "succeeded"
		if i == 2 {
			want = "unknown"
		}
		until := time.Now().Add(3 * time.Second)
		settled := false
		for time.Now().Before(until) {
			var receipt core.DockerReceipt
			if json.Unmarshal(call("/api/docker/receipt", map[string]string{"planId": review.ID, "digest": review.Digest}), &receipt) != nil {
				t.Fatal("production original receipt")
			}
			if receipt.Job.Status == want {
				if receipt.Job.ID != job.ID || receipt.Job.Key != "" || receipt.ModuleVersion != uint64(i+1) {
					t.Fatal(receipt)
				}
				settled = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !settled {
			t.Fatal("production receipt did not reach", want)
		}
		reviews = append(reviews, review)
		jobs = append(jobs, job)
	}
	stop()
	engine.mu.Lock()
	paths = len(engine.paths)
	posts := engine.posts
	engine.mu.Unlock()
	if posts != 3 {
		t.Fatal("wrong production mutation count", posts)
	}
	call, stop = dockerNativeStart(t, dir, "")
	defer stop()
	if json.Unmarshal(call("/api/docker/status", map[string]any{}), &status) != nil || status.Available || status.Runtime != "restart_locked" || !status.Blocked || len(status.Receipts) != 3 {
		t.Fatal("restart silently adopted", status)
	}
	for i, review := range reviews {
		var receipt core.DockerReceipt
		if json.Unmarshal(call("/api/docker/receipt", map[string]string{"planId": review.ID, "digest": review.Digest}), &receipt) != nil || receipt.Job.ID != jobs[i].ID {
			t.Fatal("fresh session lost original evidence")
		}
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.paths) != paths || engine.posts != posts {
		t.Fatal("production restart contacted/replayed Engine")
	}
}

func TestDockerProductionAdmissionRejectsBootstrapWrongOwnerAndUnsafeCustody(t *testing.T) {
	for _, mode := range []string{"bootstrap", "wrong-owner", "public-input"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private-state")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			engine := newDockerNativeProtocolFixture(t)
			var before []byte
			if mode != "bootstrap" {
				owner := dockerNativeEnrolled(t, dir)
				engine.config.OwnerID = owner
				var e error
				before, e = os.ReadFile(filepath.Join(dir, "state.json"))
				if e != nil {
					t.Fatal(e)
				}
			}
			if mode == "wrong-owner" {
				engine.config.OwnerID = strings.Repeat("f", 64)
			}
			input := dockerNativeOperatorInput(t, dir, engine)
			if mode == "public-input" {
				if e := os.Chmod(input, 0644); e != nil {
					t.Fatal(e)
				}
			}
			tlsInput, _, _ := nativeManagementTLSFixture(t, dir)
			bind, origin := dockerNativeBind(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := dockerNativeCommand(ctx, "--data="+dir, "--listen="+bind, "--management-origin="+origin, "--management-tls-input="+tlsInput, "--docker-input="+input)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			out, e := cmd.CombinedOutput()
			want := "docker_owner_required"
			if mode == "public-input" {
				want = "docker_startup_unavailable"
			}
			if e == nil || !strings.Contains(string(out), want) {
				t.Fatal("production startup admission", mode, e, string(out))
			}
			after, readErr := os.ReadFile(filepath.Join(dir, "state.json"))
			if mode == "bootstrap" {
				if !os.IsNotExist(readErr) {
					t.Fatal("bootstrap startup wrote state", readErr)
				}
			} else if readErr != nil || !bytes.Equal(before, after) {
				t.Fatal("rejected startup changed saved state", readErr)
			}
			if _, e = os.Lstat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
				t.Fatal("Docker startup created fallback bootstrap credential")
			}
			engine.mu.Lock()
			paths := len(engine.paths)
			engine.mu.Unlock()
			if paths != 0 {
				t.Fatal("denied startup contacted Engine")
			}
			listener, e := net.Listen("tcp4", bind)
			if e != nil {
				t.Fatal("failed startup retained listener", e)
			}
			listener.Close()
		})
	}
}

func TestDockerActualProductionCloseCancelsAcceptedRequest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	owner := dockerNativeEnrolled(t, dir)
	engine := newDockerNativeProtocolFixture(t)
	engine.config.OwnerID = owner
	entered, closed := make(chan struct{}), make(chan struct{})
	engine.post = func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(closed) }
	input := dockerNativeOperatorInput(t, dir, engine)
	call, stop := dockerNativeStart(t, dir, input)
	var review core.DockerReview
	if json.Unmarshal(call("/api/docker/preview", core.DockerDraft{Operation: "docker.start", Target: "owned-container", Version: 0}), &review) != nil {
		t.Fatal("preview")
	}
	var job core.Job
	if json.Unmarshal(call("/api/docker/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "native-close-request", "confirm": true}), &job) != nil || job.ID == "" {
		t.Fatal("dispatch")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("approved POST not received")
	}
	stop()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("production Close retained daemon control connection")
	}
	call, stop = dockerNativeStart(t, dir, "")
	defer stop()
	var receipt core.DockerReceipt
	if json.Unmarshal(call("/api/docker/receipt", map[string]string{"planId": review.ID, "digest": review.Digest}), &receipt) != nil || receipt.Job.ID != job.ID || receipt.Job.Status != "unknown" {
		t.Fatal("Close claimed daemon work unexecuted or lost original evidence", receipt)
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if engine.posts != 1 || !engine.running {
		t.Fatal("Close invented inverse mutation/replay", engine.posts, engine.running)
	}
}

func TestDockerActualProductionSamplesOwnedResourcesWithoutMutation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	owner := dockerNativeEnrolled(t, dir)
	engine := newDockerNativeProtocolFixture(t)
	engine.config.OwnerID = owner
	engine.mu.Lock()
	engine.running = true
	engine.health = map[string]any{"Status": "unhealthy", "Log": []any{map[string]any{"Output": "probe-output-private-fixture"}}}
	engine.mu.Unlock()
	input := dockerNativeOperatorInput(t, dir, engine)
	call, stop := dockerNativeStart(t, dir, input)
	defer stop()
	raw := call("/api/docker/stats", map[string]string{"target": "owned-container"})
	var sample dockermanager.ResourceSample
	if json.Unmarshal(raw, &sample) != nil || sample.Target != "owned-container" || sample.MemoryUsageBytes == nil || *sample.MemoryUsageBytes != 1024 ||
		sample.MemoryLimitBytes == nil || *sample.MemoryLimitBytes != 67108864 || sample.PIDs == nil || *sample.PIDs != 3 || strings.Contains(string(raw), "raw-container-name") {
		t.Fatal("unexpected bounded sample", string(raw))
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil || data["cpuPercentHundredths"] != float64(10000) || data["healthStatus"] != "unhealthy" ||
		data["blockReadBytes"] != float64(2048) || data["blockWriteBytes"] != float64(32) || strings.Contains(string(raw), "block-internal-only") ||
		data["networkRxBytes"] != float64(750) || data["networkTxBytes"] != float64(0) || strings.Contains(string(raw), "private-interface") ||
		strings.Contains(string(raw), "second-interface") || strings.Contains(string(raw), "tx_errors") || strings.Contains(string(raw), "probe-output-private-fixture") || strings.Contains(string(raw), "cpu-internal-only") {
		t.Fatal("API must return bounded health and CPU without raw CPU fields or health log", string(raw))
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if engine.posts != 0 || len(engine.paths) != 5 || !strings.HasSuffix(engine.paths[2], "/stats?stream=false&one-shot=false") {
		t.Fatal("unexpected engine read or mutation", engine.paths)
	}
}
