package core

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
	"fmt"
	"happy.local/happy/internal/dockermanager"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func dockerInspectFixture(running bool) map[string]any {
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
func dockerTLSFixture(t *testing.T) (tls.Certificate, *tls.Config, *x509.CertPool) {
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

type dockerProtocolFixture struct {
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

func newDockerProtocolFixture(t *testing.T) *dockerProtocolFixture {
	t.Helper()
	serverCert, clientTLS, pool := dockerTLSFixture(t)
	f := &dockerProtocolFixture{tls: clientTLS, inspect: dockerInspectFixture(false)}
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
			v := dockerInspectFixture(f.running)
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

func dockerGatewayFixture(t *testing.T) (*Gateway, Principal, *dockerProtocolFixture) {
	t.Helper()
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	f := newDockerProtocolFixture(t)
	f.config.OwnerID = p.Actor
	dir := localPrivateDir(t)
	cert := f.tls.Certificates[0]
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[1]})
	client := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	inputs := map[string]string{"caFile": filepath.Join(dir, "ca.pem"), "clientCertFile": filepath.Join(dir, "client.pem"), "clientKeyFile": filepath.Join(dir, "client.key")}
	for path, raw := range map[string][]byte{inputs["caFile"]: ca, inputs["clientCertFile"]: client, inputs["clientKeyFile"]: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})} {
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	clear(key)
	raw, e := json.Marshal(map[string]any{"config": f.config, "caFile": inputs["caFile"], "clientCertFile": inputs["clientCertFile"], "clientKeyFile": inputs["clientKeyFile"]})
	if e != nil {
		t.Fatal(e)
	}
	inputPath := filepath.Join(dir, "docker.json")
	if e = os.WriteFile(inputPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	m, e := OpenDockerManager(inputPath)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.ConfigureDocker(m); e != nil {
		_ = m.Close(context.Background())
		t.Fatal(e)
	}
	return g, p, f
}
func dockerWaitReceipt(t *testing.T, g *Gateway, p Principal, review DockerReview, status string) DockerReceipt {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		r, e := g.DockerReceipt(p, review.ID, review.Digest)
		if e != nil {
			t.Fatal(e)
		}
		if r.Job.Status == status {
			return r
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("Docker original receipt did not reach", status)
	return DockerReceipt{}
}
func TestDockerFormalOwnerApprovedProtocolLifecycleReceiptAndRestartNoReplay(t *testing.T) {
	g, p, f := dockerGatewayFixture(t)
	review, e := g.PreviewDocker(t.Context(), p, DockerDraft{Operation: "docker.start", Target: "owned-container", Version: 0})
	if e != nil {
		t.Fatal(e)
	}
	if f.posts != 0 {
		t.Fatal("preview mutated daemon")
	}
	if _, e = g.ExecuteDocker(t.Context(), p, review.ID, strings.Repeat("f", 64), "docker-bad-digest"); e == nil {
		t.Fatal("wrong approval digest accepted")
	}
	job, e := g.ExecuteDocker(t.Context(), p, review.ID, review.Digest, "docker-start-once")
	if e != nil {
		t.Fatal(e)
	}
	receipt := dockerWaitReceipt(t, g, p, review, "succeeded")
	if receipt.Job.ID != job.ID || receipt.Job.Key != "" || receipt.After == nil || !receipt.After.Running {
		t.Fatal(receipt)
	}
	if g.state.Schema != dockerFeatureSchema || !supportedStateSchema(dockerFeatureSchema) || !supportedStateSchema(cloudflareDNSSchema) || supportedStateSchema(37) {
		t.Fatal("bad explicit schema33")
	}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{"PATH=/usr/bin", "BEGIN PRIVATE KEY", "client.key", "https://"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("private input leaked", secret)
		}
	}
	stop, e := g.PreviewDocker(t.Context(), p, DockerDraft{Operation: "docker.stop", Target: "owned-container", Version: 1})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDocker(t.Context(), p, stop.ID, stop.Digest, "docker-stop-once"); e != nil {
		t.Fatal(e)
	}
	dockerWaitReceipt(t, g, p, stop, "succeeded")
	path, policy := g.path, g.accountPolicy
	g.Close()
	reopened, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "docker-return")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(fresh); e != nil {
		t.Fatal(e)
	}
	r, e := reopened.DockerReceipt(fresh, review.ID, review.Digest)
	if e != nil || r.Job.ID != job.ID {
		t.Fatal(r, e)
	}
	status, e := reopened.DockerStatus(fresh)
	if e != nil || status.Available || status.Runtime != "restart_locked" {
		t.Fatal(status, e)
	}
	f.mu.Lock()
	posts := f.posts
	f.mu.Unlock()
	if posts != 2 {
		t.Fatal("restart replay", posts)
	}
}
func TestDockerAcceptedEOFRemainsUnknownAndBlocksReplayAcrossReopen(t *testing.T) {
	g, p, f := dockerGatewayFixture(t)
	f.post = func(w http.ResponseWriter, r *http.Request) {
		conn, _, e := w.(http.Hijacker).Hijack()
		if e == nil {
			_ = conn.Close()
		}
	}
	review, e := g.PreviewDocker(t.Context(), p, DockerDraft{Operation: "docker.start", Target: "owned-container"})
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteDocker(t.Context(), p, review.ID, review.Digest, "docker-lost-once")
	if e != nil {
		t.Fatal(e)
	}
	r := dockerWaitReceipt(t, g, p, review, "unknown")
	if r.Job.Code != "docker_outcome_unknown" || r.Job.ID != job.ID {
		t.Fatal(r)
	}
	if _, e = g.PreviewDocker(t.Context(), p, DockerDraft{Operation: "docker.stop", Target: "owned-container", Version: 1}); e == nil {
		t.Fatal("unknown allowed a replacement operation")
	}
	path, policy := g.path, g.accountPolicy
	g.Close()
	reopened, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "docker-return-unknown")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(fresh); e != nil {
		t.Fatal(e)
	}
	r, e = reopened.DockerReceipt(fresh, review.ID, review.Digest)
	if e != nil || r.Job.Status != "unknown" {
		t.Fatal(r, e)
	}
	f.mu.Lock()
	posts := f.posts
	f.mu.Unlock()
	if posts != 1 {
		t.Fatal("unknown replayed", posts)
	}
}

func dockerFreshOwner(t *testing.T, g *Gateway) Principal {
	t.Helper()
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "docker-fresh-read")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestDockerRevokeAfterAcceptedPostRetainsUnknownOriginalReceipt(t *testing.T) {
	g, p, f := dockerGatewayFixture(t)
	defer g.Close()
	entered := make(chan struct{})
	closed := make(chan struct{})
	f.post = func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(closed) }
	review, e := g.PreviewDocker(t.Context(), p, DockerDraft{"docker.start", "owned-container", 0})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDocker(t.Context(), p, review.ID, review.Digest, "revoke-after-post"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("POST did not arrive")
	}
	g.RevokeAccountSession(p)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("revoked operation network lease remained")
	}
	if _, e = g.DockerReceipt(p, review.ID, review.Digest); e == nil {
		t.Fatal("revoked owner still authorized")
	}
	fresh := dockerFreshOwner(t, g)
	r := dockerWaitReceipt(t, g, fresh, review, "unknown")
	if r.Job.Code != "docker_outcome_unknown" {
		t.Fatal(r)
	}
	f.mu.Lock()
	posts := f.posts
	running := f.running
	f.mu.Unlock()
	if posts != 1 || !running {
		t.Fatal("revocation invented inverse action", posts, running)
	}
}
func TestDockerCancelUnsubmittedAndExpiredApprovalNeverDispatch(t *testing.T) {
	for _, mode := range []string{"cancel", "expire"} {
		t.Run(mode, func(t *testing.T) {
			g, p, f := dockerGatewayFixture(t)
			defer g.Close()
			review, e := g.PreviewDocker(t.Context(), p, DockerDraft{"docker.start", "owned-container", 0})
			if e != nil {
				t.Fatal(e)
			}
			if mode == "cancel" {
				if e = g.CancelDocker(p, review.ID); e != nil {
					t.Fatal(e)
				}
			} else {
				g.mu.Lock()
				g.docker.plans[review.ID].review.Expires = g.now().Add(-time.Second)
				g.mu.Unlock()
			}
			if _, e = g.ExecuteDocker(t.Context(), p, review.ID, review.Digest, "cancelled-or-expired"); e == nil {
				t.Fatal("non-live approval accepted")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.posts != 0 {
				t.Fatal("unapproved daemon mutation")
			}
		})
	}
}
func TestDockerPersistenceWindowsFenceAndRestartNoReplay(t *testing.T) {
	for _, at := range []int{1, 2} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("save%d-after%v", at, after), func(t *testing.T) {
				g, p, f := dockerGatewayFixture(t)
				review, e := g.PreviewDocker(t.Context(), p, DockerDraft{"docker.start", "owned-container", 0})
				if e != nil {
					t.Fatal(e)
				}
				g.mu.Lock()
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				g.mu.Unlock()
				job, e := g.ExecuteDocker(t.Context(), p, review.ID, review.Digest, "fault-window")
				if at == 1 && (e == nil || job.Status != "unknown") {
					t.Fatal("intent uncertainty not retained", job, e)
				}
				until := time.Now().Add(3 * time.Second)
				for time.Now().Before(until) {
					g.mu.Lock()
					blocked := g.state.WriteBlocked
					g.mu.Unlock()
					if blocked {
						break
					}
					time.Sleep(time.Millisecond)
				}
				g.mu.Lock()
				blocked := g.state.WriteBlocked
				g.mu.Unlock()
				if !blocked {
					t.Fatal("write failure did not fence")
				}
				if _, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fault-login"); e == nil {
					t.Fatal("fresh login bypassed write fence")
				}
				path, policy := g.path, g.accountPolicy
				g.Close()
				reopened, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				fresh := dockerFreshOwner(t, reopened)
				r, e := reopened.DockerReceipt(fresh, review.ID, review.Digest)
				switch {
				case at == 1 && !after:
					if e == nil {
						t.Fatal("invented receipt for non-durable intent")
					}
				case at == 2 && after:
					if e != nil || r.Job.Status != "succeeded" {
						t.Fatal("lost durable success", r, e)
					}
				default:
					if e != nil || r.Job.Status != "unknown" || r.Job.Code != "interrupted" {
						t.Fatal("lost durable interrupted intent", r, e)
					}
				}
				f.mu.Lock()
				posts := f.posts
				f.mu.Unlock()
				expected := 1
				if at == 1 {
					expected = 0
				}
				if posts != expected {
					t.Fatal("replayed uncertain mutation", posts, expected)
				}
			})
		}
	}
}

func TestDockerStrictStateReceiptAndExplicitSchema(t *testing.T) {
	g, p, _ := dockerGatewayFixture(t)
	defer g.Close()
	review, e := g.PreviewDocker(t.Context(), p, DockerDraft{"docker.start", "owned-container", 0})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDocker(t.Context(), p, review.ID, review.Digest, "strict-original"); e != nil {
		t.Fatal(e)
	}
	dockerWaitReceipt(t, g, p, review, "succeeded")
	g.mu.Lock()
	state := clone(g.state)
	g.mu.Unlock()
	if e = validateDockerState(state); e != nil {
		t.Fatal(e)
	}
	for _, schema := range []int{0, 13, 14, 15, 29, 30, 37} {
		s := clone(state)
		s.Schema = schema
		raiseStateFeatureSchema(&s)
		if s.Schema != schema || supportedStateSchema(schema) {
			t.Fatal("unsupported schema promoted", schema, s.Schema)
		}
	}
	for _, mode := range []string{"revision-gap", "duplicate-job", "actor", "after-scope", "unknown-op"} {
		t.Run(mode, func(t *testing.T) {
			s := clone(state)
			switch mode {
			case "revision-gap":
				s.Docker.Version++
			case "duplicate-job":
				s.Jobs = append(s.Jobs, s.Jobs[len(s.Jobs)-1])
			case "actor":
				s.Docker.Records[0].OwnerID = strings.Repeat("f", 64)
			case "after-scope":
				s.Docker.Records[0].After.Binding = strings.Repeat("e", 64)
			case "unknown-op":
				s.Jobs[0].Operation = "docker.exec"
			}
			if validateDockerState(s) == nil {
				t.Fatal("invalid Docker state accepted", mode)
			}
		})
	}
	raw, _ := json.Marshal(state.Jobs[len(state.Jobs)-1])
	for _, field := range []string{`"extra":true,`, `"Operation":"docker.stop",`, `"operation":"docker.exec",`} {
		bad := append([]byte("{"+field), raw[1:]...)
		var j Job
		if json.Unmarshal(bad, &j) == nil {
			t.Fatal("open Docker job decoder", string(bad))
		}
	}
}

func TestDockerOtherOwnerAndScopedActorCannotReadOrExecute(t *testing.T) {
	g, p, _ := dockerGatewayFixture(t)
	defer g.Close()
	for _, account := range []AccountDraft{{Operation: "create", Username: "docker-other-owner", DisplayName: "Other owner", Role: "owner"}, {Operation: "create", Username: "docker-scoped-viewer", DisplayName: "Scoped viewer", Role: "viewer", Scoped: true, ServiceNames: []string{}}} {
		review, e := g.PreviewAccountCredential(p, account, "synthetic persistent identity fixture", newSyntheticSecret)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.ExecuteAccountChange(p, review.ID, "docker-create-"+account.Username); e != nil {
			t.Fatal(e)
		}
	}
	review, e := g.PreviewDocker(t.Context(), p, DockerDraft{"docker.start", "owned-container", 0})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDocker(t.Context(), p, review.ID, review.Digest, "private-docker-job"); e != nil {
		t.Fatal(e)
	}
	receipt := dockerWaitReceipt(t, g, p, review, "succeeded")
	for _, name := range []string{"docker-other-owner", "docker-scoped-viewer"} {
		actor, e := g.AuthenticateIdentity(name, newSyntheticSecret, "docker-foreign-"+name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.IssueManagementSession(actor); e != nil {
			t.Fatal(e)
		}
		if _, e = g.DockerReceipt(actor, review.ID, review.Digest); e == nil {
			t.Fatal("foreign actor read original receipt")
		}
		if _, e = g.InspectDocker(t.Context(), actor, "owned-container"); e == nil {
			t.Fatal("foreign actor connected to engine")
		}
		if _, e = g.ExecuteDocker(t.Context(), actor, review.ID, review.Digest, "private-docker-job"); e == nil {
			t.Fatal("foreign actor reused approval")
		}
		state, e := g.PublicState(actor)
		if e != nil {
			t.Fatal(e)
		}
		raw, _ := json.Marshal(state)
		if bytes.Contains(raw, []byte(receipt.Job.ID)) || bytes.Contains(raw, []byte(review.Digest)) {
			t.Fatal("foreign state disclosed private Docker evidence")
		}
		page, e := g.QueryAudit(actor, AuditQuery{})
		if e != nil {
			t.Fatal(e)
		}
		raw, _ = json.Marshal(page)
		if bytes.Contains(raw, []byte(receipt.Job.ID)) || bytes.Contains(raw, []byte(review.Digest)) {
			t.Fatal("foreign audit disclosed private Docker evidence")
		}
	}
}

func TestDockerStartupOwnerAdmissionPrecedesStartupCallbackAndStateRewrite(t *testing.T) {
	g, p, f := dockerGatewayFixture(t)
	review, e := g.PreviewDocker(t.Context(), p, DockerDraft{"docker.start", "owned-container", 0})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDocker(t.Context(), p, review.ID, review.Digest, "startup-owner-ledger"); e != nil {
		t.Fatal(e)
	}
	dockerWaitReceipt(t, g, p, review, "succeeded")
	path := g.path
	g.Close()
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	f.config.OwnerID = strings.Repeat("f", 64)
	m, e := dockermanager.Open(f.config, f.tls)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close(context.Background())
	called := false
	if reopened, e := OpenWithOptions(path, OpenOptions{DockerManager: m, StartupCheck: func(mode string) error { called = true; return nil }}); e == nil || e.Error() != "docker_owner_required" {
		if reopened != nil {
			reopened.Close()
		}
		t.Fatal("wrong owner admitted", e)
	}
	if called {
		t.Fatal("untrusted Docker owner reached startup credential/listener callback")
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("failed admission rewrote state", e)
	}
}
