// Package dockermanager implements only the documented Docker Engine v1.53
// Info/Inspect/Start/Stop operations against one operator-pinned mTLS endpoint.
// It never discovers an engine or accepts general daemon URLs/commands.
package dockermanager

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

var ErrPolicy = errors.New("docker_policy_invalid")
var ErrProtocol = errors.New("docker_protocol_invalid")
var ErrUnsafe = errors.New("docker_security_denied")
var ErrUnavailable = errors.New("docker_unavailable")
var ErrChanged = errors.New("docker_snapshot_changed")
var ErrClosed = errors.New("docker_closed")

const APIVersion = "1.53"

type Target struct {
	Name           string
	ContainerID    string
	ImageID        string
	RequiredLabels map[string]string
	SecuritySHA256 string
}
type Config struct {
	Name         string
	OwnerID      string
	Address      netip.AddrPort
	ServerName   string
	ServerSHA256 string
	EngineID     string
	Targets      []Target
}
type Descriptor struct {
	Name       string   `json:"name"`
	OwnerID    string   `json:"ownerId"`
	Binding    string   `json:"binding"`
	APIVersion string   `json:"apiVersion"`
	Targets    []Target `json:"targets"`
}
type Snapshot struct {
	Target         string    `json:"target"`
	ContainerID    string    `json:"containerId"`
	ImageID        string    `json:"imageId"`
	SecuritySHA256 string    `json:"securitySHA256"`
	Binding        string    `json:"binding"`
	StateSHA256    string    `json:"stateSHA256"`
	Running        bool      `json:"running"`
	Status         string    `json:"status"`
	ObservedAt     time.Time `json:"observedAt"`
}
type Outcome struct {
	Dispatched bool
	Verified   bool
	After      Snapshot
}
type Manager struct {
	mu         sync.Mutex
	config     Config
	descriptor Descriptor
	client     *http.Client
	stopClient *http.Client
	transport  *http.Transport
	life       context.Context
	cancel     context.CancelFunc
	closed     bool
	workers    sync.WaitGroup
	budget     chan struct{}
}

var namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)

func validHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' && c < 'a' || c > 'f' {
			return false
		}
	}
	return true
}
func Open(c Config, t *tls.Config) (*Manager, error) {
	if !namePattern.MatchString(c.Name) || !validHex(c.OwnerID, 64) || !c.Address.IsValid() || !c.Address.Addr().IsLoopback() && !c.Address.Addr().IsPrivate() || c.Address.Addr().Is4In6() || c.Address.Port() < 1024 || c.ServerName == "" || len(c.ServerName) > 253 || strings.ContainsAny(c.ServerName, "/:\r\n\x00") || !validHex(c.ServerSHA256, 64) || len(c.EngineID) < 1 || len(c.EngineID) > 128 || strings.ContainsAny(c.EngineID, "\r\n\x00") || len(c.Targets) < 1 || len(c.Targets) > 16 || t == nil || t.InsecureSkipVerify || t.RootCAs == nil || len(t.RootCAs.Subjects()) == 0 || len(t.Certificates) != 1 || len(t.Certificates[0].Certificate) == 0 || t.Certificates[0].PrivateKey == nil || t.GetClientCertificate != nil || t.GetCertificate != nil || t.GetConfigForClient != nil || t.VerifyConnection != nil || t.VerifyPeerCertificate != nil || t.ServerName != c.ServerName || t.MinVersion < tls.VersionTLS12 {
		return nil, ErrPolicy
	}
	seen := map[string]bool{}
	ids := map[string]bool{}
	targets := make([]Target, len(c.Targets))
	for i, x := range c.Targets {
		if !namePattern.MatchString(x.Name) || seen[x.Name] || !validHex(x.ContainerID, 64) || ids[x.ContainerID] || !strings.HasPrefix(x.ImageID, "sha256:") || !validHex(strings.TrimPrefix(x.ImageID, "sha256:"), 64) || !validHex(x.SecuritySHA256, 64) || len(x.RequiredLabels) < 1 || len(x.RequiredLabels) > 8 {
			return nil, ErrPolicy
		}
		seen[x.Name] = true
		ids[x.ContainerID] = true
		labels := map[string]string{}
		for k, v := range x.RequiredLabels {
			if !strings.HasPrefix(k, "io.happy.") || len(k) > 128 || len(v) < 1 || len(v) > 128 || strings.ContainsAny(k+v, "\r\n\x00") {
				return nil, ErrPolicy
			}
			labels[k] = v
		}
		x.RequiredLabels = labels
		targets[i] = x
	}
	c.Targets = targets
	tlsConfig := t.Clone()
	tlsConfig.RootCAs = t.RootCAs.Clone()
	tlsConfig.NextProtos = []string{"http/1.1"}
	tlsConfig.Certificates = append([]tls.Certificate(nil), t.Certificates...)
	tlsConfig.Certificates[0].Certificate = make([][]byte, len(t.Certificates[0].Certificate))
	for i, b := range t.Certificates[0].Certificate {
		tlsConfig.Certificates[0].Certificate[i] = append([]byte(nil), b...)
	}
	tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return ErrPolicy
		}
		sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
		if hex.EncodeToString(sum[:]) != c.ServerSHA256 {
			return ErrPolicy
		}
		return nil
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig, ForceAttemptHTTP2: false, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second, MaxConnsPerHost: 2}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != c.Address.String() {
			return nil, ErrPolicy
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", c.Address.String())
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Docker may use the full authorized grace before sending the stop reply.
	// Give only that POST header margin; the absolute deadline is unchanged.
	stopTransport := transport.Clone()
	stopTransport.ResponseHeaderTimeout = 5 * time.Second
	stopClient := &http.Client{Transport: stopTransport, CheckRedirect: client.CheckRedirect}
	life, cancel := context.WithCancel(context.Background())
	leaf := sha256.Sum256(tlsConfig.Certificates[0].Certificate[0])
	binding := digest(struct {
		Config       Config
		ClientSHA256 string
	}{c, hex.EncodeToString(leaf[:])})
	descriptor := Descriptor{Name: c.Name, OwnerID: c.OwnerID, Binding: binding, APIVersion: APIVersion, Targets: targets}
	return &Manager{config: c, descriptor: descriptor, client: client, stopClient: stopClient, transport: transport, life: life, cancel: cancel, budget: make(chan struct{}, 2)}, nil
}
func (m *Manager) Descriptor() Descriptor {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.descriptor
	d.Targets = append([]Target(nil), d.Targets...)
	for i := range d.Targets {
		x := map[string]string{}
		for k, v := range d.Targets[i].RequiredLabels {
			x[k] = v
		}
		d.Targets[i].RequiredLabels = x
	}
	return d
}
func (m *Manager) begin(parent context.Context) (context.Context, func(), error) {
	if parent == nil || parent.Err() != nil {
		return nil, nil, ErrUnavailable
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil, ErrClosed
	}
	m.workers.Add(1)
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	stop := context.AfterFunc(m.life, cancel)
	select {
	case m.budget <- struct{}{}:
	case <-ctx.Done():
		stop()
		cancel()
		m.workers.Done()
		return nil, nil, ErrUnavailable
	}
	return ctx, func() { <-m.budget; stop(); cancel(); m.workers.Done() }, nil
}
func (m *Manager) Close(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	m.cancel()
	m.transport.CloseIdleConnections()
	m.stopClient.CloseIdleConnections()
	m.mu.Unlock()
	done := make(chan struct{})
	go func() { m.workers.Wait(); close(done) }()
	select {
	case <-ctx.Done():
		return ErrUnavailable
	case <-done:
		return nil
	}
}
func (m *Manager) request(ctx context.Context, method, p string) ([]byte, int, error) {
	req, e := http.NewRequestWithContext(ctx, method, "https://"+m.config.Address.String()+p, nil)
	if e != nil {
		return nil, 0, ErrPolicy
	}
	req.Close = true
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	client := m.client
	if method == http.MethodPost && strings.HasSuffix(p, "/stop?t=3") {
		client = m.stopClient
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, 0, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Content-Range") != "" {
		return nil, resp.StatusCode, ErrProtocol
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if e != nil || len(raw) > 1<<20 {
		clear(raw)
		return nil, resp.StatusCode, ErrProtocol
	}
	if method == http.MethodGet && resp.Header.Get("Content-Type") != "application/json" {
		clear(raw)
		return nil, resp.StatusCode, ErrProtocol
	}
	return raw, resp.StatusCode, nil
}
func (m *Manager) target(name string) (Target, bool) {
	for _, t := range m.config.Targets {
		if t.Name == name {
			return t, true
		}
	}
	return Target{}, false
}
func (m *Manager) observeWithHealth(ctx context.Context, name string) (Snapshot, string, error) {
	target, ok := m.target(name)
	if !ok {
		return Snapshot{}, "", ErrPolicy
	}
	raw, status, e := m.request(ctx, "GET", "/v"+APIVersion+"/info")
	if e != nil || status != 200 {
		return Snapshot{}, "", ErrUnavailable
	}
	info, e := object(raw)
	clear(raw)
	if e != nil || info["ID"] != m.config.EngineID || info["OSType"] != "linux" {
		return Snapshot{}, "", ErrChanged
	}
	security, ok := info["SecurityOptions"].([]any)
	seccomp := false
	for _, v := range security {
		if v == "name=seccomp,profile=builtin" || v == "name=seccomp,profile=default" {
			seccomp = true
		}
	}
	if !ok || !seccomp {
		return Snapshot{}, "", ErrUnsafe
	}
	raw, status, e = m.request(ctx, "GET", "/v"+APIVersion+"/containers/"+target.ContainerID+"/json")
	if e != nil || status != 200 {
		return Snapshot{}, "", ErrUnavailable
	}
	defer clear(raw)
	inspect, e := object(raw)
	if e != nil {
		return Snapshot{}, "", e
	}
	sec, e := securityDigest(inspect)
	if e != nil {
		return Snapshot{}, "", e
	}
	if inspect["Id"] != target.ContainerID || inspect["Image"] != target.ImageID || sec != target.SecuritySHA256 {
		return Snapshot{}, "", ErrChanged
	}
	c := inspect["Config"].(map[string]any)
	labels, ok := c["Labels"].(map[string]any)
	if !ok {
		return Snapshot{}, "", ErrChanged
	}
	for k, v := range target.RequiredLabels {
		if labels[k] != v {
			return Snapshot{}, "", ErrChanged
		}
	}
	state, ok := inspect["State"].(map[string]any)
	if !ok || state["Paused"] != false || state["Restarting"] != false || state["Dead"] != false {
		return Snapshot{}, "", ErrUnsafe
	}
	running, ok := state["Running"].(bool)
	if !ok {
		return Snapshot{}, "", ErrProtocol
	}
	statusText, ok := state["Status"].(string)
	if !ok || running && statusText != "running" || !running && statusText != "created" && statusText != "exited" {
		return Snapshot{}, "", ErrUnsafe
	}
	return Snapshot{Target: name, ContainerID: target.ContainerID, ImageID: target.ImageID, SecuritySHA256: sec, Binding: m.descriptor.Binding, StateSHA256: stateApprovalDigest(state), Running: running, Status: statusText, ObservedAt: time.Now().UTC()}, observedEngineHealth(state, running), nil
}
func (m *Manager) observe(ctx context.Context, name string) (Snapshot, error) {
	snapshot, _, err := m.observeWithHealth(ctx, name)
	return snapshot, err
}

// Empty is unavailable, not healthy. Never pass through engine probe logs,
// check commands, failure counts or arbitrary status strings.
func observedEngineHealth(state map[string]any, running bool) string {
	if !running {
		return ""
	}
	health, _ := state["Health"].(map[string]any)
	switch code, _ := health["Status"].(string); code {
	case "starting", "healthy", "unhealthy":
		return code
	default:
		return ""
	}
}

func (m *Manager) Observe(ctx context.Context, target string) (Snapshot, error) {
	ctx, done, e := m.begin(ctx)
	if e != nil {
		return Snapshot{}, e
	}
	defer done()
	return m.observe(ctx, target)
}
func (m *Manager) Apply(ctx context.Context, before Snapshot, operation string, admit func() error) (Outcome, error) {
	out := Outcome{}
	if operation != "docker.start" && operation != "docker.stop" || admit == nil {
		return out, ErrPolicy
	}
	ctx, done, e := m.begin(ctx)
	if e != nil {
		return out, e
	}
	defer done()
	fresh, e := m.observe(ctx, before.Target)
	if e != nil {
		return out, e
	}
	if fresh.Binding != before.Binding || fresh.ContainerID != before.ContainerID || fresh.ImageID != before.ImageID || fresh.SecuritySHA256 != before.SecuritySHA256 || fresh.StateSHA256 != before.StateSHA256 || fresh.Running != before.Running {
		return out, ErrChanged
	}
	desired := operation == "docker.start"
	if fresh.Running == desired {
		return out, ErrChanged
	}
	if e = admit(); e != nil || ctx.Err() != nil {
		return out, ErrUnavailable
	}
	out.Dispatched = true
	verb := "start"
	suffix := ""
	if !desired {
		verb = "stop"
		suffix = "?t=3"
	}
	raw, status, e := m.request(ctx, "POST", "/v"+APIVersion+"/containers/"+before.ContainerID+"/"+verb+suffix)
	defer clear(raw)
	if e != nil || status != 204 || len(raw) != 0 {
		return out, ErrUnavailable
	}
	after, e := m.observe(ctx, before.Target)
	if e != nil || after.Running != desired {
		return out, ErrUnavailable
	}
	out.Verified = true
	out.After = after
	return out, nil
}

// Health probe history rolls even when the reviewed lifecycle and health are
// unchanged. Keep all other State and Health fields in the approval binding.
func stateApprovalDigest(state map[string]any) string {
	health, ok := state["Health"].(map[string]any)
	if !ok {
		return digest(state)
	}
	if _, ordinaryLog := health["Log"].([]any); !ordinaryLog {
		return digest(state)
	}
	approvalHealth := make(map[string]any, len(health)-1)
	for key, value := range health {
		if key != "Log" {
			approvalHealth[key] = value
		}
	}
	approvalState := make(map[string]any, len(state))
	for key, value := range state {
		approvalState[key] = value
	}
	approvalState["Health"] = approvalHealth
	return digest(approvalState)
}
