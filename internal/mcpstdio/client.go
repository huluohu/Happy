package mcpstdio

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"
)

var (
	tokenPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	// The gateway projects service identifiers and runtime tokens, not
	// display names, free text or paths. Retain future technical tokens.
	readServiceName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
	readServiceLabel = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
)

type Credential struct{ endpoint, token string }

func (Credential) String() string               { return "[private MCP credential]" }
func (Credential) GoString() string             { return "[private MCP credential]" }
func (Credential) Format(s fmt.State, _ rune)   { io.WriteString(s, "[private MCP credential]") }
func (Credential) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }
func validEndpoint(endpoint string) bool {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" || u.RawPath != "" || u.Path != "/api/mcp/read" {
		return false
	}
	host, port, e := net.SplitHostPort(u.Host)
	if e != nil || host != "127.0.0.1" {
		return false
	}
	n, e := strconv.Atoi(port)
	return e == nil && n >= 1024 && n <= 65535 && port == strconv.Itoa(n) && endpoint == "http://127.0.0.1:"+port+"/api/mcp/read"
}
func ParseCredential(raw []byte) (Credential, error) {
	if len(raw) > 4096 {
		return Credential{}, errUnavailable
	}
	v, e := strictJSON(raw)
	if e != nil {
		return Credential{}, errUnavailable
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 3 || !only(m, "version", "endpoint", "token") || m["version"] != json.Number("1") {
		return Credential{}, errUnavailable
	}
	endpoint, ok := m["endpoint"].(string)
	if !ok || !validEndpoint(endpoint) {
		return Credential{}, errUnavailable
	}
	token, ok := m["token"].(string)
	if !ok || !tokenPattern.MatchString(token) {
		return Credential{}, errUnavailable
	}
	return Credential{endpoint, token}, nil
}

type Client struct {
	mu         sync.Mutex
	credential Credential
	transport  *http.Transport
	http       *http.Client
	closed     bool
}

func (*Client) String() string             { return "[private MCP client]" }
func (*Client) Format(s fmt.State, _ rune) { io.WriteString(s, "[private MCP client]") }
func NewClient(c Credential) (*Client, error) {
	if !validEndpoint(c.endpoint) || !tokenPattern.MatchString(c.token) {
		return nil, errUnavailable
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192, ResponseHeaderTimeout: 2 * time.Second}
	return &Client{credential: c, transport: transport, http: &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) Read(ctx context.Context) (ReadResult, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ReadResult{}, errUnavailable
	}
	credential := c.credential
	c.mu.Unlock()
	req, e := http.NewRequestWithContext(ctx, "POST", credential.endpoint, bytes.NewBufferString("{}"))
	if e != nil {
		return ReadResult{}, errUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+credential.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	resp, e := c.http.Do(req)
	if e != nil {
		return ReadResult{}, errUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Cache-Control") != "no-store" {
		return ReadResult{}, errUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, (256<<10)+1))
	if e != nil || len(raw) > 256<<10 {
		return ReadResult{}, errUnavailable
	}
	return decodeReadResult(raw)
}
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	c.credential = Credential{}
	c.mu.Unlock()
	c.transport.CloseIdleConnections()
}
func decodeReadResult(raw []byte) (ReadResult, error) {
	v, e := strictJSON(raw)
	if e != nil {
		return ReadResult{}, errUnavailable
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 3 || !only(m, "configVersion", "services", "evidenceAt") {
		return ReadResult{}, errUnavailable
	}
	n, ok := m["configVersion"].(json.Number)
	if !ok || !integerID.MatchString(string(n)) {
		return ReadResult{}, errUnavailable
	}
	version, e := strconv.ParseUint(string(n), 10, 64)
	if e != nil || version > 1<<60 {
		return ReadResult{}, errUnavailable
	}
	stamp, ok := m["evidenceAt"].(string)
	if !ok {
		return ReadResult{}, errUnavailable
	}
	at, e := time.Parse(time.RFC3339Nano, stamp)
	if e != nil || at.IsZero() {
		return ReadResult{}, errUnavailable
	}
	rows, ok := m["services"].([]any)
	if !ok || len(rows) > 32 {
		return ReadResult{}, errUnavailable
	}
	result := ReadResult{ConfigVersion: version, EvidenceAt: at, Services: []Service{}}
	last := ""
	for _, row := range rows {
		obj, ok := row.(map[string]any)
		if !ok || len(obj) != 4 || !only(obj, "name", "kind", "enabled", "runtime") {
			return ReadResult{}, errUnavailable
		}
		name, nok := obj["name"].(string)
		kind, kok := obj["kind"].(string)
		enabled, eok := obj["enabled"].(bool)
		runtime, rok := obj["runtime"].(string)
		if !nok || !kok || !eok || !rok || name <= last || !readServiceName.MatchString(name) || !readServiceLabel.MatchString(kind) || !readServiceLabel.MatchString(runtime) {
			return ReadResult{}, errUnavailable
		}
		last = name
		result.Services = append(result.Services, Service{name, kind, enabled, runtime})
	}
	return result, nil
}
