// Package ddnscloudflare implements the fixed Cloudflare DNS record protocol.
// Callers must separately authorize each read/write and durably fence unknown
// writes. This package supplies no authorization, CAS, retries or receipts.
package ddnscloudflare

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/net/idna"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

var (
	ErrInvalid = errors.New("cloudflare_invalid")
	ErrRead    = errors.New("cloudflare_read_failed")
	// ErrUnknown means an attempted PATCH may have changed the remote record.
	// Even a later matching Read cannot establish that this operation succeeded.
	ErrUnknown = errors.New("cloudflare_outcome_unknown")
)

const origin = "https://api.cloudflare.com/client/v4"
const maxBody = 64 * 1024

// Record identifies exactly one pre-existing DNS-only A or AAAA record.
// IDs and DNS names must already be canonical ASCII; Unicode is not normalized.
type Record struct{ ZoneID, RecordID, Name, Type string }

// Snapshot is current provider evidence, not an operation receipt or CAS token.
type Snapshot struct {
	Record  Record
	Content string
}

// Client retains the caller's token in private memory. It is not a vault; Go
// does not guarantee erasure. No token or remote error body is returned/logged.
type Client struct {
	token string
	http  *http.Client
}

func (c Client) Format(s fmt.State, verb rune) { _, _ = io.WriteString(s, "CloudflareClient") }
func New(token string) (*Client, error) {
	if len(token) == 0 || len(token) > 4096 {
		return nil, ErrInvalid
	}
	for _, b := range []byte(token) {
		if b < 33 || b > 126 {
			return nil, ErrInvalid
		}
	}
	tr := &http.Transport{Proxy: nil, DisableCompression: true, MaxResponseHeaderBytes: 8192, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second, MaxIdleConns: 2, MaxIdleConnsPerHost: 2}
	return &Client{token: token, http: &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRead }}}, nil
}

// CloseIdleConnections releases idle transport resources, but does not revoke
// authorization or cancel in-flight operations. Callers own their contexts.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, b := range s {
		if !(b >= 'a' && b <= 'f' || b >= '0' && b <= '9') {
			return false
		}
	}
	return true
}
func validRecord(r Record) bool {
	if !validID(r.ZoneID) || !validID(r.RecordID) || (r.Type != "A" && r.Type != "AAAA") || len(r.Name) == 0 || len(r.Name) > 253 {
		return false
	}
	ascii, err := idna.Lookup.ToASCII(r.Name)
	if err != nil || ascii != r.Name {
		return false
	}
	for _, label := range strings.Split(r.Name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, b := range label {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return false
			}
		}
	}
	return true
}
func validContent(r Record, s string) bool {
	ip, e := netip.ParseAddr(s)
	return e == nil && ip.Zone() == "" && !ip.Is4In6() && ip.String() == s && ((r.Type == "A" && ip.Is4()) || (r.Type == "AAAA" && ip.Is6()))
}
func (c *Client) valid(ctx context.Context, r Record) bool {
	return c != nil && c.http != nil && c.token != "" && ctx != nil && ctx.Err() == nil && validRecord(r)
}
func (c *Client) Read(ctx context.Context, r Record) (Snapshot, error) {
	if !c.valid(ctx, r) {
		return Snapshot{}, ErrInvalid
	}
	return c.request(ctx, r, "GET", "")
}

// Update performs exactly one content-only PATCH. It does not read first or
// infer no-op: preview/admission and any explicit readback belong to the caller.
// Remote concurrent edits can race with this unconditional API operation.
func (c *Client) Update(ctx context.Context, r Record, content string) (Snapshot, error) {
	if !c.valid(ctx, r) || !validContent(r, content) {
		return Snapshot{}, ErrInvalid
	}
	return c.request(ctx, r, "PATCH", content)
}
func (c *Client) request(ctx context.Context, r Record, method, content string) (Snapshot, error) {
	failure := ErrRead
	if method == "PATCH" {
		failure = ErrUnknown
	}
	var body io.Reader
	if method == "PATCH" {
		b, _ := json.Marshal(struct {
			Content string `json:"content"`
		}{content})
		body = bytes.NewReader(b)
	}
	q, e := http.NewRequestWithContext(ctx, method, origin+"/zones/"+r.ZoneID+"/dns_records/"+r.RecordID, body)
	if e != nil {
		return Snapshot{}, ErrInvalid
	}
	q.Header.Set("Authorization", "Bearer "+c.token)
	q.Header.Set("Accept", "application/json")
	if body != nil {
		q.Header.Set("Content-Type", "application/json")
	}
	// No Idempotency-Key and PATCH is not replayable by net/http's retry rule.
	resp, e := c.http.Do(q)
	if e != nil {
		return Snapshot{}, failure
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" {
		return Snapshot{}, failure
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if e != nil || len(b) > maxBody {
		return Snapshot{}, failure
	}
	got, e := decode(b, r)
	if e != nil || (method == "PATCH" && got.Content != content) {
		return Snapshot{}, failure
	}
	return got, nil
}
func decode(b []byte, r Record) (Snapshot, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	value, e := uniqueValue(d, 0)
	if e != nil {
		return Snapshot{}, ErrRead
	}
	if _, e = d.Token(); e != io.EOF {
		return Snapshot{}, ErrRead
	}
	obj, ok := value.(map[string]any)
	if !ok || obj["success"] != true {
		return Snapshot{}, ErrRead
	}
	errs, ok := obj["errors"].([]any)
	if !ok || len(errs) != 0 {
		return Snapshot{}, ErrRead
	}
	result, ok := obj["result"].(map[string]any)
	if !ok || result["id"] != r.RecordID || result["name"] != r.Name || result["type"] != r.Type || result["proxied"] != false {
		return Snapshot{}, ErrRead
	}
	content, ok := result["content"].(string)
	if !ok || !validContent(r, content) {
		return Snapshot{}, ErrRead
	}
	return Snapshot{Record: r, Content: content}, nil
}

// Bound nesting and reject duplicate JSON keys, including ignored vendor fields.
// Unknown noncritical vendor fields are allowed, but never returned to callers.
func uniqueValue(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, ErrRead
	}
	t, e := d.Token()
	if e != nil {
		return nil, e
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	switch delim {
	case '{':
		m := make(map[string]any)
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return nil, e
			}
			key, ok := k.(string)
			if !ok {
				return nil, ErrRead
			}
			if _, exists := m[key]; exists {
				return nil, ErrRead
			}
			v, e := uniqueValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			m[key] = v
		}
		end, e := d.Token()
		if e != nil || end != json.Delim('}') {
			return nil, ErrRead
		}
		return m, nil
	case '[':
		a := make([]any, 0)
		for d.More() {
			v, e := uniqueValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			a = append(a, v)
		}
		end, e := d.Token()
		if e != nil || end != json.Delim(']') {
			return nil, ErrRead
		}
		return a, nil
	}
	return nil, ErrRead
}
