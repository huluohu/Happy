package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"sync"
	"unicode/utf8"

	"happy.local/happy/internal/ddnscloudflare"
	"happy.local/happy/internal/jsonbound"
)

// CloudflareDNSCredentialRef is a non-secret, locally installed scope, not
// proof of provider permission or authority to send a request.
type CloudflareDNSCredentialRef struct {
	Ref    string `json:"ref"`
	ZoneID string `json:"zoneId"`
}

// CloudflareDNSCredentials is a sealed owner-private startup snapshot. Copies
// share lifetime state; zero values cannot supply credentials. Borrowed handles
// cannot detach clients. Close denies new calls, cancels and joins active calls,
// and only then releases clients. Already sent remote writes cannot be undone.
// No startup network requests are made.
type CloudflareDNSCredentials struct{ state *cloudflareDNSCredentialState }
type cloudflareDNSCredentialState struct {
	mu          sync.Mutex
	closed      bool
	incarnation string
	entries     map[string]cloudflareDNSCredentialEntry
	lifetime    context.Context
	cancel      context.CancelFunc
	active      sync.WaitGroup
	done        chan struct{}
}
type cloudflareDNSCredentialEntry struct {
	zone   string
	client cloudflareDNSCredentialClient
	handle *cloudflareDNSCredentialHandle
}

// This private interface permits isolated in-package lifecycle tests only.
// Production loading installs only the fixed-origin reviewed adapter.
type cloudflareDNSCredentialClient interface {
	Read(context.Context, ddnscloudflare.Record) (ddnscloudflare.Snapshot, error)
	Update(context.Context, ddnscloudflare.Record, string) (ddnscloudflare.Snapshot, error)
	CloseIdleConnections()
}
type cloudflareDNSCredentialHandle struct {
	state *cloudflareDNSCredentialState
	ref   string
	zone  string
}

func (cloudflareDNSCredentialHandle) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Cloudflare DNS handle]")
}
func (cloudflareDNSCredentialHandle) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }
func (h *cloudflareDNSCredentialHandle) Read(ctx context.Context, r ddnscloudflare.Record) (ddnscloudflare.Snapshot, error) {
	return h.call(ctx, r, "", false)
}
func (h *cloudflareDNSCredentialHandle) Update(ctx context.Context, r ddnscloudflare.Record, content string) (ddnscloudflare.Snapshot, error) {
	return h.call(ctx, r, content, true)
}
func (h *cloudflareDNSCredentialHandle) call(ctx context.Context, r ddnscloudflare.Record, content string, write bool) (ddnscloudflare.Snapshot, error) {
	bad := func() (ddnscloudflare.Snapshot, error) {
		return ddnscloudflare.Snapshot{}, fail("cloudflare_credentials_unavailable")
	}
	if h == nil || h.state == nil || ctx == nil || ctx.Err() != nil || r.ZoneID != h.zone {
		return bad()
	}
	s := h.state
	s.mu.Lock()
	entry, ok := s.entries[h.ref]
	if s.closed || !ok || entry.zone != h.zone || ctx.Err() != nil {
		s.mu.Unlock()
		return bad()
	}
	// Deriving from snapshot lifetime makes Close cancellation synchronous for
	// every registered call. The request context independently cancels the child.
	var opctx context.Context
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); ok {
		opctx, cancel = context.WithDeadline(s.lifetime, deadline)
	} else {
		opctx, cancel = context.WithCancel(s.lifetime)
	}
	stop := context.AfterFunc(ctx, cancel)
	if ctx.Err() != nil {
		cancel()
	}
	s.active.Add(1)
	s.mu.Unlock()
	defer s.active.Done()
	defer cancel()
	defer stop()
	if write {
		return entry.client.Update(opctx, r, content)
	}
	return entry.client.Read(opctx, r)
}

func (CloudflareDNSCredentials) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Cloudflare DNS credentials]")
}
func (CloudflareDNSCredentials) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

// LoadCloudflareDNSCredentials reads only the explicit owner-private file.
// Invalid files fail the entire snapshot, with fixed errors and no path/token.
func LoadCloudflareDNSCredentials(path string) (*CloudflareDNSCredentials, error) {
	bad := func() (*CloudflareDNSCredentials, error) { return nil, fail("cloudflare_credentials_unavailable") }
	raw, e := readLocalPrivateInput(path, 80<<10)
	if e != nil {
		return bad()
	}
	defer clear(raw)
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return bad()
	}
	var fields map[string]json.RawMessage
	if strictObject(raw, map[string]bool{"version": true, "credentials": true}, &fields) != nil {
		return bad()
	}
	defer func() {
		for _, b := range fields {
			clear(b)
		}
	}()
	var version string
	if len(fields) != 2 || json.Unmarshal(fields["version"], &version) != nil || version != "cloudflare-token-v1" {
		return bad()
	}
	var items []json.RawMessage
	defer func() {
		for _, b := range items {
			clear(b)
		}
	}()
	if json.Unmarshal(fields["credentials"], &items) != nil || len(items) < 1 || len(items) > 16 {
		return bad()
	}
	lifetime, cancel := context.WithCancel(context.Background())
	out := &CloudflareDNSCredentials{state: &cloudflareDNSCredentialState{entries: map[string]cloudflareDNSCredentialEntry{}, lifetime: lifetime, cancel: cancel, done: make(chan struct{})}}
	success := false
	defer func() {
		if !success {
			out.Close()
		}
	}()
	for _, item := range items {
		ref, zone, client, e := parseCloudflareDNSCredential(item)
		if e != nil {
			return bad()
		}
		if _, exists := out.state.entries[ref]; exists {
			client.CloseIdleConnections()
			return bad()
		}
		out.state.entries[ref] = cloudflareDNSCredentialEntry{zone: zone, client: client, handle: &cloudflareDNSCredentialHandle{state: out.state, ref: ref, zone: zone}}
	}
	var random [24]byte
	if _, e = rand.Read(random[:]); e != nil {
		return bad()
	}
	out.state.incarnation = hex.EncodeToString(random[:])
	clear(random[:])
	success = true
	return out, nil
}

func parseCloudflareDNSCredential(raw []byte) (string, string, *ddnscloudflare.Client, error) {
	bad := func() (string, string, *ddnscloudflare.Client, error) {
		return "", "", nil, fail("cloudflare_credentials_unavailable")
	}
	var fields map[string]json.RawMessage
	if strictObject(raw, map[string]bool{"ref": true, "zoneId": true, "token": true}, &fields) != nil {
		return bad()
	}
	defer func() {
		for _, b := range fields {
			clear(b)
		}
	}()
	if len(fields) != 3 {
		return bad()
	}
	var ref, zone, token string
	if json.Unmarshal(fields["ref"], &ref) != nil || json.Unmarshal(fields["zoneId"], &zone) != nil || json.Unmarshal(fields["token"], &token) != nil || !validCloudflareDNSCredentialRef(ref) || !validCloudflareDNSCredentialZone(zone) {
		return bad()
	}
	client, e := ddnscloudflare.New(token)
	if e != nil {
		return bad()
	}
	// Decoder and adapter strings cannot be physically erased. Owned byte
	// buffers are cleared as hygiene; no complete memory erasure is promised.
	return ref, zone, client, nil
}
func validCloudflareDNSCredentialRef(ref string) bool {
	if len(ref) < 1 || len(ref) > 32 || ref[0] < 'a' || ref[0] > 'z' {
		return false
	}
	for _, c := range ref {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
func validCloudflareDNSCredentialZone(zone string) bool {
	if len(zone) != 32 {
		return false
	}
	for _, c := range zone {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
func (c *CloudflareDNSCredentials) resolveCloudflareDNSCredential(ctx context.Context, ref, zoneID string) (*cloudflareDNSCredentialHandle, string, error) {
	bad := func() (*cloudflareDNSCredentialHandle, string, error) {
		return nil, "", fail("cloudflare_credentials_unavailable")
	}
	if c == nil || c.state == nil || ctx == nil || ctx.Err() != nil || !validCloudflareDNSCredentialRef(ref) || !validCloudflareDNSCredentialZone(zoneID) {
		return bad()
	}
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[ref]
	if s.closed || s.incarnation == "" || !ok || entry.zone != zoneID || ctx.Err() != nil {
		return bad()
	}
	return entry.handle, s.incarnation, nil
}
func (c *CloudflareDNSCredentials) cloudflareDNSCredentialRefs() []CloudflareDNSCredentialRef {
	out := []CloudflareDNSCredentialRef{}
	if c == nil || c.state == nil {
		return out
	}
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return out
	}
	for ref, entry := range s.entries {
		out = append(out, CloudflareDNSCredentialRef{ref, entry.zone})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out
}
func (c *CloudflareDNSCredentials) Close() {
	if c == nil || c.state == nil {
		return
	}
	s := c.state
	s.mu.Lock()
	if s.closed {
		done := s.done
		s.mu.Unlock()
		<-done
		return
	}
	s.closed = true
	s.cancel()
	s.mu.Unlock()
	// No Add is possible after closed becomes visible under the same mutex.
	s.active.Wait()
	s.mu.Lock()
	clients := make([]cloudflareDNSCredentialClient, 0, len(s.entries))
	for ref, entry := range s.entries {
		clients = append(clients, entry.client)
		delete(s.entries, ref)
	}
	s.incarnation = ""
	s.mu.Unlock()
	for _, client := range clients {
		client.CloseIdleConnections()
	}
	close(s.done)
}
