//go:build happy_m25_native_proof && (linux || darwin)

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Proof only. New normal authentication in the independently anchored book
// binds an opaque, purpose-scoped in-process stamp. No HTTP cookie/route, public
// Gateway, writable Store, or password/path selector is exported.
type folderAnchoredReadSession struct {
	mu        sync.RWMutex
	self      *folderAnchoredReadSession
	closed    bool
	trust     *folderReadAnchorSlot
	record    folderReadAnchorRecord
	lease     *folderReadStartupLease
	gateway   *Gateway
	holder    *folderReadinessHolder
	principal Principal
	stamp     [32]byte
}

func openAnchoredReadSession(ctx context.Context, trust *folderReadAnchorSlot, data, username, password string) (*folderAnchoredReadSession, string, error) {
	refuse := func() (*folderAnchoredReadSession, string, error) { return nil, "", fail("files_storage_unavailable") }
	s, e := openAnchoredReadCore(ctx, trust, data)
	if e != nil {
		return refuse()
	}
	principal, e := s.gateway.AuthenticateIdentity(username, password, NewID())
	password = ""
	if e != nil || !s.holder.authorized(principal) || !s.trust.checkSessionAnchor(ctx, s.lease, s.record) {
		s.Close()
		return refuse()
	}
	stamp := NewID()
	s.principal = principal
	s.stamp = sha256.Sum256([]byte(stamp))
	return s, stamp, nil
}

func openAnchoredReadCore(ctx context.Context, trust *folderReadAnchorSlot, data string) (*folderAnchoredReadSession, error) {
	lease, record, e := trust.openPinned(ctx, data)
	if e != nil {
		return nil, fail("files_storage_unavailable")
	}
	success := false
	defer func() {
		if !success {
			lease.Close()
		}
	}()
	raw, e := localRead(lease.root, "state.json", stateMaxBytes)
	defer clear(raw)
	if e != nil || sha256.Sum256(raw) != record.Main {
		return nil, fail("files_storage_unavailable")
	}
	var frame folderMainTerminalProof
	if json.Unmarshal(raw, &frame) != nil || frame.Receipt != lease.manifest.Terminal {
		return nil, fail("files_storage_unavailable")
	}
	original, e := observeFolderMainPreparation(frame.Prepare)
	if e != nil || original.Plan.Binding != record.Binding || original.Plan.PlanID != record.PlanID {
		return nil, fail("files_storage_unavailable")
	}
	state, e := localDecodeState(original.Base)
	if e != nil || state.Identity == nil || state.WriteBlocked {
		return nil, fail("files_storage_unavailable")
	}
	auth := &Gateway{state: state, identityRequired: true, now: time.Now}
	defer func() {
		if !success {
			auth.Close()
		}
	}()
	holder, e := pinFolderReadiness(ctx, lease, auth)
	if e != nil || !trust.checkSessionAnchor(ctx, lease, record) {
		return nil, fail("files_storage_unavailable")
	}
	s := &folderAnchoredReadSession{trust: trust, record: record, lease: lease, gateway: auth, holder: holder}
	s.self = s
	success = true
	return s, nil
}

func (x *folderReadAnchorSlot) checkSessionAnchor(ctx context.Context, lease *folderReadStartupLease, r folderReadAnchorRecord) bool {
	if x == nil || ctx.Err() != nil {
		return false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.unknown || !x.checkedData(lease.root.Name(), nil) || !heldFolderAnchorRoot(lease, r) {
		return false
	}
	absent := x.genesisStillCurrentLocked
	if !absent() {
		return false
	}
	raw, e := localRead(x.root, trustAnchorRecord, 8192)
	expected, ee := json.Marshal(r)
	return e == nil && ee == nil && bytes.Equal(raw, expected) && absent() && x.held() && ctx.Err() == nil
}

func (s *folderAnchoredReadSession) ready(ctx context.Context, stamp string) (folderReadiness, error) {
	refuse := func() (folderReadiness, error) { return folderReadiness{}, fail("files_storage_unavailable") }
	if s == nil || s.self != s || !validWOLHex(stamp, 48) {
		return refuse()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	got := sha256.Sum256([]byte(stamp))
	if s.closed || subtle.ConstantTimeCompare(got[:], s.stamp[:]) != 1 || !s.holder.authorized(s.principal) ||
		!s.trust.checkSessionAnchor(ctx, s.lease, s.record) {
		return refuse()
	}
	dto, e := s.holder.project(ctx, s.principal)
	if e != nil || !s.trust.checkSessionAnchor(ctx, s.lease, s.record) || !s.holder.authorized(s.principal) {
		return refuse()
	}
	return dto, nil
}

// AnchoredHTTPReadProof is the cross-internal-package, proof-tag-only bridge.
// Its Gateway is the installed session engine from the exact read-only lease,
// never supplied by the caller. It has no writer, data path or mutable Store.
type AnchoredHTTPReadProof struct{ session *folderAnchoredReadSession }

func OpenAnchoredHTTPReadProof(ctx context.Context, trusted *os.Root, data string) (*AnchoredHTTPReadProof, error) {
	trust, e := newFolderReadAnchorSlot(trusted)
	if e != nil {
		return nil, e
	}
	s, e := openAnchoredReadCore(ctx, trust, data)
	if e != nil {
		return nil, e
	}
	return &AnchoredHTTPReadProof{s}, nil
}

func (x *AnchoredHTTPReadProof) OwnerGateway() *Gateway { return x.session.gateway }
func (x *AnchoredHTTPReadProof) Close()                 { x.session.Close() }
func (x *AnchoredHTTPReadProof) Ready(ctx context.Context, p Principal) (struct {
	Protocol  int    `json:"protocol"`
	Mode      string `json:"mode"`
	Namespace struct {
		ID       string `json:"id"`
		Revision uint64 `json:"revision"`
	} `json:"namespace"`
}, error) {
	var result struct {
		Protocol  int    `json:"protocol"`
		Mode      string `json:"mode"`
		Namespace struct {
			ID       string `json:"id"`
			Revision uint64 `json:"revision"`
		} `json:"namespace"`
	}
	s := x.session
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || !s.holder.authorized(p) || !s.trust.checkSessionAnchor(ctx, s.lease, s.record) {
		return result, fail("files_storage_unavailable")
	}
	got, e := s.holder.project(ctx, p)
	if e != nil || !s.trust.checkSessionAnchor(ctx, s.lease, s.record) || !s.holder.authorized(p) {
		return result, fail("files_storage_unavailable")
	}
	result.Protocol, result.Mode = got.Protocol, got.Mode
	result.Namespace.ID, result.Namespace.Revision = got.Namespace.Root, got.Namespace.Revision
	return result, nil
}

func (s *folderAnchoredReadSession) revoke() {
	if s == nil || s.self != s {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.closed {
		s.gateway.RevokeAccountSession(s.principal)
	}
}

func (s *folderAnchoredReadSession) Close() {
	if s == nil || s.self != s {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.principal.authority != nil {
		s.gateway.RevokeAccountSession(s.principal)
	}
	s.gateway.Close()
	s.lease.Close()
	s.principal = Principal{}
	clear(s.stamp[:])
}
