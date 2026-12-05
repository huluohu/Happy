//go:build happy_m25_native_proof && (linux || darwin)

package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"sync"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

// Tagged private proof session. The supplied format is a typed, already
// validated publication/creation provenance context from the sole authority
// flow, not an untyped digest supplied by the candidate blob, request, or UI.
type folderLatestReadSession struct {
	mu       sync.RWMutex
	self     *folderLatestReadSession
	closed   bool
	lease    *folderProvenHeadLease
	owner    Principal
	gateway  *Gateway
	genesis  folderReadAnchorRecord
	head     folderCurrentHeadRecord
	original initialFolderGuardPlan
}

func openFolderLatestReadSession(ctx context.Context, slot *folderReadAnchorSlot, data string, format fb.NativeCombinedMoveFormat, username, password string) (*folderLatestReadSession, error) {
	refuse := func() (*folderLatestReadSession, error) { return nil, fail("files_storage_unavailable") }
	s, e := openFolderLatestReadCore(ctx, slot, data, format)
	if e != nil {
		return refuse()
	}
	p, e := s.gateway.AuthenticateIdentity(username, password, NewID())
	password = ""
	if e != nil {
		s.Close()
		return refuse()
	}
	s.owner = p
	if _, e = s.read(ctx, string(s.head.Terminal.Plan.Request.Folder)); e != nil {
		s.Close()
		return refuse()
	}
	return s, nil
}

func openFolderLatestReadCore(ctx context.Context, slot *folderReadAnchorSlot, data string, format fb.NativeCombinedMoveFormat) (*folderLatestReadSession, error) {
	refuse := func() (*folderLatestReadSession, error) { return nil, fail("files_storage_unavailable") }
	lease, e := slot.openProvenHead(ctx, data, format)
	if e != nil {
		return refuse()
	}
	success := false
	defer func() {
		if !success {
			lease.close()
		}
	}()
	genesis, head, _, e := lease.inspect(ctx)
	if e != nil {
		return refuse()
	}
	raw, e := localRead(lease.root, "state.json", stateMaxBytes)
	defer clear(raw)
	if e != nil || sha256.Sum256(raw) != genesis.Main {
		return refuse()
	}
	var terminal folderMainTerminalProof
	if json.Unmarshal(raw, &terminal) != nil || terminal.Receipt.Plan != genesis.PlanID ||
		terminal.Receipt.Job != genesis.JobID || terminal.Receipt.Status != "succeeded" {
		return refuse()
	}
	original, e := observeFolderMainPreparation(terminal.Prepare)
	if e != nil || original.Plan.Binding != genesis.Binding || original.Consent == nil || original.Consent.ReviewDigest != genesis.ReviewDigest {
		return refuse()
	}
	state, e := localDecodeState(original.Base)
	if e != nil || state.Identity == nil || state.WriteBlocked {
		return refuse()
	}
	g := &Gateway{state: state, identityRequired: true, now: time.Now}
	defer func() {
		if !success {
			g.Close()
		}
	}()
	s := &folderLatestReadSession{lease: lease, gateway: g, genesis: genesis, head: head, original: original.Plan}
	s.self = s
	success = true
	return s, nil
}

func (s *folderLatestReadSession) validOwner(p Principal) bool {
	g := s.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.authorizeLocked(p, false) == nil && p.Role == "owner" && !p.Scoped &&
		p.Actor == s.genesis.Binding.OwnerID && p.IdentityEpoch == s.genesis.Binding.Epoch && p.AuthVersion == s.original.AuthVersion &&
		g.state.Identity != nil && g.state.Identity.Version() == s.original.BookVersion && g.state.Version == s.original.StateVersion
}
func (s *folderLatestReadSession) read(ctx context.Context, folder string) (MovedHTTPProofView, error) {
	if s == nil || s.self != s {
		return MovedHTTPProofView{}, fail("files_storage_unavailable")
	}
	s.mu.RLock()
	owner := s.owner
	s.mu.RUnlock()
	return s.readAs(ctx, owner, folder)
}
func (s *folderLatestReadSession) readAs(ctx context.Context, p Principal, folder string) (MovedHTTPProofView, error) {
	refuse := func() (MovedHTTPProofView, error) { return MovedHTTPProofView{}, fail("files_storage_unavailable") }
	if s == nil || s.self != s {
		return refuse()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || !s.validOwner(p) || folder != string(s.head.Terminal.Plan.Request.Folder) || ctx.Err() != nil {
		return refuse()
	}
	genesis, head, view, e := s.lease.inspect(ctx)
	if e != nil || genesis != s.genesis || head != s.head || view.Folder != folder || !s.validOwner(p) || ctx.Err() != nil {
		return refuse()
	}
	return MovedHTTPProofView{head.Terminal.Generation, view}, nil
}
func (s *folderLatestReadSession) revoke() {
	if s == nil || s.self != s {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.closed {
		s.gateway.RevokeAccountSession(s.owner)
	}
}
func (s *folderLatestReadSession) Close() {
	if s == nil || s.self != s {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.owner.authority != nil {
		s.gateway.RevokeAccountSession(s.owner)
	}
	s.gateway.Close()
	s.lease.close()
	s.owner = Principal{}
}

// Tagged-only bridge for existing real Server cookies and stamp. Construction
// validates typed retained history against the opaque independent slot. It does
// not accept an injected Gateway, view, business digest or legacy fallback.
type LatestAnchoredHTTPProof struct{ session *folderLatestReadSession }
type LatestAnchoredProofHistory struct {
	Creation    []byte
	Chosen      fb.NativeCreateReceipt
	Publication []byte
	Published   fb.Receipt
}

func OpenLatestAnchoredHTTPProof(ctx context.Context, trust *os.Root, data string, history LatestAnchoredProofHistory) (*LatestAnchoredHTTPProof, error) {
	refuse := func() (*LatestAnchoredHTTPProof, error) { return nil, fail("files_storage_unavailable") }
	slot, e := newFolderReadAnchorSlot(trust)
	if e != nil {
		return refuse()
	}
	var a folderReadAnchorRecord
	if _, e = slot.readHeadRecord(trustAnchorRecord, &a); e != nil || !validFolderReadAnchorRecord(a) {
		return refuse()
	}
	b := a.Binding
	f := fb.NewNativeV3FixtureFormat(b.OwnerID, b.Epoch, b.StoreID, b.Incarnation, a.Main)
	f, e = f.WithNativeCreatedCheckpoint(history.Creation, sha256.Sum256(history.Creation), history.Chosen.Review.ID, history.Chosen)
	if e != nil {
		return refuse()
	}
	m, e := f.WithNativeMovement(history.Publication, sha256.Sum256(history.Publication), history.Published)
	if e != nil {
		return refuse()
	}
	s, e := openFolderLatestReadCore(ctx, slot, data, m)
	if e != nil || s.genesis != a {
		if s != nil {
			s.Close()
		}
		return refuse()
	}
	return &LatestAnchoredHTTPProof{s}, nil
}
func (p *LatestAnchoredHTTPProof) OwnerGateway() *Gateway { return p.session.gateway }
func (p *LatestAnchoredHTTPProof) Close()                 { p.session.Close() }
func (p *LatestAnchoredHTTPProof) Read(ctx context.Context, owner Principal, folder string) (MovedHTTPProofView, error) {
	return p.session.readAs(ctx, owner, folder)
}
