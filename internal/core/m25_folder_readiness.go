package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
)

// Reserved projected shape for a future management-only GET
// /api/files/folders/readiness. No route or normal runtime consumes it.
type folderReadiness struct {
	Protocol  int                     `json:"protocol"`
	Mode      string                  `json:"mode"`
	Namespace folderReadStartupResult `json:"namespace"`
}

// This carrier has identity and is valid only for the original runtime holder,
// not its value copies. Neither a browser claim nor an unauthenticated callback
// can mint a holder. It owns no independent disk or authentication lifecycle.
type folderReadinessHolder struct {
	self       *folderReadinessHolder
	lease      *folderReadStartupLease
	gateway    *Gateway
	plan       initialFolderGuardPlan
	bookDigest [32]byte
}

// Requires a descriptor-held read-only lease already opened from externally
// approved evidence. It does not create or attach a production Gateway, infer a
// format from disk, or accept a digest supplied by a request.
func pinFolderReadiness(ctx context.Context, lease *folderReadStartupLease, gateway *Gateway) (*folderReadinessHolder, error) {
	refuse := func() (*folderReadinessHolder, error) { return nil, fail("files_storage_unavailable") }
	if lease == nil || gateway == nil {
		return refuse()
	}
	lease.lifecycle.RLock()
	defer lease.lifecycle.RUnlock()
	if lease.closed {
		return refuse()
	}
	m, e := lease.inspect(ctx)
	if e != nil || m != lease.manifest {
		return refuse()
	}
	raw, e := localRead(lease.root, "state.json", stateMaxBytes)
	defer clear(raw)
	if e != nil || sha256.Sum256(raw) != m.Main {
		return refuse()
	}
	var frame folderMainTerminalProof
	if json.Unmarshal(raw, &frame) != nil || frame.Receipt != m.Terminal {
		return refuse()
	}
	original, e := observeFolderMainPreparation(frame.Prepare)
	if e != nil || original.Plan.Binding != m.Binding {
		return refuse()
	}
	prior, e := localDecodeState(original.Base)
	if e != nil || prior.Identity == nil || prior.WriteBlocked {
		return refuse()
	}
	book, e := prior.Identity.MarshalPrivate()
	defer clear(book)
	if e != nil {
		return refuse()
	}
	gateway.mu.Lock()
	defer gateway.mu.Unlock()
	if gateway.closed || gateway.state.WriteBlocked || gateway.state.Identity == nil ||
		gateway.state.Version != original.Plan.StateVersion || gateway.state.Identity.Version() != original.Plan.BookVersion ||
		gateway.state.Identity.Epoch() != original.Plan.Binding.Epoch || ctx.Err() != nil {
		return refuse()
	}
	current, e := gateway.state.Identity.MarshalPrivate()
	defer clear(current)
	if e != nil || !bytes.Equal(current, book) {
		return refuse()
	}
	h := &folderReadinessHolder{lease: lease, gateway: gateway, plan: original.Plan, bookDigest: sha256.Sum256(book)}
	h.self = h
	return h, nil
}

func (h *folderReadinessHolder) authorized(p Principal) bool {
	if h == nil || h.self != h {
		return false
	}
	g := h.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if p.Role != "owner" || p.Scoped || p.Actor != h.plan.Binding.OwnerID ||
		p.IdentityEpoch != h.plan.Binding.Epoch || p.AuthVersion != h.plan.AuthVersion || p.authority == nil ||
		g.authorizeLocked(p, false) != nil || g.state.Identity == nil ||
		g.state.Version != h.plan.StateVersion || g.state.Identity.Version() != h.plan.BookVersion {
		return false
	}
	book, e := g.state.Identity.MarshalPrivate()
	defer clear(book)
	return e == nil && sha256.Sum256(book) == h.bookDigest
}

func (h *folderReadinessHolder) complete(ctx context.Context, p Principal, checked folderReadStartupManifest) (folderReadiness, error) {
	if h == nil || h.self != h {
		return folderReadiness{}, fail("files_storage_unavailable")
	}
	h.lease.lifecycle.RLock()
	defer h.lease.lifecycle.RUnlock()
	if h.lease.closed || checked != h.lease.manifest || ctx.Err() != nil || !h.authorized(p) {
		return folderReadiness{}, fail("files_storage_unavailable")
	}
	return folderReadiness{3, "read-only", folderReadStartupResult{"root", 1}}, nil
}

func (h *folderReadinessHolder) project(ctx context.Context, p Principal) (folderReadiness, error) {
	if h == nil || h.self != h {
		return folderReadiness{}, fail("files_storage_unavailable")
	}
	checked, e := func() (folderReadStartupManifest, error) {
		h.lease.lifecycle.RLock()
		defer h.lease.lifecycle.RUnlock()
		if h.lease.closed || ctx.Err() != nil || !h.authorized(p) {
			return folderReadStartupManifest{}, fail("files_storage_unavailable")
		}
		// No Gateway or server mutex is held during native validation.
		return h.lease.inspect(ctx)
	}()
	if e != nil {
		return folderReadiness{}, fail("files_storage_unavailable")
	}
	return h.complete(ctx, p, checked)
}
