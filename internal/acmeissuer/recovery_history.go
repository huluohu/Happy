package acmeissuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"sync"
)

// RecoveryStore is a durable, authenticated, atomic CAS contract. An error may
// mean the write took effect. No production storage implementation is supplied.
// Original operation and recovery branches must have separate namespaces.
type RecoveryStore interface {
	Load(context.Context, string) ([]byte, error)
	CompareAndSwap(context.Context, string, string, []byte) error
}
type RecoveryOwner struct {
	Installation, Vault, OwnerID string
	Epoch                        uint64
}

// AccountSPKI/LeafSPKI in Intent are SHA256 hex, not public-key DER.
type RecoveryOrigin struct {
	NonceURL                                         string
	TransportCertificates, IssuerCertificates        [][]byte
	Version                                          int
	Owner                                            RecoveryOwner
	Intent                                           Intent
	AccountRef, LeafRef, TransportTrust, IssuerTrust string
}
type RecoveryCheckpoint struct {
	Phase, KID, OrderURL, FinalizeURL string
	AuthURLs                          []string
}
type RecoveryHistory struct {
	Origin RecoveryOrigin
	Steps  []RecoveryCheckpoint
}
type RecoveryRecorder struct {
	mu      sync.Mutex
	store   RecoveryStore
	history RecoveryHistory
	head    string
	fenced  bool
}

func recoveryHash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func recoveryToken(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func recoveryDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func recoveryCanonical(raw []byte, v any) bool {
	if len(raw) == 0 || len(raw) > 256<<10 {
		return false
	}
	if _, e := strictObject(raw); e != nil {
		return false
	}
	if json.Unmarshal(raw, v) != nil {
		return false
	}
	b, e := json.Marshal(v)
	return e == nil && bytes.Equal(b, raw)
}
func decodeRecoveryOrigin(raw []byte) (RecoveryOrigin, error) {
	var o RecoveryOrigin
	if !recoveryCanonical(raw, &o) || o.Version != 1 || !recoveryToken(o.Owner.Installation) || !recoveryToken(o.Owner.Vault) || !recoveryToken(o.Owner.OwnerID) || o.Owner.Epoch == 0 || !recoveryToken(o.AccountRef) || !recoveryToken(o.LeafRef) || o.AccountRef == o.LeafRef || !recoveryDigest(o.TransportTrust) || !recoveryDigest(o.IssuerTrust) {
		return o, ErrDenied
	}
	i := o.Intent
	if !recoveryToken(i.ID) || !recoveryToken(i.Binding.Owner) || !recoveryToken(i.Binding.Session) || i.Binding.Revision == 0 || i.Binding.Owner != o.Owner.OwnerID || !namesValid(i.Names) || !recoveryDigest(i.AccountSPKI) || !recoveryDigest(i.LeafSPKI) || i.AccountSPKI == i.LeafSPKI || i.Purpose != "issue" && i.Purpose != "renew" || i.Purpose == "issue" && i.PreviousFingerprint != "" || i.Purpose == "renew" && !recoveryDigest(i.PreviousFingerprint) {
		return o, ErrDenied
	}
	u, e := url.Parse(i.DirectoryURL)
	host, port, ae := net.SplitHostPort(i.Address)
	ip := net.ParseIP(host)
	if e != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.Port() == "" || !strings.HasSuffix(u.Path, "/directory") || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") || ae != nil || ip == nil || !ip.IsLoopback() || port != u.Port() {
		return o, ErrDenied
	}
	if !recoveryURL(o, o.NonceURL) || o.NonceURL == o.Intent.DirectoryURL {
		return o, ErrDenied
	}
	if i.TermsURL != "" && !recoveryURL(o, i.TermsURL) {
		return o, ErrDenied
	}
	return o, nil
}
func recoveryURL(o RecoveryOrigin, raw string) bool {
	u, e := url.Parse(raw)
	d, _ := url.Parse(o.Intent.DirectoryURL)
	return e == nil && d != nil && u.Scheme == d.Scheme && u.Host == d.Host && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.RawPath == "" && strings.HasPrefix(u.Path, strings.TrimSuffix(d.Path, "directory")) && !strings.Contains(u.Path, "..") && !strings.Contains(u.Path, "//")
}
func validateRecoveryHistory(h RecoveryHistory) error {
	raw, _ := json.Marshal(h.Origin)
	if _, e := decodeRecoveryOrigin(raw); e != nil || len(h.Steps) > 64 {
		return ErrDenied
	}
	phase := ""
	seen := map[string]bool{h.Origin.Intent.DirectoryURL: true, h.Origin.NonceURL: true}
	for _, s := range h.Steps {
		allowed := false
		switch s.Phase {
		case "account-intent":
			allowed = phase == ""
		case "account-observed":
			allowed = phase == "account-intent"
		case "order-intent":
			allowed = phase == "account-observed"
		case "order-observed":
			allowed = phase == "order-intent"
		case "challenge-intent":
			allowed = phase == "order-observed" || phase == "challenge-observed"
		case "challenge-observed":
			allowed = phase == "challenge-intent"
		case "finalize-intent":
			allowed = phase == "order-observed" || phase == "challenge-observed"
		case "issued":
			allowed = phase == "finalize-intent"
		case "unknown":
			allowed = phase != "" && phase != "unknown"
		}
		if !allowed {
			return ErrDenied
		}
		if s.Phase == "account-observed" {
			if !recoveryURL(h.Origin, s.KID) || seen[s.KID] {
				return ErrDenied
			}
			seen[s.KID] = true
		} else if s.KID != "" {
			return ErrDenied
		}
		if s.Phase == "order-observed" {
			if len(s.AuthURLs) != len(h.Origin.Intent.Names) {
				return ErrDenied
			}
			for _, u := range append([]string{s.OrderURL, s.FinalizeURL}, s.AuthURLs...) {
				if !recoveryURL(h.Origin, u) || seen[u] {
					return ErrDenied
				}
				seen[u] = true
			}
		} else if s.OrderURL != "" || s.FinalizeURL != "" || s.AuthURLs != nil {
			return ErrDenied
		}
		phase = s.Phase
	}
	return nil
}
func NewRecoveryRecorder(ctx context.Context, store RecoveryStore, origin RecoveryOrigin) (*RecoveryRecorder, error) {
	if store == nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	raw, _ := json.Marshal(origin)
	o, e := decodeRecoveryOrigin(raw)
	if e != nil {
		return nil, e
	}
	old, e := store.Load(ctx, o.Intent.ID)
	if e != nil || len(old) != 0 {
		return nil, ErrUnknown
	}
	h := RecoveryHistory{Origin: o, Steps: []RecoveryCheckpoint{}}
	raw, _ = json.Marshal(h)
	if store.CompareAndSwap(ctx, o.Intent.ID, recoveryHash(nil), raw) != nil || ctx.Err() != nil {
		return nil, ErrUnknown
	}
	return &RecoveryRecorder{store: store, history: h, head: recoveryHash(raw)}, nil
}

// Checkpoint returns unknown and permanently fences this handle on any uncertain
// CAS. It does not reload/rebase a changed head or resume an existing operation.
func (r *RecoveryRecorder) Checkpoint(ctx context.Context, s RecoveryCheckpoint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fenced {
		return ErrUnknown
	}
	if ctx.Err() != nil {
		return ErrDenied
	}
	raw, _ := json.Marshal(r.history)
	var next RecoveryHistory
	_ = json.Unmarshal(raw, &next)
	b, _ := json.Marshal(s)
	var step RecoveryCheckpoint
	_ = json.Unmarshal(b, &step)
	next.Steps = append(next.Steps, step)
	if e := validateRecoveryHistory(next); e != nil {
		return e
	}
	raw, _ = json.Marshal(next)
	if r.store.CompareAndSwap(ctx, next.Origin.Intent.ID, r.head, raw) != nil || ctx.Err() != nil {
		r.fenced = true
		return ErrUnknown
	}
	r.history = next
	r.head = recoveryHash(raw)
	return nil
}
