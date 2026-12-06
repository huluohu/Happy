package cloudstorage

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"
)

// regionalConsent is local, single-use state. It grants no storage access;
// only an authenticated, provider-specific code exchange can grant access.
type regionalConsent struct {
	mu              sync.Mutex
	provider, owner string
	state           [32]byte
	created         time.Time
	verifier        string
	closed          bool
}

// pkce is selected by the provider adapter, never by the incoming request.
func newRegionalConsent(provider, owner string, now time.Time, pkce bool) (state, challenge string, h *regionalConsent, err error) {
	if (provider != "google" && provider != "baidu" && provider != "dropbox" && provider != "dropbox-write" && provider != alipanReferenceProvider && provider != OfficialAlipanProvider && provider != Reference115Provider && provider != Official115Provider) || !safeName(owner) || now.IsZero() {
		return "", "", nil, ErrInvalid
	}
	h = &regionalConsent{provider: provider, owner: owner, created: now}
	var raw [32]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", "", nil, ErrProvider
	}
	state = base64.RawURLEncoding.EncodeToString(raw[:])
	h.state = sha256.Sum256([]byte(state))
	if pkce {
		if _, err = rand.Read(raw[:]); err != nil {
			return "", "", nil, ErrProvider
		}
		h.verifier = base64.RawURLEncoding.EncodeToString(raw[:])
		s := sha256.Sum256([]byte(h.verifier))
		challenge = base64.RawURLEncoding.EncodeToString(s[:])
	}
	return state, challenge, h, nil
}

func (h *regionalConsent) consume(provider, owner, state string, now time.Time) (string, bool) {
	if len(state) != 43 || !safeName(owner) {
		return "", false
	}
	s := sha256.Sum256([]byte(state))
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.provider != provider || now.Before(h.created) || !now.Before(h.created.Add(5*time.Minute)) ||
		subtle.ConstantTimeCompare(s[:], h.state[:]) != 1 ||
		subtle.ConstantTimeCompare([]byte(h.owner), []byte(owner)) != 1 {
		return "", false
	}
	verifier := h.verifier
	h.clear()
	return verifier, true
}

func (h *regionalConsent) cancel() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clear()
}

func (h *regionalConsent) clear() {
	h.closed = true
	h.state, h.verifier, h.owner = [32]byte{}, "", ""
}

func (*regionalConsent) String() string     { return "[Cloud storage pending consent redacted]" }
func (h *regionalConsent) GoString() string { return h.String() }
