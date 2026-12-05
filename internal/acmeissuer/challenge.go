package acmeissuer

import (
	"encoding/base64"
	"net/http"
	"regexp"
	"sync"
	"time"
)

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Broker never opens a listener. Install only in an explicitly admitted ingress.
// This candidate permits a single active challenge lease.
type Broker struct {
	gate              EffectGate
	intent            Intent
	mu                sync.Mutex
	host, path, value string
	until             time.Time
	check             func() error
	claimed           bool
}

func NewBroker() *Broker { return &Broker{} }
func (b *Broker) install(host, token, value string, until time.Time, check func() error) error {
	return b.installAdmitted(host, token, value, until, check, nil, Intent{})
}
func (b *Broker) installAdmitted(host, token, value string, until time.Time, check func() error, gate EffectGate, intent Intent) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" || !challengeTokenValid(token) || len(value) > 512 || check == nil {
		return ErrDenied
	}
	b.host = host
	b.path = "/.well-known/acme-challenge/" + token
	b.value = value
	b.until = until
	b.check = check
	b.gate = gate
	intent.Names = append([]string(nil), intent.Names...)
	b.intent = intent
	return nil
}
func (b *Broker) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.host = ""
	b.path = ""
	b.value = ""
	b.check = nil
	b.gate = nil
	b.intent = Intent{}
}
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.Method != "GET" || r.Host != b.host || r.URL.EscapedPath() != b.path || r.URL.RawQuery != "" || b.path == "" || !time.Now().Before(b.until) || r.Context().Err() != nil {
		http.NotFound(w, r)
		return
	}
	if b.check() != nil {
		http.NotFound(w, r)
		return
	}
	rawURL := r.URL.String()
	if !r.URL.IsAbs() {
		rawURL = "http://" + r.Host + r.URL.EscapedPath()
	}
	lease, e := acquireEffect(r.Context(), b.gate, Effect{Kind: EffectChallenge, Intent: b.intent, Role: "http-01", Method: r.Method, URL: rawURL})
	if e != nil {
		http.NotFound(w, r)
		return
	}
	if lease != nil {
		defer lease.Release()
		if lease.Context().Err() != nil {
			http.NotFound(w, r)
			return
		}
	}
	// Recheck authority after admission, then inspect cancellation and expiry:
	// the authority callback itself may retire the admitted lease.
	if b.check() != nil || r.Context().Err() != nil || lease != nil && lease.Context().Err() != nil || !time.Now().Before(b.until) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.value))
}

func (b *Broker) claim() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.claimed {
		return false
	}
	b.claimed = true
	return true
}

func challengeTokenValid(token string) bool {
	if !tokenPattern.MatchString(token) {
		return false
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(token)
	return e == nil && len(raw) >= 16 && len(raw) <= 96 && base64.RawURLEncoding.EncodeToString(raw) == token
}
