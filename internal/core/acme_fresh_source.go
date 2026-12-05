package core

import (
	"encoding/base64"
	"happy.local/happy/internal/acmeissuer"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"
)

// This component accepts an already owned listener; it never opens a product
// listener or forwards to Target. Real Gateway mint/revoke wiring is not present.
type freshOwnedSource struct {
	mu                    sync.Mutex
	listener              net.Listener
	spec                  Spec
	hash, dns, generation string
	admission             *freshAdmission
	broker                *acmeissuer.Broker
	runner                *freshIssueRunner
}

func newFreshOwnedSource(listener net.Listener, s Spec, generation string, expires time.Time) (*freshOwnedSource, error) {
	if listener == nil || !namePattern.MatchString(s.Name) || !acmeRecoveryToken(generation) {
		return nil, fail("acme_fresh_source")
	}
	dns, ok := acmeSourceDNS(s)
	host, _, e := net.SplitHostPort(s.Listen)
	ip := net.ParseIP(host)
	target, _, te := net.SplitHostPort(s.Target)
	tip := net.ParseIP(target)
	allowed := Spec{Name: s.Name, Kind: "http", Listen: s.Listen, Target: s.Target, Enabled: true, HTTPHost: s.HTTPHost, FrontendProtocol: s.FrontendProtocol}
	if !ok || e != nil || ip == nil || !ip.IsLoopback() || te != nil || tip == nil || !tip.IsLoopback() || listener.Addr().String() != s.Listen || !reflect.DeepEqual(s, allowed) || (s.FrontendProtocol != "" && s.FrontendProtocol != "http") {
		return nil, fail("acme_fresh_source")
	}
	gate, e := newFreshAdmission(generation, expires)
	if e != nil {
		return nil, e
	}
	return &freshOwnedSource{listener: listener, spec: s, hash: acmeManagementHash(s), dns: dns, generation: generation, admission: gate, broker: acmeissuer.NewBroker()}, nil
}
func (s *freshOwnedSource) retire() {
	if s != nil {
		s.admission.retire()
	}
}
func (s *freshOwnedSource) join() {
	if s != nil {
		s.admission.join()
	}
}
func (s *freshOwnedSource) bind(r *freshIssueRunner) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runner != nil || r == nil {
		return fail("acme_fresh_source_claimed")
	}
	s.runner = r
	return nil
}
func freshChallengePath(path string) bool {
	prefix := "/.well-known/acme-challenge/"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	token := strings.TrimPrefix(path, prefix)
	if len(token) > 128 {
		return false
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(token)
	return e == nil && len(raw) >= 16 && len(raw) <= 96 && base64.RawURLEncoding.EncodeToString(raw) == token
}
func (s *freshOwnedSource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peer, _, e := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(peer)
	if e != nil || ip == nil || !ip.IsLoopback() || r.Method != "GET" || r.Host != s.spec.HTTPHost || r.TLS != nil || r.URL.User != nil || r.URL.RawQuery != "" || r.URL.Fragment != "" || r.URL.RawPath != "" || !freshChallengePath(r.URL.Path) || r.Context().Err() != nil {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	runner := s.runner
	s.mu.Unlock()
	if runner == nil {
		http.NotFound(w, r)
		return
	}
	lease, e := s.admission.acquire(r.Context(), s.generation)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	defer lease.release()
	if runner.check(lease.ctx) != nil {
		http.NotFound(w, r)
		return
	}
	clone := r.Clone(lease.ctx)
	clone.Host = s.dns
	clone.URL.Scheme = "http"
	clone.URL.Host = s.spec.HTTPHost
	s.broker.ServeHTTP(w, clone)
}

var _ http.Handler = (*freshOwnedSource)(nil)
