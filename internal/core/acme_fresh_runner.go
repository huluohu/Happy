package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"happy.local/happy/internal/acmeissuer"
	"io"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"
)

type freshIssueRunner struct{ data *freshRunnerData }
type freshRunnerData struct {
	mu            sync.Mutex
	grant         *freshGrantData
	used, running bool
	ctx           context.Context
}

func (freshIssueRunner) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private fixed fresh runner]")
}
func (freshIssueRunner) MarshalJSON() ([]byte, error) {
	return []byte(`"[private fixed fresh runner]"`), nil
}
func newFreshIssueRunner(g *freshIssueGrant) (*freshIssueRunner, error) {
	if g == nil || g.data == nil || g.data.source == nil || g.data.ledger == nil {
		return nil, fail("acme_fresh_grant")
	}
	r := &freshIssueRunner{&freshRunnerData{grant: g.data}}
	if e := g.data.source.bind(r); e != nil {
		return nil, e
	}
	return r, nil
}
func (r *freshIssueRunner) begin(parent context.Context) (context.Context, func(), error) {
	if r == nil || r.data == nil || parent == nil {
		return nil, nil, fail("acme_fresh_closed")
	}
	d := r.data
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.used {
		return nil, nil, fail("acme_fresh_used")
	}
	d.used = true
	l, e := d.grant.source.admission.acquire(parent, d.grant.generation)
	if e != nil {
		return nil, nil, e
	}
	d.ctx = l.ctx
	d.running = true
	var once sync.Once
	release := func() { once.Do(func() { d.mu.Lock(); d.running = false; d.ctx = nil; d.mu.Unlock(); l.release() }) }
	return l.ctx, release, nil
}
func (r *freshIssueRunner) retire() {
	if r != nil && r.data != nil {
		r.data.grant.source.retire()
	}
}
func (r *freshIssueRunner) join() {
	if r != nil && r.data != nil {
		r.retire()
		r.data.grant.source.join()
	}
}
func (r *freshIssueRunner) operationContext() context.Context {
	if r == nil || r.data == nil {
		return nil
	}
	r.data.mu.Lock()
	defer r.data.mu.Unlock()
	if !r.data.running {
		return nil
	}
	return r.data.ctx
}
func (r *freshIssueRunner) validateLocked(ctx context.Context, v *ACMEVault) error {
	g := r.data.grant
	l := g.ledger
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(g.scope.Expires) || !l.data.owned || !v.recoveryActive || v.binding != g.native.Binding || v.header.ID != g.origin.Owner.Vault || v.header.RecoveryInstallation != g.native.ID || g.source.generation != g.generation || g.source.hash != g.sourceHash || acmeManagementHash(g.source.spec) != g.sourceHash {
		return fail("acme_fresh_binding")
	}
	p, _, env, h, _, e := l.snapshot(v)
	defer clearACMERecovery(&p)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(env.Origin, g.origin) || acmeIssuePhase(h) == "unknown" {
		return fail("acme_fresh_origin")
	}
	for _, rec := range env.Records {
		if rec.Phase == "failed" || rec.Phase == "unknown" {
			return fail("acme_fresh_unknown")
		}
	}
	keys, e := v.decrypt()
	defer clearACMEPayload(&keys)
	if e != nil {
		v.fence()
		return e
	}
	a, b := false, false
	for _, item := range keys.Items {
		a = a || item.Ref == g.account
		b = b || item.Ref == g.leaf
	}
	if !a || !b {
		return fail("acme_fresh_reference")
	}
	v.life.Lock()
	closed := v.closed || v.fenced
	v.life.Unlock()
	if closed || ctx.Err() != nil {
		return fail("acme_fresh_closed")
	}
	return nil
}
func (r *freshIssueRunner) check(ctx context.Context) error {
	own := r.operationContext()
	if own == nil || own.Err() != nil || ctx == nil || ctx.Err() != nil {
		return fail("acme_fresh_closed")
	}
	g := r.data.grant
	lease, e := g.source.admission.acquire(ctx, g.generation)
	if e != nil {
		return e
	}
	defer lease.release()
	v, e := g.ledger.acquire(lease.ctx)
	if e != nil {
		return e
	}
	defer g.ledger.release(v)
	return r.validateLocked(lease.ctx, v)
}

// Account and leaf adapters only exist within the fixed runner. Sign sees a
// digest, not a JWS/CSR semantic proof: trusted protocol wire validation supplies
// the role boundary. No external caller receives an adapter or func-with-key.
type freshPurposeSigner struct {
	runner *freshIssueRunner
	role   string
}

func (freshPurposeSigner) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private fixed-purpose signer]")
}
func (freshPurposeSigner) MarshalJSON() ([]byte, error) {
	return []byte(`"[private fixed-purpose signer]"`), nil
}
func (s freshPurposeSigner) binding() (ACMEVaultRef, []byte, bool) {
	if s.runner == nil || s.runner.data == nil {
		return ACMEVaultRef{}, nil, false
	}
	g := s.runner.data.grant
	switch s.role {
	case "account":
		return g.account, g.accountDER, true
	case "leaf":
		return g.leaf, g.leafDER, true
	}
	return ACMEVaultRef{}, nil, false
}
func (s freshPurposeSigner) Public() crypto.PublicKey {
	_, der, ok := s.binding()
	if !ok {
		return nil
	}
	r := s.runner
	ctx := r.operationContext()
	if ctx == nil {
		return nil
	}
	g := r.data.grant
	lease, e := g.source.admission.acquire(ctx, g.generation)
	if e != nil {
		return nil
	}
	defer lease.release()
	v, e := g.ledger.acquire(lease.ctx)
	if e != nil {
		return nil
	}
	defer g.ledger.release(v)
	if r.validateLocked(lease.ctx, v) != nil {
		return nil
	}
	pub, e := x509.ParsePKIXPublicKey(der)
	if e != nil {
		return nil
	}
	if v.checkpoint("fresh.public.after") != nil || v.checkStore() != nil {
		v.fence()
		return nil
	}
	if r.validateLocked(lease.ctx, v) != nil {
		return nil
	}
	return pub
}
func (s freshPurposeSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ref, der, ok := s.binding()
	if !ok || opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, fail("acme_fresh_sign_policy")
	}
	r := s.runner
	ctx := r.operationContext()
	if ctx == nil {
		return nil, fail("acme_fresh_closed")
	}
	g := r.data.grant
	lease, e := g.source.admission.acquire(ctx, g.generation)
	if e != nil {
		return nil, e
	}
	defer lease.release()
	v, e := g.ledger.acquire(lease.ctx)
	if e != nil {
		return nil, e
	}
	defer g.ledger.release(v)
	if e = r.validateLocked(lease.ctx, v); e != nil {
		return nil, e
	}
	p, e := v.decrypt()
	defer clearACMEPayload(&p)
	if e != nil {
		return nil, e
	}
	for _, item := range p.Items {
		if item.Ref != ref {
			continue
		}
		key, e := x509.ParsePKCS8PrivateKey(item.PKCS8)
		if e != nil {
			return nil, e
		}
		k, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fail("acme_fresh_key")
		}
		defer k.D.SetInt64(0)
		if acmeVaultSPKI(k.Public()) != ref.SPKI {
			return nil, fail("acme_fresh_key")
		}
		sig, e := ecdsa.SignASN1(rand.Reader, k, digest)
		pub, pe := x509.ParsePKIXPublicKey(der)
		if e != nil || pe != nil || !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest, sig) {
			return nil, fail("acme_fresh_signature")
		}
		if v.checkpoint("fresh.sign.after") != nil || v.checkStore() != nil {
			v.fence()
			return nil, fail("acme_fresh_custody")
		}
		if e = r.validateLocked(lease.ctx, v); e != nil {
			return nil, e
		}
		return sig, nil
	}
	return nil, fail("acme_fresh_reference")
}

type freshAuthority struct{ runner *freshIssueRunner }

func (a freshAuthority) Check(ctx context.Context, i acmeissuer.Intent) error {
	if a.runner == nil || !reflect.DeepEqual(i, a.runner.data.grant.origin.Intent) {
		return acmeissuer.ErrDenied
	}
	return a.runner.check(ctx)
}
func (a freshAuthority) CheckRecoveryOrigin(ctx context.Context, o acmeissuer.RecoveryOrigin) error {
	if a.runner == nil || !reflect.DeepEqual(o, a.runner.data.grant.origin) {
		return acmeissuer.ErrDenied
	}
	return a.runner.check(ctx)
}

type freshProtocolGate struct{ runner *freshIssueRunner }

func (l *freshEffectLease) Context() context.Context { return l.ctx }
func (l *freshEffectLease) Release()                 { l.release() }
func (g freshProtocolGate) Acquire(ctx context.Context, e acmeissuer.Effect) (acmeissuer.EffectLease, error) {
	r := g.runner
	if r == nil || r.data == nil || !reflect.DeepEqual(e.Intent, r.data.grant.origin.Intent) {
		return nil, acmeissuer.ErrDenied
	}
	grant := r.data.grant
	valid := false
	switch e.Kind {
	case acmeissuer.EffectCSR:
		valid = e.Role == "csr" && e.Method == "" && e.URL == ""
	case acmeissuer.EffectChallenge:
		u, err := url.Parse(e.URL)
		valid = err == nil && e.Role == "http-01" && e.Method == "GET" && u.Scheme == "http" && u.Host == grant.source.spec.HTTPHost && u.User == nil && u.RawQuery == "" && u.RawPath == "" && u.Fragment == "" && freshChallengePath(u.Path)
	case acmeissuer.EffectDispatch:
		u, err := url.Parse(e.URL)
		base, _ := url.Parse(grant.origin.Intent.DirectoryURL)
		valid = err == nil && u.Scheme == base.Scheme && u.Host == base.Host && u.User == nil && u.RawQuery == "" && u.RawPath == "" && u.Fragment == "" && strings.HasPrefix(u.Path, strings.TrimSuffix(base.Path, "directory")) && !strings.Contains(u.Path, "..") && !strings.Contains(u.Path, "//")
		switch e.Role {
		case "directory":
			valid = valid && e.Method == "GET" && e.URL == grant.origin.Intent.DirectoryURL
		case "nonce":
			valid = valid && e.Method == "HEAD" && e.URL == grant.origin.NonceURL
		case "account-create", "order-create", "order", "authorization", "challenge", "finalize", "certificate":
			valid = valid && e.Method == "POST"
		default:
			valid = false
		}
	}
	if !valid {
		return nil, acmeissuer.ErrDenied
	}
	l, err := grant.source.admission.acquire(ctx, grant.generation)
	if err != nil {
		return nil, err
	}
	if err = r.check(l.ctx); err != nil {
		l.release()
		return nil, err
	}
	return l, nil
}

var _ acmeissuer.EffectGate = freshProtocolGate{}
var _ crypto.Signer = freshPurposeSigner{}
