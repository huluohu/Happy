package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

// NativeAutoACMERenewal is an operator-provisioned lease for one or two windows.
// The recovery/watch commands do not construct it. It cannot export a key.
type NativeAutoACMERenewal struct {
	policy    NativeResumedACMERenewalRecovery
	authority nativeACMERecoveryApproval
	listen    string
	secondID  string
}

func (*NativeAutoACMERenewal) Format(w fmt.State, _ rune) {
	io.WriteString(w, "[private native ACME renewal policy]")
}

func validNativeAutoRenewalBind(address string) bool {
	host, port, e := net.SplitHostPort(address)
	n, err := strconv.Atoi(port)
	return e == nil && err == nil && host == "127.0.0.1" && n >= 1024 && n <= 65535 && strconv.Itoa(n) == port
}

// PinNativeAutoACMERenewal is enabled by an explicit separate process option,
// never by merely installing a recovery policy file. HTTP-01 is loopback only.
func PinNativeAutoACMERenewal(path, listen string) (*NativeAutoACMERenewal, error) {
	if runtime.GOOS != "linux" || !validNativeAutoRenewalBind(listen) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, acmeissuer.ErrDenied
	}
	raw, err := readLocalPrivateInput(path, nativeACMERecoveryLimit)
	defer clear(raw)
	p, secondID, ok := decodeNativeAutoRenewalPolicy(raw, time.Now())
	if err != nil || !ok {
		return nil, acmeissuer.ErrDenied
	}
	intent, err := json.Marshal(p.Intent)
	if err != nil {
		return nil, acmeissuer.ErrDenied
	}
	return &NativeAutoACMERenewal{policy: p, authority: nativeACMERecoveryApproval{path: path, binding: sha256.Sum256(raw), intent: intent, expires: p.ExpiresAt}, listen: listen, secondID: secondID}, nil
}

func decodeNativeAutoRenewalPolicy(raw []byte, now time.Time) (NativeResumedACMERenewalRecovery, string, bool) {
	p, ok := decodeNativeResumedACMERecovery(raw, now)
	secondID := ""
	if nativeACMERecoveryVersion(raw) == 3 {
		var v nativeRollingACMEPolicy
		if !acmeRecoveryCanonical(raw, &v) || v.Version != 3 || !acmeRecoveryToken(v.SecondID) {
			return NativeResumedACMERenewalRecovery{}, "", false
		}
		first, e := json.Marshal(v.First)
		if e != nil {
			return NativeResumedACMERenewalRecovery{}, "", false
		}
		p, ok = decodeNativeResumedACMERecovery(first, now)
		if !ok || v.SecondID == p.Approval.ID || v.SecondID == p.Approval.PreviousID || p.Approval.Binding.Revision == ^uint64(0) {
			return NativeResumedACMERenewalRecovery{}, "", false
		}
		secondID = v.SecondID
	}
	if !ok || p.Approval.AllowPriorValidAuthorization {
		return NativeResumedACMERenewalRecovery{}, "", false
	}
	return p, secondID, true
}

func nativeAutoRenewalEffect(intent acmeissuer.Intent, nonce string, e acmeissuer.Effect) bool {
	if len(intent.Names) != 1 || !reflect.DeepEqual(intent, e.Intent) {
		return false
	}
	switch e.Kind {
	case acmeissuer.EffectCSR:
		return e.Role == "csr" && e.URL == "" && e.Method == ""
	case acmeissuer.EffectChallenge:
		u, err := url.Parse(e.URL)
		return err == nil && e.Role == "http-01" && e.Method == "GET" && u.Scheme == "http" && u.Host == intent.Names[0] &&
			u.User == nil && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && freshChallengePath(u.Path)
	case acmeissuer.EffectDispatch:
		u, err := url.Parse(e.URL)
		base, baseErr := url.Parse(intent.DirectoryURL)
		if err != nil || baseErr != nil || u.Scheme != "https" || u.Host != base.Host || u.User != nil || u.RawQuery != "" ||
			u.ForceQuery || u.RawPath != "" || u.Fragment != "" || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") {
			return false
		}
		switch e.Role {
		case "directory":
			return e.Method == "GET" && e.URL == intent.DirectoryURL
		case "nonce":
			return e.Method == "HEAD" && e.URL == nonce
		case "order-create", "order", "authorization", "challenge", "finalize", "certificate":
			return e.Method == "POST" && strings.HasPrefix(u.Path, strings.TrimSuffix(base.Path, "directory"))
		}
	}
	return false
}

type autoRenewalLease struct {
	ctx     context.Context
	release func()
}

func (l autoRenewalLease) Context() context.Context { return l.ctx }
func (l autoRenewalLease) Release()                 { l.release() }

type nativeAutoRenewalGate struct {
	life      context.Context
	authority acmeRestartManagementGate
	intent    acmeissuer.Intent
	nonce     string
}

func (g nativeAutoRenewalGate) Acquire(ctx context.Context, e acmeissuer.Effect) (acmeissuer.EffectLease, error) {
	if !nativeAutoRenewalEffect(g.intent, g.nonce, e) || g.life.Err() != nil || g.authority.Check(ctx, g.intent) != nil {
		return nil, acmeissuer.ErrDenied
	}
	linked, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(g.life, cancel)
	return autoRenewalLease{linked, func() { stop(); cancel() }}, nil
}

type nativeAutoRenewalSigner struct {
	ctx    context.Context
	gate   acmeRestartManagementGate
	intent acmeissuer.Intent
	read   func(context.Context, []byte) (crypto.PublicKey, []byte, error)
}

func (nativeAutoRenewalSigner) Format(w fmt.State, _ rune) {
	io.WriteString(w, "[private ACME purpose signer]")
}
func (s nativeAutoRenewalSigner) Public() crypto.PublicKey {
	if s.gate.Check(s.ctx, s.intent) != nil {
		return nil
	}
	key, _, err := s.read(s.ctx, nil)
	if err != nil || s.gate.Check(s.ctx, s.intent) != nil {
		return nil
	}
	return key
}
func (s nativeAutoRenewalSigner) Sign(_ io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	if o == nil || o.HashFunc() != crypto.SHA256 || len(d) != sha256.Size || s.gate.Check(s.ctx, s.intent) != nil {
		return nil, acmeissuer.ErrDenied
	}
	_, sig, err := s.read(s.ctx, d)
	if err != nil || s.gate.Check(s.ctx, s.intent) != nil {
		clear(sig)
		return nil, acmeissuer.ErrDenied
	}
	return sig, nil
}

func nativeAutoRenewalKey(key any, expected string, digest []byte) (crypto.PublicKey, []byte, error) {
	k, ok := key.(*ecdsa.PrivateKey)
	if !ok || k == nil || k.D == nil {
		return nil, nil, acmeissuer.ErrDenied
	}
	defer k.D.SetInt64(0)
	if acmeVaultSPKI(k.Public()) != expected {
		return nil, nil, acmeissuer.ErrDenied
	}
	if digest == nil {
		return &k.PublicKey, nil, nil
	}
	sig, err := ecdsa.SignASN1(rand.Reader, k, digest)
	if err != nil || !ecdsa.VerifyASN1(&k.PublicKey, digest, sig) {
		clear(sig)
		return nil, nil, acmeissuer.ErrDenied
	}
	return &k.PublicKey, sig, nil
}

func nativeAutoRenewalAccount(prior *ACMEIssueLedger, origin acmeissuer.RecoveryOrigin, approval acmeissuer.RenewalResumeApproval) func(context.Context, []byte) (crypto.PublicKey, []byte, error) {
	return func(ctx context.Context, digest []byte) (crypto.PublicKey, []byte, error) {
		denied := func() (crypto.PublicKey, []byte, error) { return nil, nil, acmeissuer.ErrDenied }
		v, err := prior.acquire(ctx)
		if err != nil {
			return denied()
		}
		defer prior.release(v)
		r, _, env, h, result, err := prior.snapshot(v)
		defer clearACMERecovery(&r)
		if err != nil || result == nil || env.HistorySHA256 != approval.HistorySHA256 || result.Fingerprint != approval.PreviousFingerprint ||
			!reflect.DeepEqual(env.Origin, origin) || acmeIssuePhase(h) != "issued" || acmeIssueReadLive(ctx, v) != nil || v.checkStore() != nil {
			return denied()
		}
		p, err := v.decrypt()
		defer clearACMEPayload(&p)
		if err != nil {
			return denied()
		}
		for _, item := range p.Items {
			ref := item.Ref
			if ref.ID != origin.AccountRef || ref.Purpose != "account" || ref.VaultID != origin.Owner.Vault || ref.SPKI != origin.Intent.AccountSPKI {
				continue
			}
			key, err := x509.ParsePKCS8PrivateKey(item.PKCS8)
			if err != nil {
				return denied()
			}
			pub, sig, err := nativeAutoRenewalKey(key, origin.Intent.AccountSPKI, digest)
			if v.checkStore() != nil || acmeIssueReadLive(ctx, v) != nil {
				clear(sig)
				return denied()
			}
			return pub, sig, err
		}
		return denied()
	}
}
func nativeAutoRenewalLeaf(m *ManagementTLS, digest [32]byte, spki string) func(context.Context, []byte) (crypto.PublicKey, []byte, error) {
	return func(ctx context.Context, d []byte) (crypto.PublicKey, []byte, error) {
		denied := func() (crypto.PublicKey, []byte, error) { return nil, nil, acmeissuer.ErrDenied }
		if ctx.Err() != nil {
			return denied()
		}
		raw, e := readLocalPrivateInput(m.source, 96<<10)
		defer clear(raw)
		if e != nil {
			return denied()
		}
		cert, key, chain, e := managementTLSMaterial(raw, m.host)
		defer clear(key)
		if e != nil || len(chain) == 0 || sha256.Sum256(chain[0].Raw) != digest || acmeVaultSPKI(chain[0].PublicKey) != spki {
			return denied()
		}
		pair, e := tls.X509KeyPair(cert, key)
		if e != nil {
			return denied()
		}
		return nativeAutoRenewalKey(pair.PrivateKey, spki, d)
	}
}

// Run waits without opening the vault or granting protocol capability. An
// interrupted or consumed attempt is never resumed by this entry point.
func (a *NativeAutoACMERenewal) Run(ctx context.Context, m *ManagementTLS) (bool, error) {
	if a != nil && a.IsRolling() {
		return a.runRolling(ctx, m)
	}
	return a.runSingle(ctx, m)
}
func (a *NativeAutoACMERenewal) IsRolling() bool { return a != nil && a.secondID != "" }
func (a *NativeAutoACMERenewal) runSingle(ctx context.Context, m *ManagementTLS) (bool, error) {
	if a == nil || ctx == nil || ctx.Err() != nil || m == nil || m.source == "" || len(a.policy.Intent.Names) != 1 || a.policy.Intent.Names[0] != m.host {
		return false, acmeissuer.ErrDenied
	}
	i := a.policy.Intent
	leaf, e := hex.DecodeString(i.PreviousFingerprint)
	if e != nil || len(leaf) != 32 {
		return false, acmeissuer.ErrDenied
	}
	expected := [32]byte(leaf)
	auth := acmeRestartManagementGate{parent: a.authority, tls: m, expected: expected}
	if auth.Check(ctx, i) != nil {
		return false, acmeissuer.ErrDenied
	}
	raw, e := readLocalPrivateInput(m.source, 96<<10)
	defer clear(raw)
	if e != nil {
		return false, acmeissuer.ErrDenied
	}
	_, key, chain, e := managementTLSMaterial(raw, m.host)
	clear(key)
	clear(raw)
	if e != nil || len(chain) == 0 || sha256.Sum256(chain[0].Raw) != expected || acmeVaultSPKI(chain[0].PublicKey) != i.LeafSPKI {
		return false, acmeissuer.ErrDenied
	}
	window := observedCertificateRenewalWindow(chain[0], time.Now())
	if window == nil {
		return false, acmeissuer.ErrDenied
	}
	schedule := nativeACMESchedule{due: window.StartsAt, expiry: chain[0].NotAfter.UTC()}
	// Wake promptly to observe a revoked operator file, but never order before due.
	wait := func(ctx context.Context, d time.Duration) error {
		return waitNativeACMESchedule(ctx, min(d, time.Second))
	}
	return schedule.run(ctx, a.policy.ExpiresAt, time.Now, wait, func() bool { return auth.Check(ctx, i) == nil },
		func(due context.Context) (bool, error) { return a.renew(due, m, auth, expected) })
}

func (a *NativeAutoACMERenewal) renew(parent context.Context, m *ManagementTLS, auth acmeRestartManagementGate, expected [32]byte) (bool, error) {
	return a.renewGeneration(parent, m, auth, expected, false)
}
func (a *NativeAutoACMERenewal) renewGeneration(parent context.Context, m *ManagementTLS, auth acmeRestartManagementGate, expected [32]byte, second bool) (bool, error) {
	i, p := a.policy.Intent, a.policy
	ctx, cancel := context.WithDeadline(parent, minACMETimestamp(time.Now().Add(30*time.Second), p.ExpiresAt))
	defer cancel()
	if !second && auth.Check(ctx, i) != nil {
		return false, acmeissuer.ErrDenied
	}
	prior, next, closeStores, e := openNativeResumedRenewalStores(ctx, p)
	if e != nil {
		return false, fail("acme_auto_store_unavailable")
	}
	defer closeStores()
	j, e := openRestartACMERenewalJournal(ctx, prior, next, p.Approval)
	if e != nil {
		return false, fail("acme_auto_attempt_not_pristine")
	}
	view := acmeRestartHistoryView{prior: prior, seal: j.seal, host: m.host}
	approved := a.authority
	approval := p.Approval
	var earlier acmeissuer.VerifiedRenewal
	if second {
		state, e := a.rollingState(ctx, prior, next, m.host)
		if e != nil || state.second == nil || !state.second.writer {
			return false, fail("acme_auto_attempt_not_pristine")
		}
		j, view, earlier = state.second, state.view, state.firstProof
		i, approved, approval = state.secondIntent, state.secondAuthority, state.secondApproval
	}
	if !j.writer || auth.Check(ctx, i) != nil {
		return false, fail("acme_auto_attempt_not_pristine")
	}
	raw, _, e := view.snapshot(ctx)
	if e != nil {
		return false, fail("acme_auto_predecessor_unavailable")
	}
	old, e := acmeissuer.DecodeRecoveryHistory(raw)
	clear(raw)
	if e != nil {
		return false, e
	}
	origin := old.Origin
	tr, ir := x509.NewCertPool(), x509.NewCertPool()
	for _, v := range []struct {
		raw  [][]byte
		pool *x509.CertPool
	}{{origin.TransportCertificates, tr}, {origin.IssuerCertificates, ir}} {
		for _, der := range v.raw {
			c, e := x509.ParseCertificate(der)
			if e != nil {
				return false, e
			}
			v.pool.AddCert(c)
		}
	}
	if auth.Check(ctx, i) != nil {
		return false, acmeissuer.ErrDenied
	}
	broker := acmeissuer.NewBroker()
	l, e := net.Listen("tcp4", a.listen)
	if e != nil {
		return false, acmeissuer.ErrDenied
	}
	defer l.Close()
	h := &http.Server{Handler: broker, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 8192}
	serverDone := make(chan struct{})
	go func() { defer close(serverDone); _ = h.Serve(l) }()
	defer func() { _ = h.Close(); <-serverDone }()
	guardDone := make(chan struct{})
	revoke := make(chan struct{})
	go func() {
		defer close(guardDone)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-revoke:
				return
			case <-ticker.C:
				if auth.Check(ctx, i) != nil {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { close(revoke); <-guardDone }()
	account := nativeAutoRenewalSigner{ctx, auth, i, nativeAutoRenewalAccount(prior, origin, p.Approval)}
	leaf := nativeAutoRenewalSigner{ctx, auth, i, nativeAutoRenewalLeaf(m, expected, p.Approval.NextLeafSPKI)}
	o := acmeissuer.Options{DirectoryURL: origin.Intent.DirectoryURL, Address: origin.Intent.Address, TermsURL: origin.Intent.TermsURL,
		TransportRoots: tr, IssuerRoots: ir, AccountKey: account, Authority: approved,
		EffectGate: nativeAutoRenewalGate{ctx, auth, i, origin.NonceURL}, Broker: broker, Timeout: 25 * time.Second, MaxRequests: 64}
	admission := &nativeRenewalWriteAdmission{branch: j.branch, seal: j.seal, check: func(checkCtx context.Context) bool {
		return ctx.Err() == nil && approved.Check(checkCtx, i) == nil
	}}
	var r *nativeResumedACMEManagement
	if second {
		j.nativeWrite = admission
		o.Authority, o.Journal = auth, j
		c, err := acmeissuer.NewContinuedRenewal(ctx, o, view, earlier, approval)
		if err == nil {
			r = &nativeResumedACMEManagement{controller: c, tls: m, previous: approval.PreviousFingerprint, approval: approval}
		}
		e = err
	} else {
		r, e = openNativeResumedACMEManagementWithWrite(ctx, prior, next, m, o, p.Approval, admission)
	}
	if e != nil {
		return false, fail("acme_auto_controller_unavailable")
	}
	defer r.Close()
	if acmeManagementHash(i) != j.seal.IntentSHA256 || auth.Check(ctx, i) != nil {
		return false, acmeissuer.ErrDenied
	}
	changed, err := r.try(ctx, acmeissuer.Request{ID: i.ID, Binding: i.Binding, Names: append([]string(nil), i.Names...), LeafKey: leaf, PreviousFingerprint: i.PreviousFingerprint}, func() bool {
		return approved.Check(ctx, i) == nil
	})
	if err != nil {
		return false, fail("acme_auto_activation_not_confirmed")
	}
	return changed, nil
}

// Load verifies startup recovery with the same policy file digest used for
// later order admission. A completed or already loaded result has no new order.
func (a *NativeAutoACMERenewal) Load(ctx context.Context, tlsPath, origin string) (*ManagementTLS, bool, error, error) {
	if a == nil {
		return nil, false, nil, ErrNativeACMEApprovalChanged
	}
	if a.IsRolling() {
		return a.loadRolling(ctx, tlsPath, origin)
	}
	w := &NativeACMERenewalWatch{path: a.authority.path, digest: a.authority.binding, expires: a.authority.expires}
	return w.Load(ctx, tlsPath, origin)
}

// NativeAutoACMERenewalStatus deliberately emits no user input or path.
func NativeAutoACMERenewalStatus(err error) string {
	if err != nil {
		switch code := err.Error(); code {
		case "acme_auto_store_unavailable", "acme_auto_attempt_not_pristine", "acme_auto_predecessor_unavailable", "acme_auto_controller_unavailable", "acme_auto_activation_not_confirmed":
			return code
		}
	}
	return "acme_auto_not_admitted"
}
