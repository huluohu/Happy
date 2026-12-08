// Package acmeissuer is an explicit, loopback-qualified RFC8555 controller.
// It does not install ingress, persist private keys, or integrate Gateway/UI.
package acmeissuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/acme"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var ErrDenied = errors.New("acme_issuer_denied")
var ErrUnknown = errors.New("acme_issuer_unknown")
var ErrRenewalNotDue = errors.New("acme_issuer_renewal_not_due")

type Binding struct {
	Owner, Session string
	Revision       uint64
}
type Intent struct {
	Purpose                                                                     string
	ID                                                                          string
	Binding                                                                     Binding
	Names                                                                       []string
	DirectoryURL, Address, TermsURL, AccountSPKI, LeafSPKI, PreviousFingerprint string
	DNS01Binding                                                                string `json:",omitempty"`
	DNS01AccountURL                                                             string `json:",omitempty"`
	DNS01PreviousOrderURL                                                       string `json:",omitempty"`
}
type Record struct {
	ID, Phase, OrderURL, Fingerprint, IntentSHA256 string
	Binding                                        Binding
	// RenewalChain is canonical JSON for public DER only, committed in the
	// exact terminal due-renewal record. Initial/fresh records omit it.
	RenewalChain string `json:",omitempty"`
	// OrderBinding is canonical ResumedOrderBinding in the observed-order
	// checkpoint only. Older checkpoints never authorize a bound read.
	OrderBinding string `json:",omitempty"`
	// DNS01Value is present only in the durable, private DNS mutation record.
	DNS01Value string `json:",omitempty"`
	DNS01Name  string `json:",omitempty"`
}

type ResumedOrderBinding struct {
	AccountURL, FinalizeURL, AuthorizationURL string
}

func DecodeResumedOrderBinding(raw string) (ResumedOrderBinding, bool) {
	var b ResumedOrderBinding
	ok := len(raw) <= 8<<10 && recoveryCanonical([]byte(raw), &b)
	return b, ok
}

// ValidFor restricts each role to a different canonical resource inside the
// discovered directory's origin and prefix. Native custody separately pins
// the account against the original signed account observation.
func (b ResumedOrderBinding) ValidFor(directory, order string) bool {
	base, err := url.Parse(directory)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.Port() == "" || base.ForceQuery ||
		!strings.HasSuffix(base.Path, "/directory") {
		return false
	}
	origin := RecoveryOrigin{Intent: Intent{DirectoryURL: directory}}
	if !recoveryURL(origin, directory) {
		return false
	}
	seen := map[string]bool{directory: true}
	for _, raw := range []string{order, b.AccountURL, b.FinalizeURL, b.AuthorizationURL} {
		u, e := url.Parse(raw)
		if e != nil || u.ForceQuery || u.Opaque != "" || len(raw) == 0 || len(raw) > 2048 || seen[raw] || !recoveryURL(origin, raw) {
			return false
		}
		seen[raw] = true
	}
	return true
}

type Authority interface {
	Check(context.Context, Intent) error
}

// Journal.Save must durably commit or return an error; this package supplies no
// fake persistent implementation. A failing result after dispatch fences issuer.
type Journal interface {
	Save(context.Context, Record) error
	Load(context.Context) ([]Record, error)
}
type Options struct {
	EffectGate                      EffectGate
	DirectoryURL, Address, TermsURL string
	TransportRoots, IssuerRoots     *x509.CertPool
	AccountKey                      crypto.Signer
	Authority                       Authority
	Journal                         Journal
	Broker                          *Broker
	DNS01                           *OwnedDNS01
	Timeout                         time.Duration
	MaxRequests                     int
}
type Request struct {
	ID                  string
	Binding             Binding
	Names               []string
	LeafKey             crypto.Signer
	PreviousFingerprint string
}
type Result struct {
	Chain       [][]byte
	Fingerprint string
}
type Controller struct {
	o                      Options
	directory              *url.URL
	mu                     sync.Mutex
	closed, busy, fenced   bool
	cancel                 context.CancelFunc
	wg                     sync.WaitGroup
	last                   string
	lastBinding            Binding
	lastNames              []string
	lastIssued, lastExpiry time.Time
	used                   map[string]bool
	client                 *acme.Client
	accountSPKI            []byte
	resumed                *resumedRenewal
	dnsRenewalAccount      string
	dnsRenewalPriorOrder   string
}

var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func namesValid(names []string) bool {
	if len(names) < 1 || len(names) > 8 {
		return false
	}
	for i, n := range names {
		if len(n) > 253 || !strings.Contains(n, ".") || net.ParseIP(n) != nil || i > 0 && names[i-1] >= n {
			return false
		}
		for _, s := range strings.Split(n, ".") {
			if !label.MatchString(s) {
				return false
			}
		}
	}
	return true
}
func publicKey(k crypto.Signer) ([]byte, error) {
	if k == nil || reflect.ValueOf(k).Kind() == reflect.Pointer && reflect.ValueOf(k).IsNil() {
		return nil, ErrDenied
	}
	p, ok := k.Public().(*ecdsa.PublicKey)
	if !ok || p.Curve == nil || p.Curve.Params().BitSize != 256 || p.X == nil || p.Y == nil || !p.Curve.IsOnCurve(p.X, p.Y) {
		return nil, ErrDenied
	}
	return x509.MarshalPKIXPublicKey(p)
}
func New(o Options) (*Controller, error) {
	return newController(o, false)
}

func newController(o Options, ownedDNSRenewal bool) (*Controller, error) {
	private := o.DNS01 != nil && o.DNS01.private != nil
	if private && (!ownedDNSRenewal || !o.DNS01.admitsPrivateIssuer(o.DirectoryURL, o.Address)) {
		return nil, ErrDenied
	}
	if o.EffectGate != nil && (nilEffectValue(o.EffectGate) || o.DNS01 != nil) || o.DNS01 != nil && o.DNS01.Binding() == "" {
		return nil, ErrDenied
	}
	u, e := url.Parse(o.DirectoryURL)
	host, port, ae := net.SplitHostPort(o.Address)
	ip := net.ParseIP(host)
	if e != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || !strings.HasSuffix(u.Path, "/directory") || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") || u.Port() == "" || ae != nil || ip == nil || (!private && !ip.IsLoopback()) || port != u.Port() || o.TransportRoots == nil || o.IssuerRoots == nil || o.Authority == nil || o.Journal == nil || o.Broker == nil || o.Timeout <= 0 || o.Timeout > 30*time.Second || o.MaxRequests < 8 || o.MaxRequests > 64 {
		return nil, ErrDenied
	}
	accountSPKI, keyErr := publicKey(o.AccountKey)
	if keyErr != nil {
		return nil, ErrDenied
	}
	if o.TermsURL != "" {
		v, e := url.Parse(o.TermsURL)
		if e != nil || v.Scheme != u.Scheme || v.Host != u.Host || v.User != nil || v.Fragment != "" || v.RawQuery != "" {
			return nil, ErrDenied
		}
	}
	loadCtx, loadCancel := context.WithTimeout(context.Background(), time.Second)
	defer loadCancel()
	records, loadErr := o.Journal.Load(loadCtx)
	if loadErr != nil || len(records) != 0 {
		return nil, ErrUnknown
	}
	if !o.Broker.claim() {
		return nil, ErrDenied
	}
	o.TransportRoots = o.TransportRoots.Clone()
	o.IssuerRoots = o.IssuerRoots.Clone()
	return &Controller{o: o, directory: u, used: map[string]bool{}, accountSPKI: accountSPKI}, nil
}

// Close revokes admission, cancels I/O and joins all signing/request leases.
func (c *Controller) Close() {
	c.mu.Lock()
	c.closed = true
	if c.cancel != nil {
		c.cancel()
	}
	c.mu.Unlock()
	c.wg.Wait()
	c.o.Broker.clear()
}
func (c *Controller) Revoke() { c.Close() }

type guardedSigner struct {
	key   crypto.Signer
	check func() error
	spki  []byte
}

func (s guardedSigner) Public() crypto.PublicKey { p, _ := x509.ParsePKIXPublicKey(s.spki); return p }
func (s guardedSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	if s.check() != nil {
		return nil, ErrDenied
	}
	v, e := s.key.Sign(r, d, o)
	if s.check() != nil || e != nil {
		return nil, ErrDenied
	}
	p := s.Public().(*ecdsa.PublicKey)
	if !ecdsa.VerifyASN1(p, d, v) {
		return nil, ErrDenied
	}
	return v, e
}
func (c *Controller) Issue(parent context.Context, r Request) (Result, error) {
	return c.issue(parent, r, nil, false)
}

// RenewWhenDue can be called by a timer while the same approved controller
// is live. An early check does not spend the request ID or touch the journal
// or CA. Restarted durable renewal requires a separate predecessor contract.
func (c *Controller) RenewWhenDue(parent context.Context, r Request) (Result, error) {
	return c.issue(parent, r, nil, true)
}

func (c *Controller) issue(parent context.Context, r Request, recorded *recordedOperation, dueOnly bool) (out Result, err error) {
	r.Names = append([]string(nil), r.Names...)
	if parent == nil || parent.Err() != nil || !tokenPattern.MatchString(r.ID) || r.Binding.Owner == "" || r.Binding.Session == "" || len(r.Binding.Owner) > 128 || len(r.Binding.Session) > 128 || r.Binding.Revision == 0 ||
		c.o.DNS01 == nil && !namesValid(r.Names) ||
		c.o.DNS01 != nil && (!c.o.DNS01.accepts(r.Names) || dueOnly != (c.dnsRenewalAccount != "") || (r.PreviousFingerprint != "") != dueOnly || recorded != nil || c.resumed != nil) {
		return out, ErrDenied
	}
	if c.resumed != nil && (!dueOnly || recorded != nil || !c.resumed.permits(r)) {
		return out, ErrDenied
	}
	c.mu.Lock()
	if recorded != nil && (c.client != nil || r.PreviousFingerprint != "") || c.closed || c.busy || c.fenced || c.used[r.ID] || r.PreviousFingerprint != c.last || c.last != "" && (r.Binding != c.lastBinding || !reflect.DeepEqual(r.Names, c.lastNames)) {
		c.mu.Unlock()
		return out, ErrDenied
	}
	previousExpiry := c.lastExpiry
	var dueStart time.Time
	var inheritedAccount acme.KeyID
	if c.dnsRenewalAccount != "" {
		inheritedAccount = acme.KeyID(c.dnsRenewalAccount)
	} else if c.client != nil {
		inheritedAccount = c.client.KID
	}
	if c.last != "" {
		// A live renewal can operate only on the account observed during the
		// successful prior issuance. Check before journal admission or CA I/O.
		origin := guardedTransport{
			origin: c.directory.Scheme + "://" + c.directory.Host,
			prefix: strings.TrimSuffix(c.directory.Path, "directory"),
		}
		if inheritedAccount == "" || !origin.inOrigin(string(inheritedAccount)) {
			c.mu.Unlock()
			return out, ErrDenied
		}
	}
	if dueOnly {
		now := time.Now()
		issued, expires := c.lastIssued.Unix(), previousExpiry.Unix()
		if recorded != nil || c.last == "" || c.client == nil && c.dnsRenewalAccount == "" || expires <= issued || now.Before(c.lastIssued) || !now.Before(previousExpiry) {
			c.mu.Unlock()
			return out, ErrDenied
		}
		dueStart = time.Unix(expires-(expires-issued)/3, 0)
		if now.Before(dueStart) {
			c.mu.Unlock()
			return out, ErrRenewalNotDue
		}
	}
	ctx, cancel := context.WithTimeout(parent, c.o.Timeout)
	c.busy = true
	c.cancel = cancel
	c.used[r.ID] = true
	c.wg.Add(1)
	c.mu.Unlock()
	defer func() {
		cancel()
		c.o.Broker.clear()
		c.mu.Lock()
		c.busy = false
		c.cancel = nil
		c.mu.Unlock()
		c.wg.Done()
	}()
	account, e := publicKey(c.o.AccountKey)
	leaf, le := publicKey(r.LeafKey)
	if e != nil || le != nil || bytes.Equal(account, leaf) || !bytes.Equal(account, c.accountSPKI) ||
		c.resumed != nil && recoveryHash(leaf) != c.resumed.approval.NextLeafSPKI {
		return out, ErrDenied
	}
	accountHash, leafHash := sha256.Sum256(account), sha256.Sum256(leaf)
	purpose := "issue"
	if r.PreviousFingerprint != "" {
		purpose = "renew"
	}
	intent := Intent{Purpose: purpose, ID: r.ID, Binding: r.Binding, Names: append([]string(nil), r.Names...), DirectoryURL: c.o.DirectoryURL, Address: c.o.Address, TermsURL: c.o.TermsURL, AccountSPKI: hex.EncodeToString(accountHash[:]), LeafSPKI: hex.EncodeToString(leafHash[:]), PreviousFingerprint: r.PreviousFingerprint}
	if c.o.DNS01 != nil {
		intent.DNS01Binding = c.o.DNS01.Binding()
		intent.DNS01AccountURL = c.dnsRenewalAccount
		intent.DNS01PreviousOrderURL = c.dnsRenewalPriorOrder
	}
	intentJSON, _ := json.Marshal(intent)
	intentHash := sha256.Sum256(intentJSON)
	check := func() error {
		now := time.Now()
		if ctx.Err() != nil || dueOnly && (!now.Before(previousExpiry) || c.dnsRenewalAccount != "" && now.Before(dueStart)) {
			return ErrDenied
		}
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return ErrDenied
		}
		copyIntent := intent
		copyIntent.Names = append([]string(nil), intent.Names...)
		if c.o.Authority.Check(ctx, copyIntent) != nil || recorded != nil && recorded.check(ctx, intent) != nil {
			return ErrDenied
		}
		if c.resumed != nil {
			if _, err := c.resumed.read(ctx); err != nil {
				return ErrDenied
			}
		}
		currentAccount, ae := publicKey(c.o.AccountKey)
		currentLeaf, le := publicKey(r.LeafKey)
		if ae != nil || le != nil || !bytes.Equal(account, currentAccount) || !bytes.Equal(leaf, currentLeaf) {
			return ErrDenied
		}
		c.mu.Lock()
		closed = c.closed
		c.mu.Unlock()
		if ctx.Err() != nil || closed {
			return ErrDenied
		}
		return nil
	}

	if check() != nil || c.o.DNS01 != nil && (c.o.DNS01.confirmAlias(ctx) != nil || check() != nil) {
		return out, ErrDenied
	}

	// Native two-ledger custody requires intent before initial history CAS.
	record := Record{ID: r.ID, Binding: r.Binding, Phase: "intent", IntentSHA256: hex.EncodeToString(intentHash[:])}
	if c.o.Journal.Save(ctx, record) != nil {
		if recorded != nil {
			c.mu.Lock()
			c.fenced = true
			c.mu.Unlock()
			return Result{}, ErrUnknown
		}
		return out, ErrDenied
	}
	if recorded != nil {
		recorded.recorder, e = NewRecoveryRecorder(ctx, recorded.store, recorded.origin)
		if e != nil {
			c.mu.Lock()
			c.fenced = true
			c.mu.Unlock()
			return Result{}, ErrUnknown
		}
		if check() != nil {
			return Result{}, ErrDenied
		}
	}
	transport := c.transport(ctx, check, r.Names)
	transport.recorded = recorded
	transport.gate = c.o.EffectGate
	transport.intent = intent
	transport.dns01 = c.o.DNS01 != nil
	transport.dnsPair = transport.dns01 && c.o.DNS01.pair
	if c.o.EffectGate != nil || c.o.DNS01 != nil {
		transport.wire = &fixedWire{kid: string(inheritedAccount), account: append([]byte(nil), account...), leaf: append([]byte(nil), leaf...), names: append([]string(nil), r.Names...), terms: c.o.TermsURL, nonces: map[string]bool{}}
	}
	defer transport.base.CloseIdleConnections()
	defer func() {
		if err != nil {
			out = Result{}
			record.Phase = "failed"
			record.Fingerprint = ""
			record.RenewalChain = ""
			if transport.sent.Load() || transport.uncertain.Load() || errors.Is(err, ErrUnknown) {
				record.Phase = "unknown"
				c.mu.Lock()
				c.fenced = true
				c.mu.Unlock()
				err = ErrUnknown
			}
			saveCtx, saveCancel := context.WithTimeout(context.Background(), time.Second)
			defer saveCancel()
			if c.o.Journal.Save(saveCtx, record) != nil {
				c.mu.Lock()
				c.fenced = true
				c.mu.Unlock()
				err = ErrUnknown
			}
		}
	}()
	client := &acme.Client{DirectoryURL: c.o.DirectoryURL, KID: inheritedAccount, Key: guardedSigner{c.o.AccountKey, check, account}, HTTPClient: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDenied }}, RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return -1 }}
	directory, e := client.Discover(ctx)
	if e != nil {
		return out, ErrDenied
	}
	if directory.ExternalAccountRequired || directory.Terms != "" && directory.Terms != c.o.TermsURL ||
		c.resumed != nil && directory.NonceURL != c.resumed.nonceURL {
		return out, ErrDenied
	}
	if client.KID == "" {
		if c.resumed != nil {
			return out, ErrDenied
		}
		a, e := client.Register(ctx, &acme.Account{}, func(terms string) bool { return c.o.TermsURL != "" && terms == c.o.TermsURL })
		if e != nil || a == nil || !transport.inOrigin(a.URI) {
			return out, ErrDenied
		}
		client.KID = acme.KeyID(a.URI)
	}
	c.client = client
	identifiers := make([]acme.AuthzID, len(r.Names))
	for i, n := range r.Names {
		identifiers[i] = acme.AuthzID{Type: "dns", Value: n}
	}
	order, e := client.AuthorizeOrder(ctx, identifiers)
	if e != nil {
		return out, ErrDenied
	}
	if !transport.allowed(order.URI) || !transport.allowed(order.FinalizeURL) || len(order.AuthzURLs) != len(r.Names) ||
		c.resumed != nil && c.resumed.retiredOrder(order.URI) {
		return out, ErrDenied
	}
	record.OrderURL = order.URI
	if !matchOwnedOrderIdentifiers(order.Identifiers, identifiers, transport.dnsPair) {
		return out, ErrDenied
	}
	if c.resumed != nil {
		// Persist the exact new order before proof/finalization. A crash or
		// uncertain checkpoint cannot become another new-order attempt.
		binding := ResumedOrderBinding{AccountURL: string(inheritedAccount), FinalizeURL: order.FinalizeURL, AuthorizationURL: order.AuthzURLs[0]}
		if !binding.ValidFor(c.o.DirectoryURL, order.URI) || !transport.allowed(binding.AuthorizationURL) ||
			binding.AccountURL == c.resumed.nonceURL || binding.FinalizeURL == c.resumed.nonceURL || binding.AuthorizationURL == c.resumed.nonceURL ||
			c.resumed.retiredOrder(binding.FinalizeURL) || c.resumed.retiredOrder(binding.AuthorizationURL) {
			return out, ErrDenied
		}
		encoded, err := json.Marshal(binding)
		if err != nil {
			return out, ErrDenied
		}
		checkpoint := record
		checkpoint.Phase, checkpoint.OrderBinding = "order-observed", string(encoded)
		if check() != nil || c.o.Journal.Save(ctx, checkpoint) != nil {
			return out, ErrUnknown
		}
	}
	if transport.dnsPair {
		if e := c.completeOwnedDNS01Pair(ctx, client, transport, check, &record, order.AuthzURLs, r.Names); e != nil {
			return out, e
		}
	} else {
		for i, authURL := range order.AuthzURLs {
			if !transport.allowed(authURL) {
				return out, ErrDenied
			}
			auth, e := client.GetAuthorization(ctx, authURL)
			if e != nil || auth.Identifier.Type != "dns" || !authorizationNameMatches(r.Names[i], auth.Identifier.Value, auth.Wildcard, transport.dns01) {
				return out, ErrDenied
			}
			if auth.Status == acme.StatusValid {
				if c.o.DNS01 != nil {
					return out, ErrDenied
				}
				if c.resumed != nil && !c.resumed.mayReuseAuthorization(ctx, authURL, auth.Expires) {
					return out, ErrDenied
				}
				continue
			}
			if auth.Status != acme.StatusPending {
				return out, ErrDenied
			}
			var challenge *acme.Challenge
			for _, ch := range auth.Challenges {
				if ch != nil && ch.Type == transport.challengeType() {
					if challenge != nil {
						return out, ErrDenied
					}
					challenge = ch
				}
			}
			if challenge == nil || challenge.Status != acme.StatusPending || !transport.allowed(challenge.URI) || !challengeTokenValid(challenge.Token) {
				return out, ErrDenied
			}
			if c.o.DNS01 != nil {
				value, e := client.DNS01ChallengeRecord(challenge.Token)
				if e != nil {
					return out, ErrDenied
				}
				if e = c.completeOwnedDNS01(ctx, client, check, &record, challenge, authURL, r.Names[i], value); e != nil {
					return out, e
				}
				continue
			}
			response, e := client.HTTP01ChallengeResponse(challenge.Token)
			if e != nil {
				return out, ErrDenied
			}
			deadline, _ := ctx.Deadline()
			if e = c.o.Broker.installAdmitted(r.Names[i], challenge.Token, response, deadline, check, c.o.EffectGate, intent); e != nil {
				return out, ErrDenied
			}
			if _, e = client.Accept(ctx, challenge); e != nil {
				return out, ErrDenied
			}
			if _, e = client.WaitAuthorization(ctx, authURL); e != nil {
				return out, ErrDenied
			}
			c.o.Broker.clear()
		}
	}
	order, e = client.WaitOrder(ctx, order.URI)
	if e != nil || !transport.allowed(order.FinalizeURL) || !transport.allowed(order.URI) {
		return out, ErrDenied
	}
	csr, e := c.createFixedCSR(ctx, intent, r, check, leaf)
	if e != nil {
		return out, ErrDenied
	}
	if c.resumed != nil {
		// A future status reader can distinguish an order which only exists
		// from one that was ready for finalization. The saved intent grants
		// no retry or certificate fetch if the effect becomes uncertain.
		if order.Status != acme.StatusReady || order.URI != record.OrderURL {
			return out, ErrDenied
		}
		checkpoint := record
		checkpoint.Phase = "finalize-intent"
		if check() != nil || c.o.Journal.Save(ctx, checkpoint) != nil {
			return out, ErrUnknown
		}
	}
	chain, certURL, e := client.CreateCertFromOrder(ctx, order, csr, true)
	if e != nil || !transport.allowed(certURL) || check() != nil {
		return out, ErrDenied
	}
	if e = validateChainAtMode(chain, leaf, r.Names, c.o.IssuerRoots, time.Now(), c.o.DNS01 != nil); e != nil {
		return out, ErrDenied
	}
	issuedLeaf, e := x509.ParseCertificate(chain[0])
	if e != nil || dueOnly && !issuedLeaf.NotAfter.After(previousExpiry) {
		return out, ErrDenied
	}
	h := sha256.Sum256(chain[0])
	out = Result{Chain: chain, Fingerprint: hex.EncodeToString(h[:])}
	if check() != nil {
		return Result{}, ErrDenied
	}
	// An issued journal record may only reference already durable issued history.
	if recorded != nil {
		if e := recorded.recorder.Checkpoint(ctx, RecoveryCheckpoint{Phase: "issued"}); e != nil {
			return Result{}, e
		}
		if check() != nil {
			return Result{}, ErrDenied
		}
	}
	record.Phase = "issued"
	record.Fingerprint = out.Fingerprint
	if dueOnly {
		record.RenewalChain, e = encodeRenewalChain(chain)
		if e != nil {
			return Result{}, e
		}
	}
	if check() != nil || c.o.Journal.Save(ctx, record) != nil {
		return Result{}, ErrDenied
	}
	if check() != nil {
		return Result{}, ErrDenied
	}
	c.mu.Lock()
	if c.closed || ctx.Err() != nil {
		c.mu.Unlock()
		return Result{}, ErrDenied
	}
	c.last = out.Fingerprint
	c.lastBinding = r.Binding
	c.lastNames = append([]string(nil), r.Names...)
	c.lastIssued, c.lastExpiry = issuedLeaf.NotBefore, issuedLeaf.NotAfter
	if c.dnsRenewalAccount != "" {
		c.fenced = true
	}
	c.mu.Unlock()
	return out, nil
}
func (c *Controller) createFixedCSR(ctx context.Context, intent Intent, r Request, check func() error, leaf []byte) ([]byte, error) {
	lease, e := acquireEffect(ctx, c.o.EffectGate, Effect{Kind: EffectCSR, Intent: intent, Role: "csr"})
	if e != nil {
		return nil, e
	}
	if lease != nil {
		defer lease.Release()
	}
	if check() != nil {
		return nil, ErrDenied
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: r.Names}, guardedSigner{r.LeafKey, check, leaf})
	if e != nil || check() != nil || lease != nil && (lease.Context().Err() != nil || validateFixedCSR(csr, leaf, r.Names) != nil) {
		return nil, ErrDenied
	}
	return csr, nil
}

func validateChain(chain [][]byte, spki []byte, names []string, roots *x509.CertPool) error {
	return validateChainAt(chain, spki, names, roots, time.Now())
}
func validateChainAt(chain [][]byte, spki []byte, names []string, roots *x509.CertPool, at time.Time) error {
	return validateChainAtMode(chain, spki, names, roots, at, false)
}

func validateChainAtMode(chain [][]byte, spki []byte, names []string, roots *x509.CertPool, at time.Time, dns01 bool) error {
	if len(chain) < 1 || len(chain) > 5 {
		return ErrDenied
	}
	cert, e := x509.ParseCertificate(chain[0])
	if e != nil || !bytes.Equal(cert.RawSubjectPublicKeyInfo, spki) || len(cert.IPAddresses) > 0 || len(cert.EmailAddresses) > 0 || len(cert.URIs) > 0 || cert.IsCA {
		return ErrDenied
	}
	got := append([]string(nil), cert.DNSNames...)
	sort.Strings(got)
	if !reflect.DeepEqual(got, names) {
		return ErrDenied
	}
	inter := x509.NewCertPool()
	for _, der := range chain[1:] {
		v, e := x509.ParseCertificate(der)
		if e != nil {
			return ErrDenied
		}
		inter.AddCert(v)
	}
	for _, name := range names {
		// A literal wildcard has already been compared with the full exact
		// SAN set. Verify chain and ServerAuth without passing the pattern as
		// a concrete TLS hostname; the handshake still checks concrete hosts.
		if dns01 && strings.HasPrefix(name, "*.") {
			name = ""
		}
		if _, e = cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
			return ErrDenied
		}
	}
	return nil
}

func (o Options) Format(s fmt.State, _ rune)     { io.WriteString(s, "[private ACME issuer options]") }
func (o Options) MarshalJSON() ([]byte, error)   { return []byte(`"[private ACME issuer options]"`), nil }
func (r Request) Format(s fmt.State, _ rune)     { io.WriteString(s, "[private ACME request]") }
func (r Request) MarshalJSON() ([]byte, error)   { return []byte(`"[private ACME request]"`), nil }
func (c *Controller) Format(s fmt.State, _ rune) { io.WriteString(s, "[private ACME controller]") }
