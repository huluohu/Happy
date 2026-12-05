package acmeissuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/acme"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

type RecoveryApproval struct {
	ID                                                           string
	Owner                                                        RecoveryOwner
	Current                                                      Binding
	OriginalID, PrefixHash, KID, OrderURL, AccountSPKI, LeafSPKI string
}
type RecoveryAuthority interface {
	CheckRecovery(context.Context, RecoveryApproval) error
}
type RecoveryReadOptions struct {
	Store       RecoveryStore
	AccountKey  crypto.Signer
	Authority   RecoveryAuthority
	Approval    RecoveryApproval
	Timeout     time.Duration
	MaxRequests int
}
type RecoveryObservation struct {
	Status            string
	OriginalUnknown   bool
	RetryAfterSeconds uint32
}
type recoveryBranchRecord struct {
	Version       int
	Approval      RecoveryApproval
	Phase, Status string
}
type RecoveryReader struct{ *recoveryReaderData }
type recoveryReaderData struct {
	mu            sync.Mutex
	wg            sync.WaitGroup
	o             RecoveryReadOptions
	h             RecoveryHistory
	raw           []byte
	recheckSource func(context.Context) error
	branch, head  string
	pub           []byte
	roots         *x509.CertPool
	issuerRoots   *x509.CertPool
	closed, used  bool
	cancel        context.CancelFunc
	order         RecoveryCheckpoint
	finalized     bool
	resumedStatus bool
}

func recoveryTrust(o RecoveryOrigin) (*x509.CertPool, *x509.CertPool, error) {
	build := func(list [][]byte, want string) (*x509.CertPool, error) {
		if len(list) == 0 || len(list) > 8 {
			return nil, ErrDenied
		}
		raw, _ := json.Marshal(list)
		if recoveryHash(raw) != want {
			return nil, ErrDenied
		}
		p := x509.NewCertPool()
		seen := map[string]bool{}
		for _, b := range list {
			if len(b) > 16384 || seen[string(b)] {
				return nil, ErrDenied
			}
			c, e := x509.ParseCertificate(b)
			if e != nil {
				return nil, ErrDenied
			}
			seen[string(b)] = true
			p.AddCert(c)
		}
		return p, nil
	}
	a, e := build(o.TransportCertificates, o.TransportTrust)
	if e != nil {
		return nil, nil, e
	}
	b, e := build(o.IssuerCertificates, o.IssuerTrust)
	return a, b, e
}
func OpenRecoveryReader(ctx context.Context, o RecoveryReadOptions) (*RecoveryReader, error) {
	if ctx == nil || ctx.Err() != nil || o.Store == nil || o.Authority == nil || o.Timeout <= 0 || o.Timeout > 30*time.Second || o.MaxRequests < 3 || o.MaxRequests > 16 || !recoveryToken(o.Approval.ID) {
		return nil, ErrDenied
	}
	a := o.Approval
	raw, e := o.Store.Load(ctx, a.OriginalID)
	if e != nil || recoveryHash(raw) != a.PrefixHash {
		return nil, ErrUnknown
	}
	var h RecoveryHistory
	if !recoveryCanonical(raw, &h) || validateRecoveryHistory(h) != nil {
		return nil, ErrUnknown
	}
	if h.Origin.Owner != a.Owner || h.Origin.Intent.ID != a.OriginalID || a.Current.Owner != a.Owner.OwnerID || !recoveryToken(a.Current.Session) || a.Current.Revision == 0 || a.AccountSPKI != h.Origin.Intent.AccountSPKI || a.LeafSPKI != h.Origin.Intent.LeafSPKI {
		return nil, ErrDenied
	}
	roots, _, e := recoveryTrust(h.Origin)
	if e != nil || !recoveryURL(h.Origin, h.Origin.NonceURL) || h.Origin.NonceURL == h.Origin.Intent.DirectoryURL {
		return nil, ErrDenied
	}
	pub, e := publicKey(o.AccountKey)
	if e != nil || recoveryHash(pub) != a.AccountSPKI {
		return nil, ErrDenied
	}
	r := &RecoveryReader{&recoveryReaderData{o: o, h: h, raw: append([]byte(nil), raw...), branch: "recovery:" + a.OriginalID + ":" + a.ID, head: recoveryHash(nil), pub: pub, roots: roots}}
	kid := ""
	for _, s := range h.Steps {
		if s.Phase == "account-observed" {
			kid = s.KID
		}
		if s.Phase == "order-observed" {
			r.order = s
		}
		if s.Phase == "finalize-intent" {
			r.finalized = true
		}
	}
	if kid == "" || kid != a.KID || r.order.OrderURL == "" || r.order.OrderURL != a.OrderURL || a.OrderURL == h.Origin.NonceURL || a.KID == h.Origin.NonceURL {
		return nil, ErrUnknown
	}
	if e = r.check(ctx); e != nil {
		return nil, e
	}
	return r, nil
}
func (r *RecoveryReader) check(ctx context.Context) error {
	if ctx.Err() != nil {
		return ErrDenied
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return ErrDenied
	}
	if r.o.Authority.CheckRecovery(ctx, r.o.Approval) != nil {
		return ErrDenied
	}
	pub, e := publicKey(r.o.AccountKey)
	if e != nil || !bytes.Equal(pub, r.pub) {
		return ErrDenied
	}
	if r.recheckSource != nil {
		if err := r.recheckSource(ctx); err != nil {
			return err
		}
	} else {
		raw, e := r.o.Store.Load(ctx, r.o.Approval.OriginalID)
		if e != nil || !bytes.Equal(raw, r.raw) {
			return ErrUnknown
		}
	}
	branch, e := r.o.Store.Load(ctx, r.branch)
	if e != nil || recoveryHash(branch) != r.head {
		return ErrUnknown
	}
	r.mu.Lock()
	closed = r.closed
	r.mu.Unlock()
	if closed || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}
func (r *RecoveryReader) save(ctx context.Context, phase, status string) error {
	b, _ := json.Marshal(recoveryBranchRecord{1, r.o.Approval, phase, status})
	if r.o.Store.CompareAndSwap(ctx, r.branch, r.head, b) != nil || ctx.Err() != nil {
		return ErrUnknown
	}
	r.head = recoveryHash(b)
	return nil
}
func (r *RecoveryReader) Close() {
	r.mu.Lock()
	r.closed = true
	if r.cancel != nil {
		r.cancel()
	}
	r.mu.Unlock()
	r.wg.Wait()
}
func (r *RecoveryReader) Revoke() { r.Close() }
func (r *RecoveryReader) Inspect(parent context.Context) (out RecoveryObservation, err error) {
	return r.inspect(parent, nil)
}

func (r *RecoveryReader) inspect(parent context.Context, fetch *resumedCertificateFetch) (out RecoveryObservation, err error) {
	if parent == nil {
		return out, ErrDenied
	}
	r.mu.Lock()
	if r.closed || r.used {
		r.mu.Unlock()
		return out, ErrDenied
	}
	r.used = true
	ctx, cancel := context.WithTimeout(parent, r.o.Timeout)
	r.cancel = cancel
	r.wg.Add(1)
	r.mu.Unlock()
	defer func() { cancel(); r.mu.Lock(); r.cancel = nil; r.mu.Unlock(); r.wg.Done() }()
	if r.check(ctx) != nil {
		return out, ErrUnknown
	}
	if r.save(ctx, "intent", "") != nil {
		return out, ErrUnknown
	}
	u, _ := url.Parse(r.h.Origin.Intent.DirectoryURL)
	c := Controller{o: Options{Address: r.h.Origin.Intent.Address, TransportRoots: r.roots}, directory: u}
	base := c.transport(ctx, func() error { return r.check(ctx) }, r.h.Origin.Intent.Names).base
	defer base.CloseIdleConnections()
	guard := &recoveryReadTransport{reader: r, ctx: ctx, base: base, fetch: fetch}
	defer func() {
		if err != nil && guard.sent {
			out = RecoveryObservation{}
			err = ErrUnknown
			sc, cc := context.WithTimeout(context.Background(), time.Second)
			defer cc()
			_ = r.save(sc, "unknown", "")
		}
	}()
	client := &acme.Client{DirectoryURL: r.h.Origin.Intent.DirectoryURL, KID: acme.KeyID(r.o.Approval.KID), Key: guardedSigner{r.o.AccountKey, func() error { return r.check(ctx) }, r.pub}, HTTPClient: &http.Client{Transport: guard, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDenied }}, RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return -1 }}
	order, e := client.GetOrder(ctx, r.o.Approval.OrderURL)
	if e != nil || order == nil || r.check(ctx) != nil {
		return out, ErrUnknown
	}
	var candidate Result
	if fetch != nil {
		if order.Status != acme.StatusValid || order.CertURL != fetch.url || !guard.certificateReady {
			return out, ErrDenied
		}
		if fetch.beforeRead != nil && fetch.beforeRead(ctx, fetch.url) != nil {
			return out, ErrDenied
		}
		chain, err := client.FetchCert(ctx, fetch.url, true)
		if err != nil || r.check(ctx) != nil {
			return out, ErrDenied
		}
		candidate, err = checkResumedCertificate(chain, r.h.Origin.Intent.Names,
			r.issuerRoots, r.o.Approval.LeafSPKI, r.h.Origin.Intent.LeafSPKI, fetch)
		if err != nil {
			return out, err
		}
	}
	if r.save(ctx, "observed", order.Status) != nil {
		return out, ErrUnknown
	}
	if r.check(ctx) != nil {
		return out, ErrUnknown
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || ctx.Err() != nil {
		return out, ErrUnknown
	}
	if fetch != nil {
		fetch.result = candidate
	}
	out = RecoveryObservation{Status: order.Status, OriginalUnknown: true}
	if order.Status == acme.StatusProcessing {
		out.RetryAfterSeconds = guard.retryAfterSeconds
	}
	return out, nil
}

type recoveryReadTransport struct {
	reader                            *RecoveryReader
	ctx                               context.Context
	base                              *http.Transport
	count, posts                      int
	sent                              bool
	directory                         bool
	retryAfterSeconds                 uint32
	fetch                             *resumedCertificateFetch
	certificateReady, certificateSent bool
	directoryMutable                  map[string]bool
}

func (g *recoveryReadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := g.reader
	g.count++
	if g.count > r.o.MaxRequests || r.check(g.ctx) != nil {
		return nil, ErrDenied
	}
	role := ""
	switch req.URL.String() {
	case r.h.Origin.Intent.DirectoryURL:
		role = "directory"
	case r.h.Origin.NonceURL:
		role = "nonce"
	case r.o.Approval.OrderURL:
		role = "order"
	default:
		if g.fetch == nil || req.URL.String() != g.fetch.url || !g.certificateReady || g.certificateSent || req.Method != "POST" {
			return nil, ErrDenied
		}
		role = "certificate"
	}
	if role == "directory" && (req.Method != "GET" || g.directory) || role == "nonce" && req.Method != "HEAD" || role == "order" && (req.Method != "POST" || !g.directory || g.posts != 0) {
		return nil, ErrDenied
	}
	if role == "order" || role == "certificate" {
		if req.Body == nil {
			return nil, ErrDenied
		}
		raw, e := io.ReadAll(io.LimitReader(req.Body, 65537))
		req.Body.Close()
		if e != nil || len(raw) > 65536 || !r.validReadJWSFor(raw, req.URL.String()) {
			return nil, ErrDenied
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
		if role == "certificate" {
			g.certificateSent = true
		} else {
			g.posts++
		}
		g.sent = true
	}
	res, e := g.base.RoundTrip(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return nil, ErrDenied
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if e != nil || len(raw) > 1<<20 || r.check(g.ctx) != nil {
		return nil, ErrDenied
	}
	if role == "directory" {
		if res.StatusCode != 200 {
			return nil, ErrDenied
		}
		m, e := strictObject(raw)
		if e != nil || stringField(m, "newNonce") != r.h.Origin.NonceURL {
			return nil, ErrDenied
		}
		// Mutating endpoints remain non-callable, but cannot relabel an approved
		// read-only resource or collide with any saved original role.
		seen := map[string]bool{r.h.Origin.Intent.DirectoryURL: true, r.h.Origin.NonceURL: true, r.o.Approval.KID: true, r.o.Approval.OrderURL: true, r.order.FinalizeURL: true}
		for _, u := range r.order.AuthURLs {
			seen[u] = true
		}
		for _, field := range []string{"newAccount", "newOrder"} {
			u := stringField(m, field)
			if !recoveryURL(r.h.Origin, u) || seen[u] {
				return nil, ErrDenied
			}
			seen[u] = true
		}

		if g.fetch != nil {
			for _, field := range []string{"revokeCert", "keyChange", "renewalInfo"} {
				if value, exists := m[field]; exists {
					u := stringField(m, field)
					if len(value) == 0 || u == "" || u == g.fetch.url {
						return nil, ErrDenied
					}
				}
			}
			g.directoryMutable = seen
		}
		g.directory = true
	}
	if role == "order" && res.StatusCode == 200 {
		if r.validateOrder(raw, res.Header.Get("Location")) != nil {
			return nil, ErrDenied
		}
		if g.fetch != nil {
			m, e := strictObject(raw)
			if e != nil {
				return nil, ErrDenied
			}
			if stringField(m, "status") == acme.StatusValid {
				if cert := stringField(m, "certificate"); cert != g.fetch.url || g.directoryMutable[cert] {
					return nil, ErrDenied
				}
				g.certificateReady = true
			}
		}
		g.retryAfterSeconds = recoveryRetryAfter(res.Header.Values("Retry-After"), time.Now())
	}
	if location := res.Header.Get("Location"); location != "" && (role != "order" || location != r.o.Approval.OrderURL) {
		return nil, ErrDenied
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// recoveryRetryAfter returns an advisory only, never permission to query
// again. Ignore ambiguous, stale and unreasonable values without inventing a
// shorter delay. Date values round up instead of telling the operator to poll
// before the stated time.
func recoveryRetryAfter(values []string, received time.Time) uint32 {
	const maxSeconds = 24 * 60 * 60
	if len(values) != 1 || len(values[0]) > 128 {
		return 0
	}
	raw := strings.Trim(values[0], " \t")
	if raw == "" {
		return 0
	}
	digits := true
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			digits = false
			break
		}
	}
	if digits {
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || n > maxSeconds {
			return 0
		}
		return uint32(n)
	}
	when, err := http.ParseTime(raw)
	if err != nil || !when.After(received) || when.After(received.Add(maxSeconds*time.Second)) {
		return 0
	}
	return uint32((when.Sub(received) + time.Second - 1) / time.Second)
}

func (r *RecoveryReader) validReadJWS(raw []byte) bool {
	return r.validReadJWSFor(raw, r.o.Approval.OrderURL)
}

func (r *RecoveryReader) validReadJWSFor(raw []byte, endpoint string) bool {
	m, e := strictObject(raw)
	if e != nil || len(m) != 3 {
		return false
	}
	for _, k := range []string{"protected", "payload", "signature"} {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	decode := func(s string) ([]byte, bool) {
		b, e := base64.RawURLEncoding.Strict().DecodeString(s)
		return b, e == nil && base64.RawURLEncoding.EncodeToString(b) == s
	}
	p, ok := decode(stringField(m, "protected"))
	if !ok {
		return false
	}
	h, e := strictObject(p)
	if e != nil || len(h) != 4 || stringField(h, "alg") != "ES256" || stringField(h, "kid") != r.o.Approval.KID || stringField(h, "url") != endpoint || stringField(h, "nonce") == "" {
		return false
	}
	if string(m["payload"]) != `""` {
		return false
	}
	payload, ok := decode(stringField(m, "payload"))
	if !ok || len(payload) != 0 {
		return false
	}
	sig, ok := decode(stringField(m, "signature"))
	return ok && len(sig) == 64
}
func (r *RecoveryReader) validateOrder(raw []byte, location string) error {
	m, e := strictObject(raw)
	if e != nil || location != "" && location != r.o.Approval.OrderURL {
		return ErrDenied
	}
	var ids []struct{ Type, Value string }
	if json.Unmarshal(m["identifiers"], &ids) != nil || len(ids) != len(r.h.Origin.Intent.Names) {
		return ErrDenied
	}
	for i, v := range ids {
		if v.Type != "dns" || v.Value != r.h.Origin.Intent.Names[i] {
			return ErrDenied
		}
	}
	var auth []string
	if json.Unmarshal(m["authorizations"], &auth) != nil || !reflect.DeepEqual(auth, r.order.AuthURLs) || stringField(m, "finalize") != r.order.FinalizeURL {
		return ErrDenied
	}
	status := stringField(m, "status")
	switch status {
	case "pending", "ready", "processing", "invalid":
	case "valid":
		if !r.finalized {
			return ErrDenied
		}
	default:
		return ErrDenied
	}
	certificate := stringField(m, "certificate")
	if r.resumedStatus && status == "valid" && (certificate == "" || certificate == r.h.Origin.Intent.DirectoryURL) {
		return ErrDenied
	}
	if cert := certificate; cert != "" {
		if status != "valid" || !recoveryURL(r.h.Origin, cert) || cert == r.o.Approval.OrderURL || cert == r.o.Approval.KID || cert == r.order.FinalizeURL || cert == r.h.Origin.NonceURL {
			return ErrDenied
		}
		for _, u := range r.order.AuthURLs {
			if cert == u {
				return ErrDenied
			}
		}
	}
	return nil
}

func (RecoveryReadOptions) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME recovery options]")
}
func (RecoveryReadOptions) MarshalJSON() ([]byte, error) {
	return []byte(`"[private ACME recovery options]"`), nil
}
func (RecoveryReader) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME recovery reader]")
}
func (RecoveryReader) MarshalJSON() ([]byte, error) {
	return []byte(`"[private ACME recovery reader]"`), nil
}
