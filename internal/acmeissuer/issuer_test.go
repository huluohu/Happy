package acmeissuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type allowAuthority struct {
	mu      sync.Mutex
	deny    bool
	inspect func(Intent) bool
}

func (a *allowAuthority) Check(_ context.Context, intent Intent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deny || a.inspect != nil && !a.inspect(intent) {
		return ErrDenied
	}
	return nil
}

type memoryJournal struct {
	mu        sync.Mutex
	records   []Record
	fail      bool
	failAt    int
	saves     int
	afterSave func(Record)
}

func (j *memoryJournal) Save(_ context.Context, r Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.saves++
	if j.fail || j.failAt == j.saves {
		return ErrDenied
	}
	j.records = append(j.records, r)
	if j.afterSave != nil {
		j.afterSave(r)
	}
	return nil
}
func key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return k
}
func roots(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate, *x509.CertPool) {
	t.Helper()
	k := key(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Owned test issuer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	if e != nil {
		t.Fatal(e)
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	p := x509.NewCertPool()
	p.AddCert(c)
	return k, c, p
}

type protocolFixture struct {
	dns01                               *wireDNSFixture
	dnsPair                             bool
	dnsPairMode                         string
	dnsPairModeAt                       int
	dnsPairProof                        [2]bool
	t                                   *testing.T
	mu                                  sync.Mutex
	server                              *httptest.Server
	challenge                           *httptest.Server
	account                             *ecdsa.PublicKey
	nonces                              map[string]bool
	n, orders, posts, checks            int
	valid                               bool
	chain                               []byte
	root                                *x509.Certificate
	rootKey                             *ecdsa.PrivateKey
	issuerRoots                         *x509.CertPool
	failOrder                           bool
	failOrderAt, reuseOrderLocatorAt    int
	orderStatus                         int
	badCert                             string
	swapFinalize                        bool
	blockOrder                          chan struct{}
	orderEntered                        chan struct{}
	authPending                         bool
	authPollCanceled                    chan struct{}
	directoryRaw                        string
	problem                             string
	swapOrderFinalize                   bool
	finalizePosts                       int
	certGets                            int
	requireEAB                          bool
	terms                               string
	endpointOverride                    string
	firstLifetime                       time.Duration
	secondLifetime                      time.Duration
	distinctOrders, reusedAuthorization bool
	reusePriorURL                       bool
	reuseExpires                        time.Duration
	holdFinalize, finalizeHeld          bool
}

func fixture(t *testing.T, b *Broker) *protocolFixture {
	t.Helper()
	k, c, p := roots(t)
	f := &protocolFixture{t: t, nonces: map[string]bool{}, root: c, rootKey: k, issuerRoots: p}
	f.challenge = httptest.NewServer(b)
	t.Cleanup(f.challenge.Close)
	// Join CA handlers before closing the HTTP challenge they may still read.
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}
func (f *protocolFixture) url(path string) string { return f.server.URL + "/acme/" + path }
func (f *protocolFixture) certName() string {
	if f.dns01 != nil {
		return f.dns01.name
	}
	return "owned.test"
}

func (f *protocolFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	nonce := fmt.Sprintf("nonce-%d", f.n)
	f.nonces[nonce] = true
	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Content-Type", "application/json")
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	if r.Method == "HEAD" && r.URL.Path == "/acme/nonce" {
		return
	}
	if r.Method == "GET" && r.URL.Path == "/acme/directory" {
		if f.directoryRaw != "" {
			w.Write([]byte(f.directoryRaw))
			return
		}
		order := f.url("new-order")
		if f.endpointOverride != "" {
			order = f.endpointOverride
		}
		write(map[string]any{"newNonce": f.url("nonce"), "newAccount": f.url("new-account"), "newOrder": order, "meta": map[string]any{"termsOfService": f.terms, "externalAccountRequired": f.requireEAB}})
		return
	}
	if r.Method != "POST" {
		http.Error(w, "method", 405)
		return
	}
	f.posts++
	var envelope struct{ Protected, Payload, Signature string }
	if json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&envelope) != nil {
		f.t.Error("bad envelope")
		http.Error(w, "invalid", 400)
		return
	}
	decode := func(s string) []byte {
		v, e := base64.RawURLEncoding.DecodeString(s)
		if e != nil {
			f.t.Errorf("bad base64 %v", e)
		}
		return v
	}
	var protected struct {
		Alg, Nonce, URL, Kid string
		JWK                  *struct{ Kty, Crv, X, Y string } `json:"jwk"`
	}
	if json.Unmarshal(decode(envelope.Protected), &protected) != nil {
		f.t.Error("bad protected")
		return
	}
	if protected.Alg != "ES256" || protected.URL != f.server.URL+r.URL.Path || !f.nonces[protected.Nonce] {
		f.t.Error("URL/nonce/alg binding failed")
		http.Error(w, "invalid", 400)
		return
	}
	delete(f.nonces, protected.Nonce)
	if r.URL.Path != "/acme/new-account" && protected.JWK != nil {
		f.t.Error("JWK fallback on account-bound request")
		return
	}
	pub := f.account
	if protected.JWK != nil {
		j := protected.JWK
		if j.Kty != "EC" || j.Crv != "P-256" {
			f.t.Error("JWK invalid")
			return
		}
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(decode(j.X)), Y: new(big.Int).SetBytes(decode(j.Y))}
	} else if protected.Kid != f.url("account/1") {
		f.t.Error("KID invalid")
		return
	}
	sig := decode(envelope.Signature)
	h := sha256.Sum256([]byte(envelope.Protected + "." + envelope.Payload))
	if pub == nil || len(sig) != 64 || !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		f.t.Error("real JWS signature invalid")
		return
	}
	payload := decode(envelope.Payload)
	if f.dnsPair && f.serveOwnedPair(w, r, pub, write) {
		return
	}
	version := func() int {
		if f.distinctOrders && f.orders > 0 {
			return f.orders
		}
		return 1
	}
	resource := func(kind string) string { return f.url(fmt.Sprintf("%s/%d", kind, version())) }
	endpoint := func(kind string) string { return fmt.Sprintf("/acme/%s/%d", kind, version()) }
	challengeToken := func() string {
		return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("owned-challenge-%d", version())))
	}
	authURL := resource("authz")
	authEndpoint := endpoint("authz")
	if f.orders > 1 && f.reusePriorURL {
		authURL = f.url("authz/1")
		authEndpoint = "/acme/authz/1"
	}
	order := func() map[string]any {
		status := "pending"
		if f.valid {
			status = "ready"
		}
		if f.chain != nil {
			status = "valid"
		}
		if f.finalizeHeld {
			status = "processing"
			w.Header().Set("Retry-After", "121")
		}
		identifiers := []map[string]string{{"type": "dns", "value": f.certName()}}
		authorizations := []string{authURL}
		if f.dnsPair {
			// CA response order intentionally differs from the signed CSR
			// and authorization list order can change on later polls.
			identifiers = append(identifiers, map[string]string{"type": "dns", "value": "*." + f.certName()})
			authorizations = []string{resource("authz-base"), resource("authz-wild")}
			if f.valid {
				slices.Reverse(authorizations)
			}
		}
		return map[string]any{"status": status, "identifiers": identifiers, "authorizations": authorizations, "finalize": resource("finalize"), "certificate": func() string {
			if f.chain != nil && !f.finalizeHeld {
				return resource("cert")
			}
			return ""
		}()}
	}
	switch r.URL.Path {
	case "/acme/new-account":
		f.account = pub
		w.Header().Set("Location", f.url("account/1"))
		w.WriteHeader(201)
		write(map[string]any{"status": "valid"})
	case "/acme/new-order":
		if f.blockOrder != nil {
			close(f.orderEntered)
			<-r.Context().Done()
			return
		}
		var v struct {
			Identifiers []struct{ Type, Value string }
		}
		_ = json.Unmarshal(payload, &v)
		var got []string
		for _, id := range v.Identifiers {
			if id.Type != "dns" {
				f.t.Error("wrong identifier type")
				return
			}
			got = append(got, id.Value)
		}
		if !slices.Equal(got, f.requestedCertificateNames()) {
			f.t.Error("wrong identifiers")
			return
		}
		f.orders++
		if f.orders > 1 && f.reusePriorURL {
			authURL = f.url("authz/1")
		} else {
			authURL = resource("authz")
		}
		if f.orderStatus != 0 {
			w.WriteHeader(f.orderStatus)
			problem := f.problem
			if problem == "" {
				problem = "urn:ietf:params:acme:error:serverInternal"
			}
			write(map[string]string{"type": problem})
			return
		}
		f.valid = f.reusedAuthorization && f.reuseExpires > 0
		f.dnsPairProof = [2]bool{}
		f.chain = nil
		f.finalizeHeld = false
		if f.failOrder || f.failOrderAt == f.orders {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				conn.Close()
			}
			return
		}
		if f.reuseOrderLocatorAt == f.orders {
			w.Header().Set("Location", f.url("order/2"))
		} else {
			w.Header().Set("Location", resource("order"))
		}
		w.WriteHeader(201)
		write(order())
	case authEndpoint:
		if f.valid && f.authPollCanceled != nil {
			// The real HTTP proof already succeeded. Keep the next CA read
			// pending until the issuer's overall request context expires.
			select {
			case <-f.authPollCanceled:
				f.t.Error("unexpected authorization retry after cancellation")
				return
			default:
			}
			<-r.Context().Done()
			close(f.authPollCanceled)
			return
		}
		status := "pending"
		if f.valid && !f.authPending || f.reusedAuthorization {
			status = "valid"
		}
		v := map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": "owned.test"}, "challenges": []map[string]string{{"type": "http-01", "url": resource("challenge"), "token": challengeToken(), "status": "pending"}}}
		if f.dns01 != nil {
			v["identifier"] = map[string]string{"type": "dns", "value": strings.TrimPrefix(f.certName(), "*.")}
			v["challenges"] = []map[string]string{{"type": "dns-01", "url": resource("challenge"), "token": challengeToken(), "status": "pending"}}
			if strings.HasPrefix(f.certName(), "*.") && !f.dns01.omitWildcard || f.dns01.forceWildcard {
				v["wildcard"] = true
			}
		}

		if f.reusedAuthorization && f.reuseExpires != 0 {
			v["expires"] = time.Now().Add(f.reuseExpires).UTC().Truncate(time.Second)
		}
		write(v)
	case endpoint("challenge"):
		if f.dns01 != nil {
			x, y := pub.X.FillBytes(make([]byte, 32)), pub.Y.FillBytes(make([]byte, 32))
			jwk := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y))
			thumb := sha256.Sum256([]byte(jwk))
			digest := sha256.Sum256([]byte(challengeToken() + "." + base64.RawURLEncoding.EncodeToString(thumb[:])))
			if !f.dns01.caProof(base64.RawURLEncoding.EncodeToString(digest[:])) {
				f.t.Error("ACME CA did not see the account-bound DNS proof")
				http.Error(w, "dns", 400)
				return
			}
			f.checks++
			f.valid = true
			write(map[string]string{"type": "dns-01", "url": resource("challenge"), "token": challengeToken(), "status": "valid"})
			return
		}
		req, _ := http.NewRequest("GET", f.challenge.URL+"/.well-known/acme-challenge/"+challengeToken(), nil)
		req.Host = "owned.test"
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			f.t.Error(e)
			return
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		x, y := pub.X.FillBytes(make([]byte, 32)), pub.Y.FillBytes(make([]byte, 32))
		jwk := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y))
		thumb := sha256.Sum256([]byte(jwk))
		want := challengeToken() + "." + base64.RawURLEncoding.EncodeToString(thumb[:])
		if res.StatusCode != 200 || string(body) != want {
			f.t.Errorf("actual challenge mismatch: %d %q", res.StatusCode, body)
			return
		}
		f.checks++
		f.valid = true
		write(map[string]string{"type": "http-01", "url": resource("challenge"), "token": challengeToken(), "status": "valid"})
	case endpoint("order"):
		v := order()
		if f.swapOrderFinalize {
			v["finalize"] = f.url("finalize/foreign")
		}
		write(v)
	case endpoint("finalize"):
		f.finalizePosts++
		if !f.valid {
			f.t.Error("finalize before challenge")
			return
		}
		var v struct{ CSR string }
		_ = json.Unmarshal(payload, &v)
		csr, e := x509.ParseCertificateRequest(decode(v.CSR))
		if e != nil || csr.CheckSignature() != nil || !slices.Equal(csr.DNSNames, f.requestedCertificateNames()) {
			f.t.Error("CSR signature/names invalid")
			return
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(f.orders + 10)), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Duration(f.orders+1) * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if f.orders == 1 && f.firstLifetime > 0 {
			tpl.NotBefore = time.Now().Add(-time.Minute)
			tpl.NotAfter = tpl.NotBefore.Add(f.firstLifetime)
		} else if f.orders == 2 && f.secondLifetime > 0 {
			tpl.NotAfter = tpl.NotBefore.Add(f.secondLifetime)
		}
		certKey := csr.PublicKey
		switch f.badCert {
		case "apex-only":
			tpl.DNSNames = []string{f.certName()}
		case "san":
			tpl.DNSNames = []string{"foreign.test"}
		case "spki":
			certKey = key(f.t).Public()
		case "expired":
			tpl.NotBefore = time.Now().Add(-2 * time.Hour)
			tpl.NotAfter = time.Now().Add(-time.Hour)
		}
		der, e := x509.CreateCertificate(rand.Reader, tpl, f.root, certKey, f.rootKey)
		if e != nil {
			f.t.Fatal(e)
		}
		f.chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.root.Raw})...)
		if f.holdFinalize {
			f.finalizeHeld = true
		}
		if f.swapFinalize {
			w.Header().Set("Location", f.url("order/foreign"))
		}
		write(order())
	case endpoint("cert"), "/acme/cert/other-order":
		f.certGets++
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.chain)
	default:
		f.t.Errorf("unexpected endpoint %s", r.URL.Path)
		http.Error(w, "invalid", 400)
	}
}
func options(t *testing.T, f *protocolFixture, b *Broker, a *allowAuthority, j *memoryJournal) Options {
	p := x509.NewCertPool()
	p.AddCert(f.server.Certificate())
	return Options{DirectoryURL: f.url("directory"), Address: strings.TrimPrefix(f.server.URL, "https://"), TransportRoots: p, IssuerRoots: f.issuerRoots, AccountKey: key(t), Authority: a, Journal: j, Broker: b, Timeout: 5 * time.Second, MaxRequests: 32}
}
func TestOwnedProtocolIssueAndExplicitRenew(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	a, j := &allowAuthority{}, &memoryJournal{}
	o := options(t, f, b, a, j)
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	request := Request{ID: "owned-first", Binding: Binding{Owner: "owner", Session: "session", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	first, e := c.Issue(context.Background(), request)
	if e != nil {
		t.Fatal(e)
	}
	verifyIssuedHandshake(t, first.Chain, request.LeafKey, f.issuerRoots)
	if len(first.Chain) != 2 || first.Fingerprint == "" {
		t.Fatal("missing chain")
	}
	request.ID = "owned-renew"
	request.PreviousFingerprint = first.Fingerprint
	request.LeafKey = key(t)
	second, e := c.Issue(context.Background(), request)
	if e != nil {
		t.Fatal(e)
	}
	if first.Fingerprint == second.Fingerprint || f.orders != 2 || f.checks != 2 {
		t.Fatal("no actual renewal")
	}
	req, _ := http.NewRequest("GET", f.challenge.URL+"/.well-known/acme-challenge/b3duZWQtY2hhbGxlbmdlLTE", nil)
	req.Host = "owned.test"
	res, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatal("challenge retained")
	}
	if len(j.records) != 4 || j.records[0].Phase != "intent" || j.records[1].Phase != "issued" {
		t.Fatal("journal not ordered", j.records)
	}
}

func TestUnknownIntentBlocksFreshController(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	f.failOrder = true
	a, j := &allowAuthority{}, &memoryJournal{}
	o := options(t, f, b, a, j)
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	r := Request{ID: "owned-unknown", Binding: Binding{Owner: "owner", Session: "session", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	_, e = c.Issue(context.Background(), r)
	if e != ErrUnknown {
		t.Fatalf("want unknown: %v", e)
	}
	c.Close()
	before := f.posts
	replacement, e := New(o)
	if e == nil {
		replacement.Close()
		t.Fatal("fresh controller accepted prior journal and could replace uncertain order")
	}
	if f.posts != before {
		t.Fatal("restart dialed")
	}
}

func TestRenewalCannotChangeOriginalBinding(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	a, j := &allowAuthority{}, &memoryJournal{}
	c, e := New(options(t, f, b, a, j))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	r := Request{ID: "owned-first", Binding: Binding{Owner: "owner", Session: "session", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	v, e := c.Issue(context.Background(), r)
	if e != nil {
		t.Fatal(e)
	}
	before := f.posts
	r.ID = "foreign-renew"
	r.PreviousFingerprint = v.Fingerprint
	r.Binding.Owner = "foreign"
	r.LeafKey = key(t)
	if _, e = c.Issue(context.Background(), r); e == nil {
		t.Fatal("renew silently replaced original owner binding")
	}
	if f.posts != before {
		t.Fatal("changed binding dispatched")
	}
}

func (j *memoryJournal) Load(_ context.Context) ([]Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]Record(nil), j.records...), nil
}

func verifyIssuedHandshake(t *testing.T, chain [][]byte, k crypto.Signer, p *x509.CertPool) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: k}}}
	s.StartTLS()
	defer s.Close()
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p, ServerName: "owned.test"}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	r, e := client.Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 204 || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 ||
		!bytes.Equal(r.TLS.PeerCertificates[0].Raw, chain[0]) {
		t.Fatal("issued TLS handshake did not present the exact leaf")
	}
}

func TestNoRetryAfterPossiblyAcceptedHTTPFailure(t *testing.T) {
	for _, status := range []int{302, 307, 429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			f.orderStatus = status
			a, j := &allowAuthority{}, &memoryJournal{}
			c, e := New(options(t, f, b, a, j))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			r := Request{ID: "owned-failure", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
			_, e = c.Issue(context.Background(), r)
			if e != ErrUnknown || f.orders != 1 {
				t.Fatalf("effect retry or lost uncertainty: %v count=%d", e, f.orders)
			}
			before := f.posts
			r.ID = "replacement"
			if _, e = c.Issue(context.Background(), r); e == nil || f.posts != before {
				t.Fatal("fence failed")
			}
		})
	}
}

func TestAdmissionTrustAndCertificateFailures(t *testing.T) {
	for _, mode := range []string{"terms", "eab", "foreign-url", "transport-trust", "issuer-trust", "san", "spki", "expired", "journal", "authority", "same-key"} {
		t.Run(mode, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			a, j := &allowAuthority{}, &memoryJournal{}
			o := options(t, f, b, a, j)
			r := Request{ID: "owned-negative", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
			switch mode {
			case "terms":
				f.terms = f.url("unapproved-terms")
			case "eab":
				f.requireEAB = true
			case "foreign-url":
				f.endpointOverride = "https://outside.invalid:443/acme/new-order"
			case "transport-trust":
				o.TransportRoots = x509.NewCertPool()
			case "issuer-trust":
				o.IssuerRoots = x509.NewCertPool()
			case "san", "spki", "expired":
				f.badCert = mode
			case "journal":
				j.fail = true
			case "authority":
				a.deny = true
			case "same-key":
				r.LeafKey = o.AccountKey
			}
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			out, e := c.Issue(context.Background(), r)
			if e == nil || len(out.Chain) != 0 {
				t.Fatal("unsafe result published")
			}
			if mode == "terms" || mode == "eab" || mode == "transport-trust" || mode == "journal" || mode == "authority" || mode == "same-key" {
				if f.posts != 0 {
					t.Fatalf("pre-admission effect: %d", f.posts)
				}
			}
			if mode == "foreign-url" && f.orders != 0 {
				t.Fatal("foreign order reached")
			}
		})
	}
}

type blockedSigner struct {
	crypto.Signer
	entered chan struct{}
	release chan struct{}
}

func (s *blockedSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	close(s.entered)
	<-s.release
	return s.Signer.Sign(r, d, o)
}
func TestCloseJoinsInFlightSignerAndDiscardsLateSignature(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	a, j := &allowAuthority{}, &memoryJournal{}
	o := options(t, f, b, a, j)
	block := &blockedSigner{Signer: o.AccountKey, entered: make(chan struct{}), release: make(chan struct{})}
	o.AccountKey = block
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		_, e := c.Issue(context.Background(), Request{ID: "owned-sign", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
		done <- e
	}()
	select {
	case <-block.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("sign not reached")
	}
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close did not join signer")
	case <-time.After(20 * time.Millisecond):
	}
	close(block.release)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close stuck")
	}
	if e := <-done; e == nil {
		t.Fatal("late signature published")
	}
	if f.posts != 0 {
		t.Fatal("late signature sent")
	}
}

func TestFinalizeCannotChangeOriginalOrderLocation(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	f.swapFinalize = true
	a, j := &allowAuthority{}, &memoryJournal{}
	c, e := New(options(t, f, b, a, j))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	out, e := c.Issue(context.Background(), Request{ID: "owned-location", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
	if e == nil || len(out.Chain) != 0 {
		t.Fatal("same-origin substituted order Location accepted")
	}
}

func TestBrokerCannotBeSharedAcrossControllers(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	a, j := &allowAuthority{}, &memoryJournal{}
	o := options(t, f, b, a, j)
	first, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer first.Close()
	o.Journal = &memoryJournal{}
	second, e := New(o)
	if e == nil {
		second.Close()
		t.Fatal("second issuer can clear first issuer challenge")
	}
}

func TestCloseCancelsAndJoinsOwnedHTTPRequest(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	f.blockOrder = make(chan struct{})
	f.orderEntered = make(chan struct{})
	a, j := &allowAuthority{}, &memoryJournal{}
	c, e := New(options(t, f, b, a, j))
	if e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	r := Request{ID: "owned-block", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	go func() { _, e := c.Issue(context.Background(), r); result <- e }()
	select {
	case <-f.orderEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("request not reached")
	}
	c.Revoke()
	select {
	case e := <-result:
		if e != ErrUnknown {
			t.Fatalf("lost unknown %v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("I/O not joined")
	}
	if j.records[len(j.records)-1].Phase != "unknown" {
		t.Fatal("not fenced")
	}
}
func TestProtocolTotalBudgetAndRequestCap(t *testing.T) {
	for _, mode := range []string{"timeout", "attempts"} {
		t.Run(mode, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			a, j := &allowAuthority{}, &memoryJournal{}
			o := options(t, f, b, a, j)
			if mode == "timeout" {
				f.authPollCanceled = make(chan struct{})
				o.Timeout = time.Second // Shorter than the transport's per-request timeout.
			} else {
				o.MaxRequests = 8
			}
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			request := Request{ID: "owned-budget", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
			start := time.Now()
			out, e := c.Issue(context.Background(), request)
			elapsed := time.Since(start)
			if e != ErrUnknown || len(out.Chain) != 0 || out.Fingerprint != "" {
				t.Fatalf("budget bypass %v", e)
			}
			if mode == "attempts" {
				f.mu.Lock()
				n := f.n
				f.mu.Unlock()
				if elapsed > time.Second || n > 8 {
					t.Fatalf("request cap bypass: %d requests after %v", n, elapsed)
				}
				return
			}
			if elapsed < o.Timeout || elapsed > o.Timeout+750*time.Millisecond {
				t.Fatalf("did not exit on the overall deadline: %v", elapsed)
			}
			select {
			case <-f.authPollCanceled:
			case <-time.After(time.Second):
				t.Fatal("CA did not observe cancellation of the pending authorization read")
			}
			f.mu.Lock()
			checks, finalizes := f.checks, f.finalizePosts
			f.mu.Unlock()
			if checks != 1 || finalizes != 0 {
				t.Fatalf("expected one real HTTP proof and no finalization, got %d and %d", checks, finalizes)
			}
			req, err := http.NewRequest("GET", f.challenge.URL+"/.well-known/acme-challenge/b3duZWQtY2hhbGxlbmdlLTE", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "owned.test"
			response, err := (&http.Client{Timeout: time.Second}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusNotFound {
				t.Fatalf("expired challenge still served: %d", response.StatusCode)
			}
		})
	}
}
func TestBrokerExactHostPathTTLAndAuthority(t *testing.T) {
	b := NewBroker()
	allowed := true
	check := func() error {
		if allowed {
			return nil
		}
		return ErrDenied
	}
	if e := b.install("owned.test", "b3duZWQtY2hhbGxlbmdlLTE", "token.response", time.Now().Add(time.Second), check); e != nil {
		t.Fatal(e)
	}
	request := func(host, path string) int {
		r := httptest.NewRequest("GET", "http://owned.test"+path, nil)
		r.Host = host
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		return w.Code
	}
	if request("owned.test", "/.well-known/acme-challenge/b3duZWQtY2hhbGxlbmdlLTE") != 200 {
		t.Fatal("missing challenge")
	}
	for _, v := range [][2]string{{"foreign.test", "/.well-known/acme-challenge/b3duZWQtY2hhbGxlbmdlLTE"}, {"owned.test:80", "/.well-known/acme-challenge/b3duZWQtY2hhbGxlbmdlLTE"}, {"owned.test", "/.well-known/acme-challenge/other"}, {"owned.test", "/.well-known/acme-challenge/b3duZWQtY2hhbGxlbmdlLTE?x=1"}} {
		if request(v[0], v[1]) != 404 {
			t.Fatal("challenge scope expanded")
		}
	}
	allowed = false
	if request("owned.test", "/.well-known/acme-challenge/b3duZWQtY2hhbGxlbmdlLTE") != 404 {
		t.Fatal("revoked challenge served")
	}
	allowed = true
	b.mu.Lock()
	b.until = time.Now().Add(-time.Second)
	b.mu.Unlock()
	if request("owned.test", "/.well-known/acme-challenge/b3duZWQtY2hhbGxlbmdlLTE") != 404 {
		t.Fatal("expired challenge served")
	}
}

func TestBrokerRejectsNoncanonicalOrShortChallengeToken(t *testing.T) {
	for _, token := range []string{"short", "AAAAAAAAAAAAAAAAAAAAAB", "AAAAAAAAAAAAAAAAAAAAAA=", "a b"} {
		b := NewBroker()
		if e := b.install("owned.test", token, "response", time.Now().Add(time.Second), func() error { return nil }); e == nil {
			t.Fatalf("invalid token accepted: %q", token)
		}
	}
}

func TestExactIntentAuthorityReceivesDetachedDomainIssuerAndKeyBindings(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	a, j := &allowAuthority{}, &memoryJournal{}
	o := options(t, f, b, a, j)
	a.inspect = func(i Intent) bool {
		good := i.ID == "owned-intent" && i.Binding.Owner == "owner" && len(i.Names) == 1 && i.Names[0] == "owned.test" && i.DirectoryURL == f.url("directory") && i.Address == o.Address && len(i.AccountSPKI) == 64 && len(i.LeafSPKI) == 64 && i.AccountSPKI != i.LeafSPKI
		i.Names[0] = "mutation.invalid"
		return good
	}
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_, e = c.Issue(context.Background(), Request{ID: "owned-intent", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
	if e != nil {
		t.Fatal(e)
	}
	if j.records[0].IntentSHA256 == "" || j.records[0].IntentSHA256 != j.records[1].IntentSHA256 {
		t.Fatal("intent hash not journal bound")
	}
}
func TestStrictProtocolJSONRejectsAmbiguity(t *testing.T) {
	for _, raw := range []string{`{"x":1,"x":2}`, `{"x":1} {}`, `{"x":"\ud800"}`, `{"x":"\udc00"}`, `{"x":"\ud800\u0061"}`} {
		if _, e := strictObject([]byte(raw)); e == nil {
			t.Fatalf("ambiguous protocol JSON accepted %q", raw)
		}
	}
}
func TestSameOriginFinalizeSubstitutionStopsBeforeCSRPost(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	f.swapOrderFinalize = true
	a, j := &allowAuthority{}, &memoryJournal{}
	c, e := New(options(t, f, b, a, j))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_, e = c.Issue(context.Background(), Request{ID: "owned-substitute", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
	if e != ErrUnknown || f.finalizePosts != 0 || f.certGets != 0 {
		t.Fatal("substituted finalize progressed", e)
	}
}
func TestMalformedDirectoryCannotPopulateClientCache(t *testing.T) {
	for _, raw := range []string{`{"newOrder":"x","newOrder":"y"}`, `{} {}`, `{"x":"\ud800"}`, strings.Repeat(" ", (1<<20)+1)} {
		t.Run(fmt.Sprint(len(raw)), func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			f.directoryRaw = raw
			a, j := &allowAuthority{}, &memoryJournal{}
			c, e := New(options(t, f, b, a, j))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			_, e = c.Issue(context.Background(), Request{ID: "owned-json", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
			if e == nil || f.posts != 0 {
				t.Fatal("malformed directory caused effect")
			}
		})
	}
}
func TestBadNonceIsConservativelyNotAutomaticallyRetried(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	f.orderStatus = 400
	f.problem = "urn:ietf:params:acme:error:badNonce"
	a, j := &allowAuthority{}, &memoryJournal{}
	c, e := New(options(t, f, b, a, j))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_, e = c.Issue(context.Background(), Request{ID: "owned-badnonce", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
	if e != ErrUnknown || f.orders != 1 {
		t.Fatal("badNonce retry or uncertainty bypass", e)
	}
}

func TestPostEffectJournalOrAuthorityFailureRetainsUnknown(t *testing.T) {
	for _, mode := range []string{"journal", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			a, j := &allowAuthority{}, &memoryJournal{}
			if mode == "journal" {
				j.failAt = 2
			} else {
				j.afterSave = func(r Record) {
					if r.Phase == "issued" {
						a.mu.Lock()
						a.deny = true
						a.mu.Unlock()
					}
				}
			}
			c, e := New(options(t, f, b, a, j))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			out, e := c.Issue(context.Background(), Request{ID: "owned-publish", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
			if e != ErrUnknown || len(out.Chain) != 0 || j.records[len(j.records)-1].Phase != "unknown" || f.orders != 1 {
				t.Fatal("posteffect failure masqueraded as publish/rollback", e, j.records)
			}
		})
	}
}
func TestPrivateSignerInputsNeverMarshalOrFormat(t *testing.T) {
	k := key(t)
	for _, value := range []any{Options{AccountKey: k}, Request{LeafKey: k}} {
		raw, e := json.Marshal(value)
		if e != nil || !strings.Contains(string(raw), "[private ACME") {
			t.Fatal("private JSON leak")
		}
		if !strings.Contains(fmt.Sprintf("%+v", value), "[private ACME") {
			t.Fatal("private formatting leak")
		}
	}
}
