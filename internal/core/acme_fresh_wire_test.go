package core

// Draft copied from the existing owned protocol fixture, without its memory
// Journal/Authority helpers. The eventual test uses the actual native ledger.
import (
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
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func freshWireKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return k
}
func freshWireRoots(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate, *x509.CertPool) {
	t.Helper()
	k := freshWireKey(t)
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

type freshWireFixture struct {
	origin                   string
	challengeHost            string
	t                        *testing.T
	mu                       sync.Mutex
	server                   *httptest.Server
	challenge                *httptest.Server
	renewalChallenge         *httptest.Server
	account                  *ecdsa.PublicKey
	nonces                   map[string]bool
	n, orders, posts, checks int
	valid                    bool
	chain                    []byte
	root                     *x509.Certificate
	rootKey                  *ecdsa.PrivateKey
	issuerRoots              *x509.CertPool
	failOrder                bool
	dropAcceptedOrderNumber  int
	orderStatus              int
	badCert                  string
	swapFinalize             bool
	blockOrder               chan struct{}
	orderEntered             chan struct{}
	authPending              bool
	directoryRaw             string
	problem                  string
	swapOrderFinalize        bool
	finalizePosts            int
	accountPosts             int
	certGets                 int
	requireEAB               bool
	terms                    string
	endpointOverride         string
	firstLifetime            time.Duration
	renewedLifetimes         []time.Duration
	omitRenewedRoot          bool
	distinctOrders           bool
}

func newFreshWireFixture(t *testing.T) *freshWireFixture {
	t.Helper()
	k, c, p := freshWireRoots(t)
	f := &freshWireFixture{t: t, nonces: map[string]bool{}, root: c, rootKey: k, issuerRoots: p}
	f.challenge = httptest.NewUnstartedServer(nil)
	// Native development scope requires .test identity and explicit CA trust.
	// Generate owned transport material instead of weakening that contract.
	transportKey := freshWireKey(t)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(3), DNSNames: []string{"issuer.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &transportKey.PublicKey, transportKey)
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: transportKey}}, MinVersion: tls.VersionTLS12}
	f.server.StartTLS()
	_, port, err := net.SplitHostPort(f.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err = f.server.Certificate().VerifyHostname("issuer.test"); err != nil {
		t.Fatal(err)
	}
	f.origin = "https://issuer.test:" + port
	t.Cleanup(f.server.Close)
	t.Cleanup(f.challenge.Close)
	return f
}
func (f *freshWireFixture) url(path string) string { return f.origin + "/acme/" + path }
func (f *freshWireFixture) serve(w http.ResponseWriter, r *http.Request) {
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
	if protected.Alg != "ES256" || protected.URL != f.origin+r.URL.Path || !f.nonces[protected.Nonce] {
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
	if r.URL.Path == "/acme/new-account" {
		f.accountPosts++
	}
	current := func(endpoint string) string {
		if f.distinctOrders && f.orders > 0 {
			return fmt.Sprintf("%s/%d", endpoint, f.orders)
		}
		return endpoint + "/1"
	}
	token := "b3duZWQtY2hhbGxlbmdlLTE"
	if f.distinctOrders && f.orders > 1 {
		token = base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("owned-challenge-%d", f.orders)))
	}
	order := func() map[string]any {
		status := "pending"
		if f.valid {
			status = "ready"
		}
		if f.chain != nil {
			status = "valid"
		}
		return map[string]any{"status": status, "identifiers": []map[string]string{{"type": "dns", "value": "owned.test"}}, "authorizations": []string{f.url(current("authz"))}, "finalize": f.url(current("finalize")), "certificate": func() string {
			if f.chain != nil {
				return f.url(current("cert"))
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
		if len(v.Identifiers) != 1 || v.Identifiers[0].Type != "dns" || v.Identifiers[0].Value != "owned.test" {
			f.t.Error("wrong identifiers")
			return
		}
		f.orders++
		if f.orderStatus != 0 {
			w.WriteHeader(f.orderStatus)
			problem := f.problem
			if problem == "" {
				problem = "urn:ietf:params:acme:error:serverInternal"
			}
			write(map[string]string{"type": problem})
			return
		}
		f.valid = false
		f.chain = nil
		if f.failOrder || f.dropAcceptedOrderNumber == f.orders {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				conn.Close()
			}
			return
		}
		w.Header().Set("Location", f.url(current("order")))
		w.WriteHeader(201)
		write(order())
	case "/acme/" + current("authz"):
		status := "pending"
		if f.valid && !f.authPending {
			status = "valid"
		}
		write(map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": "owned.test"}, "challenges": []map[string]string{{"type": "http-01", "url": f.url(current("challenge")), "token": token, "status": "pending"}}})
	case "/acme/" + current("challenge"):
		ingress := f.challenge
		if f.orders > 1 && f.renewalChallenge != nil {
			ingress = f.renewalChallenge
		}
		req, _ := http.NewRequest("GET", ingress.URL+"/.well-known/acme-challenge/"+token, nil)
		req.Host = f.challengeHost
		if ingress != f.challenge {
			req.Host = "owned.test"
		}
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
		want := token + "." + base64.RawURLEncoding.EncodeToString(thumb[:])
		if res.StatusCode != 200 || string(body) != want {
			f.t.Errorf("actual challenge mismatch: %d %q", res.StatusCode, body)
			return
		}
		f.checks++
		f.valid = true
		write(map[string]string{"type": "http-01", "url": f.url(current("challenge")), "token": token, "status": "valid"})
	case "/acme/" + current("order"):
		v := order()
		if f.swapOrderFinalize {
			v["finalize"] = f.url("finalize/foreign")
		}
		write(v)
	case "/acme/" + current("finalize"):
		f.finalizePosts++
		if !f.valid {
			f.t.Error("finalize before challenge")
			return
		}
		var v struct{ CSR string }
		_ = json.Unmarshal(payload, &v)
		csr, e := x509.ParseCertificateRequest(decode(v.CSR))
		if e != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != "owned.test" {
			f.t.Error("CSR signature/names invalid")
			return
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(f.orders + 10)), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Duration(f.orders+1) * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if f.orders == 1 && f.firstLifetime > 0 {
			tpl.NotAfter = tpl.NotBefore.Add(f.firstLifetime)
		} else if index := f.orders - 2; index >= 0 && index < len(f.renewedLifetimes) && f.renewedLifetimes[index] > 0 {
			tpl.NotAfter = tpl.NotBefore.Add(f.renewedLifetimes[index])
		}
		certKey := csr.PublicKey
		switch f.badCert {
		case "san":
			tpl.DNSNames = []string{"foreign.test"}
		case "spki":
			certKey = freshWireKey(f.t).Public()
		case "expired":
			tpl.NotBefore = time.Now().Add(-2 * time.Hour)
			tpl.NotAfter = time.Now().Add(-time.Hour)
		}
		der, e := x509.CreateCertificate(rand.Reader, tpl, f.root, certKey, f.rootKey)
		if e != nil {
			f.t.Fatal(e)
		}
		f.chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if !f.omitRenewedRoot || f.orders == 1 {
			f.chain = append(f.chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.root.Raw})...)
		}
		if f.swapFinalize {
			w.Header().Set("Location", f.url("order/foreign"))
		}
		write(order())
	case "/acme/" + current("cert"), "/acme/cert/other-order":
		f.certGets++
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.chain)
	default:
		f.t.Errorf("unexpected endpoint %s", r.URL.Path)
		http.Error(w, "invalid", 400)
	}
}
