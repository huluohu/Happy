package acmeissuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Independent boundary probe: the admitted/validated bytes must be the bytes sent.
func TestIndependentEffectWireCannotValidateDifferentBodyFromActualDispatch(t *testing.T) {
	account, leaf := key(t), key(t)
	pub, _ := x509.MarshalPKIXPublicKey(account.Public())
	leafDER, _ := x509.MarshalPKIXPublicKey(leaf.Public())
	var received []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received, _ = io.ReadAll(r.Body); w.WriteHeader(400) }))
	defer server.Close()
	u := server.URL + "/acme/new-order"
	kid := server.URL + "/acme/account/1"
	good := ownedFixedJWS(t, account, u, "owned-nonce", kid, []byte(`{"identifiers":[{"type":"dns","value":"owned.test"}]}`), false)
	bad := ownedFixedJWS(t, account, u, "owned-nonce", kid, []byte(`{"identifiers":[{"type":"dns","value":"other.test"}]}`), false)
	req, _ := http.NewRequest("POST", u, bytes.NewReader(bad))
	req.Header.Set("Content-Type", "application/jose+json")
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(good)), nil }
	g := &guardedTransport{base: &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}, ctx: context.Background(), check: func() error { return nil }, max: 4, origin: server.URL, prefix: "/acme/", roles: map[string]string{u: "order-create"}, gate: &ownedEffectGate{}, intent: Intent{ID: "body-authority", Names: []string{"owned.test"}}, wire: &fixedWire{account: pub, leaf: leafDER, names: []string{"owned.test"}, kid: kid, nonces: map[string]bool{"owned-nonce": true}}}
	defer g.base.CloseIdleConnections()
	res, _ := g.RoundTrip(req)
	if res != nil {
		res.Body.Close()
	}
	if bytes.Equal(received, bad) {
		t.Fatal("actual owned HTTPS received signed wrong-name body while validator inspected different GetBody bytes")
	}
	if len(received) > 0 && !bytes.Equal(received, good) {
		t.Fatal("unexpected unvalidated outbound bytes")
	}
}

func TestIndependentEffectEnvelopeNullPayloadIsNotAnEmptyString(t *testing.T) {
	account := key(t)
	pub, _ := x509.MarshalPKIXPublicKey(account.Public())
	u, kid := "https://owned.test:1443/acme/order/1", "https://owned.test:1443/acme/account/1"
	raw := ownedFixedJWS(t, account, u, "owned-nonce", kid, nil, false)
	var env map[string]json.RawMessage
	_ = json.Unmarshal(raw, &env)
	env["payload"] = json.RawMessage("null")
	raw, _ = json.Marshal(env)
	r, _ := http.NewRequest("POST", u, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/jose+json")
	wire := &fixedWire{account: pub, names: []string{"owned.test"}, kid: kid, nonces: map[string]bool{"owned-nonce": true}}
	if wire.validate(r, "order") == nil {
		t.Fatal("signed envelope payload:null accepted as base64 empty string")
	}
}

type independentNilEffectContext struct{ context.Context }

func (*independentNilEffectContext) Err() error { return nil }

type independentContextLease struct{ released int }

func (*independentContextLease) Context() context.Context {
	var p *independentNilEffectContext
	return p
}
func (l *independentContextLease) Release() { l.released++ }

type independentContextGate struct{ lease *independentContextLease }

func (g independentContextGate) Acquire(context.Context, Effect) (EffectLease, error) {
	return g.lease, nil
}
func TestIndependentEffectTypedNilContextIsDeniedAndReleased(t *testing.T) {
	l := &independentContextLease{}
	lease, e := acquireEffect(context.Background(), independentContextGate{l}, Effect{Kind: EffectCSR, Role: "csr", Intent: Intent{ID: "typednil", Names: []string{"owned.test"}}})
	if e == nil || lease != nil || l.released != 1 {
		t.Fatalf("typednil context escaped admission: err=%v nonnil=%v release=%d", e, lease != nil, l.released)
	}
}
