package acmeissuer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

type independentAuthority func(context.Context, Intent) error

func (f independentAuthority) Check(ctx context.Context, i Intent) error { return f(ctx, i) }

// Removing the local context recheck after an external final admission callback
// must never allow a cancelled operation to publish its issued result.
func TestIndependentCancellationInsideFinalAdmissionCannotPublish(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	j := &memoryJournal{}
	o := options(t, f, b, &allowAuthority{}, j)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var issued atomic.Bool
	j.afterSave = func(r Record) {
		if r.Phase == "issued" {
			issued.Store(true)
		}
	}
	o.Authority = independentAuthority(func(_ context.Context, _ Intent) error {
		if issued.Load() {
			cancel()
		}
		return nil
	})
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	out, e := c.Issue(ctx, Request{ID: "independent-final-cancel", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
	if !issued.Load() || ctx.Err() == nil || f.finalizePosts != 1 {
		t.Fatal("real final-admission cancellation window not reached")
	}
	if !errors.Is(e, ErrUnknown) || len(out.Chain) != 0 || out.Fingerprint != "" {
		t.Fatalf("cancelled final admission published: err=%v chain=%d fingerprint=%q", e, len(out.Chain), out.Fingerprint)
	}
}

// Mutates only wire responses; the original CA still verifies real JWS/nonces,
// performs the independent HTTP01 GET, validates CSR and issues its real chain.
func independentResponseMutation(f *protocolFixture, change func(*http.Request, *httptest.ResponseRecorder)) {
	original := f.server.Config.Handler
	f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		original.ServeHTTP(rec, r)
		change(r, rec)
		for name, values := range rec.Header() {
			w.Header()[name] = append([]string(nil), values...)
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}
func TestIndependentTerminalAuthorizationCannotBeReactivated(t *testing.T) {
	for _, target := range []string{"authorization", "challenge"} {
		t.Run(target, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			var first atomic.Bool
			independentResponseMutation(f, func(r *http.Request, rec *httptest.ResponseRecorder) {
				if r.URL.Path != "/acme/authz/1" || first.Swap(true) {
					return
				}
				var body map[string]any
				if json.Unmarshal(rec.Body.Bytes(), &body) != nil {
					t.Fatal("fixture JSON")
				}
				if target == "authorization" {
					body["status"] = "invalid"
				} else {
					body["challenges"].([]any)[0].(map[string]any)["status"] = "invalid"
				}
				rec.Body.Reset()
				_ = json.NewEncoder(rec.Body).Encode(body)
			})
			c, e := New(options(t, f, b, &allowAuthority{}, &memoryJournal{}))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			out, e := c.Issue(context.Background(), Request{ID: "independent-terminal-" + target, Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
			if !first.Load() || f.orders != 1 {
				t.Fatal("real terminal status response not reached")
			}
			if e == nil || len(out.Chain) != 0 || f.checks != 0 || f.finalizePosts != 0 {
				t.Fatalf("terminal %s reactivated: err=%v chain=%d challengeGets=%d finalize=%d", target, e, len(out.Chain), f.checks, f.finalizePosts)
			}
		})
	}
}
