package acmeissuer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAlreadyValidAuthorizationSkipsChallengeWithoutReactivation(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	independentResponseMutation(f, func(r *http.Request, w *httptest.ResponseRecorder) {
		if r.URL.Path != "/acme/authz/1" {
			return
		}
		var body map[string]any
		if json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatal("fixture JSON")
		}
		body["status"] = "valid"
		body["challenges"] = []any{}
		w.Body.Reset()
		_ = json.NewEncoder(w.Body).Encode(body)
		f.mu.Lock()
		f.valid = true
		f.mu.Unlock()
	})
	c, e := New(options(t, f, b, &allowAuthority{}, &memoryJournal{}))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	out, e := c.Issue(context.Background(), Request{ID: "already-valid", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
	if e != nil || len(out.Chain) != 2 || f.checks != 0 || f.finalizePosts != 1 {
		t.Fatal("valid authorization was treated as invalid/pending", e)
	}
}
