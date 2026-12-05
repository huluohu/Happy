package localai

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func loopbackFixture(t *testing.T, handler http.Handler) *Runner {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	r, err := OpenLoopback(ts.Listener.Addr().(*net.TCPAddr).Port, "fixture:test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	return r
}

func TestLoopbackApprovedPlainInference(t *testing.T) {
	var calls atomic.Int32
	r := loopbackFixture(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		var input map[string]json.RawMessage
		err := json.NewDecoder(req.Body).Decode(&input)
		if err != nil || req.Method != "POST" || req.URL.String() != "/api/generate" || req.Header.Get("Authorization") != "" || len(input) != 4 || string(input["model"]) != `"fixture:test"` || string(input["prompt"]) != `"Approved fixture question"` || string(input["stream"]) != "false" || string(input["options"]) != `{"num_predict":64,"num_ctx":1024,"num_thread":2}` {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"fixture:test","response":"local fixture answer","done":true}`))
	}))
	if calls.Load() != 0 {
		t.Fatal("provider startup contacted service")
	}
	if d := r.Descriptor(); d.ID != LoopbackID || d.Model != "fixture:test" || d.EngineSHA256 != "" || d.MaxGeneratedTokens != 64 {
		t.Fatal("provider descriptor mismatch")
	}
	result, err := r.Ask(t.Context(), "Approved fixture question")
	if err != nil || result.Text != "local fixture answer" || result.ModelID != LoopbackID || calls.Load() != 1 {
		t.Fatalf("expected single local inference: %v", err)
	}
}

func TestLoopbackDoesNotFollowRedirectAndRefusesIncompleteResult(t *testing.T) {
	for _, mode := range []string{"redirect", "incomplete", "too_long"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			r := loopbackFixture(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				switch mode {
				case "redirect":
					http.Redirect(w, req, "/not-inference", http.StatusTemporaryRedirect)
				case "incomplete":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"model":"fixture:test","response":"partial","done":false}`))
				case "too_long":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"model": "fixture:test", "response": strings.Repeat("x", 16385), "done": true})
				}
			}))
			result, err := r.Ask(t.Context(), "Approved fixture question")
			want := ErrInference
			if mode == "too_long" {
				want = ErrOutputLimit
			}
			if !errors.Is(err, want) || result.Text != "" || calls.Load() != 1 {
				t.Fatalf("unexpected inference result: %v", err)
			}
		})
	}
}
