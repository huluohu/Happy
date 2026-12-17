package localai

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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

type closeTestTransport func(*http.Request) (*http.Response, error)

func (f closeTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCloseWaitsForCancelledTransportToUnwind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, e := OpenLoopback(18181, "fixture:test", false)
		if e != nil {
			t.Fatal(e)
		}
		started := make(chan struct{})
		cancelled := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unblock()
		r.loopback.client.Transport = closeTestTransport(func(req *http.Request) (*http.Response, error) {
			close(started)
			<-req.Context().Done()
			close(cancelled)
			// Cancellation is not a join; hold the original admitted worker
			// inside the transport until after all Close callers are waiting.
			<-release
			return nil, req.Context().Err()
		})
		ask := make(chan error, 1)
		go func() {
			_, e := r.Ask(context.Background(), "owned cancellation fixture")
			ask <- e
		}()
		synctest.Wait()
		select {
		case <-started:
		default:
			t.Fatal("real runner did not enter the owned transport")
		}
		const callers = 3
		joined := make(chan error, callers)
		for range callers {
			go func() { joined <- r.Close(context.Background()) }()
		}
		synctest.Wait()
		select {
		case <-cancelled:
		default:
			t.Fatal("close did not cancel the original transport")
		}
		select {
		case <-r.done:
			t.Fatal("runner signalled cleanup while the original transport was still held")
		default:
		}
		select {
		case e := <-joined:
			t.Fatalf("Close returned before the original transport unwound: %v", e)
		default:
		}
		if _, e := r.Ask(context.Background(), "new request"); !errors.Is(e, ErrClosed) {
			t.Fatal("closing runner admitted a new request", e)
		}
		unblock()
		synctest.Wait()
		for range callers {
			select {
			case e := <-joined:
				if e != nil {
					t.Fatal(e)
				}
			default:
				t.Fatal("Close did not finish after release")
			}
		}
		select {
		case e := <-ask:
			if !errors.Is(e, ErrCancelled) {
				t.Fatal("original request was not cancelled", e)
			}
		default:
			t.Fatal("original request did not finish after release")
		}
	})
}
