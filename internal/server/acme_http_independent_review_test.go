package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIndependentACMEHTTPFramingAndBodyBoundDoNotConsumeCapability(t *testing.T) {
	f := acmeHTTPSFixture(t)
	for _, mode := range []string{"missing-session", "duplicate-session", "duplicate-owner", "duplicate-cookie", "range", "query", "invalid-utf8", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			body := `{}`
			want := 400
			if mode == "oversize" {
				body = strings.Repeat(" ", 8193)
				want = 413
			}
			if mode == "invalid-utf8" {
				body = string([]byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'})
			}
			r := f.command(t, "/api/acme/status", body, func(r *http.Request) {
				switch mode {
				case "missing-session":
					r.Header.Del("X-Happy-Session")
					want = 401
				case "duplicate-session":
					r.Header.Add("X-Happy-Session", f.stamp)
					want = 401
				case "duplicate-owner":
					r.Header.Add("X-Happy-Owner", r.Header.Get("X-Happy-Owner"))
					want = 403
				case "duplicate-cookie":
					r.AddCookie(f.cookie)
					want = 401
				case "range":
					r.Header.Set("Range", "bytes=0-1")
				case "query":
					r.URL.RawQuery = "unapproved=1"
				}
			})
			if r.status != want {
				t.Fatalf("%s accepted/misclassified: got%d want%d body%s", mode, r.status, want, r.body)
			}
		})
	}
	r := f.command(t, "/api/acme/status", `{}`, nil)
	var s ACMEHTTPStatus
	if r.status != 200 || json.Unmarshal(r.body, &s) != nil || s.State.Runtime != "off" || len(s.Installations) != 1 {
		t.Fatal("rejected transport consumed capability", r.status, string(r.body))
	}
	if r = f.command(t, "/api/acme/install", `{"installation":"http-install","confirm":true}`, nil); r.status != 200 {
		t.Fatal("valid installation lost", r.status, string(r.body))
	}
}

type independentACMEBodyNotify struct {
	io.ReadCloser
	once    sync.Once
	entered chan struct{}
}

func (b *independentACMEBodyNotify) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	return b.ReadCloser.Read(p)
}

const independentACMEMaxRejectionBytes = 128

// Capture only the bounded response produced by the real handler. A client
// that receives headers while cancellation closes the body still has a server
// decision to verify. Unwrap preserves the real server's deadline controls.
type independentACMEResponseCapture struct {
	http.ResponseWriter
	status int
	body   [independentACMEMaxRejectionBytes + 1]byte
	size   int
}

func (w *independentACMEResponseCapture) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *independentACMEResponseCapture) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *independentACMEResponseCapture) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.size += copy(w.body[w.size:], data)
	return w.ResponseWriter.Write(data)
}

func independentACMEInvalidBody(status int, body []byte) bool {
	var rejection struct {
		Code string `json:"code"`
	}
	return status == http.StatusBadRequest && len(body) <= independentACMEMaxRejectionBytes &&
		json.Unmarshal(body, &rejection) == nil && rejection.Code == "invalid_input"
}

func TestIndependentACMEHTTPRealClientCancelDuringIncompleteBodyDoesNotInstall(t *testing.T) {
	entered, finished := make(chan struct{}), make(chan struct{})
	var decision *independentACMEResponseCapture
	f := acmeHTTPSFixture(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/acme/install" && r.Header.Get("X-Owned-Independent-Cancel") == "1" {
				r.Body = &independentACMEBodyNotify{ReadCloser: r.Body, entered: entered}
				decision = &independentACMEResponseCapture{ResponseWriter: w}
				w = decision
				defer close(finished)
			}
			next.ServeHTTP(w, r)
		})
	})
	state := f.call(t, "GET", "/api/state", nil, "")
	var scope struct {
		OwnerStamp string `json:"ownerStamp"`
	}
	if json.Unmarshal(state.body, &scope) != nil {
		t.Fatal("scope")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	body := `{"installation":"http-install","confirm":true}`
	r, e := http.NewRequestWithContext(ctx, "POST", f.ts.URL+"/api/acme/install", reader)
	if e != nil {
		t.Fatal(e)
	}
	r.ContentLength = int64(len(body))
	r.Header.Set("Origin", f.ts.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Happy-Session", f.stamp)
	r.Header.Set("X-Happy-Owner", scope.OwnerStamp)
	r.Header.Set("X-Owned-Independent-Cancel", "1")
	r.AddCookie(f.cookie)
	type clientResult struct {
		status       int
		body         []byte
		err, bodyErr error
	}
	done := make(chan clientResult, 1)
	go func() {
		res, e := f.ts.Client().Do(r)
		out := clientResult{err: e}
		if res != nil {
			out.status = res.StatusCode
			out.body, out.bodyErr = io.ReadAll(io.LimitReader(res.Body, independentACMEMaxRejectionBytes+1))
			_ = res.Body.Close()
		}
		done <- out
	}()
	if _, e = writer.Write([]byte(body[:17])); e != nil {
		t.Fatal(e)
	}
	select {
	case <-entered:
	case <-time.After(12 * time.Second):
		t.Fatal("request did not reach actual body read")
	}
	cancel()
	writer.CloseWithError(context.Canceled)
	select {
	case received := <-done:
		// Go permits either cancellation at the transport or a response
		// already delivered by the server. No 2xx or other status is acceptable.
		if received.status == 0 {
			if !errors.Is(received.err, context.Canceled) {
				t.Errorf("expected client context cancellation; transport error type: %T", received.err)
			}
		} else if received.err != nil || received.status != http.StatusBadRequest ||
			len(received.body) > independentACMEMaxRejectionBytes ||
			(received.bodyErr == nil && !independentACMEInvalidBody(received.status, received.body)) ||
			(received.bodyErr != nil && !errors.Is(received.bodyErr, context.Canceled)) {
			t.Errorf("expected HTTP 400 invalid_input; status %d, transport error type %T, response-body error type %T", received.status, received.err, received.bodyErr)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("client cancellation did not finish")
	}
	select {
	case <-finished:
	case <-time.After(12 * time.Second):
		t.Fatal("server did not release cancelled body/control slot")
	}
	if decision == nil {
		t.Error("handler completed without a captured HTTP verdict")
	} else if !independentACMEInvalidBody(decision.status, decision.body[:decision.size]) {
		t.Errorf("expected handler HTTP 400 invalid_input; status %d", decision.status)
	}
	reply := f.command(t, "/api/acme/status", `{}`, nil)
	var s ACMEHTTPStatus
	if reply.status != 200 || json.Unmarshal(reply.body, &s) != nil || s.State.Runtime != "off" || s.State.Available || len(s.Installations) != 1 {
		t.Fatal("incomplete cancelled body installed/consumed capability", reply.status, string(reply.body))
	}
	// This proves pre-admission cancellation only, never rollback after admission.
}

func TestIndependentACMEHTTPClosedNativeCapabilityIsNotOtherOwnerOracle(t *testing.T) {
	f := acmeHTTPSFixture(t)
	f.cap.Close()
	f.login(t, "http-other-owner")
	a := f.command(t, "/api/acme/install", `{"installation":"http-install","confirm":true}`, nil)
	b := f.command(t, "/api/acme/install", `{"installation":"unknown-install","confirm":true}`, nil)
	if a.status != 404 || b.status != 404 || !bytes.Equal(a.body, b.body) {
		t.Fatal("closed native capability leaks existence to different owner", a.status, b.status, string(a.body), string(b.body))
	}
}
