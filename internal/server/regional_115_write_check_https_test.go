//go:build linux || darwin

package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

type reference115CheckTransport func(*http.Request) (*http.Response, error)

func (f reference115CheckTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestReference115OwnerCheckHonorsExactExpiredGrantHTTPS(t *testing.T) {
	const base = "/api/cloud-storage/115-reference/"
	s, c, _ := deviceHTTPSFixture(t, false)
	f := start115BrowserFixture(t, c.origin, newOwnedRegionalHTTPS(t, true), true)
	original := f.api.Client().Transport
	var mode atomic.Int32
	const (
		normal = iota
		content401
		resultTimeout
		firstBearer401Late
		currentBearer401
	)
	entered, release := make(chan struct{}, 1), make(chan struct{}, 1)
	unauthorized := func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusUnauthorized, Header: make(http.Header),
			Body: io.NopCloser(strings.NewReader("")), Request: r,
		}, nil
	}
	tr := reference115CheckTransport(func(r *http.Request) (*http.Response, error) {
		exactResult := r.Method == http.MethodGet && r.URL.Path == "/owned-reference/115/write/result" &&
			r.URL.Scheme+"://"+r.URL.Host == f.api.URL && owned115WriteBearer(r.Header.Get("Authorization"))
		switch mode.Load() {
		case content401:
			if r.Method == http.MethodGet && r.URL.Scheme+"://"+r.URL.Host == f.content.URL &&
				strings.HasPrefix(r.URL.Path, "/owned115/Written") && r.Header.Get("Authorization") == "" {
				return unauthorized(r)
			}
		case resultTimeout:
			if exactResult {
				return nil, &url.Error{Op: "Get", URL: r.URL.Path, Err: context.DeadlineExceeded}
			}
		case firstBearer401Late:
			if exactResult && r.Header.Get("Authorization") == "Bearer "+owned115Token {
				entered <- struct{}{}
				select {
				case <-release:
					return unauthorized(r)
				case <-time.After(5 * time.Second):
					return nil, io.ErrUnexpectedEOF
				}
			}
		case currentBearer401:
			if exactResult && r.Header.Get("Authorization") == "Bearer "+owned115RotatedToken {
				return unauthorized(r)
			}
		}
		return original.RoundTrip(r)
	})
	if err := s.configure115Reference(f.api.URL, f.content.URL, owned115Folder, tr, f.writeState.journal); err != nil {
		t.Fatal(err)
	}
	if r := c.call(t, "/api/passkey/mode", nil); r.status != http.StatusOK {
		t.Fatal("owner login mode", r.status, string(r.body))
	}
	if r := c.call(t, "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}); r.status != http.StatusOK {
		t.Fatal("owner login", r.status)
	}
	c.refresh(t)
	call := func(route string, body any, status int) deviceHTTPSReply {
		t.Helper()
		r := c.call(t, base+route, body)
		if r.tls == 0 || r.status != status {
			t.Fatalf("%s: want HTTPS %d, got %d %s", route, status, r.status, r.body)
		}
		return r
	}
	connected := func(want bool) {
		t.Helper()
		var status cloudstorage.BrowserStatus
		r := call("status", nil, http.StatusOK)
		if json.Unmarshal(r.body, &status) != nil || status.Connected != want ||
			(want && (!status.Authorized || status.Folder != owned115Folder)) {
			t.Fatalf("expected connected=%v, got %s", want, r.body)
		}
	}
	connect := func() {
		t.Helper()
		var start cloudstorage.BrowserStart
		r := call("begin", struct{}{}, http.StatusOK)
		if json.Unmarshal(r.body, &start) != nil || !strings.HasPrefix(start.URL, f.api.URL+"/owned-reference/115/consent?") {
			t.Fatal("wrong consent URL", string(r.body))
		}
		u, err := url.Parse(start.URL)
		if err != nil || len(u.Query().Get("state")) != 43 {
			t.Fatal("missing owned consent challenge", err)
		}
		res, err := f.api.Client().Get(start.URL)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatal("owned consent failed", res.StatusCode)
		}
		call("complete", map[string]string{"state": u.Query().Get("state"), "code": "Owned115Code"}, http.StatusOK)
		connected(true)
	}
	connect()

	// The owned peer saves the original bytes but drops the publication reply.
	name, data := owned115TimedLocal, owned115TimedLocalData
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
	check := map[string]string{"name": name}
	var review struct{ Review string }
	if r := call("write/preview", map[string]any{"name": name, "sha256": sum, "size": len(data)}, http.StatusOK); json.Unmarshal(r.body, &review) != nil || len(review.Review) != 43 {
		t.Fatal("missing exact upload review", string(r.body))
	}
	f.writeState.loseTimedPublishReply.Store(true)
	commit := c.raw(t, base+"write/commit", data, func(req *http.Request) {
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Happy-Upload-Review", review.Review)
	})
	assertReceipt := func(r deviceHTTPSReply, want string) {
		t.Helper()
		var out cloudstorage.Reference115WriteResult
		if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil || out.Name != name || out.State != want ||
			(want == "verified" && out.SHA256 != sum) || (want == "unknown" && out.SHA256 != "") {
			t.Fatalf("want %s for original file, got %d %s", want, r.status, r.body)
		}
	}
	assertReceipt(commit, "unknown")
	for _, failure := range []int32{content401, resultTimeout} {
		mode.Store(failure)
		assertReceipt(call("write/check", check, http.StatusOK), "unknown")
		connected(true)
	}

	// A check already reading under the old grant cannot clear its replacement.
	mode.Store(firstBearer401Late)
	result := make(chan deviceHTTPSReply, 1)
	go func() { result <- c.call(t, base+"write/check", check) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("original check did not reach its owned Bearer metadata")
	}
	call("disconnect", struct{}{}, http.StatusOK)
	f.rotateBearer.Store(true)
	connect()
	release <- struct{}{}
	select {
	case reply := <-result:
		if reply.status != http.StatusConflict {
			t.Fatal("retired grant changed the replacement", reply.status, string(reply.body))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("original check did not return")
	}
	connected(true)

	// The same Bearer 401 on the current grant definitively retires it.
	mode.Store(currentBearer401)
	reply := call("write/check", check, http.StatusGone)
	if !strings.Contains(string(reply.body), `"cloud_storage_grant_expired"`) {
		t.Fatal("confirmed grant expiry was not distinguished", string(reply.body))
	}
	connected(false)
	before := f.apiCalls.Load()
	call("write/check", check, http.StatusNotFound)
	if f.apiCalls.Load() != before {
		t.Fatal("checking without current authorization reached the provider")
	}
	mode.Store(normal)
	connect()
	assertReceipt(call("write/check", check, http.StatusOK), "verified")
	if f.exchanges.Load() != 3 || f.writeState.allocations.Load() != 1 || f.writeState.stages.Load() != 1 ||
		f.writeState.publishes.Load() != 1 || f.writeState.lostTimedPublishReplies.Load() != 1 {
		t.Fatal("read-only recovery replayed mutation or consent")
	}
}
