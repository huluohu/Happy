package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

const cloudPath = "/api/assistant/cloud/"

type syntheticCloudHTTP struct {
	calls   atomic.Int32
	sent    chan string
	release chan struct{}
	stopped chan struct{}
}

func (p *syntheticCloudHTTP) Ask(ctx context.Context, prompt string) (string, error) {
	p.calls.Add(1)
	p.sent <- prompt
	defer func() { p.stopped <- struct{}{} }()
	select {
	case <-p.release:
		return "fixture answer", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
func (*syntheticCloudHTTP) Close() {}

func TestCloudHTTPDefaultOffAndLocalWireUntouched(t *testing.T) {
	s := credentialServer(t)
	owner := namedProfileLogin(t, s, "fixture-owner")
	w := localAIRequest(s, "GET", cloudPath+"descriptor", "", owner)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected disabled capability %d", w.Code)
	}
	if w := localAIRequest(s, "POST", cloudPath+"preview", `{"prompt":"manual"}`, owner); w.Code != 503 {
		t.Fatalf("disabled preview status %d", w.Code)
	}
	if w := localAIRequest(s, "GET", cloudPath+"descriptor", "", nil); w.Code != 401 {
		t.Fatalf("anonymous status %d", w.Code)
	}
	if w := localAIRequest(s, "GET", cloudPath+"descriptor", "", namedProfileLogin(t, s, "fixture-reader")); w.Code != 403 {
		t.Fatalf("viewer status %d", w.Code)
	}
	if w := localAIRequest(s, "GET", "/api/assistant/local/descriptor", "", owner); w.Code != 200 || !strings.Contains(w.Body.String(), `"cloudSending":false`) {
		t.Fatal("local wire changed")
	}
}

func TestCloudHTTPExactReviewConsentAndOwnedCancel(t *testing.T) {
	s := credentialServer(t)
	owner := namedProfileLogin(t, s, "fixture-owner")
	other := namedProfileLogin(t, s, "fixture-owner")
	f := &syntheticCloudHTTP{sent: make(chan string, 1), release: make(chan struct{}), stopped: make(chan struct{}, 1)}
	if e := s.gateway.InstallCloudInference(f); e != nil {
		t.Fatal(e)
	}
	for _, body := range []string{`{"prompt":"x","serviceNames":[]}`, `{"prompt":"x","prompt":"y"}`, `{"prompt":null}`} {
		if w := localAIRequest(s, "POST", cloudPath+"preview", body, owner); w.Code != 400 {
			t.Fatal("non-exact review accepted", w.Code)
		}
	}
	w := localAIRequest(s, "POST", cloudPath+"preview", `{"prompt":"  原文  "}`, owner)
	var v core.CloudAIReview
	if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil || w.Code != 200 || v.Provider != "openai" || v.Prompt != "  原文  " || f.calls.Load() != 0 {
		t.Fatal("preview did not bind original text")
	}
	run := fmt.Sprintf(`{"reviewId":%q,"provider":%q,"consent":%q,"confirm":true}`, v.ID, v.Provider, v.Consent)
	if w := localAIRequest(s, "POST", cloudPath+"execute", strings.Replace(run, "true", "false", 1), owner); w.Code != 400 {
		t.Fatal("missing acknowledgment admitted")
	}
	if w := localAIRequest(s, "POST", cloudPath+"execute", run, other); w.Code != 404 {
		t.Fatal("cross-session consent admitted", w.Code)
	}
	if w := localAIRequest(s, "POST", cloudPath+"execute", run, owner); w.Code != 202 {
		t.Fatal("confirm rejected", w.Code)
	}
	select {
	case text := <-f.sent:
		if text != v.Prompt {
			t.Fatal("modified prompt dispatch")
		}
	case <-time.After(time.Second):
		t.Fatal("no dispatch")
	}
	if w := localAIRequest(s, "POST", cloudPath+"execute", run, owner); w.Code != 409 || f.calls.Load() != 1 {
		t.Fatal("replay accepted", w.Code)
	}
	id := fmt.Sprintf(`{"reviewId":%q}`, v.ID)
	if w := localAIRequest(s, "POST", cloudPath+"result", id, other); w.Code != 404 {
		t.Fatal("cross-session result allowed")
	}
	if w := localAIRequest(s, "POST", cloudPath+"cancel", id, owner); w.Code != 200 || !strings.Contains(w.Body.String(), "cancelled_locally") {
		t.Fatal("cancelled outcome unclear", w.Code)
	}
	select {
	case <-f.stopped:
	case <-time.After(time.Second):
		t.Fatal("local request not stopped")
	}
	if w := localAIRequest(s, "POST", cloudPath+"result", id, owner); w.Code != 200 || strings.Contains(w.Body.String(), "fixture answer") {
		t.Fatal("cancel leaked result", w.Code)
	}
}

func TestCloudHTTPOwnerCanReadExactReceiptWithoutResend(t *testing.T) {
	s := credentialServer(t)
	owner := namedProfileLogin(t, s, "fixture-owner")
	f := &syntheticCloudHTTP{sent: make(chan string, 1), release: make(chan struct{}), stopped: make(chan struct{}, 1)}
	if e := s.gateway.InstallCloudInference(f); e != nil {
		t.Fatal(e)
	}
	w := localAIRequest(s, "GET", cloudPath+"descriptor", "", owner)
	var descriptor core.CloudAICapability
	if e := json.Unmarshal(w.Body.Bytes(), &descriptor); e != nil || w.Code != 200 || !descriptor.Available || descriptor.Provider != "openai" || descriptor.MaxInput != 4000 {
		t.Fatal("unexpected descriptor")
	}
	w = localAIRequest(s, "POST", cloudPath+"preview", `{"prompt":"operator typed this"}`, owner)
	var review core.CloudAIReview
	if e := json.Unmarshal(w.Body.Bytes(), &review); e != nil || w.Code != 200 {
		t.Fatal("preview unavailable")
	}
	execute := fmt.Sprintf(`{"reviewId":%q,"provider":%q,"consent":%q,"confirm":true}`, review.ID, review.Provider, review.Consent)
	if w = localAIRequest(s, "POST", cloudPath+"execute", execute, owner); w.Code != 202 {
		t.Fatal("confirmation unavailable")
	}
	close(f.release)
	id := fmt.Sprintf(`{"reviewId":%q}`, review.ID)
	for until := time.Now().Add(time.Second); time.Now().Before(until); time.Sleep(time.Millisecond) {
		w = localAIRequest(s, "POST", cloudPath+"result", id, owner)
		var got core.CloudAIResult
		if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil || w.Code != 200 || strings.Contains(w.Body.String(), review.Prompt) {
			t.Fatal("receipt invalid")
		}
		if got.Status == "succeeded" {
			if got.Text != "fixture answer" || f.calls.Load() != 1 {
				t.Fatal("result or single dispatch check failed")
			}
			return
		}
	}
	t.Fatal("owned synthetic answer never visible")
}
