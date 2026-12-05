package cloudinference

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

const dummy = "synthetic-provider-key-not-a-real-credential-01"

type testRoundTrip func(*http.Request) (*http.Response, error)

func (f testRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func completeResponse(text string) string {
	encoded, _ := json.Marshal(text)
	return `{"object":"response","model":"gpt-5.4-mini-2026-03-17","status":"completed","error":null,"output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":` + string(encoded) + `,"annotations":[]}]}]}`
}

func reply(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func TestRequestProjectsOnlyConfirmedTypedPrompt(t *testing.T) {
	const prompt = " Original typed question – 示例\n "
	calls := 0
	p := newProvider([]byte(dummy), &http.Client{Transport: testRoundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != "POST" || req.URL.String() != "https://api.openai.com/v1/responses" || req.GetBody != nil {
			t.Fatal("request boundary changed")
		}
		if req.Header.Get("Authorization") != "Bearer "+dummy {
			t.Fatal("missing dummy auth")
		}
		var obj map[string]json.RawMessage
		if err := json.NewDecoder(req.Body).Decode(&obj); err != nil {
			t.Fatal(err)
		}
		if len(obj) != 9 || string(obj["model"]) != `"gpt-5.4-mini-2026-03-17"` || string(obj["store"]) != "false" ||
			string(obj["tools"]) != "[]" || string(obj["tool_choice"]) != `"none"` || string(obj["stream"]) != "false" || string(obj["background"]) != "false" ||
			string(obj["reasoning"]) != `{"effort":"none"}` || string(obj["max_output_tokens"]) != "128" {
			t.Fatal("unexpected request fields")
		}
		var wire string
		if err := json.Unmarshal(obj["input"], &wire); err != nil || wire != prompt {
			t.Fatal("prompt altered")
		}
		return reply(200, completeResponse("ordinary response")), nil
	})})
	got, err := p.Ask(context.Background(), prompt)
	if err != nil || got != "ordinary response" || calls != 1 {
		t.Fatalf("unexpected response, calls=%d, err=%v", calls, err)
	}
}

func TestNeverReturnsOtherOutputsOrProviderErrorBody(t *testing.T) {
	for name, res := range map[string]*http.Response{
		"http_error":      reply(429, dummy),
		"multiple":        reply(200, strings.Replace(completeResponse("unapproved"), `"role":"assistant"`, `"role":"assistant","role":"assistant"`, 1)),
		"action_output":   reply(200, strings.Replace(completeResponse("ignored"), `"type":"message"`, `"type":"function_call"`, 1)),
		"credential_echo": reply(200, completeResponse(dummy)),
		"wrong_model":     reply(200, strings.Replace(completeResponse("ignored"), "gpt-5.4-mini-2026-03-17", "other", 1)),
		"truncated":       reply(200, strings.Replace(completeResponse("ignored"), `"status":"completed"`, `"status":"incomplete"`, 1)),
		"large":           reply(200, completeResponse(strings.Repeat("a", 20000))),
	} {
		t.Run(name, func(t *testing.T) {
			p := newProvider([]byte(dummy), &http.Client{Transport: testRoundTrip(func(*http.Request) (*http.Response, error) { return res, nil })})
			text, err := p.Ask(context.Background(), "a plain prompt")
			if text != "" || err == nil || strings.Contains(err.Error(), dummy) {
				t.Fatal("provider result escaped its boundary")
			}
		})
	}
}

func TestInvalidOrCanceledPromptIsNeverDispatched(t *testing.T) {
	p := newProvider([]byte(dummy), &http.Client{Transport: testRoundTrip(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected dispatch"); return nil, nil })})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Ask(ctx, "approved phrase"); err == nil {
		t.Fatal("canceled accepted")
	}
	if _, err := p.Ask(context.Background(), strings.Repeat("a", 4001)); err == nil {
		t.Fatal("overlong accepted")
	}
}

func TestClosedProviderWillNotDispatchNewRequests(t *testing.T) {
	p := newProvider([]byte(dummy), &http.Client{Transport: testRoundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("closed provider dispatched")
		return nil, nil
	})})
	p.Close()
	p.Close()
	if _, err := p.Ask(context.Background(), "approved phrase"); err != ErrUnavailable {
		t.Fatal("closed provider not reported unavailable")
	}
}
