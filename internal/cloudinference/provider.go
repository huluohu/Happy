// Package cloudinference implements one bounded OpenAI inference-only adapter.
// It is not a consent boundary: callers must supply the exact reviewed text and
// a current revocable context. There is deliberately no product route yet.
package cloudinference

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

const (
	Model       = "gpt-5.4-mini-2026-03-17"
	MaxInput    = 4000
	MaxOutput   = 16384
	MaxTokens   = 128
	maxEnvelope = 128 << 10
	host        = "api.openai.com"
	address     = host + ":443"
	endpoint    = "https://" + host + "/v1/responses"
	deadline    = 25 * time.Second
)

var (
	ErrUnavailable = errors.New("cloud_inference_unavailable")
	ErrInvalid     = errors.New("cloud_inference_invalid")
	ErrResponse    = errors.New("cloud_inference_response")
	ErrCancelled   = errors.New("cloud_inference_cancelled")
	ErrTimeout     = errors.New("cloud_inference_timeout")
)

type Provider struct {
	mu     sync.Mutex
	key    []byte
	client *http.Client
}

func (*Provider) Format(out fmt.State, _ rune) {
	_, _ = io.WriteString(out, "[private cloud inference provider]")
}
func (*Provider) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

func newProvider(key []byte, client *http.Client) *Provider {
	return &Provider{key: bytes.Clone(key), client: client}
}

func fixedClient() *http.Client {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _ string, target string) (net.Conn, error) {
			if target != address {
				return nil, ErrUnavailable
			}
			return dialer.DialContext(ctx, "tcp", address)
		},
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
		TLSHandshakeTimeout: 6 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
	}
	return &http.Client{Transport: transport, Timeout: deadline, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

type request struct {
	Model           string            `json:"model"`
	Input           string            `json:"input"`
	Store           bool              `json:"store"`
	Stream          bool              `json:"stream"`
	Background      bool              `json:"background"`
	MaxOutputTokens int               `json:"max_output_tokens"`
	Tools           []json.RawMessage `json:"tools"`
	ToolChoice      string            `json:"tool_choice"`
	Reasoning       struct {
		Effort string `json:"effort"`
	} `json:"reasoning"`
}

// Close prevents new requests and releases the in-memory credential. The
// caller must separately cancel any already admitted request contexts.
func (p *Provider) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.key)
	p.key = nil
}

func (p *Provider) keySnapshot() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Clone(p.key)
}

func (p *Provider) Ask(ctx context.Context, reviewedText string) (string, error) {
	if p == nil || p.client == nil {
		return "", ErrUnavailable
	}
	key := p.keySnapshot()
	if len(key) == 0 {
		return "", ErrUnavailable
	}
	defer clear(key)
	if ctx == nil || len(reviewedText) > MaxInput || !utf8.ValidString(reviewedText) || strings.TrimSpace(reviewedText) == "" || strings.ContainsRune(reviewedText, 0) ||
		strings.Contains(reviewedText, string(key)) {
		return "", ErrInvalid
	}
	if ctx.Err() != nil {
		return "", contextError(ctx, ErrCancelled)
	}
	run, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	v := request{Model: Model, Input: reviewedText, MaxOutputTokens: MaxTokens, Tools: []json.RawMessage{}, ToolChoice: "none"}
	v.Reasoning.Effort = "none"
	body, err := json.Marshal(v)
	if err != nil {
		return "", ErrInvalid
	}
	req, err := http.NewRequestWithContext(run, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", ErrUnavailable
	}
	req.GetBody = nil // do not make the approved send replayable by the transport
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(key))
	res, err := p.client.Do(req)
	if err != nil {
		return "", contextError(run, ErrUnavailable)
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || res.StatusCode != http.StatusOK || media != "application/json" || res.Header.Get("Content-Encoding") != "" || res.ContentLength > maxEnvelope {
		return "", ErrResponse
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxEnvelope+1))
	defer clear(raw)
	if err != nil {
		return "", contextError(run, ErrResponse)
	}
	text, err := decodeText(raw)
	if err != nil || strings.Contains(text, string(key)) {
		return "", ErrResponse
	}
	if run.Err() != nil {
		return "", contextError(run, ErrCancelled)
	}
	return text, nil
}

func contextError(ctx context.Context, fallback error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	if ctx.Err() != nil {
		return ErrCancelled
	}
	return fallback
}

type response struct {
	Object string          `json:"object"`
	Model  string          `json:"model"`
	Status string          `json:"status"`
	Error  json.RawMessage `json:"error"`
	Output []struct {
		Type    string `json:"type"`
		Role    string `json:"role"`
		Status  string `json:"status"`
		Content []struct {
			Type        string            `json:"type"`
			Text        string            `json:"text"`
			Annotations []json.RawMessage `json:"annotations"`
		} `json:"content"`
	} `json:"output"`
}

func decodeText(raw []byte) (string, error) {
	var v response
	if len(raw) > maxEnvelope || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || !uniqueJSON(raw) ||
		json.Unmarshal(raw, &v) != nil || v.Object != "response" || v.Model != Model || v.Status != "completed" ||
		!bytes.Equal(v.Error, []byte("null")) || len(v.Output) != 1 {
		return "", ErrResponse
	}
	item := v.Output[0]
	if item.Type != "message" || item.Role != "assistant" || item.Status != "completed" || len(item.Content) != 1 {
		return "", ErrResponse
	}
	c := item.Content[0]
	if c.Type != "output_text" || len(c.Annotations) != 0 || len(c.Text) > MaxOutput || strings.TrimSpace(c.Text) == "" || strings.ContainsRune(c.Text, 0) {
		return "", ErrResponse
	}
	return c.Text, nil
}

// Check canonical JSON member uniqueness without rejecting harmless new
// provider metadata. The response projection above never exposes that metadata.
func uniqueJSON(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !walkJSON(dec, 0) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

func walkJSON(dec *json.Decoder, depth int) bool {
	if depth > 24 {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return true
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			name = strings.ToLower(name)
			if err != nil || !ok || seen[name] || !walkJSON(dec, depth+1) {
				return false
			}
			seen[name] = true
		}
	case '[':
		for dec.More() {
			if !walkJSON(dec, depth+1) {
				return false
			}
		}
	default:
		return false
	}
	_, err = dec.Token()
	return err == nil
}
