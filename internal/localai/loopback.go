package localai

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// LoopbackID identifies a separately configured local provider, not a verified asset.
const LoopbackID = "local-loopback-inference"
const loopbackPath = "/api/generate"
const maxLoopbackReply = 128 << 10

var loopbackModelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}:[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$`)

func ValidLoopbackModel(model string) bool { return loopbackModelName.MatchString(model) }

type loopbackProvider struct {
	base   string
	model  string
	client *http.Client
}

// OpenLoopback is trusted operator configuration only and performs no I/O.
func OpenLoopback(port int, model string, brief bool) (*Runner, error) {
	if port < 1024 || port > 65535 || !ValidLoopbackModel(model) {
		return nil, ErrInvalid
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	dial := &net.Dialer{}
	transport := &http.Transport{
		DisableCompression: true, DisableKeepAlives: true,
		MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
			if target != address {
				return nil, ErrUnavailable
			}
			return dial.DialContext(ctx, "tcp4", address)
		},
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	life, cancel := context.WithCancel(context.Background())
	return &Runner{loopback: &loopbackProvider{base: "http://" + address, model: model, client: client}, life: life, cancel: cancel, done: make(chan struct{}), brief: brief}, nil
}

func (p *loopbackProvider) ask(ctx context.Context, prompt string, tokens int) (Result, error) {
	options := struct {
		NumPredict int `json:"num_predict"`
		NumCtx     int `json:"num_ctx"`
		NumThread  int `json:"num_thread"`
	}{tokens, 1024, 2}
	body, _ := json.Marshal(map[string]any{"model": p.model, "prompt": prompt, "stream": false, "options": options})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base+loopbackPath, bytes.NewReader(body))
	if err != nil {
		return Result{}, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		return Result{}, safeContext(ctx, ErrUnavailable)
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || res.StatusCode != http.StatusOK || res.Header.Get("Content-Encoding") != "" {
		return Result{}, ErrInference
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxLoopbackReply+1))
	if err != nil {
		return Result{}, safeContext(ctx, ErrInference)
	}
	if len(raw) > maxLoopbackReply {
		return Result{}, ErrOutputLimit
	}
	var v struct {
		Model    string `json:"model"`
		Response string `json:"response"`
		Done     bool   `json:"done"`
	}
	if err := json.Unmarshal(raw, &v); !utf8.Valid(raw) || err != nil || v.Model != p.model || !v.Done {
		return Result{}, ErrInference
	}
	if len(v.Response) > 16384 {
		return Result{}, ErrOutputLimit
	}
	r, err := validatedResult([]byte(v.Response))
	r.ModelID = LoopbackID
	if err != nil || ctx.Err() != nil {
		return Result{}, safeContext(ctx, err)
	}
	return r, nil
}
