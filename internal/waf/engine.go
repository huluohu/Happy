// Package waf is an immutable typed-only adapter to the pinned Coraza engine.
// It never loads user SecLang/files or exposes match values as audit results.
package waf

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
)

var ErrPolicy = errors.New("waf_policy_invalid")
var ErrEngine = errors.New("waf_unavailable")
var ErrBudget = errors.New("waf_budget_exhausted")
var ErrCanceled = errors.New("waf_canceled")
var ErrUnsupported = errors.New("waf_protocol_unsupported")

type denyFS struct{}

func (denyFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: "redacted", Err: fs.ErrPermission}
}

type Engine struct {
	mu        sync.Mutex
	policy    Policy
	digest    string
	engines   []coraza.WAF
	slots     chan struct{}
	handlers  chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	closed    bool
	wg        sync.WaitGroup
	closeOnce sync.Once
}
type Transaction struct {
	mu                sync.Mutex
	owner             *Engine
	tx                types.Transaction
	ctx               context.Context
	cancel            context.CancelFunc
	stop              func() bool
	result            Result
	closed, responded bool
}

func directives(p Policy, removed map[int]bool) string {
	mode := "On"
	if p.Mode == "detect" {
		mode = "DetectionOnly"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "SecRuleEngine %s\nSecAuditEngine Off\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nSecRequestBodyLimitAction Reject\nSecResponseBodyLimitAction Reject\nSecArgumentsLimit 512\nSecRequestBodyJsonDepthLimit 64\n", mode)
	// Fixed engine-owned processor selection, never a user-supplied ctl action.
	b.WriteString("SecAction \"id:4,phase:1,pass,nolog,noauditlog,ctl:forceResponseBodyVariable=On\"\n")
	b.WriteString("SecAction \"id:2,phase:1,pass,nolog,noauditlog,ctl:requestBodyProcessor=RAW\"\n")
	b.WriteString("SecRule REQUEST_HEADERS:Content-Type \"@rx (?i)^application/x-www-form-urlencoded(?:;|$)\" \"id:3,phase:1,pass,nolog,noauditlog,ctl:requestBodyProcessor=URLENCODED\"\n")
	b.WriteString("SecRule REQUEST_HEADERS:Content-Type \"@rx (?i)^application/json(?:;|$)\" \"id:1,phase:1,pass,nolog,noauditlog,ctl:requestBodyProcessor=JSON\"\n")
	for _, r := range p.Rules {
		if removed[r.ID] {
			continue
		}
		operator := "@" + r.Operator
		if r.Pattern != "" {
			operator += " " + r.Pattern
		}
		fmt.Fprintf(&b, "SecRule %s %s \"id:%d,phase:%d,deny,status:403,nolog,noauditlog,t:none\"\n", r.Variable, strconv.Quote(operator), r.ID, r.Phase)
	}
	return b.String()
}
func Compile(ctx context.Context, p Policy) (*Engine, error) {
	if validate(p) != nil {
		return nil, ErrPolicy
	}
	if ctx.Err() != nil {
		return nil, ErrCanceled
	}
	p = copyPolicy(p)
	root, cancel := context.WithCancel(context.Background())
	e := &Engine{policy: p, digest: policyDigest(p), slots: make(chan struct{}, p.MaxConcurrent), handlers: make(chan struct{}, p.MaxConcurrent), ctx: root, cancel: cancel}
	cleanup := func() {
		for _, w := range e.engines {
			if c, ok := w.(experimental.WAFCloser); ok {
				c.Close()
			}
		}
		cancel()
	}
	for i := 0; i <= len(p.Exceptions); i++ {
		if ctx.Err() != nil {
			cleanup()
			return nil, ErrCanceled
		}
		removed := map[int]bool{}
		if i > 0 {
			for _, id := range p.Exceptions[i-1].RuleIDs {
				removed[id] = true
			}
		}
		cfg := coraza.NewWAFConfig().WithRootFS(denyFS{}).WithDebugLogger(debuglog.Noop()).WithDirectives(directives(p, removed)).WithRequestBodyAccess().WithRequestBodyLimit(p.MaxRequestBytes).WithRequestBodyInMemoryLimit(p.MaxRequestBytes).WithResponseBodyAccess().WithResponseBodyLimit(p.MaxResponseBytes).WithResponseBodyMimeTypes([]string{"text/plain", "text/html", "application/json", "application/octet-stream", "application/javascript", "text/javascript", "text/css", "application/xml", "text/xml"})
		w, err := coraza.NewWAF(cfg)
		if err != nil {
			cleanup()
			return nil, ErrPolicy
		}
		e.engines = append(e.engines, w)
	}
	if ctx.Err() != nil {
		cleanup()
		return nil, ErrCanceled
	}
	return e, nil
}
func (e *Engine) Digest() string { return e.digest }
func (e *Engine) Policy() Policy { return copyPolicy(e.policy) }
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.cancel()
		e.mu.Unlock()
		e.wg.Wait()
		for _, w := range e.engines {
			if c, ok := w.(experimental.WAFCloser); ok {
				c.Close()
			}
		}
	})
	return nil
}
func headerBytes(h http.Header, extra int, max int) bool {
	if extra > max {
		return false
	}
	n := extra
	for k, vs := range h {
		for _, v := range vs {
			n += len(k) + len(v) + 32
			if n > max {
				return false
			}
		}
	}
	return true
}
func foldHeaders(h http.Header) http.Header {
	out := make(http.Header)
	for k, vs := range h {
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	return out
}
func unsupported(h http.Header) bool {
	h = foldHeaders(h)
	if len(h.Values("Content-Type")) > 1 || len(h.Values("Content-Encoding")) > 1 {
		return true
	}
	if v := h.Get("Content-Encoding"); v != "" && v != "identity" {
		return true
	}
	if h.Get("Upgrade") != "" {
		return true
	}
	for _, v := range h.Values("Connection") {
		for _, x := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(x), "upgrade") {
				return true
			}
		}
	}
	if strings.TrimSpace(h.Get("Content-Type")) != h.Get("Content-Type") {
		return true
	}
	typ, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if h.Get("Content-Type") != "" && err != nil {
		return true
	}
	return strings.HasPrefix(typ, "multipart/") || strings.HasPrefix(typ, "application/grpc")
}
func (e *Engine) Begin(ctx context.Context, r *http.Request, body []byte) (out *Transaction, result Result, err error) {
	if r == nil || r.URL == nil || r.Method == "CONNECT" || unsupported(r.Header) {
		return nil, result, ErrUnsupported
	}
	if len(body) > e.policy.MaxRequestBytes || !headerBytes(r.Header, len(r.Method)+len(r.URL.RequestURI())+len(r.Host)+128, e.policy.MaxHeaderBytes) {
		return nil, result, ErrBudget
	}
	if er := argumentsBudget(r.URL.RawQuery); er != nil {
		return nil, result, er
	}
	if er := bodyBudget(foldHeaders(r.Header).Get("Content-Type"), body); er != nil {
		return nil, result, er
	}
	if ctx.Err() != nil {
		return nil, result, ErrCanceled
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, result, ErrEngine
	}
	select {
	case e.slots <- struct{}{}:
	default:
		e.mu.Unlock()
		return nil, result, ErrBudget
	}
	e.wg.Add(1)
	e.mu.Unlock()
	work, cancel := context.WithTimeout(ctx, time.Duration(e.policy.TimeoutMillis)*time.Millisecond)
	stop := context.AfterFunc(e.ctx, cancel)
	index := 0
	excepted := []int(nil)
	for i, x := range e.policy.Exceptions {
		if r.Method == x.Method && r.URL.RawPath == "" && r.URL.Path == x.Path {
			index = i + 1
			excepted = append([]int(nil), x.RuleIDs...)
			break
		}
	}
	tx := e.engines[index].NewTransaction()
	t := &Transaction{owner: e, tx: tx, ctx: work, cancel: cancel, stop: stop, result: Result{Digest: e.digest, Mode: e.policy.Mode, Excepted: excepted}}
	success := false
	defer func() {
		if !success {
			t.Close()
		}
	}()
	if work.Err() != nil {
		return nil, result, ErrCanceled
	}
	remote, port, _ := net.SplitHostPort(r.RemoteAddr)
	n, _ := strconv.Atoi(port)
	tx.ProcessConnection(remote, n, "127.0.0.1", 0)
	uri := r.URL.RequestURI()
	tx.ProcessURI(uri, r.Method, r.Proto)
	tx.SetServerName(r.Host)
	tx.AddRequestHeader("Host", r.Host)
	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.ProcessRequestHeaders()
	if work.Err() != nil {
		return nil, result, ErrCanceled
	}
	result = t.decision()
	if result.Blocked {
		return nil, result, nil
	}
	if len(body) > 0 {
		if _, n, er := tx.WriteRequestBody(body); er != nil || n != len(body) {
			return nil, result, ErrEngine
		}
	}
	if _, er := tx.ProcessRequestBody(); er != nil {
		return nil, result, ErrEngine
	}
	if work.Err() != nil {
		return nil, result, ErrCanceled
	}
	result = t.decision()
	if result.Blocked {
		return nil, result, nil
	}
	success = true
	return t, result, nil
}
func (t *Transaction) decision() Result {
	r := t.result
	r.Excepted = append([]int(nil), t.result.Excepted...)
	r.Matches = nil
	seen := map[int]bool{}
	for _, m := range t.tx.MatchedRules() {
		id := m.Rule().ID()
		if id >= 1000 && !seen[id] {
			seen[id] = true
			r.Matches = append(r.Matches, Match{id, int(m.Rule().Phase())})
		}
	}
	r.Blocked = t.tx.IsInterrupted()
	return r
}
func (t *Transaction) Response(status int, h http.Header, body []byte) (Result, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.responded {
		return Result{}, ErrEngine
	}
	t.responded = true
	if t.ctx.Err() != nil {
		return Result{}, ErrCanceled
	}
	if unsupported(h) {
		return Result{}, ErrUnsupported
	}
	if len(body) > t.owner.policy.MaxResponseBytes || !headerBytes(h, 64, t.owner.policy.MaxHeaderBytes) {
		return Result{}, ErrBudget
	}
	for k, vs := range h {
		for _, v := range vs {
			t.tx.AddResponseHeader(k, v)
		}
	}
	if er := bodyBudget(foldHeaders(h).Get("Content-Type"), body); er != nil {
		return Result{}, er
	}
	t.tx.ProcessResponseHeaders(status, "HTTP/1.1")
	if t.ctx.Err() != nil {
		return Result{}, ErrCanceled
	}
	result := t.decision()
	if result.Blocked {
		return result, nil
	}
	if len(body) > 0 && !t.tx.IsResponseBodyProcessable() {
		return Result{}, ErrUnsupported
	}
	if len(body) > 0 {
		if _, n, e := t.tx.WriteResponseBody(body); e != nil || n != len(body) {
			return Result{}, ErrEngine
		}
	}
	if _, e := t.tx.ProcessResponseBody(); e != nil {
		return Result{}, ErrEngine
	}
	if t.ctx.Err() != nil {
		return Result{}, ErrCanceled
	}
	return t.decision(), nil
}
func (t *Transaction) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	t.stop()
	t.cancel()
	t.tx.Close()
	<-t.owner.slots
	t.owner.wg.Done()
	return nil
}
