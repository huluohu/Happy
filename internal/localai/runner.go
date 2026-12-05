// Package localai runs one fixed, locally provisioned read-only model. It does
// not authorize requests: callers must supply consent and revocable contexts.
package localai

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	ErrInvalid     = errors.New("localai_invalid")
	ErrUnavailable = errors.New("localai_unavailable")
	ErrBusy        = errors.New("localai_busy")
	ErrClosed      = errors.New("localai_closed")
	ErrCancelled   = errors.New("localai_cancelled")
	ErrTimeout     = errors.New("localai_timeout")
	ErrOutputLimit = errors.New("localai_output_limit")
	ErrInference   = errors.New("localai_inference_failed")
)

const engineSHA = "8115770e9a2a1348f43e7a9656c8d210ffc0dd2fae4b51935f42bba17363d2b1"
const modelSHA = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
const modelID = "local-qwen25-05b-q4km-74a4da8c9fdb"

type NativeInstallation struct{ EnginePath, ModelPath, ResponseProfile string }
type Descriptor struct {
	ID, Model, EngineSHA256, ModelSHA256, EngineCommit, ModelRevision, Finish, Platform string
	ContextTokens, MaxGeneratedTokens, Threads, InputBytes, OutputBytes                 int
	NetworkSandbox, DockerVerified                                                      bool
}
type Result struct{ Text, Finish, ModelID string }

func (Result) Format(s fmt.State, _ rune) { io.WriteString(s, "[private local AI result]") }
func fixedDescriptor() Descriptor {
	return Descriptor{ID: modelID, Model: "Qwen2.5-0.5B-Instruct Q4_K_M", EngineSHA256: engineSHA, ModelSHA256: modelSHA, EngineCommit: "b1b770d90d94cad9e9ea5b993bdbc383a522fb28", ModelRevision: "df5bf01389a39c743ab467d734bf501681e041c5", Finish: "unspecified", Platform: "linux/amd64 native; Docker unverified", ContextTokens: 1024, MaxGeneratedTokens: 128, Threads: 2, InputBytes: 4000, OutputBytes: 16384}
}

type Runner struct {
	mu            sync.Mutex
	engine, model *asset
	life          context.Context
	cancel        context.CancelFunc
	busy, closed  bool
	brief         bool
	loopback      *loopbackProvider
	workers       sync.WaitGroup
	done          chan struct{}
}

func (*Runner) Format(s fmt.State, _ rune)   { io.WriteString(s, "[fixed local AI runner]") }
func (*Runner) MarshalJSON() ([]byte, error) { return []byte(`{"runner":"fixed-local-ai"}`), nil }
func (r *Runner) Descriptor() Descriptor {
	d := fixedDescriptor()
	if r != nil && r.loopback != nil {
		d.ID, d.Model = LoopbackID, r.loopback.model
		d.EngineSHA256, d.ModelSHA256, d.EngineCommit, d.ModelRevision = "", "", "", ""
		d.Platform = "operator-managed localhost inference; Docker unverified"
	}
	if r != nil && r.brief {
		d.MaxGeneratedTokens = 64
	}
	return d
}
func validPath(s string) bool {
	return len(s) > 0 && len(s) <= 4096 && filepath.IsAbs(s) && filepath.Clean(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}
func Open(ctx context.Context, in NativeInstallation) (*Runner, error) {
	if ctx == nil || !validPath(in.EnginePath) || !validPath(in.ModelPath) ||
		(in.ResponseProfile != "" && in.ResponseProfile != "standard" && in.ResponseProfile != "brief") {
		return nil, ErrInvalid
	}
	if ctx.Err() != nil {
		return nil, ErrCancelled
	}
	engine, e := openAsset(ctx, in.EnginePath, engineSHA, true, 128<<20)
	if e != nil {
		return nil, e
	}
	model, e := openAsset(ctx, in.ModelPath, modelSHA, false, 491400032)
	if e != nil {
		engine.close()
		return nil, e
	}
	life, cancel := context.WithCancel(context.Background())
	return &Runner{engine: engine, model: model, life: life, cancel: cancel, done: make(chan struct{}), brief: in.ResponseProfile == "brief"}, nil
}
func validPrompt(s string) bool {
	return len(s) <= 4000 && utf8.ValidString(s) && strings.TrimSpace(s) != "" && !strings.ContainsRune(s, 0) && !strings.Contains(s, "<|")
}
func (r *Runner) Ask(ctx context.Context, prompt string) (Result, error) {
	if r == nil || r.life == nil || r.cancel == nil || r.done == nil || (r.loopback == nil && (r.engine == nil || r.model == nil)) {
		return Result{}, ErrUnavailable
	}
	if ctx == nil || !validPrompt(prompt) {
		return Result{}, ErrInvalid
	}
	if ctx.Err() != nil {
		return Result{}, ErrCancelled
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return Result{}, ErrClosed
	}
	if r.busy {
		r.mu.Unlock()
		return Result{}, ErrBusy
	}
	r.busy = true
	r.workers.Add(1)
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.busy = false; r.mu.Unlock(); r.workers.Done() }()
	run, cancel := context.WithTimeout(ctx, 90*time.Second)
	stop := context.AfterFunc(r.life, cancel)
	defer stop()
	defer cancel()
	if r.loopback != nil {
		return r.loopback.ask(run, prompt, r.Descriptor().MaxGeneratedTokens)
	}
	if e := r.engine.check(run); e != nil {
		return Result{}, safeContext(run, e)
	}
	if e := r.model.check(run); e != nil {
		return Result{}, safeContext(run, e)
	}
	out, e := r.invoke(run, prompt)
	if e != nil {
		return Result{}, e
	}
	if e = r.engine.check(run); e != nil {
		return Result{}, safeContext(run, e)
	}
	if e = r.model.check(run); e != nil {
		return Result{}, safeContext(run, e)
	}
	if run.Err() != nil {
		return Result{}, safeContext(run, ErrCancelled)
	}
	return validatedResult(out)
}
func safeContext(ctx context.Context, fallback error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	if ctx.Err() != nil {
		return ErrCancelled
	}
	return fallback
}
func validatedResult(b []byte) (Result, error) {
	if len(b) == 0 || !utf8.Valid(b) || strings.TrimSpace(string(b)) == "" {
		return Result{}, ErrInference
	}
	return Result{Text: string(b), Finish: "unspecified", ModelID: modelID}, nil
}
func (r *Runner) Close(ctx context.Context) error {
	if r == nil || r.life == nil || r.cancel == nil || r.done == nil || (r.loopback == nil && (r.engine == nil || r.model == nil)) {
		return ErrUnavailable
	}
	if ctx == nil {
		return ErrInvalid
	}
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		r.cancel()
		go func() {
			r.workers.Wait()
			if r.loopback == nil {
				r.engine.close()
				r.model.close()
			}
			close(r.done)
		}()
	}
	done := r.done
	r.mu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return safeContext(ctx, ErrCancelled)
	}
}
