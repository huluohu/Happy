//go:build linux && amd64

package localai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Test-only executable. It proves process/transport boundaries, never model quality.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--fixture-descendant" {
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == "--offline" {
		raw, e := os.ReadFile("/proc/self/fd/5")
		if e != nil {
			os.Exit(41)
		}
		s := string(raw)
		if strings.Contains(strings.Join(os.Args, " "), "PRIVATE_SENTINEL") || strings.Contains(strings.Join(os.Environ(), " "), "PRIVATE_SENTINEL") {
			os.Exit(42)
		}
		for _, v := range os.Environ() {
			if !strings.HasPrefix(v, "LANG=") && !strings.HasPrefix(v, "LC_ALL=") && !strings.HasPrefix(v, "OMP_NUM_THREADS=") {
				os.Exit(43)
			}
		}
		switch {
		case strings.Contains(s, "fixture_response_limit"):
			for i, v := range os.Args[1 : len(os.Args)-1] {
				if v == "-n" {
					fmt.Print(os.Args[i+2])
					os.Exit(0)
				}
			}
			os.Exit(46)
		case strings.Contains(s, "fixture_descendant"):
			c := exec.Command(os.Args[0], "--fixture-descendant")
			c.Stdout = os.Stdout
			c.Stderr = os.Stderr
			if c.Start() != nil {
				os.Exit(45)
			}
			fmt.Print(c.Process.Pid)
		case strings.Contains(s, "fixture_stderr"):
			fmt.Fprint(os.Stderr, strings.Repeat("x", 20000))
		case strings.Contains(s, "fixture_overflow"):
			fmt.Print(strings.Repeat("x", 20000))
		case strings.Contains(s, "fixture_invalid"):
			os.Stdout.Write([]byte{0xff})
		case strings.Contains(s, "fixture_nonzero"):
			fmt.Print("private partial")
			os.Exit(7)
		case strings.Contains(s, "fixture_wait"):
			fmt.Print("generated")
			time.Sleep(30 * time.Second)
		default:
			fmt.Print("safe generated result")
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func fixtureRunner(t *testing.T) *Runner {
	t.Helper()
	dir := t.TempDir()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	src, e := os.Open(exe)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	p := filepath.Join(dir, "engine")
	dst, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.New()
	_, e = io.Copy(io.MultiWriter(dst, h), src)
	dst.Close()
	if e != nil {
		t.Fatal(e)
	}
	a, e := openAsset(context.Background(), p, hex.EncodeToString(h.Sum(nil)), true, 128<<20)
	if e != nil {
		t.Fatal(e)
	}
	q := filepath.Join(dir, "model")
	b := []byte("GGUFfixture")
	if e = os.WriteFile(q, b, 0600); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(b)
	model, e := openAsset(context.Background(), q, hex.EncodeToString(sum[:]), false, 1024)
	if e != nil {
		a.close()
		t.Fatal(e)
	}
	life, cancel := context.WithCancel(context.Background())
	r := &Runner{engine: a, model: model, life: life, cancel: cancel, done: make(chan struct{})}
	t.Cleanup(func() { r.Close(context.Background()) })
	return r
}
func TestPrivateTransportAndErrorBoundaries(t *testing.T) {
	r := fixtureRunner(t)
	for _, tt := range []struct {
		prompt string
		want   error
	}{{"PRIVATE_SENTINEL", nil}, {"fixture_overflow", ErrOutputLimit}, {"fixture_stderr", ErrOutputLimit}, {"fixture_invalid", ErrInference}, {"fixture_nonzero", ErrInference}} {
		t.Run(tt.prompt, func(t *testing.T) {
			got, e := r.Ask(context.Background(), tt.prompt)
			if !errors.Is(e, tt.want) {
				t.Fatalf("unexpected safe code %v", e)
			}
			if tt.want != nil && got.Text != "" {
				t.Fatal("partial text exposed")
			}
		})
	}
}
func TestConcurrentCloseJoins(t *testing.T) {
	r := fixtureRunner(t)
	done := make(chan error, 1)
	go func() { _, e := r.Ask(context.Background(), "fixture_wait"); done <- e }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		busy := r.busy
		r.mu.Unlock()
		if busy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no admission")
		}
		time.Sleep(time.Millisecond)
	}
	if _, e := r.Ask(context.Background(), "another request"); !errors.Is(e, ErrBusy) {
		t.Fatal("parallel admission")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e := r.Close(ctx); e != nil {
		t.Fatal(e)
	}
	select {
	case <-r.done:
	default:
		t.Fatal("Close returned before runner cleanup")
	}
	r.mu.Lock()
	busy := r.busy
	r.mu.Unlock()
	if busy {
		t.Fatal("Close returned with work still admitted")
	}
	for _, asset := range []*asset{r.engine, r.model} {
		for _, handle := range []*os.File{asset.original, asset.sealed} {
			if _, e := handle.Stat(); !errors.Is(e, os.ErrClosed) {
				t.Fatalf("Close did not release a held asset: %v", e)
			}
		}
	}
	// The test goroutine's send occurs after Ask's internal join. Its
	// scheduling is not part of the runner's cleanup contract.
	select {
	case e := <-done:
		if !errors.Is(e, ErrCancelled) {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Ask did not report cancellation after cleanup")
	}
	if _, e := r.Ask(context.Background(), "after close"); !errors.Is(e, ErrClosed) {
		t.Fatal("closed admitted")
	}
}
func TestContextCancellationNoPartial(t *testing.T) {
	r := fixtureRunner(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	got, e := r.Ask(ctx, "fixture_wait")
	if !errors.Is(e, ErrTimeout) || got.Text != "" {
		t.Fatalf("cancel returned success or text: %v", e)
	}
}

func TestDescendantPipesCleanedBeforeReturn(t *testing.T) {
	r := fixtureRunner(t)
	start := time.Now()
	out, e := r.Ask(context.Background(), "fixture_descendant")
	if e != nil {
		t.Fatal(e)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("retained pipes not joined promptly")
	}
	pid, e := strconv.Atoi(out.Text)
	if e != nil {
		t.Fatal("no owned descendant id")
	}
	raw, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if e == nil && !strings.Contains(string(raw), ") Z ") {
		t.Fatal("descendant still live after request")
	}
	if e != nil && !os.IsNotExist(e) {
		t.Fatal("could not verify owned descendant")
	}
}

func TestResponseProfilesSelectActualEngineTokenLimit(t *testing.T) {
	for name, limit := range map[string]int{"standard": 128, "brief": 64} {
		t.Run(name, func(t *testing.T) {
			r := fixtureRunner(t)
			r.brief = name == "brief"
			result, err := r.Ask(context.Background(), "fixture_response_limit")
			if err != nil || result.Text != strconv.Itoa(limit) || r.Descriptor().MaxGeneratedTokens != limit {
				t.Fatalf("engine limit / descriptor mismatch: %v / %d", err, r.Descriptor().MaxGeneratedTokens)
			}
		})
	}
}
