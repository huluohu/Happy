package core

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStorageCapacityCounters(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		blocks, free, available, unit uint64
		valid                         bool
	}{
		{"exact", 10, 6, 4, 4096, true}, {"zero-unit", 1, 1, 1, 0, false}, {"zero-total", 0, 0, 0, 4096, false},
		{"free-order", 1, 2, 0, 1, false}, {"available-order", 3, 1, 2, 1, false},
		{"max", math.MaxUint64, math.MaxUint64, math.MaxUint64, 1, true},
		{"boundary", math.MaxUint64 / 4096, 2, 1, 4096, true}, {"overflow", math.MaxUint64/4096 + 1, 0, 0, 4096, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := storageCapacityFromBlocks(tc.blocks, tc.free, tc.available, tc.unit, true)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v got=%+v err=%v", tc.valid, got, err)
			}
			if tc.valid && (got.Total != tc.blocks*tc.unit || got.Free != tc.free*tc.unit || got.Available != tc.available*tc.unit || !got.ReadOnly) {
				t.Fatal(got)
			}
		})
	}
	sample, err := storageCapacityFromBlocks(math.MaxUint64, math.MaxUint64-1, 0, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	report := storageCapacityReport(sample, nil, time.Date(2026, 11, 17, 12, 0, 0, 0, time.FixedZone("offset", 3600)))
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema":1,"target":"management_data","status":"observed","sampledAt":"2026-11-17T11:00:00Z","capacity":{"totalBytes":"18446744073709551615","freeBytes":"18446744073709551614","availableBytes":"0","readOnly":false},"securityAssessment":"not_performed"}`
	if string(b) != want {
		t.Fatalf("%s", b)
	}
	for _, reason := range []storageCapacityReason{capacityPlatformUnsupported, capacityFilesystemUnsupported, capacityObservationFailed, capacityInvalidObservation} {
		r := storageCapacityReport(storageCapacitySample{}, reason, time.Now())
		b, _ := json.Marshal(r)
		var v map[string]any
		_ = json.Unmarshal(b, &v)
		if len(b) >= 2048 || len(v) != 6 || v["capacity"] != nil || v["reason"] != string(reason) {
			t.Fatal(string(b))
		}
		wantStatus := "unavailable"
		if reason == capacityPlatformUnsupported || reason == capacityFilesystemUnsupported {
			wantStatus = "unsupported"
		}
		if v["status"] != wantStatus {
			t.Fatal(string(b))
		}
	}
	// Raw errors cannot leak their message or become an observed empty sample.
	r := storageCapacityReport(storageCapacitySample{}, fmtError("private-path /secret/device"), time.Now())
	b, _ = json.Marshal(r)
	if r.Status != "unavailable" || r.Reason != "observation_failed" || len(b) >= 2048 {
		t.Fatal(string(b))
	}
}

type fmtError string

func (e fmtError) Error() string { return string(e) }

// The source seam controls only IO. Authorization remains the real Gateway code.
type controlledCapacitySource struct {
	entered chan struct{}
	release chan struct{}
	reads   atomic.Int32
	closes  atomic.Int32
	err     error
}

func (s *controlledCapacitySource) Read() (storageCapacitySample, error) {
	s.reads.Add(1)
	if s.entered != nil {
		s.entered <- struct{}{}
	}
	if s.release != nil {
		<-s.release
	}
	return storageCapacitySample{Total: 40960, Free: 24576, Available: 16384}, s.err
}
func (s *controlledCapacitySource) Close() error { s.closes.Add(1); return nil }
func capacityMemoryGateway(s storageCapacitySource) *Gateway {
	return &Gateway{storageCapacity: s, now: func() time.Time { return time.Unix(100, 0) }}
}
func waitCapacity(t *testing.T, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(3 * time.Second):
		t.Fatal("capacity synchronization timeout")
	}
}

func TestStorageCapacityAuthorization(t *testing.T) {
	s := &controlledCapacitySource{}
	g := capacityMemoryGateway(s)
	defer g.Close()
	for _, tc := range []struct {
		p    Principal
		code string
	}{
		{Principal{}, "unauthorized"}, {Principal{Actor: "viewer", Session: "v", Role: "viewer"}, "forbidden"},
		{Principal{Actor: "operator", Session: "o", Role: "operator"}, "forbidden"},
		{Principal{Actor: "scoped", Session: "s", Role: "owner", Scoped: true}, "forbidden"},
	} {
		r, e := g.ReadStorageCapacity(context.Background(), tc.p)
		code(t, e, tc.code)
		if r.Schema != 0 {
			t.Fatal(r)
		}
	}
	if s.reads.Load() != 0 {
		t.Fatal("denied request reached probe")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := g.ReadStorageCapacity(ctx, owner); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if s.reads.Load() != 0 {
		t.Fatal("canceled request reached probe")
	}
	r, e := g.ReadStorageCapacity(context.Background(), owner)
	if e != nil || r.Status != "observed" || r.Reason != "" || r.Capacity == nil {
		t.Fatal(r, e)
	}
}

func TestStorageCapacityRevocationDuringRead(t *testing.T) {
	for _, mode := range []string{"revoke", "expire", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s := &controlledCapacitySource{entered: make(chan struct{}, 1), release: make(chan struct{})}
			g := capacityMemoryGateway(s)
			defer g.Close()
			book := fixtureIdentity(t)
			g.state.Identity = &book
			p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "capacity-session")
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			var result StorageCapacityReport
			var readErr error
			go func() { result, readErr = g.ReadStorageCapacity(ctx, p); close(done) }()
			waitCapacity(t, s.entered)
			// An ordinary management read must acquire g.mu while the syscall is blocked.
			stateDone := make(chan struct{})
			go func() { _, _ = g.PublicState(p); close(stateDone) }()
			waitCapacity(t, stateDone)
			if mode == "revoke" {
				g.RevokeAccountSession(p)
			} else if mode == "expire" {
				g.mu.Lock()
				g.now = func() time.Time { return time.Unix(100, 0).Add(sessionAuthorityLifetime) }
				g.mu.Unlock()
			} else {
				cancel()
			}
			close(s.release)
			waitCapacity(t, done)
			if readErr == nil || result.Schema != 0 {
				t.Fatalf("published %v %v", result, readErr)
			}
			if mode == "revoke" || mode == "expire" {
				code(t, readErr, "unauthorized")
			} else if !errors.Is(readErr, context.Canceled) {
				t.Fatal(readErr)
			}
			if g.storageCapacityActive {
				t.Fatal("slot not released")
			}
			if mode == "revoke" || mode == "expire" {
				_, e = g.ReadStorageCapacity(context.Background(), p)
				code(t, e, "unauthorized")
				if s.reads.Load() != 1 {
					t.Fatal("revoked caller probed")
				}
			}
		})
	}
}

func TestStorageCapacityBudgetAndClose(t *testing.T) {
	t.Run("floor-including-errors", func(t *testing.T) {
		for _, probeErr := range []error{nil, capacityObservationFailed} {
			s := &controlledCapacitySource{err: probeErr}
			g := capacityMemoryGateway(s)
			now := time.Unix(100, 0)
			g.now = func() time.Time { return now }
			if _, e := g.ReadStorageCapacity(context.Background(), owner); e != nil {
				t.Fatal(e)
			}
			for _, delta := range []time.Duration{0, 999 * time.Millisecond, -time.Second} {
				now = time.Unix(100, 0).Add(delta)
				_, e := g.ReadStorageCapacity(context.Background(), owner)
				code(t, e, "storage_capacity_busy")
			}
			now = time.Unix(101, 0)
			if _, e := g.ReadStorageCapacity(context.Background(), owner); e != nil {
				t.Fatal(e)
			}
			if s.reads.Load() != 2 {
				t.Fatal(s.reads.Load())
			}
			g.Close()
		}
	})
	t.Run("single-flight-and-concurrent-close", func(t *testing.T) {
		s := &controlledCapacitySource{entered: make(chan struct{}, 1), release: make(chan struct{})}
		g := capacityMemoryGateway(s)
		done := make(chan struct{})
		var readErr error
		go func() { _, readErr = g.ReadStorageCapacity(context.Background(), owner); close(done) }()
		waitCapacity(t, s.entered)
		g.mu.Lock()
		g.now = func() time.Time { return time.Unix(102, 0) }
		g.mu.Unlock()
		_, e := g.ReadStorageCapacity(context.Background(), owner)
		code(t, e, "storage_capacity_busy")
		if s.reads.Load() != 1 {
			t.Fatal("parallel probe")
		}
		closing := make(chan struct{})
		go func() { g.Close(); close(closing) }()
		deadline := time.After(3 * time.Second)
		for {
			g.mu.Lock()
			closed := g.closed
			g.mu.Unlock()
			if closed {
				break
			}
			select {
			case <-deadline:
				t.Fatal("close did not fence")
			default:
				runtime.Gosched()
			}
		}
		secondClose := make(chan struct{})
		go func() { g.Close(); close(secondClose) }()
		_, e = g.ReadStorageCapacity(context.Background(), owner)
		code(t, e, "closed")
		select {
		case <-closing:
			t.Fatal("close failed to join probe")
		default:
		}
		select {
		case <-secondClose:
			t.Fatal("concurrent close failed to join")
		default:
		}
		if s.closes.Load() != 0 {
			t.Fatal("descriptor closed during probe")
		}
		close(s.release)
		waitCapacity(t, done)
		waitCapacity(t, closing)
		waitCapacity(t, secondClose)
		code(t, readErr, "closed")
		if s.closes.Load() != 1 || g.storageCapacityActive {
			t.Fatal(s.closes.Load(), g.storageCapacityActive)
		}
	})
	t.Run("cancellation-releases-registration", func(t *testing.T) {
		s := &controlledCapacitySource{entered: make(chan struct{}, 1), release: make(chan struct{})}
		g := capacityMemoryGateway(s)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { _, _ = g.ReadStorageCapacity(ctx, owner); close(done) }()
		waitCapacity(t, s.entered)
		cancel()
		close(s.release)
		waitCapacity(t, done)
		g.now = func() time.Time { return time.Unix(101, 0) }
		if _, e := g.ReadStorageCapacity(context.Background(), owner); e != nil {
			t.Fatal(e)
		}
		g.Close()
		if s.closes.Load() != 1 {
			t.Fatal(s.closes.Load())
		}
	})
}

func capacityDirectoryBytes(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	e := filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		b, e := os.ReadFile(path)
		if e == nil {
			out[path] = string(b)
		}
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func TestStorageCapacityReadOnlyConstruction(t *testing.T) {
	g := openTest(t)
	before := capacityDirectoryBytes(t, filepath.Dir(g.path))
	beforeState, _ := json.Marshal(g.state)
	r, e := g.ReadStorageCapacity(context.Background(), owner)
	wantStatus, wantReason := capacityFixtureExpectation(t, filepath.Dir(g.path))
	if e != nil || r.Status != wantStatus || r.Reason != wantReason || (r.Capacity != nil) != (wantStatus == "observed") {
		t.Fatal(r, e, wantStatus, wantReason)
	}
	if after := capacityDirectoryBytes(t, filepath.Dir(g.path)); !reflect.DeepEqual(before, after) {
		t.Fatal("successful probe changed persistent bytes")
	}
	_ = g.storageCapacity.Close()
	s := &controlledCapacitySource{err: fmtError("private /secret/device errno")}
	g.storageCapacity = s
	g.mu.Lock()
	g.storageCapacityLastAdmission = time.Time{}
	g.mu.Unlock()
	r, e = g.ReadStorageCapacity(context.Background(), owner)
	if e != nil || r.Reason != "observation_failed" {
		t.Fatal(r, e)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "secret") || len(b) >= 2048 {
		t.Fatal(string(b))
	}
	if after := capacityDirectoryBytes(t, filepath.Dir(g.path)); !reflect.DeepEqual(before, after) {
		t.Fatal("failed probe changed persistent bytes")
	}
	afterState, _ := json.Marshal(g.state)
	if string(beforeState) != string(afterState) {
		t.Fatal("capacity observation changed management/audit state")
	}
}

// capacityAdmissionContext pauses only the first cancellation check, after
// initial principal authorization but before the admission mutex. It does not
// replace authorization, admission, registration, IO or Close.
type capacityAdmissionContext struct {
	context.Context
	reached chan<- struct{}
	release <-chan struct{}
	checks  atomic.Int32
}

func (c *capacityAdmissionContext) Err() error {
	if c.checks.Add(1) == 1 {
		c.reached <- struct{}{}
		<-c.release
	}
	return c.Context.Err()
}

func TestStorageCapacityFirstAdmissionContenders(t *testing.T) {
	source := &controlledCapacitySource{entered: make(chan struct{}, 2), release: make(chan struct{})}
	g := capacityMemoryGateway(source)
	reached, start := make(chan struct{}, 2), make(chan struct{})
	results := make(chan error, 2)
	var readers sync.WaitGroup
	var releaseStart, releaseSource sync.Once
	t.Cleanup(func() {
		releaseStart.Do(func() { close(start) })
		releaseSource.Do(func() { close(source.release) })
		readers.Wait()
		g.Close()
	})
	for range 2 {
		ctx := &capacityAdmissionContext{Context: context.Background(), reached: reached, release: start}
		readers.Add(1)
		go func() { defer readers.Done(); _, err := g.ReadStorageCapacity(ctx, owner); results <- err }()
	}
	waitCapacity(t, reached)
	waitCapacity(t, reached)
	// Both callers now contend for their FIRST admission, before either IO.
	releaseStart.Do(func() { close(start) })
	waitCapacity(t, source.entered)
	var loser error
	select {
	case loser = <-results:
	case <-time.After(3 * time.Second):
		releaseSource.Do(func() { close(source.release) })
		t.Fatal("second first-admission contender was not refused while IO blocked")
	}
	code(t, loser, "storage_capacity_busy")
	if source.reads.Load() != 1 {
		t.Fatal("multiple admitted first readers", source.reads.Load())
	}
	releaseSource.Do(func() { close(source.release) })
	select {
	case err := <-results:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("admitted reader failed to finish")
	}
	g.Close()
	if source.closes.Load() != 1 {
		t.Fatal("source not closed exactly once")
	}
}

func TestStorageCapacityRegistrationBeforeCloseFence(t *testing.T) {
	source := &controlledCapacitySource{entered: make(chan struct{}, 1), release: make(chan struct{})}
	g := capacityMemoryGateway(source)
	atAdmission, register := make(chan struct{}), make(chan struct{})
	var clockCalls atomic.Int32
	var workers sync.WaitGroup
	var releaseRegister, releaseSource sync.Once
	t.Cleanup(func() {
		releaseRegister.Do(func() { close(register) })
		releaseSource.Do(func() { close(source.release) })
		workers.Wait()
		g.Close()
	})
	// This existing clock is called under the admission mutex BEFORE workers.Add.
	// Launch Close while first registration is paused; do not claim scheduler
	// fairness or that its goroutine has already reached Mutex.Lock. The separate
	// CloseBeforeFirstRegistration test deterministically forces the other order.
	g.now = func() time.Time {
		if clockCalls.Add(1) == 1 {
			close(atAdmission)
			<-register
		}
		return time.Unix(100, 0)
	}
	readDone := make(chan error, 1)
	workers.Add(1)
	go func() {
		defer workers.Done()
		_, err := g.ReadStorageCapacity(context.Background(), owner)
		readDone <- err
	}()
	waitCapacity(t, atAdmission)
	closeStarted, closeDone := make(chan struct{}), make(chan struct{})
	workers.Add(1)
	go func() { defer workers.Done(); close(closeStarted); g.Close(); close(closeDone) }()
	waitCapacity(t, closeStarted)
	releaseRegister.Do(func() { close(register) })
	waitCapacity(t, source.entered)
	// Observe the close fence, not a sleep-based guess about goroutine progress.
	deadline := time.After(3 * time.Second)
	for {
		g.mu.Lock()
		fenced := g.closed
		g.mu.Unlock()
		if fenced {
			break
		}
		select {
		case <-deadline:
			releaseSource.Do(func() { close(source.release) })
			t.Fatal("Close never installed its fence")
		default:
			runtime.Gosched()
		}
	}
	if source.closes.Load() != 0 {
		releaseSource.Do(func() { close(source.release) })
		t.Fatal("Close released source before first registered reader completed")
	}
	select {
	case <-closeDone:
		releaseSource.Do(func() { close(source.release) })
		t.Fatal("Close failed to join first registration")
	default:
	}
	releaseSource.Do(func() { close(source.release) })
	select {
	case err := <-readDone:
		code(t, err, "closed")
	case <-time.After(3 * time.Second):
		t.Fatal("reader did not finish")
	}
	waitCapacity(t, closeDone)
	if source.closes.Load() != 1 {
		t.Fatal("source must close exactly once")
	}
}

// Close wins after the caller's first authorization but before its first
// registration. Removing the under-lock reauthorization would borrow a closed
// source even if the final publication check still returned "closed".
func TestStorageCapacityCloseBeforeFirstRegistration(t *testing.T) {
	source := &controlledCapacitySource{}
	g := capacityMemoryGateway(source)
	reached, register := make(chan struct{}, 1), make(chan struct{})
	ctx := &capacityAdmissionContext{Context: context.Background(), reached: reached, release: register}
	result := make(chan error, 1)
	var reader sync.WaitGroup
	var release sync.Once
	reader.Add(1)
	t.Cleanup(func() { release.Do(func() { close(register) }); reader.Wait(); g.Close() })
	go func() { defer reader.Done(); _, err := g.ReadStorageCapacity(ctx, owner); result <- err }()
	waitCapacity(t, reached)
	g.Close()
	if source.closes.Load() != 1 || source.reads.Load() != 0 {
		t.Fatal("Close did not finish before registration")
	}
	release.Do(func() { close(register) })
	select {
	case err := <-result:
		code(t, err, "closed")
	case <-time.After(3 * time.Second):
		t.Fatal("closed reader did not finish")
	}
	if source.reads.Load() != 0 {
		t.Fatal("post-close registration borrowed closed source")
	}
}
