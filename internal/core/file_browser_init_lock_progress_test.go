package core

import (
	"errors"
	"sync"
	"testing"
	"time"

	"happy.local/happy/internal/filebrowser"
)

// Independently drive the real scheduler body, not elapsed wall time. Its existing
// clock call occurs only after scheduleTick has acquired the gateway mutex.
func TestFileInitializationSchedulerTemporaryLockAllowsIdentityWriter(t *testing.T) {
	g, p := fileInitializationGateway(t)
	g.mu.Lock()
	g.scheduler.stopLocked()
	g.mu.Unlock()
	<-g.scheduler.done
	plan := fileInitPreview(t, g, p)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseCreate := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseCreate)
	g.fileCreate = func(path string) (filebrowser.Storage, error) {
		close(entered)
		<-release
		return CreatePrivateFileStorage(path)
	}
	done := make(chan error, 1)
	go func() { _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); done <- e }()
	<-entered
	tickHeld, tickRelease, tickDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var tickOnce, heldOnce sync.Once
	releaseTick := func() { tickOnce.Do(func() { close(tickRelease) }) }
	t.Cleanup(func() { releaseTick(); <-tickDone })
	g.mu.Lock()
	realNow := g.now
	g.now = func() time.Time { heldOnce.Do(func() { close(tickHeld) }); <-tickRelease; return realNow() }
	g.mu.Unlock()
	go func() { defer close(tickDone); g.scheduleTick(time.Time{}, false) }()
	<-tickHeld
	// A precisely identified scheduler-owned mutex is not a creator-held mutex.
	if g.mu.TryLock() {
		g.mu.Unlock()
		t.Fatal("scheduler barrier did not own gateway mutex")
	}
	releaseTick()
	<-tickDone
	writer := fileInitializationProfileWriter(t, g, p, releaseCreate)
	if e := awaitFileInitializationProfileWriter(writer); e != nil {
		t.Fatal("identity writer failed while creator remained paused", e)
	}
	select {
	case <-release:
		t.Fatal("identity writer completed only after releasing creator")
	default:
	}
	releaseCreate()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}

var errFileInitializationWriterBlocked = errors.New("identity writer did not complete while create barrier remained closed")

// A bounded failure watchdog, not a latency claim or an inference about mutex
// ownership. Match existing file-authority tests' three-second fail-fast guard.
func fileInitializationProfileWriter(t *testing.T, g *Gateway, p Principal, release func()) <-chan error {
	t.Helper()
	result, finished := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(finished)
		profile, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Changed during file initialization"}, "synthetic persistent identity fixture")
		if e == nil {
			_, e = g.ExecuteAccountChange(p, profile.ID, "intervening-profile")
		}
		result <- e
	}()
	t.Cleanup(func() { release(); <-finished })
	return result
}
func awaitFileInitializationProfileWriter(result <-chan error) error {
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case e := <-result:
		return e
	case <-timer.C:
		return errFileInitializationWriterBlocked
	}
}

// The exact same progress check must reject a creator that really owns g.mu.
// Ownership is established by channel order after Lock, not elapsed time.
func TestFileInitializationWriterProgressDetectsCreatorHoldingLock(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan := fileInitPreview(t, g, p)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseCreate := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseCreate)
	g.fileCreate = func(path string) (filebrowser.Storage, error) {
		g.mu.Lock()
		close(entered)
		<-release
		g.mu.Unlock()
		return CreatePrivateFileStorage(path)
	}
	done := make(chan error, 1)
	go func() { _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); done <- e }()
	<-entered
	writer := fileInitializationProfileWriter(t, g, p, releaseCreate)
	if e := awaitFileInitializationProfileWriter(writer); !errors.Is(e, errFileInitializationWriterBlocked) {
		t.Fatal("progress check accepted a creator-held gateway mutex", e)
	}
	select {
	case <-release:
		t.Fatal("negative control released create before rejection")
	default:
	}
	releaseCreate()
	if e := awaitFileInitializationProfileWriter(writer); e != nil {
		t.Fatal("writer did not recover after releasing known creator", e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}
