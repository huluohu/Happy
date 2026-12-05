// Package filebrowsertest provides deterministic, process-local contract fakes.
// It never owns private index grammar or real disk/network resources.
package filebrowsertest

import "sync"

type Point string

const (
	PointLoad          Point = "load"
	PointScan          Point = "scan"
	PointOpenBlob      Point = "open_blob"
	PointVerifyBlob    Point = "verify_blob"
	PointCreateBlob    Point = "create_blob"
	PointWriteBlob     Point = "write_blob"
	PointSyncBlob      Point = "sync_blob"
	PointCloseBlob     Point = "close_blob"
	PointFirstCreate   Point = "first_create"
	PointIndexWrite    Point = "index_write"
	PointIndexSync     Point = "index_sync"
	PointIndexClose    Point = "index_close"
	PointBeforeRename  Point = "before_rename"
	PointAfterRename   Point = "after_rename"
	PointDirectorySync Point = "directory_sync"
	PointRemove        Point = "remove"
	PointRemoveSync    Point = "remove_sync"
)

// Barrier is a one-shot pause. Reached closes before the operation blocks;
// Release is safe before reaching the checkpoint and is idempotent/concurrent.
type Barrier struct {
	Reached     <-chan struct{}
	reached     chan struct{}
	release     chan struct{}
	reachedOnce sync.Once
	releaseOnce sync.Once
}

func newBarrier() *Barrier {
	r := make(chan struct{})
	return &Barrier{Reached: r, reached: r, release: make(chan struct{})}
}
func (b *Barrier) Release() { b.releaseOnce.Do(func() { close(b.release) }) }
func (b *Barrier) wait()    { b.reachedOnce.Do(func() { close(b.reached) }); <-b.release }

type checkpoints struct {
	mu       sync.Mutex
	failures map[Point]error
	pauses   map[Point]*Barrier
	calls    []Point
}

func (c *checkpoints) failOnce(point Point, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failures == nil {
		c.failures = map[Point]error{}
	}
	c.failures[point] = err
}
func (c *checkpoints) pause(point Point) *Barrier {
	b := newBarrier()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pauses == nil {
		c.pauses = map[Point]*Barrier{}
	}
	c.pauses[point] = b
	return b
}
func (c *checkpoints) hit(point Point) error {
	c.mu.Lock()
	c.calls = append(c.calls, point)
	b, err := c.pauses[point], c.failures[point]
	delete(c.pauses, point)
	delete(c.failures, point)
	c.mu.Unlock()
	if b != nil {
		b.wait()
	}
	return err
}
func (c *checkpoints) snapshot() []Point {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Point{}, c.calls...)
}
