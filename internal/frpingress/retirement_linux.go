//go:build linux

package frpingress

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
)

const retirementFile = "frp-named-pair-retirement-v1.json"
const retirementLock = "frp-named-pair-retirement-v1.lock"
const retirementLimit = 4096

var ErrRetirementUnavailable = errors.New("frp_named_retirement_unavailable")
var ErrRetirementStale = errors.New("frp_named_retirement_stale")
var ErrRetirementUnconfirmed = errors.New("frp_named_retirement_unconfirmed")

// PairBinding belongs to the separately reviewed opt-in product mode. IDs
// and generation are non-secret and durable. No path, credential or old
// whole-relay slot may be substituted for these exact names and endpoints.
type ServiceBinding struct {
	ID    [32]byte
	Route Route
}
type PairBinding struct {
	Generation [32]byte
	Services   [2]ServiceBinding
}

func (p PairBinding) Fingerprint() (string, error) {
	empty := [32]byte{}
	if p.Generation == empty || p.Services[0].ID == empty || p.Services[1].ID == empty || p.Services[0].ID == p.Services[1].ID {
		return "", ErrRetirementUnavailable
	}
	if _, err := NewPair(p.Services[0].Route, p.Services[1].Route); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte("happy:frp:named-retirement:v1\x00"))
	_, _ = digest.Write(raw)
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// Hooks must bind current trusted workers, not caller-supplied strings.
// When wired, the product controller must serialize start/replacement/stop
// of these same workers with the retirement controller.
type NamedHooks interface {
	ObserveNamed(context.Context) (NamedObservation, error)
	StopExactNamed(context.Context, Slot, [32]byte) error
}
type NamedObservation struct {
	Binding string
	Runs    [2][32]byte // zero denotes a worker not definitely active
}
type RetirementReview struct {
	Slot            Slot
	Binding         string
	Version         uint64
	Run, SiblingRun [32]byte
}
type RetirementReceipt struct {
	Version                                              uint64
	Durable, Drained, WorkerStopped, SameSiblingObserved bool
}
type record struct {
	Format    int     `json:"format"`
	Binding   string  `json:"binding"`
	Version   uint64  `json:"version"`
	Withdrawn [2]bool `json:"withdrawn"`
}

// Packages start no listeners here. Construct this controller before any
// explicit listener startup; Open enforces tombstones before exposing Serve.
type RetirementController struct {
	mu        sync.Mutex
	root      *os.Root // caller retains ownership after controller.Close
	lock      *os.File
	gate      *Gate
	hooks     NamedHooks
	current   record
	uncertain bool
	persist   func(record) (bool, error)
}

func checkedRetirementFile(root *os.Root, path string, flag int) (*os.File, error) {
	f, e := root.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	meta, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || meta.Uid != uint32(os.Geteuid()) || meta.Nlink != 1 || st.Size() > retirementLimit {
		f.Close()
		return nil, ErrRetirementUnavailable
	}
	return f, nil
}
func openRetirementLock(root *os.Root, flag int) (*os.File, error) {
	return openRetirementLockAt(root, retirementLock, flag)
}

func openRetirementLockAt(root *os.Root, path string, flag int) (*os.File, error) {
	f, e := checkedRetirementFile(root, path, flag)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || st.Size() != 0 || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, ErrRetirementUnavailable
	}
	return f, nil
}

// NamedRetirementUninitialized is an offline admission check. Any object at
// either path, including an unreadable file or dangling symlink, blocks a new manifest.
func NamedRetirementUninitialized(root *os.Root) bool {
	_, lockErr := root.Lstat(retirementLock)
	_, recordErr := root.Lstat(retirementFile)
	return os.IsNotExist(lockErr) && os.IsNotExist(recordErr)
}

// Initialize is for new, explicitly enrolled named mode only, never repair
// or migration. Open never treats a missing retirement ledger as empty.
func Initialize(root *os.Root, p PairBinding) error {
	digest, e := p.Fingerprint()
	if e != nil {
		return e
	}
	f, e := openRetirementLock(root, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = f.Sync(); e != nil {
		return e
	}
	dir, e := root.Open(".")
	if e != nil {
		return e
	}
	defer dir.Close()
	initial := record{Format: 1, Binding: digest, Version: 1}
	out, e := checkedRetirementFile(root, retirementFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if e != nil {
		return e
	}
	e = writeRecord(out, initial)
	if e != nil {
		return e
	}
	return dir.Sync()
}
func writeRecord(f *os.File, r record) error {
	raw, e := json.Marshal(r)
	if e != nil {
		f.Close()
		return e
	}
	return writeRetirementBytes(f, raw)
}

func writeRetirementBytes(f *os.File, raw []byte) error {
	_, e := f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	return errors.Join(e, f.Close())
}
func readRecord(root *os.Root, binding string) (record, error) {
	f, e := checkedRetirementFile(root, retirementFile, os.O_RDONLY)
	if e != nil {
		return record{}, ErrRetirementUnavailable
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, retirementLimit+1))
	var r record
	if e != nil || len(raw) > retirementLimit || json.Unmarshal(raw, &r) != nil || r.Format != 1 || r.Binding != binding {
		return record{}, ErrRetirementUnavailable
	}
	want := uint64(1)
	for _, flag := range r.Withdrawn {
		if flag {
			want++
		}
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canonical) || r.Version != want {
		return record{}, ErrRetirementUnavailable
	}
	return r, nil
}

func Open(ctx context.Context, root *os.Root, p PairBinding, h NamedHooks) (*RetirementController, error) {
	digest, e := p.Fingerprint()
	if e != nil || h == nil || ctx.Err() != nil {
		return nil, ErrRetirementUnavailable
	}
	lock, e := openRetirementLock(root, os.O_RDWR)
	if e != nil {
		return nil, ErrRetirementUnavailable
	}
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	r, e := readRecord(root, digest)
	if e != nil {
		return nil, e
	}
	g, e := NewPair(p.Services[0].Route, p.Services[1].Route)
	if e != nil {
		return nil, e
	}
	for i, retired := range r.Withdrawn {
		if retired {
			if _, e := g.Withdraw(ctx, Slot(i)); e != nil {
				return nil, e
			}
		}
	}
	c := &RetirementController{root: root, lock: lock, gate: g, hooks: h, current: r}
	c.persist = c.publish
	ok = true
	return c, nil
}
func (c *RetirementController) publish(r record) (bool, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	return publishRetirementBytes(c.root, retirementFile, ".frp-named-retirement-", raw, nil)
}

func publishRetirementBytes(root *os.Root, destination, prefix string, raw []byte, current func() bool) (bool, error) {
	dir, e := root.Open(".")
	if e != nil {
		return false, e
	}
	defer dir.Close()
	name := prefix + rand.Text()
	f, e := checkedRetirementFile(root, name, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if e != nil {
		return false, e
	}
	defer root.Remove(name)
	if e = writeRetirementBytes(f, raw); e != nil {
		return false, e
	}
	if current != nil && !current() {
		return false, ErrRetirementUnconfirmed
	}
	if e = root.Rename(name, destination); e != nil {
		return true, e
	}
	return true, dir.Sync()
}

// Serve reuses opt-in exact binding only. The caller owns listener lifetime
// and must cancel/join its Serve calls before releasing controller custody.
func (c *RetirementController) Serve(ctx context.Context, accepted net.Conn) {
	c.gate.Serve(ctx, accepted)
}
func (c *RetirementController) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil {
		return nil
	}
	e := c.lock.Close()
	c.lock = nil
	return e
}
func (c *RetirementController) Snapshot() (string, uint64, [2]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current.Binding, c.current.Version, c.current.Withdrawn
}
func (c *RetirementController) Retire(ctx context.Context, q RetirementReview) (RetirementReceipt, error) {
	return c.RetireWhileListening(ctx, q, ctx)
}

// Check the listener itself as well as the linked request: a callback that
// relays cancellation to the request might not have run yet. Once publication
// begins, finish fencing only the reviewed slot even if the listener closes.
func (c *RetirementController) RetireWhileListening(ctx context.Context, q RetirementReview, listener context.Context) (ret RetirementReceipt, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil || c.uncertain || listener == nil || listener.Err() != nil {
		return ret, ErrRetirementUnavailable
	}
	if q.Slot > Secondary || q.Version != c.current.Version || q.Binding != c.current.Binding || c.current.Withdrawn[q.Slot] || q.Run == ([32]byte{}) || q.SiblingRun == ([32]byte{}) {
		return ret, ErrRetirementStale
	}
	side := 1 - q.Slot
	now, e := c.hooks.ObserveNamed(ctx)
	if e != nil || now.Binding != q.Binding || now.Runs[q.Slot] != q.Run || now.Runs[side] != q.SiblingRun || ctx.Err() != nil {
		return ret, ErrRetirementStale
	}
	latest, readErr := readRecord(c.root, c.current.Binding)
	if readErr != nil || latest != c.current {
		return ret, ErrRetirementUnavailable
	}
	if ctx.Err() != nil || listener.Err() != nil {
		return ret, ErrRetirementStale
	}
	next := c.current
	next.Withdrawn[q.Slot] = true
	next.Version++
	attempted, e := c.persist(next)
	if e != nil && !attempted {
		return ret, ErrRetirementUnavailable
	}
	if e == nil {
		c.current = next
		ret.Version = next.Version
		ret.Durable = true
	} else {
		// Authority uncertain: fence A in-process, preserve B traffic and do
		// not grant further mutations until re-opened from actual durable state.
		c.uncertain = true
	}
	fence, fenceCancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer fenceCancel()
	drained, drainErr := c.gate.Withdraw(fence, q.Slot)
	ret.Drained = drained.Drained
	stopErr := c.hooks.StopExactNamed(fence, q.Slot, q.Run)
	observed, observeErr := c.hooks.ObserveNamed(fence)
	valid := observeErr == nil && observed.Binding == q.Binding
	ret.WorkerStopped = stopErr == nil && valid && observed.Runs[q.Slot] == ([32]byte{})
	ret.SameSiblingObserved = valid && observed.Runs[side] == q.SiblingRun
	if e != nil || drainErr != nil || !ret.WorkerStopped || !ret.SameSiblingObserved {
		return ret, ErrRetirementUnconfirmed
	}
	return ret, nil
}

// AllowsStart denies a stale controller or a retired slot. A prior
// indeterminate publication never opens a new worker in this process.
func (c *RetirementController) AllowsStart(slot Slot, version uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slot <= Secondary && c.lock != nil && !c.uncertain && c.current.Version == version && !c.current.Withdrawn[slot]
}
