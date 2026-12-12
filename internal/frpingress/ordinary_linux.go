//go:build linux

package frpingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
)

const (
	ordinaryLock       = "frp-ordinary-stcp-retirement-v1.lock"
	ordinaryPending    = "frp-ordinary-stcp-retirement-v1.pending"
	ordinaryFile       = "frp-ordinary-stcp-retirement-v1.json"
	ordinaryLimit      = 32
	ordinaryConcurrent = 64
)

type ordinaryService [32]byte

// Supplied only by the authenticated owner/worker bridge. boot identifies
// one live listener epoch, not a persistent profile or a visitor field.
type ordinaryScope struct {
	owner, boot [32]byte
	uid         int
}

// This is assembled by a future authenticated helper controller, never from
// the raw visitor message. Neither this package nor this type starts a relay.
type ordinaryProfile struct {
	owner, manifest, helper [32]byte
	services                []ordinaryService
}

func (p ordinaryProfile) binding() (string, error) {
	if p.owner == ([32]byte{}) || p.manifest == ([32]byte{}) || p.helper == ([32]byte{}) || len(p.services) < 2 || len(p.services) > ordinaryLimit {
		return "", ErrRetirementUnavailable
	}
	h := sha256.New()
	_, _ = h.Write([]byte("happy:frp:ordinary-stcp-retirement:v1\x00"))
	_, _ = h.Write(p.owner[:])
	_, _ = h.Write(p.manifest[:])
	_, _ = h.Write(p.helper[:])
	seen := make(map[ordinaryService]bool, len(p.services))
	for _, service := range p.services {
		if service == (ordinaryService{}) || seen[service] {
			return "", ErrRetirementUnavailable
		}
		seen[service] = true
		_, _ = h.Write(service[:])
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type ordinaryRecord struct {
	Format  int      `json:"format"`
	Binding string   `json:"binding"`
	Version uint64   `json:"version"`
	Retired []string `json:"retired"`
}

type ordinaryReceipt struct {
	request          [32]byte
	version          uint64
	durable, drained bool
	siblingObserved  bool
	review           *ordinaryGenerationReview
	scope            ordinaryScope
	issuer           *ordinaryManager
	drain            <-chan struct{}
}

// Ledger history cannot convey live generation, current authorization,
// or drain. The ledger version is not this individual operation's version.
type ordinaryHistory struct {
	service       ordinaryService
	request       [32]byte
	ledgerVersion uint64
}

type ordinaryManager struct {
	mu                 sync.Mutex
	boot               context.Context
	scope              ordinaryScope
	syncIntent         func(*os.File) error
	root               *os.Root
	lock               *os.File
	streams            *streamSet
	keys               []*streamKey
	index              map[ordinaryService]int
	current            ordinaryRecord
	admissions         chan struct{}
	authority          *ordinaryAuthority
	closing, uncertain bool
}

func ordinaryPendingAbsent(root *os.Root) bool {
	_, err := root.Lstat(ordinaryPending)
	return os.IsNotExist(err)
}

func initOrdinary(root *os.Root, p ordinaryProfile) error {
	binding, err := p.binding()
	if err != nil {
		return err
	}
	lock, err := openRetirementLockAt(root, ordinaryLock, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return err
	}
	defer lock.Close()
	if !ordinaryPendingAbsent(root) {
		return ErrRetirementUnavailable
	}
	if err = lock.Sync(); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	raw, err := json.Marshal(ordinaryRecord{1, binding, 1, make([]string, len(p.services))})
	if err != nil || len(raw) > retirementLimit {
		return ErrRetirementUnavailable
	}
	f, err := checkedRetirementFile(root, ordinaryFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	if err = writeRetirementBytes(f, raw); err != nil {
		return err
	}
	return dir.Sync()
}

func readOrdinary(root *os.Root, binding string, count int) (ordinaryRecord, error) {
	f, err := checkedRetirementFile(root, ordinaryFile, os.O_RDONLY)
	if err != nil {
		return ordinaryRecord{}, ErrRetirementUnavailable
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, retirementLimit+1))
	var r ordinaryRecord
	if err != nil || len(raw) > retirementLimit || json.Unmarshal(raw, &r) != nil ||
		r.Format != 1 || r.Binding != binding || len(r.Retired) != count {
		return ordinaryRecord{}, ErrRetirementUnavailable
	}
	want := uint64(1)
	seen := make(map[string]bool)
	for _, request := range r.Retired {
		if request == "" {
			continue
		}
		decoded, err := hex.DecodeString(request)
		if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != request ||
			bytes.Equal(decoded, make([]byte, 32)) || seen[request] {
			return ordinaryRecord{}, ErrRetirementUnavailable
		}
		seen[request] = true
		want++
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) || r.Version != want {
		return ordinaryRecord{}, ErrRetirementUnavailable
	}
	return r, nil
}

func openOrdinary(ctx context.Context, root *os.Root, p ordinaryProfile, scope ordinaryScope) (*ordinaryManager, error) {
	binding, err := p.binding()
	if err != nil || ctx.Err() != nil || scope.owner != p.owner || scope.boot == ([32]byte{}) || scope.uid != os.Geteuid() {
		return nil, ErrRetirementUnavailable
	}
	lock, err := openRetirementLockAt(root, ordinaryLock, os.O_RDWR)
	if err != nil {
		return nil, ErrRetirementUnavailable
	}
	ok := false
	defer func() {
		if !ok {
			_ = lock.Close()
		}
	}()
	if !ordinaryPendingAbsent(root) {
		return nil, ErrRetirementUnavailable
	}
	r, err := readOrdinary(root, binding, len(p.services))
	if err != nil {
		return nil, err
	}
	streams, keys, err := newStreamSet(len(p.services))
	if err != nil {
		return nil, err
	}
	index := make(map[ordinaryService]int, len(p.services))
	for i, service := range p.services {
		index[service] = i
		if r.Retired[i] != "" {
			if _, err = streams.withdraw(ctx, keys[i]); err != nil {
				return nil, ErrRetirementUnavailable
			}
		}
	}
	ok = true
	return &ordinaryManager{boot: ctx, scope: scope, syncIntent: (*os.File).Sync, root: root, lock: lock, streams: streams, keys: keys, index: index, current: r, admissions: make(chan struct{}, ordinaryConcurrent)}, nil
}

type ordinaryLease struct {
	control *ordinaryBoundControl // immutable after trusted registrar admission; nil otherwise
	manager *ordinaryManager
	member  *ordinaryStream
	context context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	back    net.Conn
	closed  bool
}

// Must be called with m.mu held.
func (m *ordinaryManager) liveCurrent(ctx context.Context, scope ordinaryScope) bool {
	return m.lock != nil && !m.closing && !m.uncertain &&
		scope == m.scope && scope.uid == os.Geteuid() &&
		ctx.Err() == nil && m.boot.Err() == nil
}

func (m *ordinaryManager) admit(ctx context.Context, scope ordinaryScope, service ordinaryService, front net.Conn) *ordinaryLease {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, ok := m.index[service]
	if !ok || !m.liveCurrent(ctx, scope) {
		return nil
	}
	select {
	case m.admissions <- struct{}{}:
	default:
		return nil
	}
	lifetime, cancel := context.WithCancel(ctx)
	member := m.streams.admit(lifetime, m.keys[i], front, cancel)
	if member == nil {
		cancel()
		<-m.admissions
		return nil
	}
	return &ordinaryLease{manager: m, member: member, context: lifetime, cancel: cancel}
}

func (l *ordinaryLease) attach(ctx context.Context, back net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || ctx.Err() != nil || l.manager.boot.Err() != nil || !l.manager.streams.attach(l.context, l.member, back) {
		return false
	}
	l.back = back
	return true
}

// Called by the work/visitor owner only after the callback and normal join
// return. A refused back remains owned by that caller until its own close.
func (l *ordinaryLease) finish() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	l.cancel()
	frontErr := l.member.front.Close()
	var backErr error
	if l.back != nil {
		backErr = l.back.Close()
	}
	if !ordinaryCloseConfirmed(frontErr) || !ordinaryCloseConfirmed(backErr) {
		// Keep this exact stream and its admission slot outstanding. A
		// durable fence is not proof that either logical endpoint closed.
		// Do not return that capacity to admit more unconfirmed handles.
		return
	}
	l.manager.streams.releaseAfter(l.member, func() { <-l.manager.admissions })
}

func ordinaryCloseConfirmed(err error) bool {
	return err == nil || err == net.ErrClosed
}

func (m *ordinaryManager) beginRetire(ctx context.Context, scope ordinaryScope, service ordinaryService, version uint64, request [32]byte) (ordinaryReceipt, <-chan struct{}, error) {
	return m.beginReviewedRetire(ctx, scope, service, version, request, nil)
}

func (m *ordinaryManager) beginReviewedRetire(ctx context.Context, scope ordinaryScope, service ordinaryService, version uint64, request [32]byte, review *ordinaryGenerationReview) (ordinaryReceipt, <-chan struct{}, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, ok := m.index[service]
	generationCurrent := func() bool {
		if m.authority == nil {
			return review == nil
		}
		return review.current(m.authority, service, version, request)
	}
	if !ok || !m.liveCurrent(ctx, scope) || !generationCurrent() || request == ([32]byte{}) ||
		version != m.current.Version || m.current.Retired[i] != "" {
		return ordinaryReceipt{}, nil, ErrRetirementStale
	}
	requestHex := hex.EncodeToString(request[:])
	for _, prior := range m.current.Retired {
		if prior == requestHex {
			return ordinaryReceipt{}, nil, ErrRetirementStale
		}
	}
	next := m.current
	next.Retired = append([]string(nil), next.Retired...)
	next.Retired[i] = requestHex
	next.Version++
	raw, err := json.Marshal(next)
	if err != nil || len(raw) > retirementLimit {
		m.uncertain = true
		return ordinaryReceipt{}, nil, ErrRetirementUnconfirmed
	}
	dir, err := m.root.Open(".")
	if err != nil {
		return ordinaryReceipt{}, nil, err
	}
	defer dir.Close()
	pending, err := checkedRetirementFile(m.root, ordinaryPending, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		m.uncertain = true
		return ordinaryReceipt{}, nil, errors.Join(ErrRetirementUnconfirmed, err)
	}
	if err = writeRetirementBytes(pending, raw); err == nil {
		err = m.syncIntent(dir)
	}
	current := func() bool { return m.liveCurrent(ctx, scope) && generationCurrent() }
	if err == nil && !current() {
		err = ErrRetirementUnconfirmed
	}
	if err != nil {
		m.uncertain = true
		return ordinaryReceipt{}, nil, errors.Join(ErrRetirementUnconfirmed, err)
	}
	// Do not change runtime admission until a restart can prove there
	// was an attempted decision. The sentinel is never auto-repaired.
	done, err := m.streams.beginWithdraw(m.keys[i])
	if err == nil {
		_, err = publishRetirementBytes(m.root, ordinaryFile, ".frp-ordinary-stcp-retirement-", raw, current)
	}
	if err == nil && !current() {
		err = ErrRetirementUnconfirmed
	}
	if err == nil {
		err = m.root.Remove(ordinaryPending)
	}
	if err == nil {
		err = dir.Sync()
	}
	if err != nil {
		m.uncertain = true
		return ordinaryReceipt{}, nil, errors.Join(ErrRetirementUnconfirmed, err)
	}
	m.current = next
	return ordinaryReceipt{request: request, version: next.Version, durable: true, scope: scope, issuer: m, drain: done, review: review}, done, nil
}

func (m *ordinaryManager) retire(ctx context.Context, scope ordinaryScope, service ordinaryService, version uint64, request [32]byte) (ordinaryReceipt, error) {
	receipt, done, err := m.beginRetire(ctx, scope, service, version, request)
	if err != nil {
		return receipt, err
	}
	return m.completeRetire(ctx, scope, receipt, done)
}

func (m *ordinaryManager) completeRetire(ctx context.Context, scope ordinaryScope, receipt ordinaryReceipt, done <-chan struct{}) (ordinaryReceipt, error) {
	if receipt.issuer != m || receipt.scope != scope || !receipt.durable || done == nil || receipt.drain != done {
		return ordinaryReceipt{}, ErrRetirementStale
	}
	receipt.drained = false
	receipt.siblingObserved = false
	wait, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.boot, cancel)
	defer stop()
	defer cancel()
	drained, err := waitStreamDrain(wait, done)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.liveCurrent(ctx, scope) {
		return receipt, errors.Join(ErrRetirementUnconfirmed, err)
	}
	receipt.drained = drained
	if receipt.review != nil {
		receipt.siblingObserved = receipt.review.siblingCurrent(m.authority)
		if !receipt.siblingObserved {
			return receipt, errors.Join(ErrRetirementUnconfirmed, err)
		}
	}
	return receipt, err
}

func (m *ordinaryManager) historical(owner [32]byte, service ordinaryService, request [32]byte) (ordinaryHistory, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, ok := m.index[service]
	if !ok || m.lock == nil || m.closing || m.uncertain || owner != m.scope.owner ||
		m.scope.uid != os.Geteuid() || request == ([32]byte{}) ||
		m.current.Retired[i] != hex.EncodeToString(request[:]) {
		return ordinaryHistory{}, false
	}
	return ordinaryHistory{service: service, request: request, ledgerVersion: m.current.Version}, true
}

func (m *ordinaryManager) close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		return nil
	}
	m.closing = true
	done := make([]<-chan struct{}, 0, len(m.keys))
	for _, key := range m.keys {
		ch, err := m.streams.beginWithdraw(key)
		if err != nil {
			return err
		}
		done = append(done, ch)
	}
	for _, ch := range done {
		if _, err := waitStreamDrain(ctx, ch); err != nil {
			return err
		}
	}
	if m.uncertain {
		return ErrRetirementUnconfirmed
	}
	err := m.lock.Close()
	m.lock = nil
	return err
}
