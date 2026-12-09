package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const accessLogMaxBytes = 2 << 20

type AccessLogPolicy struct {
	Enabled        bool `json:"enabled"`
	RetentionHours int  `json:"retentionHours"`
	MaxEntries     int  `json:"maxEntries"`
}
type AccessLogEntry struct {
	ID         string    `json:"id"`
	Service    string    `json:"service"`
	Method     string    `json:"method"`
	Status     int       `json:"status"`
	At         time.Time `json:"at"`
	DurationMS int64     `json:"durationMs"`
}
type accessLogRow struct {
	AccessLogEntry
	Sequence uint64 `json:"sequence"`
}
type AccessLogReceipt struct {
	ID      string `json:"id"`
	PlanID  string `json:"planId"`
	Status  string `json:"status"`
	Version uint64 `json:"version"`
}
type accessLogRecordedReceipt struct {
	AccessLogReceipt
	Binding string          `json:"binding"`
	KeyHash string          `json:"keyHash"`
	At      time.Time       `json:"at"`
	Policy  AccessLogPolicy `json:"policy"`
}
type accessLogDisk struct {
	Schema   int                        `json:"schema"`
	Version  uint64                     `json:"version"`
	Policy   AccessLogPolicy            `json:"policy"`
	Next     uint64                     `json:"next"`
	Pruned   uint64                     `json:"pruned"`
	Events   []accessLogRow             `json:"events"`
	Receipts []accessLogRecordedReceipt `json:"receipts"`
}
type accessLogQueued struct {
	row     accessLogRow
	version uint64
}
type accessLogStore struct {
	diskHash   [32]byte
	diskExists bool

	mu             sync.Mutex
	path           string
	root           *os.Root
	data           accessLogDisk
	blocked        bool
	now            func() time.Time
	queue          chan accessLogQueued
	wake           chan struct{}
	done           chan struct{}
	stop           sync.Once
	closed         atomic.Bool
	captureVersion atomic.Uint64
	dropped        atomic.Uint64
	// Atomic snapshot writer is replaceable only inside package tests to exercise
	// the durable-rename uncertainty boundary; it never accepts external input.
	write func([]byte) error
}

func validAccessPolicy(p AccessLogPolicy) bool {
	return p.RetentionHours >= 1 && p.RetentionHours <= 168 && p.MaxEntries >= 16 && p.MaxEntries <= 4096
}
func accessMethod(s string) string {
	switch s {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return s
	}
	return "OTHER"
}
func openAccessLog(path string) (*accessLogStore, error) {
	s := &accessLogStore{path: path, now: time.Now, queue: make(chan accessLogQueued, 128), wake: make(chan struct{}), done: make(chan struct{}), data: accessLogDisk{Schema: 1, Policy: AccessLogPolicy{RetentionHours: 24, MaxEntries: 1024}, Events: []accessLogRow{}, Receipts: []accessLogRecordedReceipt{}}}
	// A blocked access log never prevents management diagnostics from opening.
	// It also never resets an existing file, enables capture or mutates evidence.
	if e := localCheckAncestry(filepath.Dir(path), true); e != nil {
		s.blocked = true
	}
	if !s.blocked {
		var e error
		s.root, e = os.OpenRoot(filepath.Dir(path))
		if e != nil {
			s.blocked = true
		}
	}
	if !s.blocked {
		raw, e := localRead(s.root, filepath.Base(path), accessLogMaxBytes)
		if e != nil {
			s.blocked = true
		} else if raw != nil {
			d := json.NewDecoder(bytes.NewReader(raw))
			d.DisallowUnknownFields()
			var candidate accessLogDisk
			var extra any
			if d.Decode(&candidate) != nil || d.Decode(&extra) != io.EOF || !validAccessDisk(candidate) {
				s.blocked = true
			} else {
				s.data = candidate
				s.diskHash = sha256.Sum256(raw)
				s.diskExists = true
			}
		}
	}
	s.write = s.writeAtomic
	if s.data.Policy.Enabled && !s.blocked {
		s.captureVersion.Store(s.data.Version)
	}
	go s.run()
	return s, nil
}
func validAccessDisk(d accessLogDisk) bool {
	if d.Schema != 1 || !validAccessPolicy(d.Policy) || len(d.Events) > d.Policy.MaxEntries || len(d.Receipts) > 64 || d.Next > 1<<60 || d.Version > 1<<60 || d.Policy.Enabled && d.Version == 0 {
		return false
	}
	var previous uint64
	for _, r := range d.Events {
		if !namePattern.MatchString(r.Service) || len(r.ID) != 48 || accessMethod(r.Method) != r.Method || r.Status < 100 || r.Status > 599 || r.DurationMS < 0 || r.DurationMS > 86400000 || r.At.IsZero() || r.Sequence <= previous || r.Sequence > d.Next {
			return false
		}
		previous = r.Sequence
	}
	for _, r := range d.Receipts {
		if r.Status != "succeeded" || r.Version > d.Version || !validAccessPolicy(r.Policy) || len(r.Binding) > 64 || len(r.KeyHash) > 64 {
			return false
		}
	}
	return true
}
func (s *accessLogStore) writeAtomic(raw []byte) error {
	if s.root == nil || len(raw) > accessLogMaxBytes {
		return fail("access_log_blocked")
	}
	directory, err := s.root.Open(".")
	if err != nil {
		return err
	}
	info, statErr := directory.Stat()
	uid, owned := uint64(0), false
	if statErr == nil {
		uid, owned = localOwner(info)
	}
	safe := statErr == nil && info.IsDir() && owned && uid == uint64(os.Geteuid()) && info.Mode().Perm()&0022 == 0 && localDescriptorACL(directory)
	directory.Close()
	if !safe {
		return fail("access_log_blocked")
	}
	// Recheck the named destination; never follow a replaced link or overwrite
	// a foreign file with weak custody. os.Root confines every operation.
	previous, e := localRead(s.root, filepath.Base(s.path), accessLogMaxBytes)
	if e != nil {
		return e
	}
	if (previous != nil) != s.diskExists || s.diskExists && sha256.Sum256(previous) != s.diskHash {
		return fail("access_log_changed")
	}
	name := ".access-" + NewID() + ".tmp"
	f, e := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer s.root.Remove(name)
	defer f.Close()
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = f.Close()
	}
	if e != nil {
		return e
	}
	if e = s.root.Rename(name, filepath.Base(s.path)); e != nil {
		return e
	}
	dir, e := s.root.Open(".")
	if e != nil {
		return e
	}
	defer dir.Close()
	if e = dir.Sync(); e != nil {
		return e
	}
	s.diskHash = sha256.Sum256(raw)
	s.diskExists = true
	return nil
}
func (s *accessLogStore) persistLocked(next accessLogDisk) error {
	if s.blocked || s.closed.Load() {
		return fail("access_log_blocked")
	}
	b, e := json.Marshal(next)
	if e == nil {
		e = s.write(b)
	}
	if e != nil {
		s.blocked = true
		s.captureVersion.Store(0)
		return fail("access_log_unknown")
	}
	s.data = next
	return nil
}
func copyAccessDisk(d accessLogDisk) accessLogDisk {
	d.Events = append([]accessLogRow{}, d.Events...)
	d.Receipts = append([]accessLogRecordedReceipt{}, d.Receipts...)
	return d
}
func pruneAccess(d *accessLogDisk, now time.Time) {
	cutoff := now.Add(-time.Duration(d.Policy.RetentionHours) * time.Hour)
	keep := d.Events[:0]
	for _, r := range d.Events {
		if !r.At.Before(cutoff) {
			keep = append(keep, r)
		} else {
			d.Pruned++
		}
	}
	if len(keep) > d.Policy.MaxEntries {
		n := len(keep) - d.Policy.MaxEntries
		d.Pruned += uint64(n)
		keep = keep[n:]
	}
	d.Events = keep
}
func (s *accessLogStore) capture(service, method string, status int, duration time.Duration) {
	version := s.captureVersion.Load()
	if version == 0 || s.closed.Load() || !namePattern.MatchString(service) || status < 100 || status > 599 {
		return
	}
	ms := duration.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	if ms > 86400000 {
		ms = 86400000
	}
	row := accessLogRow{AccessLogEntry: AccessLogEntry{ID: NewID(), Service: service, Method: accessMethod(method), Status: status, At: time.Now().UTC(), DurationMS: ms}}
	select {
	case s.queue <- accessLogQueued{row, version}:
	default:
		s.dropped.Add(1)
	}
}
func (s *accessLogStore) flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blocked {
		return fail("access_log_blocked")
	}
	// Work from shared read-only slices until there is something to persist.
	// A full retained snapshot should not allocate or copy on every idle tick.
	next := s.data
	hasRows := false
	for i := 0; i < 128; i++ {
		select {
		case q := <-s.queue:
			if next.Policy.Enabled && q.version == next.Version {
				if !hasRows {
					next = copyAccessDisk(next)
					hasRows = true
				}
				next.Next++
				q.row.Sequence = next.Next
				next.Events = append(next.Events, q.row)
			}
		default:
			i = 128
		}
	}
	now := s.now()
	if !hasRows {
		cutoff := now.Add(-time.Duration(next.Policy.RetentionHours) * time.Hour)
		needsPrune := len(next.Events) > next.Policy.MaxEntries
		// Capture order is not necessarily wall-clock order after time changes.
		for _, row := range next.Events {
			if row.At.Before(cutoff) {
				needsPrune = true
				break
			}
		}
		if !needsPrune {
			return nil
		}
		next = copyAccessDisk(next)
	}
	pruneAccess(&next, now)
	return s.persistLocked(next)
}
func (s *accessLogStore) run() {
	defer close(s.done)
	timer := time.NewTicker(250 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			s.flush()
		case <-s.wake:
			s.flush()
			return
		}
	}
}
func (s *accessLogStore) close() {
	s.stop.Do(func() {
		close(s.wake)
		<-s.done
		s.closed.Store(true)
		s.captureVersion.Store(0)
		if s.root != nil {
			s.root.Close()
		}
	})
}
func (s *accessLogStore) applyPolicy(policy AccessLogPolicy, receipt AccessLogReceipt) error {
	return s.applyRecordedPolicy(policy, accessLogRecordedReceipt{AccessLogReceipt: receipt, At: s.now().UTC(), Policy: policy})
}
func (s *accessLogStore) applyRecordedPolicy(policy AccessLogPolicy, receipt accessLogRecordedReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validAccessPolicy(policy) || receipt.Version != s.data.Version+1 {
		return fail("invalid_access_log_policy")
	}
	next := copyAccessDisk(s.data)
	next.Policy = policy
	next.Version = receipt.Version
	if receipt.Status == "" {
		receipt.Status = "succeeded"
	}
	next.Receipts = append(next.Receipts, receipt)
	if len(next.Receipts) > 64 {
		next.Receipts = next.Receipts[len(next.Receipts)-64:]
	}
	pruneAccess(&next, s.now())
	if e := s.persistLocked(next); e != nil {
		return e
	}
	if policy.Enabled {
		s.captureVersion.Store(next.Version)
	} else {
		s.captureVersion.Store(0)
	}
	return nil
}
