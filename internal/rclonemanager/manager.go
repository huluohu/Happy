package rclonemanager

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type job struct {
	receipt Receipt
	done    chan struct{}
	cancel  context.CancelFunc
}
type Manager struct {
	mu                 sync.Mutex
	root, sha, version string
	binary             string
	options            Options
	lock               *os.File
	plans              map[string]Plan
	jobs               map[string]*job
	keys               map[string]string
	closed, blocked    bool
	active             bool
	workers            sync.WaitGroup
	closeDone          chan struct{}
	closeErr           error
	life               context.Context
	stop               context.CancelFunc
}

func id() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func Open(ctx context.Context, o Options) (*Manager, error) {
	if o.Authority == nil || o.Authority.Context() == nil || o.Journal == nil || strings.TrimSpace(o.BinaryProvenance) == "" || len(o.BinaryProvenance) > 512 || strings.ContainsAny(o.BinaryProvenance, "\r\n\x00") || len(o.BinarySHA256) != 64 || !filepath.IsAbs(o.Root) || filepath.Clean(o.Root) != o.Root || strings.ContainsAny(o.Root, "\r\n\x00:[\\") {
		return nil, ErrInvalid
	}
	if o.BinaryPath == "" {
		o.BinaryPath = Binary
	}
	if !filepath.IsAbs(o.BinaryPath) || filepath.Clean(o.BinaryPath) != o.BinaryPath {
		return nil, ErrInvalid
	}
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	if o.Timeout < time.Second || o.Timeout > 5*time.Minute {
		return nil, ErrInvalid
	}
	// Check every existing path component, so even an application custody root
	// cannot accidentally traverse a host symlink.
	for p := o.Root; ; p = filepath.Dir(p) {
		if f, e := os.Lstat(p); e == nil {
			if !f.IsDir() || f.Mode()&os.ModeSymlink != 0 {
				return nil, ErrUnavailable
			}
		} else if !os.IsNotExist(e) {
			return nil, ErrUnavailable
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	if e := os.Mkdir(o.Root, 0700); e != nil && !os.IsExist(e) {
		return nil, ErrUnavailable
	}
	st, e := os.Stat(o.Root)
	if e != nil || st.Mode().Perm() != 0700 || !ownedByProcess(st) {
		return nil, ErrUnavailable
	}
	lock, e := lockRoot(o.Root)
	if e != nil {
		return nil, e
	}
	life, stop := context.WithCancel(context.Background())
	m := &Manager{life: life, stop: stop, root: o.Root, sha: o.BinarySHA256, binary: o.BinaryPath, options: o, lock: lock, plans: map[string]Plan{}, jobs: map[string]*job{}, keys: map[string]string{}}
	good := false
	defer func() {
		if !good {
			stop()
			unlockRoot(lock)
		}
	}()
	for _, d := range []string{"resources", "commands"} {
		p := filepath.Join(o.Root, d)
		if e = os.Mkdir(p, 0700); e != nil && !os.IsExist(e) {
			return nil, ErrUnavailable
		}
		f, e := os.Lstat(p)
		if e != nil || !f.IsDir() || f.Mode().Perm() != 0700 || !ownedByProcess(f) {
			return nil, ErrUnavailable
		}
	}
	if e = m.checkBinary(); e != nil {
		return nil, e
	}
	// Fixed explicit private empty config even for component discovery.
	c, e := m.run(ctx, nil, []string{"version"}, nil, nil)
	if e != nil {
		return nil, ErrUnavailable
	}
	m.version = strings.SplitN(string(c), "\n", 2)[0]
	if !strings.HasPrefix(m.version, "rclone v") {
		return nil, ErrUnavailable
	}
	if e = m.load(); e != nil {
		return nil, e
	}
	good = true
	return m, nil
}
func (m *Manager) checkBinary() error {
	st, e := os.Lstat(m.binary)
	if e != nil || !st.Mode().IsRegular() || !trustedBinaryOwner(st) {
		return ErrUnavailable
	}
	f, e := os.Open(m.binary)
	if e != nil {
		return ErrUnavailable
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0022 != 0 {
		return ErrUnavailable
	}
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil || hex.EncodeToString(h.Sum(nil)) != m.sha {
		return ErrUnavailable
	}
	return nil
}
func (m *Manager) Discover() Capabilities {
	return Capabilities{Version: m.version, SHA256: m.sha, Backends: []string{"local", "crypt-local"}, MountBlockedReason: "FUSE/host mount authority unavailable; no mount operation exposed", RemoteBlockedReason: "provider-specific resource/credential/TLS custody and real-account qualification unavailable"}
}
func (m *Manager) ready() error {
	if m.closed || m.life != nil && m.life.Err() != nil {
		return ErrClosed
	}
	if m.blocked {
		return ErrUnknown
	}
	return nil
}
func (m *Manager) path(r ResourceRef) (string, error) {
	if !validID(r.ID) || len(r.CryptCredential) > 128 || strings.ContainsAny(r.CryptCredential, "\r\n\x00") {
		return "", ErrInvalid
	}
	p := filepath.Join(m.root, "resources", r.ID)
	f, e := os.Lstat(p)
	if e != nil || !f.IsDir() || f.Mode().Perm() != 0700 || !ownedByProcess(f) {
		return "", ErrInvalid
	}
	return p, nil
}
func (m *Manager) CreateResource() (ResourceRef, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.ready(); e != nil {
		return ResourceRef{}, e
	}
	dirs, e := os.ReadDir(filepath.Join(m.root, "resources"))
	if e != nil || len(dirs) >= 32 {
		return ResourceRef{}, ErrUnavailable
	}
	r := ResourceRef{ID: id()}
	e = os.Mkdir(filepath.Join(m.root, "resources", r.ID), 0700)
	return r, e
}
func safeName(n string) bool {
	return n != "" && len(n) <= 200 && n != "." && n != ".." && !strings.HasPrefix(n, "-") && !strings.ContainsAny(n, "/\\:\x00\r\n")
}

// Import accepts one bounded leaf, not a host path. It is a custody adapter
// primitive, not an externally exposed upload endpoint. No import while busy.
func (m *Manager) Import(r ResourceRef, name string, in io.Reader) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.ready(); e != nil {
		return e
	}
	if m.active || r.CryptCredential != "" || !safeName(name) {
		return ErrInvalid
	}
	p, e := m.path(r)
	if e != nil {
		return e
	}
	b, e := io.ReadAll(io.LimitReader(in, MaxFileBytes+1))
	if e != nil || int64(len(b)) > MaxFileBytes {
		return ErrInvalid
	}
	if _, e = m.revision(r); e != nil {
		return e
	}
	var size int64
	var entries int
	filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			st, er := d.Info()
			if er == nil && path != filepath.Join(p, name) {
				size += st.Size()
				entries++
			}
		}
		return err
	})
	if size+int64(len(b)) > MaxResourceBytes || entries >= MaxItems {
		return ErrInvalid
	}
	tmp, e := os.CreateTemp(p, ".import-")
	if e != nil {
		return ErrUnavailable
	}
	n := tmp.Name()
	defer os.Remove(n)
	if _, e = tmp.Write(b); e == nil {
		e = tmp.Sync()
	}
	ce := tmp.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return ErrUnavailable
	}
	if e = os.Rename(n, filepath.Join(p, name)); e != nil {
		return ErrUnavailable
	}
	if _, e = m.revision(r); e != nil {
		return e
	}
	return nil
}

// Tree revisions hash a versioned canonical JSON manifest, never concatenated
// raw file contents. Every entry has explicit path/type/size/content hash fields
// and WalkDir's deterministic lexical ordering. Payload bytes cannot impersonate
// another manifest entry or directory header.
func (m *Manager) revision(r ResourceRef) (string, error) {
	p, e := m.path(r)
	if e != nil {
		return "", e
	}
	type entry struct {
		Path   string `json:"path"`
		Type   string `json:"type"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	}
	manifest := struct {
		Version int     `json:"version"`
		Entries []entry `json:"entries"`
	}{Version: revisionSchema, Entries: []entry{}}
	var total int64
	e = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return ErrUnavailable
		}
		if path == p {
			return nil
		}
		if len(manifest.Entries) >= MaxItems || d.Type()&os.ModeSymlink != 0 {
			return ErrInvalid
		}
		st, e := d.Info()
		if e != nil {
			return ErrUnavailable
		}
		rel, e := filepath.Rel(p, path)
		if e != nil {
			return ErrInvalid
		}
		for _, seg := range strings.Split(rel, string(filepath.Separator)) {
			if !safeName(seg) {
				return ErrInvalid
			}
		}
		v := entry{Path: filepath.ToSlash(rel), Type: "directory"}
		if !d.IsDir() {
			if !st.Mode().IsRegular() || st.Size() > MaxStoredFileBytes {
				return ErrInvalid
			}
			total += st.Size()
			if total > MaxStoredResourceBytes {
				return ErrInvalid
			}
			v.Type = "file"
			v.Size = st.Size()
			f, e := os.Open(path)
			if e != nil {
				return ErrUnavailable
			}
			h := sha256.New()
			n, e := io.Copy(h, io.LimitReader(f, MaxStoredFileBytes+1))
			ce := f.Close()
			if e != nil || ce != nil || n != v.Size {
				return ErrUnavailable
			}
			v.SHA256 = hex.EncodeToString(h.Sum(nil))
		}
		manifest.Entries = append(manifest.Entries, v)
		return nil
	})
	if e != nil {
		return "", e
	}
	raw, e := json.Marshal(manifest)
	if e != nil {
		return "", ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func cloneRequest(r Request) Request {
	r.Filter.Include = append([]string(nil), r.Filter.Include...)
	r.Filter.Exclude = append([]string(nil), r.Filter.Exclude...)
	return r
}
func validFilter(f Filter) bool {
	if len(f.Include)+len(f.Exclude) > 16 {
		return false
	}
	for _, s := range append(append([]string{}, f.Include...), f.Exclude...) {
		if len(s) == 0 || len(s) > 100 || strings.ContainsAny(s, "\r\n\x00\\:") || strings.HasPrefix(s, "-") || strings.Contains(s, "..") {
			return false
		}
	}
	return true
}
func (m *Manager) validate(r Request) error {
	if r.Operation != Copy && r.Operation != Sync && r.Operation != Check && r.Operation != List {
		return ErrInvalid
	}
	if !validFilter(r.Filter) || r.BytesPerSecond < 0 || r.BytesPerSecond > 1<<30 {
		return ErrInvalid
	}
	if r.Operation == Sync && !r.AllowDelete || r.Operation != Sync && r.AllowDelete {
		return ErrInvalid
	}
	if _, e := m.path(r.Source); e != nil {
		return e
	}
	if r.Operation == List {
		if r.Destination != (ResourceRef{}) {
			return ErrInvalid
		}
	} else {
		if r.Source.ID == r.Destination.ID {
			return ErrInvalid
		}
		if _, e := m.path(r.Destination); e != nil {
			return e
		}
	}

	if r.Operation == Copy || r.Operation == Sync {
		sourceBytes, sourceCount, e := m.resourceSize(r.Source)
		if e != nil {
			return e
		}
		destinationBytes, _, e := m.resourceSize(r.Destination)
		if e != nil {
			return e
		}
		reserve := int64(0)
		if r.Destination.CryptCredential != "" {
			reserve = int64(sourceCount) * (64 << 10)
		}
		if sourceBytes+destinationBytes+reserve > MaxStoredResourceBytes {
			return ErrInvalid
		}
	}
	return nil
}
func (m *Manager) resourceSize(r ResourceRef) (int64, int, error) {
	p, e := m.path(r)
	if e != nil {
		return 0, 0, e
	}
	var bytes int64
	var count int
	e = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == p {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return ErrInvalid
		}
		if !d.IsDir() {
			s, e := d.Info()
			if e != nil || !s.Mode().IsRegular() {
				return ErrInvalid
			}
			bytes += s.Size()
			count++
			if count > MaxItems || bytes > MaxStoredResourceBytes {
				return ErrInvalid
			}
		}
		return nil
	})
	return bytes, count, e
}
func (m *Manager) Preview(ctx context.Context, r Request, binding string) (Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, m.options.Timeout)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.ready(); e != nil {
		return Plan{}, e
	}
	for id, p := range m.plans {
		if time.Now().After(p.ExpiresAt) {
			delete(m.plans, id)
		}
	}
	if m.active || len(m.plans) >= 128 {
		return Plan{}, ErrConflict
	}
	if e := m.validate(r); e != nil {
		return Plan{}, e
	}
	if e := m.options.Authority.Check(ctx, "", binding); e != nil {
		return Plan{}, ErrAuthority
	}
	p := Plan{RevisionSchema: revisionSchema, ID: id(), Request: cloneRequest(r), ExpiresAt: time.Now().UTC().Add(2 * time.Minute), DryRun: true}
	var e error
	p.SourceRevision, e = m.revision(r.Source)
	if e != nil {
		return Plan{}, e
	}
	if r.Operation != List {
		p.DestinationRevision, e = m.revision(r.Destination)
		if e != nil {
			return Plan{}, e
		}
	}
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	p.Digest = hex.EncodeToString(h[:])
	args, env, e := m.arguments(ctx, r, true)
	if e != nil {
		return Plan{}, e
	}
	if _, e = m.run(ctx, env, args, nil, nil); e != nil {
		// A comparison mismatch (exit 1) is a valid read-only observation,
		// not permission to mutate. Keep it inspectable as a failed Check job.
		if r.Operation != Check || exitCode(e) != 1 {
			return Plan{}, e
		}
	}
	if e = m.options.Authority.Check(ctx, "", binding); e != nil {
		return Plan{}, ErrAuthority
	}
	m.plans[p.ID] = p
	return clonePlan(p), nil
}
func clonePlan(p Plan) Plan { p.Request = cloneRequest(p.Request); return p }
func (m *Manager) Execute(ctx context.Context, planID string, a Approval, key string) (Handle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.ready(); e != nil {
		return Handle{}, e
	}
	if len(key) == 0 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00") {
		return Handle{}, ErrInvalid
	}
	if jobID, ok := m.keys[key]; ok {
		j := m.jobs[jobID]
		if j.receipt.Plan.ID != planID || j.receipt.Plan.Digest != a.Digest {
			return Handle{}, ErrConflict
		}
		if e := m.options.Authority.Check(ctx, a.Digest, a.Binding); e != nil {
			return Handle{}, ErrAuthority
		}
		return Handle{jobID}, nil
	}
	p, ok := m.plans[planID]
	if !ok || p.RevisionSchema != revisionSchema || a.Digest != p.Digest || time.Now().After(p.ExpiresAt) || m.active || len(m.jobs) >= MaxJobs {
		return Handle{}, ErrConflict
	}
	for _, j := range m.jobs {
		if j.receipt.Plan.ID == planID {
			return Handle{}, ErrConflict
		}
	}
	if e := m.options.Authority.Check(ctx, p.Digest, a.Binding); e != nil {
		return Handle{}, ErrAuthority
	}
	src, e := m.revision(p.Request.Source)
	if e != nil || src != p.SourceRevision {
		return Handle{}, ErrConflict
	}
	if p.Request.Operation != List {
		dst, e := m.revision(p.Request.Destination)
		if e != nil || dst != p.DestinationRevision {
			return Handle{}, ErrConflict
		}
	}
	if e = m.checkBinary(); e != nil {
		return Handle{}, e
	}
	c, cancel := context.WithTimeout(ctx, m.options.Timeout)
	j := &job{receipt: Receipt{JobID: id(), Key: key, Plan: clonePlan(p), Status: "pending", ExitCode: -1, RecordedAt: time.Now().UTC()}, done: make(chan struct{}), cancel: cancel}
	j.receipt.Progress = Progress{JobID: j.receipt.JobID, Status: "pending"}
	m.jobs[j.receipt.JobID] = j
	m.keys[key] = j.receipt.JobID
	// Atomic durable claim BEFORE a process may start. Any write ambiguity fences
	// further dispatch. Unknown and failed commands are never automatically retried.
	if e = m.options.Journal.Claim(ctx, cloneReceipt(j.receipt)); e == nil {
		e = m.save()
	}
	if e != nil {
		m.blocked = true
		cancel()
		j.receipt.Status = "unknown"
		j.receipt.Progress.Status = "unknown"
		close(j.done)
		return Handle{}, ErrUnknown
	}
	delete(m.plans, p.ID)
	m.active = true
	m.workers.Add(1)
	go m.perform(c, j, a.Binding)
	return Handle{j.receipt.JobID}, nil
}
func (m *Manager) perform(ctx context.Context, j *job, binding string) {
	defer m.workers.Done()
	defer j.cancel()
	stopAuthority := context.AfterFunc(m.options.Authority.Context(), j.cancel)
	defer stopAuthority()
	m.mu.Lock()
	j.receipt.Status = "running"
	j.receipt.Progress.Status = "running"
	p := clonePlan(j.receipt.Plan)
	m.mu.Unlock()
	runctx, stop := context.WithCancel(ctx)
	defer stop()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-runctx.Done():
				return
			case <-tick.C:
				if m.options.Authority.Check(runctx, p.Digest, binding) != nil {
					stop()
					return
				}
			}
		}
	}()
	args, env, e := m.arguments(runctx, p.Request, false)
	var output []byte
	exit := -1
	if e == nil && m.options.Authority.Check(runctx, p.Digest, binding) == nil {
		output, e = m.run(runctx, env, args, nil, func(v Progress) {
			m.mu.Lock()
			v.JobID = j.receipt.JobID
			v.Status = "running"
			j.receipt.Progress = v
			m.mu.Unlock()
		})
		exit = exitCode(e)
	} else if e == nil {
		e = ErrAuthority
	}

	// Independent read-back verifies the exact filtered logical contents after a
	// mutating component exit0. This never retries or rolls back a write.
	if e == nil && (p.Request.Operation == Copy || p.Request.Operation == Sync) {
		if _, boundErr := m.revision(p.Request.Destination); boundErr != nil {
			e = boundErr
		} else {
			verify := cloneRequest(p.Request)
			verify.Operation = Check
			verify.AllowDelete = false
			verify.BytesPerSecond = 0
			var verifyArgs, verifyEnv []string
			verifyArgs, verifyEnv, e = m.arguments(runctx, verify, false)
			if e == nil {
				if p.Request.Operation == Copy {
					verifyArgs = append(verifyArgs, "--one-way")
				}
				_, e = m.run(runctx, verifyEnv, verifyArgs, nil, nil)
			}
		}
	}
	stop()
	<-watchDone
	var items []Item
	if e == nil && p.Request.Operation == List {
		var raw []struct {
			Path  string
			Size  int64
			IsDir bool
		}
		if json.Unmarshal(output, &raw) != nil || len(raw) > MaxItems {
			e = ErrUnavailable
		} else {
			for _, v := range raw {
				if len(v.Path) > 1000 {
					e = ErrUnavailable
					break
				}
				items = append(items, Item{v.Path, v.Size, v.IsDir})
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	j.receipt.ResultVerified = e == nil
	j.receipt.ExitCode = exit
	j.receipt.Status = "succeeded"
	if e != nil {
		j.receipt.Status = "failed"
		if p.Request.Operation == Copy || p.Request.Operation == Sync {
			j.receipt.Status = "unknown"
		}
	}
	j.receipt.Items = items
	j.receipt.RecordedAt = time.Now().UTC()
	j.receipt.Progress.Status = j.receipt.Status
	m.active = false
	// Persist private terminal evidence BEFORE publishing the core terminal.
	// If that write is ambiguous, the core must receive unknown immediately,
	// never a temporary success which only a later restart would downgrade.
	privateErr := m.save()
	if privateErr != nil {
		m.blocked = true
		j.receipt.Status = "unknown"
		j.receipt.Progress.Status = "unknown"
	}
	journalCtx, journalCancel := context.WithTimeout(context.Background(), 5*time.Second)
	journalErr := m.options.Journal.Complete(journalCtx, cloneReceipt(j.receipt))
	journalCancel()
	if journalErr != nil {
		m.blocked = true
		j.receipt.Status = "unknown"
		j.receipt.Progress.Status = "unknown"
		_ = m.save()
	}
	close(j.done)
}
func (m *Manager) Progress(jobID string) (Progress, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.jobs[jobID]
	if j == nil {
		return Progress{}, ErrInvalid
	}
	return j.receipt.Progress, nil
}
func (m *Manager) Cancel(jobID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.jobs[jobID]
	if j == nil {
		return ErrInvalid
	}
	j.cancel()
	return nil
}
func (m *Manager) Wait(ctx context.Context, jobID string) (Receipt, error) {
	m.mu.Lock()
	j := m.jobs[jobID]
	m.mu.Unlock()
	if j == nil {
		return Receipt{}, ErrInvalid
	}
	select {
	case <-ctx.Done():
		return Receipt{}, ctx.Err()
	case <-j.done:
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := j.receipt
	r.Plan = clonePlan(r.Plan)
	r.Items = append([]Item(nil), r.Items...)
	return r, nil
}
func (m *Manager) Reconcile(ctx context.Context, jobID, binding string) (Reconciliation, error) {
	ctx, cancel := context.WithTimeout(ctx, m.options.Timeout)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.ready(); e != nil {
		return Reconciliation{}, e
	}
	j := m.jobs[jobID]
	if j == nil || j.receipt.Status == "running" || j.receipt.Status == "pending" {
		return Reconciliation{}, ErrConflict
	}
	p := j.receipt.Plan
	if p.Request.Operation == List {
		return Reconciliation{}, ErrInvalid
	}
	if m.active {
		return Reconciliation{}, ErrConflict
	}
	if e := m.options.Authority.Check(ctx, p.Digest, binding); e != nil {
		return Reconciliation{}, ErrAuthority
	}
	r := cloneRequest(p.Request)
	r.Operation = Check
	r.AllowDelete = false
	args, env, e := m.arguments(ctx, r, false)
	if e != nil {
		return Reconciliation{}, e
	}
	if p.Request.Operation == Copy {
		args = append(args, "--one-way")
	}
	_, e = m.run(ctx, env, args, nil, nil)
	// Discard an interrupted observation instead of treating it as evidence.
	// The exact binding and digest must still be authorized when we publish.
	if ctx.Err() != nil || (m.life != nil && m.life.Err() != nil) ||
		m.options.Authority.Context().Err() != nil ||
		m.options.Authority.Check(ctx, p.Digest, binding) != nil {
		return Reconciliation{}, ErrAuthority
	}
	status := "not_verified"
	if e == nil {
		status = "matches"
	}
	return Reconciliation{JobID: jobID, OriginalStatus: j.receipt.Status, Matches: e == nil, ObservationStatus: status, ExitCode: exitCode(e), ObservationOnly: true}, nil
}
func (m *Manager) Close() error {
	// Lifecycle cancellation precedes the mutex so an in-flight Preview can join.
	if m.stop != nil {
		m.stop()
	}
	m.mu.Lock()
	if m.closed {
		done := m.closeDone
		m.mu.Unlock()
		if done != nil {
			<-done
		}
		m.mu.Lock()
		err := m.closeErr
		m.mu.Unlock()
		return err
	}
	m.closed = true
	m.closeDone = make(chan struct{})
	done := m.closeDone
	for _, j := range m.jobs {
		j.cancel()
	}
	m.mu.Unlock()
	m.workers.Wait()
	err := unlockRoot(m.lock)
	m.mu.Lock()
	m.closeErr = err
	close(done)
	m.mu.Unlock()
	return err
}

func (m *Manager) save() error {
	v := make([]Receipt, 0, len(m.jobs))
	for _, j := range m.jobs {
		v = append(v, j.receipt)
	}
	sort.Slice(v, func(i, j int) bool { return v[i].JobID < v[j].JobID })
	b, e := json.Marshal(v)
	if e != nil || len(b) > 2<<20 {
		return ErrUnavailable
	}
	tmp, e := os.CreateTemp(m.root, ".journal-")
	if e != nil {
		return e
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, e = tmp.Write(b); e == nil {
		e = tmp.Sync()
	}
	ce := tmp.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(name, filepath.Join(m.root, "receipts.json")); e != nil {
		return e
	}
	d, e := os.Open(m.root)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (m *Manager) load() error {
	p := filepath.Join(m.root, "receipts.json")
	s, e := os.Lstat(p)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm() != 0600 || s.Size() > 2<<20 {
		return ErrUnavailable
	}
	b, e := os.ReadFile(p)
	if e != nil {
		return ErrUnavailable
	}
	var rs []Receipt
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&rs) != nil || len(rs) > MaxJobs {
		return ErrUnavailable
	}
	for _, r := range rs {
		if !validID(r.JobID) || m.jobs[r.JobID] != nil || m.keys[r.Key] != "" {
			return ErrUnavailable
		}
		if r.Status == "pending" || r.Status == "running" {
			r.Status = "unknown"
			r.Progress.Status = "unknown"
		}
		j := &job{receipt: r, done: make(chan struct{}), cancel: func() {}}
		close(j.done)
		m.jobs[r.JobID] = j
		m.keys[r.Key] = r.JobID
	}
	return nil
}

func cloneReceipt(r Receipt) Receipt {
	r.Plan = clonePlan(r.Plan)
	r.Items = append([]Item(nil), r.Items...)
	return r
}

// CancelPreview withdraws the immutable candidate only; it cannot roll back a job.
func (m *Manager) CancelPreview(ctx context.Context, planID, binding string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.ready(); e != nil {
		return e
	}
	p, ok := m.plans[planID]
	if !ok {
		return ErrConflict
	}
	if e := m.options.Authority.Check(ctx, p.Digest, binding); e != nil {
		return ErrAuthority
	}
	delete(m.plans, planID)
	return nil
}
