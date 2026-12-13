package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// ErrAlipanPairScope marks a stopped owned job without looking for a replacement.
var ErrAlipanPairScope = errors.New("selected Aliyun folder is no longer in scope")

// ErrAlipanPairUploadUnknown is not permission to retry. Some remote
// mutation may already have landed, even when the transfer has no receipt.
var ErrAlipanPairUploadUnknown = errors.New("isolated Aliyun upload result requires reconciliation")

// AlipanPairSource is bound to the current owned QR lease and exact folder chain.
// Restart or disconnect drops the work; no provider credentials are persisted.
type AlipanPairSource struct {
	connection      *BrowserConnection
	lease           *browserLease
	owner, folder   string
	expires         time.Time
	chain           []Entry
	expectedAccount string
}

func (c *BrowserConnection) alipanPairTarget(l *browserLease, remote string) ([]Entry, string, error) {
	if remote == c.folder {
		return nil, c.folder, nil
	}
	if !isAlipanViewHandle(remote) || len(remote) != len(alipanFolderHandlePrefix)+32 {
		return nil, "", ErrScope
	}
	t, ok := l.alipanFolderView[remote]
	if !ok || !t.folderSelection || len(t.chain) == 0 || t.file.ID != "" {
		return nil, "", ErrScope
	}
	label := c.folder
	for _, f := range t.chain {
		label += " / " + f.Name
	}
	return slices.Clone(t.chain), label, nil
}

func (c *BrowserConnection) BindAlipanPairSchedule(ctx context.Context, owner, folder string) (*AlipanPairSource, error) {
	if !c.alipanWriteCurrent() {
		return nil, ErrScope
	}
	if folder == c.folder {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.prune(c.clock())
		l := c.lease
		if !l.owned(owner) || l.reader == nil || ctx.Err() != nil {
			return nil, ErrScope
		}
		return &AlipanPairSource{connection: c, lease: l, owner: owner, folder: folder, expires: l.expires}, nil
	}
	var source *AlipanPairSource
	err := c.alipanView(ctx, owner, folder, func(call context.Context, l *browserLease, r *alipanReadContract, _ alipanFolderTarget) error {
		c.mu.Lock()
		chain, label, err := c.alipanPairTarget(l, folder)
		expires := l.expires
		c.mu.Unlock()
		if err != nil || !r.ownedWrite {
			return ErrScope
		}
		if err := r.checkGrant(call); err != nil {
			return err
		}
		source = &AlipanPairSource{connection: c, lease: l, owner: owner, folder: label, expires: expires, chain: chain}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return source, nil
}
func (s *AlipanPairSource) Context() context.Context { return s.lease.ctx }
func (s *AlipanPairSource) Deadline() time.Time      { return s.expires }
func (s *AlipanPairSource) Name() string             { return s.folder }
func (s *AlipanPairSource) Active() bool {
	c := s.connection
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	return c.alipanWriteCurrent() && c.lease == s.lease && s.lease.ctx.Err() == nil
}

// PresetAccount binds a freshly chosen immutable directory chain to the
// account, drive and original journal. The displayed path is never authority.
func (s *AlipanPairSource) PresetAccount(ctx context.Context) (string, error) {
	c := s.connection
	if !s.Active() || ctx.Err() != nil || len(s.chain) == 0 {
		return "", ErrScope
	}
	var account, binding string
	err := c.run(ctx, s.owner, func(call context.Context, r BinaryReader) error {
		read, ok := r.(*alipanReadContract)
		if !ok || !read.ownedWrite || !s.Active() {
			return ErrScope
		}
		scoped := *read
		scoped.folderRoot, scoped.folderChain, scoped.folder = read.folder, s.chain, s.chain[len(s.chain)-1].ID
		id, e := scoped.grantIdentity(call)
		if e != nil {
			return e
		}
		if e = scoped.checkFolderChain(call); e != nil {
			return e
		}
		if !s.Active() {
			return ErrScope
		}
		account = id
		v := []string{"happy-alipan-owned-pair-preset-v1", c.alipanQR.client, scoped.drive, read.folder, c.alipanWrite.fingerprint, account}
		for _, node := range s.chain {
			v = append(v, node.ID)
		}
		b, e := json.Marshal(v)
		if e != nil {
			return ErrScope
		}
		defer clear(b)
		digest := sha256.Sum256(b)
		binding = hex.EncodeToString(digest[:])
		return nil
	})
	if err != nil {
		return "", err
	}
	s.expectedAccount = account // Admission only; no worker exists yet.
	return binding, nil
}

func (s *AlipanPairSource) RunPair(ctx context.Context, in BaiduPairWork) (BaiduPairView, error) {
	return s.connection.alipanPair(ctx, s.owner, s.folder, "", in, s, nil)
}
func (c *BrowserConnection) AlipanPair(ctx context.Context, owner, remote, nonce string, in BaiduPairWork) (BaiduPairView, error) {
	return c.alipanPair(ctx, owner, remote, nonce, in, nil, nil)
}
func (c *BrowserConnection) alipanPair(ctx context.Context, owner, remote, nonce string, in BaiduPairWork, bound *AlipanPairSource, witness *alipanBoundReceipt) (out BaiduPairView, err error) {
	w := c.alipanWrite
	if !c.alipanWriteCurrent() || in.Check == nil || in.Read == nil || in.Save == nil || in.ValidateImport == nil || in.Active == nil {
		return out, ErrScope
	}
	if !c.archiveBusy.CompareAndSwap(false, true) {
		if bound == nil {
			return out, ErrScope
		}
		// A simultaneous page browse is not revocation of a scheduled
		// target. Wait for that local slot without asking the provider.
		// The round's context and original QR deadline still bound it.
		wake := time.NewTicker(25 * time.Millisecond)
		defer wake.Stop()
		for {
			select {
			case <-ctx.Done():
				return out, ErrScope
			case <-bound.Context().Done():
				return out, ErrScope
			case <-wake.C:
			}
			if c.archiveBusy.CompareAndSwap(false, true) {
				break
			}
		}
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if !l.owned(owner) || l.reader == nil || (bound != nil && l != bound.lease) {
		c.mu.Unlock()
		return out, ErrScope
	}
	var chain []Entry
	var label string
	if bound == nil {
		var e error
		chain, label, e = c.alipanPairTarget(l, remote)
		if e != nil {
			c.mu.Unlock()
			return out, e
		}
	} else {
		chain, label = bound.chain, bound.folder
	}
	old := l.alipanPairReview
	if nonce != "" && (old == nil || !c.clock().Before(old.expires) || subtle.ConstantTimeCompare([]byte(nonce), []byte(old.id)) != 1) {
		c.mu.Unlock()
		return out, ErrScope
	}
	if bound == nil {
		l.alipanPairReview = nil
	}
	c.mu.Unlock()
	err = c.run(ctx, owner, func(call context.Context, r BinaryReader) error {
		read, ok := r.(*alipanReadContract)
		if !ok {
			return ErrScope
		}
		scoped := *read
		scoped.folderRoot, scoped.folderChain = read.folder, chain
		if len(chain) != 0 {
			scoped.folder = chain[len(chain)-1].ID
		}
		if bound != nil {
			scoped.expectedAccount = bound.expectedAccount
		}
		read = &scoped
		live := func(ctx context.Context) error {
			if ctx.Err() != nil || !w.journal.current() || !in.Active() {
				return ErrScope
			}
			c.mu.Lock()
			same := c.lease == l && c.clock().Before(l.expires)
			c.mu.Unlock()
			if !same {
				return ErrScope
			}
			return nil
		}
		check := func(ctx context.Context) error {
			if e := live(ctx); e != nil {
				return e
			}
			return in.Check(ctx)
		}
		if e := check(call); e != nil {
			return e
		}
		view, e := stableBaiduRoster(call, read)
		if e != nil {
			if len(chain) > 0 && errors.Is(e, ErrScope) {
				return ErrAlipanPairScope
			}
			return e
		}
		items := make([]baiduPairLocal, 0, len(in.Roster))
		for _, f := range in.Roster {
			items = append(items, baiduPairLocal{f.Name, f.SHA256, f.Bytes, f.Protected})
		}
		plan, e := planBaiduPair(items, view)
		if e != nil {
			return e
		}
		for _, f := range plan.upload {
			if !reference115ValidName(f.name) {
				return ErrInvalid
			}
		}
		for _, f := range plan.imports {
			if !in.ValidateImport(f.Name) {
				return ErrInvalid
			}
		}
		if e = check(call); e != nil {
			return e
		}
		out = BaiduPairView{Local: in.Local, Remote: label, Kept: plan.kept, Steps: []baiduPairStep{}}
		if bound == nil {
			wire, e := json.Marshal(struct {
				Binding, Local, Owner, Drive, Root, Selection string
				Chain                                         []Entry
				Roster                                        []BaiduPairLocal
				Entries                                       []Entry
			}{in.Binding, in.Local, read.owner, read.drive, read.folderRoot, remote, chain, in.Roster, view.Entries})
			if e != nil {
				return ErrInvalid
			}
			proof := sha256.Sum256(wire)
			if nonce == "" {
				var key [32]byte
				if _, e = rand.Read(key[:]); e != nil {
					return ErrProvider
				}
				out.Review = base64.RawURLEncoding.EncodeToString(key[:])
				c.mu.Lock()
				if c.lease != l || !c.clock().Before(l.expires) || call.Err() != nil {
					c.mu.Unlock()
					return ErrScope
				}
				l.alipanPairReview = &baiduPairReview{out.Review, proof, c.clock().Add(2 * time.Minute)}
				c.mu.Unlock()
				for _, f := range plan.upload {
					out.Steps = append(out.Steps, baiduPairStep{f.name, "upload", "planned"})
				}
				for _, f := range plan.imports {
					out.Steps = append(out.Steps, baiduPairStep{f.Name, "import", "planned"})
				}
				return nil
			}
			if old.proof != proof || !c.clock().Before(old.expires) {
				return ErrScope
			}
		}
		if bound != nil && len(plan.upload) != 0 {
			// The complete plan is known now. A later unresolved name must
			// stop this round before even its first local read or import.
			// A legacy attempt carries no account proof: do not adopt it,
			// clear it or disclose anything beyond this plan's own names.
			if !read.ownedWrite || !providerID.MatchString(read.owner) || read.drive != w.drive || read.folderRoot != w.folder {
				return ErrScope
			}
			steps := make([]baiduPairStep, 0, len(plan.upload)+len(plan.imports))
			held := false
			for _, f := range plan.upload {
				step := baiduPairStep{f.name, "upload", "not-started"}
				if !w.journal.unreserved(read.drive, read.folder, f.name) {
					step.State, held = "unknown", true
				}
				steps = append(steps, step)
			}
			if held {
				for _, f := range plan.imports {
					steps = append(steps, baiduPairStep{f.Name, "import", "not-started"})
				}
				out.Steps, out.Stopped = steps, true
				return ErrAlipanPairUploadUnknown
			}
		}
		peer, e := newAlipanOwnedHTTP(read, w.upload, func() bool { return live(call) == nil })
		if e != nil {
			return e
		}
		up := func(ctx context.Context, f baiduPairLocal) (string, error) {
			data, e := in.Read(ctx, BaiduPairLocal{Name: f.name, SHA256: f.sum, Bytes: f.size})
			if e != nil {
				return "not-started", e
			}
			defer clear(data)
			a := alipanUploadIntent{read.drive, read.folder, f.name, f.size, f.sum}
			if !a.valid() || len(data) != a.Size {
				return "not-started", ErrIncomplete
			}
			if e = live(ctx); e != nil {
				return "not-started", e
			}
			current, e := stableBaiduRoster(ctx, read)
			if e != nil {
				return "not-started", e
			}
			var captured alipanBoundReceipt
			result := runAlipanOwnedCreate(ctx, a, current.Entries, data, func(a alipanUploadIntent) error {
				if e := check(ctx); e != nil {
					return e
				}
				return w.journal.reserve(a)
			}, peer, func(a alipanUploadIntent, b alipanUploadBinding) error {
				if e := live(ctx); e != nil {
					return e
				}
				if e := w.journal.bind(a, read.owner, b); e != nil {
					return e
				}
				captured = alipanBoundReceipt{a, read.owner, b}
				return nil
			})
			if result.State == "unknown" {
				// Only this exact creation can supply its binding. Never
				// reconstruct it from a namesake or a prior reservation.
				if witness != nil && bound != nil && captured.valid() {
					*witness = captured
				}
				return result.State, ErrAlipanPairUploadUnknown
			}
			return result.State, nil
		}
		down := func(ctx context.Context, f Entry) (string, error) {
			if e := live(ctx); e != nil {
				return "not-started", e
			}
			d, e := read.downloadChecked(ctx, f.ID, nil, &f)
			defer clear(d.Data)
			if e != nil {
				return "not-started", e
			}
			if d.Entry != f {
				return "not-started", ErrIncomplete
			}
			if e = live(ctx); e != nil {
				return "not-started", e
			}
			return in.Save(ctx, d)
		}
		// Read and Save enforce the local snapshot at each local I/O, and
		// reserve independently checks it before remote creation. Avoid
		// reopening and hashing the entire local inventory at every HTTP
		// part while still rechecking lease and owner between provider calls.
		result, e := runBaiduPair(call, plan, live, up, down)
		if result.Steps != nil {
			out.Steps = result.Steps
		}
		out.Uploaded, out.Imported, out.Kept, out.Stopped = result.Uploaded, result.Imported, result.Kept, e != nil
		return e
	})
	return
}
