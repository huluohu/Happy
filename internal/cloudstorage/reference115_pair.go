package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"time"
)

type reference115PairReview struct {
	nonce  string
	proof  [32]byte
	expiry time.Time
}

// Reference115PairSource runs only over the owned, create-only test contract.
type Reference115PairSource struct {
	connection    *Reference115
	lease         *browserLease
	owner, folder string
	expires       time.Time
}

func (c *Reference115) Bind115PairSchedule(owner, folder string) (*Reference115PairSource, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	l := c.lease
	if !c.writerCurrent() || folder != c.folder || !l.owned(owner) || l.reader == nil {
		return nil, ErrScope
	}
	return &Reference115PairSource{c, l, owner, folder, l.expires}, nil
}
func (s *Reference115PairSource) Context() context.Context { return s.lease.ctx }
func (s *Reference115PairSource) Deadline() time.Time      { return s.expires }
func (s *Reference115PairSource) Name() string             { return s.folder }
func (s *Reference115PairSource) Active() bool {
	c := s.connection
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	return c.writerCurrent() && c.lease == s.lease && s.lease.ctx.Err() == nil
}

// PresetAccount never makes a provider call. The binding is pinned by the
// recent exchange and is never copied from the browser or stored as a grant.
func (s *Reference115PairSource) PresetAccount(ctx context.Context) (string, error) {
	if ctx.Err() != nil || !s.Active() || s.lease.owned115PairBinding == "" {
		return "", ErrScope
	}
	return s.lease.owned115PairBinding, nil
}

func (s *Reference115PairSource) RunPair(ctx context.Context, in BaiduPairWork) (BaiduPairView, error) {
	return s.connection.reference115Pair(ctx, s.owner, s.folder, "", in, s.lease, false)
}

// RunUpload is a one-way scheduled round: the same plan, roster checks and
// create-only writes as RunPair, without any import.
func (s *Reference115PairSource) RunUpload(ctx context.Context, in BaiduPairWork) (BaiduPairView, error) {
	return s.connection.reference115Pair(ctx, s.owner, s.folder, "", in, s.lease, true)
}

func (c *Reference115) Reference115Pair(ctx context.Context, owner, remote, nonce string, in BaiduPairWork) (BaiduPairView, error) {
	return c.reference115Pair(ctx, owner, remote, nonce, in, nil, false)
}

func (c *Reference115) reference115Pair(ctx context.Context, owner, remote, nonce string, in BaiduPairWork, bound *browserLease, uploadOnly bool) (out BaiduPairView, err error) {
	if !c.writerCurrent() || remote != c.folder || in.Check == nil || in.Read == nil || in.Save == nil || in.ValidateImport == nil || in.Active == nil ||
		!c.archiveBusy.CompareAndSwap(false, true) {
		return out, ErrScope
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	l := c.lease
	if !l.owned(owner) || l.reader == nil || (bound != nil && l != bound) {
		c.mu.Unlock()
		return out, ErrScope
	}
	old := l.reference115PairReview
	if nonce != "" && (old == nil || !c.clock().Before(old.expiry) || subtle.ConstantTimeCompare([]byte(nonce), []byte(old.nonce)) != 1) {
		c.mu.Unlock()
		return out, ErrScope
	}
	if bound == nil {
		l.reference115PairReview = nil
	}
	c.mu.Unlock()
	err = c.ownedCall(ctx, owner, func(call context.Context, r BinaryReader) error {
		read, ok := r.(*reference115Read)
		if !ok {
			return ErrScope
		}
		check := func(ctx context.Context) error {
			if ctx.Err() != nil || !c.writerCurrent() || !in.Active() {
				return ErrScope
			}
			c.mu.Lock()
			same := c.lease == l && c.clock().Before(l.expires)
			c.mu.Unlock()
			if !same {
				return ErrScope
			}
			return in.Check(ctx)
		}
		if e := check(call); e != nil {
			return e
		}
		view, e := stableBaiduRoster(call, read)
		if e != nil {
			return e
		}
		items := make([]baiduPairLocal, 0, len(in.Roster))
		for _, f := range in.Roster {
			items = append(items, baiduPairLocal{f.Name, f.SHA256, f.Bytes, f.Protected})
		}
		if uploadOnly {
			view = uploadOnlyCatalog(view, items)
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
		out = BaiduPairView{Local: in.Local, Remote: remote, Kept: plan.kept, Steps: []baiduPairStep{}}
		if bound == nil {
			wire, e := json.Marshal(struct {
				Binding, Local, Remote string
				Roster                 []BaiduPairLocal
				Entries                []Entry
			}{in.Binding, in.Local, remote, in.Roster, view.Entries})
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
				l.reference115PairReview = &reference115PairReview{out.Review, proof, c.clock().Add(2 * time.Minute)}
				c.mu.Unlock()
				for _, f := range plan.upload {
					out.Steps = append(out.Steps, baiduPairStep{f.name, "upload", "planned"})
				}
				for _, f := range plan.imports {
					out.Steps = append(out.Steps, baiduPairStep{f.Name, "import", "planned"})
				}
				return nil
			}
			if old.proof != proof || !c.clock().Before(old.expiry) {
				return ErrScope
			}
		}
		peer := reference115WriteHTTP{r: read, active: func() bool { return check(call) == nil }}
		up := func(ctx context.Context, f baiduPairLocal) (string, error) {
			data, e := in.Read(ctx, BaiduPairLocal{Name: f.name, SHA256: f.sum, Bytes: f.size})
			if e != nil {
				return "not-started", e
			}
			defer clear(data)
			a, e := newReference115Attempt(remote, f.name, data)
			if e != nil || a.Size != f.size || a.Digest != f.sum {
				return "not-started", ErrIncomplete
			}
			if e = check(ctx); e != nil {
				return "not-started", e
			}
			if bound != nil {
				// ownedCall retires only the exact captured lease on expiry.
				// Keep the potentially committed row even when that lease ends.
				result, grantErr := runReference115CreateWithGrant(ctx, c.journal, peer, a, data)
				return result.State, grantErr
			}
			result := runReference115Create(ctx, c.journal, peer, a, data)
			return result.State, nil
		}
		down := func(ctx context.Context, f Entry) (string, error) {
			d, e := read.Download(ctx, f.ID)
			defer clear(d.Data)
			if e != nil {
				return "not-started", e
			}
			if d.Entry != f {
				return "not-started", ErrIncomplete
			}
			if e = check(ctx); e != nil {
				return "not-started", e
			}
			return in.Save(ctx, d)
		}
		result, e := runBaiduPair(call, plan, check, up, down)
		if result.Steps != nil {
			out.Steps = result.Steps
		}
		out.Uploaded, out.Imported, out.Kept, out.Stopped = result.Uploaded, result.Imported, result.Kept, e != nil
		return e
	})
	return
}
