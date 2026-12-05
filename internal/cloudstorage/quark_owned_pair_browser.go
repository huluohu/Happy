package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"time"
)

type quarkPairReview struct {
	nonce   string
	q       *quarkCDNReference
	proof   [32]byte
	expires time.Time
}

func (c *QuarkOwnedBrowser) QuarkOwnedPair(ctx context.Context, owner, remote, nonce string, work BaiduPairWork) (out BaiduPairView, err error) {
	scope, e := c.BindQuarkOwnedOutbound(owner, remote)
	if e != nil {
		return out, e
	}
	return scope.pair(ctx, nonce, work, false)
}

var ErrQuarkPriorDiscrepancy = errors.New("a previously verified Quark file is missing from or differs in the new catalogue")

type QuarkOwnedPairSchedule struct{ *QuarkOwnedOutbound }

func (c *QuarkOwnedBrowser) BindQuarkOwnedPairSchedule(owner, remote string) (*QuarkOwnedPairSchedule, error) {
	scope, e := c.BindQuarkOwnedOutbound(owner, remote)
	if e != nil {
		return nil, e
	}
	return &QuarkOwnedPairSchedule{scope}, nil
}

func (scope *QuarkOwnedPairSchedule) RunPair(ctx context.Context, work BaiduPairWork) (BaiduPairView, error) {
	return scope.pair(ctx, "", work, true)
}

func (scope *QuarkOwnedOutbound) pair(ctx context.Context, nonce string, work BaiduPairWork, scheduled bool) (out BaiduPairView, err error) {
	c := scope.c
	if ctx == nil || ctx.Err() != nil || work.Active == nil || work.Check == nil || work.Read == nil || work.Save == nil || work.ValidateImport == nil || !work.Active() || !scope.Active() || !c.op.TryLock() {
		return out, ErrScope
	}
	defer c.op.Unlock()
	const previewTTL = 2 * time.Minute
	var old *quarkPairReview
	if !scheduled {
		c.mu.Lock()
		old = c.pairReview
		c.pairReview = nil
		c.mu.Unlock()
		if nonce != "" && (old == nil || old.q != scope.q || !time.Now().Before(old.expires) || subtle.ConstantTimeCompare([]byte(nonce), []byte(old.nonce)) != 1) {
			return out, ErrScope
		}
	}

	out.Local, out.Remote = work.Local, scope.Name()
	err = scope.q.operation(scope.Guard(ctx, work.Active), func(call context.Context, l *quarkCDNLease) error {
		valid := func() bool {
			return l == scope.lease && quarkScheduleAllowed(call) && work.Check(call) == nil && quarkScheduleAllowed(call)
		}
		if !valid() {
			return ErrScope
		}
		current, e := scope.q.browseCurrent(call, l)
		if e != nil {
			return e
		}
		plan, e := planQuarkOwnedPair(l.folder, work.Binding, work.Roster, current, c.digests, work.ValidateImport)
		if e != nil || !valid() {
			return ErrScope
		}
		for _, s := range plan.Steps {
			state := s.State
			if s.Direction != "" {
				state = "planned"
				if scheduled || nonce != "" {
					state = "not-started"
				}
			}
			if s.Direction == "" {
				out.Kept++
			}
			out.Steps = append(out.Steps, baiduPairStep{Name: s.Name, Direction: s.Direction, State: state})
		}
		if !scheduled && nonce == "" {
			var raw [32]byte
			if _, e := rand.Read(raw[:]); e != nil {
				return ErrProvider
			}
			n := base64.RawURLEncoding.EncodeToString(raw[:])
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.reference != scope.q || call.Err() != nil {
				return ErrScope
			}
			c.pairReview = &quarkPairReview{n, scope.q, plan.proof, time.Now().Add(previewTTL)}
			out.Review = n
			return nil
		}
		if !scheduled && old.proof != plan.proof {
			return ErrScope
		}
		if scheduled {
			// Recheck a previous settled outbound before treating a fresh
			// catalogue as complete. A missing ID is not absence and is
			// never a reason to send the source bytes again.
			for i, s := range plan.Steps {
				a := quarkUploadIntent{l.folder, s.Name, s.Local.Bytes, s.Local.SHA256}
				if s.Local.Protected || !a.valid() {
					continue
				}
				known, e := c.write.journal.terminal(a)
				if e == nil && known.State == "verified" &&
					(s.Remote.ID != known.File || s.Remote.Name != a.Name || s.Remote.Kind != KindBinary || s.Remote.Bytes != int64(a.Size)) {
					out.Steps[i] = baiduPairStep{Name: s.Name, Direction: "upload", State: "check-prior"}
					out.Stopped = true
					return ErrQuarkPriorDiscrepancy
				}
			}
		}
		order := make([]int, 0, len(plan.Steps))
		if scheduled {
			for _, direction := range []string{"upload", "import"} {
				for i, s := range plan.Steps {
					if s.Direction == direction {
						order = append(order, i)
					}
				}
			}
		} else {
			for i, s := range plan.Steps {
				if s.Direction != "" {
					order = append(order, i)
				}
			}
		}
		for _, i := range order {
			s := plan.Steps[i]
			if !valid() {
				out.Stopped = true
				return ErrScope
			}
			now, e := scope.q.browseCurrent(call, l)
			if e != nil || now.Coverage != AuthorizedSubset || !valid() {
				out.Stopped = true
				return ErrScope
			}
			find := func(catalog Catalog) (row Entry, n int) {
				for _, f := range catalog.Entries {
					if baiduCompareKey(f.Name) == baiduCompareKey(s.Name) {
						row = f
						n++
					}
				}
				return
			}
			row, n := find(now)
			switch s.Direction {
			case "upload":
				a := quarkUploadIntent{l.folder, s.Name, s.Local.Bytes, s.Digest}
				if !c.write.journal.vacant(a) {
					out.Steps[i].State = "unknown"
					out.Stopped = true
					return ErrQuarkOutboundUncertain
				}
				if n > 0 {
					out.Steps[i].State = "kept"
					out.Kept++
					continue
				}
				body, e := work.Read(call, s.Local)
				if e != nil || !valid() {
					clear(body)
					out.Stopped = true
					return ErrScope
				}
				r := runQuarkOwnedUpload(call, a, now.Entries, body, c.write.journal, quarkBoundWritePeer{c.write.fixture, valid})
				clear(body)
				out.Steps[i].State = r.State
				if r.State == "verified" {
					out.Uploaded++
				} else if r.State == "kept" {
					out.Kept++
				} else {
					out.Stopped = true
					return ErrQuarkOutboundUncertain
				}
			case "import":
				if n != 1 || row != s.Remote {
					out.Stopped = true
					return ErrScope
				}
				file, e := scope.q.downloadCurrent(call, l, s.Remote, c.digests[s.Remote.ID])
				if e != nil || !valid() {
					clear(file.Data)
					out.Steps[i].State = "import-stopped"
					out.Stopped = true
					return ErrScope
				}
				matched, e := scope.q.browseCurrent(call, l)
				r, m := find(matched)
				if e != nil || matched.Coverage != AuthorizedSubset || m != 1 || r != s.Remote || !valid() {
					clear(file.Data)
					out.Stopped = true
					return ErrScope
				}
				state, e := work.Save(call, file)
				clear(file.Data)
				out.Steps[i].State = state
				if e != nil || state != "verified" {
					out.Stopped = true
					return ErrScope
				}
				out.Imported++
			default:
				out.Stopped = true
				return ErrScope
			}
		}
		return nil
	})
	return
}
