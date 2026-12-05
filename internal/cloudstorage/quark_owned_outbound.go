package cloudstorage

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
)

var ErrQuarkOutboundUncertain = errors.New("a Quark owned outbound file needs a read-only check")

type QuarkOwnedOutbound struct{ *QuarkOwnedSchedule }

func (c *QuarkOwnedBrowser) BindQuarkOwnedOutbound(owner, folder string) (*QuarkOwnedOutbound, error) {
	if c.write == nil {
		return nil, ErrScope
	}
	b, e := c.BindQuarkOwnedSchedule(owner, folder)
	if e != nil {
		return nil, e
	}
	return &QuarkOwnedOutbound{b}, nil
}
func (s *QuarkOwnedOutbound) UploadMissing(ctx context.Context, files []BaiduCompareFile, active func() bool, authorize func(context.Context) error) (rows []QuarkOwnedUploadResult, err error) {
	if ctx == nil || active == nil || authorize == nil || len(files) > 4 {
		return nil, ErrInvalid
	}
	files = slices.Clone(files)
	slices.SortFunc(files, func(a, b BaiduCompareFile) int { return strings.Compare(a.Name, b.Name) })
	names := map[string]bool{}
	list := make([]quarkUploadIntent, 0, len(files))
	total := 0
	for _, f := range files {
		total += len(f.Data)
		a := quarkUploadIntent{s.c.folder, f.Name, len(f.Data), fmt.Sprintf("%x", sha256.Sum256(f.Data))}
		key := baiduCompareKey(a.Name)
		if !a.valid() || names[key] || total > maxBinary {
			return nil, ErrInvalid
		}
		names[key] = true
		list = append(list, a)
	}
	if !s.lock(s.Guard(ctx, active)) {
		return nil, ErrScope
	}
	defer s.c.op.Unlock()
	err = s.q.operation(s.Guard(ctx, active), func(call context.Context, l *quarkCDNLease) error {
		valid := func() bool { return l == s.lease && quarkScheduleAllowed(call) }
		if !valid() || authorize(call) != nil {
			return ErrScope
		}
		view, e := s.q.browseCurrent(call, l)
		if !valid() {
			return ErrScope
		}
		if e != nil || view.Coverage != AuthorizedSubset {
			return ErrQuarkScheduleRoster
		}
		roster := map[string]Entry{}
		for _, f := range view.Entries {
			k := baiduCompareKey(f.Name)
			if names[k] && roster[k].ID != "" {
				return ErrQuarkScheduleRoster
			}
			roster[k] = f
		}
		j := s.c.write.journal
		unstarted := func(i int) {
			for _, f := range list[i:] {
				rows = append(rows, QuarkOwnedUploadResult{State: "not-started", Name: f.Name})
			}
		}
		for i, a := range list {
			peer := quarkBoundWritePeer{s.c.write.fixture, func() bool { return valid() && authorize(call) == nil && valid() }}
			if !valid() {
				return ErrScope
			}
			// A previously terminal result only permits a no-op. A hidden,
			// replaced or unconfirmed destination is never inferred by name.
			if !j.vacant(a) {
				known, e := j.terminal(a)
				visible := roster[baiduCompareKey(a.Name)]
				if e == nil && visible.ID != "" && ((known.State == "kept") ||
					(known.State == "verified" && visible.ID == known.File && visible.Name == a.Name && visible.Kind == KindBinary && visible.Bytes == int64(a.Size))) {
					rows = append(rows, QuarkOwnedUploadResult{State: "kept", Name: a.Name})
					continue
				}
				rows = append(rows, QuarkOwnedUploadResult{State: "unknown", Name: a.Name})
				unstarted(i + 1)
				return ErrQuarkOutboundUncertain
			}
			if authorize(call) != nil || !valid() {
				return ErrScope
			}
			out := runQuarkOwnedUpload(call, a, view.Entries, files[i].Data, j, peer)
			rows = append(rows, out)
			if out.State != "kept" && out.State != "verified" {
				unstarted(i + 1)
				return ErrQuarkOutboundUncertain
			}
		}
		return nil
	})
	return
}
