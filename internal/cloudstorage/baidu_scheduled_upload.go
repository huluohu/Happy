package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// ErrBaiduScheduledWrite stops the schedule. Transient replay is unsafe after
// reserve or any provider request that may already have created the object.
var ErrBaiduScheduledWrite = errors.New("baidu scheduled upload needs reconciliation")

// A matching prior local record is not a remote receipt. It prohibits retry
// and allows the operator to distinguish an existing fence from new uncertainty.
var ErrBaiduScheduledPrior = errors.New("baidu scheduled upload matches a prior local attempt")

type BaiduScheduledUploadRound struct {
	Added, Kept int
	// CheckName is an exact local name for current-state comparison only.
	// It is never a remote receipt or approval to try the write again.
	CheckName string
}

func (c *BrowserConnection) BindBaiduScheduledUpload(session, folder string) (*BaiduScheduledSource, error) {
	if !c.baiduBatchWritable() {
		return nil, ErrScope
	}
	return c.BindBaiduScheduledSource(session, folder)
}

func (s *BaiduScheduledSource) UploadMissing(ctx context.Context, files []BaiduCompareFile, active func() bool, authorize func(context.Context) error) (out BaiduScheduledUploadRound, err error) {
	c := s.c
	if !c.baiduBatchWritable() || !baiduFillInput(files) || active == nil || authorize == nil || !c.archiveBusy.CompareAndSwap(false, true) {
		return out, ErrScope
	}
	defer c.archiveBusy.Store(false)
	defer func() {
		if errors.Is(err, ErrBaiduGrant) {
			s.Revoke()
		}
	}()
	type exactFile struct {
		BaiduCompareFile
		sum string
	}
	list := make([]exactFile, 0, len(files))
	names := map[string]bool{}
	for _, f := range files {
		sum := sha256.Sum256(f.Data)
		hexSum := hex.EncodeToString(sum[:])
		key := baiduCompareKey(f.Name)
		if !validBaiduUpload(f.Name, hexSum, len(f.Data)) || names[key] {
			return out, ErrInvalid
		}
		names[key] = true
		list = append(list, exactFile{f, hexSum})
	}
	call, finish := browserOperation(ctx, s.lease.ctx)
	defer finish()
	check := func(ctx context.Context) error {
		if !s.c.baiduUploadReady() || ctx.Err() != nil || !s.Active() || !active() || authorize(ctx) != nil {
			return ErrScope
		}
		return nil
	}
	// Check owner presence per remote read without repeatedly reopening the
	// whole local snapshot. The full check still runs at each mutation gate.
	call = s.Guard(call, active)
	if check(call) != nil || s.verifyWriteAccount(call) != nil {
		return out, ErrScope
	}
	r, err := s.reader(call)
	if err != nil {
		return out, err
	}
	cat, ok := r.(*BaiduApprovedCatalog)
	if !ok || cat.folder != s.folder {
		return out, ErrScope
	}
	view, err := stableBaiduRoster(call, cat)
	if err != nil {
		return out, err
	}
	if view.Coverage != AuthorizedSubset {
		return out, ErrIncomplete
	}
	// The identity may have changed while fetching the roster. Recheck the
	// pinned account, then the original local selection before trusting it.
	if !baiduScheduledAllowed(call) || s.verifyWriteAccount(call) != nil || check(call) != nil {
		return out, ErrScope
	}
	kept := map[string]bool{}
	for _, row := range view.Entries {
		kept[baiduCompareKey(row.Name)] = true
	}
	// Evaluate the original immutable local selection before each possible
	// mutation. A complete target list is not an atomic remote absence proof;
	// sendBaiduUpload rechecks and uses only the provider's no-rename mode.
	for _, f := range list {
		if kept[baiduCompareKey(f.Name)] {
			out.Kept++
			continue
		}
		if check(call) != nil {
			return out, ErrScope
		}
		if c.baiduUpload.fence.priorExactBaidu(c.baiduUpload.app, s.folder, f.Name, f.sum, len(f.Data)) {
			if check(call) != nil {
				return out, ErrScope
			}
			out.CheckName = f.Name
			return out, ErrBaiduScheduledPrior
		}
		if err := c.baiduUpload.fence.reserveBaidu(c.baiduUpload.app, s.folder, f.Name, f.sum, len(f.Data)); err != nil {
			return out, ErrBaiduScheduledWrite
		}
		receipt, err := cat.sendBaiduUpload(call, f.Name, f.Data, f.sum, true, check)
		if errors.Is(err, ErrBaiduUploadUncertain) {
			out.CheckName = f.Name
		}
		if errors.Is(err, ErrBaiduGrant) {
			if errors.Is(err, ErrBaiduUploadUncertain) {
				return out, errors.Join(ErrBaiduScheduledWrite, err)
			}
			return out, err
		}
		if err != nil || check(call) != nil {
			return out, ErrBaiduScheduledWrite
		}
		switch {
		case receipt.Status == "stored" && receipt.Name == f.Name && receipt.SHA256 == f.sum:
			out.Added++
		case receipt.Status == "conflict":
			out.Kept++
		default:
			return out, ErrBaiduScheduledWrite
		}
	}
	return out, nil
}
