package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
)

// ErrBaiduScheduledWrite stops the schedule. Transient replay is unsafe after
// reserve or any provider request that may already have created the object.
var ErrBaiduScheduledWrite = errors.New("baidu scheduled upload needs reconciliation")

// A matching prior local record is not a remote receipt. It prohibits retry
// and allows the operator to distinguish an existing fence from new uncertainty.
var ErrBaiduScheduledPrior = errors.New("baidu scheduled upload matches a prior local attempt")

// A verified remote result may survive a failed local close receipt. Stop
// the round without calling it a remote failure or releasing its fence.
var ErrBaiduScheduledHistoryClose = errors.New("baidu scheduled upload local close was not recorded")

type BaiduScheduledUploadRound struct {
	Added, Kept int
	// CheckName is an exact local name for current-state comparison only.
	// It is never a remote receipt or approval to try the write again.
	CheckName string
}

func (c *BrowserConnection) BindBaiduScheduledUpload(session, folder string) (*BaiduScheduledSource, error) {
	return c.bindBaiduScheduledSource(session, folder, true)
}

func (s *BaiduScheduledSource) UploadMissing(ctx context.Context, files []BaiduCompareFile, active func() bool, authorize func(context.Context) error) (BaiduScheduledUploadRound, error) {
	return s.uploadMissing(ctx, files, active, authorize, nil)
}

func (s *BaiduScheduledSource) UploadMissingWithHistory(ctx context.Context, files []BaiduCompareFile, active func() bool, authorize func(context.Context) error, origin BaiduPairOrigin) (BaiduScheduledUploadRound, error) {
	return s.uploadMissing(ctx, files, active, authorize, origin)
}

func (s *BaiduScheduledSource) uploadMissing(ctx context.Context, files []BaiduCompareFile, active func() bool, authorize func(context.Context) error, origin BaiduPairOrigin) (out BaiduScheduledUploadRound, err error) {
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
		if !s.c.baiduBatchWritable() || ctx.Err() != nil || !s.Active() || !active() || authorize(ctx) != nil {
			return ErrScope
		}
		return nil
	}
	// Check owner presence per remote read without repeatedly reopening the
	// whole local snapshot. The full check still runs at each mutation gate.
	call = s.Guard(call, active)
	if check(call) != nil {
		return out, ErrScope
	}
	if err := s.verifyWriteAccount(call); err != nil {
		return out, err
	}
	recheck := func() error {
		if !baiduScheduledAllowed(call) {
			return ErrScope
		}
		if err := s.verifyWriteAccount(call); err != nil {
			return err
		}
		return check(call)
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
	if err := recheck(); err != nil {
		return out, err
	}
	transfer := func(ctx context.Context) error { return s.checkTransfer(ctx, check) }
	kept := map[string]bool{}
	for _, row := range view.Entries {
		if key := baiduCompareKey(row.Name); names[key] {
			kept[key] = true
		}
	}
	// Names alone cannot retire a timed upload whose original result is
	// still unknown. When every name is already listed, no transfer is
	// needed: stop on the exact open original and leave media comparison
	// to the owner's explicit read-only action.
	if len(kept) == len(list) && origin != nil {
		fence, app := c.baiduUpload.fence, c.baiduUpload.app
		if journal, ok := fence.(baiduTimedHistoryFence); ok {
			var checkName string
			for _, f := range list {
				file := BaiduFileDigest{Name: f.Name, SHA256: f.sum, Size: len(f.Data)}
				key, _, ok := journal.historySlot(app, s.folder, file)
				if !ok || len(journal.historyRead(key+".timed-attempt")) == 0 {
					continue
				}
				witness, err := origin(call, s.folder, s.writeAccount, file)
				if err != nil {
					return out, ErrScope
				}
				matched, open, receiptErr := classifyBaiduTimedAttempt(journal, app, s.folder, file, witness)
				if !matched || !open && receiptErr == nil {
					continue
				}
				if err := recheck(); err != nil {
					return out, err
				}
				if receiptErr != nil {
					return out, receiptErr
				}
				matched, open, receiptErr = classifyBaiduTimedAttempt(journal, app, s.folder, file, witness)
				if receiptErr != nil || !matched || !open {
					// Changed evidence must not become either kept or a
					// newly eligible comparison on the previous observation.
					return out, ErrBaiduPairLocalRecordUnverified
				}
				if checkName == "" {
					checkName = f.Name
				}
			}
			if checkName != "" {
				out.CheckName = checkName
				return out, ErrBaiduScheduledPrior
			}
		}
	}
	// Before reserving even the first missing file, reconcile the entire
	// selected batch. An earlier filename must not jump a lost receipt on
	// cold restart.
	if len(kept) < len(list) {
		fence, app := c.baiduUpload.fence, c.baiduUpload.app
		var prior []exactFile
		for _, f := range list {
			switch fence.lookupPriorBaidu(app, s.folder, f.Name, f.sum, len(f.Data)) {
			case baiduPriorAbsent:
				continue
			case baiduPriorExact:
				prior = append(prior, f)
			default:
				return out, ErrBaiduScheduledWrite
			}
		}
		for _, f := range prior {
			if err := recheck(); err != nil {
				return out, err
			}
			proof := BaiduFileDigest{Name: f.Name, SHA256: f.sum, Size: len(f.Data)}
			var hits []Entry
			key := baiduCompareKey(f.Name)
			for _, entry := range view.Entries {
				if baiduCompareKey(entry.Name) == key {
					hits = append(hits, entry)
				}
			}
			verdict, err := baiduVerifyOne(call, cat, hits, proof)
			if err != nil {
				return out, err
			}
			if err := recheck(); err != nil {
				return out, err
			}
			if fence.lookupPriorBaidu(app, s.folder, f.Name, f.sum, len(f.Data)) != baiduPriorExact {
				return out, ErrBaiduScheduledWrite
			}
			if verdict != "equal" {
				out.CheckName = f.Name
				return out, ErrBaiduScheduledPrior
			}
		}
		if len(prior) != 0 {
			latest, err := stableBaiduRoster(call, cat)
			if err != nil {
				if errors.Is(err, ErrBaiduGrant) || errors.Is(err, ErrBaiduRosterChanged) {
					return out, err
				}
				return out, ErrBaiduScheduledWrite
			}
			if !slices.Equal(view.Entries, latest.Entries) {
				return out, ErrBaiduRosterChanged
			}
			if err := recheck(); err != nil {
				return out, err
			}
			for _, f := range prior {
				if fence.lookupPriorBaidu(app, s.folder, f.Name, f.sum, len(f.Data)) != baiduPriorExact {
					return out, ErrBaiduScheduledWrite
				}
			}
		}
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
		file := BaiduFileDigest{Name: f.Name, SHA256: f.sum, Size: len(f.Data)}
		journal, withHistory := c.baiduUpload.fence.(baiduTimedHistoryFence)
		var witness [32]byte
		if origin != nil && withHistory {
			var err error
			witness, err = origin(call, s.folder, s.writeAccount, file)
			if err != nil || witness == ([32]byte{}) {
				return out, ErrScope
			}
		}
		if err := c.baiduUpload.fence.reserveBaidu(c.baiduUpload.app, s.folder, f.Name, f.sum, len(f.Data)); err != nil {
			return out, ErrBaiduScheduledWrite
		}
		if origin != nil && withHistory && !recordBaiduTimedAttempt(journal, c.baiduUpload.app, s.folder, file, witness) {
			return out, ErrBaiduScheduledWrite
		}
		receipt, err := cat.sendBaiduUpload(call, f.Name, f.Data, f.sum, true, transfer)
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
		if origin != nil && withHistory && !settleBaiduTimedAttempt(journal, c.baiduUpload.app, s.folder, file, witness) {
			return out, ErrBaiduScheduledHistoryClose
		}
	}
	return out, nil
}
