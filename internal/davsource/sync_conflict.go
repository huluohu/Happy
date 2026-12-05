package davsource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// SyncConflictNames identifies one original and specifies the name of the
// opposite origin's copy in each of the two existing selected folders.
type SyncConflictNames struct {
	Original   string `json:"original"`
	IntoTarget string `json:"intoTarget"`
	IntoSource string `json:"intoSource"`
}

type SyncConflictReview struct {
	SourceSHA256 string `json:"sourceSHA256"`
	TargetSHA256 string `json:"targetSHA256"`
}

type SyncConflictBatchReview struct {
	SyncConflictNames
	SyncConflictReview
}

const MaxSyncConflictPairs = 4
const maxSyncConflictBytes = 32 << 20

func conflictKey(name string) string { return cases.Fold().String(norm.NFKC.String(name)) }

func (n SyncConflictNames) Valid() bool { return validSyncConflictNames([]SyncConflictNames{n}) }

func ValidSyncConflictBatch(names []SyncConflictNames) bool {
	return len(names) >= 2 && len(names) <= MaxSyncConflictPairs && validSyncConflictNames(names)
}

func validSyncConflictNames(rows []SyncConflictNames) bool {
	keys := map[string]bool{}
	for _, n := range rows {
		for _, name := range [3]string{n.Original, n.IntoTarget, n.IntoSource} {
			k := conflictKey(name)
			if !treeSyncName(Entry{Name: name}) || keys[k] {
				return false
			}
			keys[k] = true
		}
	}
	return true
}

func PreserveSyncConflict(ctx context.Context, binding, expected string, names SyncConflictNames, op SyncOperations) (SyncPlan, SyncReceipt, error) {
	return preserveSyncConflicts(ctx, binding, expected, []SyncConflictNames{names}, false, op)
}

// PreserveSyncConflictBatch seals every selected pair before the first
// create-only write. Nothing runs on a schedule or changes an original.
func PreserveSyncConflictBatch(ctx context.Context, binding, expected string, names []SyncConflictNames, op SyncOperations) (SyncPlan, SyncReceipt, error) {
	return preserveSyncConflicts(ctx, binding, expected, names, true, op)
}

type conflictListing struct {
	Original, Copy Entry
}

func preserveSyncConflicts(ctx context.Context, binding, expected string, names []SyncConflictNames, batch bool, op SyncOperations) (SyncPlan, SyncReceipt, error) {
	var plan SyncPlan
	receipt := SyncReceipt{State: "not_applied", Copied: []SyncCopy{}}
	if ctx == nil || binding == "" || len(binding) > 8192 ||
		(batch && !ValidSyncConflictBatch(names) || !batch && (len(names) != 1 || !names[0].Valid())) ||
		op.Check == nil || op.Source == nil || op.Target == nil || op.Fetch == nil || op.Create == nil ||
		op.Reverse == nil || op.Reverse.Fetch == nil || op.Reverse.Create == nil {
		return plan, receipt, ErrInput
	}
	check := func() error {
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		return op.Check()
	}
	type slot struct {
		index    int
		name     string
		original bool
	}
	slots := [2]map[string]slot{{}, {}}
	for i, pair := range names {
		for side, copyName := range [2]string{pair.IntoSource, pair.IntoTarget} {
			slots[side][conflictKey(pair.Original)] = slot{i, pair.Original, true}
			slots[side][conflictKey(copyName)] = slot{i, copyName, false}
		}
	}
	load := func(side int, list func(context.Context) ([]Entry, error)) ([]conflictListing, error) {
		if err := check(); err != nil {
			return nil, err
		}
		rows, err := list(ctx)
		if err != nil {
			return nil, err
		}
		if len(rows) > 512 {
			return nil, ErrSnapshotIneligible
		}
		result := make([]conflictListing, len(names))
		for _, row := range rows {
			spec, ok := slots[side][conflictKey(row.Name)]
			if !ok {
				continue
			}
			if row.Name != spec.name || row.Directory || !StrongETag(row.ETag) {
				return nil, ErrSnapshotIneligible
			}
			dst := &result[spec.index].Copy
			if spec.original {
				dst = &result[spec.index].Original
			}
			if dst.Name != "" {
				return nil, ErrSnapshotIneligible
			}
			*dst = row
		}
		for _, pair := range result {
			if pair.Original.Name == "" {
				return nil, ErrSnapshotIneligible
			}
		}
		return result, nil
	}
	staleIfApplying := func(err error) error {
		if expected != "" && errors.Is(err, ErrSnapshotIneligible) {
			return ErrRevisionChanged
		}
		return err
	}
	loaders := [2]func(context.Context) ([]Entry, error){op.Source, op.Target}
	var listings [2][]conflictListing
	for side, list := range loaders {
		view, err := load(side, list)
		if err != nil {
			return plan, receipt, staleIfApplying(err)
		}
		listings[side] = view
	}
	staged := make([][2]bytes.Buffer, len(names))
	defer func() {
		for i := range staged {
			for side := range staged[i] {
				clear(staged[i][side].Bytes())
			}
		}
	}()
	read := func(fetch func(context.Context, Entry, int64, io.Writer) error, row Entry, limit int, into io.Writer) error {
		if err := check(); err != nil {
			return err
		}
		return fetch(ctx, row, int64(max(1, limit)), into)
	}
	fetchers := [2]func(context.Context, Entry, int64, io.Writer) error{op.Fetch, op.Reverse.Fetch}
	reviews := make([]SyncConflictBatchReview, len(names))
	remaining := maxSyncConflictBytes
	for i := range names {
		for side, fetch := range fetchers {
			limit := min(remaining, MaxNativeCreateBytes)
			if err := read(fetch, listings[side][i].Original, limit, &staged[i][side]); err != nil {
				return plan, receipt, staleIfApplying(err)
			}
			if staged[i][side].Len() > limit {
				return plan, receipt, ErrSize
			}
			remaining -= staged[i][side].Len()
		}
		sum := [2][32]byte{sha256.Sum256(staged[i][0].Bytes()), sha256.Sum256(staged[i][1].Bytes())}
		if sum[0] == sum[1] {
			return plan, receipt, staleIfApplying(ErrSnapshotIneligible)
		}
		for side, fetch := range fetchers {
			row := listings[side][i].Copy
			if row.Name == "" {
				continue
			}
			h := sha256.New()
			if err := read(fetch, row, staged[i][1-side].Len(), h); err != nil {
				if errors.Is(err, ErrSize) {
					err = ErrSnapshotIneligible
				}
				return plan, receipt, staleIfApplying(err)
			}
			if !bytes.Equal(h.Sum(nil), sum[1-side][:]) {
				return plan, receipt, staleIfApplying(ErrSnapshotIneligible)
			}
		}
		reviews[i] = SyncConflictBatchReview{names[i], SyncConflictReview{hex.EncodeToString(sum[0][:]), hex.EncodeToString(sum[1][:])}}
	}

	// Recheck both listings after staging every original and present copy.
	for side, list := range loaders {
		now, err := load(side, list)
		if err != nil {
			return plan, receipt, staleIfApplying(err)
		}
		if !slices.Equal(now, listings[side]) {
			return plan, receipt, ErrRevisionChanged
		}
	}
	raw, err := json.Marshal(struct {
		Mode, Binding string
		Listings      [2][]conflictListing
		Reviews       []SyncConflictBatchReview
	}{"preserve-reviewed-conflicts-v2", binding, listings, reviews})
	if err != nil {
		return plan, receipt, ErrInput
	}
	seal := sha256.Sum256(raw)
	plan = SyncPlan{
		Digest: hex.EncodeToString(seal[:]), Missing: []Entry{}, Occupied: make([]string, 0, len(names)),
		Bidirectional: true,
	}
	if batch {
		plan.Conflicts = reviews
	} else {
		plan.Conflict = &reviews[0].SyncConflictReview
	}
	for i, pair := range names {
		plan.Occupied = append(plan.Occupied, pair.Original)
		if listings[1][i].Copy.Name == "" {
			plan.Missing = append(plan.Missing, Entry{Name: pair.IntoTarget, ETag: listings[0][i].Original.ETag})
		}
		if listings[0][i].Copy.Name == "" {
			plan.ReverseMissing = append(plan.ReverseMissing, Entry{Name: pair.IntoSource, ETag: listings[1][i].Original.ETag})
		}
	}
	if expected == "" {
		return plan, receipt, check()
	}
	if expected != plan.Digest {
		return plan, receipt, ErrRevisionChanged
	}
	for fromSide, create := range [2]func(context.Context, string, []byte) error{op.Create, op.Reverse.Create} {
		for i, pair := range names {
			if listings[1-fromSide][i].Copy.Name != "" {
				continue
			}
			name, hash := pair.IntoTarget, reviews[i].SourceSHA256
			if fromSide == 1 {
				name, hash = pair.IntoSource, reviews[i].TargetSHA256
			}
			err = check()
			if err == nil {
				err = create(ctx, name, staged[i][fromSide].Bytes())
			}
			if err != nil {
				receipt.State, receipt.Failed, receipt.FailedToSource = "stopped", name, fromSide == 1
				if errors.Is(err, ErrWriteUnconfirmed) {
					receipt.State = "unconfirmed"
				}
				return plan, receipt, err
			}
			receipt.Copied = append(receipt.Copied, SyncCopy{Name: name, SHA256: hash, ToSource: fromSide == 1})
		}
	}
	receipt.State = "completed"
	return plan, receipt, nil
}
