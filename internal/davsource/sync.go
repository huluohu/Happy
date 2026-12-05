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
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type SyncOperations struct {
	Check          func() error
	Source, Target func(context.Context) ([]Entry, error)
	Fetch          func(context.Context, Entry, int64, io.Writer) error
	// Create must be create-only and must re-read and verify the committed bytes
	// before returning success. Distinguish precondition from unknown state.
	Create  func(context.Context, string, []byte) error
	Reverse *SyncReverseOperations
}
type SyncReverseOperations struct {
	Fetch  func(context.Context, Entry, int64, io.Writer) error
	Create func(context.Context, string, []byte) error
}

type SyncPlan struct {
	Conflicts          []SyncConflictBatchReview `json:"conflicts,omitempty"`
	Conflict           *SyncConflictReview       `json:"conflict,omitempty"`
	ReverseDirectories []string                  `json:"reverseDirectories,omitempty"`
	Recursive          bool                      `json:"recursive,omitempty"`
	CreateDirectories  []string                  `json:"createDirectories,omitempty"`
	Digest             string                    `json:"digest"`
	Missing            []Entry                   `json:"missing"`
	Occupied           []string                  `json:"occupied"`
	Subdirectories     int                       `json:"subdirectories"`
	Bidirectional      bool                      `json:"bidirectional,omitempty"`
	ReverseMissing     []Entry                   `json:"reverseMissing,omitempty"`
}

type SyncCopy struct {
	Name     string `json:"name"`
	SHA256   string `json:"sha256"`
	ToSource bool   `json:"toSource,omitempty"`
}
type SyncReceipt struct {
	CreatedToSource    []string   `json:"createdToSource,omitempty"`
	CreatedDirectories []string   `json:"createdDirectories,omitempty"`
	FailedDirectory    bool       `json:"failedDirectory,omitempty"`
	State              string     `json:"state"`
	Copied             []SyncCopy `json:"copied"`
	Failed             string     `json:"failed,omitempty"`
	FailedToSource     bool       `json:"failedToSource,omitempty"`
}

func orderedDAVEntries(v []Entry) []Entry {
	rows := slices.Clone(v)
	slices.SortFunc(rows, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return rows
}

// SyncMissing previews or applies an exact reviewed, bounded, add-only
// directory sync. It never mutates during preview or until every planned
// input has been staged and both listings have been rechecked.
func SyncMissing(ctx context.Context, binding, expected string, op SyncOperations) (SyncPlan, SyncReceipt, error) {
	receipt := SyncReceipt{State: "not_applied", Copied: []SyncCopy{}}
	var plan SyncPlan
	if ctx == nil || binding == "" || len(binding) > 8192 || op.Check == nil || op.Source == nil || op.Target == nil || op.Fetch == nil || op.Create == nil || op.Reverse != nil && (op.Reverse.Fetch == nil || op.Reverse.Create == nil) {
		return plan, receipt, ErrInput
	}
	check := func() error {
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		return op.Check()
	}
	load := func(list func(context.Context) ([]Entry, error)) ([]Entry, error) {
		if err := check(); err != nil {
			return nil, err
		}
		rows, err := list(ctx)
		return orderedDAVEntries(rows), err
	}
	src, err := load(op.Source)
	if err != nil {
		return plan, receipt, err
	}
	dest, err := load(op.Target)
	if err != nil {
		return plan, receipt, err
	}
	files, sub, err := PlanSnapshot(src)
	if err != nil {
		return plan, receipt, err
	}
	key := func(s string) string { return cases.Fold().String(norm.NFKC.String(s)) }
	seen := map[string]bool{}
	for _, entry := range dest {
		seen[key(entry.Name)] = true
	}
	plan = SyncPlan{Missing: []Entry{}, Occupied: []string{}, Subdirectories: sub}
	for _, e := range files {
		if ambiguousSegment.MatchString(e.Name) {
			return SyncPlan{}, receipt, ErrSnapshotIneligible
		}
		if seen[key(e.Name)] {
			plan.Occupied = append(plan.Occupied, e.Name)
		} else {
			plan.Missing = append(plan.Missing, e)
		}
	}
	if op.Reverse != nil {
		plan.Bidirectional = true
		back, subdirs, err := PlanSnapshot(dest)
		if err != nil {
			return SyncPlan{}, receipt, err
		}
		plan.Subdirectories += subdirs
		sourceNames, alreadyKept := map[string]bool{}, map[string]bool{}
		for _, row := range src {
			sourceNames[key(row.Name)] = true
		}
		for _, name := range plan.Occupied {
			alreadyKept[key(name)] = true
		}
		for _, row := range back {
			if ambiguousSegment.MatchString(row.Name) {
				return SyncPlan{}, receipt, ErrSnapshotIneligible
			}
			k := key(row.Name)
			if !sourceNames[k] {
				plan.ReverseMissing = append(plan.ReverseMissing, row)
			} else if !alreadyKept[k] {
				plan.Occupied = append(plan.Occupied, row.Name)
				alreadyKept[k] = true
			}
		}
		if len(plan.Missing)+len(plan.ReverseMissing) > snapshotMaxFiles {
			return SyncPlan{}, receipt, ErrSnapshotIneligible
		}
	}
	version := 1
	if plan.Bidirectional {
		version = 2
	}
	canonical, err := json.Marshal(struct {
		Version        int
		Binding        string
		Source, Target []Entry
	}{version, binding, src, dest})
	if err != nil {
		return plan, receipt, ErrInput
	}
	sum := sha256.Sum256(canonical)
	plan.Digest = hex.EncodeToString(sum[:])
	if expected == "" {
		return plan, receipt, check()
	}
	if expected != plan.Digest {
		return plan, receipt, ErrRevisionChanged
	}

	files = append(slices.Clone(plan.Missing), plan.ReverseMissing...)
	staged := make([][]byte, 0, len(files))
	defer func() {
		for _, p := range staged {
			clear(p)
		}
	}()
	remaining := snapshotMaxBytes
	for i, file := range files {
		if err := check(); err != nil {
			return plan, receipt, err
		}
		var raw bytes.Buffer
		limit := min(remaining, DefaultNativeDownloadLimit)
		if limit < 1 {
			return plan, receipt, ErrSize
		}
		fetch := op.Fetch
		if i >= len(plan.Missing) {
			fetch = op.Reverse.Fetch
		}
		err := fetch(ctx, file, limit, &raw)
		if err != nil {
			clear(raw.Bytes())
			return plan, receipt, err
		}
		if int64(raw.Len()) > limit {
			clear(raw.Bytes())
			return plan, receipt, ErrSize
		}
		staged = append(staged, raw.Bytes())
		remaining -= int64(raw.Len())
	}
	for _, side := range []struct {
		expected []Entry
		list     func(context.Context) ([]Entry, error)
	}{{src, op.Source}, {dest, op.Target}} {
		now, err := load(side.list)
		if err != nil {
			return plan, receipt, err
		}
		if !slices.Equal(now, side.expected) {
			return plan, receipt, ErrRevisionChanged
		}
	}
	if err := check(); err != nil {
		return plan, receipt, err
	}
	for i, file := range files {
		reverse := i >= len(plan.Missing)
		create := op.Create
		if reverse {
			create = op.Reverse.Create
		}
		err := check()
		if err == nil {
			err = create(ctx, file.Name, staged[i])
		}
		if err != nil {
			receipt.Failed = file.Name
			receipt.FailedToSource = reverse
			receipt.State = "stopped"
			if errors.Is(err, ErrWriteUnconfirmed) {
				receipt.State = "unconfirmed"
			}
			return plan, receipt, err
		}
		digest := sha256.Sum256(staged[i])
		receipt.Copied = append(receipt.Copied, SyncCopy{Name: file.Name, SHA256: hex.EncodeToString(digest[:]), ToSource: reverse})
	}
	receipt.State = "completed"
	return plan, receipt, nil
}
