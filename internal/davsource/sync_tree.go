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

const (
	maxTreeDirs  = 24
	maxTreeDepth = 4
	maxTreePath  = 512
)

type TreeSyncReverseOperations struct {
	Fetch  func(context.Context, []string, Entry, int64, io.Writer) error
	Mkdir  func(context.Context, []string, string) error
	Create func(context.Context, []string, string, []byte) error
}

type TreeSyncOperations struct {
	Reverse        *TreeSyncReverseOperations
	Check          func() error
	Source, Target func(context.Context, []string) ([]Entry, error)
	Fetch          func(context.Context, []string, Entry, int64, io.Writer) error
	Mkdir          func(context.Context, []string, string) error
	Create         func(context.Context, []string, string, []byte) error
	// Depth bounds additional collections beyond both selected roots.
	Depth int
}

type syncTreeListing struct {
	Folder         string
	Source, Target []Entry
	Paired         bool
	ReverseOnly    bool `json:"reverseOnly,omitempty"`
}

func syncTreePath(folder []string, leaf string) string {
	if len(folder) == 0 {
		return leaf
	}
	return strings.Join(folder, "/") + "/" + leaf
}

func splitSyncTreePath(path string) ([]string, string) {
	parts := strings.Split(path, "/")
	return parts[:len(parts)-1], parts[len(parts)-1]
}

func treeSyncName(e Entry) bool {
	normalized := norm.NFKC.String(e.Name)
	if !listSegment(e.Name) || !listSegment(normalized) ||
		strings.HasSuffix(normalized, ".") || strings.TrimSpace(normalized) != normalized ||
		ambiguousSegment.MatchString(normalized) || ambiguousSegment.MatchString(e.Name) {
		return false
	}
	// Same portable names for directories and files. A directory itself never
	// needs to carry an ETag because its complete relevant listing is sealed.
	e.Directory = false
	e.ETag = `"path-check"`
	_, _, err := PlanSnapshot([]Entry{e})
	return err == nil
}

// SyncMissingTree is the create-only recursive mode. Nested
// paths are relative to the approved roots, never accepted as complete URLs.
func SyncMissingTree(ctx context.Context, binding, expected string, op TreeSyncOperations) (SyncPlan, SyncReceipt, error) {
	no := SyncReceipt{State: "not_applied", Copied: []SyncCopy{}}
	if ctx == nil || binding == "" || len(binding) > 8192 || op.Check == nil || op.Source == nil ||
		op.Target == nil || op.Fetch == nil || op.Mkdir == nil || op.Create == nil || op.Depth < 0 || op.Depth > maxTreeDepth || op.Reverse != nil && (op.Reverse.Fetch == nil || op.Reverse.Mkdir == nil || op.Reverse.Create == nil) {
		return SyncPlan{}, no, ErrInput
	}
	check := func() error {
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		return op.Check()
	}
	snapshot := func() (SyncPlan, error) {
		plan := SyncPlan{Recursive: true, Bidirectional: op.Reverse != nil, Missing: []Entry{}, Occupied: []string{}}
		fold := cases.Fold()
		key := func(s string) string { return fold.String(norm.NFKC.String(s)) }
		load := func(read func(context.Context, []string) ([]Entry, error), dir []string) ([]Entry, error) {
			if e := check(); e != nil {
				return nil, e
			}
			rows, e := read(ctx, dir)
			if e != nil {
				return nil, e
			}
			if len(rows) > 512 {
				return nil, ErrSnapshotIneligible
			}
			if len(rows) == 0 {
				return []Entry{}, nil
			}
			return orderedDAVEntries(rows), nil
		}
		type walkJob struct {
			dir         []string
			left, right bool
		}
		jobs := []walkJob{{[]string{}, true, true}}
		rows := make([]syncTreeListing, 0, maxTreeDirs+1)
		var fileCount int
		index := func(v []Entry) (map[string]Entry, error) {
			byName := make(map[string]Entry, len(v))
			for _, r := range v {
				k := key(r.Name)
				if _, exists := byName[k]; exists {
					return nil, ErrSnapshotIneligible
				}
				byName[k] = r
			}
			return byName, nil
		}
		for i := 0; i < len(jobs); i++ {
			job := jobs[i]
			from, to := []Entry{}, []Entry{}
			var e error
			if job.left {
				from, e = load(op.Source, job.dir)
				if e != nil {
					return SyncPlan{}, e
				}
			}
			if job.right {
				to, e = load(op.Target, job.dir)
				if e != nil {
					return SyncPlan{}, e
				}
			}
			rows = append(rows, syncTreeListing{Folder: strings.Join(job.dir, "/"), Source: from, Target: to, Paired: job.right, ReverseOnly: !job.left})
			targets, e := index(to)
			if e != nil {
				return SyncPlan{}, e
			}
			sources, e := index(from)
			if e != nil {
				return SyncPlan{}, e
			}
			consider := func(r Entry, peer Entry, present, reverse bool) error {
				rel := syncTreePath(job.dir, r.Name)
				if !treeSyncName(r) || len(rel) > maxTreePath || present && (peer.Name != r.Name || peer.Directory != r.Directory) {
					return ErrSnapshotIneligible
				}
				if r.Directory {
					if len(job.dir) >= op.Depth || len(jobs) > maxTreeDirs {
						return ErrSnapshotIneligible
					}
					full := append(slices.Clone(job.dir), r.Name)
					jobs = append(jobs, walkJob{dir: full, left: !reverse || present, right: reverse || present})
					if !present {
						if reverse {
							plan.ReverseDirectories = append(plan.ReverseDirectories, rel)
						} else {
							plan.CreateDirectories = append(plan.CreateDirectories, rel)
						}
					}
					return nil
				}
				fileCount++
				if fileCount > snapshotMaxFiles {
					return ErrSnapshotIneligible
				}
				if present {
					plan.Occupied = append(plan.Occupied, rel)
					return nil
				}
				if !StrongETag(r.ETag) {
					return ErrSnapshotIneligible
				}
				r.Name = rel
				if reverse {
					plan.ReverseMissing = append(plan.ReverseMissing, r)
				} else {
					plan.Missing = append(plan.Missing, r)
				}
				return nil
			}
			for _, r := range from {
				peer, present := targets[key(r.Name)]
				if e = consider(r, peer, present, false); e != nil {
					return SyncPlan{}, e
				}
			}
			if op.Reverse != nil {
				for _, r := range to {
					if _, present := sources[key(r.Name)]; present {
						continue
					}
					if e = consider(r, Entry{}, false, true); e != nil {
						return SyncPlan{}, e
					}
				}
			}
		}
		version := 3
		if op.Reverse != nil {
			version = 4
		}
		canonical, e := json.Marshal(struct {
			Version, Depth int
			Binding        string
			Rows           []syncTreeListing
		}{version, op.Depth, binding, rows})
		if e != nil {
			return SyncPlan{}, ErrInput
		}
		h := sha256.Sum256(canonical)
		plan.Digest = hex.EncodeToString(h[:])
		slices.SortFunc(plan.Missing, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
		slices.SortFunc(plan.ReverseMissing, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
		slices.Sort(plan.Occupied)
		encoded, e := json.Marshal(plan)
		if e != nil || len(encoded) > 42<<10 {
			return SyncPlan{}, ErrSnapshotIneligible
		}
		return plan, check()
	}
	plan, e := snapshot()
	if e != nil || expected == "" {
		return plan, no, e
	}
	if expected != plan.Digest {
		return plan, no, ErrRevisionChanged
	}
	allFiles := append(slices.Clone(plan.Missing), plan.ReverseMissing...)
	staged := make([][]byte, 0, len(allFiles))
	defer func() {
		for _, b := range staged {
			clear(b)
		}
	}()
	remaining := snapshotMaxBytes
	for i, file := range allFiles {
		if e = check(); e != nil {
			return plan, no, e
		}
		parent, name := splitSyncTreePath(file.Name)
		file.Name = name
		limit := min(remaining, DefaultNativeDownloadLimit)
		if limit < 1 {
			return plan, no, ErrSize
		}
		var raw bytes.Buffer
		fetch := op.Fetch
		if i >= len(plan.Missing) {
			fetch = op.Reverse.Fetch
		}
		e = fetch(ctx, parent, file, limit, &raw)
		if e != nil || int64(raw.Len()) > limit {
			clear(raw.Bytes())
			if e == nil {
				e = ErrSize
			}
			return plan, no, e
		}
		remaining -= int64(raw.Len())
		staged = append(staged, raw.Bytes())
	}
	current, e := snapshot()
	if e != nil {
		return plan, no, e
	}
	if current.Digest != plan.Digest {
		return plan, no, ErrRevisionChanged
	}
	receipt := no
	stop := func(path string, dir, reverse bool, err error) (SyncPlan, SyncReceipt, error) {
		receipt.Failed, receipt.FailedDirectory, receipt.FailedToSource, receipt.State = path, dir, reverse, "stopped"
		if errors.Is(err, ErrWriteUnconfirmed) {
			receipt.State = "unconfirmed"
		}
		return plan, receipt, err
	}
	dirs := append(slices.Clone(plan.CreateDirectories), plan.ReverseDirectories...)
	for i, path := range dirs {
		reverse := i >= len(plan.CreateDirectories)
		parent, name := splitSyncTreePath(path)
		if e = check(); e != nil {
			return stop(path, true, reverse, e)
		}
		mkdir := op.Mkdir
		if reverse {
			mkdir = op.Reverse.Mkdir
		}
		if e = mkdir(ctx, parent, name); e != nil {
			return stop(path, true, reverse, e)
		}
		if reverse {
			receipt.CreatedToSource = append(receipt.CreatedToSource, path)
		} else {
			receipt.CreatedDirectories = append(receipt.CreatedDirectories, path)
		}
	}
	for i, file := range allFiles {
		reverse := i >= len(plan.Missing)
		parent, name := splitSyncTreePath(file.Name)
		if e = check(); e != nil {
			return stop(file.Name, false, reverse, e)
		}
		create := op.Create
		if reverse {
			create = op.Reverse.Create
		}
		if e = create(ctx, parent, name, staged[i]); e != nil {
			return stop(file.Name, false, reverse, e)
		}
		h := sha256.Sum256(staged[i])
		receipt.Copied = append(receipt.Copied, SyncCopy{Name: file.Name, SHA256: hex.EncodeToString(h[:]), ToSource: reverse})
	}
	receipt.State = "completed"
	return plan, receipt, nil
}
