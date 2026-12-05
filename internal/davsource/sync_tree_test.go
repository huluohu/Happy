package davsource

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestRecursiveSyncReviewsWholeTreeAndRestoresEmptyFolders(t *testing.T) {
	ctx := t.Context()
	join := func(folder []string) string { return strings.Join(folder, "/") }
	left := map[string][]Entry{
		"":         {{Name: "资料", Directory: true}, {Name: "同名", ETag: `"same"`}},
		"资料":       {{Name: "年度 Q4", Directory: true}, {Name: "文件.txt", ETag: `"two"`}, {Name: "空目录", Directory: true}},
		"资料/年度 Q4": {{Name: "明细.txt", ETag: `"one"`}},
		"资料/空目录":   {},
	}
	right := map[string][]Entry{
		"":   {{Name: "资料", Directory: true}, {Name: "同名", ETag: `"independent"`}, {Name: "远端", Directory: true}},
		"资料": {},
	}
	var effects []string
	var reads []string
	linked := func(m map[string][]Entry) func(context.Context, []string) ([]Entry, error) {
		return func(_ context.Context, p []string) ([]Entry, error) {
			rows, ok := m[join(p)]
			if !ok {
				return nil, errors.New("unexpected subtree")
			}
			return rows, nil
		}
	}
	ops := TreeSyncOperations{
		Depth: 3, Check: func() error { return nil }, Source: linked(left), Target: linked(right),
		Fetch: func(_ context.Context, p []string, e Entry, _ int64, w io.Writer) error {
			reads = append(reads, join(p)+"/"+e.Name)
			_, err := io.WriteString(w, e.ETag)
			return err
		},
		Mkdir: func(_ context.Context, p []string, x string) error {
			if len(reads) != 2 {
				t.Fatal("MKCOL before all versions were staged")
			}
			effects = append(effects, "mkdir "+join(p)+"/"+x)
			return nil
		},
		Create: func(_ context.Context, p []string, x string, b []byte) error {
			effects = append(effects, "put "+join(p)+"/"+x+"="+string(b))
			return nil
		},
	}
	preview, _, err := SyncMissingTree(ctx, "selection", "", ops)
	if err != nil || len(effects) != 0 || len(reads) != 0 || !preview.Recursive ||
		!reflect.DeepEqual(preview.CreateDirectories, []string{"资料/年度 Q4", "资料/空目录"}) ||
		len(preview.Missing) != 2 || !reflect.DeepEqual(preview.Occupied, []string{"同名"}) {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	original := left["资料/年度 Q4"][0]
	left["资料/年度 Q4"][0].ETag = `"updated"`
	if _, _, err := SyncMissingTree(ctx, "selection", preview.Digest, ops); !errors.Is(err, ErrRevisionChanged) || len(effects) != 0 {
		t.Fatalf("stale nested input: %v", err)
	}
	left["资料/年度 Q4"][0] = original
	_, receipt, err := SyncMissingTree(ctx, "selection", preview.Digest, ops)
	want := []string{"mkdir 资料/年度 Q4", "mkdir 资料/空目录", `put 资料/年度 Q4/明细.txt="one"`, `put 资料/文件.txt="two"`}
	if err != nil || receipt.State != "completed" || !reflect.DeepEqual(effects, want) ||
		!reflect.DeepEqual(receipt.CreatedDirectories, preview.CreateDirectories) || len(receipt.Copied) != 2 {
		t.Fatalf("apply: %+v %v %v", receipt, effects, err)
	}
}

func TestRecursiveSyncRejectsAliasAndTypeConflictBeforeReadingFiles(t *testing.T) {
	for _, target := range []Entry{{Name: "目录", ETag: `"wrong-type"`}, {Name: "images", Directory: true}} {
		proposed := "目录"
		if target.Name == "images" {
			proposed = "Images"
		}
		never := func() { t.Fatal("unsafe tree caused a data effect") }
		op := TreeSyncOperations{
			Depth: 3, Check: func() error { return nil },
			Source: func(_ context.Context, p []string) ([]Entry, error) {
				return []Entry{{Name: proposed, Directory: true}}, nil
			},
			Target: func(_ context.Context, p []string) ([]Entry, error) { return []Entry{target}, nil },
			Fetch:  func(context.Context, []string, Entry, int64, io.Writer) error { never(); return nil },
			Mkdir:  func(context.Context, []string, string) error { never(); return nil },
			Create: func(context.Context, []string, string, []byte) error { never(); return nil },
		}
		if _, _, err := SyncMissingTree(t.Context(), "source", "", op); !errors.Is(err, ErrSnapshotIneligible) {
			t.Fatalf("conflict was not fenced: %v", err)
		}
	}
}

func TestRecursiveSyncRechecksTargetAfterStagingAndKeepsTheOriginal(t *testing.T) {
	var occupied bool
	ctx := t.Context()
	never := func() { t.Fatal("a target change permitted an effect") }
	op := TreeSyncOperations{
		Depth: 4, Check: func() error { return nil },
		Source: func(_ context.Context, p []string) ([]Entry, error) {
			return []Entry{{Name: "keep", ETag: `"approved"`}}, nil
		},
		Target: func(_ context.Context, p []string) ([]Entry, error) {
			if occupied {
				return []Entry{{Name: "keep", ETag: `"concurrent"`}}, nil
			}
			return []Entry{}, nil
		},
		Fetch: func(_ context.Context, _ []string, _ Entry, _ int64, w io.Writer) error {
			occupied = true
			_, err := io.WriteString(w, "source")
			return err
		},
		Mkdir:  func(context.Context, []string, string) error { never(); return nil },
		Create: func(context.Context, []string, string, []byte) error { never(); return nil },
	}
	preview, _, err := SyncMissingTree(ctx, "root", "", op)
	if err != nil {
		t.Fatal(err)
	}
	if _, receipt, err := SyncMissingTree(ctx, "root", preview.Digest, op); !errors.Is(err, ErrRevisionChanged) || receipt.State != "not_applied" || !occupied {
		t.Fatalf("old plan was not rejected: %+v, %v", receipt, err)
	}
}

func TestRecursiveSyncDepthLimitHasNoEffects(t *testing.T) {
	op := TreeSyncOperations{
		Depth: 1, Check: func() error { return nil },
		Source: func(_ context.Context, p []string) ([]Entry, error) {
			return []Entry{{Name: "nested", Directory: true}}, nil
		},
		Target: func(_ context.Context, p []string) ([]Entry, error) { return []Entry{}, nil },
		Fetch: func(context.Context, []string, Entry, int64, io.Writer) error {
			t.Fatal("fetch above depth cap")
			return nil
		},
		Mkdir:  func(context.Context, []string, string) error { t.Fatal("mkdir above depth cap"); return nil },
		Create: func(context.Context, []string, string, []byte) error { t.Fatal("put above depth cap"); return nil },
	}
	if _, _, err := SyncMissingTree(t.Context(), "root", "", op); !errors.Is(err, ErrSnapshotIneligible) {
		t.Fatal("nested source was not bounded", err)
	}
}

func TestRecursiveSyncRejectsCompatibilityDotAliases(t *testing.T) {
	for _, alias := range []string{"．", "．．", "folder．", "％2ｆ"} {
		if treeSyncName(Entry{Name: alias, Directory: true}) {
			t.Errorf("compatibility dot allowed: %q", alias)
		}
	}
}

func TestRecursivePairStagesBothDirectionsAndReportsOnlyConfirmedPaths(t *testing.T) {
	makeSide := func(label, name string) func(context.Context, []string) ([]Entry, error) {
		return func(_ context.Context, folder []string) ([]Entry, error) {
			if len(folder) == 0 {
				return []Entry{{Name: label, Directory: true}, {Name: "collision", ETag: `"different"`}}, nil
			}
			if len(folder) == 1 && folder[0] == label {
				return []Entry{{Name: name, ETag: `"version"`}, {Name: "empty", Directory: true}}, nil
			}
			if len(folder) == 2 && folder[0] == label && folder[1] == "empty" {
				return []Entry{}, nil
			}
			t.Fatalf("loaded absent path: %q", folder)
			return nil, nil
		}
	}
	var effects []string
	staged := 0
	fetch := func(_ context.Context, p []string, e Entry, _ int64, w io.Writer) error {
		staged++
		_, er := io.WriteString(w, strings.Join(p, "/")+"/"+e.Name)
		return er
	}
	effect := func(side string) func(context.Context, []string, string) error {
		return func(_ context.Context, p []string, n string) error {
			if staged != 2 {
				t.Fatal("directory was written before both downloads")
			}
			effects = append(effects, side+" mkdir "+syncTreePath(p, n))
			return nil
		}
	}
	store := func(side string) func(context.Context, []string, string, []byte) error {
		return func(_ context.Context, p []string, n string, b []byte) error {
			if string(b) != syncTreePath(p, n) {
				t.Fatal("incorrect staged content")
			}
			effects = append(effects, side+" put "+string(b))
			if side == "source" {
				return ErrWriteUnconfirmed
			}
			return nil
		}
	}
	op := TreeSyncOperations{Depth: 4, Check: func() error { return nil }, Source: makeSide("甲", "a.txt"), Target: makeSide("乙", "b.txt"),
		Fetch: fetch, Mkdir: effect("target"), Create: store("target"), Reverse: &TreeSyncReverseOperations{Fetch: fetch, Mkdir: effect("source"), Create: store("source")}}
	legacy := op
	legacy.Reverse = nil
	prior, _, e := SyncMissingTree(t.Context(), "two-way", "", legacy)
	if e != nil || prior.Digest != "40033351d2b4f46520f2d1162193213d11c9fc2a299e37a81be827a6129200c3" {
		t.Fatal("existing one-way on-disk plan digest changed", prior, e)
	}
	plan, _, e := SyncMissingTree(t.Context(), "two-way", "", op)
	if e != nil || !plan.Bidirectional || !plan.Recursive || len(effects) != 0 || staged != 0 ||
		!reflect.DeepEqual(plan.CreateDirectories, []string{"甲", "甲/empty"}) ||
		!reflect.DeepEqual(plan.ReverseDirectories, []string{"乙", "乙/empty"}) ||
		len(plan.Missing) != 1 || len(plan.ReverseMissing) != 1 || !reflect.DeepEqual(plan.Occupied, []string{"collision"}) {
		t.Fatalf("recursive pair review: %+v %v", plan, e)
	}
	_, receipt, e := SyncMissingTree(t.Context(), "two-way", plan.Digest, op)
	if !errors.Is(e, ErrWriteUnconfirmed) || receipt.State != "unconfirmed" || receipt.Failed != "乙/b.txt" || !receipt.FailedToSource || receipt.FailedDirectory ||
		len(receipt.Copied) != 1 || len(receipt.CreatedToSource) != 2 || len(receipt.CreatedDirectories) != 2 ||
		!reflect.DeepEqual(effects, []string{"target mkdir 甲", "target mkdir 甲/empty", "source mkdir 乙", "source mkdir 乙/empty", "target put 甲/a.txt", "source put 乙/b.txt"}) {
		t.Fatalf("incomplete bidirectional receipt: %+v %v %v", receipt, e, effects)
	}
}
