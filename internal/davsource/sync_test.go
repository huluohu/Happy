package davsource

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestSyncMissingStagesBeforeWritesAndNeverOverwrites(t *testing.T) {
	source := []Entry{{Name: "新.txt", ETag: `"1"`}, {Name: "shared.txt", ETag: `"1"`}, {Name: "folder", Directory: true}}
	target := []Entry{{Name: "SHARED.txt", ETag: `"old"`}}
	writes := 0
	changed := false
	next := func(context.Context) ([]Entry, error) { return source, nil }
	occupied := func(context.Context) ([]Entry, error) { return target, nil }
	ops := SyncOperations{
		Check:  func() error { return nil },
		Source: next, Target: occupied,
		Fetch: func(_ context.Context, e Entry, _ int64, w io.Writer) error {
			if e.Name != "新.txt" {
				t.Fatalf("looked up occupied %q", e.Name)
			}
			if changed {
				return ErrRevisionChanged
			}
			_, err := io.WriteString(w, "\x00精确\xff")
			return err
		},
		Create: func(_ context.Context, name string, p []byte) error {
			writes++
			if name != "新.txt" || string(p) != "\x00精确\xff" {
				t.Fatal("wrong write")
			}
			return ErrFileExists
		},
	}
	ctx := context.Background()
	plan, _, err := SyncMissing(ctx, "source→target", "", ops)
	if err != nil || len(plan.Missing) != 1 || len(plan.Occupied) != 1 || plan.Occupied[0] != "shared.txt" || plan.Subdirectories != 1 || writes != 0 {
		t.Fatalf("bad preview: %#v, %v", plan, err)
	}
	_, _, err = SyncMissing(ctx, "source→target", strings.Repeat("a", 64), ops)
	if !errors.Is(err, ErrRevisionChanged) || writes != 0 {
		t.Fatal("unapproved write", err, writes)
	}
	changed = true
	_, _, err = SyncMissing(ctx, "source→target", plan.Digest, ops)
	if !errors.Is(err, ErrRevisionChanged) || writes != 0 {
		t.Fatal("stale read wrote", err, writes)
	}
	changed = false
	_, receipt, err := SyncMissing(ctx, "source→target", plan.Digest, ops)
	if !errors.Is(err, ErrFileExists) || receipt.Failed != "新.txt" || len(receipt.Copied) != 0 || writes != 1 {
		t.Fatalf("wrong accounting: %+v %v", receipt, err)
	}
}

func TestSyncMissingPreservesOnlyConfirmedCopiesInPartialReceipt(t *testing.T) {
	rows := []Entry{{Name: "z.bin", ETag: `"2"`}, {Name: "a.bin", ETag: `"1"`}}
	writes := []string{}
	op := SyncOperations{
		Check:  func() error { return nil },
		Source: func(context.Context) ([]Entry, error) { return rows, nil },
		Target: func(context.Context) ([]Entry, error) { return nil, nil },
		Fetch: func(_ context.Context, e Entry, _ int64, w io.Writer) error {
			_, err := io.WriteString(w, e.Name+"-fixture")
			return err
		},
		Create: func(_ context.Context, name string, _ []byte) error {
			writes = append(writes, name)
			if name == "z.bin" {
				return ErrWriteUnconfirmed
			}
			return nil
		},
	}
	plan, _, err := SyncMissing(t.Context(), "pair", "", op)
	if err != nil {
		t.Fatal(err)
	}
	_, r, err := SyncMissing(t.Context(), "pair", plan.Digest, op)
	if !errors.Is(err, ErrWriteUnconfirmed) || len(writes) != 2 || r.State != "unconfirmed" ||
		r.Failed != "z.bin" || len(r.Copied) != 1 || r.Copied[0].Name != "a.bin" || len(r.Copied[0].SHA256) != 64 {
		t.Fatalf("partial receipt: %+v %v (%v)", r, err, writes)
	}
}

func TestSyncBothWaysStagesWholePairPreservesNamesAndReportsDirection(t *testing.T) {
	a := []Entry{{Name: "a.txt", ETag: `"a"`}, {Name: "Shared.txt", ETag: `"left"`}}
	b := []Entry{{Name: "b.txt", ETag: `"b"`}, {Name: "SHARED.txt", ETag: `"right"`}}
	writes := []string{}
	list := func(rows *[]Entry) func(context.Context) ([]Entry, error) {
		return func(context.Context) ([]Entry, error) { return *rows, nil }
	}
	fetch := func(_ context.Context, e Entry, _ int64, w io.Writer) error {
		_, err := io.WriteString(w, e.Name)
		return err
	}
	revoked := false
	op := SyncOperations{Check: func() error { return nil }, Source: list(&a), Target: list(&b), Fetch: fetch,
		Create: func(_ context.Context, n string, _ []byte) error { writes = append(writes, "to-B:"+n); return nil },
		Reverse: &SyncReverseOperations{
			Fetch: func(ctx context.Context, e Entry, n int64, w io.Writer) error {
				if revoked {
					return ErrRevisionChanged
				}
				return fetch(ctx, e, n, w)
			},
			Create: func(_ context.Context, n string, _ []byte) error {
				writes = append(writes, "to-A:"+n)
				return ErrWriteUnconfirmed
			},
		},
	}
	p, _, err := SyncMissing(t.Context(), "both", "", op)
	if err != nil || !p.Bidirectional || len(p.Missing) != 1 || p.Missing[0].Name != "a.txt" || len(p.ReverseMissing) != 1 || p.ReverseMissing[0].Name != "b.txt" || len(p.Occupied) != 1 || len(writes) != 0 {
		t.Fatalf("incorrect review: %+v %v", p, err)
	}
	revoked = true
	if _, _, e := SyncMissing(t.Context(), "both", p.Digest, op); !errors.Is(e, ErrRevisionChanged) || len(writes) != 0 {
		t.Fatalf("stale reverse failed whole-pair preflight: %v %v", e, writes)
	}
	revoked = false
	_, resp, err := SyncMissing(t.Context(), "both", p.Digest, op)
	if !errors.Is(err, ErrWriteUnconfirmed) || strings.Join(writes, ",") != "to-B:a.txt,to-A:b.txt" || resp.State != "unconfirmed" ||
		len(resp.Copied) != 1 || resp.Copied[0].Name != "a.txt" || resp.Copied[0].ToSource || resp.Failed != "b.txt" || !resp.FailedToSource {
		t.Fatalf("incorrect partial receipt: %+v %v %v", resp, writes, err)
	}
	op.Reverse = nil
	if _, _, e := SyncMissing(t.Context(), "both", p.Digest, op); !errors.Is(e, ErrRevisionChanged) || len(writes) != 2 {
		t.Fatal("bidirectional digest allowed one-way apply", e)
	}
}
