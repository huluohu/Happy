package davsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
)

func TestConflictBatchBoundsOriginalsBeforeAnyWrite(t *testing.T) {
	pairs := make([]SyncConflictNames, MaxSyncConflictPairs)
	listing := make([]Entry, len(pairs))
	for i := range pairs {
		pairs[i] = SyncConflictNames{fmt.Sprintf("orig%d", i), fmt.Sprintf("forward%d", i), fmt.Sprintf("reverse%d", i)}
		listing[i] = Entry{Name: pairs[i].Original, ETag: `"original"`}
	}
	list := func(context.Context) ([]Entry, error) { return listing, nil }
	var read, writes int
	fetch := func(_ context.Context, _ Entry, limit int64, into io.Writer) error {
		read++
		if read == 5 {
			if limit != 1 {
				t.Fatalf("expected exhausted aggregate budget, passed %d bytes to fetch", limit)
			}
			return ErrSize
		}
		if limit != MaxNativeCreateBytes {
			t.Fatalf("expected individual limit for original %d, got %d", read, limit)
		}
		chunk := make([]byte, 32<<10)
		chunk[0] = byte(read)
		for n := 0; n < MaxNativeCreateBytes; n += len(chunk) {
			if _, err := into.Write(chunk); err != nil {
				return err
			}
		}
		return nil
	}
	create := func(context.Context, string, []byte) error { writes++; return nil }
	op := SyncOperations{Check: func() error { return nil }, Source: list, Target: list, Fetch: fetch, Create: create,
		Reverse: &SyncReverseOperations{Fetch: fetch, Create: create}}
	_, receipt, err := PreserveSyncConflictBatch(t.Context(), "test", "not-approved", pairs, op)
	if !errors.Is(err, ErrSize) || writes != 0 || read != 5 || receipt.State != "not_applied" {
		t.Fatalf("over-budget batch touched the target or reported an ambiguous result: %d %d %+v, %v", read, writes, receipt, err)
	}
}
