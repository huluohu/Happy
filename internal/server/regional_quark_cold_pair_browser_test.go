package server

import (
	"context"
	"os"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

func (f *ownedQuarkBrowserFixture) verifyQuarkCopiedJournalRefused(t *testing.T) {
	t.Helper()
	w := f.writer
	copied := alipanCopyJournal(t, w.dir)
	never := func(context.Context, string, string, *os.Root) (string, []byte, error) {
		t.Error("failed copied journal issued a fixture call")
		return "", nil, cloudstorage.ErrScope
	}
	provider, e := cloudstorage.NewQuarkOwnedWriteBrowser(ownedQuarkFolder, "隔离交付目录", f.scratch, nil, never, copied, w.identity, "owned-quark-test", w.pinned, w.peer(t))
	if e == nil || provider != nil {
		t.Fatal("independent state copy acquired new write authority")
	}
}
