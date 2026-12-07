package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"happy.local/happy/internal/acmeissuer"
)

func TestOwnedDNS01PrivateJournalBoundPath(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := openLocalPrivateInputRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	f, e := root.OpenFile(ownedDNS01JournalName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	j := ownedDNS01Journal{root: root, f: f, inode: info}
	ctx := context.Background()
	if _, e = j.Load(ctx); e != nil {
		t.Fatal(e)
	}
	if e = j.Save(ctx, acmeissuer.Record{ID: "owned-op", Phase: "intent"}); e != nil {
		t.Fatal(e)
	}
	name := filepath.Join(dir, ownedDNS01JournalName)
	raw, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	raw[0] ^= 1
	if e = os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if j.valid() == nil || j.Save(ctx, acmeissuer.Record{ID: "owned-op", Phase: "dns-add-intent"}) == nil {
		t.Fatal("unsafe or stale journal accepted")
	}
}

func TestOwnedDNS01ProfileRejectsDuplicateOrUnknown(t *testing.T) {
	for _, raw := range []string{`{"name":"a","name":"b"}`, `{"Name":"a"}`, `{"version":1,"extra":2}`, `{"version":1,"name":null}`} {
		if _, e := decodeOwnedDNS01([]byte(raw)); e == nil {
			t.Fatal("admitted invalid profile")
		}
	}
}
