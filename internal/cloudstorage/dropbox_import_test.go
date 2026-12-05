package cloudstorage

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"
)

func TestDropboxImportApprovalIsBoundToExactScopeAndSingleUse(t *testing.T) {
	now := time.Now()
	c := &BrowserConnection{provider: "dropbox", clock: func() time.Time { return now }}
	lease := func() *browserLease {
		ctx, cancel := context.WithCancel(context.Background())
		return &browserLease{reader: &DropboxCatalog{}, ctx: ctx, cancel: cancel, owner: "owner", expires: now.Add(time.Hour)}
	}
	c.lease = lease()
	want := sha256.Sum256([]byte("exact approved file + revision + local destination"))
	other := sha256.Sum256([]byte("changed local destination"))
	callback := func(context.Context, []Download) error {
		t.Fatal("empty request contacted source or touched destination")
		return nil
	}
	attempt := func(owner, ticket string, proof [32]byte) error {
		return c.WithDropboxImport(context.Background(), owner, ticket, proof, nil, callback)
	}
	makeTicket := func() string {
		key, e := c.PrepareDropboxImport("owner", want)
		if e != nil {
			t.Fatal(e)
		}
		return key
	}
	key := makeTicket()
	if attempt("other", key, want) == nil {
		t.Fatal("another owner consumed approval")
	}
	if attempt("owner", key, other) == nil || attempt("owner", key, want) == nil {
		t.Fatal("accepted modified or already consumed approval")
	}
	key = makeTicket()
	if e := attempt("owner", key, want); e != nil {
		t.Fatal(e)
	}
	if attempt("owner", key, want) == nil {
		t.Fatal("token replay")
	}
	key = makeTicket()
	c.lease.cancel()
	c.lease = lease()
	defer c.lease.cancel()
	if attempt("owner", key, want) == nil {
		t.Fatal("previous lease approved")
	}
	key = makeTicket()
	now = now.Add(3 * time.Minute)
	if attempt("owner", key, want) == nil {
		t.Fatal("expired approval accepted")
	}
}
