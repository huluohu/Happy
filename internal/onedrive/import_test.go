package onedrive

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

func TestOneDriveImportReviewBindsExactSessionLeaseAndRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Connection{active: &currentGrant{owner: "owner", ctx: ctx, cancel: cancel}}
	proof := sha256.Sum256([]byte("source photo, signed revision and original target"))
	changed := sha256.Sum256([]byte("same source, changed target"))
	item := Entry{ID: "receipt", Name: "local.txt", Revision: exportRevision("live-revision")}
	try := func(session, ticket string, h [32]byte) error {
		return c.WithFileImport(context.Background(), "owner", session, ticket, h, "source", item, func(context.Context, cloudstorage.Download) error {
			t.Fatal("unevaluated approval accessed provider")
			return nil
		})
	}
	issue := func() string {
		k, e := c.PrepareFileImport("owner", "origin-session", proof)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	ticket := issue()
	if e := try("another-session", ticket, proof); !errors.Is(e, ErrDisconnected) {
		t.Fatal("different session", e)
	}
	if e := try("origin-session", ticket, changed); !errors.Is(e, ErrConsent) {
		t.Fatal("different request", e)
	}
	if e := try("origin-session", ticket, proof); !errors.Is(e, ErrDisconnected) {
		t.Fatal("consumed approval reused", e)
	}
	ticket = issue()
	c.active.importReview.expires = time.Now().Add(-time.Minute)
	if e := try("origin-session", ticket, proof); !errors.Is(e, ErrConsent) {
		t.Fatal("expired review", e)
	}
	ticket = issue()
	c.active = &currentGrant{owner: "owner", ctx: ctx, cancel: cancel}
	if e := try("origin-session", ticket, proof); !errors.Is(e, ErrDisconnected) {
		t.Fatal("review from previous grant", e)
	}
}
