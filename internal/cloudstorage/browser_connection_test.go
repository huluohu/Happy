package cloudstorage

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBrowserConnectionBindsOwnerFolderAndClearsOnDisconnect(t *testing.T) {
	now := time.Now()
	c := &BrowserConnection{provider: "baidu", folder: "/approved", clock: func() time.Time { return now }}
	c.open = func(owner string, at time.Time) (string, *regionalConsent, error) {
		state, _, h, e := newRegionalConsent("baidu", owner, at, false)
		return state, h, e
	}
	calls := 0
	c.exchange = func(_ context.Context, h *regionalConsent, owner, state, code string, at time.Time) (ephemeralGoogleGrant, error) {
		_, ok := h.consume("baidu", owner, state, at)
		if !ok || code != "code" {
			return ephemeralGoogleGrant{}, ErrInvalid
		}
		calls++
		return ephemeralGoogleGrant{token: "token", expires: now.Add(time.Hour)}, nil
	}
	c.reader = func(token string) (BinaryReader, error) {
		if token != "token" {
			return nil, ErrInvalid
		}
		return fixtureRegionalReader{}, nil
	}
	ctx := context.Background()
	start, e := c.Begin("owner")
	if e != nil || start.Folder != "/approved" {
		t.Fatal(start, e)
	}
	if e = c.Complete(ctx, "other", start.URL, "code"); !errors.Is(e, ErrInvalid) || calls != 0 {
		t.Fatal(e, calls)
	}
	if e = c.Complete(ctx, "owner", start.URL, "code"); e != nil || calls != 1 {
		t.Fatal(e, calls)
	}
	if _, e = c.List(ctx, "other"); e == nil {
		t.Fatal("other session listed")
	}
	cat, e := c.List(ctx, "owner")
	if e != nil || len(cat.Entries) != 1 {
		t.Fatal(cat, e)
	}
	c.Disconnect("other")
	if _, e = c.List(ctx, "owner"); e != nil {
		t.Fatal(e)
	}
	c.Disconnect("owner")
	if _, e = c.Download(ctx, "owner", "42"); e == nil || c.Status("owner").Connected {
		t.Fatal("disconnect failed")
	}
	if e = c.Complete(ctx, "owner", start.URL, "code"); e == nil || calls != 1 {
		t.Fatal("callback replay", e, calls)
	}
}

type fixtureRegionalReader struct{}

func (fixtureRegionalReader) Features() Features {
	return Features{Catalog: true, VerifiedBinaryDownload: true}
}
func (fixtureRegionalReader) List(context.Context) (Catalog, error) {
	return Catalog{Coverage: AuthorizedSubset, Entries: []Entry{{ID: "42"}}}, nil
}
func (fixtureRegionalReader) Download(context.Context, string) (Download, error) {
	return Download{Data: []byte("test")}, nil
}
