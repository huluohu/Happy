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

type baiduBrowseGrantFixture struct {
	fixtureRegionalReader
	calls     int
	err       error
	list      func() error
	selected  *Entry
	downloads int
	produced  []byte
}

func (f *baiduBrowseGrantFixture) List(context.Context) (Catalog, error) {
	f.calls++
	if f.list != nil {
		return Catalog{}, f.list()
	}
	if f.err != nil {
		return Catalog{}, f.err
	}
	if f.selected != nil {
		return Catalog{Coverage: AuthorizedSubset, Entries: []Entry{*f.selected}}, nil
	}
	return f.fixtureRegionalReader.List(context.Background())
}

func (f *baiduBrowseGrantFixture) Download(ctx context.Context, id string) (Download, error) {
	f.downloads++
	if f.selected != nil {
		return Download{Data: f.produced}, ErrBaiduGrant
	}
	return f.fixtureRegionalReader.Download(ctx, id)
}

func TestBaiduBrowseRetiresExactRejectedGrant(t *testing.T) {
	makeLease := func(f BinaryReader) *browserLease {
		at, stop := context.WithCancel(context.Background())
		t.Cleanup(stop)
		return &browserLease{owner: "owner", reader: f, expires: time.Now().Add(time.Minute), ctx: at, cancel: stop}
	}
	t.Run("transient is retryable, provider expiry requires fresh consent", func(t *testing.T) {
		f := &baiduBrowseGrantFixture{err: ErrProvider}
		c := &BrowserConnection{provider: "baidu", clock: time.Now, lease: makeLease(f)}
		if _, err := c.List(context.Background(), "owner"); !errors.Is(err, ErrProvider) || !c.Status("owner").Connected {
			t.Fatalf("transient failure retired grant: %v", err)
		}
		f.err = ErrBaiduGrant
		if _, err := c.List(context.Background(), "owner"); !errors.Is(err, ErrBaiduGrant) || c.Status("owner").Connected {
			t.Fatalf("revoked grant still connected: %v", err)
		}
		if _, err := c.List(context.Background(), "owner"); !errors.Is(err, ErrScope) || f.calls != 2 {
			t.Fatalf("retry contacted retired provider grant: calls=%d err=%v", f.calls, err)
		}
	})
	t.Run("selected download never delivers bytes on expiry", func(t *testing.T) {
		selected := Entry{ID: "42", Name: "owned.txt", Kind: KindBinary, Bytes: 3}
		f := &baiduBrowseGrantFixture{selected: &selected, produced: []byte("abc")}
		c := &BrowserConnection{provider: "baidu", clock: time.Now, lease: makeLease(f)}
		file, err := c.DownloadBaiduSelection(context.Background(), "owner", selected)
		if !errors.Is(err, ErrBaiduGrant) || len(file.Data) != 0 || c.Status("owner").Connected ||
			string(f.produced) != "\x00\x00\x00" {
			t.Fatalf("revoked download retained bytes or grant: %v", err)
		}
		if _, err := c.DownloadBaiduSelection(context.Background(), "owner", selected); !errors.Is(err, ErrScope) || f.calls != 1 || f.downloads != 1 {
			t.Fatalf("retry contacted retired grant: list %d download %d error %v", f.calls, f.downloads, err)
		}
	})
	t.Run("late expiry cannot clear or misreport replacement grant", func(t *testing.T) {
		fresh := &baiduBrowseGrantFixture{}
		old := &baiduBrowseGrantFixture{}
		c := &BrowserConnection{provider: "baidu", clock: time.Now, lease: makeLease(old)}
		old.list = func() error {
			c.Disconnect("owner")
			c.mu.Lock()
			c.lease = makeLease(fresh)
			c.mu.Unlock()
			return ErrBaiduGrant
		}
		if _, err := c.List(context.Background(), "owner"); !errors.Is(err, ErrScope) || !c.Status("owner").Connected {
			t.Fatalf("old response affected fresh grant: %v", err)
		}
		if cat, err := c.List(context.Background(), "owner"); err != nil || cat.Coverage != AuthorizedSubset || fresh.calls != 1 {
			t.Fatalf("fresh grant unavailable: %v, %v", cat, err)
		}
	})
}
