package cloudstorage

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type baiduImportScopeFixture struct {
	selected Entry
	after    Catalog
	afterErr error
	lists    int
	bodies   int
}

func (*baiduImportScopeFixture) Features() Features { return Features{} }
func (f *baiduImportScopeFixture) List(context.Context) (Catalog, error) {
	f.lists++
	if f.bodies == 0 {
		return Catalog{Coverage: AuthorizedSubset, Entries: []Entry{f.selected}}, nil
	}
	return f.after, f.afterErr
}
func (f *baiduImportScopeFixture) Download(_ context.Context, id string) (Download, error) {
	if id != f.selected.ID {
		return Download{}, ErrScope
	}
	f.bodies++
	data := []byte("owned fixture")
	return Download{Entry: f.selected, Data: data, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}, nil
}

func TestBaiduManualImportRechecksSelectedFolderAfterRead(t *testing.T) {
	row := Entry{ID: "42", Name: "sample.txt", Kind: KindBinary, Bytes: int64(len("owned fixture"))}
	catalog := func(rows ...Entry) Catalog { return Catalog{Coverage: AuthorizedSubset, Entries: rows} }
	renamed := row
	renamed.Name = "moved.txt"
	for _, tc := range []struct {
		name    string
		after   Catalog
		listErr error
		wantErr error
	}{
		{name: "file left folder", after: catalog(), wantErr: ErrScope},
		{name: "row changed", after: catalog(renamed), wantErr: ErrScope},
		{name: "duplicate", after: catalog(row, row), wantErr: ErrScope},
		{name: "incomplete roster", wantErr: ErrIncomplete},
		{name: "grant retired", listErr: ErrBaiduGrant, wantErr: ErrBaiduGrant},
		{name: "same selected row", after: catalog(row)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &baiduImportScopeFixture{selected: row, after: tc.after, afterErr: tc.listErr}
			leaseCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := &BrowserConnection{provider: "baidu", clock: time.Now,
				lease: &browserLease{owner: "fixture-owner", reader: f, expires: time.Now().Add(time.Minute), ctx: leaseCtx, cancel: cancel}}
			publications := 0
			err := c.WithBaiduImportSource(context.Background(), "fixture-owner", row, func(_ context.Context, file Download) error {
				publications++
				if file.Entry != row || string(file.Data) != "owned fixture" {
					t.Fatal("local commit was given different bytes or row")
				}
				return nil
			})
			wantPublications := 0
			if tc.wantErr == nil {
				wantPublications = 1
			}
			if !errors.Is(err, tc.wantErr) || publications != wantPublications || f.lists != 2 || f.bodies != 1 {
				t.Fatalf("err=%v publications=%d lists=%d bodies=%d", err, publications, f.lists, f.bodies)
			}
			if tc.wantErr == ErrBaiduGrant && c.lease != nil {
				t.Fatal("expired grant stayed active")
			}
		})
	}
}

func TestBaiduDownloadRechecksSelectedFolderAfterRead(t *testing.T) {
	row := Entry{ID: "42", Name: "sample.txt", Kind: KindBinary, Bytes: int64(len("owned fixture"))}
	catalog := func(rows ...Entry) Catalog { return Catalog{Coverage: AuthorizedSubset, Entries: rows} }
	renamed := row
	renamed.Name = "renamed.txt"
	for _, tc := range []struct {
		name    string
		after   Catalog
		listErr error
		wantErr error
	}{
		{name: "no longer listed", after: catalog(), wantErr: ErrScope},
		{name: "row changed", after: catalog(renamed), wantErr: ErrScope},
		{name: "duplicate row", after: catalog(row, row), wantErr: ErrScope},
		{name: "incomplete roster", wantErr: ErrIncomplete},
		{name: "provider unavailable", listErr: ErrProvider, wantErr: ErrProvider},
		{name: "grant retired", listErr: ErrBaiduGrant, wantErr: ErrBaiduGrant},
		{name: "unchanged", after: catalog(row)},
	} {
		for _, api := range []struct {
			name string
			call func(*BrowserConnection) (Download, error)
		}{
			{name: "selected", call: func(c *BrowserConnection) (Download, error) {
				return c.DownloadBaiduSelection(context.Background(), "fixture-owner", row)
			}},
			{name: "legacy ID only", call: func(c *BrowserConnection) (Download, error) {
				return c.Download(context.Background(), "fixture-owner", row.ID)
			}},
		} {
			t.Run(tc.name+"/"+api.name, func(t *testing.T) {
				f := &baiduImportScopeFixture{selected: row, after: tc.after, afterErr: tc.listErr}
				leaseCtx, cancel := context.WithCancel(context.Background())
				defer cancel()
				c := &BrowserConnection{provider: "baidu", clock: time.Now,
					lease: &browserLease{owner: "fixture-owner", reader: f, expires: time.Now().Add(time.Minute), ctx: leaseCtx, cancel: cancel}}
				file, err := api.call(c)
				if !errors.Is(err, tc.wantErr) || f.lists != 2 || f.bodies != 1 {
					t.Fatalf("err=%v lists=%d bodies=%d", err, f.lists, f.bodies)
				}
				if tc.wantErr != nil && (file.Entry != (Entry{}) || len(file.Data) != 0 || file.SHA256 != "") {
					t.Fatal("changed selection was released as a download")
				}
				if tc.wantErr == nil && (file.Entry != row || string(file.Data) != "owned fixture") {
					t.Fatal("unchanged selection did not return its exact bytes")
				}
				if connected := c.Status("fixture-owner").Connected; connected != (tc.wantErr != ErrBaiduGrant) {
					t.Fatal("temporary failures should not retire the grant, but an expired grant must be removed")
				}
			})
		}
	}
}

func TestBaiduDownloadDoesNotFollowSameNameReplacement(t *testing.T) {
	const owner, body = "fixture-owner", "owned fixture"
	original := Entry{ID: "42", Name: "sample.txt", Kind: KindBinary, Bytes: int64(len(body))}
	replacement := original
	replacement.ID = "43"

	for _, tc := range []struct {
		name                     string
		selection, before, after Entry
		wantLists, wantBodies    int
		wantErr                  error
	}{
		{"replaced before reading", original, replacement, replacement, 1, 0, ErrScope},
		{"replaced while reading", original, original, replacement, 2, 1, ErrScope},
		{"explicit fresh selection", replacement, replacement, replacement, 2, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &baiduImportScopeFixture{selected: tc.before, after: Catalog{
				Coverage: AuthorizedSubset, Entries: []Entry{tc.after},
			}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := &BrowserConnection{provider: "baidu", clock: time.Now,
				lease: &browserLease{owner: owner, reader: f, expires: time.Now().Add(time.Minute), ctx: ctx, cancel: cancel}}

			got, err := c.DownloadBaiduSelection(ctx, owner, tc.selection)
			if !errors.Is(err, tc.wantErr) || f.lists != tc.wantLists || f.bodies != tc.wantBodies {
				t.Fatalf("err=%v lists=%d bodies=%d", err, f.lists, f.bodies)
			}
			if tc.wantErr != nil {
				if got.Entry != (Entry{}) || len(got.Data) != 0 || got.SHA256 != "" {
					t.Fatal("old selection released an attachment")
				}
			} else if got.Entry != replacement || string(got.Data) != body ||
				got.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(body))) {
				t.Fatal("fresh selection did not return the replacement's exact bytes and digest")
			}
			if !c.Status(owner).Connected {
				t.Fatal("a roster replacement retired unrelated consent")
			}
		})
	}
}

func TestReviewedBaiduImportPinsOriginalLease(t *testing.T) {
	const owner = "owned"
	row := Entry{ID: "42", Name: "sample.txt", Kind: KindBinary, Bytes: int64(len("owned fixture"))}
	for _, mode := range []string{"directory", "plain", "wrong owner", "reconnected", "other folder", "changed grant", "missing grant", "extra grant", "changed after bind", "changed before publish", "expired before publish", "canceled before publish", "already published", "release ordering"} {
		t.Run(mode, func(t *testing.T) {
			f := &baiduImportScopeFixture{selected: row, after: Catalog{Coverage: AuthorizedSubset, Entries: []Entry{row}}}
			now := time.Now()
			c := &BrowserConnection{provider: "baidu", folder: "/owned", clock: func() time.Time { return now }}
			directory := mode != "plain" && mode != "extra grant"
			if directory {
				c.openDirectory = func(context.Context, string) (*baiduDirectorySession, error) { panic("must not reauthorize") }
			}
			install := func() {
				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				c.lease = &browserLease{owner: owner, reader: f, expires: now.Add(time.Minute), ctx: ctx, cancel: cancel, baiduDisconnectRevision: newBaiduDisconnectRevision()}
				if directory {
					c.lease.baiduDirectoryGrant = strings.Repeat("a", 43)
				}
			}
			install()
			status := c.Status(owner)
			review := BaiduImportReview{Folder: status.Folder, Revision: status.BaiduDisconnectRevision, Grant: status.BaiduGrantID}
			session := owner
			switch mode {
			case "wrong owner":
				session = "someone else"
			case "reconnected":
				c.Disconnect(owner)
				install()
			case "other folder":
				review.Folder = "/another"
			case "changed grant", "extra grant":
				review.Grant = strings.Repeat("b", 43)
			case "missing grant":
				review.Grant = ""
			}
			bound, err := c.BindBaiduImport(session, review)
			if mode == "wrong owner" || mode == "reconnected" || mode == "other folder" || strings.Contains(mode, "grant") {
				if !errors.Is(err, ErrScope) || bound != nil || f.lists != 0 || f.bodies != 0 {
					t.Fatal("changed authority reached a read", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "changed after bind" {
				c.Disconnect(owner)
				install()
			}
			published := 0
			call, cancel := context.WithCancel(t.Context())
			defer cancel()
			var later BaiduImportPublish
			err = bound.Read(call, row, func(_ context.Context, file Download, publish BaiduImportPublish) error {
				if file.Entry != row || string(file.Data) != "owned fixture" {
					t.Fatal("different file")
				}
				later = publish
				switch mode {
				case "changed before publish":
					c.Disconnect(owner)
					install()
				case "expired before publish":
					now = now.Add(2 * time.Minute)
				case "canceled before publish":
					cancel()
				}
				commit := func() error {
					if mode == "release ordering" && c.mu.TryLock() {
						c.mu.Unlock()
						t.Fatal("lease unlocked inside local publication")
					}
					published++
					return nil
				}
				e := publish(commit)
				if mode == "already published" && (!errors.Is(publish(commit), ErrScope) || published != 1) {
					t.Fatal("published twice")
				}
				return e
			})
			if mode == "changed after bind" {
				if !errors.Is(err, ErrScope) || published != 0 || f.lists != 0 || f.bodies != 0 {
					t.Fatal("replacement read", err)
				}
				return
			}
			denied := strings.HasSuffix(mode, "before publish")
			if denied && (!errors.Is(err, ErrScope) || published != 0) || !denied && (err != nil || published != 1) || f.lists != 2 || f.bodies != 1 {
				t.Fatal(mode, err, published, f.lists, f.bodies)
			}
			if later == nil || !errors.Is(later(func() error { t.Fatal("late publication"); return nil }), ErrScope) {
				t.Fatal("callback escaped")
			}
		})
	}
}
