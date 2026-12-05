package cloudstorage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path"
	"strings"
	"testing"
	"time"
)

type exportFixture struct {
	items            []Entry
	listCalls, reads int
	failAt           int
	alter            bool
	wait             chan struct{}
}

func (*exportFixture) Features() Features {
	return Features{Catalog: true, VerifiedBinaryDownload: true}
}
func (f *exportFixture) List(context.Context) (Catalog, error) {
	f.listCalls++
	return Catalog{Coverage: AuthorizedSubset, Entries: f.items}, nil
}
func (f *exportFixture) Download(ctx context.Context, id string) (Download, error) {
	f.reads++
	if f.wait != nil {
		close(f.wait)
		<-ctx.Done()
		return Download{}, ctx.Err()
	}
	if f.reads == f.failAt {
		return Download{}, ErrProvider
	}
	for _, item := range f.items {
		if item.ID != id {
			continue
		}
		b := []byte(id)
		sum := fmt.Sprintf("%x", sha256.Sum256(b))
		if f.alter {
			sum = strings.Repeat("0", 64)
		}
		return Download{Entry: item, Data: b, SHA256: sum}, nil
	}
	return Download{}, ErrScope
}

func TestRegionalArchiveBoundedAtomicVerifiedAndFlat(t *testing.T) {
	ctx := context.Background()
	files := []Entry{{ID: "one", Name: "../../A?.txt", Kind: KindBinary, Version: "1", Bytes: 3}, {ID: "two", Name: "../../a*.txt", Kind: KindBinary, Version: "1", Bytes: 3}}
	clone := func() []Entry { return append([]Entry(nil), files...) }
	f := &exportFixture{items: clone()}
	out, err := AssembleReadArchive(ctx, f, files)
	if err != nil || out.SHA256 != fmt.Sprintf("%x", sha256.Sum256(out.Data)) || f.reads != 2 {
		t.Fatal("complete export", err)
	}
	z, err := zip.NewReader(bytes.NewReader(out.Data), int64(len(out.Data)))
	if err != nil || len(z.File) != 3 || z.File[2].Name != "manifest.json" {
		t.Fatal("archive", err)
	}
	for _, x := range z.File {
		if x.Name != path.Base(x.Name) || strings.ContainsAny(x.Name, `\<>:"|?*`) || x.Mode().Perm() != 0600 {
			t.Fatal("non-portable member", x.Name, x.Mode())
		}
	}
	for _, test := range []struct {
		name   string
		edit   func([]Entry) []Entry
		failAt int
		tamper bool
		reads  int
		want   error
	}{
		{"outside scope", func(s []Entry) []Entry { s[1].ID = "external"; return s }, 0, false, 0, ErrScope},
		{"renamed since review", func(s []Entry) []Entry { s[1].Name = "other"; return s }, 0, false, 0, ErrScope},
		{"version changed", func(s []Entry) []Entry { s[1].Version = "0"; return s }, 0, false, 0, ErrScope},
		{"duplicate IDs", func(s []Entry) []Entry { s[1].ID = s[0].ID; return s }, 0, false, 0, ErrInvalid},
		{"folder selected", func(s []Entry) []Entry { s[1].Kind = KindFolder; return s }, 0, false, 0, ErrInvalid},
		{"oversized", func(s []Entry) []Entry { s[1].Bytes = maxBinary + 1; return s }, 0, false, 0, ErrInvalid},
		{"too many", func(s []Entry) []Entry { return append(s, make([]Entry, 7)...) }, 0, false, 0, ErrInvalid},
		{"second provider fails", nil, 2, false, 2, ErrProvider},
		{"wrong reported digest", nil, 0, true, 1, ErrIncomplete},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := &exportFixture{items: clone(), failAt: test.failAt, alter: test.tamper}
			wanted := clone()
			if test.edit != nil {
				wanted = test.edit(wanted)
			}
			got, err := AssembleReadArchive(ctx, f, wanted)
			if !errors.Is(err, test.want) || got.Data != nil || got.SHA256 != "" || f.reads != test.reads {
				t.Fatalf("partial data or wrong error: %v calls %d", err, f.reads)
			}
			if test.want == ErrInvalid && f.listCalls != 0 {
				t.Fatal("invalid request contacted provider")
			}
		})
	}
}

func TestRegionalArchiveDisconnectCancelsInFlightAndStopsReplay(t *testing.T) {
	lease, cancel := context.WithCancel(context.Background())
	item := Entry{ID: "one", Name: "one", Kind: KindBinary, Bytes: 3}
	f := &exportFixture{items: []Entry{item}, wait: make(chan struct{})}
	c := &BrowserConnection{clock: time.Now, lease: &browserLease{owner: "owner", pending: &regionalConsent{}, ctx: lease, cancel: cancel, expires: time.Now().Add(time.Minute), reader: f}}
	res := make(chan error, 1)
	go func() {
		data, err := c.Export(context.Background(), "owner", []Entry{item})
		if data.Data != nil {
			res <- errors.New("partial ZIP on disconnect")
			return
		}
		res <- err
	}()
	select {
	case <-f.wait:
	case <-time.After(5 * time.Second):
		t.Fatal("export did not start")
	}
	if x, err := c.Export(context.Background(), "owner", []Entry{item}); err == nil || x.Data != nil {
		t.Fatal("concurrent export accepted")
	}
	c.Disconnect("owner")
	select {
	case err := <-res:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("disconnect did not cancel read")
	}
	if _, err := c.Export(context.Background(), "owner", []Entry{item}); !errors.Is(err, ErrScope) || f.reads != 1 {
		t.Fatal("disconnected export reused authority", err, f.reads)
	}
}
