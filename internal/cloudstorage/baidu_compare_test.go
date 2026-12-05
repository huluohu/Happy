package cloudstorage

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
)

type baiduCompareFixture struct {
	before, after []Entry
	requests      []string
	reads         int
}

func (b *baiduCompareFixture) Features() Features { return Features{Catalog: true} }
func (b *baiduCompareFixture) List(context.Context) (Catalog, error) {
	b.reads++
	if b.reads == 1 {
		return Catalog{Coverage: AuthorizedSubset, Entries: b.before}, nil
	}
	return Catalog{Coverage: AuthorizedSubset, Entries: b.after}, nil
}
func (b *baiduCompareFixture) Download(_ context.Context, id string) (Download, error) {
	b.requests = append(b.requests, id)
	for _, e := range b.before {
		if e.ID == id {
			data := []byte("test")
			return Download{Entry: e, Data: data, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}, nil
		}
	}
	return Download{}, ErrScope
}
func TestBaiduCompareDoesNotTreatAliasOrChangedCatalogAsWritePermission(t *testing.T) {
	original := []Entry{
		{ID: "1", Name: "Same.txt", Kind: KindBinary, Bytes: 4},
		{ID: "2", Name: "LATEST.txt", Kind: KindBinary, Bytes: 4},
		{ID: "3", Name: "target.txt", Kind: KindBinary, Bytes: 4},
		{ID: "4", Name: "Folder", Kind: KindFolder},
	}
	final := append(slices.Clone(original[:2]), original[3], Entry{ID: "9", Name: "New.txt", Kind: KindBinary, Bytes: 4})
	f := &baiduCompareFixture{before: original, after: final}
	got, err := compareBaiduCatalog(context.Background(), f, []BaiduCompareFile{
		{"Same.txt", []byte("test")}, {"latest.txt", []byte("test")},
		{"target.txt", []byte("test")}, {"Folder", []byte("test")}, {"New.txt", []byte("test")},
		{"Absent.txt", []byte("test")},
	})
	var results []string
	for _, row := range got {
		results = append(results, row.Result)
	}
	if err != nil || !slices.Equal(results, []string{"equal", "conflict", "unverified", "conflict", "unverified", "not-visible"}) ||
		!slices.Equal(f.requests, []string{"1", "3"}) {
		t.Fatalf("expected scoped, read-only comparison: rows=%v calls=%v err=%v", got, f.requests, err)
	}
	f = &baiduCompareFixture{}
	_, err = compareBaiduCatalog(context.Background(), f, []BaiduCompareFile{{"Resume\u0301", nil}, {"RESUMÉ", nil}})
	if err == nil || f.reads != 0 || len(f.requests) != 0 {
		t.Fatal("canonically aliased local names must stop prior to lookup")
	}
}
