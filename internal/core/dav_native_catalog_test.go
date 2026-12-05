//go:build linux

package core

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNativeDAVCatalogMigratesCanonicalFirstSourceAndSelectsWithoutFallback(t *testing.T) {
	peer := httptest.NewTLSServer(http.NotFoundHandler())
	defer peer.Close()
	dir := filepath.Join(t.TempDir(), "registry")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	reg, e := OpenNativeDAVRegistry(dir, "16666")
	if e != nil {
		t.Fatal(e)
	}
	a, e := reg.Prepare("https://localhost:19470/documents/", peer.Certificate(), false)
	if e != nil {
		t.Fatal(e)
	}
	b, e := reg.Prepare("https://127.0.0.1:19471/documents/", peer.Certificate(), false)
	if e != nil {
		t.Fatal(e)
	}
	if e = reg.Publish(a); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, NativeDAVRegistrationFilename)
	firstBytes, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	one, version, e := reg.Catalog()
	if e != nil || len(one.Sources) != 1 || one.Active != one.Sources[0].ID || !reflect.DeepEqual(one.Sources[0].Selection, a) {
		t.Fatalf("legacy projection: %+v %v", one, e)
	}
	untouched, e := os.ReadFile(path)
	if e != nil || string(untouched) != string(firstBytes) {
		t.Fatal("read-only projection migrated the file")
	}
	two, e := reg.AddSource(version, b)
	if e != nil || len(two.Sources) != 2 || two.Active != one.Active {
		t.Fatalf("add source: %+v %v", two, e)
	}
	if _, e = reg.AddSource(version, b); !errors.Is(e, ErrNativeDAVCatalogChanged) {
		t.Fatalf("stale append: %v", e)
	}
	two, version, e = reg.Catalog()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reg.AddSource(version, b); !errors.Is(e, ErrNativeDAVCatalogConflict) {
		t.Fatalf("duplicate source: %v", e)
	}
	if _, e = reg.ForgetSource(version, two.Active); !errors.Is(e, ErrNativeDAVCatalogConflict) {
		t.Fatalf("active source was removable: %v", e)
	}
	next := ""
	for _, row := range two.Sources {
		if row.ID != two.Active {
			next = row.ID
		}
	}
	selected, e := reg.SelectSource(version, next)
	if e != nil || selected.Active != next {
		t.Fatalf("select B: %+v %v", selected, e)
	}
	_, selectedSnapshot, e := reg.Catalog()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reg.SelectSource(selectedSnapshot, one.Active); e != nil {
		t.Fatal(e)
	}
	if _, e = reg.SelectSource(version, next); !errors.Is(e, ErrNativeDAVCatalogChanged) {
		t.Fatalf("returning to the same source resurrected an older approval: %v", e)
	}
	_, afterReturn, e := reg.Catalog()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reg.SelectSource(afterReturn, next); e != nil {
		t.Fatal(e)
	}
	detached, e := OpenNativeDAVRegistry(dir, "16666")
	if e != nil {
		t.Fatal(e)
	}
	active, e := detached.Load()
	if e != nil || active == nil || !reflect.DeepEqual(*active, b) {
		t.Fatalf("fresh consumer chose wrong source %+v: %v", active, e)
	}
	stored, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var old NativeDAVSelection
	if json.Unmarshal(stored, &old) != nil {
		t.Fatal("malformed JSON")
	}
	if _, e = reg.validatedBytes(old); e == nil {
		t.Fatal("legacy reader could mistake a catalog for a trusted single source")
	}
	_, last, e := detached.Catalog()
	if e != nil {
		t.Fatal(e)
	}
	final, e := detached.ForgetSource(last, one.Active)
	if e != nil || len(final.Sources) != 1 || final.Active != next {
		t.Fatalf("forget inactive: %+v %v", final, e)
	}
}

func TestNativeDAVCatalogRejectsConcurrentEditsAgainstSameSnapshot(t *testing.T) {
	peer := httptest.NewTLSServer(http.NotFoundHandler())
	defer peer.Close()
	dir := filepath.Join(t.TempDir(), "registry")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	create := func() *NativeDAVRegistry {
		t.Helper()
		r, err := OpenNativeDAVRegistry(dir, "16666")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	primary, other := create(), create()
	a, err := primary.Prepare("https://localhost:19030/same/", peer.Certificate(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = primary.Publish(a); err != nil {
		t.Fatal(err)
	}
	_, snapshot, err := primary.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	list := []*NativeDAVRegistry{primary, other}
	rows := make([]NativeDAVSelection, len(list))
	for i, endpoint := range []string{"https://localhost:19031/same/", "https://localhost:19032/same/"} {
		rows[i], err = list[i].Prepare(endpoint, peer.Certificate(), false)
		if err != nil {
			t.Fatal(err)
		}
	}
	start := make(chan struct{})
	results := make(chan error, len(list))
	for i, r := range list {
		go func() { <-start; _, e := r.AddSource(snapshot, rows[i]); results <- e }()
	}
	close(start)
	added := 0
	for range list {
		if e := <-results; e == nil {
			added++
		} else if !errors.Is(e, ErrNativeDAVCatalogChanged) {
			t.Fatal(e)
		}
	}
	after, _, err := primary.Catalog()
	if err != nil || added != 1 || len(after.Sources) != 2 || after.Revision != 1 {
		t.Fatal("concurrent stale edits were not serialized", added, after, err)
	}
}
