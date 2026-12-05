package cloudstorage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGooglePickerCatalogMakesNoFullFolderOrUniquenessClaim(t *testing.T) {
	for _, mode := range []string{"normal", "incomplete", "foreign-parent"} {
		t.Run(mode, func(t *testing.T) {
			var media atomic.Int32
			peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer scoped-google-token" {
					t.Error("wrong google grant/method")
					w.WriteHeader(403)
					return
				}
				q := r.URL.Query()
				switch r.URL.Path {
				case "/drive/v3/files/folder":
					fmt.Fprint(w, `{"id":"folder","name":"scope","mimeType":"application/vnd.google-apps.folder","version":"4","trashed":false}`)
				case "/drive/v3/files":
					if q.Get("q") != "'folder' in parents and trashed = false" || q.Get("spaces") != "drive" {
						t.Error("list did not constrain parent")
					}
					if q.Get("pageToken") == "" {
						fmt.Fprint(w, `{"files":[{"id":"one","name":"same.txt","parents":["folder"],"mimeType":"text/plain","version":"1","size":"4","trashed":false}],"nextPageToken":"cursor+"}`)
						return
					}
					if q.Get("pageToken") != "cursor+" {
						t.Error("changed Google cursor")
					}
					parent := "folder"
					if mode == "foreign-parent" {
						parent = "outside"
					}
					fmt.Fprintf(w, `{"incompleteSearch":%t,"files":[{"id":"two","name":"same.txt","parents":[%q],"mimeType":"application/vnd.google-apps.document","version":"2","trashed":false}]}`, mode == "incomplete", parent)
				case "/drive/v3/files/one":
					if q.Get("alt") == "media" {
						media.Add(1)
						fmt.Fprint(w, "safe")
						return
					}
					fmt.Fprint(w, `{"id":"one","name":"same.txt","parents":["folder"],"mimeType":"text/plain","version":"1","size":"4","trashed":false}`)
				case "/drive/v3/files/two":
					fmt.Fprint(w, `{"id":"two","name":"same.txt","parents":["folder"],"mimeType":"application/vnd.google-apps.document","version":"2","trashed":false}`)
				default:
					t.Error("unexpected provider endpoint")
					w.WriteHeader(404)
				}
			}))
			defer peer.Close()
			c, e := newGooglePickerCatalog(peer.URL, "folder", "scoped-google-token", peer.Client().Transport)
			if e != nil {
				t.Fatal(e)
			}
			result, e := c.List(context.Background())
			if mode != "normal" {
				if e == nil || len(result.Entries) > 0 {
					t.Fatalf("unsafe provider data produced catalog: %+v %v", result, e)
				}
				return
			}
			if e != nil || len(result.Entries) != 2 || result.Entries[1].Kind != KindDocument || result.Coverage != AuthorizedSubset || c.Features().AtomicNameConflict || c.Features().ProvesAbsence {
				t.Fatalf("google capability overstated: %+v %+v %v", result, c.Features(), e)
			}
			received, e := c.Download(context.Background(), "one")
			if e != nil || string(received.Data) != "safe" || received.SHA256 == "" || media.Load() != 1 {
				t.Fatalf("unexpected download %+v %v", received, e)
			}
			if _, e = c.Download(context.Background(), "two"); !errors.Is(e, ErrUnsupported) || media.Load() != 1 {
				t.Fatal("Google Workspace document was fetched as raw media", e)
			}
		})
	}
}

func TestBaiduCatalogPinsDirectFolderAndDoesNotLeakQueryToken(t *testing.T) {
	for _, mode := range []string{"normal", "not-direct", "provider-error"} {
		t.Run(mode, func(t *testing.T) {
			peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.Method != "GET" || r.URL.Path != "/rest/2.0/xpan/file" || q.Get("method") != "list" || q.Get("dir") != "/apps/大喜" || q.Get("access_token") != "fixture-baidu" || q.Get("start") != "0" || r.Header.Get("Cookie") != "" {
					t.Error("incorrect Baidu official list shape")
					w.WriteHeader(403)
					return
				}
				if mode == "provider-error" {
					fmt.Fprint(w, `{"errno":-6,"errmsg":"fixture-baidu"}`)
					return
				}
				p := "/apps/大喜"
				if mode == "not-direct" {
					p = "/apps/大喜/hidden"
				}
				fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":11223344556777,"path":"%s/文件.txt","server_filename":"文件.txt","isdir":0,"size":4}]}`, p)
			}))
			defer peer.Close()
			c, e := newBaiduApprovedCatalog(peer.URL, "/apps/大喜", "fixture-baidu", peer.Client().Transport)
			if e != nil {
				t.Fatal(e)
			}
			out, e := c.List(context.Background())
			if mode != "normal" {
				if e == nil || len(out.Entries) != 0 || strings.Contains(e.Error(), "fixture-baidu") {
					t.Fatalf("unsafe response: %+v %v", out, e)
				}
				return
			}
			if e != nil || len(out.Entries) != 1 || out.Entries[0].ID != "11223344556777" || out.Entries[0].Name != "文件.txt" || out.Coverage != AuthorizedSubset || !c.Features().Catalog {
				t.Fatalf("bad Baidu result %+v %v", out, e)
			}
		})
	}
}

func TestGoogleReadWithholdsBytesIfItemMovesDuringTransfer(t *testing.T) {
	var moved atomic.Bool
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/drive/v3/files/folder":
			fmt.Fprint(w, `{"id":"folder","name":"scope","mimeType":"application/vnd.google-apps.folder","version":"4","trashed":false}`)
		case "/drive/v3/files/one":
			if r.URL.Query().Get("alt") == "media" {
				moved.Store(true)
				fmt.Fprint(w, "safe")
				return
			}
			parent := "folder"
			if moved.Load() {
				parent = "outside"
			}
			fmt.Fprintf(w, `{"id":"one","name":"safe.txt","parents":[%q],"mimeType":"text/plain","version":"1","size":"4","trashed":false}`, parent)
		default:
			w.WriteHeader(404)
		}
	}))
	defer peer.Close()
	c, e := newGooglePickerCatalog(peer.URL, "folder", "read-token", peer.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	out, e := c.Download(context.Background(), "one")
	if !moved.Load() || e == nil || len(out.Data) != 0 {
		t.Fatalf("moved bytes escaped: %+v %v", out, e)
	}
}

func TestBaiduPaginatesWithoutRepeatingRowsOrChangingApprovedPath(t *testing.T) {
	for _, mode := range []string{"short-last", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			var requests atomic.Int32
			peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seq := requests.Add(1)
				q := r.URL.Query()
				if q.Get("dir") != "/apps/fixture" || q.Get("limit") != "200" {
					t.Error("pagination escaped scope")
				}
				last := seq == 2
				if (!last && q.Get("start") != "0") || (last && q.Get("start") != "200") {
					t.Errorf("wrong offset %s", q.Get("start"))
				}
				count := 200
				if last {
					count = 1
				}
				data := make([]map[string]any, 0, count)
				for i := 0; i < count; i++ {
					n := i + 1
					if last && mode != "repeat" {
						n += 200
					}
					name := fmt.Sprintf("f-%03d", n)
					data = append(data, map[string]any{"fs_id": n, "path": "/apps/fixture/" + name, "server_filename": name, "isdir": 0, "size": 4})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"errno": 0, "list": data})
			}))
			defer peer.Close()
			c, e := newBaiduApprovedCatalog(peer.URL, "/apps/fixture", "fixture-token", peer.Client().Transport)
			if e != nil {
				t.Fatal(e)
			}
			o, e := c.List(context.Background())
			if requests.Load() != 2 {
				t.Fatal("unbounded or truncated pagination")
			}
			if mode == "repeat" {
				if !errors.Is(e, ErrIncomplete) || len(o.Entries) > 0 {
					t.Fatal("repeated provider members accepted")
				}
			}
			if mode == "short-last" {
				if e != nil || len(o.Entries) != 201 {
					t.Fatalf("incomplete paging: %d %v", len(o.Entries), e)
				}
			}
		})
	}
}
