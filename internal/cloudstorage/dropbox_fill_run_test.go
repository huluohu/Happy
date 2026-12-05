//go:build linux || darwin

package cloudstorage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDropboxFillBoundReviewCreatesOnlyMissingAndRepeatWritesZero(t *testing.T) {
	var mu sync.Mutex
	remote := map[string]string{"Equal.TXT": "same", "Conflict.TXT": "their existing"}
	var mutations atomic.Int32
	metadata := func(name, data string) string {
		return fmt.Sprintf(`{".tag":"file","name":%q,"id":%q,"path_lower":%q,"rev":"abcdef01234","size":%d,"content_hash":%q}`, name, "id:"+strings.TrimSuffix(name, filepath.Ext(name)), "/approved/"+strings.ToLower(name), len(data), dropboxContentHash([]byte(data)))
	}
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/2/files/upload" {
			mutations.Add(1)
			if strings.Contains(r.Header.Get("Dropbox-API-Arg"), `"path":"id:Folder/Lost.txt"`) && r.Header.Get("Authorization") == "Bearer owned-writer" {
				w.WriteHeader(503) // No definitive result, no trustworthy readback yet.
				return
			}

			if r.Header.Get("Authorization") != "Bearer owned-writer" || !strings.Contains(r.Header.Get("Dropbox-API-Arg"), `"path":"id:Folder/New.txt"`) || string(body) != "missing content" {
				t.Error("write exceeded reviewed candidate")
				w.WriteHeader(400)
				return
			}
			remote["New.txt"] = string(body)
			fmt.Fprint(w, metadata("New.txt", string(body)))
			return
		}
		if r.Header.Get("Authorization") != "Bearer owned-reader" {
			t.Error("read lacked exact read authority")
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/2/files/get_metadata" && (strings.Contains(string(body), `"path":"/approved"`) || strings.Contains(string(body), `"path":"id:Folder"`)) {
			fmt.Fprint(w, `{".tag":"folder","name":"Approved","id":"id:Folder","path_lower":"/approved"}`)
			return
		}
		if r.URL.Path == "/2/files/list_folder" {
			rows := []string{}
			for n, b := range remote {
				rows = append(rows, metadata(n, b))
			}
			fmt.Fprintf(w, `{"entries":[%s],"cursor":"done","has_more":false}`, strings.Join(rows, ","))
			return
		}
		for n, b := range remote {
			id := "id:" + strings.TrimSuffix(n, filepath.Ext(n))
			if r.URL.Path == "/2/files/get_metadata" && strings.Contains(string(body), id) {
				fmt.Fprint(w, metadata(n, b))
				return
			}
			if r.URL.Path == "/2/files/download" && strings.Contains(r.Header.Get("Dropbox-API-Arg"), id) {
				w.Header().Set("Dropbox-API-Result", metadata(n, b))
				fmt.Fprint(w, b)
				return
			}
		}
		w.WriteHeader(404)
	}))
	defer tls.Close()
	cat, e := newDropboxCatalog(tls.URL, tls.URL, "/approved", "owned-reader", tls.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	dir = filepath.Join(dir, "fence")
	if e = os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	journal, e := openDropboxCreateFence(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer journal.root.Close()
	rg := dropboxAccountGrant{"owned-reader", "dbid:Verified", "same_app", dropboxScopes, now.Add(time.Hour)}
	wg := dropboxAccountGrant{"owned-writer", "dbid:Verified", "same_app", dropboxWriteScope, now.Add(time.Hour)}
	files := []DropboxLocalFillFile{{"equal.txt", []byte("same")}, {"conflict.txt", []byte("mine instead!!")}, {"New.txt", []byte("missing content")}}
	ctx := context.Background()
	valid := func(context.Context) error { return nil }
	p, e := cat.prepareDropboxFill(ctx, "Files", files, valid)
	if e != nil || mutations.Load() != 0 || p.folderID != "id:Folder" {
		t.Fatal(e)
	}
	checkFail := func(context.Context) error { return ErrScope }
	if _, e = cat.executeDropboxFill(ctx, p, rg, wg, journal, checkFail, time.Now); e == nil || mutations.Load() != 0 {
		t.Fatal("lost source recheck sent data", e)
	}
	out, e := cat.executeDropboxFill(ctx, p, rg, wg, journal, valid, time.Now)
	if e != nil || len(out) != 3 || out[2].Result != "verified" || mutations.Load() != 1 {
		t.Fatal(out, e, mutations.Load())
	}
	again, e := cat.prepareDropboxFill(ctx, "Files", files, valid)
	if e != nil {
		t.Fatal(e)
	}
	out, e = cat.executeDropboxFill(ctx, again, rg, wg, journal, valid, time.Now)
	if e != nil || out[0].Result != "equal" || out[1].Result != "conflict" || out[2].Result != "equal" || mutations.Load() != 1 {
		t.Fatal(out, e, mutations.Load())
	}
	lost, e := cat.prepareDropboxFill(ctx, "Files", []DropboxLocalFillFile{{"Lost.txt", []byte("ambiguous outcome")}}, valid)
	if e != nil {
		t.Fatal(e)
	}
	lostRows, e := cat.executeDropboxFill(ctx, lost, rg, wg, journal, valid, time.Now)
	if e != nil || len(lostRows) != 1 || lostRows[0].Result != "unknown" || mutations.Load() != 2 {
		t.Fatal(lostRows, e)
	}
	if e = journal.root.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := openDropboxCreateFence(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.root.Close()
	newReview, e := cat.prepareDropboxFill(ctx, "Files", []DropboxLocalFillFile{{"Lost.txt", []byte("ambiguous outcome")}}, valid)
	if e != nil {
		t.Fatal(e)
	}
	noRetry, e := cat.executeDropboxFill(ctx, newReview, rg, wg, reopened, valid, time.Now)
	if e != nil || len(noRetry) != 1 || noRetry[0].Result != "fenced" || mutations.Load() != 2 {
		t.Fatal(noRetry, e)
	}
	mu.Lock()
	defer mu.Unlock()
	if remote["Conflict.TXT"] != "their existing" {
		t.Fatal("remote was overwritten")
	}
}
