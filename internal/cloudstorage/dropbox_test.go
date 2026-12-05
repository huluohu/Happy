package cloudstorage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestDropboxBoundedListAndByteVerifiedDownload(t *testing.T) {
	var mode, reads atomic.Int32
	const data = "exact Dropbox bytes"
	row := func(folder string) string {
		return fmt.Sprintf(`{".tag":"file","id":"id:Exact","name":"file.txt","path_lower":%q,"rev":"014","size":%d,"content_hash":%q}`, folder+"/file.txt", len(data), dropboxContentHash([]byte(data)))
	}
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer owned-dropbox" || r.Method != "POST" {
			t.Error("invalid Dropbox request")
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/2/files/list_folder":
			var x struct {
				Path      string
				Recursive bool
			}
			json.NewDecoder(r.Body).Decode(&x)
			if x.Path != "/approved" || x.Recursive {
				t.Error("list escaped approved folder")
			}
			fmt.Fprintf(w, `{"entries":[%s],"cursor":"page-1","has_more":true}`, row("/approved"))
		case "/2/files/list_folder/continue":
			var x struct{ Cursor string }
			json.NewDecoder(r.Body).Decode(&x)
			if x.Cursor != "page-1" {
				t.Error("unexpected cursor")
			}
			fmt.Fprint(w, `{"entries":[],"cursor":"page-2","has_more":false}`)
		case "/2/files/get_metadata":
			folder := "/approved"
			if mode.Load() == 1 || mode.Load() == 3 && reads.Load() > 0 {
				folder = "/other"
			}
			fmt.Fprint(w, row(folder))
		case "/2/files/download":
			reads.Add(1)
			if r.Header.Get("Dropbox-API-Arg") != `{"path":"id:Exact"}` {
				t.Error("wrong download identity")
			}
			w.Header().Set("Dropbox-API-Result", row("/approved"))
			if mode.Load() == 2 {
				fmt.Fprint(w, "bad!!! Dropbox bytes")
				return
			}
			fmt.Fprint(w, data)
		default:
			w.WriteHeader(404)
		}
	}))
	defer peer.Close()
	c, e := newDropboxCatalog(peer.URL, peer.URL, "/approved", "owned-dropbox", peer.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	out, e := c.List(ctx)
	if e != nil || len(out.Entries) != 1 || out.Coverage != AuthorizedSubset {
		t.Fatal(out, e)
	}
	got, e := c.Download(ctx, "id:Exact")
	if e != nil || string(got.Data) != data || got.SHA256 == "" {
		t.Fatal(got, e)
	}
	for _, v := range []int32{1, 2, 3} {
		reads.Store(0)
		mode.Store(v)
		got, e = c.Download(ctx, "id:Exact")
		if e == nil || len(got.Data) > 0 || v == 1 && reads.Load() != 0 {
			t.Fatal(v, got, e)
		}
	}
}
