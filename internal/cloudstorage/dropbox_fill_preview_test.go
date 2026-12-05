package cloudstorage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestDropboxFillPreviewReadsLaterPageAliasesWithoutWriting(t *testing.T) {
	var continues, reads, writes atomic.Int32
	var failSecondPage atomic.Bool
	entry := func(id, name, path, data string) string {
		return fmt.Sprintf(`{".tag":"file","id":%q,"name":%q,"path_lower":%q,"rev":"0123456789","size":%d,"content_hash":%q}`, id, name, "/approved/"+path, len(data), dropboxContentHash([]byte(data)))
	}
	equal := entry("id:Equal", "Report.TXT", "report.txt", "identical bytes")
	conflict := entry("id:Different", "Other.TXT", "other.txt", "original content")
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer owned-dropbox" {
			t.Error("wrong preview token")
			w.WriteHeader(403)
			return
		}
		payload, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/2/files/list_folder":
			fmt.Fprint(w, `{"entries":[],"cursor":"owned-page-1","has_more":true}`)
		case "/2/files/list_folder/continue":
			continues.Add(1)
			if failSecondPage.Load() {
				w.WriteHeader(503)
				return
			}
			fmt.Fprintf(w, `{"entries":[%s,%s],"cursor":"owned-page-2","has_more":false}`, equal, conflict)
		case "/2/files/get_metadata":
			if string(payload) == `{"include_deleted":false,"path":"id:Equal"}` {
				fmt.Fprint(w, equal)
				return
			}
			if string(payload) == `{"include_deleted":false,"path":"id:Different"}` {
				fmt.Fprint(w, conflict)
				return
			}
			w.WriteHeader(404)
		case "/2/files/download":
			reads.Add(1)
			switch r.Header.Get("Dropbox-API-Arg") {
			case `{"path":"id:Equal"}`:
				w.Header().Set("Dropbox-API-Result", equal)
				fmt.Fprint(w, "identical bytes")
			case `{"path":"id:Different"}`:
				w.Header().Set("Dropbox-API-Result", conflict)
				fmt.Fprint(w, "original content")
			default:
				w.WriteHeader(404)
			}
		case "/2/files/upload":
			writes.Add(1)
			w.WriteHeader(500)
		default:
			w.WriteHeader(404)
		}
	}))
	defer peer.Close()
	c, e := newDropboxCatalog(peer.URL, peer.URL, "/approved", "owned-dropbox", peer.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	local := []dropboxLocalFillFile{
		{"report.txt", []byte("identical bytes")},
		{"other.txt", []byte("different stuff!")},
		{"new.txt", []byte("new file")},
	}
	for n := 0; n < 2; n++ {
		plan, e := c.previewDropboxFill(context.Background(), local)
		if e != nil || len(plan) != 3 {
			t.Fatal(plan, e)
		}
		if plan[0].Result != dropboxFillEqual || plan[0].ExistingName != "Report.TXT" || plan[1].Result != dropboxFillConflict || plan[1].ExistingName != "Other.TXT" ||
			plan[2].Result != dropboxFillCreateCandidate || plan[2].ExistingName != "" || writes.Load() != 0 {
			t.Fatal(plan, writes.Load())
		}
	}
	if continues.Load() != 2 || reads.Load() != 4 {
		t.Fatal("later page bytes were not checked twice", continues.Load(), reads.Load())
	}
	d, e := c.Download(context.Background(), "id:Different")
	if e != nil || d.Entry.Name != "Other.TXT" || string(d.Data) != "original content" || writes.Load() != 0 {
		t.Fatal("original changed", e)
	}
	failSecondPage.Store(true)
	if plan, e := c.previewDropboxFill(context.Background(), local); e == nil || len(plan) != 0 || writes.Load() != 0 {
		t.Fatal("incomplete listing yielded a plan")
	}
}
