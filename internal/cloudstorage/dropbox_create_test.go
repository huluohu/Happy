package cloudstorage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDropboxNewOnlyTransportNeverRenamesOrRetriesUnconfirmedWrite(t *testing.T) {
	const payload = "verified local document bytes"
	const name = "实测文件.txt"
	var modes, calls atomic.Int32
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/2/files/upload" || r.Header.Get("Content-Type") != "application/octet-stream" ||
			r.Header.Get("Authorization") != "Bearer separate-writer-token" {
			t.Error("credential or endpoint changed")
		}
		header := r.Header.Get("Dropbox-API-Arg")
		for _, c := range header {
			if c > 127 {
				t.Error("non-ASCII HTTP argument header")
			}
		}
		var in struct {
			Path   string `json:"path"`
			Mode   string `json:"mode"`
			Hash   string `json:"content_hash"`
			Rename *bool  `json:"autorename"`
			Strict *bool  `json:"strict_conflict"`
		}
		e := json.Unmarshal([]byte(header), &in)
		b, _ := io.ReadAll(r.Body)
		if e != nil || in.Path != "id:Scope/"+name || in.Mode != "add" || in.Rename == nil || *in.Rename || in.Strict == nil || !*in.Strict || in.Hash != dropboxContentHash(b) || string(b) != payload {
			t.Error("unsafe create request")
		}
		if modes.Load() == 1 {
			w.WriteHeader(409)
			fmt.Fprint(w, `{"error":{".tag":"path","reason":{".tag":"conflict","conflict":{".tag":"file"}}}}`)
			return
		}
		if modes.Load() == 2 {
			w.Header().Set("Location", "https://unauthorized.invalid/transfer")
			w.WriteHeader(307)
			return
		}
		if modes.Load() == 3 {
			// Dropbox says 200, but we did not obtain a verifiable receipt.
			fmt.Fprint(w, `{"id":"id:Unknown"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"id:Created","name":%q,"path_lower":%q,"rev":"1a2b3c4d5e","size":%d,"content_hash":%q}`, name, "/approved/"+name, len(b), dropboxContentHash(b))
	}))
	defer peer.Close()
	reader, e := newDropboxCatalog(peer.URL, peer.URL, "/approved", "only-reader-token", peer.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if _, e = reader.dropboxSendCreate(ctx, "separate-writer-token", "id:Scope", "../other", []byte(payload)); e == nil || calls.Load() != 0 {
		t.Fatal("unsafe filename reached provider")
	}
	if _, e = reader.dropboxSendCreate(ctx, "only-reader-token", "id:Scope", name, []byte(payload)); e == nil || calls.Load() != 0 {
		t.Fatal("read credential reused for write")
	}
	if got, e := reader.dropboxSendCreate(ctx, "separate-writer-token", "id:Scope", name, []byte(payload)); e != nil || got.ID != "id:Created" {
		t.Fatal(got, e)
	}
	for _, check := range []struct {
		mode int32
		err  error
	}{{1, ErrDropboxCreateConflict}, {2, ErrDropboxCreateUnknown}, {3, ErrDropboxCreateUnknown}} {
		before := calls.Load()
		modes.Store(check.mode)
		got, e := reader.dropboxSendCreate(ctx, "separate-writer-token", "id:Scope", name, []byte(payload))
		if !errors.Is(e, check.err) || got.ID != "" || calls.Load() != before+1 || strings.Contains(e.Error(), "writer-token") {
			t.Fatal(check.mode, got, e)
		}
	}
}
