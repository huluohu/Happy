package onedrive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOneDrivePaginationReturnsCompleteOrderedResult(t *testing.T) {
	for _, mode := range []string{"normal", "other-folder", "other-origin", "same-cursor", "repeated-entry"} {
		t.Run(mode, func(t *testing.T) {
			var outside atomic.Int32
			wrong := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outside.Add(1); w.WriteHeader(403) }))
			defer wrong.Close()
			var origin string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture-page-token" || r.Method != "GET" {
					t.Errorf("wrong authorized page contract")
					w.WriteHeader(403)
					return
				}
				newItem := func(id string) map[string]any {
					return map[string]any{"id": id, "name": id, "eTag": "fixture", "file": map[string]any{}, "parentReference": map[string]any{"id": "folder", "driveId": "drive"}}
				}
				switch r.URL.Path {
				case "/v1.0/drives/drive/items/folder":
					fmt.Fprint(w, `{"id":"folder","name":"folder","folder":{},"parentReference":{"id":"root","driveId":"drive"}}`)
				case "/v1.0/drives/drive/items/folder/children":
					if r.URL.Query().Get("$skiptoken") == "" {
						nextOrigin := origin
						nextPath := r.URL.Path
						if mode == "other-origin" {
							nextOrigin = wrong.URL
						}
						if mode == "other-folder" {
							nextPath = strings.Replace(nextPath, "/folder/", "/outside/", 1)
						}
						next := nextOrigin + nextPath + "?%24skiptoken=opaque%2Bfirst&%24select=" + fields
						_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{newItem("first")}, "@odata.nextLink": next})
					} else {
						if r.URL.Query().Get("$skiptoken") != "opaque+first" {
							t.Errorf("opaque provider cursor was changed")
							w.WriteHeader(400)
							return
						}
						id := "second"
						if mode == "repeated-entry" {
							id = "first"
						}
						body := map[string]any{"value": []any{newItem(id)}}
						if mode == "same-cursor" {
							body["@odata.nextLink"] = origin + r.URL.Path + "?%24skiptoken=opaque%2Bfirst"
						}
						_ = json.NewEncoder(w).Encode(body)
					}
				default:
					outside.Add(1)
					w.WriteHeader(403)
				}
			}))
			defer srv.Close()
			origin = srv.URL
			c, e := New(Config{GraphBase: srv.URL + "/v1.0", DownloadOrigin: "https://download.example.test", GraphTransport: srv.Client().Transport, DriveID: "drive", FolderID: "folder", Token: "fixture-page-token"})
			if e != nil {
				t.Fatal(e)
			}
			got, e := c.List(context.Background(), "folder")
			if mode == "normal" {
				if e != nil || len(got) != 2 || got[0].ID != "first" || got[1].ID != "second" {
					t.Fatalf("missing ordered pages: %v %v", got, e)
				}
			} else if e == nil || got != nil {
				t.Fatalf("invalid cursor or repeated item returned partial entries: %v %v", got, e)
			}
			if outside.Load() != 0 {
				t.Fatal("out-of-scope origin/path received a request")
			}
		})
	}
}
