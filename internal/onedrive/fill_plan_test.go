package onedrive

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFillPlanNeverUsesUnknownOrDifferentNamesakeAsWriteAuthority(t *testing.T) {
	for _, mode := range []string{"normal", "moved", "lost-readback"} {
		t.Run(mode, func(t *testing.T) {
			var bodies, writes atomic.Int32
			content := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "" {
					t.Error("unexpected content authority")
				}
				bodies.Add(1)
				switch r.URL.Path {
				case "/equal":
					fmt.Fprint(w, "same")
				case "/diff":
					if mode == "lost-readback" {
						w.WriteHeader(503)
						return
					}
					fmt.Fprint(w, "nope")
				default:
					t.Error("unknown content fixture")
					w.WriteHeader(404)
				}
			}))
			defer content.Close()
			graph := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					writes.Add(1)
					w.WriteHeader(403)
					return
				}
				entry := func(id, name, parent string) {
					fmt.Fprintf(w, `{"id":%q,"name":%q,"file":{},"size":4,"eTag":"v1","parentReference":{"id":%q,"driveId":"drive"}}`, id, name, parent)
				}
				switch strings.TrimPrefix(r.URL.Path, "/v1.0/drives/drive/items/") {
				case "folder":
					fmt.Fprint(w, `{"id":"folder","name":"remote","folder":{},"parentReference":{"id":"home","driveId":"drive"}}`)
				case "folder/children":
					fmt.Fprint(w, `{"value":[{"id":"equal","name":"Equal.txt","file":{},"size":4,"eTag":"v1","parentReference":{"id":"folder","driveId":"drive"}},{"id":"diff","name":"different.txt","file":{},"size":4,"eTag":"v1","parentReference":{"id":"folder","driveId":"drive"}},{"id":"remote","name":"shortcut.txt","file":{},"remoteItem":{"id":"skip"},"parentReference":{"id":"folder","driveId":"drive"}}]}`)
				case "equal":
					entry("equal", "Equal.txt", "folder")
				case "diff":
					parent := "folder"
					if mode == "moved" {
						parent = "other"
					}
					entry("diff", "different.txt", parent)
				case "other":
					fmt.Fprint(w, `{"id":"other","name":"other","folder":{},"parentReference":{"id":"folder","driveId":"drive"}}`)
				case "equal/content":
					http.Redirect(w, r, content.URL+"/equal", 302)
				case "diff/content":
					http.Redirect(w, r, content.URL+"/diff", 302)
				default:
					t.Errorf("unexpected provider path %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer graph.Close()
			c, e := New(Config{GraphBase: graph.URL + "/v1.0", DownloadOrigin: content.URL, GraphTransport: graph.Client().Transport, DownloadTransport: content.Client().Transport, DriveID: "drive", FolderID: "folder", Token: "fixture-read"})
			if e != nil {
				t.Fatal(e)
			}
			files := []FillSourceFile{{Name: "new.txt", Data: []byte("z")}, {Name: "equal.txt", Data: []byte("same")}, {Name: "different.txt", Data: []byte("mine")}, {Name: "shortcut.txt", Data: []byte("do not touch")}}
			plan, e := c.PrepareOneWayFill(context.Background(), "folder", files)
			if mode != "normal" {
				if e == nil || len(plan.Items) != 0 {
					t.Fatalf("partial read produced a write proposal: %+v %v", plan, e)
				}
			} else {
				if e != nil || len(plan.Items) != 4 || plan.Items[0].Decision != FillCreate || plan.Items[1].Decision != FillSkipIdentical || plan.Items[2].Decision != FillConflict || plan.Items[3].Decision != FillConflict || bodies.Load() != 2 {
					t.Fatalf("incorrect bounded plan %+v %v", plan, e)
				}
				if plan.Items[1].SHA256 == "" || plan.Items[0].Name != "new.txt" || plan.DestinationName != "remote" {
					t.Fatal("operator review missed evidence")
				}
			}
			if writes.Load() != 0 {
				t.Fatal("plan contacted provider write path")
			}
			if _, e = c.PrepareOneWayFill(context.Background(), "folder", []FillSourceFile{{Name: "A.txt", Data: []byte("a")}, {Name: "a.txt", Data: []byte("a")}}); e == nil {
				t.Fatal("aliased source names were admitted")
			}
		})
	}
}
