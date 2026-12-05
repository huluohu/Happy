package onedrive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

func TestOneDrivePairRosterDoesNotAssumeSuccessfulPagesAreComplete(t *testing.T) {
	for _, mode := range []string{"stable-reordered", "omitted-child", "protected-shortcut-changed"} {
		t.Run(mode, func(t *testing.T) {
			var origin string
			var first, unexpected atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Header.Get("Authorization") != "Bearer owned-pair-token" || r.Method != "GET" {
					unexpected.Add(1)
					w.WriteHeader(403)
					return
				}
				switch r.URL.Path {
				case "/v1.0/drives/drive/items/folder":
					fmt.Fprint(w, `{"id":"folder","name":"approved","folder":{},"eTag":"unchanged-folder","parentReference":{"driveId":"drive","id":"root"}}`)
				case "/v1.0/drives/drive/items/folder/children":
					child := func(id string) map[string]any {
						return map[string]any{"id": id, "name": id + ".txt", "eTag": "one", "size": 4, "file": map[string]any{}, "parentReference": map[string]string{"id": "folder", "driveId": "drive"}}
					}
					if r.URL.Query().Get("$skiptoken") == "" {
						round := first.Add(1)
						id := "first"
						if mode == "stable-reordered" && round == 2 {
							id = "second"
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{child(id)}, "@odata.nextLink": origin + r.URL.Path + "?%24skiptoken=owned"})
						return
					}
					rows := []any{child("second")}
					if mode == "stable-reordered" && first.Load() == 2 {
						rows = []any{child("first")}
					}
					if mode == "omitted-child" && first.Load() == 1 {
						rows = []any{}
					}
					if mode == "protected-shortcut-changed" && first.Load() == 1 {
						rows = append(rows, map[string]any{"id": "shortcut", "name": "Protected.TXT", "remoteItem": map[string]string{"id": "external"}, "parentReference": map[string]string{"id": "folder", "driveId": "drive"}})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"value": rows})
				default:
					unexpected.Add(1)
					w.WriteHeader(403)
				}
			}))
			defer server.Close()
			origin = server.URL
			c, e := New(Config{GraphBase: origin + "/v1.0", DownloadOrigin: "https://download.example.test", GraphTransport: server.Client().Transport, DriveID: "drive", FolderID: "folder", Token: "owned-pair-token"})
			if e != nil {
				t.Fatal(e)
			}
			ctx := context.WithValue(t.Context(), scheduleGuardKey{}, func() bool { return true })
			got, e := c.stablePairSnapshot(ctx, "folder")
			if mode == "stable-reordered" {
				if e != nil || len(got.rows) != 2 {
					t.Fatal("same exact ID/revisions with different order", got, e)
				}
			} else if !errors.Is(e, ErrPairRoster) || len(got.rows) != 0 {
				t.Fatal("differing successful listings yielded a roster", got, e)
			}
			if unexpected.Load() != 0 || first.Load() != 2 {
				t.Fatal("did not perform only the two scoped scans")
			}
		})
	}
}

func TestOneDrivePairPlanProtectsNamesWithoutByteRead(t *testing.T) {
	work := []cloudstorage.BaiduPairLocal{{Name: "ALREADY.txt", Bytes: 4}, {Name: "shortcut.txt", Bytes: 4}, {Name: "new.txt", Bytes: 4}}
	remote := pairSnapshot{rows: []Entry{{ID: "same", Name: "already.txt", Size: 4, Revision: exportRevision("tag")},
		{ID: "want", Name: "import.txt", Size: 5, Revision: exportRevision("tag")}}, blocked: map[string]bool{"shortcut.txt": true}}
	plan, e := planScheduledPair(work, remote, func(string) bool { return true })
	if e != nil || len(plan) != 4 || plan[0].row != (PairRow{"new.txt", "upload", "not-started"}) || plan[1].row != (PairRow{"import.txt", "import", "not-started"}) ||
		plan[2].row.State != "kept" || plan[3].row.State != "kept" {
		t.Fatalf("%+v %v", plan, e)
	}
}
