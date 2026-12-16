//go:build linux || darwin

package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

func TestOwnedQuarkTimedImportRechecksWholeSelectedRosterHTTPS(t *testing.T) {
	for _, mode := range []string{"removed", "replaced", "reordered"} {
		t.Run(mode, func(t *testing.T) {
			const user, password = "fixture-owner", "synthetic enrolled server fixture"
			const base = "/api/cloud-storage/quark-reference/"
			const label = "Owned scoped Quark"
			const interval = 120 * time.Millisecond
			type remoteFile struct{ id, name, body string }
			first := remoteFile{"first-inbound", "A.txt", "first verified bytes"}
			second := remoteFile{"second-inbound", "B.txt", "second verified bytes"}
			held := remoteFile{"kept-inbound", "Keep.txt", "remote bytes must not replace the local original"}
			replacement := remoteFile{"replacement-inbound", first.name, first.body}
			known := map[string]remoteFile{}
			digests := map[string][32]byte{}
			for _, f := range []remoteFile{first, second, held, replacement} {
				known[f.id] = f
				digests[f.id] = sha256.Sum256([]byte(f.body))
			}
			var moved atomic.Bool
			var calls, transfers atomic.Int32
			run := func(_ context.Context, op, id string, stage *os.Root) (string, []byte, error) {
				calls.Add(1)
				switch op {
				case "browse":
					if id != ownedQuarkFolder {
						return "", nil, fmt.Errorf("unexpected owned folder %q", id)
					}
					files := []remoteFile{first, second, held}
					if moved.Load() {
						switch mode {
						case "removed":
							files = files[1:]
						case "replaced":
							files[0] = replacement
						case "reordered":
							files[0], files[2] = files[2], files[0]
						}
					}
					const bucket = "catalogue"
					const path = bucket + "/roster.jsonl"
					if err := stage.Mkdir(bucket, 0700); err != nil {
						return "", nil, err
					}
					var rows strings.Builder
					for _, row := range files {
						rows.WriteString(ownedQuarkRow(row.id, row.name, len(row.body)))
					}
					if err := stage.WriteFile(path, []byte(rows.String()), 0600); err != nil {
						return "", nil, err
					}
					return bucket, ownedQuarkCatalogue(filepath.Join(stage.Name(), path), len(files)), nil
				case "download":
					f, ok := known[id]
					if !ok || id == held.id || id == replacement.id {
						return "", nil, fmt.Errorf("unexpected owned download %q", id)
					}
					transfers.Add(1)
					// File A has finished its own post-download listing. Move or replace it during
					// file B's download. B still has the same ID, length and independently pinned bytes.
					if id == second.id {
						moved.Store(true)
					}
					if err := stage.Mkdir("download", 0700); err != nil {
						return "", nil, err
					}
					path := filepath.Join("download", f.name)
					if err := stage.WriteFile(path, []byte(f.body), 0600); err != nil {
						return "", nil, err
					}
					b, err := json.Marshal(map[string]any{"action": "download", "type": "result", "code": 0,
						"data": map[string]string{"fileName": f.name, "filePath": filepath.Join(stage.Name(), path)}})
					return "", b, err
				default:
					return "", nil, fmt.Errorf("unexpected owned implementation operation %q", op)
				}
			}
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil || os.Chmod(dir, 0700) != nil {
				t.Fatal("private staging root", err)
			}
			app := filepath.Join(dir, "state.json")
			policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"fixture","license":"CC0","entries":["synthetic prohibited value"]}`))
			if err != nil {
				t.Fatal(err)
			}
			init, err := core.OpenLocalIdentity(app, policy)
			if err != nil {
				t.Fatal(err)
			}
			review, err := init.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: user, DisplayName: "Fixture owner"}, password)
			if err == nil {
				_, err = init.Execute(review.ID, true)
			}
			init.Close()
			if err != nil {
				t.Fatal(err)
			}
			enrollBaiduOwnedAppLibrary(t, app, user, password)
			g, err := core.Open(app)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.Close)
			h := httptest.NewUnstartedServer(nil)
			t.Cleanup(h.Close)
			origin := "https://" + h.Listener.Addr().String()
			s, err := NewWithOrigin(g, "owned-unused-bootstrap", origin, nil)
			if err != nil {
				t.Fatal(err)
			}
			s.storageScheduleInterval = interval
			provider, err := cloudstorage.NewQuarkOwnedBrowser(ownedQuarkFolder, label, t.TempDir(), digests, run)
			if err != nil {
				t.Fatal(err)
			}
			if s.regionalStorage == nil {
				s.regionalStorage = map[string]regionalStorageProvider{}
			}
			s.regionalStorage[cloudstorage.QuarkOwnedProvider] = provider
			h.Config.Handler = s
			h.StartTLS()
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if err := s.DrainStorageSchedules(ctx); err != nil {
					t.Error(err)
				}
			})
			client := h.Client()
			client.Jar, _ = cookiejar.New(nil)
			client.Timeout = 5 * time.Second
			c := &deviceHTTPSClient{client: client, origin: origin}
			if c.call(t, "/api/auth/mode", nil).status != 200 ||
				c.call(t, "/api/login", map[string]string{"username": user, "password": password}).status != 200 {
				t.Fatal("owner login")
			}
			c.refresh(t)
			call := func(action string, in any, want int) []byte {
				t.Helper()
				w := c.call(t, base+action, in)
				if w.tls == 0 || w.status != want {
					t.Fatalf("%s: wanted HTTPS %d, got %d %s", action, want, w.status, w.body)
				}
				return w.body
			}
			list := func() fb.FolderListing { return listBaiduOwnedPairFolder(t, c, "root", "") }
			initial := list()
			localBytes := "original local file, keep exact bytes"
			spec, err := json.Marshal(fb.FolderUploadRequest{Parent: "root", Name: held.name, ParentRevision: initial.Current.Revision, Version: initial.Version, Generation: initial.Generation})
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api/files/folders/upload", strings.NewReader(localBytes))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("X-Happy-Session", c.stamp)
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("X-Happy-Folder-Upload", base64.RawURLEncoding.EncodeToString(spec))
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 201 || res.TLS == nil {
				t.Fatal("failed to create original local file", res.StatusCode)
			}
			before := list()
			if len(before.Items) != 1 || before.Items[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(localBytes))) {
				t.Fatal("original bytes", before.Items)
			}
			call("begin", struct{}{}, 200)
			call("schedule/start", map[string]any{"confirm": true, "sourceFolder": label,
				"destination": cloudBatchTarget{Parent: "root", Revision: before.Current.Revision, Version: before.Version, Generation: before.Generation}}, 200)
			var status storageScheduleStatus
			for until := time.Now().Add(4 * time.Second); ; {
				if err := json.Unmarshal(call("schedule/status", nil, 200), &status); err != nil {
					t.Fatal(err)
				}
				if status.State != "waiting" && status.State != "scanning" {
					break
				}
				if time.Now().After(until) {
					t.Fatalf("first scheduled result missing: %+v", status)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !moved.Load() || transfers.Load() != 2 {
				t.Fatal("both original files were not verified", transfers.Load())
			}
			got := list()
			if mode == "reordered" {
				if status.State != "complete" || len(got.Items) != 3 {
					t.Fatalf("same roster reordered should commit two files: %s %+v", status.State, got.Items)
				}
				wants := map[string]string{first.name: first.body, second.name: second.body, held.name: localBytes}
				for _, item := range got.Items {
					if body, seen := wants[item.Name]; !seen || item.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(body))) {
						t.Fatal("unexpected bytes after harmless reorder", item)
					}
					delete(wants, item.Name)
				}
				return
			}
			if status.State != "check-remote-roster" || status.Active || len(got.Items) != 1 || got.Items[0] != before.Items[0] ||
				got.Version != before.Version || got.Generation != before.Generation {
				t.Fatalf("moved/replaced source must stop before any publication: state=%s active=%t items=%+v", status.State, status.Active, got.Items)
			}
			after := calls.Load()
			time.Sleep(3 * interval)
			call("schedule/status", nil, 200)
			if calls.Load() != after || transfers.Load() != 2 {
				t.Fatal("stopped batch automatically retried")
			}
		})
	}
}
