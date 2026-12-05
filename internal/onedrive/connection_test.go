package onedrive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalDisconnectMakesRestartSilent(t *testing.T) {
	var calls atomic.Int32
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/consumers/oauth2/v2.0/token":
			fmt.Fprint(w, `{"access_token":"fixture-token","token_type":"Bearer","scope":"Files.Read","expires_in":3600}`)
		case "/v1.0/drives/drive/items/folder":
			if r.Header.Get("Authorization") != "Bearer fixture-token" {
				t.Errorf("unexpected Graph credential")
			}
			fmt.Fprint(w, `{"id":"folder","name":"试用目录","folder":{},"parentReference":{"id":"root","driveId":"drive"}}`)
		case "/v1.0/drives/drive/items/folder/children":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
		default:
			t.Errorf("unexpected provider route: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer peer.Close()
	o, err := newOAuth(peer.URL+"/consumers/oauth2/v2.0", "fixture-app", "fixture-secret", "https://happy.example.test/api/onedrive/oauth/callback", peer.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{GraphBase: peer.URL + "/v1.0", DownloadOrigin: "https://download.example", GraphTransport: peer.Client().Transport, DriveID: "drive", FolderID: "folder"}
	conn, err := NewConnection(o, cfg)
	if err != nil {
		t.Fatal(err)
	}
	u, err := conn.Begin("owner", "owner-session")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(u)
	if err = conn.Stage(parsed.Query().Get("state"), "fixture-code"); err != nil {
		t.Fatal(err)
	}
	if err = conn.Confirm(context.Background(), "owner", "other-session"); err == nil {
		t.Fatal("another session completed the grant")
	}
	if calls.Load() != 0 {
		t.Fatal("staged callback contacted provider")
	}
	if err = conn.Confirm(context.Background(), "owner", "owner-session"); err != nil {
		t.Fatal(err)
	}
	if status := conn.Status("owner", "owner-session"); !status.Connected || !strings.Contains(status.Folder, "试用") {
		t.Fatalf("unexpected status: %+v", status)
	}
	if _, err = conn.List(context.Background(), "owner", ""); err != nil {
		t.Fatal(err)
	}
	bound, err := conn.BindScheduledSource("owner", "owner-session", "folder")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range [][3]string{{"owner", "other-session", "folder"}, {"owner", "owner-session", "other"}, {"other", "owner-session", "folder"}, {"owner", "owner-session", ""}} {
		if _, e := conn.BindScheduledSource(h[0], h[1], h[2]); e == nil {
			t.Fatal("schedule bound a different session or scope")
		}
	}
	precheck := calls.Load()
	if _, e := bound.List(bound.Guard(context.Background(), func() bool { return false })); e == nil || calls.Load() != precheck {
		t.Fatal("local revocation guard allowed provider call")
	}
	if err = conn.Disconnect("owner"); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	if bound.Active() || bound.Context().Err() == nil {
		t.Fatal("old scheduled grant is still active")
	}
	if _, e := bound.List(context.Background()); e == nil || calls.Load() != before {
		t.Fatal("stale scheduled grant reached provider")
	}
	restarted, err := NewConnection(o, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []*Connection{conn, restarted} {
		if _, err = x.List(context.Background(), "owner", "folder"); err == nil {
			t.Fatal("list after disconnect succeeded")
		}
		if _, err = x.Download(context.Background(), "owner", "file"); err == nil {
			t.Fatal("download after disconnect succeeded")
		}
		if x.Status("owner", "owner-session").Connected {
			t.Fatal("connection remained active")
		}
	}
	if after := calls.Load(); after != before {
		t.Fatalf("provider called after disconnect: %d -> %d", before, after)
	}
}

func TestNarrowedFolderDoesNotBroadenOrLeaveConfiguredRoot(t *testing.T) {
	var moved atomic.Bool
	p := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		folder := func(id, parent string) {
			fmt.Fprintf(w, `{"id":%q,"name":%q,"folder":{},"parentReference":{"driveId":"drive","id":%q}}`, id, id, parent)
		}
		switch strings.TrimPrefix(r.URL.Path, "/v1.0/drives/drive/items/") {
		case "root":
			folder("root", "home")
		case "sub":
			if moved.Load() {
				folder("sub", "outside")
			} else {
				folder("sub", "root")
			}
		case "outside":
			folder("outside", "home")
		case "home":
			folder("home", "")
		case "sub/children":
			fmt.Fprint(w, `{"value":[]}`)
		default:
			t.Errorf("unexpected fixture route %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer p.Close()
	cli, e := New(Config{GraphBase: p.URL + "/v1.0", DownloadOrigin: "https://download.example", GraphTransport: p.Client().Transport, DriveID: "drive", FolderID: "root", Token: "test"})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := &Connection{active: &currentGrant{owner: "owner", folderName: "root", client: cli, ctx: ctx, cancel: cancel}}
	if e = c.NarrowFolder(context.Background(), "other", "sub"); e == nil {
		t.Fatal("other owner narrowed connection")
	}
	if e = c.NarrowFolder(context.Background(), "owner", "sub"); e != nil {
		t.Fatal(e)
	}
	if status := c.Status("owner", "fixture"); status.Folder != "sub" {
		t.Fatalf("new folder was not bound: %v", status)
	}
	if _, e = c.List(context.Background(), "owner", ""); e != nil {
		t.Fatal("new selected root unavailable", e)
	}
	if e = c.NarrowFolder(context.Background(), "owner", "root"); e == nil {
		t.Fatal("narrowed connection broadened back to original ancestor")
	}
	moved.Store(true)
	if entries, e := c.List(context.Background(), "owner", ""); e == nil || entries != nil {
		t.Fatal("selected folder was moved out of configured ceiling")
	}
}
