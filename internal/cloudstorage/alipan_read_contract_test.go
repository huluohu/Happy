package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAlipanPersonalProtocolPagesBoundBytesAndDisconnect(t *testing.T) {
	const token = "only-fixture-alipan-token"
	const folder = "selected-folder"
	const drive = "resource-drive"
	const id = "AlipanFileB"
	stamp := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	want := bytes.Repeat([]byte("精确下载"), 450000)
	if len(want) < 5<<20 {
		t.Fatal("use dedicated large-file fixture")
	}
	var all, cdn atomic.Int32
	var state atomic.Value
	state.Store("normal")
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdn.Add(1)
		if r.Method != "GET" || r.URL.Path != "/owned/large-file" || r.URL.RawQuery != "signed=fixture-proof" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("credential leak or unexpected CDN request")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(want)))
		w.Write(want)
	}))
	defer peer.Close()
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		all.Add(1)
		w.Header().Set("Content-Type", "application/json")
		out := json.NewEncoder(w)
		mode := state.Load().(string)
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("wrong API authorization")
			w.WriteHeader(400)
			return
		}
		contact := func(fid, parent, kind string) map[string]any {
			f := map[string]any{"drive_id": drive, "parent_file_id": parent, "file_id": fid, "type": kind, "name": "文件", "updated_at": stamp.Format(time.RFC3339Nano)}
			if kind == "file" {
				f["size"] = len(want)
				f["name"] = "交付核对.txt"
				f["content_hash"] = "provider-hash-not-sha256"
			}
			return f
		}
		var b struct {
			Drive  string `json:"drive_id"`
			Folder string `json:"parent_file_id"`
			Marker string `json:"marker"`
			ID     string `json:"file_id"`
			Expiry int    `json:"expire_sec"`
			Limit  int    `json:"limit"`
		}
		if r.Method == "POST" && r.ContentLength > 0 && json.NewDecoder(r.Body).Decode(&b) != nil {
			t.Error("invalid JSON")
			return
		}
		switch r.URL.Path {
		case "/oauth/users/scopes":
			if r.Method != "GET" {
				t.Error("scope method")
			}
			scope := []map[string]string{{"scope": "user:base"}, {"scope": "file:all:read"}}
			if mode == "missing" {
				scope = scope[:1]
			}
			if mode == "write" {
				scope = append(scope, map[string]string{"scope": "file:all:write"})
			}
			out.Encode(map[string]any{"id": "fixture-user", "scopes": scope})
		case "/adrive/v1.0/user/getDriveInfo":
			if r.Method != "POST" {
				t.Error("drive method")
			}
			d := drive
			if mode == "wrongDrive" {
				d = "other-drive"
			}
			out.Encode(map[string]any{"user_id": "fixture-user", "default_drive_id": "default-drive", "resource_drive_id": d, "backup_drive_id": "backup-drive"})
		case "/adrive/v1.0/openFile/list":
			if r.Method != "POST" || b.Drive != drive || b.Folder != folder || b.Limit != 100 {
				t.Error("list exceeded approved folder or page size")
				return
			}
			if b.Marker == "" {
				out.Encode(map[string]any{"items": []any{contact("ChildFolder", folder, "folder")}, "next_marker": "page-two"})
			} else if b.Marker == "page-two" {
				next := ""
				if mode == "cycle" {
					next = "page-two"
				}
				a := contact(id, folder, "file")
				if mode == "crossDrive" {
					a["drive_id"] = "backup-drive"
				}
				out.Encode(map[string]any{"items": []any{a}, "next_marker": next})
			} else {
				t.Error("unexpected paging cursor")
			}
		case "/adrive/v1.0/openFile/get":
			if r.Method != "POST" || b.Drive != drive || b.ID != id {
				t.Error("unscoped file metadata")
				return
			}
			parent := folder
			if mode == "moved" || (mode == "moveAfter" && cdn.Load() > 1) {
				parent = "neighbor-folder"
			}
			out.Encode(contact(id, parent, "file"))
		case "/adrive/v1.0/openFile/getDownloadUrl":
			if r.Method != "POST" || b.Drive != drive || b.ID != id || b.Expiry != 120 {
				t.Error("unscoped download URL")
				return
			}
			url := peer.URL + "/owned/large-file?signed=fixture-proof"
			expires := stamp.Add(2 * time.Minute)
			if mode == "expired" {
				expires = stamp
			}
			if mode == "foreign" {
				url = "https://unapproved.invalid/owned/large-file"
			}
			if mode == "credential" {
				url += "&access_token=" + token
			}
			out.Encode(map[string]any{"method": "GET", "expiration": expires.Format(time.RFC3339Nano), "url": url})
		default:
			t.Error("unexpected vendor call", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer api.Close()
	ctx := context.Background()
	raw, err := newAlipanReadContract(api.URL, peer.URL, token, drive, folder, api.Client().Transport, func() time.Time { return stamp })
	if err != nil {
		t.Fatal(err)
	}
	cat, err := raw.List(ctx)
	if err != nil || cat.Coverage != AuthorizedSubset || len(cat.Entries) != 2 || cat.Entries[1].ID != id || cat.Entries[1].Name != "交付核对.txt" {
		t.Fatalf("pagination: %+v, %v", cat, err)
	}
	got, err := raw.Download(ctx, id)
	if err != nil || got.Entry != cat.Entries[1] || !bytes.Equal(want, got.Data) || got.SHA256 != fmt.Sprintf("%x", sha256.Sum256(want)) || cdn.Load() != 1 {
		t.Fatalf("download mismatch %d %v", cdn.Load(), err)
	}
	for _, mode := range []string{"missing", "write", "wrongDrive", "cycle", "crossDrive"} {
		state.Store(mode)
		if result, err := raw.List(ctx); err == nil || result.Entries != nil {
			t.Fatal("listing accepted", mode)
		}
	}
	for _, mode := range []string{"moved", "expired", "foreign", "credential"} {
		state.Store(mode)
		before := cdn.Load()
		if result, err := raw.Download(ctx, id); err == nil || result.Data != nil || cdn.Load() != before {
			t.Fatal("blocked path contacted CDN or emitted data", mode, err)
		}
	}
	state.Store("moveAfter")
	if result, err := raw.Download(ctx, id); err == nil || result.Data != nil || cdn.Load() != 2 {
		t.Fatal("moved while downloading")
	}
	state.Store("normal")
	bg, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &BrowserConnection{clock: func() time.Time { return stamp }, lease: &browserLease{owner: "alice", pending: &regionalConsent{}, expires: stamp.Add(time.Minute), ctx: bg, cancel: cancel, reader: raw}}
	if a, err := c.Download(ctx, "alice", id); err != nil || !bytes.Equal(a.Data, want) {
		t.Fatal("fixture lease", err)
	}
	c.Disconnect("alice")
	reopened := &BrowserConnection{clock: func() time.Time { return stamp }}
	n := all.Load()
	for _, c := range []*BrowserConnection{c, reopened} {
		if a, err := c.Download(ctx, "alice", id); !errors.Is(err, ErrScope) || a.Data != nil || all.Load() != n {
			t.Fatal("reused disconnected token", err)
		}
	}
}
