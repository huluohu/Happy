package onedrive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReadOnlyBoundFolder(t *testing.T) {
	var moved atomic.Bool
	var contentCalls atomic.Int32
	payload := []byte("Happy 原始文件\x00\n")
	download := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/signed" || r.URL.Query().Get("proof") != "fixture" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Referer() != "" {
			t.Errorf("unexpected download request")
			w.WriteHeader(403)
			return
		}
		contentCalls.Add(1)
		_, _ = w.Write(payload)
	}))
	defer download.Close()
	graph := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected Graph request")
			w.WriteHeader(403)
			return
		}
		item := func(id, parent string, folder bool) map[string]any {
			data := map[string]any{"id": id, "name": id, "parentReference": map[string]string{"id": parent, "driveId": "drive"}, "eTag": "revision"}
			if folder {
				data["folder"] = map[string]any{}
			} else {
				data["file"] = map[string]any{}
				data["size"] = len(payload)
			}
			return data
		}
		switch strings.TrimPrefix(r.URL.Path, "/v1.0/drives/drive/items/") {
		case "chosen":
			_ = json.NewEncoder(w).Encode(item("chosen", "root", true))
		case "sub":
			_ = json.NewEncoder(w).Encode(item("sub", "chosen", true))
		case "file":
			parent := "sub"
			if moved.Load() {
				parent = "outside"
			}
			_ = json.NewEncoder(w).Encode(item("file", parent, false))
		case "outside":
			_ = json.NewEncoder(w).Encode(item("outside", "root", true))
		case "root":
			_ = json.NewEncoder(w).Encode(item("root", "", true))
		case "remote":
			x := item("remote", "chosen", false)
			x["remoteItem"] = map[string]string{"id": "external"}
			_ = json.NewEncoder(w).Encode(x)
		case "chosen/children":
			x := item("remote", "chosen", false)
			x["remoteItem"] = map[string]string{"id": "external"}
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{item("sub", "chosen", true), x}})
		case "file/content":
			http.Redirect(w, r, download.URL+"/signed?proof=fixture", http.StatusFound)
		default:
			t.Errorf("unexpected Graph path: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer graph.Close()
	c, err := New(Config{GraphBase: graph.URL + "/v1.0", DownloadOrigin: download.URL, GraphTransport: graph.Client().Transport, DownloadTransport: download.Client().Transport, DriveID: "drive", FolderID: "chosen", Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	list, err := c.List(context.Background(), "chosen")
	if err != nil || len(list) != 1 || list[0].ID != "sub" {
		t.Fatalf("only the owned child should be listed: %v %v", list, err)
	}
	result, err := c.Download(context.Background(), "file")
	if err != nil || !bytes.Equal(result.Bytes, payload) || sha256.Sum256(result.Bytes) != sha256.Sum256(payload) {
		t.Fatalf("download mismatch: %v", err)
	}
	moved.Store(true)
	for _, id := range []string{"file", "remote", "outside"} {
		if _, err = c.Download(context.Background(), id); err == nil {
			t.Fatal(fmt.Sprintf("%s escaped the chosen folder or was not a regular file", id))
		}
	}
	if n := contentCalls.Load(); n != 1 {
		t.Fatalf("unexpected download requests: %d", n)
	}
}
