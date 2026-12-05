package onedrive

import (
	"bytes"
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
	"time"
)

func TestCreateOnlyUploadUsesDedicatedGrantAndNeverReplays(t *testing.T) {
	for _, mode := range []string{"success", "collision", "unknown", "unapproved-origin", "same-name-after-preview", "signed-redirect", "wrong-parent-readback", "ambiguous-conflict"} {
		t.Run(mode, func(t *testing.T) {
			var graphWrites, transfers, readbacks atomic.Int32
			data := []byte("新文件/owned bytes\x00")
			signed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/readback" {
					if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						t.Error("readback carried unexpected authority")
						w.WriteHeader(403)
						return
					}
					readbacks.Add(1)
					_, _ = w.Write(data)
					return
				}
				transfers.Add(1)
				body, e := io.ReadAll(r.Body)
				if e != nil || !bytes.Equal(body, data) || r.Method != "PUT" || r.URL.Path != "/upload" || r.ContentLength != int64(len(data)) || r.Header.Get("Content-Range") != fmt.Sprintf("bytes 0-%d/%d", len(data)-1, len(data)) || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Referer() != "" {
					t.Error("signed upload received wrong transport or bytes")
					w.WriteHeader(403)
					return
				}
				switch mode {
				case "unknown":
					w.WriteHeader(503)
				case "same-name-after-preview":
					w.WriteHeader(409)
					fmt.Fprint(w, `{"error":{"code":"nameAlreadyExists"}}`)
				case "ambiguous-conflict":
					w.WriteHeader(409)
					fmt.Fprint(w, `{"error":{"code":"invalidUploadSession"}}`)
				case "signed-redirect":
					http.Redirect(w, r, "https://must-not-follow.example.invalid/write", http.StatusTemporaryRedirect)
				default:
					w.WriteHeader(http.StatusCreated)
					fmt.Fprintf(w, `{"id":"new","name":"试用 文件.txt","file":{},"eTag":"new-etag","size":%d,"parentReference":{"driveId":"drive","id":"root"}}`, len(data))
				}
			}))
			defer signed.Close()
			graph := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				const prefix = "/v1.0/drives/drive/items/"
				if r.Method == "POST" {
					graphWrites.Add(1)
					var body struct {
						Item        map[string]any `json:"item"`
						DeferCommit bool           `json:"deferCommit"`
					}
					if !strings.HasPrefix(r.URL.Path, prefix) || r.URL.Path != prefix+"root:/试用 文件.txt:/createUploadSession" || r.Header.Get("Authorization") != "Bearer fixture-write" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Item["@microsoft.graph.conflictBehavior"] != "fail" || body.Item["name"] != "试用 文件.txt" || body.DeferCommit {
						t.Error("create session missing exclusive no-overwrite grant")
						w.WriteHeader(403)
						return
					}
					if mode == "collision" {
						w.WriteHeader(409)
						fmt.Fprint(w, `{"error":{"code":"nameAlreadyExists"}}`)
						return
					}
					where := signed.URL + "/upload?owned=1"
					if mode == "unapproved-origin" {
						where = "https://unapproved.example.invalid/upload"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"uploadUrl": where, "expirationDateTime": time.Now().Add(time.Minute).Format(time.RFC3339)})
					return
				}
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture-read" {
					t.Error("read used the write grant")
					w.WriteHeader(403)
					return
				}
				switch strings.TrimPrefix(r.URL.Path, prefix) {
				case "root":
					fmt.Fprint(w, `{"id":"root","name":"root","folder":{},"parentReference":{"driveId":"drive","id":"drive-home"}}`)
				case "new":
					parent := "root"
					if mode == "wrong-parent-readback" {
						parent = "other"
					}
					fmt.Fprintf(w, `{"id":"new","name":"试用 文件.txt","file":{},"eTag":"new-etag","size":%d,"parentReference":{"driveId":"drive","id":%q}}`, len(data), parent)
				case "other":
					fmt.Fprint(w, `{"id":"other","name":"other","folder":{},"parentReference":{"driveId":"drive","id":"root"}}`)
				case "new/content":
					http.Redirect(w, r, signed.URL+"/readback", 302)
				default:
					t.Error("unexpected fixture read")
					w.WriteHeader(404)
				}
			}))
			defer graph.Close()
			c, e := New(Config{GraphBase: graph.URL + "/v1.0", DownloadOrigin: signed.URL, GraphTransport: graph.Client().Transport, DownloadTransport: signed.Client().Transport, DriveID: "drive", FolderID: "root", Token: "fixture-read"})
			if e != nil {
				t.Fatal(e)
			}
			writer, e := NewCreateOnlyUploader(c, "fixture-write", signed.URL, signed.Client().Transport)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = writer.Create(context.Background(), "root", "../disallowed", data); e == nil || graphWrites.Load() != 0 {
				t.Fatal("invalid name authorized network write")
			}
			got, e := writer.Create(context.Background(), "root", "试用 文件.txt", data)
			test := struct {
				err                  error
				transfers, readbacks int32
			}{nil, 1, 1}
			switch mode {
			case "collision":
				test.err = ErrUploadConflict
				test.transfers = 0
				test.readbacks = 0
			case "unknown", "signed-redirect", "wrong-parent-readback", "ambiguous-conflict":
				test.err = ErrUploadUnconfirmed
				test.readbacks = 0
			case "unapproved-origin":
				test.err = ErrProvider
				test.transfers = 0
				test.readbacks = 0
			case "same-name-after-preview":
				test.err = ErrUploadConflict
				test.readbacks = 0
			}
			if !errors.Is(e, test.err) || transfers.Load() != test.transfers || graphWrites.Load() != 1 || readbacks.Load() != test.readbacks {
				t.Fatalf("outcome=%v transfers=%d graph writes=%d readbacks=%d", e, transfers.Load(), graphWrites.Load(), readbacks.Load())
			}
			if mode == "success" && got.Name != "试用 文件.txt" {
				t.Fatalf("file not verified: %+v", got)
			}
		})
	}
}
