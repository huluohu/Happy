//go:build linux

package onedrive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOneDriveUploadApprovalBindsExactFileAndLosesAuthorityOnDisconnect(t *testing.T) {
	var puts, graphs atomic.Int32
	data := []byte("owner sees exact prepared bytes")
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/put" {
			puts.Add(1)
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"id":"new","file":{},"eTag":"new","name":"shown.txt","parentReference":{"id":"folder","driveId":"drive"},"size":%d}`, len(data))
			return
		}
		if r.URL.Path == "/get" {
			_, _ = w.Write(data)
			return
		}
		t.Error("unknown signed route")
		w.WriteHeader(403)
	}))
	defer edge.Close()
	graph := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		graphs.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, ":/createUploadSession"):
			fmt.Fprintf(w, `{"uploadUrl":%q,"expirationDateTime":%q}`, edge.URL+"/put", time.Now().Add(time.Minute).Format(time.RFC3339))
		case strings.HasSuffix(r.URL.Path, "/new/content"):
			http.Redirect(w, r, edge.URL+"/get", 302)
		case strings.HasSuffix(r.URL.Path, "/new"):
			fmt.Fprintf(w, `{"id":"new","file":{},"eTag":"new","name":"shown.txt","parentReference":{"id":"folder","driveId":"drive"},"size":%d}`, len(data))
		case strings.HasSuffix(r.URL.Path, "/folder"):
			fmt.Fprint(w, `{"id":"folder","name":"我的文件夹","folder":{},"parentReference":{"driveId":"drive","id":"home"}}`)
		default:
			t.Error("unknown Graph operation")
			w.WriteHeader(403)
		}
	}))
	defer graph.Close()
	cfg := Config{GraphBase: graph.URL + "/v1.0", DownloadOrigin: edge.URL, GraphTransport: graph.Client().Transport, DownloadTransport: edge.Client().Transport, DriveID: "drive", FolderID: "folder", Token: "only-read"}
	c, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	up, e := NewCreateOnlyUploader(c, "write-token", edge.URL, edge.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	journal := filepath.Join(t.TempDir(), "private")
	if e = os.Mkdir(journal, 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	original := &currentGrant{owner: "owner", client: c, ctx: ctx, cancel: cancel}
	base := &Connection{active: original}
	w := &UploadWorkflow{base: base, journalPath: journal}
	local, stop := context.WithTimeout(ctx, time.Minute)
	defer stop()
	w.active = &uploadConnection{owner: "owner", session: "original-session", base: original, account: testUploadAccount, folder: "folder", folderName: "我的文件夹", uploader: up, ctx: local, cancel: stop}
	first, e := w.Preview("owner", "original-session", "shown.txt", data)
	if e != nil || first.ID == "" || graphs.Load() != 0 || puts.Load() != 0 {
		t.Fatalf("preview triggered provider calls: %+v %v", first, e)
	}
	h := sha256.Sum256(data)
	if first.SHA256 != hex.EncodeToString(h[:]) || first.Folder != "我的文件夹" || first.Name != "shown.txt" {
		t.Fatalf("owner review did not name exact outcome: %+v", first)
	}
	if _, e = w.Commit(context.Background(), "owner", "foreign-session", first.ID); e == nil || graphs.Load() != 0 {
		t.Fatal("other session completed owner review")
	}
	if e = w.CancelReview("owner", "original-session", first.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = w.Commit(context.Background(), "owner", "original-session", first.ID); e == nil || graphs.Load() != 0 {
		t.Fatal("cancelled review contacted provider")
	}
	review, e := w.Preview("owner", "original-session", "shown.txt", data)
	if e != nil {
		t.Fatal(e)
	}
	result, e := w.Commit(context.Background(), "owner", "original-session", review.ID)
	if e != nil || result.Name != "shown.txt" || result.SHA256 != first.SHA256 || puts.Load() != 1 {
		t.Fatalf("approved file not verified: %+v %v", result, e)
	}
	n := graphs.Load()
	if e = base.Disconnect("owner"); e != nil {
		t.Fatal(e)
	}
	if _, e = w.Preview("owner", "original-session", "other.txt", data); !errors.Is(e, ErrDisconnected) || graphs.Load() != n || puts.Load() != 1 {
		t.Fatal("read connection withdrawal did not remove upload authority")
	}
}
