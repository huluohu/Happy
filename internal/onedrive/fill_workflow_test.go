package onedrive

import (
	"context"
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

func TestOwnerFillApprovalCreatesOnlyMissingAndIsQuietOnSecondRun(t *testing.T) {
	var posts, puts atomic.Int32
	item := `{"id":"new","name":"new.txt","file":{},"size":4,"eTag":"fresh","parentReference":{"id":"folder","driveId":"drive"}}`
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("unexpected edge token")
		}
		switch r.URL.Path {
		case "/upload":
			puts.Add(1)
			w.WriteHeader(201)
			fmt.Fprint(w, item)
		case "/download":
			fmt.Fprint(w, "new!")
		default:
			t.Error("unexpected edge request")
			w.WriteHeader(404)
		}
	}))
	defer edge.Close()
	graph := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":/createUploadSession") {
			posts.Add(1)
			if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer only-write" {
				t.Error("unexpected create grant")
				w.WriteHeader(403)
				return
			}
			fmt.Fprintf(w, `{"uploadUrl":%q,"expirationDateTime":%q}`, edge.URL+"/upload", time.Now().Add(time.Minute).Format(time.RFC3339))
			return
		}
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer only-read" {
			t.Error("unexpected read grant")
			w.WriteHeader(403)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/v1.0/drives/drive/items/") {
		case "folder":
			fmt.Fprint(w, `{"id":"folder","name":"remote","folder":{},"parentReference":{"id":"root","driveId":"drive"}}`)
		case "folder/children":
			if puts.Load() == 0 {
				fmt.Fprint(w, `{"value":[]}`)
			} else {
				fmt.Fprintf(w, `{"value":[%s]}`, item)
			}
		case "new":
			fmt.Fprint(w, item)
		case "new/content":
			http.Redirect(w, r, edge.URL+"/download", 302)
		default:
			t.Error("unexpected Graph call")
			w.WriteHeader(404)
		}
	}))
	defer graph.Close()
	c, e := New(Config{GraphBase: graph.URL + "/v1.0", DownloadOrigin: edge.URL, GraphTransport: graph.Client().Transport, DownloadTransport: edge.Client().Transport, DriveID: "drive", FolderID: "folder", Token: "only-read"})
	if e != nil {
		t.Fatal(e)
	}
	up, e := NewCreateOnlyUploader(c, "only-write", edge.URL, edge.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(t.TempDir(), "private")
	if e = os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	original := &currentGrant{owner: "owner", client: c, ctx: ctx, cancel: cancel}
	active := &uploadConnection{owner: "owner", session: "owner-session", base: original, account: strings.Repeat("0", 63) + "1", folder: "folder", uploader: up, ctx: ctx, cancel: cancel}
	w := &UploadWorkflow{base: &Connection{active: original}, active: active, journalPath: dir}
	for n := 0; n < 2; n++ {
		review, e := w.PrepareFill(context.Background(), "owner", "owner-session", []FillSourceFile{{Name: "new.txt", Data: []byte("new!")}})
		if e != nil || len(review.Plan.Items) != 1 || posts.Load() != int32(n) {
			t.Fatalf("read-only review failed: %+v %v", review, e)
		}
		if n == 0 && review.Plan.Items[0].Decision != FillCreate || n == 1 && review.Plan.Items[0].Decision != FillSkipIdentical {
			t.Fatalf("incorrect ordered review %+v", review)
		}
		if _, e = w.CommitFill(context.Background(), "owner", "other-session", review.ID); e == nil {
			t.Fatal("another session consumed the fill review")
		}
		out, e := w.CommitFill(context.Background(), "owner", "owner-session", review.ID)
		if e != nil || !out.Complete || len(out.Items) != 1 || posts.Load() != 1 || puts.Load() != 1 {
			t.Fatalf("execution/repeat %+v %v writes=%d transfers=%d", out, e, posts.Load(), puts.Load())
		}
	}
}
