package cloudstorage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestGoogleCreatePinsAttemptAndReconcilesAcceptedDisconnect(t *testing.T) {
	ctx := context.Background()
	payload := []byte("独立源文件")
	writeCalls := 0
	var mu sync.Mutex
	accepted := false
	writable := true
	currentParent := "approvedParent"
	respond := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer owned-fixture" {
			t.Error("wrong synthetic grant")
			w.WriteHeader(403)
			return
		}
		var response any
		switch r.Method + " " + r.URL.Path {
		case "GET /drive/v3/files/approvedParent":
			response = map[string]any{"id": "approvedParent", "name": "approved", "mimeType": googleFolder, "version": "1", "trashed": false, "capabilities": map[string]bool{"canAddChildren": writable}}
		case "GET /drive/v3/files/generateIds":
			if q := r.URL.Query(); q.Get("count") != "1" || q.Get("type") != "files" || q.Get("space") != "drive" {
				t.Error("incorrect ID scope")
			}
			response = map[string]any{"ids": []string{"reservedID"}, "space": "drive", "kind": "drive#generatedIds"}
		case "POST /upload/drive/v3/files":
			writeCalls++
			media, p, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || media != "multipart/related" || r.URL.Query().Get("uploadType") != "multipart" {
				t.Error("wrong upload type")
				w.WriteHeader(400)
				return
			}
			mr := multipart.NewReader(r.Body, p["boundary"])
			head, err := mr.NextPart()
			if err != nil {
				t.Error("missing metadata")
				w.WriteHeader(400)
				return
			}
			var v struct {
				ID, Name, MimeType string
				Parents            []string
			}
			if json.NewDecoder(head).Decode(&v) != nil || v.ID != "reservedID" || v.Name != "备份.txt" ||
				v.MimeType != googleUploadMime || len(v.Parents) != 1 || v.Parents[0] != "approvedParent" {
				t.Errorf("incorrect create metadata %+v", v)
				w.WriteHeader(400)
				return
			}
			bin, err := mr.NextPart()
			if err != nil {
				t.Error("missing data")
				w.WriteHeader(400)
				return
			}
			b, err := bounded(bin, 16<<20)
			if err != nil || !bytes.Equal(b, payload) {
				t.Error("incorrect payload")
				w.WriteHeader(400)
				return
			}
			if accepted {
				w.WriteHeader(409)
				return
			}
			accepted = true
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close() // Commit happened, but no receipt reached Happy.
			return
		case "GET /drive/v3/files/reservedID":
			if !accepted {
				w.WriteHeader(404)
				return
			}
			if r.URL.Query().Get("alt") == "media" {
				if currentParent != "approvedParent" {
					t.Error("fetched bytes from a moved file")
				}
				_, _ = w.Write(payload)
				return
			}
			response = map[string]any{"id": "reservedID", "name": "备份.txt", "mimeType": googleUploadMime,
				"parents": []string{currentParent}, "version": "1", "trashed": false, "size": "15", "capabilities": map[string]bool{"canDownload": true}}
		default:
			t.Errorf("unexpected method or path: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		respond(w, response)
	}))
	defer ts.Close()
	c, err := newGooglePickerCatalog(ts.URL, "approvedParent", "owned-fixture", ts.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.googlePrepareCreate(ctx, "备份.txt", payload)
	if err != nil || a.ID != "reservedID" || a.Parent != "approvedParent" {
		t.Fatalf("prepare: %#v %v", a, err)
	}
	approve := func(context.Context) error { return nil }
	deny := func(context.Context) error { return errors.New("owned approval withdrawn") }
	if err := c.googleSendCreate(ctx, a, payload, deny); !errors.Is(err, ErrScope) {
		t.Fatalf("denied: %v", err)
	}
	fake := a
	fake.Parent = "unapproved"
	if err := c.googleSendCreate(ctx, fake, payload, approve); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong folder: %v", err)
	}
	mu.Lock()
	writable = false
	mu.Unlock()
	if err := c.googleSendCreate(ctx, a, payload, approve); !errors.Is(err, ErrScope) {
		t.Fatalf("read-only folder: %v", err)
	}
	mu.Lock()
	writable = true
	mu.Unlock()
	if err := c.googleSendCreate(ctx, a, payload, approve); !errors.Is(err, errGoogleCreateUnknown) {
		t.Fatalf("lost response: %v", err)
	}
	got, err := c.googleReadCreateReceipt(ctx, a)
	if err != nil || got.ID != a.ID || got.Name != a.Name || got.Bytes != int64(len(payload)) {
		t.Fatalf("readback: %#v %v", got, err)
	}
	mu.Lock()
	currentParent = "movedElsewhere"
	mu.Unlock()
	if _, err := c.googleReadCreateReceipt(ctx, a); !errors.Is(err, errGoogleCreateUnknown) {
		t.Fatalf("moved: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if writeCalls != 1 {
		t.Fatalf("expected one write, got %d", writeCalls)
	}
}
