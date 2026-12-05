package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/net/webdav"
	"happy.local/happy/internal/core"
)

func TestNativeDAVManagementMkdirRequiresOwnerAndWriter(t *testing.T) {
	var hits atomic.Int32
	var originMu sync.Mutex
	storage := t.TempDir()
	upstream := webdav.Handler{Prefix: "/owned", FileSystem: webdav.Dir(storage), LockSystem: webdav.NewMemLS()}
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if user, pw, ok := r.BasicAuth(); !ok || user != "writer" || pw != "fixture-only" {
			w.WriteHeader(403)
			return
		}
		originMu.Lock()
		defer originMu.Unlock()
		if r.Method == http.MethodPut {
			if r.Header.Get("If-None-Match") != "*" {
				w.WriteHeader(400)
				return
			}
			if _, err := os.Stat(filepath.Join(storage, "报告 A.bin")); err == nil {
				w.WriteHeader(412)
				return
			}
		}
		upstream.ServeHTTP(w, r)
	}))
	defer provider.Close()
	s, owner, anon := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	base := t.TempDir()
	data := filepath.Join(base, "data")
	creds := filepath.Join(base, "private")
	for _, p := range []string{data, creds} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	_, port, _ := net.SplitHostPort(s.host)
	registry, err := core.OpenNativeDAVRegistry(data, port)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := provider.URL + "/owned/"
	selected, err := registry.Prepare(endpoint, provider.Certificate(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = registry.Publish(selected); err != nil {
		t.Fatal(err)
	}
	sourceID, err := registry.SourceID(selected)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureDAVFiles(endpoint, provider.Certificate(), nil, false); err != nil {
		t.Fatal(err)
	}
	const statusPath = "/api/files/dav-source/write"
	const createPath = statusPath + "/mkdir"
	dataRequest := map[string]any{"sourceId": sourceID, "folder": []string{}, "name": "项目 A", "confirm": true}
	if reply := owner.call(t, createPath, dataRequest); reply.status != 404 {
		t.Fatalf("not opted in: %v %s", reply.status, reply.body)
	}
	ca := sha256.Sum256(provider.Certificate().Raw)
	credential, err := json.Marshal(map[string]string{"endpoint": endpoint, "caSHA256": hex.EncodeToString(ca[:]), "username": "writer", "password": "fixture-only"})
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(creds, "writer.json")
	if err = os.WriteFile(secret, credential, 0600); err != nil {
		t.Fatal(err)
	}
	// The fixed-source reader must not acquire a write capability just
	// because it happens to have the same endpoint as a registry entry.
	if err = s.ConfigureDAVMkdir(registry, data, secret); err == nil || hits.Load() != 0 {
		t.Fatal("fixed read-only source acquired a registered writer")
	}
	if err = s.ConfigureRegisteredDAVFiles(registry, endpoint, provider.Certificate(), nil, false, ""); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureDAVMkdir(registry, data, secret); err != nil {
		t.Fatal(err)
	}
	if reply := owner.call(t, statusPath+"/rename", nil); reply.status != 404 {
		t.Fatalf("mkdir opt-in must not enable rename: %d %s", reply.status, reply.body)
	}
	if reply := anon.call(t, createPath, dataRequest); reply.status != 403 {
		t.Fatalf("anonymous request: %v %s", reply.status, reply.body)
	}
	if reply := owner.call(t, statusPath, nil); reply.status != 200 {
		t.Fatalf("capability: %v %s", reply.status, reply.body)
	}
	if reply := owner.callWithHeaders(t, createPath, dataRequest, map[string]string{"Origin": "https://foreign.test"}); reply.status != 403 || hits.Load() != 0 {
		t.Fatalf("foreign origin: %v", reply.status)
	}
	if reply := owner.callWithHeaders(t, createPath, dataRequest, map[string]string{"X-Happy-Owner": "unknown"}); reply.status != 403 || hits.Load() != 0 {
		t.Fatalf("invalid owner stamp: %v", reply.status)
	}
	notConfirmed := map[string]any{"sourceId": sourceID, "folder": []string{}, "name": "项目 A", "confirm": false}
	if reply := owner.call(t, createPath, notConfirmed); reply.status != 400 || hits.Load() != 0 {
		t.Fatalf("not confirmed: %v", reply.status)
	}
	wrong := map[string]any{"sourceId": "another", "folder": []string{}, "name": "项目 A", "confirm": true}
	if reply := owner.call(t, createPath, wrong); reply.status != 409 || hits.Load() != 0 {
		t.Fatalf("stale source: %v %s, upstream=%v", reply.status, reply.body, hits.Load())
	}
	if reply := owner.call(t, createPath, dataRequest); reply.status != 201 || hits.Load() != 2 {
		t.Fatalf("mkdir: %v %s, upstream=%v", reply.status, reply.body, hits.Load())
	}
	if st, e := os.Stat(filepath.Join(storage, "项目 A")); e != nil || !st.IsDir() {
		t.Fatal("directory not created", e)
	}
	const uploadPath = statusPath + "/create"
	original := []byte{0, 0xff, 10, 13, 0x80, 41}
	digest := sha256.Sum256(original)
	meta := map[string]any{"sourceId": sourceID, "folder": []string{"项目 A"}, "name": "报告 A.bin", "sha256": hex.EncodeToString(digest[:]), "confirm": true}
	if reply := postNativeDAVCreate(t, owner, uploadPath, meta, original, ""); reply.status != 404 || hits.Load() != 2 {
		t.Fatalf("mkdir only must not enable upload: %v %s", reply.status, reply.body)
	}
	if err = s.ConfigureDAVCreate(registry, data, secret); err != nil {
		t.Fatal(err)
	}
	if reply := owner.call(t, uploadPath, nil); reply.status != 200 {
		t.Fatalf("create capability: %v %s", reply.status, reply.body)
	}
	for _, tc := range []struct {
		name   string
		client *deviceHTTPSClient
		origin string
		body   []byte
		want   int
	}{
		{"anonymous", anon, "", original, 403},
		{"foreign", owner, "https://foreign.test", original, 403},
		{"checksum", owner, "", []byte("wrong"), 400},
		{"too large", owner, "", make([]byte, 8<<20+1), 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if reply := postNativeDAVCreate(t, tc.client, uploadPath, meta, tc.body, tc.origin); reply.status != tc.want || hits.Load() != 2 {
				t.Fatalf("got %v %s; upstream=%d, want HTTP %d with no upstream requests", reply.status, reply.body, hits.Load(), tc.want)
			}
		})
	}
	if reply := postNativeDAVCreate(t, owner, uploadPath, meta, original, ""); reply.status != 201 || hits.Load() != 5 {
		t.Fatalf("create: %v %s; upstream=%d", reply.status, reply.body, hits.Load())
	}
	if reply := postNativeDAVCreate(t, owner, uploadPath, meta, original, ""); reply.status != 409 || hits.Load() != 6 {
		t.Fatalf("existing: %v %s; upstream=%d", reply.status, reply.body, hits.Load())
	}
	if got, err := os.ReadFile(filepath.Join(storage, "项目 A", "报告 A.bin")); err != nil || !bytes.Equal(got, original) {
		t.Fatal("uploaded bytes did not match", err)
	}
	if err = os.Remove(secret); err != nil {
		t.Fatal(err)
	}
	if reply := owner.call(t, createPath, dataRequest); reply.status != 424 || hits.Load() != 6 {
		t.Fatalf("revoked credential: %v %s, upstream=%v", reply.status, reply.body, hits.Load())
	}
	if reply := postNativeDAVCreate(t, owner, uploadPath, meta, original, ""); reply.status != 424 || hits.Load() != 6 {
		t.Fatalf("revoked upload credential: %v %s, upstream=%d", reply.status, reply.body, hits.Load())
	}
}

func postNativeDAVCreate(t *testing.T, c *deviceHTTPSClient, path string, data any, body []byte, origin string) deviceHTTPSReply {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, c.origin+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if origin == "" {
		origin = c.origin
	}
	headers := map[string]string{"Origin": origin, "Sec-Fetch-Site": "same-origin",
		"Content-Type": "application/octet-stream", "X-Happy-DAV-Create": base64.RawURLEncoding.EncodeToString(raw),
		"X-Happy-Session": c.stamp, "X-Happy-Owner": c.owner}
	for key, value := range headers {
		if value != "" {
			req.Header.Set(key, value)
		}
	}
	response, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	got, err := io.ReadAll(io.LimitReader(response.Body, 8192))
	if err != nil {
		t.Fatal(err)
	}
	return deviceHTTPSReply{status: response.StatusCode, body: got}
}
