package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"happy.local/happy/internal/core"
)

func TestDAVSourceDeleteChecksBackupAndRemovesOnlyReviewedFile(t *testing.T) {
	const listen = "127.0.0.1:16666"
	const from = "审计 A.txt"

	const tag = `"v1"`
	base := t.TempDir()
	storage := t.TempDir()
	contents := []byte{7, 0, 3, 255}
	old := filepath.Join(storage, from)
	neighbor := filepath.Join(storage, "neighbor.txt")
	if err := os.WriteFile(neighbor, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, contents, 0600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var methods []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		methods = append(methods, r.Method)
		if u, p, ok := r.BasicAuth(); !ok || u != "writer" || p != "fixture-only" {
			w.WriteHeader(403)
			return
		}
		switch r.Method {
		case "PROPFIND":
			if r.URL.Path != "/archive/" || r.Header.Get("Depth") != "1" {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(207)
			_, _ = io.WriteString(w, `<D:multistatus xmlns:D="DAV:"><D:response><D:href>/archive/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response><D:response><D:href>/archive/%E5%AE%A1%E8%AE%A1%20A.txt</D:href><D:propstat><D:prop><D:resourcetype/><D:getetag>"v1"</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`)
		case "GET":
			switch r.URL.Path {
			case "/archive/" + from:
				if r.Header.Get("If-Match") != tag {
					w.WriteHeader(412)
					return
				}
				w.Header().Set("ETag", tag)
				http.ServeFile(w, r, old)
			default:
				w.WriteHeader(400)
			}
		case "DELETE":
			if r.URL.Path != "/archive/"+from || r.Header.Get("If-Match") != tag || r.ContentLength != 0 {
				w.WriteHeader(412)
				return
			}
			if err := os.Remove(old); err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
		case "HEAD":
			if r.URL.Path != "/archive/"+from {
				w.WriteHeader(400)
				return
			}
			http.ServeFile(w, r, old)
		default:
			w.WriteHeader(405)
		}
	}))
	defer s.Close()
	state, secrets := filepath.Join(base, "state"), filepath.Join(base, "secrets")
	for _, path := range []string{state, secrets} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	caRaw := s.Certificate().Raw
	caPath := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caRaw}), 0600); err != nil {
		t.Fatal(err)
	}
	endpoint := s.URL + "/archive/"
	if err := runDAVSourceRegister([]string{"--data=" + state, "--listen=" + listen, "--collection=" + endpoint, "--ca=" + caPath}, io.Discard); err != nil {
		t.Fatal(err)
	}
	registry, err := core.OpenNativeDAVRegistry(state, "16666")
	if err != nil {
		t.Fatal(err)
	}
	catalog, _, err := registry.Catalog()
	if err != nil || catalog.Active == "" {
		t.Fatal("source missing", err)
	}
	cas := sha256.Sum256(caRaw)
	secret, err := json.Marshal(map[string]string{"endpoint": endpoint, "caSHA256": hex.EncodeToString(cas[:]), "username": "writer", "password": "fixture-only"})
	if err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(secrets, "writer.json")
	if err = os.WriteFile(cred, secret, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(contents)
	digest := hex.EncodeToString(sum[:])
	backupDir := filepath.Join(base, "backup")
	if err := os.Mkdir(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(backupDir, "copy.bin")
	if err := os.WriteFile(backup, []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--delete-only", "--registered-data=" + state, "--listen=" + listen, "--source-id=" + catalog.Active, "--credential=" + cred, "--file=" + from, "--backup=" + backup, "--if-match=" + tag, "--sha256=" + digest}
	run := func(flags []string, want string, success bool) {
		t.Helper()
		var buf bytes.Buffer
		var err error
		if bin := os.Getenv("HAPPY_DAV_DELETE_WITNESS_BINARY"); bin != "" {
			raw, e := exec.CommandContext(t.Context(), bin, append([]string{davSourceDeleteCommand}, flags...)...).CombinedOutput()
			buf.Write(raw)
			err = e
		} else {
			err = runDAVSourceDelete(t.Context(), flags, &buf)
			if err != nil {
				buf.WriteString(err.Error())
			}
		}
		if (err == nil) != success || !strings.Contains(buf.String(), want) || strings.Contains(buf.String(), "fixture-only") {
			t.Fatalf("got %q, %v; expected %q", buf.String(), err, want)
		}
	}
	run(args[1:], "dav_source_delete_usage", false)
	run(args, "dav_source_backup_mismatch", false)
	if err := os.WriteFile(backup, contents, 0600); err != nil {
		t.Fatal(err)
	}
	stale := slices.Clone(args)
	stale[7] = `--if-match="stale"`
	run(stale, "dav_source_revision_changed", false)
	run(args, "dav-source-file-deleted-and-absent "+digest, true)
	if _, err = os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old file still exists", err)
	}
	if data, err := os.ReadFile(backup); err != nil || !bytes.Equal(data, contents) {
		t.Fatal("backup changed", err)
	}
	if data, err := os.ReadFile(neighbor); err != nil || string(data) != "keep" {
		t.Fatal("neighbor changed", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(methods, []string{"PROPFIND", "PROPFIND", "GET", "DELETE", "HEAD"}) {
		t.Fatalf("unexpected methods %v", methods)
	}
}
