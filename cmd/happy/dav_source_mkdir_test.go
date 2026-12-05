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

	"golang.org/x/net/webdav"
	"happy.local/happy/internal/core"
)

func TestDAVSourceMkdirWritesRealWebDAVDirectory(t *testing.T) {
	const listen = "127.0.0.1:16666"
	const leaf = "项目 A"
	base := t.TempDir()
	storage := t.TempDir()
	parent := filepath.Join(storage, "季度")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(parent, "keep.txt")
	if err := os.WriteFile(protected, []byte("preserved"), 0600); err != nil {
		t.Fatal(err)
	}
	handler := webdav.Handler{Prefix: "/archive", FileSystem: webdav.Dir(storage), LockSystem: webdav.NewMemLS()}
	var mu sync.Mutex
	var methods []string
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if u, p, ok := r.BasicAuth(); !ok || u != "writer" || p != "fixture-only" {
			w.WriteHeader(403)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer source.Close()
	registered := filepath.Join(base, "state")
	secretDir := filepath.Join(base, "secret")
	for _, dir := range []string{registered, secretDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	certificate := source.Certificate().Raw
	caPath := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}), 0600); err != nil {
		t.Fatal(err)
	}
	endpoint := source.URL + "/archive/"
	if err := runDAVSourceRegister([]string{"--data=" + registered, "--listen=" + listen, "--collection=" + endpoint, "--ca=" + caPath}, io.Discard); err != nil {
		t.Fatal(err)
	}
	registry, err := core.OpenNativeDAVRegistry(registered, "16666")
	if err != nil {
		t.Fatal(err)
	}
	catalog, _, err := registry.Catalog()
	if err != nil || catalog.Active == "" {
		t.Fatal("missing source", err)
	}
	hash := sha256.Sum256(certificate)
	secret, err := json.Marshal(map[string]string{"endpoint": endpoint, "caSHA256": hex.EncodeToString(hash[:]), "username": "writer", "password": "fixture-only"})
	if err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(secretDir, "writer.json")
	if err = os.WriteFile(cred, secret, 0600); err != nil {
		t.Fatal(err)
	}
	prefix := []string{"--registered-data=" + registered, "--listen=" + listen, "--source-id=" + catalog.Active, "--credential=" + cred}
	run := func(success bool, want string, extra ...string) {
		t.Helper()
		args := append(slices.Clone(prefix), extra...)
		var out bytes.Buffer
		var err error
		if bin := os.Getenv("HAPPY_DAV_MKDIR_WITNESS_BINARY"); bin != "" {
			cmd := exec.CommandContext(t.Context(), bin, append([]string{davSourceMkdirCommand}, args...)...)
			buf, e := cmd.CombinedOutput()
			out.Write(buf)
			err = e
		} else {
			err = runDAVSourceMkdir(t.Context(), args, &out)
			if err != nil {
				out.WriteString(err.Error())
			}
		}
		if (err == nil) != success || !strings.Contains(out.String(), want) || strings.Contains(out.String(), "fixture-only") {
			t.Fatalf("got %q, %v; expected %q", out.String(), err, want)
		}
	}
	run(false, "dav_source_mkdir_usage", "--folder=季度", "--directory="+leaf)
	run(true, "dav-source-directory-created-and-listed", "--create-only", "--folder=季度", "--directory="+leaf)
	run(false, "dav_source_collection_rejected", "--create-only", "--folder=季度", "--directory="+leaf)
	run(false, "dav_source_collection_rejected", "--create-only", "--folder=not-present", "--directory="+leaf)
	info, err := os.Stat(filepath.Join(parent, leaf))
	if err != nil || !info.IsDir() {
		t.Fatal("created directory missing", err)
	}
	if _, err = os.Stat(filepath.Join(storage, "not-present")); !os.IsNotExist(err) {
		t.Fatal("created parent unexpectedly", err)
	}
	if raw, err := os.ReadFile(protected); err != nil || string(raw) != "preserved" {
		t.Fatal("existing file changed", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(methods, []string{"MKCOL", "PROPFIND", "MKCOL", "MKCOL"}) {
		t.Fatalf("unexpected wire methods %v", methods)
	}
}
