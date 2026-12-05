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

func TestDAVSourceCreateRegisteredWriteAndReadback(t *testing.T) {
	const listen = "127.0.0.1:16666"
	const name = "审计 Q4.bin"
	data := []byte{42, 0, 255, 12}
	sha := sha256.Sum256(data)
	digest := hex.EncodeToString(sha[:])
	var mu sync.Mutex
	var seen []string
	var stored []byte
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Method)
		if u, p, ok := r.BasicAuth(); !ok || u != "upload-fixture" || p != "fixture-only" || r.URL.Path != "/files/备份/"+name {
			t.Error("unexpected authority, path, or credentials")
			w.WriteHeader(403)
			return
		}
		switch r.Method {
		case "HEAD":
			if stored == nil {
				w.WriteHeader(404)
			}
		case "PUT":
			if r.Header.Get("If-None-Match") != "*" || stored != nil {
				w.WriteHeader(412)
				return
			}
			var err error
			stored, err = io.ReadAll(io.LimitReader(r.Body, 16))
			if err != nil {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(201)
		case "GET":
			_, _ = w.Write(stored)
		default:
			t.Error("unexpected method")
			w.WriteHeader(405)
		}
	}))
	defer s.Close()
	home := t.TempDir()
	registered := filepath.Join(home, "state")
	secrets := filepath.Join(home, "secrets")
	for _, path := range []string{registered, secrets} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	ca := filepath.Join(home, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	endpoint := s.URL + "/files/"
	if err := runDAVSourceRegister([]string{"--data=" + registered, "--listen=" + listen, "--collection=" + endpoint, "--ca=" + ca}, io.Discard); err != nil {
		t.Fatal(err)
	}
	registry, err := core.OpenNativeDAVRegistry(registered, "16666")
	if err != nil {
		t.Fatal(err)
	}
	catalog, _, err := registry.Catalog()
	if err != nil || catalog.Active == "" {
		t.Fatal("registration missing", err)
	}
	caSHA := sha256.Sum256(s.Certificate().Raw)
	credential := filepath.Join(secrets, "writer.json")
	body, err := json.Marshal(map[string]string{"endpoint": endpoint, "caSHA256": hex.EncodeToString(caSHA[:]), "username": "upload-fixture", "password": "fixture-only"})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(credential, body, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--create-only", "--registered-data=" + registered, "--listen=" + listen, "--source-id=" + catalog.Active, "--credential=" + credential, "--folder=备份", "--file=" + name, "--sha256=" + digest}
	run := func(input []byte, flags []string, want string, success bool) {
		t.Helper()
		var out bytes.Buffer
		var err error
		if bin := os.Getenv("HAPPY_DAV_CREATE_WITNESS_BINARY"); bin != "" {
			cmd := exec.CommandContext(t.Context(), bin, append([]string{davSourceCreateCommand}, flags...)...)
			cmd.Stdin = bytes.NewReader(input)
			raw, e := cmd.CombinedOutput()
			out.Write(raw)
			err = e
		} else {
			err = runDAVSourceCreate(t.Context(), flags, bytes.NewReader(input), &out)
			if err != nil {
				out.WriteString(err.Error())
			}
		}
		if (err == nil) != success || !strings.Contains(out.String(), want) || strings.Contains(out.String(), "fixture-only") ||
			(!success && strings.Contains(out.String(), "dav-source-created-and-read-back")) {
			t.Fatalf("result %q, %v; wanted %q", out.String(), err, want)
		}
	}
	run(data, args[1:], "dav_source_create_usage", false)
	run([]byte("wrong digest"), args, "dav_source_checksum", false)
	run(make([]byte, (8<<20)+1), args, "dav_source_size", false)
	run(data, args, "dav-source-created-and-read-back "+digest, true)
	run(data, args, "dav_source_file_exists", false)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(seen, []string{"HEAD", "PUT", "GET", "HEAD"}) || !bytes.Equal(stored, data) {
		t.Fatalf("requests %v, stored bytes %v", seen, stored)
	}
}
