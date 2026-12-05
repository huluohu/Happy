package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/davsource"
)

func TestDAVSourceSnapshotBoundedZIPAndNoPartialPublish(t *testing.T) {
	const folder = "/collection/quarter/"
	const initialA = `"a1"`
	const initialB = `"b1"`
	const first = "A data.txt"
	const second = "审计.bin"
	a, b := []byte("first exact data\n"), []byte{0, 1, 2, 0xff}
	parent := t.TempDir()
	data, private := filepath.Join(parent, "data"), filepath.Join(parent, "out")
	credentials := filepath.Join(parent, "credentials")
	var removeCredentialPath atomic.Value
	for _, f := range []string{data, private, credentials} {
		if err := os.Mkdir(f, 0700); err != nil {
			t.Fatal(err)
		}
	}
	var mode, lists, gets atomic.Int32
	racePath := filepath.Join(private, "proof-5.zip")
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "snapshot-reader" || p != "fixture-password" {
			t.Error("wrong source reader")
			w.WriteHeader(401)
			return
		}

		if r.Method == "PROPFIND" {
			n := lists.Add(1)
			if r.URL.Path != folder || r.Header.Get("Depth") != "1" {
				t.Error("wrong bounded list")
				w.WriteHeader(400)
				return
			}
			row := func(path, typ, tag string) string {
				var escaped bytes.Buffer
				_ = xml.EscapeText(&escaped, []byte(path))
				enc := ""
				if tag != "" {
					var v bytes.Buffer
					_ = xml.EscapeText(&v, []byte(tag))
					enc = "<d:getetag>" + v.String() + "</d:getetag>"
				}
				return "<d:response><d:href>" + escaped.String() + "</d:href><d:propstat><d:prop><d:resourcetype>" + typ + "</d:resourcetype>" + enc + "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
			}
			tag := initialB
			if mode.Load() == 2 && n == 2 {
				tag = `"b2"`
			}
			if mode.Load() == 3 {
				tag = `W/"b1"`
			}
			secondName := second
			if mode.Load() == 4 {
				secondName = "a data.TXT"
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(207)
			fmt.Fprint(w, `<d:multistatus xmlns:d="DAV:">`+row(folder, "<d:collection/>", "")+row(folder+url.PathEscape(first), "", initialA)+row(folder+url.PathEscape(secondName), "", tag)+row(folder+"omit/", "<d:collection/>", "")+"</d:multistatus>")
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Range") != "" {
			t.Error("unscoped request")
			w.WriteHeader(400)
			return
		}
		gets.Add(1)
		switch r.URL.Path {
		case folder + first:
			if r.Header.Get("If-Match") != initialA {
				t.Error("missing selected version")
			}
			if mode.Load() == 7 {
				if err := os.Remove(removeCredentialPath.Load().(string)); err != nil {
					t.Error(err)
					w.WriteHeader(500)
					return
				}
			}
			w.Header().Set("ETag", initialA)
			_, _ = w.Write(a)
		case folder + second:
			if r.Header.Get("If-Match") != initialB {
				t.Error("missing selected version")
			}
			if mode.Load() == 1 {
				w.WriteHeader(412)
				return
			}
			if mode.Load() == 5 {
				if e := os.WriteFile(racePath, []byte("existing bytes"), 0600); e != nil {
					t.Error(e)
				}
			}
			w.Header().Set("ETag", initialB)
			if mode.Load() == 6 {
				w.Header().Set("Content-Length", "8388609")
				w.WriteHeader(200)
				return
			}
			_, _ = w.Write(b)
		default:
			t.Error("network path escaped scope")
			w.WriteHeader(404)
		}
	}))
	defer peer.Close()
	ca := filepath.Join(parent, "root.pem")
	if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	const listen = "127.0.0.1:1"
	if e := runDAVSourceRegister([]string{"--data", data, "--listen", listen, "--collection", peer.URL + "/collection/", "--ca", ca}, io.Discard); e != nil {
		t.Fatal(e)
	}
	var catalog bytes.Buffer
	if e := runDAVSourceCatalogCLI([]string{"--data=" + data, "--listen=" + listen}, &catalog); e != nil {
		t.Fatal(e)
	}
	var book struct{ Active string }
	if json.Unmarshal(catalog.Bytes(), &book) != nil || book.Active == "" {
		t.Fatalf("no registered source: %s", catalog.Bytes())
	}
	credentialPath := filepath.Join(credentials, book.Active+".json")
	removeCredentialPath.Store(credentialPath)
	caHash := sha256.Sum256(peer.Certificate().Raw)
	cred, _ := json.Marshal(map[string]string{"endpoint": peer.URL + "/collection/", "caSHA256": hex.EncodeToString(caHash[:]), "username": "snapshot-reader", "password": "fixture-password"})
	if err := os.WriteFile(credentialPath, cred, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(path string, omitID bool) ([]byte, error) {
		t.Helper()
		args := []string{"--registered-data", data, "--listen", listen, "--folder", "quarter", "--output", path, "--credential-dir", credentials}
		if !omitID {
			args = append(args, "--source-id", book.Active)
		}
		if binary := os.Getenv("HAPPY_DAV_SNAPSHOT_WITNESS_BINARY"); binary != "" {
			return exec.CommandContext(t.Context(), binary, append([]string{"dav-source-snapshot"}, args...)...).CombinedOutput()
		}
		var buf bytes.Buffer
		e := runDAVSourceSnapshot(t.Context(), args, &buf)
		return buf.Bytes(), e
	}
	if _, e := run(filepath.Join(private, "not-registered.zip"), true); e == nil || lists.Load() != 0 {
		t.Fatal("implicit source accepted", e)
	}
	for i := int32(0); i <= 7; i++ {
		mode.Store(i)
		lists.Store(0)
		gets.Store(0)
		out := filepath.Join(private, fmt.Sprintf("proof-%d.zip", i))
		receipt, e := run(out, false)
		if i == 0 {
			if e != nil || lists.Load() != 2 || gets.Load() != 2 {
				t.Fatalf("success %v %s (%d/%d)", e, receipt, lists.Load(), gets.Load())
			}
			archive, err := zip.OpenReader(out)
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			observed := map[string][]byte{}
			for _, f := range archive.File {
				file, err := f.Open()
				if err != nil {
					t.Fatal(err)
				}
				c, err := io.ReadAll(file)
				file.Close()
				if err != nil {
					t.Fatal(err)
				}
				observed[f.Name] = c
			}
			if len(observed) != 3 || !bytes.Equal(observed["files/"+first], a) || !bytes.Equal(observed["files/"+second], b) {
				t.Fatal("ZIP did not preserve direct file names and exact bytes")
			}
			firstHash := sha256.Sum256(a)
			if m := observed["manifest.json"]; !bytes.Contains(m, []byte(hex.EncodeToString(firstHash[:]))) || !bytes.Contains(m, []byte(`"skippedDirectories":1`)) {
				t.Fatal("missing digest or omitted-directory notice", string(m))
			}
			raw, _ := os.ReadFile(out)
			hash := sha256.Sum256(raw)
			if !strings.Contains(string(receipt), hex.EncodeToString(hash[:])) {
				t.Fatal("receipt did not identify exact ZIP", string(receipt))
			}
			if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("non-private output")
			}
			if _, e := run(out, false); e == nil || lists.Load() != 2 || gets.Load() != 2 {
				t.Fatal("existing output fetched or overwritten", e)
			}
		} else {
			if e == nil || (i >= 3 && i <= 4 && gets.Load() != 0) || (i == 7 && (lists.Load() != 1 || gets.Load() != 1)) {
				t.Fatalf("invalid export %d: %v %s", i, e, receipt)
			}
			if i == 5 {
				c, err := os.ReadFile(out)
				if err != nil || string(c) != "existing bytes" {
					t.Fatal("concurrent target overwritten", err)
				}
			} else if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("partial ZIP published", i, err)
			}
		}
	}
	ls, e := os.ReadDir(private)
	if e != nil || len(ls) != 2 {
		t.Fatal("leftover private partial staging", ls, e)
	}
}

// The archive must be safe to unpack without rewriting names.
func TestDAVSourceSnapshotPlanCapsFilesAndAvoidsPortableNameCollisions(t *testing.T) {
	var rows []davsource.Entry
	for i := range 33 {
		rows = append(rows, davsource.Entry{Name: fmt.Sprintf("file-%d", i), ETag: `"known"`})
	}
	if files, dirs, err := planDAVSnapshot(rows[:32]); err != nil || len(files) != 32 || dirs != 0 {
		t.Fatal("32 files should fit", err)
	}
	if _, _, err := planDAVSnapshot(rows); err == nil {
		t.Fatal("33rd file accepted")
	}
	for _, key := range []string{"a. ", "COM¹.txt", "CONOUT$.txt", "full／width", "escape\u202e.txt"} {
		if _, _, err := planDAVSnapshot([]davsource.Entry{{Name: key, ETag: `"known"`}}); err == nil {
			t.Fatalf("unsafe ZIP name admitted %q", key)
		}
	}
	if _, _, err := planDAVSnapshot([]davsource.Entry{{Name: "Café", ETag: `"one"`}, {Name: "CAFÉ", ETag: `"two"`}}); err == nil {
		t.Fatal("folded collision admitted")
	}
}
