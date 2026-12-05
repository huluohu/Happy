//go:build linux

package onedrive

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testUploadAccount = "1111111111111111111111111111111111111111111111111111111111111111"

var uploadJournalBytes = []byte("OneDrive 实际提交后的文件\x00\n")

func TestDurableUploadCommitLostAndNamesakeConflictSurviveSeparateProcess(t *testing.T) {
	for _, mode := range []string{"verified", "lost", "racing-namesake"} {
		t.Run(mode, func(t *testing.T) {
			var creates, puts, reads atomic.Int32
			var mu sync.Mutex
			var stored []byte
			namesake := []byte("另一客户端先写入，不能被覆盖\x01")
			edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/signed":
					puts.Add(1)
					if r.Method != "PUT" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						t.Error("unexpected signed request")
						w.WriteHeader(403)
						return
					}
					raw, e := io.ReadAll(r.Body)
					if e != nil || !bytes.Equal(raw, uploadJournalBytes) {
						t.Error("wrong upload bytes")
						w.WriteHeader(400)
						return
					}
					mu.Lock()
					if mode == "racing-namesake" {
						stored = bytes.Clone(namesake)
						mu.Unlock()
						w.WriteHeader(409)
						fmt.Fprint(w, `{"error":{"code":"nameAlreadyExists"}}`)
						return
					}
					stored = bytes.Clone(raw)
					mu.Unlock()
					if mode == "lost" {
						conn, _, e := w.(http.Hijacker).Hijack()
						if e != nil {
							t.Error(e)
							return
						}
						conn.Close()
						return
					}
					w.WriteHeader(201)
					writeJournalFixtureItem(w)
				case "/download":
					reads.Add(1)
					mu.Lock()
					defer mu.Unlock()
					_, _ = w.Write(stored)
				default:
					t.Error("unexpected signed origin call")
					w.WriteHeader(403)
				}
			}))
			defer edge.Close()
			graph := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, ":/createUploadSession") {
					creates.Add(1)
					if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer approved-write" {
						t.Error("wrong Graph create authorization")
						w.WriteHeader(403)
						return
					}
					var body map[string]json.RawMessage
					if e := json.NewDecoder(r.Body).Decode(&body); e != nil || !bytes.Contains(body["item"], []byte(`"@microsoft.graph.conflictBehavior":"fail"`)) {
						t.Error("missing no-overwrite semantics")
						w.WriteHeader(403)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"uploadUrl": "https://upload.example.test/signed", "expirationDateTime": time.Now().Add(time.Minute).Format(time.RFC3339)})
					return
				}
				reads.Add(1)
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer original-read" {
					t.Error("wrong Graph read authorization")
					w.WriteHeader(403)
					return
				}
				switch strings.TrimPrefix(r.URL.Path, "/v1.0/drives/drive/items/") {
				case "folder":
					fmt.Fprint(w, `{"id":"folder","name":"folder","folder":{},"parentReference":{"id":"root","driveId":"drive"}}`)
				case "created":
					writeJournalFixtureItem(w)
				case "created/content":
					http.Redirect(w, r, "https://upload.example.test/download", 302)
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer graph.Close()
			dir := filepath.Join(t.TempDir(), "private-journal")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			invoke := func() {
				c := exec.Command(os.Args[0], "-test.run=^TestOneDriveDurableJournalChild$")
				c.Env = append(os.Environ(), "HAPPY_WRITE_RESTART_DIRECTORY="+dir, "HAPPY_WRITE_RESTART_GRAPH="+graph.URL, "HAPPY_WRITE_RESTART_EDGE="+edge.URL, "HAPPY_WRITE_RESTART_EXPECT="+mode, "HAPPY_WRITE_RESTART_CA_GRAPH="+base64.StdEncoding.EncodeToString(graph.Certificate().Raw), "HAPPY_WRITE_RESTART_CA_EDGE="+base64.StdEncoding.EncodeToString(edge.Certificate().Raw))
				if out, e := c.CombinedOutput(); e != nil {
					t.Fatalf("child process failed: %v %s", e, out)
				}
			}
			invoke()
			savedCreates, savedPuts, savedReads := creates.Load(), puts.Load(), reads.Load()
			if savedCreates != 1 || savedPuts != 1 {
				t.Fatalf("unexpected initial request totals: %d %d", savedCreates, savedPuts)
			}
			invoke()
			if creates.Load() != savedCreates || puts.Load() != savedPuts || reads.Load() != savedReads {
				t.Fatal("new process sent traffic for a permanently fenced target")
			}
			mu.Lock()
			got := bytes.Clone(stored)
			mu.Unlock()
			want := uploadJournalBytes
			if mode == "racing-namesake" {
				want = namesake
			}
			if !bytes.Equal(got, want) {
				t.Fatal("provider contents do not match established outcome")
			}
			if mode == "lost" {
				invoke()
				if creates.Load() != 1 || puts.Load() != 1 {
					t.Fatal("unknown outcome retried")
				}
			}
		})
	}
}

func writeJournalFixtureItem(w io.Writer) {
	fmt.Fprintf(w, `{"id":"created","name":"原样保留.txt","file":{},"eTag":"first","size":%d,"parentReference":{"id":"folder","driveId":"drive"}}`, len(uploadJournalBytes))
}

type journalFixtureTransport func(*http.Request) (*http.Response, error)

func (f journalFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOneDriveDurableJournalChild(t *testing.T) {
	dir := os.Getenv("HAPPY_WRITE_RESTART_DIRECTORY")
	if dir == "" {
		t.Skip("private subprocess fixture only")
	}
	fixed := func(expect, base, certificate string) http.RoundTripper {
		if !strings.HasPrefix(base, "https://127.0.0.1:") {
			t.Fatal("fixture must be loopback")
		}
		der, e := base64.StdEncoding.DecodeString(certificate)
		if e != nil {
			t.Fatal(e)
		}
		issued, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		roots := x509.NewCertPool()
		roots.AddCert(issued)
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
		t.Cleanup(tr.CloseIdleConnections)
		return journalFixtureTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme != "https" || r.URL.Host != expect {
				return nil, fmt.Errorf("unexpected authority")
			}
			local, e := http.NewRequestWithContext(r.Context(), r.Method, base+r.URL.RequestURI(), r.Body)
			if e != nil {
				return nil, e
			}
			local.Header = r.Header.Clone()
			local.ContentLength = r.ContentLength
			return tr.RoundTrip(local)
		})
	}
	graph := fixed("graph.example.test", os.Getenv("HAPPY_WRITE_RESTART_GRAPH"), os.Getenv("HAPPY_WRITE_RESTART_CA_GRAPH"))
	edge := fixed("upload.example.test", os.Getenv("HAPPY_WRITE_RESTART_EDGE"), os.Getenv("HAPPY_WRITE_RESTART_CA_EDGE"))
	c, e := New(Config{GraphBase: "https://graph.example.test/v1.0", DownloadOrigin: "https://upload.example.test", GraphTransport: graph, DownloadTransport: edge, DriveID: "drive", FolderID: "folder", Token: "original-read"})
	if e != nil {
		t.Fatal(e)
	}
	u, e := NewCreateOnlyUploader(c, "approved-write", "https://upload.example.test", edge)
	if e != nil {
		t.Fatal(e)
	}
	j, e := OpenUploadJournal(dir, testUploadAccount)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	got, e := u.CreateDurable(context.Background(), j, "folder", "原样保留.txt", uploadJournalBytes)
	switch os.Getenv("HAPPY_WRITE_RESTART_EXPECT") {
	case "lost":
		if !errors.Is(e, ErrUploadUnconfirmed) {
			t.Fatalf("unknown status was not retained: %v", e)
		}
	case "racing-namesake":
		if !errors.Is(e, ErrUploadConflict) {
			t.Fatalf("conflict: %v", e)
		}
	case "verified":
		if e != nil || got.ID != "created" || got.SHA256 == "" {
			t.Fatalf("verified receipt unavailable: %+v %v", got, e)
		}
	default:
		t.Fatal("bad scenario")
	}
	// A different payload or case-equivalent name cannot bypass the fence.
	if _, e = u.CreateDurable(context.Background(), j, "folder", "原样保留.TXT", uploadJournalBytes); !errors.Is(e, ErrUploadUnconfirmed) {
		t.Fatalf("case aliases must not create or impersonate receipts: %v", e)
	}
	if _, e = u.CreateDurable(context.Background(), j, "folder", "原样保留.txt", []byte("different input")); !errors.Is(e, ErrUploadUnconfirmed) {
		t.Fatalf("changed payload bypassed an old destination fence: %v", e)
	}

}
