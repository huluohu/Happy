package cloudstorage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testGoogleOfficeBytes(t *testing.T, part string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range []string{"[Content_Types].xml", part} {
		w, e := z.Create(f)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Write([]byte("fixture XML")); e != nil {
			t.Fatal(e)
		}
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}

func TestGoogleNativeDocumentExactScopeAndPostExportProof(t *testing.T) {
	for _, sc := range []string{"pass", "stale-huge-int", "wrong-format", "denied", "moved-original", "revision-after", "revoked-after", "folder-change-after", "not-office-package", "unexpected-content-type", "expired-lease"} {
		t.Run(sc, func(t *testing.T) {
			f := googleDocumentFormats["application/vnd.google-apps.document"]
			original := testGoogleOfficeBytes(t, f.mainPart)
			const revision = "9007199254740997"
			calls := 0
			end := false
			transport := baiduDirectoryFixtureTransport(func(req *http.Request) (*http.Response, error) {
				b := ""
				h := http.Header{}
				if req.Header.Get("Authorization") != "Bearer test-token" || req.URL.Host != "www.googleapis.com" {
					t.Fatal("unexpected destination or bearer")
				}
				switch req.URL.Path {
				case "/drive/v3/files/folder":
					v := "1"
					if end && sc == "folder-change-after" {
						v = "2"
					}
					b = fmt.Sprintf(`{"id":"folder","name":"owned","mimeType":"application/vnd.google-apps.folder","version":%q,"trashed":false}`, v)
				case "/drive/v3/files/file":
					v := revision
					if end && sc == "revision-after" {
						v = "9007199254740998"
					}
					parent := "folder"
					if sc == "moved-original" {
						parent = "outside"
					}
					can := sc != "denied" && !(end && sc == "revoked-after")
					b = fmt.Sprintf(`{"id":"file","name":"中文报告","mimeType":"application/vnd.google-apps.document","parents":[%q],"version":%q,"trashed":false,"capabilities":{"canDownload":%t}}`, parent, v, can)
				case "/drive/v3/files/file/export":
					if req.URL.Query().Get("mimeType") != f.mime {
						t.Fatal("native MIME not pinned")
					}
					calls++
					end = true
					b = string(original)
					if sc == "not-office-package" {
						b = "synthetic non-archive data"
					}
					if sc == "unexpected-content-type" {
						h.Set("Content-Type", "text/html")
					} else {
						h.Set("Content-Type", f.mime)
					}
				default:
					return nil, ErrProvider
				}
				return &http.Response{StatusCode: 200, ContentLength: int64(len(b)), Header: h, Body: io.NopCloser(strings.NewReader(b))}, nil
			})
			r, e := newGooglePickerCatalog(googleDriveOrigin, "folder", "test-token", transport)
			if e != nil {
				t.Fatal(e)
			}
			lctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := &BrowserConnection{provider: "google", picker: &googlePickerConfig{}, clock: time.Now}
			c.lease = &browserLease{owner: "owner", reader: r, ctx: lctx, cancel: cancel, expires: time.Now().Add(time.Minute), googleImportIDs: map[string]bool{"file": true}}
			if sc == "expired-lease" {
				c.lease.expires = time.Now().Add(-time.Minute)
			}
			ver, ext := revision, "docx"
			if sc == "stale-huge-int" {
				ver = "9007199254740996"
			}
			if sc == "wrong-format" {
				ext = "xlsx"
			}
			if out, e := c.GoogleDocument(context.Background(), "owner", "previous-grant", "中文报告", ver, ext); e == nil || len(out.Data) > 0 || calls != 0 {
				t.Fatalf("previous grant used: %v", e)
			}
			got, e := c.GoogleDocument(context.Background(), "owner", "file", "中文报告", ver, ext)
			if sc == "pass" {
				want := sha256.Sum256(original)
				if e != nil || got.Entry.Name != "中文报告.docx" || !bytes.Equal(got.Data, original) || got.SHA256 != hex.EncodeToString(want[:]) || calls != 1 {
					t.Fatalf("export failed: %v hits %d", e, calls)
				}
				return
			}
			var wantCalls int
			switch sc {
			case "revision-after", "revoked-after", "folder-change-after", "not-office-package", "unexpected-content-type":
				wantCalls = 1
			}
			if e == nil || len(got.Data) > 0 || calls != wantCalls {
				t.Fatalf("unsafe export: %v hits %d (want %d)", e, calls, wantCalls)
			}
		})
	}
}
