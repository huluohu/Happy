package server

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

func TestMountedMediaHTTPAcceptsOnlyExactControlAndFraming(t *testing.T) {
	_, _, proposal := mountedMediaReviewFixture()
	raw, _ := json.Marshal(proposal)
	fresh := func(path, body, media string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Origin", "https://owned.invalid")
		if media != "" {
			r.Header.Set("Content-Type", media)
		}
		return r
	}
	pre := fresh(mountedMediaPreviewPath, string(raw), "application/json")
	control, err := mountedMediaHTTPShape(pre, "https://owned.invalid")
	if err != nil || control != "" {
		t.Fatalf("preview shape: %q %v", control, err)
	}
	got, err := readMountedMediaProposal(pre.Body, pre.ContentLength)
	if err != nil || got != proposal {
		t.Fatalf("preview DTO: %+v %v", got, err)
	}
	for _, bad := range []string{strings.Replace(string(raw), `"bytes":`, `"extra":0,"bytes":`, 1), strings.Replace(string(raw), `"bytes":`, `"bytes":1,"bytes":`, 1), string(raw) + "{}"} {
		if _, e := readMountedMediaProposal(strings.NewReader(bad), int64(len(bad))); e == nil {
			t.Fatalf("invalid envelope accepted: %s", bad)
		}
	}
	badReader := panicRead{}
	if _, e := readMountedMediaProposal(badReader, fb.MaxRequestBytes+1); fb.ErrorCode(e) != "files_size" {
		t.Fatalf("unbounded control: %v", e)
	}
	rawReq := fresh(mountedMediaWritePath, "untouched fixture", "application/octet-stream")
	rawReq.ContentLength = proposal.Bytes
	rawReq.Body = io.NopCloser(badReader)
	id := strings.Repeat("a", 32)
	rawReq.Header.Set(mountedMediaReviewHeader, id)
	if got, e := mountedMediaHTTPShape(rawReq, "https://owned.invalid"); e != nil || got != id {
		t.Fatalf("accepted write: %q %v", got, e)
	}
	for _, tc := range []struct {
		name, code string
		change     func(*http.Request)
	}{
		{"wrong-origin", "files_forbidden", func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") }},
		{"duplicate-origin", "files_forbidden", func(r *http.Request) { r.Header.Add("Origin", "https://owned.invalid") }},
		{"encoded", "files_media", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{"trailers", "files_invalid", func(r *http.Request) { r.Trailer = http.Header{"X-Fake": []string{"irrelevant"}} }},
		{"chunked", "files_invalid", func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }},
		{"too-large", "files_size", func(r *http.Request) { r.ContentLength = fb.MaxMountedFolderMediaBytes + 1 }},
		{"ordinary-size", "files_size", func(r *http.Request) { r.ContentLength = fb.MaxFolderUploadBytes }},
		{"mixed-token", "files_invalid", func(r *http.Request) { r.Header.Set(mountedMediaReviewHeader, strings.ToUpper(id)) }},
		{"duplicate-token", "files_invalid", func(r *http.Request) { r.Header.Add(mountedMediaReviewHeader, id) }},
		{"other-query", "files_invalid", func(r *http.Request) { r.URL.RawQuery = "other=true" }},
		{"range", "files_range", func(r *http.Request) { r.Header.Set("Range", "bytes=0-5") }},
		{"redirect-method", "files_method", func(r *http.Request) { r.Method = "PUT" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := rawReq.Clone(rawReq.Context())
			tc.change(test)
			if _, e := mountedMediaHTTPShape(test, "https://owned.invalid"); fb.ErrorCode(e) != tc.code {
				t.Fatalf("%v", e)
			}
		})
	}
}

type panicRead struct{}

func (panicRead) Read([]byte) (int, error) { panic("unexpected HTTP body read") }
