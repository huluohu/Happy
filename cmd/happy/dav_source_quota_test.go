package main

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDAVSourceQuotaUsesOnlySelectedDepthZeroAndDistinguishesUnknown(t *testing.T) {
	var mode, requests atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/vault/审计 Q4/" || r.Method != "PROPFIND" || r.Header.Get("Depth") != "0" {
			t.Errorf("wrong request method, target or depth: %s %s %s", r.Method, r.URL.Path, r.Header.Get("Depth"))
			w.WriteHeader(400)
			return
		}
		request, err := io.ReadAll(r.Body)
		if err != nil || !strings.Contains(string(request), "<d:quota-available-bytes/>") ||
			!strings.Contains(string(request), "<d:quota-used-bytes/>") {
			t.Error("missing narrowly scoped RFC 4331 properties", err)
		}
		where := r.URL.EscapedPath()
		used, available := "29873", "0"
		status := "HTTP/1.1 200 OK"
		extra := ""
		switch mode.Load() {
		case 1:
			status = "HTTP/1.1 404 Not Found"
		case 2:
			where += "/elsewhere"
		case 3:
			used = "18446744073709551616"
		case 4:
			used = "1<d:inline/>"
		case 5:
			http.Redirect(w, r, "/foreign/", http.StatusTemporaryRedirect)
			return
		case 6:
			w.WriteHeader(http.StatusUnauthorized)
			return
		case 7:
			extra = "<d:quota-used-bytes>1</d:quota-used-bytes>"
		case 8:
			used = "18446744073709551615"
		case 9:
			available = "-1"
		case 10:
			available = "-2"
		case 11:
			available = "-3"
		case 12:
			available = "-4"
		}
		w.WriteHeader(http.StatusMultiStatus)
		fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>%s</d:href><d:propstat><d:prop><d:quota-used-bytes>%s</d:quota-used-bytes><d:quota-available-bytes>%s</d:quota-available-bytes>%s</d:prop><d:status>%s</d:status></d:propstat></d:response></d:multistatus>`, where, used, available, extra, status)
	}))
	defer s.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	execute := func(folder string) (string, error) {
		args := []string{"--collection=" + s.URL + "/vault/", "--ca=" + ca, "--folder=" + folder}
		if binary := os.Getenv("HAPPY_DAV_QUOTA_WITNESS_BINARY"); binary != "" {
			got, err := exec.CommandContext(t.Context(), binary, append([]string{"dav-source-quota"}, args...)...).CombinedOutput()
			return string(got), err
		}
		var out bytes.Buffer
		err := runDAVSourceQuota(t.Context(), args, &out)
		if err != nil {
			out.WriteString(err.Error())
		}
		return out.String(), err
	}
	for i, want := range []string{`{"usedBytes":29873,"availableBytes":0}`, "dav_source_quota_unavailable", "dav_source_response",
		"dav_source_response", "dav_source_response", "dav_source_unavailable", "dav_source_access_denied", "dav_source_response",
		`{"usedBytes":18446744073709551615,"availableBytes":0}`, `{"usedBytes":29873,"availableState":"uncomputed"}`, `{"usedBytes":29873,"availableState":"unknown"}`, `{"usedBytes":29873,"availableState":"unlimited"}`, "dav_source_response"} {
		mode.Store(int32(i))
		got, err := execute("审计 Q4")
		if (err == nil) != (i == 0 || i >= 8 && i <= 11) || !strings.Contains(got, want) {
			t.Fatalf("case %d: got %q err=%v, want %s", i, got, err, want)
		}
	}
	if got, err := execute(".."); err == nil || !strings.Contains(got, "dav_source_input") {
		t.Fatalf("out of root: %q %v", got, err)
	}
	if requests.Load() != 13 {
		t.Fatalf("redirect or invalid folder made extra request: %d", requests.Load())
	}
}
