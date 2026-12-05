package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDAVSourceListWireFormsAndUnavailableAreDistinct(t *testing.T) {
	var mode atomic.Int32
	var bodyRequest atomic.Int32
	var origin string
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyRequest.Add(1)
		if r.Method != "PROPFIND" || r.URL.Path != "/archive/q4/" || r.Header.Get("Depth") != "1" || r.Host != strings.TrimPrefix(origin, "https://") {
			t.Errorf("unexpected DAV request: %s %s %s %s", r.Method, r.URL.Path, r.Header.Get("Depth"), r.Host)
			w.WriteHeader(400)
			return
		}
		switch mode.Load() {
		case 3:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case 4:
			http.Redirect(w, r, "/not-authorized/", http.StatusTemporaryRedirect)
			return
		}
		prefix := ""
		if mode.Load() == 1 {
			prefix = origin
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(207)
		fmt.Fprint(w, `<d:multistatus xmlns:d="DAV:">`)
		entry := func(href, kind string) {
			fmt.Fprintf(w, `<d:response><d:href>%s%s</d:href><d:propstat><d:prop><d:resourcetype>%s</d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat><d:propstat><d:prop><d:displayname/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response>`, prefix, href, kind)
		}
		entry("/archive/q4/", "<d:collection/>")
		switch mode.Load() {
		case 0, 1:
			entry("/archive/q4/%E5%AE%A1%E8%AE%A1%20Q4.txt", "")
			entry("/archive/q4/copies/", "<d:collection/>")
		case 5:
			entry("/archive/q4/%2e%2e/escaped", "")
		case 6:
			entry("/archive/q4/f%2Fescape", "")
		case 7:
			entry("/archive/q4-sibling/escape", "")
		case 8:
			entry("/archive/q4/a", "")
			entry("/archive/q4/%61", "")
		case 9:
			fmt.Fprint(w, strings.Repeat(" ", 300<<10))
		case 10:
			prefix = "https://example.invalid:8443"
			entry("/archive/q4/foreign", "")
		case 11:
			fmt.Fprint(w, `<d:response><d:href>/archive/q4/denied</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 403 Forbidden</d:status></d:propstat></d:response>`)
		}
		fmt.Fprint(w, `</d:multistatus>`)
	}))
	if host, _, err := net.SplitHostPort(s.Listener.Addr().String()); err != nil || host != "127.0.0.1" {
		t.Fatal("test listener not on expected IPv4 loopback")
	}
	origin = "https://" + s.Listener.Addr().String()
	s.StartTLS()
	t.Cleanup(s.Close)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, cert, 0600); err != nil {
		t.Fatal(err)
	}
	check := func(newMode int32, want string, success bool) {
		t.Helper()
		mode.Store(newMode)
		var out bytes.Buffer
		args := []string{"--collection=" + origin + "/archive/q4/", "--ca=" + path}
		var err error
		if binary := os.Getenv("HAPPY_DAV_LIST_WITNESS_BINARY"); binary != "" {
			var data []byte
			data, err = exec.CommandContext(t.Context(), binary, append([]string{"dav-source-list"}, args...)...).CombinedOutput()
			out.Write(data)
		} else {
			err = runDAVSourceList(t.Context(), args, &out)
			if err != nil {
				out.WriteString(err.Error())
			}
		}
		if (err == nil) != success || !strings.Contains(out.String(), want) {
			t.Fatalf("mode %d: got %q, %v; want %q", newMode, out.String(), err, want)
		}
	}
	check(0, `[{"name":"copies","directory":true},{"name":"审计 Q4.txt","directory":false}]`, true)
	check(1, `[{"name":"copies","directory":true},{"name":"审计 Q4.txt","directory":false}]`, true)
	check(2, "[]\n", true)
	check(3, "dav_source_unavailable", false)
	check(4, "dav_source_unavailable", false)
	check(5, "dav_source_response", false)
	for m := int32(6); m <= 10; m++ {
		check(m, "dav_source_response", false)
	}
	check(11, "dav_source_unavailable", false)
	s.Close()
	check(2, "dav_source_unavailable", false)
	if bodyRequest.Load() != 12 {
		t.Fatalf("got %d upstream requests, expected one per operation", bodyRequest.Load())
	}
}

func TestDAVSourceListStrongETagCanPinExport(t *testing.T) {
	const etag = `"report-v7"`
	content := []byte("reviewed report bytes")
	digest := sha256.Sum256(content)
	var listings, downloads atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/archive/report" && r.Header.Get("If-Match") == etag {
			downloads.Add(1)
			w.Header().Set("ETag", etag)
			_, _ = w.Write(content)
			return
		}
		if r.Method != "PROPFIND" || r.URL.Path != "/archive/" || r.Header.Get("Depth") != "1" {
			t.Error("unexpected request", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		body, err := io.ReadAll(r.Body)
		withTag := listings.Add(1) == 2
		if err != nil || strings.Contains(string(body), "<d:getetag/>") != withTag {
			t.Error("unexpected listing properties", string(body), err)
		}
		w.WriteHeader(207)
		fmt.Fprint(w, `<d:multistatus xmlns:d="DAV:">`)
		entry := func(path, kind, prop string) {
			fmt.Fprintf(w, `<d:response><d:href>/archive/%s</d:href><d:propstat><d:prop><d:resourcetype>%s</d:resourcetype>%s</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`, path, kind, prop)
		}
		entry("", "<d:collection/>", "")
		entry("report", "", `<d:getetag>&quot;report-v7&quot;</d:getetag>`)
		entry("weak", "", `<d:getetag>W/"weak"</d:getetag>`)
		entry("duplicates", "", `<d:getetag>"a"</d:getetag><d:getetag>"a"</d:getetag>`)
		entry("nested", "", `<d:getetag>"a"<d:unknown/>"</d:getetag>`)
		entry("directory/", "<d:collection/>", `<d:getetag>"directory"</d:getetag>`)
		fmt.Fprint(w, `</d:multistatus>`)
	}))
	defer ts.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	callCLI := func(command string, args []string, inProcess func(io.Writer) error) []byte {
		t.Helper()
		if binary := os.Getenv("HAPPY_DAV_LIST_WITNESS_BINARY"); binary != "" {
			out, err := exec.CommandContext(t.Context(), binary, append([]string{command}, args...)...).CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %q %v", command, out, err)
			}
			return out
		}
		var out bytes.Buffer
		if err := inProcess(&out); err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		return out.Bytes()
	}
	base := []string{"--collection=" + ts.URL + "/archive/", "--ca=" + ca}
	list := func(args []string) []byte {
		return callCLI("dav-source-list", args, func(w io.Writer) error { return runDAVSourceList(t.Context(), args, w) })
	}
	if legacy := list(base); bytes.Contains(legacy, []byte(`"etag"`)) {
		t.Fatalf("default output changed: %s", legacy)
	}
	out := list(append(base, "--with-etag"))
	var rows []struct{ Name, ETag string }
	if err := json.Unmarshal(out, &rows); err != nil || len(rows) != 5 {
		t.Fatalf("bad listing: %s %v", out, err)
	}
	var selected string
	for _, row := range rows {
		if row.Name == "report" {
			selected = row.ETag
		} else if row.ETag != "" {
			t.Fatalf("unusable tag surfaced: %+v", row)
		}
	}
	if selected != etag {
		t.Fatalf("didn't surface reviewed tag: %s", out)
	}
	path := filepath.Join(dir, "saved")
	args := append(base, "--file=report", "--sha256="+hex.EncodeToString(digest[:]), "--if-match="+selected, "--output="+path)
	callCLI("dav-source-fetch", args, func(w io.Writer) error { return runDAVSourceFetch(t.Context(), args, w) })
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) || downloads.Load() != 1 {
		t.Fatalf("version-pinned export did not save reviewed bytes: %q %v", got, err)
	}
}
