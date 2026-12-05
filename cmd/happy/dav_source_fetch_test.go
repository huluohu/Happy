package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDAVSourceFetchSavesExactBytesWithoutReplacing(t *testing.T) {
	const name = "审计 Q4.txt"
	raw := []byte{0, 2, 4, 239, '\n'}
	digest := sha256.Sum256(raw)
	var mode atomic.Int32
	var requests atomic.Int32
	var concurrentDest string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.RequestURI != "/archive/q4/%E5%AE%A1%E8%AE%A1%20Q4.txt" || r.Method != http.MethodGet || r.Header.Get("Range") != "" {
			t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
			w.WriteHeader(400)
			return
		}
		switch mode.Load() {
		case 0:
			w.Write(raw)
		case 1:
			w.Write([]byte("not the expected content"))
		case 2:
			w.Header().Set("Content-Length", "100")
			w.Write(raw)
		case 3:
			w.Header().Set("Content-Length", fmt.Sprint((8<<20)+1))
			w.Write(raw)
		case 4:
			http.Redirect(w, r, "/not-authorized", 307)
		case 5:
			w.WriteHeader(206)
			w.Write(raw)
		case 6:
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(raw)
		case 7:
			data := bytes.Repeat([]byte{42}, 64<<10)
			w.(http.Flusher).Flush()
			for range 129 {
				if _, err := w.Write(data); err != nil {
					return
				}
			}
		case 8:
			if err := os.WriteFile(concurrentDest, []byte("other writer"), 0600); err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			w.Write(raw)
		}
	}))
	defer s.Close()
	parent := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(parent, name)
	concurrentDest = out
	check := func(m int32, fileName, want string, success bool) {
		t.Helper()
		mode.Store(m)
		var receipt bytes.Buffer
		args := []string{"--collection=" + s.URL + "/archive/q4/", "--ca=" + ca, "--file=" + fileName, "--output=" + out, "--sha256=" + hex.EncodeToString(digest[:])}
		var err error
		if binary := os.Getenv("HAPPY_DAV_FETCH_WITNESS_BINARY"); binary != "" {
			var data []byte
			data, err = exec.CommandContext(t.Context(), binary, append([]string{"dav-source-fetch"}, args...)...).CombinedOutput()
			receipt.Write(data)
		} else {
			err = runDAVSourceFetch(t.Context(), args, &receipt)
			if err != nil {
				receipt.WriteString(err.Error())
			}
		}
		if (err == nil) != success || !strings.Contains(receipt.String(), want) {
			t.Fatalf("mode %d: got %q, %v; want %q", m, receipt.String(), err, want)
		}
	}
	check(0, "../outside", "dav_source_input", false)
	check(1, name, "dav_source_checksum", false)
	check(2, name, "dav_source_unavailable", false)
	check(3, name, "dav_source_size", false)
	check(4, name, "dav_source_unavailable", false)
	check(5, name, "dav_source_unavailable", false)
	check(6, name, "dav_source_response", false)
	check(7, name, "dav_source_size", false)
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatalf("failed operations left local contents: %d %v", len(entries), err)
	}
	check(8, name, "dav_source_destination_exists", false)
	if got, err := os.ReadFile(out); err != nil || string(got) != "other writer" {
		t.Fatalf("concurrent destination was replaced: %q %v", got, err)
	}
	if err := os.Remove(out); err != nil {
		t.Fatal(err)
	}
	check(0, name, "dav-source-saved "+hex.EncodeToString(digest[:]), true)
	check(0, name, "dav_source_destination_exists", false)
	if requests.Load() != 9 {
		t.Fatalf("unexpected upstream request count: %d", requests.Load())
	}
	if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("download not preserved: %x %v", got, err)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected published contents: %d %v", len(entries), err)
	}
}

type davDestinationProbe struct {
	actions  []string
	linkErr  error
	cleanErr error
	syncErr  error
}

func (p *davDestinationProbe) Link(from, to string) error {
	p.actions = append(p.actions, "link:"+from+":"+to)
	return p.linkErr
}

func (p *davDestinationProbe) Remove(name string) error {
	p.actions = append(p.actions, "remove:"+name)
	return p.cleanErr
}

func (p *davDestinationProbe) Sync() error {
	p.actions = append(p.actions, "sync")
	return p.syncErr
}

func TestDAVSourceFetchLinuxCommitRequiresDirectorySyncAfterPublication(t *testing.T) {
	for _, tc := range []struct {
		name              string
		link, clean, sync error
		want, sequence    string
	}{
		{"success", nil, nil, nil, "", "link:.private:public,remove:.private,sync"},
		{"collision", os.ErrExist, nil, nil, "dav_source_destination_exists", "link:.private:public"},
		{"link failure", os.ErrPermission, nil, nil, "dav_source_destination_unavailable", "link:.private:public"},
		{"isolated cleanup error", nil, os.ErrPermission, nil, "dav_source_destination_uncertain", "link:.private:public,remove:.private,sync"},
		{"directory sync failure", nil, nil, os.ErrPermission, "dav_source_destination_uncertain", "link:.private:public,remove:.private,sync"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &davDestinationProbe{linkErr: tc.link, cleanErr: tc.clean, syncErr: tc.sync}
			got := ""
			if err := commitDAVFetchDestination(p, ".private", "public", p.Sync); err != nil {
				got = err.Error()
			}
			if got != tc.want || strings.Join(p.actions, ",") != tc.sequence {
				t.Fatalf("got %q %v; want %q %s", got, p.actions, tc.want, tc.sequence)
			}
		})
	}
}

func TestDAVSourceFetchWithStrongETag(t *testing.T) {
	const etag = `"file-v7"`
	content := []byte("validated file body")
	digest := sha256.Sum256(content)
	var hits, mode atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		if req.Method != http.MethodGet || req.URL.Path != "/archive/report.txt" || req.Header.Get("If-Match") != etag {
			t.Error("missing or incorrect strong precondition", req.Method, req.URL.Path, req.Header.Get("If-Match"))
			w.WriteHeader(400)
			return
		}
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		case 2:
			w.Header().Set("ETag", `"file-v8"`)
		case 3:
			// A server that ignores If-Match must not cause publication.
		case 4:
			w.Header().Add("ETag", etag)
			w.Header().Add("ETag", etag)
		case 5:
			w.Header().Set("ETag", etag)
			_, _ = w.Write([]byte("different bytes with the same tag"))
			return
		default:
			w.Header().Set("ETag", etag)
		}
		_, _ = w.Write(content)
	}))
	defer ts.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca, output := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "report.txt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(tag, want string) {
		t.Helper()
		args := []string{"--collection=" + ts.URL + "/archive/", "--ca=" + ca, "--file=report.txt",
			"--output=" + output, "--sha256=" + hex.EncodeToString(digest[:]), "--if-match=" + tag}
		var received bytes.Buffer
		var err error
		if binary := os.Getenv("HAPPY_DAV_FETCH_WITNESS_BINARY"); binary != "" {
			var raw []byte
			raw, err = exec.CommandContext(t.Context(), binary, append([]string{"dav-source-fetch"}, args...)...).CombinedOutput()
			received.Write(raw)
		} else {
			err = runDAVSourceFetch(t.Context(), args, &received)
			if err != nil {
				received.WriteString(err.Error())
			}
		}
		if (err == nil) != strings.HasPrefix(want, "dav-source-saved") || !strings.Contains(received.String(), want) {
			t.Fatalf("mode=%d: want %q, got %q, %v", mode.Load(), want, received.String(), err)
		}
		if err != nil {
			if rows, e := os.ReadDir(dir); e != nil || len(rows) != 1 || rows[0].Name() != "ca.pem" {
				t.Fatalf("refusal left staging or result: %v %v", rows, e)
			}
		}
	}
	for _, invalid := range []string{"", "*", `W/"file-v7"`, `"a","b"`, "\"x\ny\"", `"white space"`} {
		check(invalid, "dav_source_input")
	}
	if hits.Load() != 0 {
		t.Fatal("invalid If-Match reached server")
	}
	for i := int32(1); i <= 4; i++ {
		mode.Store(i)
		check(etag, "dav_source_revision_changed")
	}
	mode.Store(5)
	check(etag, "dav_source_checksum")
	mode.Store(0)
	check(etag, "dav-source-saved "+hex.EncodeToString(digest[:]))
	if got, err := os.ReadFile(output); err != nil || !bytes.Equal(got, content) || hits.Load() != 6 {
		t.Fatalf("conditional download result: %q, %v; %d requests", got, err, hits.Load())
	}
}

func TestDAVSourceFetchOptInStreamsBeyondDefaultBound(t *testing.T) {
	const tag = `"large-revision"`
	data := bytes.Repeat([]byte{0, 255, 0x31, 0xab}, (2<<20)+1) // More than the default 8 MiB.
	sum := sha256.Sum256(data)
	var requests atomic.Int32
	var chunked atomic.Bool
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/archive/large.bin" ||
			r.Header.Get("If-Match") != tag || r.Header.Get("Range") != "" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("unexpected request or missing reviewed revision")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("ETag", tag)
		if chunked.Load() {
			w.(http.Flusher).Flush()
		} else {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		}
		_, _ = w.Write(data)
	}))
	defer s.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "large.bin")
	good := hex.EncodeToString(sum[:])
	run := func(want, digest string, flags ...string) {
		t.Helper()
		args := []string{"--collection=" + s.URL + "/archive/", "--ca=" + ca, "--file=large.bin", "--output=" + output, "--sha256=" + digest, "--if-match=" + tag}
		args = append(args, flags...)
		var buf bytes.Buffer
		var err error
		if bin := os.Getenv("HAPPY_DAV_FETCH_WITNESS_BINARY"); bin != "" {
			var raw []byte
			raw, err = exec.CommandContext(t.Context(), bin, append([]string{"dav-source-fetch"}, args...)...).CombinedOutput()
			buf.Write(raw)
		} else {
			err = runDAVSourceFetch(t.Context(), args, &buf)
			if err != nil {
				buf.WriteString(err.Error())
			}
		}
		success := strings.HasPrefix(want, "dav-source-saved")
		if (err == nil) != success || !strings.Contains(buf.String(), want) {
			t.Fatalf("want %s, got %v %q", want, err, buf.String())
		}
		if !success {
			if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
				t.Fatalf("failed fetch left data or staging: %v %v", files, err)
			}
		}
	}
	run("dav_source_usage", good, "--max-bytes=134217729")
	run("dav_source_usage", good, "--max-bytes=+16")
	run("dav_source_usage", good, "--max-bytes=1", "--max-bytes=2")
	if requests.Load() != 0 {
		t.Fatal("invalid limit caused an upstream request")
	}
	run("dav_source_size", good)
	chunked.Store(true)
	run("dav_source_size", good, "--max-bytes="+fmt.Sprint(len(data)-1))
	run("dav_source_checksum", strings.Repeat("0", 64), "--max-bytes="+fmt.Sprint(len(data)))
	run("dav-source-saved "+good, good, "--max-bytes="+fmt.Sprint(len(data)))
	got, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("large download did not produce the independently known bytes")
	}
	stat, err := os.Stat(output)
	if err != nil || stat.Mode().Perm() != 0600 || requests.Load() != 4 {
		t.Fatal("unexpected destination mode or HTTP request count")
	}
}
