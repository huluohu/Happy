package mcpstdio

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func modern(id, method string) string {
	return `{"jsonrpc":"2.0","id":"` + id + `","method":"` + method + `","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}` + "\n"
}
func toolCall(id string) string {
	return strings.Replace(modern(id, "tools/call"), `"params":{`, `"params":{"name":"happy.services.read","arguments":{},`, 1)
}
func TestRealPipesCancelAndEOF(t *testing.T) {
	in, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	outReader, out, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	defer outReader.Close()
	started := make(chan struct{})
	cancelled := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- RunStdio(context.Background(), in, out, func(ctx context.Context) (ReadResult, error) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			return ReadResult{}, ctx.Err()
		})
	}()
	io.WriteString(w, toolCall("cancel-me"))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("read not started")
	}
	io.WriteString(w, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"cancel-me\"}}\n")
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("cancel not dispatched")
	}
	io.WriteString(w, modern("after-cancel", "ping"))
	outReader.SetReadDeadline(time.Now().Add(time.Second))
	line, e := bufio.NewReader(outReader).ReadBytes('\n')
	if e != nil {
		t.Fatal(e)
	}
	var got map[string]any
	json.Unmarshal(line, &got)
	if got["id"] != "after-cancel" {
		t.Fatal("cancelled response escaped", string(line))
	}
	w.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("EOF hung")
	}
}
func TestRealPipeBackpressureBound(t *testing.T) {
	in, w, _ := os.Pipe()
	r, out, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	done := make(chan error, 1)
	go func() {
		done <- RunStdio(context.Background(), in, out, func(context.Context) (ReadResult, error) {
			return ReadResult{Services: []Service{{Name: strings.Repeat("x", 100000)}}, EvidenceAt: time.Now()}, nil
		})
	}()
	io.WriteString(w, toolCall("blocked"))
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("output deadline failed")
	}
}
func TestStdioChildProcess(t *testing.T) {
	if os.Getenv("HAPPY_MCP_OWNED_TEST_CHILD") == "1" {
		if _, e := LoadCredentialFD(3); e != nil {
			os.Exit(4)
		}
		in, out, e := PrepareStdio(0, 1)
		if e != nil {
			os.Exit(3)
		}
		e = RunStdio(context.Background(), in, out, func(context.Context) (ReadResult, error) {
			return ReadResult{}, errors.New("synthetic secret must not print")
		})
		if e != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStdioChildProcess$")
	cmd.Env = append(os.Environ(), "HAPPY_MCP_OWNED_TEST_CHILD=1")
	credRead, credWrite, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer credRead.Close()
	defer credWrite.Close()
	cmd.ExtraFiles = []*os.File{credRead}
	go func() {
		io.WriteString(credWrite, `{"version":1,"endpoint":"http://127.0.0.1:12345/api/mcp/read","token":"`+strings.Repeat("d", 64)+`"}`)
		credWrite.Close()
	}()
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	io.WriteString(in, modern("native", "server/discover"))
	line, e := bufio.NewReader(out).ReadBytes('\n')
	if e != nil {
		t.Fatal("actual stdio unavailable", e)
	}
	var got map[string]any
	if e = json.Unmarshal(line, &got); e != nil || got["id"] != "native" {
		t.Fatal(string(line), e)
	}
	in.Close()
	if e = cmd.Wait(); e != nil {
		t.Fatal(e)
	}
}
func TestCredentialPrivateFileAndInheritedPipe(t *testing.T) {
	raw := `{"version":1,"endpoint":"http://127.0.0.1:12345/api/mcp/read","token":"` + strings.Repeat("b", 64) + `"}`
	path := filepath.Join(t.TempDir(), "credential")
	if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadCredentialFile(path); e != nil {
		t.Fatal("private regular credential rejected", e)
	}
	link := path + "-link"
	os.Symlink(path, link)
	if _, e := LoadCredentialFile(link); e == nil {
		t.Fatal("symlink accepted")
	}
	os.Chmod(path, 0644)
	if _, e := LoadCredentialFile(path); e == nil {
		t.Fatal("public file accepted")
	}
	r, w, _ := os.Pipe()
	defer r.Close()
	go func() { io.WriteString(w, raw); w.Close() }()
	if _, e := LoadCredentialFD(r.Fd()); e != nil {
		t.Fatal("owned inherited pipe rejected", e)
	}
}
func TestClientNeverFollowsRedirectOrEnvironmentProxy(t *testing.T) {
	var stolen atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stolen.Add(1) }))
	defer trap.Close()
	t.Setenv("HTTP_PROXY", trap.URL)
	t.Setenv("http_proxy", trap.URL)
	t.Setenv("ALL_PROXY", trap.URL)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	c, e := ParseCredential([]byte(`{"version":1,"endpoint":"` + origin.URL + `/api/mcp/read","token":"` + strings.Repeat("c", 64) + `"}`))
	if e != nil {
		t.Fatal(e)
	}
	client, e := NewClient(c)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if _, e = client.Read(context.Background()); e == nil {
		t.Fatal("redirect accepted")
	}
	if stolen.Load() != 0 {
		t.Fatal("credential contacted proxy/redirect")
	}
}

func TestCredentialPipeTimeoutAndPrivateNonPipeStdio(t *testing.T) {
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	defer w.Close()
	done := make(chan error, 1)
	fd := r.Fd()
	go func() { _, e := LoadCredentialFD(fd); done <- e }()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("unfinished credential accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("credential read unbounded")
	}
}
