package mcpstdio

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCapacityReclaimsSentEntryBeforeWorkerCleanup(t *testing.T) {
	var output, registry sync.Mutex
	entry := &requestEntry{}
	entries := map[string]*requestEntry{
		"sent": entry, "first": {}, "second": {}, "third": {},
	}
	reclaimSentRequests(&output, &registry, entries)
	if len(entries) != 4 || entries["sent"] != entry {
		t.Fatal("genuine capacity lost its unfinished request")
	}

	// Model the exact final output boundary with the worker's registry
	// cleanup deliberately not run. No sleeps or scheduler assumptions.
	output.Lock()
	entry.completed = true
	output.Unlock()
	reclaimSentRequests(&output, &registry, entries)
	if len(entries) != 3 || entries["sent"] != nil ||
		entries["first"] == nil || entries["second"] == nil || entries["third"] == nil {
		t.Fatal("only the completed response may free a slot")
	}
}

func TestAdmissionAndCompletedIDReuse(t *testing.T) {
	in, w := io.Pipe()
	out, c := net.Pipe()
	defer w.Close()
	defer c.Close()
	started := make(chan struct{}, 4)
	done := make(chan error, 1)
	go func() {
		done <- RunStdio(context.Background(), in, out, func(ctx context.Context) (ReadResult, error) {
			started <- struct{}{}
			<-ctx.Done()
			return ReadResult{}, ctx.Err()
		})
	}()
	t.Cleanup(func() {
		w.Close()
		c.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("shutdown hung")
		}
	})
	read := bufio.NewReader(c)
	get := func() map[string]any {
		c.SetReadDeadline(time.Now().Add(time.Second))
		b, e := read.ReadBytes('\n')
		if e != nil {
			t.Fatal(e)
		}
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	// A response-completed wire ID is immediately reusable; old completion must
	// not delete a newly registered request using that ID.
	for i := 0; i < 100; i++ {
		io.WriteString(w, modern("reuse", "ping"))
		m := get()
		if m["error"] != nil {
			t.Fatal("completed id not reusable", i, m)
		}
	}
	for _, id := range []string{"one", "two", "three", "four"} {
		io.WriteString(w, toolCall(id))
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("admission stalled")
		}
	}
	io.WriteString(w, toolCall("one"))
	m := get()
	if m["error"].(map[string]any)["code"] != float64(-32600) {
		t.Fatal(m)
	}
	io.WriteString(w, toolCall("five"))
	m = get()
	if m["error"].(map[string]any)["code"] != float64(-32603) {
		t.Fatal(m)
	}
}
func TestOverlongInputTerminatesAndUnsupportedOutputFails(t *testing.T) {
	in, w, _ := os.Pipe()
	r, out, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	done := make(chan error, 1)
	go func() { done <- RunStdio(context.Background(), in, out, nil) }()
	go io.WriteString(w, strings.Repeat("x", maxLine+2)+"\n")
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("overlong input accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("overlong input hung")
	}
	f, e := os.CreateTemp(t.TempDir(), "not-pipe")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, _, e = PrepareStdio(f.Fd(), f.Fd()); e == nil {
		t.Fatal("regular stdio accepted")
	}
}
func TestClientClosedAndStrictProjection(t *testing.T) {
	for _, raw := range []string{`{"configVersion":1,"configVersion":2,"services":[],"evidenceAt":"2026-11-18T00:00:00Z"}`, `{"configVersion":1,"services":[],"evidenceAt":"2026-11-18T00:00:00Z","token":"secret"}`, `{"configVersion":1,"services":null,"evidenceAt":"2026-11-18T00:00:00Z"}`} {
		if _, e := decodeReadResult([]byte(raw)); e == nil {
			t.Error("projection accepted", raw)
		}
	}
	c, e := NewClient(Credential{"http://127.0.0.1:12345/api/mcp/read", strings.Repeat("a", 64)})
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	if _, e = c.Read(context.Background()); e == nil {
		t.Fatal("closed client read")
	}
}

func TestMalformedNotificationsNeverProduceResponses(t *testing.T) {
	in, w := io.Pipe()
	out, c := net.Pipe()
	defer w.Close()
	defer c.Close()
	done := make(chan error, 1)
	go func() { done <- RunStdio(context.Background(), in, out, nil) }()
	t.Cleanup(func() {
		w.Close()
		c.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("shutdown hung")
		}
	})
	go func() {
		io.WriteString(w, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"extra\":true,\"params\":{\"requestId\":\"unknown\"}}\n")
		io.WriteString(w, modern("only-response", "ping"))
	}()
	c.SetReadDeadline(time.Now().Add(time.Second))
	b, e := bufio.NewReader(c).ReadBytes('\n')
	if e != nil {
		t.Fatal(e)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["id"] != "only-response" {
		t.Fatal("malformed notification received response", string(b))
	}
}
