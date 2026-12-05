package ddnscloudflare

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIndependentStrictEnvelope(t *testing.T) {
	good := envelope(record, "192.0.2.2")
	cases := map[string]string{
		"escaped-duplicate":   strings.Replace(good, `"success":true`, `"success":true,"\u0073uccess":true`, 1),
		"errors-null":         strings.Replace(good, `"errors":[]`, `"errors":null`, 1),
		"success-number":      strings.Replace(good, `"success":true`, `"success":1`, 1),
		"result-array":        `{"success":true,"errors":[],"result":[]}`,
		"duplicate-extension": strings.Replace(good, `"comment":"vendor extension"`, `"extension":{"x":1,"x":2}`, 1),
		"deep-extension":      strings.TrimSuffix(good, "}") + `,"ext":` + strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34) + "}",
		"mapped-ip":           strings.Replace(good, "192.0.2.2", "::ffff:192.0.2.2", 1),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			c, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				_, _ = io.WriteString(w, body)
			})
			if got, e := c.Update(context.Background(), record, "192.0.2.2"); !errors.Is(e, ErrUnknown) || got != (Snapshot{}) {
				t.Fatalf("accepted ambiguous result: %+v %v", got, e)
			}
			if requests.Load() != 1 {
				t.Fatal("replayed", requests.Load())
			}
		})
	}
	// Noncritical metadata is deliberately neither mutated nor projected.
	if got, e := decode([]byte(good), record); e != nil || got.Content != "192.0.2.2" {
		t.Fatal("valid envelope rejected", e)
	}
}

func TestIndependentTruncatedSuccessNoReplay(t *testing.T) {
	var requests atomic.Int32
	c, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		b, e := io.ReadAll(io.LimitReader(r.Body, 128))
		if e != nil || string(b) != `{"content":"192.0.2.2"}` {
			t.Error("bad request")
			return
		}
		conn, buf, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer conn.Close()
		good := envelope(record, "192.0.2.2")
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(good)+1, good)
		_ = buf.Flush()
	})
	if got, e := c.Update(context.Background(), record, "192.0.2.2"); !errors.Is(e, ErrUnknown) || got != (Snapshot{}) {
		t.Fatalf("accepted truncated framing %+v %v", got, e)
	}
	if requests.Load() != 1 {
		t.Fatal("replay")
	}
}

func TestIndependentProductionPolicy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	c, e := New("synthetic-independent-token")
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	tr := c.http.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 || tr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.ServerName != "" || tr.MaxResponseHeaderBytes != 8192 || !tr.DisableCompression || c.http.Timeout != 2*time.Second {
		t.Fatal("unsafe production transport")
	}
	if c.http.CheckRedirect(&http.Request{}, nil) == nil {
		t.Fatal("redirect accepted")
	}
	// Cancel before admission cannot consult even a private instrumented transport.
	var requests atomic.Int32
	local, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { requests.Add(1) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, read := range []bool{false, true} {
		var e error
		if read {
			_, e = local.Read(ctx, record)
		} else {
			_, e = local.Update(ctx, record, "192.0.2.2")
		}
		if !errors.Is(e, ErrInvalid) {
			t.Fatal(e)
		}
	}
	if requests.Load() != 0 {
		t.Fatal("cancelled admission performed I/O")
	}
}

func TestIndependentClientValueFormattingRedactsToken(t *testing.T) {
	c, e := New("independent-secret-sentinel")
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	for _, format := range []string{"%v", "%+v", "%#v"} {
		// Client is exported and ordinarily copyable; value logging must not expose
		// its private credential when the pointer has been dereferenced.
		if strings.Contains(fmt.Sprintf(format, *c), "independent-secret-sentinel") {
			t.Errorf("client value leaks token via %s", format)
		}
	}
}
