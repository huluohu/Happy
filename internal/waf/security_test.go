package waf

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
)

func TestDeniedRootAndTypedNoExternalFeatures(t *testing.T) {
	if _, err := (denyFS{}).Open("synthetic-private-rule.txt"); !errors.Is(err, fs.ErrPermission) {
		t.Fatal("root filesystem not denied")
	}
	if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(denyFS{}).WithDirectives("Include synthetic-private-rule.txt")); err == nil {
		t.Fatal("actual Coraza Include bypassed root filesystem")
	}
	for _, op := range []string{"pmFromFile", "inspectFile", "rbl", "geoLookup", "validateDTD", "validateSchema", "exec", "rx\" \"exec:synthetic"} {
		p := policy()
		p.Rules[0].Operator = op
		if e, err := Compile(context.Background(), p); err == nil {
			e.Close()
			t.Fatal("external operator accepted", op)
		}
	}
}
func TestLimitsCancellationAndCloseOwnership(t *testing.T) {
	p := policy()
	p.Mode = "detect"
	p.MaxConcurrent = 1
	e, err := Compile(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://app.test/", nil)
	tx, _, err := e.Begin(context.Background(), r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = e.Begin(context.Background(), r, nil); err != ErrBudget {
		t.Fatal("concurrent admission not bounded", err)
	}
	done := make(chan struct{})
	go func() { e.Close(); close(done) }()
	select {
	case <-done:
		t.Fatal("Close did not join outstanding transaction")
	case <-time.After(time.Millisecond):
	}
	if _, err = tx.Response(200, http.Header{}, nil); err != ErrCanceled {
		t.Fatal("engine shutdown not reflected in held transaction", err)
	}
	tx.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not join release")
	}
	if _, _, err = e.Begin(context.Background(), r, nil); err != ErrEngine {
		t.Fatal("closed engine admitted request")
	}
	p = policy()
	p.Mode = "detect"
	p.MaxRequestBytes = 16
	p.MaxResponseBytes = 16
	e, err = Compile(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, _, err = e.Begin(context.Background(), r, make([]byte, 17)); err != ErrBudget {
		t.Fatal("detect mode request body budget bypass", err)
	}
	tx, _, err = e.Begin(context.Background(), r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if _, err = tx.Response(200, http.Header{"Content-Type": {"text/plain"}}, make([]byte, 17)); err != ErrBudget {
		t.Fatal("detect mode response body budget bypass", err)
	}
}
func TestBodyAndEncodingGuardsAreNotPartialInspection(t *testing.T) {
	for _, mode := range []string{"detect", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			p := policy()
			p.Mode = mode
			e, err := Compile(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			for _, headers := range []http.Header{{"content-encoding": {"gzip"}}, {"Content-Type": {"multipart/form-data; boundary=synthetic"}}, {"Content-Type": {"application/grpc"}}, {"Content-Type": {"text/plain"}, "content-type": {"multipart/form-data; boundary=synthetic"}}} {
				r := httptest.NewRequest("POST", "http://app.test/", nil)
				r.Header = headers
				tx, _, err := e.Begin(context.Background(), r, []byte("synthetic"))
				if tx != nil {
					tx.Close()
				}
				if err != ErrUnsupported {
					t.Fatal("unsafe body/encoding parser accepted", headers, err)
				}
			}
			for _, body := range []string{"{broken", strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65), "[" + strings.Repeat("0,", 513) + "0]"} {
				r := httptest.NewRequest("POST", "http://app.test/", nil)
				r.Header.Set("Content-Type", "application/json")
				tx, _, err := e.Begin(context.Background(), r, []byte(body))
				if tx != nil {
					tx.Close()
				}
				if err == nil {
					t.Fatal("invalid or overbudget JSON silently inspected partially")
				}
			}
		})
	}
}
