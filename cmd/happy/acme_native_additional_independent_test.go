//go:build linux

package main

import (
	"context"
	"happy.local/happy/internal/core"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIndependentSharedTerminalReaderExactAndBounded(t *testing.T) {
	id := strings.Repeat("a", 48)
	for _, mode := range []string{"exact", "crlf", "wrong", "oversized", "expired", "cancelled", "empty"} {
		t.Run(mode, func(t *testing.T) {
			m, s := acmePTY(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := mode == "exact" || mode == "crlf"
			payload := id + "\n"
			expected := id
			expires := time.Now().Add(time.Second)
			switch mode {
			case "crlf":
				payload = id + "\r\n"
			case "wrong":
				payload = strings.Repeat("b", 48) + "\n"
			case "oversized":
				payload = strings.Repeat("a", 200) + "\n"
			case "expired":
				expires = time.Now().Add(-time.Second)
			case "cancelled":
				cancel()
			case "empty":
				expected = ""
			}
			if _, e := io.WriteString(m, payload); e != nil {
				t.Fatal(e)
			}
			if got := readLocalTerminalID(ctx, s, expected, expires); got != want {
				t.Fatalf("reader=%v want=%v", got, want)
			}
		})
	}
}
func TestIndependentCLILostResultDoesNotRepeatPreparation(t *testing.T) {
	input, vault := acmeCLIInput(t)
	w := &acmeOutputFailure{failAt: 2}
	count := 0
	err := executeACMEPrepare(context.Background(), input, w, func(context.Context, core.ACMENativePreparePlan) bool { count++; return true })
	if err == nil || err.Error() != "outcome_unknown" || count != 1 {
		t.Fatal("lost final output not unknown", err, count)
	}
	receipt := filepath.Join(vault, "native-prepared.json")
	before, e := os.ReadFile(receipt)
	if e != nil {
		t.Fatal(e)
	}
	called := false
	if err = executeACMEPrepare(context.Background(), input, io.Discard, func(context.Context, core.ACMENativePreparePlan) bool { called = true; return true }); err == nil || called {
		t.Fatal("lost output repeated preparation", err)
	}
	after, e := os.ReadFile(receipt)
	if e != nil || string(before) != string(after) {
		t.Fatal("durable receipt changed on retry", e)
	}
	h, e := core.OpenACMENativePrepared(context.Background(), input)
	if e != nil {
		t.Fatal(e)
	}
	h.Close()
}
