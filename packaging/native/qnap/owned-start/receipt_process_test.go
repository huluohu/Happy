package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOwnedStartReceiptProcessRefusesUnavailablePipe(t *testing.T) {
	const childMarker = "QNAP_OWNED_START_RECEIPT_TEST_CHILD"
	const fixturePlanFormat = "owned-receipt-fixture-v1"
	const expected = "reviewed_owner_start_precondition_verified_no_service_started\n"
	if os.Getenv(childMarker) == "1" {
		err := runWithReview([]string{"--check-start", os.Getenv("QNAP_RECEIPT_TEST_PATH"), os.Getenv("QNAP_RECEIPT_TEST_DIGEST")}, os.Stdout, func(p plan) error {
			if p.Format != fixturePlanFormat {
				return errors.New("fixture review did not arrive exactly")
			}
			return nil
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		os.Exit(0)
	}

	dir := t.TempDir()
	review := filepath.Join(dir, "review.json")
	raw, err := json.Marshal(plan{Format: fixturePlanFormat})
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(review, raw, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	pin := hex.EncodeToString(digest[:])
	cmd := func(ctx context.Context, d string) *exec.Cmd {
		c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOwnedStartReceiptProcessRefusesUnavailablePipe$")
		c.Env = []string{childMarker + "=1", "QNAP_RECEIPT_TEST_PATH=" + review, "QNAP_RECEIPT_TEST_DIGEST=" + d, "LANG=C"}
		return c
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c := cmd(ctx, pin)
	var log bytes.Buffer
	c.Stderr = &log
	good, err := c.Output()
	if err != nil || string(good) != expected || log.Len() != 0 {
		t.Fatalf("good fixture receipt: %q stderr=%q err=%v", good, log.String(), err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	log.Reset()
	c = cmd(ctx, pin)
	c.Stdout, c.Stderr = r, &log
	err = c.Run()
	var childExit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &childExit) || childExit.ExitCode() != 3 ||
		!strings.Contains(log.String(), "owner precondition receipt unavailable") {
		t.Fatalf("wrong-direction pipe silently settled: err=%v stderr=%q", err, log.String())
	}

	log.Reset()
	c = cmd(ctx, strings.Repeat("0", 64))
	c.Stderr = &log
	declined, err := c.Output()
	if ctx.Err() != nil || !errors.As(err, &childExit) || childExit.ExitCode() != 3 || len(declined) != 0 ||
		!strings.Contains(log.String(), "review bytes do not match") {
		t.Fatalf("wrong digest fixture settled: out=%q err=%v stderr=%q", declined, err, log.String())
	}
	after, err := os.ReadFile(review)
	if err != nil || !bytes.Equal(after, raw) {
		t.Fatalf("fixture review was changed: %v", err)
	}
}
