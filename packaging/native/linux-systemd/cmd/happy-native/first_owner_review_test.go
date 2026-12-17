package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIReviewFirstOwnerOnlyAcceptsAnIndependentlyPinnedBundle(t *testing.T) {
	const op = "review-first-owner"
	pin := strings.Repeat("ab", 32)
	exact := []string{op, "--bundle", "/private/native.tar.gz", "--bundle-sha256", pin}
	if got, err := parseCommand(exact); err != nil || got.Name != op || got.Pin != pin {
		t.Fatal(got, err)
	}
	for _, args := range [][]string{{op}, exact[:3], append(exact, "--apply"),
		append(exact, "--bundle-sha256", pin), append(exact, "--service-user", "other")} {
		if _, err := parseCommand(args); err == nil {
			t.Fatal("accepted unbound or mutating option")
		}
	}
	var out bytes.Buffer
	if code := run([]string{op, "--help"}, &out); code != 0 || !strings.Contains(out.String(), "Does not inspect or initialize owner data") {
		t.Fatal(code, out.String())
	}
}
