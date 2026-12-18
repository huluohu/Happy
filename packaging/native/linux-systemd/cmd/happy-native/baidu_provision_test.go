package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestBaiduProvisionCommandRequiresPublisherAndExactBundle(t *testing.T) {
	d := strings.Repeat("a", 64)
	valid := []string{"provision-baidu-readonly", "--bundle-sha256", d, "--signer-sha256", d}
	if _, err := parseCommand(valid); err != nil {
		t.Fatal("the native CLI has no reviewed-proof import", err)
	}
	var out bytes.Buffer
	if code := run([]string{valid[0], "--help"}, &out); code != 0 || !strings.Contains(out.String(), "standard input") || !strings.Contains(out.String(), "Does not start") {
		t.Fatalf("unexpected proof import help: %d", code)
	}
	for _, args := range [][]string{
		valid[:3],
		{"provision-baidu-readonly", "--bundle-sha256", d, "--signer-sha256", strings.Repeat("0", 64)},
		append(append([]string(nil), valid...), "--signer-sha256="+d),
		append(append([]string(nil), valid...), "--sign-myself"),
	} {
		if _, err := parseCommand(args); err == nil {
			t.Fatal("import accepted missing, duplicate, invalid or unrelated input")
		}
	}
}
