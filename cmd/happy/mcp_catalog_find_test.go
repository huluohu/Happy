package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMCPCatalogLiteralFindKeepsOriginalLineNumbers(t *testing.T) {
	text := "hidden\n[x] match\nX\nsecond [x]\n[x] third"
	var out bytes.Buffer
	if err := writeMCPCatalogMatches(&out, text, "[x]"); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "2: [x] match\n4: second [x]\n5: [x] third\n3 matching lines.\n" {
		t.Fatalf("unexpected display: %q", got)
	}
	out.Reset()
	if err := writeMCPCatalogMatches(&out, text, "x.*"); err != nil || out.String() != "No matching lines.\n" {
		t.Fatal("search must be literal")
	}
	for _, input := range []string{"", "  ", "line\nnext", "\x1b[0m", strings.Repeat("x", 97)} {
		out.Reset()
		if err := writeMCPCatalogMatches(&out, text, input); err == nil || out.Len() != 0 {
			t.Fatal("invalid search admitted")
		}
	}
}
