package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestBaiduReviewProposalRequiresIndependentPins(t *testing.T) {
	manager, qualification := strings.Repeat("a", 64), strings.Repeat("b", 64)
	valid := []string{"review-baidu-readonly", "--manager-sha256", manager, "--qualification-sha256", qualification}
	if _, err := parseCommand(valid); err != nil {
		t.Fatal("the unsigned review command did not accept both independent pins", err)
	}
	var out bytes.Buffer
	if got := run([]string{"review-baidu-readonly", "--help"}, &out); got != 0 ||
		!strings.Contains(out.String(), "--qualification-sha256") || !strings.Contains(out.String(), "unsigned") {
		t.Fatalf("review help did not describe the unsigned operation: exit=%d", got)
	}
	for _, args := range [][]string{
		valid[:3],
		{"review-baidu-readonly", "--manager-sha256", strings.Repeat("0", 64), "--qualification-sha256", qualification},
		{"review-baidu-readonly", "--manager-sha256", manager, "--qualification-sha256", ""},
		append(append([]string(nil), valid...), "--manager-sha256="+manager),
		append(append([]string(nil), valid...), "--key=/arbitrary/key"),
	} {
		if _, err := parseCommand(args); err == nil {
			t.Fatal("review accepted missing, duplicate, invalid or unrelated input")
		}
	}
}
