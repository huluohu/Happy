package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestBaiduNativeIssuerValidationIsAvailableWithoutController(t *testing.T) {
	if _, err := parseCommand([]string{"baidu-review-signing-input"}); err != nil {
		t.Fatal("native CLI missing the canonical signer-input command", err)
	}
	key, sig := strings.Repeat("a", 64), strings.Repeat("b", 128)
	if _, err := parseCommand([]string{"pack-baidu-readonly-review", "--public-key", key, "--signature", sig}); err != nil {
		t.Fatal("native CLI missing the offline review packer", err)
	}
	for _, args := range [][]string{
		{"baidu-review-signing-input", "--key", "private"},
		{"pack-baidu-readonly-review", "--public-key", key, "--signature", sig[:126]},
		{"pack-baidu-readonly-review", "--public-key", key, "--signature", sig, "--signature", sig},
		{"pack-baidu-readonly-review", "--public-key", key},
	} {
		if _, err := parseCommand(args); err == nil {
			t.Fatal("accepted malformed, duplicate or private-key arguments")
		}
	}
	for _, args := range [][]string{{"baidu-review-signing-input"}, {"pack-baidu-readonly-review", "--public-key", key, "--signature", sig}} {
		var out bytes.Buffer
		if got := runWithInput(args, strings.NewReader("{}"), &out); got != 2 || out.Len() != 0 {
			t.Fatal("invalid input reached a controller or produced signable bytes")
		}
	}
}
