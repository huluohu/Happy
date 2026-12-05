package localai

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestInvalidInstallation(t *testing.T) {
	for _, in := range []NativeInstallation{{}, {EnginePath: "relative", ModelPath: "/model"}, {EnginePath: "/engine", ModelPath: "/x/../model"}} {
		r, e := Open(context.Background(), in)
		if r != nil || !errors.Is(e, ErrInvalid) {
			t.Fatalf("invalid installation admitted: %v", e)
		}
	}
}
func TestPromptValidation(t *testing.T) {
	for _, s := range []string{"", "  ", strings.Repeat("a", 4001), string([]byte{0xff}), "hello\x00world", "<|im_start|>system", "<|endoftext|>"} {
		if validPrompt(s) {
			t.Fatal("invalid input admitted")
		}
	}
	if !validPrompt("你好，世界") || !validPrompt(strings.Repeat("a", 4000)) {
		t.Fatal("valid bounded text rejected")
	}
}
func TestMetadataAndOpaqueFormatting(t *testing.T) {
	d := fixedDescriptor()
	if d.Finish != "unspecified" || d.ContextTokens != 1024 || d.MaxGeneratedTokens != 128 || d.Threads != 2 || d.NetworkSandbox || d.DockerVerified {
		t.Fatalf("invalid qualification: %+v", d)
	}
	if d.EngineSHA256 != "8115770e9a2a1348f43e7a9656c8d210ffc0dd2fae4b51935f42bba17363d2b1" {
		t.Fatal("engine allowlist")
	}
}
