//go:build linux && amd64

package localai

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestRealFixedEngine(t *testing.T) {
	engine, model := os.Getenv("HAPPY_TEST_LOCALAI_ENGINE"), os.Getenv("HAPPY_TEST_LOCALAI_MODEL")
	if engine == "" || model == "" {
		t.Skip("real fixed assets not selected; not real AI qualification")
	}
	r, e := Open(context.Background(), NativeInstallation{EnginePath: engine, ModelPath: model})
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close(context.Background())
	for _, q := range []string{"What is 2 + 3? Answer briefly in English.", "2加3等于多少？请用中文简短回答。"} {
		got, e := r.Ask(context.Background(), q)
		if e != nil || !strings.Contains(got.Text, "5") || got.Finish != "unspecified" {
			t.Fatalf("real bounded inference failed: %v", e)
		}
	}
	// Token-dense ASCII: valid <4000byte input, expected beyond1024-token context.
	got, e := r.Ask(context.Background(), strings.Repeat("a ", 1900))
	if e == nil || got.Text != "" {
		t.Fatal("over-context input silently accepted")
	}
}
