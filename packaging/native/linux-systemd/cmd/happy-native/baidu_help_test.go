package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestBaiduNativeHelpDoesNotRunController(t *testing.T) {
	var root bytes.Buffer
	if code := run([]string{"--help"}, &root); code != 0 {
		t.Fatalf("root help exit=%d", code)
	}
	for _, tc := range []struct{ name, boundary string }{
		{"select-baidu-readonly", "Does not start Happy."},
		{"disable-baidu-readonly", "Does not start Happy."},
		{"start-baidu-managed", "without enabling automatic startup"},
		{"stop-baidu-managed", "Does not switch service definitions."},
		{"reconcile-baidu-readonly", "--transaction ID --action check|rollback"},
		{"baidu-managed-service-check", "Does not change its state."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := run([]string{tc.name, "--help"}, &out); code != 0 {
				t.Fatalf("command help exit=%d", code)
			}
			if !strings.Contains(root.String(), "\n  "+tc.name+"\n") ||
				!strings.HasPrefix(out.String(), "Usage: happy-native "+tc.name) ||
				!strings.Contains(out.String(), tc.boundary) || strings.Contains(out.String(), "--enable-at-boot") {
				t.Fatalf("unexpected help: %q", out.String())
			}
		})
	}
}
