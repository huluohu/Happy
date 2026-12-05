package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestManagementHTTPSNativeAuthority(t *testing.T) {
	for _, tc := range []struct {
		origin, key, pass, rp string
		ok                    bool
	}{
		{"https://manage.test:16666", "private.json", "", "", true},
		{"https://manage.test:16666", "private.json", "https://manage.test:16666", "manage.test", true},
		{"https://manage.test:16666", "", "", "", false},
		{"https://manage.test:16667", "private.json", "", "", false},
		{"https://manage.test:16666", "private.json", "https://other.test:16666", "other.test", false},
		{"http://manage.test:16666", "private.json", "", "", false},
	} {
		a, e := managementNativeAuthority("127.0.0.1:16666", "", "", tc.origin, tc.key, tc.pass, tc.rp)
		if (e == nil) != tc.ok {
			t.Fatal(tc, a, e)
		}
	}
}

func TestManagementHTTPSCLIFlagsNeverEnterOtherModes(t *testing.T) {
	for _, name := range []string{"management-origin", "management-tls-input", "management-ca"} {
		for _, mode := range []string{"--identity-action=initialize", "--recovery-inspect=owned"} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", mode, "--"+name+"=")
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			raw, e := cmd.CombinedOutput()
			cancel()
			if e == nil || !strings.Contains(string(raw), "conflict") {
				t.Fatal(name, mode, e, string(raw))
			}
		}
	}
}
