package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestCloudflareNativeEntrypointConflicts(t *testing.T) {
	input := "-ddns-cloudflare-input=/private-cf-marker"
	for _, args := range [][]string{{input, "-identity-action=initialize-interactive"}, {input, "-acme-prepare-input=/private-other-marker"}, {input, "-container-bind="}, {input, "-management-origin="}, {input, "-management-tls-input="}, {input, input}, {input, "-h"}, {"positional", input}, {"--", input}, {input, "-unknown-cf-marker=private"}} {
		localAINativeFailureCase(t, args, "cloudflare_dns_startup_conflict")
	}
}
func TestCloudflareNativeEntrypointAccountBeforeCredential(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "-data="+dir, "-listen="+addr, "-ddns-cloudflare-input="+filepath.Join(dir, "missing-private-credential"))
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	out, e := cmd.CombinedOutput()
	if ctx.Err() != nil || e == nil || string(out) != "cloudflare_dns_owner_required" {
		t.Fatalf("account admission failed: %v %q", e, out)
	}
	if _, e := os.Lstat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
		t.Fatal("bootstrap credential created")
	}
}
