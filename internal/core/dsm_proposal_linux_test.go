//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The existing Export fixture stands in for the DSM OS account and native
// catalog subprocess only. Parse the two files published by the actual CLI,
// not a locally reconstructed or manually translated plan.
func TestDSMReadbackOperatorCLI(t *testing.T) {
	if os.Getenv("HAPPY_TEST_EXPORT_PARENT") == "" || os.Geteuid() == 0 {
		t.Skip("nonroot and owned second test filesystem required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-IBS", "-c", `
import runpy, sys
f=runpy.run_path("../../scripts/test-prepare-dsm-readback-plan.py")["Proposal"]()
try:
    f.setUp()
    f.invoke(True)
    folder=f.out/"dsm-readback-proposal"
    for name in ("plan.json", "review.json"):
        sys.stdout.buffer.write((folder/name).read_bytes())
finally:
    f.doCleanups()
`)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("operator fixture failed: %v", err)
	}
	lines := bytes.Split(output, []byte{'\n'})
	if len(lines) != 3 || len(lines[2]) > 0 {
		t.Fatal("unexpected output")
	}
	raw := output[:len(lines[0])+1]
	var audit struct {
		CandidateDigest    string
		Authorized         *bool
		Sources            map[string]string
		TargetInstallation struct{ IdentitySHA256 string }
	}
	if e := json.Unmarshal(lines[1], &audit); e != nil || audit.Authorized == nil || *audit.Authorized || len(audit.Sources) != 7 {
		t.Fatal("review fields")
	}
	// Independently recompute the proposed comparison digest. This is a codec
	// check only, not an operator approval or an installed attestation.
	pin := sha256.Sum256(append([]byte("happy:dsm:native-plan:v1\x00"), lines[0]...))
	if hex.EncodeToString(pin[:]) != audit.CandidateDigest {
		t.Fatal("operator digest disagrees")
	}
	wire := []byte(audit.CandidateDigest + "\n")
	const exe = "/volume1/@appstore/Happy/bin/happy"
	plan, hash, ok := parseDSMInstallation(raw, wire, exe)
	if !ok || hash != pin || plan.OriginalRoot != "/not-mounted/视频 & 音乐" || plan.Owner != strings.Repeat("2", 64) || plan.Epoch != strings.Repeat("3", 64) ||
		plan.Store != "fs-"+strings.Repeat("1", 32) || plan.Target.Installation != ([32]byte(bytes.Repeat([]byte{0xdd}, 32))) ||
		audit.TargetInstallation.IdentitySHA256 != hex.EncodeToString(plan.Target.Installation[:]) {
		t.Fatal("proposal differs from independent fixture")
	}
	for i, name := range dsmReadbackFiles() {
		if audit.Sources[name] != hex.EncodeToString(plan.ReadbackSHA256[i][:]) {
			t.Fatal(name)
		}
	}
	if _, _, ok := parseDSMInstallation(raw, wire, "/volume2/@appstore/Happy/bin/happy"); ok {
		t.Fatal("other installation")
	}
	if _, _, ok := parseDSMInstallation(raw, lines[1], exe); ok {
		t.Fatal("summary is not an approval")
	}
	changed := bytes.Replace(raw, []byte(plan.Owner), []byte(strings.Repeat("6", 64)), 1)
	if _, _, ok := parseDSMInstallation(changed, wire, exe); ok {
		t.Fatal("different owner")
	}
}
