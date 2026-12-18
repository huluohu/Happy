package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestColdMountedMediaCheckCannotSubstituteLegacyStatus(t *testing.T) {
	dir := t.TempDir()
	sha := strings.Repeat("a", 64)
	legacy := []string{"--data", dir, "--registration-sha256", sha}
	var output bytes.Buffer
	if err := runUpgradeEnrolledMediaCheck(legacy, &output); err != nil || output.String() != "{\"status\":\"media_unverified\"}\n" {
		t.Fatalf("ordinary size-only check changed: %q %v", output.String(), err)
	}
	for _, tail := range [][]string{{"--catalog-sha256", sha}, {"--catalog-sha256", "not-a-sha"}, {"--other", sha}} {
		output.Reset()
		if err := runUpgradeEnrolledMediaCheck(append(legacy, tail...), &output); err == nil || output.Len() != 0 {
			t.Fatalf("cold read-only mode reported evidence without an existing owned stopped lock: %q %v", output.String(), err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("read-only mount verification modified the directory: %v %v", entries, err)
	}
}
