package main

import (
	"context"
	"happy.local/happy/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRcloneStartupDefaultDisabledAndClosedInvalidConfiguration(t *testing.T) {
	if e := configureRcloneStartup(nil, nil, "", "", ""); e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	os.Chmod(root, 0700)
	g, e := core.Open(filepath.Join(root, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	sha := strings.Repeat("a", 64)
	for _, v := range [][3]string{{"/explicit/binary", "", "claim"}, {"", "", "claim"}, {"rclone", sha, "claim"}, {"/tmp/x/../rclone", sha, "claim"}, {"/tmp/rclone", strings.ToUpper(sha), "claim"}, {"/tmp/rclone", sha, "\n"}, {"/tmp/rclone", sha, "declared\nsource"}} {
		if e := configureRcloneStartup(context.Background(), g, v[0], v[1], v[2]); e == nil || e.Error() != "rclone_startup_invalid" {
			t.Fatal(v, e)
		}
	}
}
func TestRcloneStartupRealExplicitQualifiedComponent(t *testing.T) {
	path, sha := os.Getenv("HAPPY_RCLONE_BINARY"), os.Getenv("HAPPY_RCLONE_APPROVED_SHA256")
	if !filepath.IsAbs(path) || len(sha) != 64 {
		t.Skip("qualified component provisioning required")
	}
	root := t.TempDir()
	os.Chmod(root, 0700)
	g, e := core.Open(filepath.Join(root, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if e = configureRcloneStartup(context.Background(), g, path, sha, "operator source declaration; see verified build evidence"); e != nil {
		t.Fatal(e)
	}
}
