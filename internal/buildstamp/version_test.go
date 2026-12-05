package buildstamp

import (
	"runtime/debug"
	"testing"
)

func TestVersionUsesOnlyBoundedGoBuildSettings(t *testing.T) {
	const revision = "1111111111111111111111111111111111111111"
	info := &debug.BuildInfo{GoVersion: "go1.27.4", Path: "never-print-this-path", Settings: []debug.BuildSetting{
		{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: revision}, {Key: "vcs.modified", Value: "false"}, {Key: "vcs.time", Value: "ignored"},
	}}
	got := describe(info, "linux", "arm64")
	if got.Revision != revision || got.Source != "clean" || got.GoVersion != "go1.27.4" || got.GOOS != "linux" || got.GOARCH != "arm64" {
		t.Fatalf("%+v", got)
	}
	info.Settings[2].Value = "true"
	if got := describe(info, "linux", "arm64"); got.Source != "modified" || got.Revision != revision {
		t.Fatalf("%+v", got)
	}
	info.Settings = info.Settings[:2]
	if got := describe(info, "linux", "arm64"); got.Source != "unknown" || got.Revision != revision {
		t.Fatalf("%+v", got)
	}
	info.Settings[1].Value = "/never-print-this-path"
	if got := describe(info, "linux", "arm64"); got.Source != "unknown" || got.Revision != "unknown" {
		t.Fatalf("%+v", got)
	}
	info.GoVersion = "devel /never-print-this-path"
	if got := describe(info, "linux", "arm64"); got.GoVersion != "unknown" {
		t.Fatalf("%+v", got)
	}
	if got := describe(nil, "linux", "arm64"); got.Source != "unknown" || got.Revision != "unknown" || got.GoVersion != "unknown" {
		t.Fatalf("%+v", got)
	}
}
