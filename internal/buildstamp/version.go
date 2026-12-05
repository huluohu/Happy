// Package buildstamp projects only the safe public build facts used by Happy.
package buildstamp

import (
	"runtime"
	"runtime/debug"
)

type Version struct {
	GoVersion string `json:"goVersion"`
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	Revision  string `json:"revision"`
	Source    string `json:"source"`
}

func describe(info *debug.BuildInfo, goos, goarch string) Version {
	result := Version{GoVersion: "unknown", GOOS: goos, GOARCH: goarch, Revision: "unknown", Source: "unknown"}
	if info == nil {
		return result
	}
	if value := info.GoVersion; goToolchainVersion(value) {
		result.GoVersion = value
	}
	var vcs, revision, modified string
	for _, entry := range info.Settings {
		switch entry.Key {
		case "vcs":
			vcs = entry.Value
		case "vcs.revision":
			revision = entry.Value
		case "vcs.modified":
			modified = entry.Value
		}
	}
	if vcs != "git" || !gitRevision(revision) {
		return result
	}
	result.Revision = revision
	switch modified {
	case "false":
		result.Source = "clean"
	case "true":
		result.Source = "modified"
	}
	return result
}

// Release and RC toolchain identifiers are safe tokens; other build metadata
// (including development paths) is not needed to identify an installed binary.
func goToolchainVersion(value string) bool {
	if len(value) < 4 || len(value) > 64 || value[:2] != "go" || value[2] < '0' || value[2] > '9' {
		return false
	}
	for _, c := range value[2:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func gitRevision(revision string) bool {
	if len(revision) != 40 && len(revision) != 64 {
		return false
	}
	for _, c := range revision {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Current describes the running executable, not its deployment or publisher.
func Current() Version {
	info, _ := debug.ReadBuildInfo()
	return describe(info, runtime.GOOS, runtime.GOARCH)
}
