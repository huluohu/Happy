package main

import (
	"context"
	"errors"
	"happy.local/happy/internal/core"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

var rcloneStartupSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

// configureRcloneStartup is operator-only installation wiring. The provenance
// string is an operator declaration, NOT a source-verification or trust proof.
// No path search, system binary fallback, download, credentials or HTTP ingress.
func configureRcloneStartup(ctx context.Context, g *core.Gateway, path, sha, provenance string) error {
	if path == "" && sha == "" && provenance == "" {
		return nil
	}
	if ctx == nil || g == nil || path == "" || sha == "" || strings.TrimSpace(provenance) == "" || len(provenance) > 512 || !utf8.ValidString(provenance) || strings.ContainsAny(provenance, "\r\n\x00") || strings.ContainsAny(path, "\r\n\x00") || !filepath.IsAbs(path) || filepath.Clean(path) != path || !rcloneStartupSHA.MatchString(sha) {
		return errors.New("rclone_startup_invalid")
	}
	if e := g.ConfigureRcloneComponent(ctx, core.RcloneInstallation{BinaryPath: path, SHA256: sha, Provenance: provenance}); e != nil {
		return errors.New("rclone_startup_unavailable")
	}
	return nil
}
