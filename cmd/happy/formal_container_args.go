package main

import (
	"errors"
	"happy.local/happy/internal/core"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const formalContainerFlag = "formal-container-profile"

// Detection scans raw argv even after positional/-- tokens. Future main wiring
// must reject malformed requests, never fall through to another startup mode.
// This does not register a flag or alter the existing main path.
func formalContainerRequested(args []string) bool {
	for _, arg := range args {
		for _, name := range []string{"-" + formalContainerFlag, "--" + formalContainerFlag} {
			if arg == name || strings.HasPrefix(arg, name+"=") {
				return true
			}
		}
	}
	return false
}

// A dedicated one-option grammar deliberately accepts no legacy overrides,
// lifecycle requests, healthcheck, help, positional arguments, or -- delimiter.
// Even explicitly empty/false conflicting options are rejected before any IO.
func admitFormalContainerArgs(args []string) (string, error) {
	bad := errors.New("formal_container_startup_conflict")
	var path string
	for _, name := range []string{"-" + formalContainerFlag, "--" + formalContainerFlag} {
		if len(args) == 1 && strings.HasPrefix(args[0], name+"=") {
			path = strings.TrimPrefix(args[0], name+"=")
		}
		if len(args) == 2 && args[0] == name {
			path = args[1]
		}
	}
	if path == "" || len(path) > 4096 || !utf8.ValidString(path) || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") {
		return "", bad
	}
	return path, nil
}

// Read/parse only: this cannot initialize identity, bind a socket, open Gateway,
// load TLS or enable AI/CF/MCP. Startup is a separately reviewed integration.
func loadFormalContainerProfileArgs(args []string) (formalContainerProfile, error) {
	path, e := admitFormalContainerArgs(args)
	if e != nil {
		return formalContainerProfile{}, e
	}
	raw, e := core.ReadFormalContainerProfileInput(path)
	if e != nil {
		return formalContainerProfile{}, e
	}
	defer clear(raw)
	return parseFormalContainerProfile(raw)
}
