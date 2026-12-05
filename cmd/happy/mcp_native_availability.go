package main

import (
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

// This is startup wiring, not a client-selectable grant. Stdio v1 is restricted
// to the same native IPv4 loopback namespace and never enables container access.
func mcpNativeAvailable(listen, bind, container, network string, tls bool) bool {
	return !tls && mcpNativeLoopback(listen, bind, container, network)
}

func mcpNativeLoopback(listen, bind, container, network string) bool {
	if container != "" || network != "" || listen != bind {
		return false
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil || host != "127.0.0.1" {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1024 && n <= 65535 && strconv.Itoa(n) == port
}

// Web-managed OAuth material must not sit in a Happy data backup. Resolve
// ancestor aliases before comparing; the private profile reader separately
// validates ownership, mode and the file's identity.
func outsideMCPManagementData(profile, data string) bool {
	if !filepath.IsAbs(profile) || filepath.Clean(profile) != profile {
		return false
	}
	selected, e := filepath.EvalSymlinks(filepath.Dir(profile))
	if e != nil {
		return false
	}
	root, e := filepath.Abs(data)
	if e != nil {
		return false
	}
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		return false
	}
	rel, e := filepath.Rel(root, selected)
	return e == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
