package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMCPNativeAvailabilityExactDeployment(t *testing.T) {
	for _, c := range []struct {
		name, listen, bind, container, network string
		tls, want                              bool
	}{
		{name: "native", listen: "127.0.0.1:16666", bind: "127.0.0.1:16666", want: true},
		{name: "lower-bound", listen: "127.0.0.1:1024", bind: "127.0.0.1:1024", want: true},
		{name: "upper-bound", listen: "127.0.0.1:65535", bind: "127.0.0.1:65535", want: true},
		{name: "low-port", listen: "127.0.0.1:1023", bind: "127.0.0.1:1023"},
		{name: "high-port", listen: "127.0.0.1:65536", bind: "127.0.0.1:65536"},
		{name: "zero", listen: "127.0.0.1:0", bind: "127.0.0.1:0"},
		{name: "leading-zero", listen: "127.0.0.1:016666", bind: "127.0.0.1:016666"},
		{name: "dns", listen: "localhost:16666", bind: "localhost:16666"},
		{name: "wildcard", listen: "0.0.0.0:16666", bind: "0.0.0.0:16666"},
		{name: "ipv6", listen: "[::1]:16666", bind: "[::1]:16666"},
		{name: "other-loopback", listen: "127.0.0.2:16666", bind: "127.0.0.2:16666"},
		{name: "container", listen: "127.0.0.1:16666", bind: "127.0.0.1:16666", container: "0.0.0.0:16666"},
		{name: "network", listen: "127.0.0.1:16666", bind: "127.0.0.1:16666", network: "192.168.1.0/24"},
		{name: "actual-bind-mismatch", listen: "127.0.0.1:16666", bind: "0.0.0.0:16666"},
		{name: "tls", listen: "127.0.0.1:16666", bind: "127.0.0.1:16666", tls: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := mcpNativeAvailable(c.listen, c.bind, c.container, c.network, c.tls); got != c.want {
				t.Fatalf("availability %v want %v", got, c.want)
			}
		})
	}
}

func TestExternalMCPNativeProfileIsOutsideBackupRoot(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	nested := filepath.Join(data, "private")
	peer := filepath.Join(base, "data-sibling")
	for _, dir := range []string{data, nested, peer} {
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	alias := filepath.Join(base, "backup-alias")
	if e := os.Symlink(data, alias); e != nil {
		t.Fatal(e)
	}
	if outsideMCPManagementData(filepath.Join(data, "connection.json"), data) ||
		outsideMCPManagementData(filepath.Join(nested, "connection.json"), data) ||
		outsideMCPManagementData(filepath.Join(alias, "private", "connection.json"), data) ||
		outsideMCPManagementData("not-absolute.json", data) ||
		!outsideMCPManagementData(filepath.Join(peer, "connection.json"), data) {
		t.Fatal("outside data guard did not distinguish real paths")
	}
}
