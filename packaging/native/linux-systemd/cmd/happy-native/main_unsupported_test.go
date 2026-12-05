//go:build !linux

package main

import (
	"bytes"
	"testing"
)

func TestCLIUnsupportedHostAndFiniteCommands(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{{nil, 2}, {[]string{"unknown"}, 2}, {[]string{"service-check", "extra"}, 2}, {[]string{"install"}, 2}, {[]string{"stop", "--bundle", "x"}, 2}, {[]string{"service-check"}, 3}, {[]string{"stop"}, 3}, {[]string{"start"}, 3}, {[]string{"diagnose"}, 3}} {
		var b bytes.Buffer
		if got := run(tc.args, &b); got != tc.want {
			t.Fatalf("%v exit=%d output=%s", tc.args, got, b.String())
		}
	}
}

func TestCLISpecifiedSyntaxAndUnavailableRefusal(t *testing.T) {
	for _, args := range [][]string{{"preflight", "--operation", "install", "--bundle", "candidate.tar.gz", "--bundle-sha256", "abc", "--service-user", "happy"}, {"preflight", "--operation", "upgrade", "--bundle", "candidate.tar.gz", "--bundle-sha256", "abc"}, {"start", "--enable-at-boot"}, {"reconcile", "--transaction", "tx-1"}, {"settle", "--transaction", "tx-1", "--action", "leave-stopped"}, {"diagnose"}} {
		var b bytes.Buffer
		if got := run(args, &b); got != 3 {
			t.Errorf("%v exit=%d want refusal3, output=%s", args, got, b.String())
		}
	}
}
