package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestCLIHelpOnly(t *testing.T) {
	var root bytes.Buffer
	if got := run([]string{"--help"}, &root); got != 0 || !strings.Contains(root.String(), "happy-native COMMAND --help") {
		t.Fatalf("root help: %d %q", got, root.String())
	}
	for _, name := range []string{"preflight", "install", "start", "stop", "upgrade", "uninstall", "diagnose", "reconcile", "settle", "service-check", "backup-app", "bundle"} {
		var out bytes.Buffer
		if got := run([]string{name, "--help"}, &out); got != 0 || !strings.Contains(root.String(), name) || !strings.Contains(out.String(), "happy-native "+name) {
			t.Errorf("help %q: %d %q", name, got, out.String())
		}
		if name == "preflight" && (!strings.Contains(out.String(), "--bundle-sha256 SHA256 --service-user NAME [--reuse-retained ID]") || strings.Count(out.String(), "--service-user") != 1) {
			t.Fatal("only install preflight requires the service account")
		}
		if name == "backup-app" && !strings.Contains(out.String(), "stopped and boot-disabled") {
			t.Fatal("backup requires both stopped and boot-disabled")
		}
		if name != "bundle" && strings.Contains(out.String(), "--inventory") {
			t.Fatal("unrelated command leaked into usage")
		}
		if name == "upgrade" && strings.Contains(out.String(), "--service-user") {
			t.Fatal("upgrade must not suggest changing owner")
		}
	}
	for _, args := range [][]string{{"missing", "--help"}, {"--help", "start"}, {"start", "--help", "--enable-at-boot"}, {"start", "--", "--help"}, {"start", "--enable-at-boot", "--help"}} {
		var out bytes.Buffer
		if got := run(args, &out); got != 2 || out.Len() != 0 {
			t.Errorf("accepted help mixed with command: %q exit=%d", args, got)
		}
	}
}

type lostUsage struct{}

func (lostUsage) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestCLIHelpWriteFailure(t *testing.T) {
	if got := run([]string{"bundle", "--help"}, lostUsage{}); got != 5 {
		t.Fatalf("failed help delivery exit=%d", got)
	}
}

func TestCLIRepeatedFlagsClosed(t *testing.T) {
	for _, args := range [][]string{
		{"start", "--enable-at-boot", "-enable-at-boot=false"},
		{"start", "--enable-at-boot=0", "--enable-at-boot=true"},
		{"start", "-enable-at-boot", "--enable-at-boot"},
		{"install", "--bundle", "a", "--bundle-sha256", "p", "--service-user", "a", "--service-user=b"},
		{"upgrade", "--bundle=a", "-bundle", "b", "--bundle-sha256", "p"},
		{"preflight", "--operation", "install", "--operation=upgrade", "--bundle", "b", "--bundle-sha256", "h"},
		{"bundle", "--inventory", "i", "--out", "o", "--release-sequence=1", "--release-id", "a", "--release-sequence", "2"},
		{"settle", "--transaction", "t", "--action", "leave-stopped", "--action", "start-selected"},
	} {
		if _, err := parseCommand(args); err == nil {
			t.Errorf("duplicate accepted: %q", args)
		}
	}
}

func TestCLIValueAndSeparator(t *testing.T) {
	for _, flag := range []string{"--enable-at-boot", "--enable-at-boot=1", "-enable-at-boot=true"} {
		if c, err := parseCommand([]string{"start", flag, "--"}); err != nil || !c.EnableAtBoot {
			t.Fatalf("lost boot flag %s", flag)
		}
	}
	if c, err := parseCommand([]string{"start", "--enable-at-boot=false"}); err != nil || c.EnableAtBoot {
		t.Fatal("explicit false changed")
	}
	for _, value := range []string{"--", "--bundle", "--help", "a=b"} {
		if c, err := parseCommand([]string{"upgrade", "--bundle", value, "-bundle-sha256=p", "--"}); err != nil || c.Bundle != value {
			t.Fatalf("misread flag-like value %q", value)
		}
	}
}
