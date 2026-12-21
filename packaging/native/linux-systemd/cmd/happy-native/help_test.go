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
	for _, name := range []string{"preflight", "install", "start", "stop", "upgrade", "uninstall", "diagnose", "reconcile", "settle", "service-check", "backup-app", "check-app-backup", "bundle"} {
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
		if name == "upgrade" && (!strings.Contains(out.String(), "explicit forward bundle") ||
			!strings.Contains(out.String(), "exact predecessor") || strings.Contains(out.String(), "ABI2 is fresh-install only")) {
			t.Fatal("upgrade help must distinguish fresh and exact-predecessor forward bundles")
		}
		if name == "settle" && !strings.Contains(out.String(), "before the candidate may have run") {
			t.Fatal("settlement help must not present old selection as a post-start rollback")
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

func TestCLIEmptySelectionCannotFallBackToFreshOrStaged(t *testing.T) {
	refuse := func(args []string) {
		t.Helper()
		// Never let a parser regression exercise a real controller.
		if _, err := parseCommand(args); err == nil {
			t.Errorf("empty selection accepted: %q", args)
			return
		}
		var out bytes.Buffer
		if code := run(args, &out); code != 2 || out.Len() != 0 {
			t.Errorf("expected usage refusal before controller access: %q exit=%d", args, code)
		}
	}
	refuse([]string{"preflight", "--operation=upgrade", "--bundle=b", "--bundle-sha256=h", "--reuse-retained="})
	for _, base := range [][]string{
		{"install", "--bundle=b", "--bundle-sha256=h", "--service-user=happy"},
		{"preflight", "--operation=install", "--bundle=b", "--bundle-sha256=h", "--service-user=happy"},
	} {
		if c, err := parseCommand(base); err != nil || c.ReuseRetained != "" {
			t.Fatal("ordinary installation changed")
		}
		if c, err := parseCommand(append(base, "--reuse-retained=original")); err != nil || c.ReuseRetained != "original" {
			t.Fatal("explicit retained selection lost")
		}
		for _, extra := range [][]string{{"--reuse-retained="}, {"--reuse-retained", ""}, {"-reuse-retained="}} {
			refuse(append(base, extra...))
		}
	}
	for _, action := range []string{"finish-install", "restore-old-selection"} {
		base := []string{"settle", "--transaction=tx-1", "--action=" + action}
		if _, err := parseCommand(base); err != nil {
			t.Fatal("settlement without optional bundle changed")
		}
		for _, extra := range [][]string{{"--bundle="}, {"--bundle-sha256", ""}, {"--bundle=", "--bundle-sha256="}} {
			refuse(append(base, extra...))
		}
	}
}

func TestCheckUpgradeBackupCLIUsesOnlyExactTransaction(t *testing.T) {
	const name = "check-upgrade-backup"
	cmd, err := parseCommand([]string{name, "--transaction", "forward-tx"})
	if err != nil || cmd.Name != name || cmd.TransactionID != "forward-tx" {
		t.Fatalf("exact transaction request rejected: %+v %v", cmd, err)
	}
	for _, args := range [][]string{
		{name}, {name, "--transaction", ""}, {name, "--transaction", "../foreign"},
		{name, "--transaction", "a", "--transaction", "b"},
		{name, "--transaction", "a", "--action", "restore-old-selection"},
		{name, "--transaction", "a", "--bundle", "unused"},
	} {
		if _, err := parseCommand(args); err == nil {
			t.Fatalf("unexpected input accepted: %q", args)
		}
	}
	var out bytes.Buffer
	if code := run([]string{name, "--help"}, &out); code != 0 || !strings.Contains(out.String(), "Does not restore") {
		t.Fatalf("backup check help must communicate its read-only boundary: %s", out.String())
	}
}

func TestForwardRestoreActionHasNoStartOrBundleOption(t *testing.T) {
	cmd, err := parseCommand([]string{"settle", "--transaction", "owned-forward", "--action", "restore-verified-application"})
	if err != nil || cmd.TransactionID != "owned-forward" || cmd.Action != "restore-verified-application" || cmd.Bundle != "" {
		t.Fatalf("explicit forward restore not parsed: %+v %v", cmd, err)
	}
	if _, err := parseCommand([]string{"settle", "--transaction", "owned-forward", "--action", "restore-verified-application",
		"--bundle", "alternate", "--bundle-sha256", "wrong"}); err == nil {
		t.Fatal("forward recovery must use the transaction's verified backup and release, not an alternate bundle")
	}
}
