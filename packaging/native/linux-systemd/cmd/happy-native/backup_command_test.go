package main

import (
	"strings"
	"testing"
)

func TestCLIBackupAppIsExplicitAndClosed(t *testing.T) {
	got, err := parseCommand([]string{"backup-app"})
	if err != nil || got.Name != "backup-app" {
		t.Fatalf("native cold app backup not recognized: %+v %v", got, err)
	}
	for _, args := range [][]string{
		{"backup"},
		{"backup-app", "arbitrary-path"},
		{"backup-app", "--out", "/other/disk"},
		{"backup-app", "--include-media"},
		{"backup-app", "--force"},
		{"backup-app", "--enable-at-boot"},
		{"backup-app", "--bundle", "other.tar.gz"},
		{"backup-app", "--service-user", "other"},
	} {
		if _, err := parseCommand(args); err == nil {
			t.Errorf("unexpected backup authority accepted: %q", args)
		}
	}
}

func TestCLIAppBackupReadbackRequiresExactReceiptPin(t *testing.T) {
	id, pin := "approved-backup", strings.Repeat("a", 64)
	good, err := parseCommand([]string{"check-app-backup", "--backup-id", id, "--receipt-sha256", pin})
	if err != nil || good.BackupID != id || good.ReceiptSHA256 != pin {
		t.Fatal(good, err)
	}
	for _, args := range [][]string{
		{"check-app-backup"},
		{"check-app-backup", "--backup-id", id},
		{"check-app-backup", "--receipt-sha256", pin},
		{"check-app-backup", "--backup-id", "../other", "--receipt-sha256", pin},
		{"check-app-backup", "--backup-id", id, "--receipt-sha256", strings.ToUpper(pin)},
		{"check-app-backup", "--backup-id", id, "--receipt-sha256", pin, "--backup-id", "different"},
		{"check-app-backup", "--backup-id", id, "--receipt-sha256", pin, "--data", "/other"},
	} {
		if _, err := parseCommand(args); err == nil {
			t.Fatal("accepted incomplete or unscoped readback", args)
		}
	}
}
