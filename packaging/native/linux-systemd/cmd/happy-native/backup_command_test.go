package main

import "testing"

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
