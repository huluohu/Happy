//go:build linux

package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeSMBSavedActivationOwnedMount(t *testing.T) {
	media := os.Getenv("HAPPY_TEST_SMB_SETUP_MOUNT")
	if media == "" {
		t.Skip("requires an owned isolated writable non-ephemeral mount")
	}
	_, mediaPin, _ := provisionSMBSetupMarker(t, media)
	app, profile, pin, _, _ := smbSetupFixture(t, media)
	path := filepath.Join(media, "fixture-activation.txt")
	if err := os.WriteFile(path, []byte("owned saved SMB snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
	})
	open := func() *NativeSMBSavedActivation {
		t.Helper()
		a, err := openNativeSMBSavedActivation(profile, pin, mediaPin, app, "443")
		if err != nil {
			return nil
		}
		t.Cleanup(a.Close)
		return a
	}
	if a := open(); a != nil {
		t.Fatal("unsaved setup appeared activatable")
	}
	m, err := openNativeSMBSetupRegistry(nil, profile, pin, mediaPin, app, "443")
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	err = m.publish(t.Context(), clock.Add(time.Minute), func() time.Time { return clock }, func() bool { return true })
	m.Close()
	if err != nil {
		t.Fatal(err)
	}
	lease := open()
	if lease == nil || !lease.Current() {
		t.Fatal("new registry could not reopen approved v2 selection")
	}
	rows, user, secret, port, err := lease.Snapshot(t.Context())
	defer clearSMBDirectoryEntries(rows)
	if err != nil || len(rows) != 1 || rows[0].Path != "/fixture-activation.txt" || string(rows[0].Data) != "owned saved SMB snapshot" || user != "fixture-owner" || secret == "" || port != 14445 {
		t.Fatal("stored owner-approved v2 selection did not produce the exact read-only snapshot", err)
	}
	if again, user, secret, port, err := lease.Snapshot(context.Background()); err == nil || again != nil || user != "" || secret != "" || port != 0 {
		t.Fatal("one start lease issued more than one snapshot")
	}
	keyPath := filepath.Join(app, smbSetupAuthorityFile)
	key, err := os.ReadFile(keyPath)
	if err != nil || os.Remove(keyPath) != nil {
		t.Fatal("fixture key removal failed")
	}
	defer clear(key)
	if lease.Current() || open() != nil {
		t.Fatal("missing committed key did not revoke original runtime or block cold start")
	}
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal("fixture key restoration failed")
	}
	if lease.Current() {
		t.Fatal("a stopped runtime lease revived")
	}
}
