//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func smbSetupFixture(t *testing.T, media string) (string, string, string, string, []byte) {
	t.Helper()
	base := t.TempDir()
	app, inputs := filepath.Join(base, "app"), filepath.Join(base, "inputs")
	for _, p := range []string{app, inputs} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	credential := filepath.Join(inputs, "credential.json")
	contents := []byte(`{"username":"fixture-owner","password":"synthetic-32-character-credential-not-real"}`)
	if err := os.WriteFile(credential, contents, 0600); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(inputs, "profile.json")
	raw := []byte(fmt.Sprintf(`{"version":1,"directory":%q,"credentialFile":%q,"port":14445}`, media, credential))
	if err := os.WriteFile(profile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return app, profile, fmt.Sprintf("%x", sha256.Sum256(raw)), credential, contents
}

func TestNativeSMBSetupCustodyRejectsDirectoryOnApplicationMount(t *testing.T) {
	share := t.TempDir()
	app, profile, pin, _, _ := smbSetupFixture(t, share)
	c, err := openNativeSMBSetupCustody(profile, pin, app, "443")
	if c != nil || err == nil {
		if c != nil {
			c.Close()
		}
		t.Fatal("ordinary fixture directory acquired a dedicated-mount grant")
	}
	if n, err := os.ReadDir(app); err != nil || len(n) != 0 {
		t.Fatal("custody preflight wrote into application data", err)
	}
}

func TestNativeSMBSetupCustodyOwnedMount(t *testing.T) {
	media := os.Getenv("HAPPY_TEST_SMB_SETUP_MOUNT")
	if media == "" {
		t.Skip("requires an owned isolated writable non-ephemeral mount")
	}
	app, profile, pin, key, contents := smbSetupFixture(t, media)
	if c, err := openNativeSMBSetupCustody(profile, "", app, "443"); err == nil || c != nil {
		if c != nil {
			c.Close()
		}
		t.Fatal("unreviewed profile acquired custody")
	}
	p, original, err := OpenNativeSMBStartup(profile, app, "443")
	if err != nil {
		t.Fatal("private fixture profile:", err)
	}
	defer original.Close()
	if !original.MatchesProfileSHA256(pin) || p.Directory != media {
		t.Fatal("fixture scope mismatch")
	}
	if _, err := checkMountedFolderRoot(app, media); err != nil {
		t.Fatal("real fixture mount:", err)
	}
	credential, err := openSMBSetupCredential(key)
	if err != nil {
		t.Fatal("private fixture credential:", err)
	}
	defer credential.close()
	if _, ok := readSMBSetupMountStamp(original.parent, original.file); !ok {
		t.Fatal("private fixture profile mount cannot be identified")
	}

	c, err := openNativeSMBSetupCustody(profile, pin, app, "443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.Current() {
		t.Fatal("exact mounted and pinned inputs unavailable")
	}
	// A filesystem-only test uses the same private app root and exact checked
	// custody from above; the production launcher never admits UID 0.
	root, err := openLocalPrivateInputRoot(app)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	dir, err := siteOpen(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	mount, err := dlnaMountID(dir)
	dir.Close()
	if err != nil {
		t.Fatal(err)
	}
	selector := []byte(`{"schema":1,"selection":"synthetic-opaque"}`)
	m := &NativeSMBSetup{app: root, appPath: app, appMount: mount, custody: c, selection: selector, port: 14445}
	if m.view().State != "ready" {
		t.Fatal("first save not admissible")
	}
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expires := clock.Add(time.Second)
	live := func() bool { return true }
	if err := m.publish(context.Background(), expires, func() time.Time { return expires }, live); err == nil || err.Error() != "smb_setup_conflict" {
		t.Fatal("a review expiring at the final link did not fail closed", err)
	}
	if v := m.view(); v.State != "ready" {
		t.Fatal("expired review left a visible selection", v)
	}
	now := func() time.Time { return clock }
	if err := m.publish(context.Background(), expires, now, func() bool { return false }); err == nil || err.Error() != "smb_setup_conflict" {
		t.Fatal("expired owner authority was accepted at the final link", err)
	}
	if v := m.view(); v.State != "ready" {
		t.Fatal("expired owner authority left a visible selection", v)
	}
	if err := m.publish(context.Background(), expires, now, live); err != nil {
		t.Fatal("owned durable save:", err)
	}
	if v := m.view(); v.State != "saved" || v.Revision != 1 {
		t.Fatal(v)
	}
	m.selection = []byte(`{"schema":1,"selection":"replacement-opaque"}`)
	if v := m.view(); v.State != "blocked" {
		t.Fatal("different existing selection should block", v)
	}
	if err := m.publish(context.Background(), expires, now, live); err == nil || err.Error() != "smb_setup_conflict" {
		t.Fatal("exclusive create overwrote an existing selection", err)
	}
	if saved, err := os.ReadFile(filepath.Join(app, nativeSMBSetupFile)); err != nil || string(saved) != string(selector) {
		t.Fatal("existing selection changed", err)
	}
	m.selection = selector
	base := filepath.Dir(key)
	newKey := filepath.Join(base, "replacement.json")
	if err := os.WriteFile(newKey, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(key, filepath.Join(base, "original.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newKey, key); err != nil {
		t.Fatal(err)
	}
	if c.Current() {
		t.Fatal("identical credential bytes at a replacement inode were adopted")
	}
	if err := os.Rename(filepath.Join(base, "original.json"), key); err != nil {
		t.Fatal(err)
	}
	if c.Current() {
		t.Fatal("retired setup custody revived")
	}
	if n, err := os.ReadDir(app); err != nil || len(n) != 1 || n[0].Name() != nativeSMBSetupFile {
		t.Fatal("unexpected application files", err)
	}
}

func TestNativeSMBSetupCredentialRejectsChangedMountWitness(t *testing.T) {
	_, profile, _, path, _ := smbSetupFixture(t, t.TempDir())
	credential, err := openSMBSetupCredential(path)
	if err != nil {
		t.Fatal(err)
	}
	defer credential.close()
	if !credential.current(path) {
		t.Fatal("original private fixture unavailable")
	}
	credential.mount.parent++
	if credential.current(path) {
		t.Fatal("same inode and bytes with a different mount witness were adopted")
	}
	app := filepath.Join(filepath.Dir(filepath.Dir(profile)), "app")
	p, startup, err := OpenNativeSMBStartup(profile, app, "443")
	if err != nil {
		t.Fatal(err)
	}
	defer startup.Close()
	mount, ok := readSMBSetupMountStamp(startup.parent, startup.file)
	if !ok {
		t.Fatal("profile mount unavailable")
	}
	c := &nativeSMBSetupCustody{startup: startup, profile: p, profileMount: mount}
	if !c.profileCurrent() {
		t.Fatal("original profile unavailable")
	}
	c.profileMount.leaf++
	if c.profileCurrent() {
		t.Fatal("same profile inode and bytes with a different leaf mount were adopted")
	}
}
