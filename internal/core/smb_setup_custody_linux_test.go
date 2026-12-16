//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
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

func provisionSMBSetupMarker(t *testing.T, media string) (string, string, []byte) {
	t.Helper()
	name := filepath.Join(media, smbSetupMediaMarker)
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("fixture marker creation:", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(name); err != nil {
			t.Error("fixture marker removal:", err)
		}
	})
	raw := make([]byte, smbSetupAuthoritySize)
	rand.Read(raw)
	_, w := f.Write(raw)
	if e := f.Close(); w != nil || e != nil {
		t.Fatal("fixture marker write failed")
	}
	t.Cleanup(func() { clear(raw) })
	return name, fmt.Sprintf("%x", sha256.Sum256(raw)), raw
}

func TestNativeSMBSetupCustodyRejectsDirectoryOnApplicationMount(t *testing.T) {
	share := t.TempDir()
	app, profile, pin, _, _ := smbSetupFixture(t, share)
	_, mediaPin, _ := provisionSMBSetupMarker(t, share)
	c, err := openNativeSMBSetupCustody(profile, pin, mediaPin, app, "443")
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
	markerPath, mediaPin, marker := provisionSMBSetupMarker(t, media)
	app, profile, pin, credentialPath, contents := smbSetupFixture(t, media)
	open := func() *NativeSMBSetup {
		t.Helper()
		v, err := openNativeSMBSetupRegistry(nil, profile, pin, mediaPin, app, "443")
		if err != nil {
			t.Fatal("exact mounted fixture unavailable:", err)
		}
		return v
	}
	assertOpenRejects := func(profilePin, markerPin string) {
		t.Helper()
		if v, err := openNativeSMBSetupRegistry(nil, profile, profilePin, markerPin, app, "443"); err == nil || v != nil {
			if v != nil {
				v.Close()
			}
			t.Fatal("unapproved mount inputs acquired custody")
		}
	}
	assertOpenRejects("", mediaPin)
	assertOpenRejects(pin, "")
	m := open()
	defer m.Close()
	assertEmpty := func() {
		t.Helper()
		if n, err := os.ReadDir(app); err != nil || len(n) != 0 {
			t.Fatal("pre-confirmation wrote an authority file", err)
		}
		if m.view().State != "ready" {
			t.Fatal("first save not admissible")
		}
	}
	assertEmpty()
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expires := clock.Add(time.Second)
	live := func() bool { return true }
	if err := m.publish(context.Background(), expires, func() time.Time { return expires }, live); err == nil || err.Error() != "smb_setup_conflict" {
		t.Fatal("a review expiring at the first link did not fail closed", err)
	}
	assertEmpty()
	now := func() time.Time { return clock }
	if err := m.publish(context.Background(), expires, now, func() bool { return false }); err == nil || err.Error() != "smb_setup_conflict" {
		t.Fatal("expired owner authority was accepted at the first link", err)
	}
	assertEmpty()
	if err := m.publish(context.Background(), expires, now, live); err != nil {
		t.Fatal("owned durable save:", err)
	}
	keyPath := filepath.Join(app, "smb-setup-authority.key")
	if st, err := os.Stat(keyPath); err != nil || st.Mode().Perm() != 0600 || st.Size() != 32 {
		t.Fatal("first owner save did not persist a private v2 authority key", err)
	}
	if v := m.view(); v.State != "saved" || v.Revision != 1 {
		t.Fatal("initial verified readback not saved")
	}
	m.Close()
	check := func(want string) {
		t.Helper()
		n := open()
		defer n.Close()
		if n.view().State != want {
			t.Fatal("fresh registry state mismatch; expected", want)
		}
		if err := n.publish(context.Background(), expires, now, live); err == nil || err.Error() != "smb_setup_conflict" {
			t.Fatal("fresh registry overwrote a prior or partial selection")
		}
	}
	check("saved")
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal("private key unavailable")
	}
	defer clear(key)
	record := filepath.Join(app, nativeSMBSetupFile)
	saved, err := os.ReadFile(record)
	var schema nativeSMBSetupSelection
	if err != nil || json.Unmarshal(saved, &schema) != nil || schema.Schema != 3 || len(schema.Selection) != 64 || bytes.Contains(saved, contents) || bytes.Contains(saved, key) || bytes.Contains(saved, marker) {
		t.Fatal("v3 record is missing or not opaque")
	}
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal("fixture write:", err)
		}
	}
	remove := func(name string) {
		t.Helper()
		if err := os.Remove(name); err != nil {
			t.Fatal("fixture removal:", err)
		}
	}
	t.Run("credentials changed on the same inode across cold readback", func(t *testing.T) {
		st, err := os.Stat(credentialPath)
		if err != nil {
			t.Fatal(err)
		}
		write(credentialPath, []byte(`{"username":"fixture-owner","password":"changed-32-character-credential-not-real"}`))
		next, err := os.Stat(credentialPath)
		if err != nil || !os.SameFile(st, next) {
			t.Fatal("fixture did not keep credential inode")
		}
		check("blocked")
		write(credentialPath, contents)
		check("saved")
	})
	t.Run("marker mismatch across cold readback", func(t *testing.T) {
		wrong := bytes.Clone(marker)
		wrong[0] ^= 1
		write(markerPath, wrong)
		assertOpenRejects(pin, mediaPin)
		n, err := openNativeSMBSetupRegistry(nil, profile, pin, fmt.Sprintf("%x", sha256.Sum256(wrong)), app, "443")
		if err != nil {
			t.Fatal("alternate approved marker input did not reach saved-selection comparison", err)
		}
		defer n.Close()
		if n.view().State != "blocked" {
			t.Fatal("a different enrolled marker revived saved authority")
		}
		write(markerPath, marker)
		check("saved")
	})
	t.Run("missing key record and old selector are never repaired", func(t *testing.T) {
		remove(keyPath)
		check("blocked")
		if _, err := os.Lstat(keyPath); !os.IsNotExist(err) {
			t.Fatal("missing key regenerated")
		}
		remove(record)
		check("blocked")
		if n, err := os.ReadDir(app); err != nil || len(n) != 1 || n[0].Name() != smbSetupEnrollmentFile {
			t.Fatal("both lost files regenerated")
		}
		write(keyPath, key)
		check("blocked")
		write(record, []byte(`{"schema":1,"selection":"old-unbound"}`))
		check("blocked")
		write(record, saved)
		check("saved")
	})
	t.Run("owned deadline after durable enrollment is blocked and never retried", func(t *testing.T) {
		app2, profile2, pin2, _, _ := smbSetupFixture(t, media)
		n, err := openNativeSMBSetupRegistry(nil, profile2, pin2, mediaPin, app2, "443")
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		calls := 0
		onDeadline := func() time.Time {
			calls++
			if calls == 1 {
				return clock
			}
			return expires
		}
		if err := n.publish(context.Background(), expires, onDeadline, live); err == nil || err.Error() != "smb_setup_unknown" {
			t.Fatal("a half-persisted receipt was not classified as unknown", err)
		}
		if names, err := os.ReadDir(app2); err != nil || len(names) != 1 || names[0].Name() != smbSetupEnrollmentFile || n.view().State != "blocked" {
			t.Fatal("partial enrollment appeared usable")
		}
		if err := n.publish(context.Background(), expires, now, live); err == nil || err.Error() != "smb_setup_conflict" {
			t.Fatal("partial enrollment could be replayed")
		}
	})
	t.Run("running custody stays retired after credential replacement", func(t *testing.T) {
		n := open()
		defer n.Close()
		base := filepath.Dir(credentialPath)
		newKey := filepath.Join(base, "replacement.json")
		write(newKey, contents)
		if err := os.Rename(credentialPath, filepath.Join(base, "original.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(newKey, credentialPath); err != nil {
			t.Fatal(err)
		}
		if n.custody.Current() {
			t.Fatal("identical credential bytes at a replacement inode were adopted")
		}
		if err := os.Rename(filepath.Join(base, "original.json"), credentialPath); err != nil {
			t.Fatal(err)
		}
		if n.custody.Current() {
			t.Fatal("retired setup custody revived")
		}
	})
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
