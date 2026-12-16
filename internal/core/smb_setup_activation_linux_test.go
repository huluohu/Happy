//go:build linux

package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	snapshot, err := lease.Snapshot(t.Context())
	defer clearSMBDirectoryEntries(snapshot.Members)
	defer clear(snapshot.Accounts)
	if err != nil || !snapshot.Dedicated || len(snapshot.Members) != 1 || snapshot.Members[0].Path != "/fixture-activation.txt" ||
		string(snapshot.Members[0].Data) != "owned saved SMB snapshot" || len(snapshot.Accounts) != 1 ||
		snapshot.Accounts[0].Username != "fixture-owner" || snapshot.Accounts[0].Password == "" || snapshot.Port != 14445 {
		t.Fatal("new V3 owner selection did not require dedicated transport for the exact approved snapshot", err)
	}
	if again, err := lease.Snapshot(context.Background()); err == nil || again.Members != nil || again.Accounts != nil || again.Port != 0 || again.Dedicated {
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

func TestNativeSMBSavedActivationBindsAllDedicatedReaderBytes(t *testing.T) {
	media := os.Getenv("HAPPY_TEST_SMB_SETUP_MOUNT")
	if media == "" {
		t.Skip("requires an owned isolated writable non-ephemeral mount")
	}
	_, mediaPin, _ := provisionSMBSetupMarker(t, media)
	app, profile, _, primary, _ := smbSetupFixture(t, media)
	reader := filepath.Join(filepath.Dir(primary), "reader.json")
	original := []byte(`{"username":"fixture-reader","password":"synthetic-reader-32-character-credential"}`)
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(reader, original)
	name := filepath.Join(media, "dedicated-roster.txt")
	write(name, []byte("owned roster snapshot"))
	t.Cleanup(func() {
		if err := os.Remove(name); err != nil {
			t.Error(err)
		}
	})
	// No dedicatedAccountTransports flag in the profile: V3 implies it.
	content := []byte(fmt.Sprintf(`{"version":1,"directory":%q,"credentialFile":%q,"readerCredentialFiles":[%q],"port":14445}`, media, primary, reader))
	write(profile, content)
	pin := fmt.Sprintf("%x", sha256.Sum256(content))
	open := func() (*NativeSMBSavedActivation, error) {
		return openNativeSMBSavedActivation(profile, pin, mediaPin, app, "443")
	}
	if a, e := open(); e == nil || a != nil {
		t.Fatal("provisioning alone created a saved activation")
	}
	write(reader, []byte(`{"username":"fixture-owner","password":"synthetic-duplicate-32-character-credential"}`))
	if m, e := openNativeSMBSetupRegistry(nil, profile, pin, mediaPin, app, "443"); e == nil || m != nil {
		t.Fatal("distinct held files using the same account were admitted")
	}
	write(reader, original)
	m, err := openNativeSMBSetupRegistry(nil, profile, pin, mediaPin, app, "443")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now
	if err := m.publish(t.Context(), now().Add(time.Minute), now, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	m.Close()
	lease, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	s, err := lease.Snapshot(t.Context())
	defer clear(s.Accounts)
	defer clearSMBDirectoryEntries(s.Members)
	if err != nil || !s.Dedicated || len(s.Accounts) != 2 || s.Accounts[0].Username != "fixture-owner" ||
		s.Accounts[1].Username != "fixture-reader" || s.Accounts[1].Password == "" || len(s.Members) != 1 || string(s.Members[0].Data) != "owned roster snapshot" {
		t.Fatal("V3 did not admit the original encrypted-dedicated two-account roster", err)
	}
	// Behave like an ordinary operator rotating B's input in place; the
	// old authorization cannot silently bless either a hot or cold read.
	before, err := os.Stat(reader)
	if err != nil {
		t.Fatal(err)
	}
	write(reader, append(append([]byte(nil), original...), '\n'))
	after, err := os.Stat(reader)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("reader fixture inode changed")
	}
	if lease.Current() {
		t.Fatal("changed B bytes left the earlier running lease authorized")
	}
	if a, e := open(); e == nil || a != nil {
		t.Fatal("unchanged A let a cold activation trust changed B bytes")
	}
	write(reader, original)
	if lease.Current() {
		t.Fatal("restored B bytes revived an already retired running lease")
	}
}

func TestNativeSMBSavedActivationPreservesOriginalV2SingleAccount(t *testing.T) {
	media := os.Getenv("HAPPY_TEST_SMB_SETUP_MOUNT")
	if media == "" {
		t.Skip("requires an owned isolated writable non-ephemeral mount")
	}
	_, mediaPin, marker := provisionSMBSetupMarker(t, media)
	app, profile, pin, _, credential := smbSetupFixture(t, media)
	path := filepath.Join(media, "old-shared.txt")
	if err := os.WriteFile(path, []byte("owned old snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
	})
	key := newSMBSetupAuthorityKey()
	defer clear(key)
	profileBytes, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	profileSHA, markerSHA := sha256.Sum256(profileBytes), sha256.Sum256(marker)
	// Reproduce the documented old format independently from selectionSeal.
	h := hmac.New(sha256.New, key)
	h.Write([]byte("happy-native-smb-setup-selection-v2\x00"))
	h.Write(profileSHA[:])
	h.Write(markerSHA[:])
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(credential)))
	h.Write(size[:])
	h.Write(credential)
	sealed, err := json.Marshal(nativeSMBSetupSelection{2, hex.EncodeToString(h.Sum(nil))})
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		smbSetupEnrollmentFile: []byte(smbSetupEnrollment), smbSetupAuthorityFile: key, nativeSMBSetupFile: sealed,
	} {
		if err := os.WriteFile(filepath.Join(app, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	lease, err := openNativeSMBSavedActivation(profile, pin, mediaPin, app, "443")
	if err != nil {
		t.Fatal("existing V2 no longer activates", err)
	}
	defer lease.Close()
	s, err := lease.Snapshot(t.Context())
	defer clearSMBDirectoryEntries(s.Members)
	defer clear(s.Accounts)
	if err != nil || s.Dedicated || len(s.Accounts) != 1 || s.Accounts[0].Username != "fixture-owner" || len(s.Members) != 1 {
		t.Fatal("existing V2 was changed or silently upgraded", err)
	}
}
