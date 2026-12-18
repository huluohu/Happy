//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

func TestOwnerEnrolledMountedLargeMediaNative(t *testing.T) {
	backing := os.Getenv("HAPPY_OWNED_MEDIA_NATIVE_ROOT")
	if backing == "" {
		t.Skip("requires opt-in owned private Linux bind mount fixture")
	}
	if !filepath.IsAbs(backing) || filepath.Clean(backing) != backing {
		t.Fatal("invalid owned fixture root")
	}
	source, err := os.MkdirTemp(backing, "native-large-media-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(source)
	target := t.TempDir()
	if err := os.Chmod(target, 0700); err != nil {
		t.Fatal(err)
	}
	bind := func() {
		t.Helper()
		if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
			t.Fatal(err)
		}
	}
	bind()
	defer unix.Unmount(target, unix.MNT_DETACH)

	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "state.json")
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned large media native fixture","license":"CC0","entries":["synthetic blocked phrase"]}`))
	if err != nil {
		t.Fatal(err)
	}
	const password = "synthetic native media owner phrase"
	local, err := OpenLocalIdentity(state, policy)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := local.Preview(LocalIdentityDraft{Operation: "initialize", Username: "media-owner", DisplayName: "Fixture owner"}, password)
	if err == nil {
		_, err = local.Execute(pending.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	ownerInput := filepath.Join(root, "owner-input.json")
	privateTestWrite(t, ownerInput, []byte(`{"username":"media-owner","password":"`+password+`"}`))
	local, err = OpenLocalIdentity(state, policy)
	if err != nil {
		t.Fatal(err)
	}
	err = local.enrollOwnedFolders(t.Context(), ownerInput, target, ownedFolderLargeMediaV1, func(plan LocalFolderEnrollmentPlan) bool {
		return plan.MediaProfile == ownedFolderLargeMediaV1 && plan.MediaRoot == target
	})
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ownerInput); err != nil {
		t.Fatal(err)
	}
	g, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	p, err := g.AuthenticateIdentity("media-owner", password, "owned-folder-native-media")
	if err == nil {
		_, err = g.IssueManagementSession(p)
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(target, privateFileRootName)

	const size = fb.MaxFileBytes + 4
	payload := bytes.Repeat([]byte{1, 0, 2, 0}, int(size/4))
	copy(payload, "RIFF")
	binary.LittleEndian.PutUint32(payload[4:], uint32(size-8))
	copy(payload[8:], []byte("WAVEfmt "))
	binary.LittleEndian.PutUint32(payload[16:], 16)
	binary.LittleEndian.PutUint16(payload[20:], 1)
	binary.LittleEndian.PutUint16(payload[22:], 2)
	binary.LittleEndian.PutUint32(payload[24:], 48000)
	binary.LittleEndian.PutUint32(payload[28:], 192000)
	binary.LittleEndian.PutUint16(payload[32:], 4)
	binary.LittleEndian.PutUint16(payload[34:], 16)
	copy(payload[36:], "data")
	binary.LittleEndian.PutUint32(payload[40:], uint32(size-44))
	want := sha256.Sum256(payload)
	digest := hex.EncodeToString(want[:])
	var folder fb.FolderRecord
	var item fb.Item
	var reviewed MountedFolderMediaReviewScope
	makeReq := func(s *fb.FolderMedia, a fb.Access, name string) fb.FolderUploadRequest {
		t.Helper()
		list, err := s.List(a, folder.ID)
		if err != nil {
			t.Fatal(err)
		}
		return fb.FolderUploadRequest{Parent: folder.ID, ParentRevision: list.Current.Revision, Version: list.Version, Generation: list.Generation, Name: name}
	}
	err = g.WithEnrolledFolderMedia(context.Background(), p, func(s *fb.FolderMedia, a fb.Access) error {
		list, err := s.List(a, "root")
		if err != nil {
			return err
		}
		folder, err = s.Create(a, fb.FolderCreateRequest{Parent: "root", ParentRevision: list.Current.Revision, Version: list.Version, Generation: list.Generation, Name: "Approved media"})
		if err != nil {
			return err
		}
		reviewed, err = g.MountedFolderMediaScope(a)
		if err != nil || reviewed.MountID == 0 || reviewed.Inode == 0 || reviewed.Store == "" || reviewed.Session == "" || reviewed.Epoch != p.IdentityEpoch || reviewed.IdentityVersion == 0 {
			t.Fatalf("missing exact mounted review scope: %+v %v", reviewed, err)
		}
		item, err = s.UploadMountedMediaStream(a, makeReq(s, a, "owned.wav"), io.NopCloser(bytes.NewReader(payload)), size, digest)
		return err
	})
	if err != nil || item.Bytes != size || item.SHA256 != digest {
		t.Fatalf("native staged media did not publish exact reviewed content: %+v %v", item, err)
	}

	files, err := os.ReadDir(filepath.Join(source, privateFileRootName))
	if err != nil || len(files) != 2 {
		t.Fatalf("expected exact files mount index and blob: %v %v", files, err)
	}
	if _, err = os.Stat(filepath.Join(root, ownedFolderRootName)); !os.IsNotExist(err) {
		t.Fatal("media unexpectedly used the application data directory")
	}
	if legacy, err := openPrivateFileStorage(path); err == nil {
		legacy.Close()
		t.Fatal("ordinary native store accepted larger mounted payload")
	}

	err = g.WithEnrolledFolderMedia(context.Background(), p, func(s *fb.FolderMedia, a fb.Access) error {
		current, err := g.MountedFolderMediaScope(a)
		if err != nil || current != reviewed {
			t.Fatalf("same opened mount/session changed: %+v %v", current, err)
		}
		r, err := s.PrepareReadFile(a, folder.ID, fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: digest})
		if err != nil {
			return err
		}
		actual := sha256.New()
		n, err := r.WriteTo(actual)
		if closeErr := r.Close(); err == nil {
			err = closeErr
		}
		if err != nil || n != size || !bytes.Equal(actual.Sum(nil), want[:]) {
			t.Fatalf("reopened native blob differs: %d %v", n, err)
		}
		_, err = s.UploadMountedMediaStream(a, makeReq(s, a, "short.wav"), io.NopCloser(strings.NewReader("partial transport")), size, digest)
		if err == nil {
			t.Fatal("short request unexpectedly published")
		}
		view, err := s.List(a, folder.ID)
		if err != nil || len(view.Items) != 1 || view.Items[0].ID != item.ID {
			t.Fatalf("short request changed the folder: %+v %v", view, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadDir(filepath.Join(source, privateFileRootName))
	if err != nil || len(after) != 2 {
		t.Fatalf("partial write not cleaned on files disk: %v %v", after, err)
	}

	s, a, err := g.openEnrolledFolderMedia(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer a.Close()
	req := makeReq(s, a, "rebound.wav")
	if err := unix.Unmount(target, unix.MNT_DETACH); err != nil {
		t.Fatal(err)
	}
	bind()
	_, err = s.UploadMountedMediaStream(a, req, io.NopCloser(bytes.NewReader(payload)), size, digest)
	if err == nil {
		t.Fatal("stale native writer accepted a same-inode mount rebound")
	}
	if _, err := g.MountedFolderMediaScope(a); err == nil {
		t.Fatal("stale descriptor still minted mounted review scope")
	}
	fresh, current, err := g.openEnrolledFolderMedia(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	defer current.Close()
	afterRebind, err := g.MountedFolderMediaScope(current)
	if err != nil || afterRebind.Inode != reviewed.Inode || afterRebind.MountID == reviewed.MountID || afterRebind.Store != reviewed.Store {
		t.Fatalf("same-inode new mount was not distinguished: %+v %v", afterRebind, err)
	}
	final, err := os.ReadDir(filepath.Join(source, privateFileRootName))
	if err != nil || len(final) != 2 {
		t.Fatalf("stale writer changed native inventory: %v %v", final, err)
	}

	// The archive-style verifier uses only owner-issued registration/catalog
	// digests and the stopped native fixture, never a mutable FolderMedia.
	current.Close()
	a.Close()
	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	registration, err := os.ReadFile(filepath.Join(root, ownedFolderRegistrationName))
	if err != nil {
		t.Fatal(err)
	}
	rawIndex, err := os.ReadFile(filepath.Join(path, privateFileIndex))
	if err != nil {
		t.Fatal(err)
	}
	reg := sha256.Sum256(registration)
	index := sha256.Sum256(rawIndex)
	regSHA := hex.EncodeToString(reg[:])
	check := func() string { return InspectNativeColdMountedMedia(t.Context(), root, regSHA, index) }
	if check() != "" {
		t.Fatal("offline media verification acquired the running owner's lock")
	}
	g.Close()
	stamp := check()
	if stamp == "" || check() != stamp {
		t.Fatal("stopped exact V9 catalog and file bytes did not reopen read-only")
	}
	wrong := index
	wrong[0] ^= 1
	if InspectNativeColdMountedMedia(t.Context(), root, regSHA, wrong) != "" {
		t.Fatal("unapproved catalog hash admitted")
	}
	t.Run("fresh_restore_kernel_lock_and_same_source_reopen", func(t *testing.T) {
		freshColdRestoreFixture(t, root, source, target, backing, reg, index)
	})

	var blobPath string
	for _, entry := range final {
		if entry.Name() != privateFileIndex {
			blobPath = filepath.Join(path, entry.Name())
		}
	}
	if blobPath == "" {
		t.Fatal("known native blob not found")
	}
	changed, err := os.OpenFile(blobPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = changed.WriteAt([]byte{0}, 0)
	ce := changed.Close()
	if err != nil || ce != nil {
		t.Fatalf("mutation fixture: %v %v", err, ce)
	}
	if InspectNativeUpgradeEnrolledMedia(root, regSHA) == "" {
		t.Fatal("same-size mutation fixture did not reach old size-only outcome")
	}
	if check() != "" {
		t.Fatal("same-size wrong backup bytes falsely verified")
	}
}

func freshColdRestoreFixture(t *testing.T, originalApp, originalMediaBacking, media, backing string, registration, index [32]byte) {
	t.Helper()
	directoryKey := func(path string) (string, coldRestoreRootKey) {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var st unix.Stat_t
		key := firstPolicyDataID(f)
		if key == "" || unix.Fstat(int(f.Fd()), &st) != nil {
			t.Fatal("exact owned fixture root identity unavailable")
		}
		return key, coldRestoreRootKey{uint64(st.Dev), st.Ino}
	}
	_, originalAppKey := directoryKey(originalApp)
	_, originalFilesKey := directoryKey(media)
	originalLock, err := os.Stat(filepath.Join(originalApp, restoredStateLockName))
	if err != nil {
		t.Fatal(err)
	}
	newApp := localPrivateDir(t)
	var stateDigest [32]byte
	for _, name := range []string{"state.json", "state.json.identity-required", ownedFolderRegistrationName} {
		body, err := os.ReadFile(filepath.Join(originalApp, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(newApp, name), body, 0600); err != nil {
			t.Fatal(err)
		}
		if name == "state.json" {
			stateDigest = sha256.Sum256(body)
		}
	}
	newBacking, err := os.MkdirTemp(backing, "owned-cold-restored-media-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(newBacking)
	originalFiles := filepath.Join(originalMediaBacking, privateFileRootName)
	newFiles := filepath.Join(newBacking, privateFileRootName)
	if err := os.Mkdir(newFiles, 0700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(originalFiles)
	if err != nil {
		t.Fatal(err)
	}
	originalDigests := make(map[string][32]byte)
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(originalFiles, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		originalDigests[entry.Name()] = sha256.Sum256(body)
		if err := os.WriteFile(filepath.Join(newFiles, entry.Name()), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// The enrollment has an absolute media path. Docker's old/new mount
	// namespaces both expose that same path; here a private, owned test mount
	// is switched to an independent backing directory at that exact path.
	if err := unix.Unmount(media, 0); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Unmount(media, 0); err != nil && err != unix.EINVAL {
			t.Errorf("unmount new fixture: %v", err)
		}
		if err := unix.Mount(originalMediaBacking, media, "", unix.MS_BIND, ""); err != nil {
			t.Errorf("restore original owned fixture mount: %v", err)
		}
	}()
	if err := unix.Mount(newBacking, media, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	appID, newAppKey := directoryKey(newApp)
	mediaID, newMediaKey := directoryKey(media)
	if newAppKey == originalAppKey || newMediaKey == originalFilesKey {
		t.Fatal("new roots accidentally share original backing")
	}
	approved := coldRestoreLockApproval{
		sourceIntent: [32]byte{1}, created: [32]byte{2}, imported: [32]byte{3}, container: [32]byte{4},
		archive: [32]byte{5}, state: stateDigest, registration: registration, index: index,
		appID: appID, mediaID: mediaID, original: [2]coldRestoreRootKey{originalAppKey, originalFilesKey},
	}
	journals := localPrivateDir(t)
	recordPath := filepath.Join(journals, "owned-provisional-observation")
	records := 0
	record := func(plan coldRestoreLockApproval, digest [32]byte) (func() bool, error) {
		records++
		if plan != approved || digest == ([32]byte{}) {
			t.Fatal("observation detached from exact approved pair")
		}
		f, err := os.OpenFile(recordPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		_, we := f.Write(digest[:])
		se := f.Sync()
		ce := f.Close()
		if we != nil {
			return nil, we
		}
		if se != nil {
			return nil, se
		}
		if ce != nil {
			return nil, ce
		}
		d, err := os.Open(journals)
		if err != nil {
			return nil, err
		}
		se = d.Sync()
		ce = d.Close()
		if se != nil {
			return nil, se
		}
		if ce != nil {
			return nil, ce
		}
		return func() bool {
			raw, err := os.ReadFile(recordPath)
			return err == nil && bytes.Equal(raw, digest[:])
		}, nil
	}
	check := func(candidate coldRestoreLockApproval, admitted coldRestoreLockApproval) ([32]byte, error) {
		return publishColdRestoreStateLock(t.Context(), newApp, media, candidate,
			func(current coldRestoreLockApproval) bool { return current == admitted }, record)
	}
	wrongState, wrongReg, wrongIndex, wrongChild, wrongRoots := approved, approved, approved, approved, approved
	wrongState.state[0] ^= 1
	wrongReg.registration[0] ^= 1
	wrongIndex.index[0] ^= 1
	wrongChild.container[0] ^= 1
	wrongRoots.original[0] = newAppKey
	for _, f := range []struct{ candidate, admitted coldRestoreLockApproval }{
		{wrongState, wrongState}, {wrongReg, wrongReg}, {wrongIndex, wrongIndex}, {wrongChild, approved}, {wrongRoots, wrongRoots},
	} {
		if digest, err := check(f.candidate, f.admitted); err == nil || digest != ([32]byte{}) {
			t.Fatalf("inexact restore acquired a lock observation: %x %v", digest, err)
		}
		if _, err := os.Lstat(filepath.Join(newApp, restoredStateLockName)); !os.IsNotExist(err) {
			t.Fatal("inexact recovery created a visible lock")
		}
	}
	if records != 0 {
		t.Fatal("inexact recovery reached write-once observation")
	}
	digest, err := check(approved, approved)
	if err != nil || digest == ([32]byte{}) || records != 1 {
		t.Fatalf("native mounted restore proof did not publish exact lock: %x %v", digest, err)
	}
	got, err := os.ReadFile(recordPath)
	if err != nil || !bytes.Equal(got, digest[:]) {
		t.Fatal("exact read-only final observation did not match durable record")
	}
	if second, err := check(approved, approved); err == nil || second != ([32]byte{}) || records != 1 {
		t.Fatal("existing lock/observation was adopted on repeat")
	}
	if after, err := os.Stat(filepath.Join(originalApp, restoredStateLockName)); err != nil || !os.SameFile(originalLock, after) {
		t.Fatal("original application lock changed")
	}
	for name, original := range originalDigests {
		body, err := os.ReadFile(filepath.Join(originalFiles, name))
		if err != nil || sha256.Sum256(body) != original {
			t.Fatal("original media changed")
		}
	}
}
