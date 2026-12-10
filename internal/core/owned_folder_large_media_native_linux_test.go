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
}
