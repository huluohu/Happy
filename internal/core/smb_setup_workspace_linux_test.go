//go:build linux

package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/identity"
)

func TestNativeSMBExplicitWritableOwnerSaveOnOwnedMounts(t *testing.T) {
	media, workspace := os.Getenv("HAPPY_TEST_SMB_SETUP_MOUNT"), os.Getenv("HAPPY_TEST_SMB_WORKSPACE_MOUNT")
	if media == "" || workspace == "" {
		t.Skip("requires two independent owned writable non-ephemeral mounts")
	}
	_, mediaPin, _ := provisionSMBSetupMarker(t, media)
	marker, err := os.OpenFile(filepath.Join(workspace, smbSetupWorkspaceMarker), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(marker.Name()) })
	rawMarker := make([]byte, smbSetupAuthoritySize)
	rand.Read(rawMarker)
	if _, err := marker.Write(rawMarker); err != nil {
		marker.Close()
		t.Fatal(err)
	}
	if err := marker.Close(); err != nil {
		t.Fatal(err)
	}
	clear(rawMarker)
	snapshot, err := os.OpenFile(filepath.Join(media, "owned-workspace-approval.txt"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(snapshot.Name()) })
	if _, err := snapshot.Write([]byte("only selected synthetic source data")); err != nil {
		snapshot.Close()
		t.Fatal(err)
	}
	if err := snapshot.Close(); err != nil {
		t.Fatal(err)
	}
	app, profile, _, primary, _ := smbSetupFixture(t, media)
	write := func(name string, raw []byte) string {
		t.Helper()
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	const ownerPassword = "owned synthetic management password with separation"
	credential := func(name string) string {
		raw, err := json.Marshal(map[string]string{"username": name, "password": "owned-synthetic-workspace-account-" + name})
		if err != nil {
			t.Fatal(err)
		}
		return write(filepath.Join(filepath.Dir(primary), name+".json"), raw)
	}
	a := credential("fixture-a")
	b := credential("fixture-b")
	c := credential("fixture-c")
	profileValue := NativeSMBProfile{Version: 1, Directory: media, CredentialFile: primary, Port: 14445, PersistentWorkspace: &NativeSMBPersistentWorkspace{
		Name: "owned-workspace", Directory: workspace, Backend: "directory", WriterCredentialFile: a,
		AdditionalWriterCredentialFiles: []string{b}, ReaderCredentialFiles: []string{c},
	}}
	raw, err := json.Marshal(profileValue)
	if err != nil {
		t.Fatal(err)
	}
	write(profile, raw)
	pin := fmt.Sprintf("%x", sha256.Sum256(raw))
	const user = "synthetic-owner"
	verifier, err := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash(ownerPassword)
	if err != nil {
		t.Fatal(err)
	}
	newBook := func() identity.Book {
		t.Helper()
		v, err := identity.NewBook(identity.Account{Username: user, DisplayName: "Owned fixture", Role: "owner"}, verifier)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	book := newBook()
	book, err = book.Apply(book.Accounts()[0].ID, book.Version(), identity.Change{Operation: "create",
		Account: identity.Account{Username: "other-owner", DisplayName: "Other test owner", Role: "owner"}, Verifier: verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{state: diskState{Identity: &book}, now: time.Now}
	login := func(username, session string) Principal {
		t.Helper()
		p, err := g.AuthenticateIdentity(username, ownerPassword, session)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = g.IssueManagementSession(p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old, fresh := login(user, "owned-setup-old"), login(user, "owned-setup-new")
	other := login("other-owner", "other-owner-session")
	m, err := openNativeSMBSetupRegistry(g, profile, pin, mediaPin, app, "14444")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r, err := m.SMBSetupReview(old, 0)
	if err != nil || r.Workspace == nil || r.Workspace.Name != "owned-workspace" ||
		len(r.Workspace.Writers) != 2 || r.Workspace.Writers[0] != "fixture-a" || r.Workspace.Writers[1] != "fixture-b" {
		t.Fatal("exact workspace scope was not reviewed", err)
	}
	open := func() (*NativeSMBSavedActivation, error) {
		return openNativeSMBSavedActivation(profile, pin, mediaPin, app, "14444")
	}
	if lease, err := open(); err == nil || lease != nil {
		t.Fatal("review granted a startup")
	}
	if _, err := m.SMBSetupConfirm(t.Context(), old, 0, r.ReviewID); err == nil {
		t.Fatal("ordinary read-only confirmation granted writes")
	}
	if _, err := m.SMBSetupConfirmWorkspace(t.Context(), fresh, 0, r.ReviewID, r.Workspace.DirectoryID); err == nil {
		t.Fatal("different owner session confirmed the review")
	}
	if v, err := m.SMBSetupConfirmWorkspace(t.Context(), old, 0, r.ReviewID, r.Workspace.DirectoryID); err != nil || v.State != "saved" {
		t.Fatal("explicit same-session write confirmation did not persist", err)
	}
	if v, err := m.SMBSetupView(fresh); err != nil || v.State != "saved" || v.Workspace == nil || v.Workspace.DirectoryID != r.Workspace.DirectoryID {
		t.Fatal("owner could not read back the selected workspace", err)
	}
	if v, err := m.SMBSetupView(other); err != nil || v.State != "blocked" || v.Workspace != nil {
		t.Fatal("a different owner could read an earlier writable grant")
	}
	clonedApp := filepath.Join(t.TempDir(), "other-app")
	if err := os.Mkdir(clonedApp, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{nativeSMBSetupFile, smbSetupAuthorityFile, smbSetupEnrollmentFile} {
		raw, err := os.ReadFile(filepath.Join(app, name))
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(clonedApp, name), raw)
		clear(raw)
	}
	if copied, err := openNativeSMBSavedActivation(profile, pin, mediaPin, clonedApp, "14444"); err == nil || copied != nil {
		if copied != nil {
			copied.Close()
		}
		t.Fatal("cloned app root inherited the original write approval")
	}
	withoutOwner, err := open()
	if err != nil {
		t.Fatal(err)
	}
	if s, err := withoutOwner.Snapshot(t.Context()); s.Workspace != nil || err == nil {
		t.Fatal("startup acquired a writable descriptor without owner validation")
	}
	withoutOwner.Close()
	lease, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if !lease.BindSMBSavedGateway(g) {
		t.Fatal("same saved owner could not reopen the grant")
	}
	s, err := lease.Snapshot(t.Context())
	if err != nil || !s.Dedicated || s.Workspace == nil {
		t.Fatal("restart lost saved writable capability", err)
	}
	defer s.Workspace.Root.Close()
	defer clear(s.Accounts)
	defer clear(s.Workspace.Writers)
	defer clear(s.Workspace.Readers)
	if len(s.Workspace.Writers) != 2 || len(s.Workspace.Readers) != 1 || s.Workspace.Readers[0].Username != "fixture-c" {
		t.Fatal("writer/reader ACL changed at handoff")
	}
	g.mu.Lock()
	changed := newBook()
	g.state.Identity = &changed
	g.mu.Unlock()
	if lease.Current() {
		t.Fatal("old identity epoch retained the workspace")
	}
	if next, err := open(); err == nil {
		defer next.Close()
		if next.BindSMBSavedGateway(g) {
			t.Fatal("new identity epoch inherited earlier write approval")
		}
	}

	// The same installation is now in setup-only mode. Restoring this
	// synthetic gateway fixture does not revive the previously closed lease.
	s.Workspace.Root.Close()
	lease.Close()
	g.mu.Lock()
	g.state.Identity = &book
	g.mu.Unlock()
	originalOwner := login(user, "owned-setup-revoke")
	anotherSession := login(user, "owned-setup-another-revoke")
	if _, err := m.SMBSetupReview(other, 1); err == nil {
		t.Fatal("another owner received the saved workspace's revoke review")
	}
	rv, err := m.SMBSetupReview(originalOwner, 1)
	if err != nil || rv.Revision != 1 || rv.Workspace == nil || rv.Workspace.DirectoryID != r.Workspace.DirectoryID {
		t.Fatal("withdrawal did not review the exact saved scope", err)
	}
	if _, err := m.SMBSetupConfirmWorkspace(t.Context(), originalOwner, 0, rv.ReviewID, rv.Workspace.DirectoryID); err == nil {
		t.Fatal("a revoke review could be used as first-save approval")
	}
	if _, err := m.SMBSetupRevokeWorkspace(t.Context(), anotherSession, 1, rv.ReviewID, rv.Workspace.DirectoryID); err == nil {
		t.Fatal("another same-owner session accepted an outstanding revoke plan")
	}
	activePath := filepath.Join(app, nativeSMBSetupFile)
	active, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	v, err := m.SMBSetupRevokeWorkspace(t.Context(), originalOwner, 1, rv.ReviewID, rv.Workspace.DirectoryID)
	if err != nil || v.State != "revoked" || v.Revision != 2 {
		t.Fatal("exact stopped workspace was not durably revoked", err)
	}
	if v, err := m.SMBSetupView(anotherSession); err != nil || v.State != "revoked" || v.Revision != 2 {
		t.Fatal("revocation could not be read back by the original owner", err)
	}
	if v, err := m.SMBSetupView(other); err != nil || v.State != "blocked" || v.Workspace != nil {
		t.Fatal("another owner could read the withdrawn scope")
	}
	if _, err := m.SMBSetupRevokeWorkspace(t.Context(), originalOwner, 1, rv.ReviewID, rv.Workspace.DirectoryID); err == nil {
		t.Fatal("revocation was replayed")
	}
	if _, err := os.Lstat(activePath); !os.IsNotExist(err) {
		t.Fatal("verified rollback safety requires the active selection name to be absent", err)
	}
	if record, err := os.ReadFile(filepath.Join(app, smbWorkspaceRevokedFile)); err != nil || sha256.Sum256(record) != sha256.Sum256(active) {
		t.Fatal("withdrawal changed or lost the exact archived V4 bytes", err)
	}
	if s, err := open(); err == nil || s != nil {
		if s != nil {
			s.Close()
		}
		t.Fatal("revocation fell back to the readonly listener or reopened the workspace")
	}
	if got, err := os.ReadFile(profile); err != nil || sha256.Sum256(got) != sha256.Sum256(raw) {
		t.Fatal("host profile or role ACL changed on withdrawal", err)
	}
}
