//go:build linux

package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

// liveSetupTest is a set-up instance whose state directory meets the
// custody rules the offline enrollment holds, in a 0700 directory of its own.
func liveSetupTest(t *testing.T) (*Gateway, identity.Account, string, string) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(filepath.Join(root, "state.json"), OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	owner, e := g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	epoch := g.state.Identity.Epoch()
	g.mu.Unlock()
	return g, owner, root, epoch
}

func setupAdmission(g *Gateway, owner identity.Account, epoch string) func() error {
	return func() error {
		if g.state.Identity == nil || g.state.Identity.Epoch() != epoch {
			return fail("folders_enrollment_cancelled")
		}
		if a, e := g.state.Identity.Resolve(owner.ID, owner.AuthVersion); e != nil || a.Role != "owner" {
			return fail("folders_enrollment_cancelled")
		}
		return nil
	}
}

// Without a physical mount the library is created beside the state; what is
// under test is the running gateway publishing through the offline custody
// code and serving the library without a restart.
func TestSetupFolderCustodyPublishesAndServesTheFirstLibrary(t *testing.T) {
	g, owner, root, epoch := liveSetupTest(t)
	c, e := g.liveFolderCustody()
	if e != nil {
		t.Fatal("the running gateway did not present its custody", e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	admit := setupAdmission(g, owner, epoch)
	confirmed := 0
	e = c.enrollFoldersAs(ctx, owner.ID, epoch, admit, "", "", func(LocalFolderEnrollmentPlan) bool { confirmed++; return true }, nil)
	c.release()
	if e != nil || confirmed != 1 {
		t.Fatal("the first library was not published", e)
	}
	manifest, e := os.ReadFile(filepath.Join(root, ownedFolderRegistrationName))
	if e != nil {
		t.Fatal(e)
	}
	b, ok := decodeOwnedFolderRegistration(manifest)
	if !ok || b.Owner != owner.ID || b.Epoch != epoch || b.MediaRoot != "" || len(b.Store) != 3+32 {
		t.Fatalf("wrong registration: %+v %v", b, ok)
	}
	if _, e := os.Stat(filepath.Join(root, ownedFolderRootName, privateFileRootName)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("alice", setupPassword, "library-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	e = g.WithEnrolledFolderMedia(ctx, p, func(volume *fb.FolderMedia, access fb.Access) error {
		view, e := volume.List(access, "root")
		if e != nil || len(view.Children) != 0 {
			t.Fatal("the new owner cannot open their library", e)
		}
		return nil
	})
	if e != nil {
		t.Fatal("the running gateway did not serve the new library", e)
	}
	// The library exists now; a second publication is refused and changes nothing.
	c, e = g.liveFolderCustody()
	if e != nil {
		t.Fatal(e)
	}
	e = c.enrollFoldersAs(ctx, owner.ID, epoch, admit, "", "", func(LocalFolderEnrollmentPlan) bool { return true }, nil)
	c.release()
	code(t, e, "folders_enrollment_existing_or_incomplete")
	if after, e := os.ReadFile(filepath.Join(root, ownedFolderRegistrationName)); e != nil || string(after) != string(manifest) {
		t.Fatal("a refused second enrollment changed the registration")
	}
}

func TestSetupFolderCustodyRefusesAChangedAdmission(t *testing.T) {
	g, owner, root, epoch := liveSetupTest(t)
	c, e := g.liveFolderCustody()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	stale := owner
	stale.AuthVersion++
	e = c.enrollFoldersAs(ctx, owner.ID, epoch, setupAdmission(g, stale, epoch), "", "", func(LocalFolderEnrollmentPlan) bool { return true }, nil)
	c.release()
	code(t, e, "folders_enrollment_cancelled")
	for _, name := range []string{ownedFolderRegistrationName, ownedFolderRootName} {
		if _, e := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(e) {
			t.Fatal("a refused admission published", name)
		}
	}
}

func TestSetupFolderCustodyNeedsTheHeldStateDirectory(t *testing.T) {
	g, _, root, _ := liveSetupTest(t)
	// A directory others can enter is not the private custody the publication requires.
	if e := os.Chmod(root, 0755); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0700) })
	if _, e := g.liveFolderCustody(); e == nil || e.Error() != "local_custody_unavailable" {
		t.Fatal("a public state directory presented custody", e)
	}
}
