package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

func TestOwnerEnrolledFolderMediaUsesNativeCASAndReopens(t *testing.T) {
	g, p := fileInitializationGateway(t)
	if _, err := g.IssueManagementSession(p); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(g.path)
	b := fb.FolderBinding{Store: "fs-0123456789abcdef0123456789abcdef", Owner: p.Actor, Epoch: p.IdentityEpoch}
	if err := os.Mkdir(filepath.Join(root, ownedFolderRootName), 0700); err != nil {
		t.Fatal(err)
	}
	storage, err := CreatePrivateFileStorage(filepath.Join(root, ownedFolderRootName, privateFileRootName))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := fb.InitialFolderMedia(b)
	if err != nil {
		t.Fatal(err)
	}
	privateTestCommit(t, storage, fb.ImageIdentity{}, raw)
	if err := storage.Close(); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(root, ownedFolderRegistrationName)
	if s, _, e := g.openEnrolledFolderMedia(context.Background(), p); e == nil {
		s.Close()
		t.Fatal("adopted unregistered medium")
	}
	encoded, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	privateTestWrite(t, manifest, encoded)
	if err := g.WithEnrolledFolderMedia(context.Background(), p, func(*fb.FolderMedia, fb.Access) error {
		nested := g.WithEnrolledFolderMedia(context.Background(), p, func(*fb.FolderMedia, fb.Access) error {
			t.Error("competing request opened a second handle")
			return nil
		})
		if fb.ErrorCode(nested) != "files_busy" {
			t.Errorf("overlapping open returned %v, want busy", nested)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	create := func(parent, name string, s *fb.FolderMedia, a fb.Access) fb.FolderRecord {
		t.Helper()
		cur, err := s.List(a, parent)
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.Create(a, fb.FolderCreateRequest{Parent: parent, Name: name, ParentRevision: cur.Current.Revision, Version: cur.Version, Generation: cur.Generation})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	fs, a, err := g.openEnrolledFolderMedia(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	defer a.Close()
	parent := create("root", "Projects", fs, a)
	child := create(parent.ID, "Invoices", fs, a)
	if err := fs.Close(); err != nil {
		t.Fatal(err)
	}
	p2, err := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "another owner session")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.IssueManagementSession(p2, p); err != nil {
		t.Fatal(err)
	}
	reopened, a2, err := g.openEnrolledFolderMedia(context.Background(), p2)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	defer a2.Close()
	view, err := reopened.List(a2, parent.ID)
	if err != nil || len(view.Children) != 1 || view.Children[0] != child {
		t.Fatalf("readback=%+v %v", view, err)
	}
	if _, err := reopened.List(a, "root"); err == nil {
		t.Fatal("old session retained access")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(root, ownedFolderRootName, privateFileRootName, "index.json")
	final := privateTestBytes(t, indexPath)
	wrong := b
	replacement := "0"
	if wrong.Owner[0] == '0' {
		replacement = "1"
	}
	wrong.Owner = replacement + wrong.Owner[1:]
	wrongJSON, err := json.Marshal(wrong)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{wrongJSON, append(bytes.Clone(encoded), '\n')} {
		if bytes.Equal(bad, encoded) {
			t.Fatal("nonnegative test fixture")
		}
		privateTestWrite(t, manifest, bad)
		if wrongly, _, err := g.openEnrolledFolderMedia(context.Background(), p); err == nil {
			wrongly.Close()
			t.Fatal("opened mismatched/noncanonical registration")
		}
		if !bytes.Equal(privateTestBytes(t, indexPath), final) {
			t.Fatal("refusal wrote folder index")
		}
	}
	if _, err := os.Stat(filepath.Join(root, privateFileRootName)); !os.IsNotExist(err) {
		t.Fatal("modified ordinary flat store")
	}
}
