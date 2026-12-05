//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const folderNativeID = "fs-00000000000000000000000000000001"

func folderNativeAccess(session string) *ft.Access {
	return ft.NewAccess(ft.Claims{OwnerID: strings.Repeat("a", 64), Epoch: strings.Repeat("b", 64), SessionBinding: session, IdentityVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}, nil)
}

func folderNativePublish(t *testing.T, s *fb.Store, a fb.Access, name, key string, data []byte) fb.Receipt {
	t.Helper()
	st, e := s.Reserve(a, name, int64(len(data)))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(data)); e != nil {
		t.Fatal(e)
	}
	snap, e := s.List(a)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: snap.Version, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	r, e := s.Execute(a, p.ID, key)
	if e != nil || r.Status != "committed" {
		t.Fatalf("ordinary native publish %v", e)
	}
	return r
}

func TestM25NativeOwnedFolderReopen(t *testing.T) {
	ctx := context.Background()
	sentinel := errors.New("owned native terminal stop")
	for _, scenario := range []struct {
		name, point string
		current     bool
	}{
		{"durable success", "", true},
		{"before final replacement", "before_rename", false},
		{"after final replacement before sync", "after_rename", true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			native, path := privateTestCreate(t)
			raw, e := fb.FolderTestInitial(folderNativeID)
			if e != nil {
				t.Fatal(e)
			}
			privateTestCommit(t, native, fb.ImageIdentity{}, raw)
			s, e := fb.OpenFolderTestStore(native, folderNativeID)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			owner := folderNativeAccess("initial")
			create := func(parent, name string) string {
				id, e := s.CreateOwnedFolderTest(owner, parent, name)
				if e != nil {
					t.Fatal(e)
				}
				return id
			}
			left, right := create("root", "来源"), create("root", "目的地")
			moved := create(left, "Straße")
			nested := create(moved, "内层")
			payload := []byte("real private temp disk nested payload")
			other := []byte("real ordinary root file")
			child := folderNativePublish(t, s, owner, "child.bin", "k-00000000000000000000000000000001", payload)
			if e = s.PlaceOwnedFileTest(owner, child.FileID, nested); e != nil {
				t.Fatal(e)
			}
			root := folderNativePublish(t, s, owner, "ordinary.bin", "k-00000000000000000000000000000002", other)
			before := privateTestBytes(t, filepath.Join(path, "index.json"))
			plan, e := s.PreviewOwnedFolderMoveTest(owner, moved, right)
			if e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(before, privateTestBytes(t, filepath.Join(path, "index.json"))) {
				t.Fatal("preview mutated on-disk index")
			}
			var called int
			if scenario.point != "" {
				native.fault = func(at string) error {
					if at == scenario.point {
						called++
						if called == 2 {
							return sentinel
						}
					}
					return nil
				}
			}
			receipt, e := s.ExecuteOwnedFolderMoveTest(owner, plan)
			if scenario.point == "" {
				if e != nil || receipt.Status != "committed" {
					t.Fatalf("complete native move: %v", e)
				}
			} else if called != 2 || fb.ErrorCode(e) != "files_storage_uncertain" {
				t.Fatalf("native interruption not observed: hits=%d status=%v", called, e)
			}
			if e = s.Close(); e != nil {
				t.Fatal(e)
			}
			persisted := privateTestBytes(t, filepath.Join(path, "index.json"))
			if bytes.Equal(before, persisted) {
				t.Fatal("expected prepared or committed replacement was not visible")
			}
			inspector, e := OpenPrivateFileInspection(path)
			if e != nil {
				t.Fatal(e)
			}
			result, inspectErr := fb.InspectFolderTestStore(ctx, inspector, folderNativeID)
			if e = inspector.Close(); e != nil {
				t.Fatal(e)
			}
			if scenario.current && (inspectErr != nil || result.Unresolved != 0 || result.Fingerprint != sha256.Sum256(persisted)) {
				t.Fatalf("terminal exact inspection: %+v %v", result, inspectErr)
			}
			if !scenario.current && inspectErr == nil {
				t.Fatal("strict inspection overlooked retained temp evidence")
			}
			handle, e := OpenPrivateFileStorage(path)
			if e != nil {
				t.Fatal(e)
			}
			if old, e := fb.Open(handle, folderNativeID); e == nil {
				old.Close()
				t.Fatal("default native opened tagged format without opt-in")
			}
			if e = handle.Close(); e != nil {
				t.Fatal(e)
			}
			handle, e = OpenPrivateFileStorage(path)
			if e != nil {
				t.Fatal(e)
			}
			reopened, e := fb.OpenFolderTestStore(handle, folderNativeID)
			if e != nil {
				handle.Close()
				t.Fatal(e)
			}
			defer reopened.Close()
			fresh := folderNativeAccess("reopen")
			recovered, e := reopened.OwnedFolderReceiptTest(fresh, plan)
			if e != nil || recovered.Plan == "" {
				t.Fatalf("original folder receipt missing after native reopen: %v", e)
			}
			for _, old := range []fb.Receipt{child, root} {
				r, e := reopened.Receipt(fresh, old.PlanID)
				if e != nil || !reflect.DeepEqual(r, old) {
					t.Fatal("legacy receipt lost", e)
				}
			}
			if !scenario.current {
				if blocked, _ := reopened.AuthorityState(); !blocked || recovered.Status != "unknown" {
					t.Fatalf("prepared reopened as current: %+v", recovered)
				}
				if _, e := reopened.OwnedFolderListTest(fresh, right); e == nil {
					t.Fatal("prepared target read published current")
				}
				if _, e := reopened.ExecuteOwnedFolderMoveTest(fresh, plan); e == nil {
					t.Fatal("prepared automatically re-executed")
				}
				entries, e := os.ReadDir(path)
				if e != nil {
					t.Fatal(e)
				}
				temps := 0
				for _, d := range entries {
					if strings.HasSuffix(d.Name(), ".tmp") {
						temps++
					}
				}
				if temps != 1 {
					t.Fatalf("wrong retained native interruption evidence %d", temps)
				}
			} else {
				if blocked, _ := reopened.AuthorityState(); blocked || recovered.Status != "committed" {
					t.Fatalf("terminal not current: %+v", recovered)
				}
				if scenario.point == "" && !reflect.DeepEqual(recovered, receipt) {
					t.Fatal("original terminal ride changed")
				}
				a, e := reopened.OwnedFolderListTest(fresh, left)
				if e != nil || len(a.Folders)+len(a.Files) != 0 {
					t.Fatalf("source missing empty update: %v", e)
				}
				b, e := reopened.OwnedFolderListTest(fresh, right)
				if e != nil || b.Folders[moved] != "Straße" {
					t.Fatalf("destination missing moved directory: %v", e)
				}
				sub, e := reopened.OwnedFolderListTest(fresh, moved)
				if e != nil || sub.Folders[nested] != "内层" {
					t.Fatalf("nested identity changed: %v", e)
				}
				contents, e := reopened.OwnedFolderListTest(fresh, nested)
				if e != nil || contents.Files[child.FileID] != child.After {
					t.Fatalf("owned child identity changed: %v", e)
				}
				roots, e := reopened.OwnedFolderListTest(fresh, "root")
				if e != nil || roots.Files[root.FileID] != root.After {
					t.Fatalf("ordinary root file missing: %v", e)
				}
				for idx, r := range []fb.Receipt{child, root} {
					var data bytes.Buffer
					want := payload
					if idx == 1 {
						want = other
					}
					if e = reopened.Download(ctx, fresh, fb.DownloadRequest{FileID: r.FileID, Revision: r.After.Revision, SHA256: r.After.SHA256}, &data); e != nil || !bytes.Equal(data.Bytes(), want) {
						t.Fatalf("native reopen exact file bytes: %v", e)
					}
				}
			}
			if !bytes.Equal(persisted, privateTestBytes(t, filepath.Join(path, "index.json"))) {
				t.Fatal("inspection/reopen wrote/replayed index")
			}
		})
	}
}

func TestM25NativeOwnedFoldedConflictLeavesBothTrees(t *testing.T) {
	ctx := context.Background()
	native, path := privateTestCreate(t)
	raw, err := fb.FolderTestInitial(folderNativeID)
	if err != nil {
		t.Fatal(err)
	}
	privateTestCommit(t, native, fb.ImageIdentity{}, raw)
	s, err := fb.OpenFolderTestStore(native, folderNativeID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	owner := folderNativeAccess("conflict")
	create := func(parent, name string) string {
		t.Helper()
		id, err := s.CreateOwnedFolderTest(owner, parent, name)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	left, right := create("root", "来源"), create("root", "目的地")
	source, existing := create(left, "Straße"), create(right, "STRASSE")
	sourceInner, existingInner := create(source, "来源子目录"), create(existing, "目的子目录")
	tree := []struct {
		parent, folder, name, inner, innerName string
		file                                   fb.Receipt
		data                                   []byte
	}{
		{left, source, "Straße", sourceInner, "来源子目录", fb.Receipt{}, []byte("source tree exact bytes")},
		{right, existing, "STRASSE", existingInner, "目的子目录", fb.Receipt{}, []byte("destination tree exact bytes")},
	}
	for i := range tree {
		cl := &tree[i]
		tail := string(rune('1' + i))
		cl.file = folderNativePublish(t, s, owner, "tree-"+tail+".bin", "k-0000000000000000000000000000000"+tail, cl.data)
		if err = s.PlaceOwnedFileTest(owner, cl.file.FileID, cl.inner); err != nil {
			t.Fatal(err)
		}
	}
	inventory := func() map[string][32]byte {
		t.Helper()
		out := make(map[string][32]byte)
		err := filepath.WalkDir(path, func(entry string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(path, entry)
			if err != nil {
				return err
			}
			if d.IsDir() {
				out[rel+"/"] = [32]byte{}
				return nil
			}
			if !d.Type().IsRegular() {
				return errors.New("unexpected non-regular fixture entry")
			}
			out[rel] = sha256.Sum256(privateTestBytes(t, entry))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := inventory()
	if _, ok := before["index.json"]; !ok {
		t.Fatal("missing captured authoritative image")
	}
	writes := 0
	native.fault = func(string) error { writes++; return nil }
	if _, err = s.PreviewOwnedFolderMoveTest(owner, source, right); err == nil || err.Error() != "sibling_collision" {
		t.Fatalf("expected exact folded destination conflict: %v", err)
	}
	if writes != 0 || !reflect.DeepEqual(before, inventory()) {
		t.Fatalf("conflict reached native write path or changed inventory; hooks=%d", writes)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	handle, err := OpenPrivateFileStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := fb.OpenFolderTestStore(handle, folderNativeID)
	if err != nil {
		handle.Close()
		t.Fatal(err)
	}
	defer reopened.Close()
	fresh := folderNativeAccess("conflict-reopen")
	for _, cl := range tree {
		for _, want := range []struct{ parent, id, name string }{
			{cl.parent, cl.folder, cl.name}, {cl.folder, cl.inner, cl.innerName},
		} {
			got, err := reopened.OwnedFolderListTest(fresh, want.parent)
			if err != nil || len(got.Folders) != 1 || got.Folders[want.id] != want.name || len(got.Files) != 0 {
				t.Fatalf("parent membership changed: %v", err)
			}
		}
		got, err := reopened.OwnedFolderListTest(fresh, cl.inner)
		if err != nil || len(got.Folders) != 0 || len(got.Files) != 1 || got.Files[cl.file.FileID] != cl.file.After {
			t.Fatalf("nested file identity changed: %v", err)
		}
		r, err := reopened.Receipt(fresh, cl.file.PlanID)
		if err != nil || !reflect.DeepEqual(cl.file, r) {
			t.Fatalf("original receipt changed: %v", err)
		}
		var content bytes.Buffer
		if err = reopened.Download(ctx, fresh, fb.DownloadRequest{FileID: r.FileID, Revision: r.After.Revision, SHA256: r.After.SHA256}, &content); err != nil || !bytes.Equal(content.Bytes(), cl.data) {
			t.Fatalf("file bytes changed: %v", err)
		}
	}
	if !reflect.DeepEqual(before, inventory()) {
		t.Fatal("native reopen changed inventory")
	}
	t.Logf("native tree entries unchanged: %d; native write hooks called: %d", len(before), writes)
}
