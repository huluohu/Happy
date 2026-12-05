package cloudstorage

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestQuarkCDNReferencePinnedBrowseReadDisconnect(t *testing.T) {
	const folder, id, name = "allowed-dir", "docA", "产品说明.txt"
	const content = "Happy 内地网盘只读验收 1"
	e := Entry{ID: id, Name: name, Kind: KindBinary, Bytes: int64(len(content))}
	d := sha256.Sum256([]byte(content))
	bucket := filepath.Join("profile", "search", "default")
	var calls []string
	mode := ""
	count := 0
	fixture := func(ctx context.Context, profile string, arguments ...string) (*os.Root, string, []byte, error) {
		t.Helper()
		if ctx.Err() != nil || profile != quarkCDN120 || len(arguments) != 2 {
			t.Fatalf("unexpected invocation %q %q", profile, arguments)
		}
		op, selected := arguments[0], arguments[1]
		calls = append(calls, op+":"+selected)
		dir := t.TempDir()
		stage, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		count++
		switch op {
		case "browse":
			if selected != folder {
				t.Fatalf("unexpected folder %s", selected)
			}
			if err := stage.MkdirAll(bucket, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, bucket, "catalog.jsonl")
			parent := folder
			if mode == "moved before download" || (mode == "moved after download starts" && count == 3) {
				parent = "sibling-dir"
			}
			rows := fmt.Sprintf("{\"fid\":%q,\"parent_fid\":%q,\"filename\":%q,\"file_type\":\"1\",\"size\":%d}\n", id, parent, name, len(content))
			total, declared := 1, 1
			if mode == "empty without scope echo" {
				rows, total, declared = "", 0, 0
			}
			if mode == "incomplete" {
				total = 2
			}
			quarkFixtureWrite(t, path, rows)
			answer := quarkFixtureLine("browse", "result", 0, map[string]any{"total": total, "file_list": []any{map[string]string{"fid": "untrusted-preview-sibling"}}})
			artifact := quarkFixtureLine("browse", "artifact", 0, map[string]any{"file_path": path, "count": declared, "format": "jsonl"})
			if mode == "wrong version" {
				return stage, bucket, quarkFixtureBrowse(path, folder, 1, false), nil
			}
			return stage, bucket, []byte(answer + artifact), nil
		case "download":
			if selected != id {
				t.Fatalf("unexpected file %s", selected)
			}
			if err := stage.Mkdir("download", 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "download", name)
			file := content
			if mode == "different bytes same length" {
				file = strings.Replace(content, " 1", " 2", 1)
			}
			if mode == "symlink" {
				outside := filepath.Join(t.TempDir(), name)
				quarkFixtureWrite(t, outside, file)
				if err := os.Symlink(outside, path); err != nil {
					t.Fatal(err)
				}
			} else {
				quarkFixtureWrite(t, path, file)
			}
			if mode == "changed pathname" {
				path = filepath.Join(dir, "other", name)
			}
			action := "download"
			if mode == "stale docs action" {
				action = "read-file"
			}
			progress := "{\"action\":\"download\",\"type\":\"progress\",\"data\":{\"current\":0,\"total\":13,\"percent\":0}}\n"
			result := quarkFixtureLine(action, "result", 0, map[string]string{"fileName": name, "filePath": path})
			if mode == "process error after completion" {
				return stage, "", []byte(progress + result), errors.New("isolated runner exited unsuccessfully")
			}
			return stage, "", []byte(progress + result), nil
		default:
			t.Fatal("unexpected operation")
			return nil, "", nil, nil
		}
	}

	ctx := context.Background()
	q := &quarkCDNReference{run: fixture}
	if err := q.connect(folder); err != nil {
		t.Fatal(err)
	}
	list, err := q.browse(ctx)
	if err != nil || !slices.Equal(list.Entries, []Entry{e}) {
		t.Fatalf("scoped catalog: %+v, %v", list, err)
	}
	got, err := q.download(ctx, e, d)
	if err != nil || got.Entry != e || string(got.Data) != content || got.SHA256 != fmt.Sprintf("%x", d) {
		t.Fatalf("verified file returns different bytes: %+v %v", got, err)
	}
	want := []string{"browse:" + folder, "browse:" + folder, "download:" + id, "browse:" + folder}
	if !slices.Equal(calls, want) {
		t.Fatalf("unexpected calls: %v", calls)
	}
	for _, tc := range []struct {
		mode  string
		calls int
	}{
		{"incomplete", 1}, {"wrong version", 1}, {"empty without scope echo", 1},
		{"moved before download", 1}, {"moved after download starts", 3},
		{"different bytes same length", 2}, {"symlink", 2}, {"changed pathname", 2},
		{"stale docs action", 2}, {"process error after completion", 2},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			mode, calls, count = tc.mode, nil, 0
			out, err := q.download(ctx, e, d)
			if err == nil || out.Data != nil || len(calls) != tc.calls {
				t.Fatalf("untrusted file was offered or fetched unexpectedly: %+v %v %v", out, err, calls)
			}
		})
	}

	mode, calls, count = "", nil, 0
	storeID := "fs-" + strings.Repeat("a", 32)
	owner := fmt.Sprintf("%x", sha256.Sum256([]byte("synthetic Quark import owner")))
	epoch := fmt.Sprintf("%x", sha256.Sum256([]byte("synthetic Quark import epoch")))
	a := ft.NewAccess(ft.Claims{OwnerID: owner, Epoch: epoch, IdentityVersion: 1, SessionBinding: "owned-quark-fixture", ExpiresAt: time.Now().Add(time.Hour)}, nil)
	binding := fb.FolderBinding{Store: storeID, Owner: owner, Epoch: epoch}
	raw, err := fb.InitialFolderMedia(binding)
	if err != nil {
		t.Fatal(err)
	}
	image := fb.Image{Identity: fb.ImageIdentity{Present: true, SHA256: sha256.Sum256(raw)}, Raw: raw}
	disk := ft.NewStorage(image, nil)
	h, err := fb.OpenFolderMedia(disk, binding)
	if err != nil {
		t.Fatal(err)
	}
	dest, err := h.List(a, "root")
	if err != nil {
		t.Fatal(err)
	}
	draft := fb.FolderUploadRequest{Parent: "root", Name: name, ParentRevision: dest.Current.Revision, Version: dest.Version, Generation: dest.Generation}
	var item fb.Item
	consume := func(ctx context.Context, file Download) error {
		if ctx.Err() != nil || file.Entry != e || file.SHA256 != fmt.Sprintf("%x", d) {
			return ErrScope
		}
		var err error
		item, err = h.Upload(a, draft, file.Data)
		return err
	}
	if err := q.withImportSource(ctx, e, d, consume); err != nil || len(calls) != 3 {
		t.Fatal("verified artifact did not reach approved local destination", err, calls)
	}
	original := item
	updated, err := h.List(a, "root")
	if err != nil {
		t.Fatal(err)
	}
	draft.ParentRevision, draft.Version, draft.Generation = updated.Current.Revision, updated.Version, updated.Generation
	if err := q.withImportSource(ctx, e, d, consume); err == nil {
		t.Fatal("approved import overwrote an existing name")
	}
	snapshot, blobs := disk.Snapshot()
	if err = h.Close(); err != nil {
		t.Fatal(err)
	}
	h, err = fb.OpenFolderMedia(ft.NewStorage(snapshot, blobs), binding)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	q.disconnect()
	read, err := h.ReadFile(a, "root", fb.DownloadRequest{FileID: original.ID, Revision: original.Revision, SHA256: original.SHA256})
	if err != nil || string(read) != content {
		t.Fatal("cannot read original exact bytes after reopening local data", err)
	}
	if err = q.connect(folder); err != nil {
		t.Fatal(err)
	}

	mode, calls = "", nil
	other := e
	other.ID = "sibling-file"
	if out, err := q.download(ctx, other, d); !errors.Is(err, ErrScope) || out.Data != nil || len(calls) != 1 {
		t.Fatalf("out of scope selection was not rejected before download: %+v %v %v", out, err, calls)
	}
	calls = nil
	q.disconnect()
	restarted := &quarkCDNReference{run: fixture}
	for _, state := range []*quarkCDNReference{q, restarted} {
		if _, err := state.browse(ctx); !errors.Is(err, ErrScope) {
			t.Fatalf("missing scope did not block list: %v", err)
		}
		if _, err := state.download(ctx, e, d); !errors.Is(err, ErrScope) {
			t.Fatalf("missing scope did not block read: %v", err)
		}
	}
	if len(calls) != 0 {
		t.Fatal("runner called after authorization was closed")
	}
}

func TestQuarkReferenceDisconnectCancelsTransferBeforeLocalPublication(t *testing.T) {
	entered := make(chan struct{})
	completed := make(chan error, 1)
	q := &quarkCDNReference{run: func(ctx context.Context, _ string, _ ...string) (*os.Root, string, []byte, error) {
		close(entered)
		<-ctx.Done()
		return nil, "", nil, ctx.Err()
	}}
	if err := q.connect("approved"); err != nil {
		t.Fatal(err)
	}
	e := Entry{ID: "file1", Name: "notes.txt", Kind: KindBinary, Bytes: 1}
	d := sha256.Sum256([]byte("a"))
	go func() {
		completed <- q.withImportSource(context.Background(), e, d, func(context.Context, Download) error {
			t.Error("disconnected operation reached local write")
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("fixture never started")
	}
	q.disconnect()
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("disconnected operation succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("disconnect did not actively cancel provider operation")
	}
	if _, err := q.browse(context.Background()); !errors.Is(err, ErrScope) {
		t.Fatal("revoked scope still active", err)
	}
}
