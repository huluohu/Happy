package cloudstorage

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQuarkOwnedBusyRefreshRevokesInFlightReadAndOldSelection(t *testing.T) {
	const folder, file, name, data = "scope", "file", "fixture.txt", "owned synthetic fixture"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, resume := make(chan struct{}), make(chan struct{})
	c, err := NewQuarkOwnedBrowser(folder, "fixture folder", t.TempDir(), map[string][32]byte{file: sha256.Sum256([]byte(data))}, func(call context.Context, op, id string, stage *os.Root) (string, []byte, error) {
		switch {
		case op == "browse" && id == folder:
			if err := stage.Mkdir("catalogue", 0700); err != nil {
				return "", nil, err
			}
			rel := "catalogue/current.jsonl"
			rows := fmt.Sprintf("{\"fid\":%q,\"parent_fid\":%q,\"filename\":%q,\"file_type\":\"1\",\"size\":%d}\n", file, folder, name, len(data))
			if err := stage.WriteFile(rel, []byte(rows), 0600); err != nil {
				return "", nil, err
			}
			result := quarkFixtureLine("browse", "result", 0, map[string]any{"total": 1})
			artifact := quarkFixtureLine("browse", "artifact", 0, map[string]any{"file_path": filepath.Join(stage.Name(), rel), "count": 1, "format": "jsonl"})
			return "catalogue", []byte(result + artifact), nil
		case op == "download" && id == file:
			close(entered)
			select {
			case <-resume:
			case <-call.Done():
				return "", nil, call.Err()
			}
			if err := stage.Mkdir("download", 0700); err != nil {
				return "", nil, err
			}
			rel := filepath.Join("download", name)
			if err := stage.WriteFile(rel, []byte(data), 0600); err != nil {
				return "", nil, err
			}
			return "", []byte(quarkFixtureLine("download", "result", 0, map[string]string{"fileName": name, "filePath": filepath.Join(stage.Name(), rel)})), nil
		default:
			return "", nil, ErrScope
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Begin("owner"); err != nil {
		t.Fatal(err)
	}
	list, err := c.List(ctx, "owner")
	if err != nil || len(list.Entries) != 1 {
		t.Fatal("initial approval", err)
	}
	id := list.Entries[0].ID
	if _, err := c.Download(ctx, "other-owner", id); err == nil {
		t.Fatal("other session could use the owner's selection")
	}
	done := make(chan error, 1)
	go func() {
		_, err := c.Download(ctx, "owner", id)
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("did not begin read")
	}
	if _, err := c.List(ctx, "owner"); err == nil {
		t.Fatal("concurrent browse reported success")
	}
	close(resume)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("old read delivered bytes after failed concurrent refresh")
		}
	case <-ctx.Done():
		t.Fatal("old read did not stop")
	}
	if _, err := c.Download(ctx, "owner", id); err == nil {
		t.Fatal("old handle was accepted after busy refresh")
	}
	fresh, err := c.List(ctx, "owner")
	if err != nil || len(fresh.Entries) != 1 || fresh.Entries[0].ID == id {
		t.Fatal("fresh browse did not mint a new scoped handle", err)
	}
}
