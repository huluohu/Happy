package ftpservice

import (
	"context"
	"fmt"
	"happy.local/happy/internal/davsource"
	"io"
	"os"
	"testing"
)

func TestDAVLiveReadsFreshScopedMetadataAndRefusesDifferentBytes(t *testing.T) {
	version := 1
	calls := 0
	ref := davsource.SizedEntry{Entry: davsource.Entry{Name: "审计 Q4.bin", ETag: `"one"`}, Size: 3}
	share, err := NewDAVLiveResources("fixture", "reader", func(_ context.Context, folder []string) ([]davsource.SizedEntry, error) {
		calls++
		if len(folder) != 1 || folder[0] != "nested" {
			t.Fatalf("wrong scope: %q", folder)
		}
		e := ref
		if version == 2 {
			e.ETag = `"two"`
		}
		return []davsource.SizedEntry{e}, nil
	}, func(_ context.Context, folder []string, e davsource.SizedEntry, w io.Writer) error {
		if len(folder) != 1 || folder[0] != "nested" || e.Name != ref.Name {
			t.Fatal("wrong selected resource", folder, e)
		}
		if version == 1 {
			_, err := fmt.Fprint(w, "one")
			return err
		}
		_, err := fmt.Fprint(w, "incorrect-size")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = share.Begin(t.Context(), "reader", true); !os.IsPermission(err) || calls != 0 {
		t.Fatal("write reached storage", err, calls)
	}
	tx, err := share.Begin(t.Context(), "reader", false)
	if err != nil {
		t.Fatal(err)
	}
	f, err := tx.FileSystem().OpenFile(t.Context(), "/nested/"+ref.Name, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(f)
	f.Close()
	tx.Rollback()
	if err != nil || string(b) != "one" {
		t.Fatal(string(b), err)
	}
	version = 2
	tx, err = share.Begin(t.Context(), "reader", false)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.FileSystem().OpenFile(t.Context(), "/nested/"+ref.Name, os.O_RDONLY, 0); err == nil {
		t.Fatal("more than advertised was visible")
	}
	if _, err = tx.FileSystem().OpenFile(t.Context(), "/../"+ref.Name, os.O_RDONLY, 0); err == nil || calls != 2 {
		t.Fatal("escaped or consulted a broader scope", err, calls)
	}
}
