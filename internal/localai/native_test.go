//go:build linux && amd64

package localai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestSealedSnapshotRejectsMutation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "model")
	raw := append([]byte("GGUF"), make([]byte, 64)...)
	if e := os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(raw)
	a, e := openAsset(context.Background(), p, hex.EncodeToString(h[:]), false, 1024)
	if e != nil {
		t.Fatal(e)
	}
	defer a.close()
	if _, e = a.sealed.WriteAt([]byte("X"), 0); e == nil {
		t.Fatal("snapshot writable")
	}
	seals, e := unix.FcntlInt(a.sealed.Fd(), unix.F_GET_SEALS, 0)
	if e != nil || seals&unix.F_SEAL_WRITE == 0 {
		t.Fatal("not sealed")
	}
	if e = os.WriteFile(p, append([]byte("GGUF"), make([]byte, 65)...), 0600); e != nil {
		t.Fatal(e)
	}
	if a.check(context.Background()) == nil {
		t.Fatal("source mutation not rejected")
	}
}
func TestSnapshotRejectsSymlinkAndWrongHash(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "model")
	raw := []byte("GGUFsynthetic")
	os.WriteFile(p, raw, 0600)
	h := sha256.Sum256(raw)
	os.Symlink(p, filepath.Join(dir, "link"))
	for _, x := range []struct{ p, h string }{{filepath.Join(dir, "link"), hex.EncodeToString(h[:])}, {p, string(make([]byte, 64))}} {
		if a, e := openAsset(context.Background(), x.p, x.h, false, 1024); e == nil {
			a.close()
			t.Fatal("unsafe asset admitted")
		}
	}
}
