package native

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func baiduOwnStartupSource(t *testing.T, g *baiduHeldStartupReadGate, text string, position uint8) *baiduHeldStartupSource {
	t.Helper()
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if uid == 0 || gid == 0 {
		t.Skip("requires non-root synthetic fixture actor")
	}
	p := filepath.Join(t.TempDir(), "synthetic-owned")
	if err := os.WriteFile(p, []byte(text), 0400); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	o, ok := inspectBaiduCredentialLeaf(f, uid, gid, 8192)
	if !ok {
		t.Fatal("owned fallback metadata refused")
	}
	return &baiduHeldStartupSource{g, f, o, uid, gid, position, 8192}
}

// Uses real FD I/O and the existing strict digest reader, not a real manager
// or credential mount. It exercises move-free source consumption only.
func TestBaiduHeldStartupExactExistingReaderNoReplay(t *testing.T) {
	count := 0
	g := &baiduHeldStartupReadGate{ctx: t.Context(), check: func() bool { count++; return true }}
	p, k := baiduOwnStartupSource(t, g, "owned profile", 0), baiduOwnStartupSource(t, g, "owned key", 1)
	for _, f := range []struct {
		r    *baiduHeldStartupSource
		text string
	}{{p, "owned profile"}, {k, "owned key"}} {
		got, ok := readBaiduPrestart(f.r, int64(len(f.text)), sha256.Sum256([]byte(f.text)))
		if !ok || !bytes.Equal(got, []byte(f.text)) {
			t.Fatal("strict digest reader rejected original held object")
		}
		clear(got)
	}
	dst := bytes.Repeat([]byte{0xff}, int(k.object.Stat.Size)+1)
	if n, err := k.ReadAt(dst, 0); n != 0 || !errors.Is(err, errBaiduPrestartRefused) || count != 4 || !bytes.Equal(dst, make([]byte, len(dst))) {
		t.Fatal("retired reader reused original scope")
	}
}

func TestBaiduHeldStartupRefusesOrderOrUnprovedBoundary(t *testing.T) {
	for _, mode := range []string{"before read", "after read", "key first", "wrong length", "closed", "inode metadata changed"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			g := &baiduHeldStartupReadGate{ctx: t.Context(), check: func() bool {
				calls++
				return mode != "before read" && !(mode == "after read" && calls == 2)
			}}
			pos := uint8(0)
			if mode == "key first" {
				pos = 1
			}
			src := baiduOwnStartupSource(t, g, "original owned text", pos)
			size := int(src.object.Stat.Size) + 1
			if mode == "wrong length" {
				size--
			}
			if mode == "closed" {
				g.close()
			}
			if mode == "inode metadata changed" {
				if err := src.file.Chmod(0600); err != nil {
					t.Fatal(err)
				}
			}
			dst := bytes.Repeat([]byte{0xff}, size)
			if n, err := src.ReadAt(dst, 0); n != 0 || !errors.Is(err, errBaiduPrestartRefused) || !bytes.Equal(dst, make([]byte, len(dst))) {
				t.Fatal("unconfirmed source leaked bytes or advanced")
			}
			want := map[string]int{"before read": 1, "after read": 2, "inode metadata changed": 1}
			if calls != want[mode] {
				t.Fatalf("checks=%d want=%d", calls, want[mode])
			}
			if _, err := src.ReadAt(make([]byte, int(src.object.Stat.Size)+1), 0); err == nil || err == io.EOF {
				t.Fatal("refused source allowed a retry")
			}
		})
	}
}
