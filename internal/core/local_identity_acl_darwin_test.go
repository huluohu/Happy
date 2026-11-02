//go:build darwin

package core

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLocalIdentityDarwinRejectsAllowACLDespitePrivateMode(t *testing.T) {
	for _, kind := range []string{"directory", "state"} {
		t.Run(kind, func(t *testing.T) {
			dir := localPrivateDir(t)
			path := filepath.Join(dir, "state.json")
			if e := os.WriteFile(path, []byte(localEmptyState), 0600); e != nil {
				t.Fatal(e)
			}
			target := path
			grant := "everyone allow read"
			if kind == "directory" {
				target = dir
				grant = "everyone allow read,search"
			}
			if output, e := exec.Command("/bin/chmod", "+a", grant, target).CombinedOutput(); e != nil {
				t.Fatalf("synthetic ACL setup: %v %s", e, output)
			}
			t.Cleanup(func() {
				if out, e := exec.Command("/bin/chmod", "-N", target).CombinedOutput(); e != nil {
					t.Errorf("synthetic ACL cleanup: %v %s", e, out)
				}
			})
			info, e := os.Lstat(target)
			if e != nil {
				t.Fatal(e)
			}
			want := os.FileMode(0600)
			if kind == "directory" {
				want = 0700
			}
			if info.Mode().Perm() != want {
				t.Fatal("test did not preserve private POSIX mode")
			}
			local, e := OpenLocalIdentity(path, nil)
			if e == nil {
				local.Close()
				t.Fatal("positive ACL bypassed custody despite private mode")
			}
		})
	}
}
func TestLocalIdentityDarwinACLParserBoundsAndDenyOnly(t *testing.T) {
	absent := make([]byte, 12)
	binary.LittleEndian.PutUint32(absent, 12)
	if !localDarwinACL(absent) {
		t.Fatal("no-ACL rejected")
	}
	record := make([]byte, 12+44+24)
	binary.LittleEndian.PutUint32(record, uint32(len(record)))
	binary.LittleEndian.PutUint32(record[4:], 8)
	binary.LittleEndian.PutUint32(record[8:], 68)
	binary.LittleEndian.PutUint32(record[12:], 0x012cc16d)
	binary.LittleEndian.PutUint32(record[48:], 1)
	binary.LittleEndian.PutUint32(record[72:], 2)
	if !localDarwinACL(record) {
		t.Fatal("deny-only ACL rejected")
	}
	for _, mutate := range []func([]byte){func(b []byte) { binary.LittleEndian.PutUint32(b[72:], 1) }, func(b []byte) { binary.LittleEndian.PutUint32(b[48:], 129) }, func(b []byte) { binary.LittleEndian.PutUint32(b[4:], ^uint32(0)) }, func(b []byte) { binary.LittleEndian.PutUint32(b[8:], 4096) }, func(b []byte) { binary.LittleEndian.PutUint32(b[52:], 1) }, func(b []byte) { binary.LittleEndian.PutUint32(b, 4) }} {
		bad := append([]byte{}, record...)
		mutate(bad)
		if localDarwinACL(bad) {
			t.Fatal("malformed/positive ACL admitted")
		}
	}
}
