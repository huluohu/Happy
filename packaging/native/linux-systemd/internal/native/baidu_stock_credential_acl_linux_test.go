package native

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func baiduACLFixture(uid uint32, rights uint16) baiduACLXattr {
	var a baiduACLXattr
	a.Size = baiduACLWireSize
	binary.LittleEndian.PutUint32(a.Bytes[:4], 2)
	ids := [5]uint32{^uint32(0), uid, ^uint32(0), ^uint32(0), ^uint32(0)}
	tags := [5]uint16{1, 2, 4, 16, 32}
	perms := [5]uint16{rights, rights, 0, rights, 0}
	for i := range ids {
		p := a.Bytes[4+8*i:]
		binary.LittleEndian.PutUint16(p, tags[i])
		binary.LittleEndian.PutUint16(p[2:], perms[i])
		binary.LittleEndian.PutUint32(p[4:], ids[i])
	}
	return a
}

func TestBaiduStockACLExactLinuxWire(t *testing.T) {
	const uid, gid = 45671, 45672
	for _, fixture := range []struct {
		name   string
		dir    bool
		st     syscall.Stat_t
		rights uint16
	}{
		{"file", false, syscall.Stat_t{Mode: syscall.S_IFREG | 0440}, 4},
		{"directory", true, syscall.Stat_t{Mode: syscall.S_IFDIR | 0550}, 5},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			none := baiduACLXattr{Absent: true}
			clean := baiduACLFixture(uid, fixture.rights)
			admit := func(s syscall.Stat_t, a, d baiduACLXattr) bool {
				return baiduStockCredentialAccess(s, baiduTmpFS, a, d, uid, gid, fixture.dir)
			}
			if !admit(fixture.st, clean, none) || admit(fixture.st, clean, clean) ||
				admit(fixture.st, none, none) || admit(fixture.st, clean, baiduACLXattr{}) {
				t.Fatal("exact access/default requirements not enforced")
			}
			for _, offset := range []int{0, 4, 6, 8, 12, 14, 16, 20, 22, 24, 28, 30, 32, 36, 38, 40} {
				bad := clean
				bad.Bytes[offset] ^= 1
				if admit(fixture.st, bad, none) {
					t.Fatalf("accepted altered ACL at byte %d", offset)
				}
			}
			bad := clean
			bad.Size++
			if admit(fixture.st, bad, none) {
				t.Fatal("accepted trailing bytes")
			}
			bad.Size -= 2
			if admit(fixture.st, bad, none) {
				t.Fatal("accepted truncated ACL")
			}
			for _, mode := range []uint32{0001, 0020, 0200, 02000} {
				bad := fixture.st
				bad.Mode |= mode
				if admit(bad, clean, none) {
					t.Fatalf("accepted extra mode %o", mode)
				}
			}
			wrong := fixture.st
			wrong.Gid = gid
			if admit(wrong, clean, none) {
				t.Fatal("accepted substituted group")
			}
			owned := fixture.st
			owned.Mode &^= 0070
			owned.Uid, owned.Gid = uid, gid
			if !admit(owned, none, none) || admit(owned, clean, none) ||
				baiduStockCredentialAccess(owned, 0x1234, baiduACLXattr{Unsupported: true}, none, uid, gid, fixture.dir) {
				t.Fatal("service-owner fallback did not require absence of ACL")
			}
		})
	}
}

func TestBaiduStockACLReadsActualKernelXattrFromHeldOPath(t *testing.T) {
	syntheticUID := uint32(os.Geteuid())
	p := t.TempDir()
	file := filepath.Join(p, "owned-fixture")
	if err := os.WriteFile(file, []byte("local synthetic only"), 0400); err != nil {
		t.Fatal(err)
	}
	expected := baiduACLFixture(syntheticUID, 4)
	if err := syscall.Setxattr(file, baiduACLAccess, expected.Bytes[:expected.Size], 0); err != nil {
		if errors.Is(err, syscall.EOPNOTSUPP) {
			t.Skip("fixture backing filesystem has no POSIX ACL support")
		}
		t.Fatal(err)
	}
	dir, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	held, err := openBaiduFDAt(dir, "owned-fixture", baiduLinuxOPath|syscall.O_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	st, fs, _, valid := baiduFDStat(held)
	access, defaults, ok := baiduStockACLForHeldFD(held, st)
	if !valid || !ok || access != expected || !baiduAbsentACL(defaults, uint64(fs.Type)) ||
		st.Mode&0777 != 0440 || !baiduExactStockACL(access.Bytes[:access.Size], syntheticUID, 4) ||
		baiduExactStockACL(access.Bytes[:access.Size], syntheticUID+1, 4) {
		t.Fatal("held kernel ACL, default state, or group-class projection not observed")
	}
	if actual := uint32(os.Geteuid()); st.Uid != actual {
		t.Fatal("fixture lost original owner")
	}
	defaultFixture := baiduACLFixture(syntheticUID, 5)
	if err := syscall.Setxattr(p, baiduACLDefault, defaultFixture.Bytes[:defaultFixture.Size], 0); err != nil {
		t.Fatal(err)
	}
	ds, _, _, ok := baiduFDStat(dir)
	da, dd, found := baiduStockACLForHeldFD(dir, ds)
	if !ok || !found || !da.Absent || dd != defaultFixture ||
		baiduStockCredentialAccess(ds, baiduTmpFS, da, dd, syntheticUID, uint32(os.Getegid())+1, true) {
		t.Fatal("real default ACL not independently observed and refused")
	}
}
