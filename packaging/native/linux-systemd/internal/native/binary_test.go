package native

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

func TestBundleArm64AndBinaryDisagreement(t *testing.T) {
	raw, _ := fixtureBundle(t, "arm64")
	if _, err := verifyBytes(t, raw, hashBytes(raw)); err != nil {
		t.Fatal(err)
	}
	base := fixtureBinary(t, "amd64")
	for name, edit := range map[string]func([]byte) []byte{
		"machine":       func(b []byte) []byte { b[18] = 183; b[19] = 0; return b },
		"buildinfo os":  func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("GOOS=linux"), []byte("GOOS=darwi")) },
		"buildinfo cgo": func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("CGO_ENABLED=0"), []byte("CGO_ENABLED=1")) },
		"buildinfo ISA": func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("GOAMD64=v1"), []byte("GOAMD64=v3")) },
		"not ELF":       func(b []byte) []byte { b[0] = 0; return b },
	} {
		t.Run(name, func(t *testing.T) {
			in := fixtureInventory(t, "amd64")
			b := edit(append([]byte{}, base...))
			if bytes.Equal(base, b) {
				t.Fatal("mutation did not apply")
			}
			if err := os.WriteFile(in.Product.Path, b, 0600); err != nil {
				t.Fatal(err)
			}
			in.Product.SHA256 = hashBytes(b)
			in.Helper.SHA256 = hashBytes(b)
			var out bytes.Buffer
			if _, err := BuildBundle(in, "bad", 1, &out); err == nil {
				t.Fatal("accepted binary mismatch")
			}
		})
	}
}

func TestBundleBinaryGoVersionMustMatchInventory(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	in.Product.GoVersion = "go1.27.2"
	in.Helper.GoVersion = "go1.27.2"
	var out bytes.Buffer
	if _, err := BuildBundle(in, "version", 1, &out); err == nil || out.Len() != 0 {
		t.Fatal("actual Go buildinfo disagreement accepted")
	}
}

// This helper writes only raw ELF64 metadata. It contains no executable code
// and never creates a compressed stream or expanded payload.
func fixtureELFMetadata(sectionCount int, names []byte) []byte {
	raw := make([]byte, 64+sectionCount*64+len(names))
	copy(raw, []byte("\x7fELF"))
	raw[4] = 2
	raw[5] = 1
	raw[6] = 1
	bo := binary.LittleEndian
	bo.PutUint16(raw[16:], 2)
	bo.PutUint16(raw[18:], 62)
	bo.PutUint32(raw[20:], 1)
	bo.PutUint16(raw[52:], 64)
	bo.PutUint64(raw[40:], 64)
	bo.PutUint16(raw[58:], 64)
	bo.PutUint16(raw[60:], uint16(sectionCount))
	bo.PutUint16(raw[62:], 1)
	for i := 1; i < sectionCount; i++ {
		sh := raw[64+i*64:]
		bo.PutUint32(sh, 1)
		bo.PutUint32(sh[4:], 1)
	}
	table := raw[128:]
	bo.PutUint32(table[4:], 3)
	bo.PutUint64(table[24:], uint64(64+sectionCount*64))
	bo.PutUint64(table[32:], uint64(len(names)))
	copy(raw[64+sectionCount*64:], names)
	return raw
}
func TestBundleELFMetadataBoundsBeforeParsing(t *testing.T) {
	t.Run("compressed section-name header only", func(t *testing.T) {
		// A compression header with a huge advertised expansion, but zero compressed
		// payload bytes. The new raw guard must reject without invoking a decoder.
		raw := fixtureELFMetadata(2, make([]byte, 24))
		bo := binary.LittleEndian
		bo.PutUint64(raw[128+8:], 0x800)
		bo.PutUint32(raw[192:], 1)
		bo.PutUint64(raw[192+8:], 1<<40)
		if err := validateELFMetadata(raw); err == nil || !strings.Contains(err.Error(), "compressed section-name") {
			t.Fatalf("compressed names not rejected by raw guard: %v", err)
		}
		if _, err := inspectBinary(raw); err == nil || !strings.Contains(err.Error(), "compressed section-name") {
			t.Fatalf("inspector did not invoke guard first: %v", err)
		}
	})
	t.Run("uncompressed table allocation", func(t *testing.T) {
		raw := fixtureELFMetadata(2, make([]byte, (1<<20)+1))
		if err := validateELFMetadata(raw); err == nil || !strings.Contains(err.Error(), "section-name table limit") {
			t.Fatalf("name table allocation not bounded: %v", err)
		}
	})
	t.Run("aggregate duplicated names", func(t *testing.T) {
		names := append([]byte{0}, bytes.Repeat([]byte{'n'}, 1024)...)
		names = append(names, 0)
		if err := validateELFMetadata(fixtureELFMetadata(1025, names)); err != nil {
			t.Fatalf("exact 1MiB aggregate names rejected: %v", err)
		}
		if err := validateELFMetadata(fixtureELFMetadata(1026, names)); err == nil || !strings.Contains(err.Error(), "aggregate section names limit") {
			t.Fatalf("aggregate name allocations not bounded: %v", err)
		}
	})
	t.Run("extended section-count header only", func(t *testing.T) {
		raw := fixtureELFMetadata(2, []byte{0, 'x', 0})
		binary.LittleEndian.PutUint16(raw[60:], 0)
		binary.LittleEndian.PutUint64(raw[64+32:], 1<<40)
		if err := validateELFMetadata(raw); err == nil {
			t.Fatal("unbounded extended table accepted")
		}
	})
	t.Run("program header count", func(t *testing.T) {
		raw := fixtureELFMetadata(2, []byte{0, 'x', 0})
		binary.LittleEndian.PutUint64(raw[32:], 64)
		binary.LittleEndian.PutUint16(raw[54:], 56)
		binary.LittleEndian.PutUint16(raw[56:], 4097)
		if err := validateELFMetadata(raw); err == nil {
			t.Fatal("unbounded program table accepted")
		}
	})
}

func TestBundleELFMetadataReadBudget(t *testing.T) {
	r := &elfMetadataReader{r: bytes.NewReader([]byte{1, 2, 3}), remaining: 2}
	var first [2]byte
	if n, err := r.ReadAt(first[:], 0); err != nil || n != 2 || first != [2]byte{1, 2} {
		t.Fatalf("bounded metadata read failed: %d %v", n, err)
	}
	var extra [1]byte
	if n, err := r.ReadAt(extra[:], 2); n != 0 || err == nil || !strings.Contains(err.Error(), "ELF metadata read budget") {
		t.Fatalf("metadata read budget not enforced: %d %v", n, err)
	}
}

func TestBundleBuildInfoLengthsBeforeLibraryRead(t *testing.T) {
	base := fixtureBinary(t, "amd64")
	f, err := elf.NewFile(bytes.NewReader(base))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := f.Section(".go.buildinfo")
	if s == nil {
		t.Fatal("fixture lacks buildinfo")
	}
	sectionIndex := -1
	for i, section := range f.Sections {
		if section == s {
			sectionIndex = i
		}
	}
	shoff := binary.LittleEndian.Uint64(base[40:])
	sectionHeader := int(shoff) + sectionIndex*64
	t.Run("advertised module length without payload", func(t *testing.T) {
		raw := append([]byte{}, base...)
		pos := int(s.Offset) + 32
		size, n := binary.Uvarint(raw[pos:])
		if n <= 0 || raw[int(s.Offset)+15] != 2 {
			t.Fatal("fixture is not current inline buildinfo")
		}
		pos += n + int(size)
		var length [10]byte
		count := binary.PutUvarint(length[:], 1<<40)
		copy(raw[pos:], length[:count])
		if _, err := inspectBinary(raw); err == nil || !strings.Contains(err.Error(), "buildinfo metadata limit") {
			t.Fatalf("unbounded declared buildinfo length reached library: %v", err)
		}
	})
	t.Run("section metadata length", func(t *testing.T) {
		raw := append(append([]byte{}, base...), make([]byte, 1<<20)...)
		binary.LittleEndian.PutUint64(raw[sectionHeader+32:], (1<<20)+1)
		if _, err := inspectBinary(raw); err == nil || !strings.Contains(err.Error(), "buildinfo metadata limit") {
			t.Fatalf("oversized buildinfo section reached library: %v", err)
		}
	})
	t.Run("virtual to raw mapping", func(t *testing.T) {
		raw := append([]byte{}, base...)
		binary.LittleEndian.PutUint64(raw[sectionHeader+16:], s.Addr+16)
		if _, err := inspectBinary(raw); err == nil || !strings.Contains(err.Error(), "buildinfo metadata mapping") {
			t.Fatalf("different buildinfo virtual bytes passed preflight: %v", err)
		}
	})
}

func TestBundleELFDeclaredMetadataRanges(t *testing.T) {
	for name, edit := range map[string]func([]byte) []byte{
		"section table offset": func(b []byte) []byte { binary.LittleEndian.PutUint64(b[40:], ^uint64(0)); return b },
		"section table stride": func(b []byte) []byte { binary.LittleEndian.PutUint16(b[58:], 65535); return b },
		"section range":        func(b []byte) []byte { binary.LittleEndian.PutUint64(b[64+2*64+24:], ^uint64(0)); return b },
		"section name index":   func(b []byte) []byte { binary.LittleEndian.PutUint32(b[64+2*64:], 1<<31); return b },
	} {
		t.Run(name, func(t *testing.T) {
			raw := edit(fixtureELFMetadata(3, []byte{0, 'x', 0}))
			if err := validateELFMetadata(raw); err == nil {
				t.Fatal("invalid raw metadata range accepted")
			}
		})
	}
	for _, overflow := range []bool{false, true} {
		raw := fixtureELFMetadata(2, []byte{0, 'x', 0})
		off := len(raw)
		raw = append(raw, make([]byte, 56)...)
		bo := binary.LittleEndian
		bo.PutUint64(raw[32:], uint64(off))
		bo.PutUint16(raw[54:], 56)
		bo.PutUint16(raw[56:], 1)
		if overflow {
			bo.PutUint64(raw[off+16:], ^uint64(0)-1)
			bo.PutUint64(raw[off+32:], 4)
		} else {
			bo.PutUint64(raw[off+8:], uint64(len(raw)))
			bo.PutUint64(raw[off+32:], 1)
		}
		if err := validateELFMetadata(raw); err == nil || !strings.Contains(err.Error(), "program declared range") {
			t.Fatalf("program offset/length not rejected before parser: %v", err)
		}
	}
}
