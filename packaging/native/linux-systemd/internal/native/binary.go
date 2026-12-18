package native

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
)

type binaryMetadata struct {
	MainPath                           string
	CleanGit                           bool
	OS, Arch, ISA, GoVersion, Revision string
	CGOEnabled, Modified               bool
	contentOnlyMCPOff                  bool
}

func digest(raw []byte) string { s := sha256.Sum256(raw); return hex.EncodeToString(s[:]) }

// inspectBinary reads ELF/buildinfo only. It never loads or invokes the program.
func inspectBinary(raw []byte) (binaryMetadata, error) {
	var out binaryMetadata
	if int64(len(raw)) > maxProgramBytes {
		return out, errors.New("program size limit")
	}
	if err := validateELFMetadata(raw); err != nil {
		return out, err
	}
	r := &elfMetadataReader{r: bytes.NewReader(raw), remaining: 8 << 20}
	f, err := elf.NewFile(r)
	if err != nil {
		return out, fmt.Errorf("ELF: %w", err)
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) {
		return out, errors.New("unsupported ELF layout")
	}
	arch := ""
	switch f.Machine {
	case elf.EM_X86_64:
		arch = "amd64"
	case elf.EM_AARCH64:
		arch = "arm64"
	default:
		return out, errors.New("unsupported ELF machine")
	}
	if err := validateBuildInfoMetadata(raw, f); err != nil {
		return out, err
	}
	bi, err := buildinfo.Read(r)
	if err != nil {
		return out, fmt.Errorf("Go buildinfo: %w", err)
	}
	settings := map[string]string{}
	for _, s := range bi.Settings {
		if _, ok := settings[s.Key]; ok {
			return out, errors.New("duplicate buildinfo setting")
		}
		settings[s.Key] = s.Value
	}
	if settings["GOARCH"] != arch {
		return out, errors.New("ELF/buildinfo architecture disagreement")
	}
	if settings["CGO_ENABLED"] != "0" {
		return out, errors.New("CGO must be explicitly disabled")
	}
	isa := settings["GOAMD64"]
	if arch == "arm64" {
		isa = settings["GOARM64"]
	}
	if err := validateTarget(settings["GOOS"], arch, isa, bi.GoVersion, false); err != nil {
		return out, err
	}
	if settings["vcs.modified"] != "" && settings["vcs.modified"] != "false" {
		return out, errors.New("modified source buildinfo")
	}
	contentOnly := false
	for _, tag := range strings.FieldsFunc(settings["-tags"], func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if tag == "happy_native_mcp_off_candidate" {
			contentOnly = true
			break
		}
	}
	out = binaryMetadata{contentOnlyMCPOff: contentOnly, MainPath: bi.Path, CleanGit: settings["vcs"] == "git" && settings["vcs.modified"] == "false", OS: settings["GOOS"], Arch: arch, ISA: isa, GoVersion: bi.GoVersion, Revision: settings["vcs.revision"]}
	return out, nil
}

// This raw gate precedes both debug/elf parsers (buildinfo.Read opens ELF
// again). No supplied section is decompressed here. Header tables are ordinary
// ELF64 entries; extended counts are outside this bounded metadata profile.
func validateELFMetadata(raw []byte) error {
	fail := func(why string) error { return fmt.Errorf("ELF metadata bounds: %s", why) }
	if len(raw) < 64 || !bytes.Equal(raw[:4], []byte("\x7fELF")) || raw[4] != 2 || raw[5] != 1 || raw[6] != 1 {
		return fail("unsupported ELF64 little-endian header")
	}
	bo := binary.LittleEndian
	if bo.Uint32(raw[20:]) != 1 || bo.Uint16(raw[52:]) != 64 {
		return fail("unsupported file header")
	}
	phoff, shoff := bo.Uint64(raw[32:]), bo.Uint64(raw[40:])
	phsize, phnum := uint64(bo.Uint16(raw[54:])), uint64(bo.Uint16(raw[56:]))
	shsize, shnum, shstr := uint64(bo.Uint16(raw[58:])), uint64(bo.Uint16(raw[60:])), uint64(bo.Uint16(raw[62:]))
	fits := func(off, size uint64) bool { return off <= uint64(len(raw)) && size <= uint64(len(raw))-off }
	if phnum > 4096 || shnum > 4096 || shstr >= 0xff00 {
		return fail("header count limit; extended indices unsupported")
	}
	if phnum > 0 && (phsize != 56 || !fits(phoff, phnum*phsize)) {
		return fail("program header table range")
	}
	for i := uint64(0); i < phnum; i++ {
		p := raw[phoff+i*56 : phoff+(i+1)*56]
		off, size, addr := bo.Uint64(p[8:]), bo.Uint64(p[32:]), bo.Uint64(p[16:])
		if !fits(off, size) || addr > ^uint64(0)-size {
			return fail("program declared range")
		}
	}
	if shnum == 0 {
		if shoff != 0 || shstr != 0 {
			return fail("extended section counts unsupported")
		}
		return nil
	}
	if shoff == 0 || shsize != 64 || shstr == 0 || shstr >= shnum || !fits(shoff, shnum*shsize) {
		return fail("section header table range")
	}
	section := func(i uint64) []byte { return raw[shoff+i*64 : shoff+(i+1)*64] }
	namesHeader := section(shstr)
	if bo.Uint64(namesHeader[8:])&uint64(elf.SHF_COMPRESSED) != 0 {
		return fail("compressed section-name table unsupported")
	}
	nameOff, nameSize := bo.Uint64(namesHeader[24:]), bo.Uint64(namesHeader[32:])
	if nameSize > 1<<20 {
		return fail("section-name table limit")
	}
	if bo.Uint32(namesHeader[4:]) != uint32(elf.SHT_STRTAB) || !fits(nameOff, nameSize) {
		return fail("section-name table range/type")
	}
	var aggregate uint64
	names := raw[nameOff : nameOff+nameSize]
	for i := uint64(0); i < shnum; i++ {
		sh := section(i)
		off, size := bo.Uint64(sh[24:]), bo.Uint64(sh[32:])
		typ := elf.SectionType(bo.Uint32(sh[4:]))
		compressed := bo.Uint64(sh[8:])&uint64(elf.SHF_COMPRESSED) != 0
		if off > 1<<63-1 || size > 1<<63-1 || (typ != elf.SHT_NOBITS && !fits(off, size)) {
			return fail("section declared range")
		}
		if compressed && (typ == elf.SHT_NOBITS || size < 24) {
			return fail("compression header range")
		}
		start := uint64(bo.Uint32(sh))
		if start >= nameSize {
			return fail("section-name index")
		}
		n := bytes.IndexByte(names[start:], 0)
		if n < 0 {
			return fail("unterminated section name")
		}
		if uint64(n) > (1<<20)-aggregate {
			return fail("aggregate section names limit")
		}
		aggregate += uint64(n)
	}
	return nil
}

// A read budget is defense in depth, not a replacement for the raw preflight:
// libraries may allocate before invoking ReadAt. Tables/names above and the
// actual current-inline buildinfo lengths/mapping below are checked first.
type elfMetadataReader struct {
	r         io.ReaderAt
	remaining int64
}

func (r *elfMetadataReader) ReadAt(p []byte, off int64) (int, error) {
	if int64(len(p)) > r.remaining {
		return 0, errors.New("ELF metadata read budget exceeded")
	}
	n, err := r.r.ReadAt(p, off)
	r.remaining -= int64(n)
	return n, err
}

// The supported Go artifact profile uses the modern 64-bit little-endian
// inline buildinfo blob at the beginning of .go.buildinfo. Prove every byte
// that buildinfo.Read will use maps to this bounded raw section before asking
// that library to allocate its search buffer or declared strings.
func validateBuildInfoMetadata(raw []byte, f *elf.File) error {
	var info *elf.Section
	for _, s := range f.Sections {
		if s.Name == ".go.buildinfo" {
			if info != nil {
				return errors.New("ambiguous buildinfo metadata")
			}
			info = s
		}
	}
	if info == nil {
		return errors.New("missing buildinfo metadata")
	}
	if info.Type != elf.SHT_PROGBITS || info.Flags&elf.SHF_COMPRESSED != 0 || info.Size != info.FileSize || info.FileSize < 32 || info.FileSize > 1<<20 {
		return errors.New("buildinfo metadata limit or unsupported section")
	}
	if info.Offset > uint64(len(raw)) || info.FileSize > uint64(len(raw))-info.Offset || info.Addr > ^uint64(0)-info.FileSize || info.Addr%16 != 0 {
		return errors.New("buildinfo metadata mapping range")
	}
	end := info.Addr + info.FileSize
	selected := -1
	for i, p := range f.Progs {
		// debug/buildinfo's DataReader considers all program headers, including a
		// zero-address/zero-size entry whose unsigned end would otherwise wrap.
		if p.Filesz == 0 {
			if p.Vaddr == 0 {
				return errors.New("buildinfo metadata mapping has empty covering segment")
			}
			continue
		}
		if info.Addr >= p.Vaddr && info.Addr-p.Vaddr < p.Filesz {
			delta := info.Addr - p.Vaddr
			if info.FileSize > p.Filesz-delta || p.Off+delta != info.Offset {
				return errors.New("buildinfo metadata mapping differs from raw section")
			}
			selected = i
			break
		}
	}
	if selected < 0 {
		return errors.New("buildinfo metadata mapping is absent")
	}
	for _, p := range f.Progs[:selected] {
		if p.Filesz > 0 && p.Vaddr < end && p.Vaddr+p.Filesz > info.Addr {
			return errors.New("buildinfo metadata mapping overlaps earlier segment")
		}
	}
	blob := raw[info.Offset : info.Offset+info.FileSize]
	if !bytes.Equal(blob[:14], []byte("\xff Go buildinf:")) || blob[14] != 8 || blob[15] != 2 {
		return errors.New("unsupported inline buildinfo metadata format")
	}
	pos := 32
	for i := 0; i < 2; i++ {
		length, n := binary.Uvarint(blob[pos:])
		if n <= 0 || length > 1<<20 || length > uint64(len(blob)-pos-n) {
			return errors.New("buildinfo metadata limit or truncated inline string")
		}
		pos += n + int(length)
	}
	return nil
}

func checkBinaryIdentity(got binaryMetadata, m Manifest) error {
	if got.OS != m.OS || got.Arch != m.Arch || got.ISA != m.ISA || got.GoVersion != m.GoVersion || got.CGOEnabled != m.CGOEnabled {
		return errors.New("binary/manifest build identity disagreement")
	}
	if got.Revision != "" && got.Revision != m.SourceCommit {
		return errors.New("binary/source revision disagreement")
	}
	return nil
}
func readSource(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit || info.Size() < 0 {
		return nil, errors.New("source must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) {
		return nil, errors.New("source replaced while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != info.Size() || !sameSnapshot(opened, after) || int64(len(b)) > limit {
		return nil, errors.New("source changed or size limit")
	}
	return b, nil
}
func sameSnapshot(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && a.Mode() == b.Mode()
}
