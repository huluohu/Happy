package native

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// VerifiedBundle retains the original open archive descriptor and byte identity.
// The caller owns Archive; keep it open for staging, then close it. Verification
// uses ReaderAt, leaving its seek offset unchanged. Stage must rehash the same
// source before using it. No archive member is extracted or executed here.
type VerifiedBundle struct {
	Manifest        Manifest
	Archive         *os.File
	ArchiveSHA256   string
	ArchiveSize     int64
	ManifestSHA256  string
	verified        bool
	metadataSHA256  string
	evidence        []CompatibilityEvidence
	forwardEvidence *forwardV2Evidence
	identity        verifiedArchiveIdentity
}

type verifiedArchiveIdentity struct {
	archive                       *os.File
	archiveSHA256, manifestSHA256 string
	archiveSize                   int64
	snapshot                      os.FileInfo
	contentOnlyMCPOff             bool
}

// ValidateIdentity checks the original verified descriptor/identities and
// manifest seal without extracting, staging or rehashing payload bytes. Task 2
// must call this check and independently rehash source/copy before staging.
func (b *VerifiedBundle) ValidateIdentity() error {
	if b == nil || !b.verified {
		return errors.New("candidate is not verified")
	}
	original := b.identity
	if b.Archive == nil || b.Archive != original.archive || b.ArchiveSHA256 != original.archiveSHA256 || b.ArchiveSize != original.archiveSize || b.ManifestSHA256 != original.manifestSHA256 {
		return errors.New("verified archive identity changed")
	}
	raw, err := json.Marshal(b.Manifest)
	if err != nil || digest(raw) != b.metadataSHA256 {
		return errors.New("verified candidate metadata changed")
	}
	info, err := original.archive.Stat()
	if err != nil {
		return fmt.Errorf("verified archive descriptor: %w", err)
	}
	if original.snapshot == nil || !sameSnapshot(original.snapshot, info) {
		return errors.New("verified archive source snapshot changed")
	}
	return nil
}

var errNativeMCPOffContentOnlyCandidate = errors.New("native_mcp_off_content_only_candidate")

// Byte verification also serves offline inspection. Stock native lifecycle
// cannot install or select an OFF research build under its ordinary ABI.
func (b *VerifiedBundle) validateLifecycleIdentity() error {
	if err := b.ValidateIdentity(); err != nil {
		return err
	}
	if b.identity.contentOnlyMCPOff {
		return errNativeMCPOffContentOnlyCandidate
	}
	return nil
}

// ustarReader rejects physical extension headers before archive/tar can hide
// or buffer them. Only ordinary USTAR files and exactly two EOF blocks pass.
// This is a bounded header gate, not a second archive extraction/parser API.
type ustarReader struct {
	r          io.Reader
	pending    []byte
	body       int64
	members    int
	declared   int64
	zeroBlocks int
}

func (r *ustarReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.pending) > 0 {
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		return n, nil
	}
	if r.body > 0 {
		if int64(len(p)) > r.body {
			p = p[:r.body]
		}
		n, err := r.r.Read(p)
		r.body -= int64(n)
		return n, err
	}
	var header, zero [512]byte
	if _, err := io.ReadFull(r.r, header[:]); err != nil {
		return 0, err
	}
	if bytes.Equal(header[:], zero[:]) {
		r.zeroBlocks++
		if r.zeroBlocks > 2 {
			return 0, errors.New("extra tar EOF blocks")
		}
		r.pending = header[:]
		return r.Read(p)
	}
	if r.zeroBlocks != 0 {
		return 0, errors.New("member after tar EOF")
	}
	if (header[156] != tar.TypeReg && header[156] != tar.TypeRegA) || string(header[257:263]) != "ustar\x00" || string(header[263:265]) != "00" {
		return 0, errors.New("only regular USTAR headers allowed; extensions rejected")
	}
	size, err := strconv.ParseInt(strings.Trim(string(header[124:136]), " \x00"), 8, 64)
	if err != nil || size < 0 || size > maxDecompressedBytes {
		return 0, errors.New("invalid bounded USTAR size")
	}
	r.members++
	padded := ((size + 511) / 512) * 512
	if r.declared > maxDecompressedBytes-1024-512-padded {
		return 0, errors.New("physical decompressed size limit")
	}
	r.declared += 512 + padded
	if err := checkArchiveBudget(r.members, r.declared+1024); err != nil {
		return 0, err
	}
	r.body = padded
	r.pending = header[:]
	return r.Read(p)
}

type boundedReader struct {
	r      io.Reader
	n, max int64
}

func (r *boundedReader) Read(p []byte) (int, error) {
	remaining := r.max - r.n
	if remaining < 0 {
		return 0, errors.New("decompressed size limit")
	}
	if int64(len(p)) > remaining+1 {
		p = p[:remaining+1]
	}
	n, err := r.r.Read(p)
	r.n += int64(n)
	if r.n > r.max {
		return n, errors.New("decompressed size limit")
	}
	return n, err
}
func hashArchive(f *os.File, size int64) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, size))
	if err != nil {
		return "", err
	}
	if n != size {
		return "", errors.New("archive size changed")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyBundle checks the external pin before parsing, then verifies every
// listed byte and binary. It returns nil on every error, never partial success.
func VerifyBundle(f *os.File, expectedSHA256 string) (*VerifiedBundle, error) {
	if f == nil || !hashPattern.MatchString(expectedSHA256) {
		return nil, errors.New("canonical external bundle SHA256 required")
	}
	initial, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !initial.Mode().IsRegular() || initial.Size() <= 0 || initial.Size() > maxCompressedBytes {
		return nil, errors.New("compressed archive size/type limit")
	}
	got, err := hashArchive(f, initial.Size())
	if err != nil {
		return nil, err
	}
	if got != expectedSHA256 {
		return nil, errors.New("bundle pin mismatch")
	}
	compressed := bufio.NewReader(io.NewSectionReader(f, 0, initial.Size()))
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	gz.Multistream(false)
	if !gz.ModTime.IsZero() || gz.Name != "" || gz.Comment != "" || len(gz.Extra) != 0 {
		return nil, errors.New("noncanonical gzip header")
	}
	decompressed := &boundedReader{r: gz, max: maxDecompressedBytes}
	physical := &ustarReader{r: decompressed}
	tr := tar.NewReader(physical)
	files := map[string]FileRecord{}
	rawEvidence := map[string][]byte{}
	binaries := map[string]binaryMetadata{}
	var rawManifest []byte
	var declared int64 = 1024
	count := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		count++
		if !safePath(h.Name) || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) || h.Linkname != "" || h.Format != tar.FormatUSTAR || len(h.PAXRecords) != 0 || len(h.Xattrs) != 0 || h.Size < 0 || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			return nil, errors.New("unsafe or noncanonical tar member")
		}
		if _, ok := files[h.Name]; ok || (h.Name == "manifest.json" && rawManifest != nil) {
			return nil, errors.New("duplicate tar member")
		}
		if h.Size > maxDecompressedBytes-declared {
			return nil, errors.New("decompressed declared size limit")
		}
		declared += 512 + ((h.Size+511)/512)*512
		if err := checkArchiveBudget(count, declared); err != nil {
			return nil, err
		}
		program := h.Name == "happy" || h.Name == "happy-native"
		evidence := strings.HasPrefix(h.Name, "compatibility/") && strings.HasSuffix(h.Name, ".json")
		if h.Name == "manifest.json" && h.Size > maxManifestBytes || evidence && h.Size > maxEvidenceBytes || program && h.Size > maxProgramBytes {
			return nil, errors.New("metadata/program size limit")
		}
		if h.Name == "manifest.json" || evidence || program {
			raw, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			if int64(len(raw)) != h.Size {
				return nil, errors.New("truncated member")
			}
			switch {
			case h.Name == "manifest.json":
				rawManifest = raw
			case program:
				metadata, err := inspectBinary(raw)
				if err != nil {
					return nil, err
				}
				binaries[h.Name] = metadata
			case evidence:
				if len(rawEvidence) >= maxPredecessors {
					return nil, errors.New("evidence count limit")
				}
				rawEvidence[h.Name] = raw
			}
			if h.Name != "manifest.json" {
				files[h.Name] = FileRecord{Path: h.Name, SHA256: digest(raw), Size: h.Size, Mode: uint32(h.Mode)}
			}
		} else {
			hasher := sha256.New()
			n, err := io.Copy(hasher, tr)
			if err != nil {
				return nil, err
			}
			if n != h.Size {
				return nil, errors.New("truncated member")
			}
			files[h.Name] = FileRecord{Path: h.Name, SHA256: hex.EncodeToString(hasher.Sum(nil)), Size: h.Size, Mode: uint32(h.Mode)}
		}
		if h.Mode < 0 || h.Mode > 0777 {
			return nil, errors.New("invalid tar mode")
		}
		if h.Name == "manifest.json" && h.Mode != 0644 {
			return nil, errors.New("invalid manifest mode")
		}
	}
	if physical.zeroBlocks != 2 {
		return nil, errors.New("missing canonical tar EOF blocks")
	}
	// Reading through gzip EOF verifies its checksum. Any decompressed tail or
	// second gzip stream is rejected rather than hidden by tar's EOF marker.
	n, err := io.Copy(io.Discard, decompressed)
	if err != nil {
		return nil, err
	}
	if n != 0 {
		return nil, errors.New("trailing decompressed data")
	}
	if _, err := compressed.ReadByte(); err != io.EOF {
		return nil, errors.New("trailing compressed data or multiple gzip streams")
	}
	m, err := parseManifest(rawManifest)
	if err != nil {
		return nil, err
	}
	if len(files) != len(m.Files) {
		return nil, errors.New("manifest/member count mismatch")
	}
	for _, want := range m.Files {
		if got, ok := files[want.Path]; !ok || got != want {
			return nil, fmt.Errorf("manifest/member mismatch: %s", want.Path)
		}
	}
	for _, name := range []string{"happy", "happy-native"} {
		if err := checkProgramIdentity(name, binaries[name], m); err != nil {
			return nil, err
		}
	}
	var evidence []CompatibilityEvidence
	var forward *forwardV2Evidence
	if m.Format == restartForwardManifestV2 {
		forward, err = verifyNativeForwardArchive(m, files, rawEvidence)
	} else {
		evidence, err = validateBundledEvidence(m, files, rawEvidence)
	}
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sameSnapshot(initial, after) {
		return nil, errors.New("archive changed during verification")
	}
	got, err = hashArchive(f, initial.Size())
	if err != nil {
		return nil, err
	}
	if got != expectedSHA256 {
		return nil, errors.New("archive changed during verification")
	}
	final, err := f.Stat()
	if err != nil || !sameSnapshot(initial, final) {
		return nil, errors.New("archive changed during verification")
	}
	canonical, _ := json.Marshal(m)
	return &VerifiedBundle{Manifest: m, Archive: f, ArchiveSHA256: got, ArchiveSize: initial.Size(), ManifestSHA256: digest(rawManifest), verified: true, metadataSHA256: digest(canonical), evidence: evidence, forwardEvidence: forward, identity: verifiedArchiveIdentity{archive: f, archiveSHA256: got, archiveSize: initial.Size(), manifestSHA256: digest(rawManifest), snapshot: final, contentOnlyMCPOff: binaries["happy"].contentOnlyMCPOff || binaries["happy-native"].contentOnlyMCPOff}}, nil
}

type bundleSource struct {
	record FileRecord
	path   string
	raw    []byte
}

func verifySource(src bundleSource) ([]byte, error) {
	info, err := os.Lstat(src.path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != src.record.Size {
		return nil, errors.New("input size/type mismatch")
	}
	f, err := os.Open(src.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sameSnapshot(info, opened) {
		return nil, errors.New("input replaced while opening")
	}
	h := sha256.New()
	var raw []byte
	evidence := strings.HasPrefix(src.record.Path, "compatibility/") && strings.HasSuffix(src.record.Path, ".json")
	var n int64
	if evidence {
		if src.record.Size > maxEvidenceBytes {
			return nil, errors.New("evidence size limit")
		}
		raw, err = io.ReadAll(io.TeeReader(io.LimitReader(f, src.record.Size+1), h))
		n = int64(len(raw))
	} else {
		n, err = io.Copy(h, io.LimitReader(f, src.record.Size+1))
	}
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if n != src.record.Size || hex.EncodeToString(h.Sum(nil)) != src.record.SHA256 || !sameSnapshot(opened, after) {
		return nil, errors.New("input hash/size changed")
	}
	return raw, nil
}

type boundedWriter struct {
	w      io.Writer
	n, max int64
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.max-w.n {
		return 0, errors.New("compressed archive size limit")
	}
	n, err := w.w.Write(p)
	w.n += int64(n)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

// BuildBundle validates all input bytes before its first output write. If an
// output/source I/O error occurs during writing the caller must discard output.
// The zero Manifest is returned on every error.
func BuildBundle(in BinaryInventory, releaseID string, sequence uint64, out io.Writer) (Manifest, error) {
	if out == nil {
		return Manifest{}, errors.New("output writer required")
	}
	if err := validateInventory(in); err != nil {
		return Manifest{}, err
	}
	p := in.Product
	m := Manifest{Format: manifestFormat, AdapterABI: 1, ReleaseID: releaseID, ReleaseSequence: sequence, SourceCommit: p.SourceCommit, SourceTree: p.SourceTree, OS: p.OS, Arch: p.Arch, GoVersion: p.GoVersion, ISA: p.ISA, CGOEnabled: p.CGOEnabled, StateReadSchemas: append([]int{}, current19Schemas...), StateWriteCeiling: 19, CLIProfile: cliProfile, Files: []FileRecord{}, UpgradeFrom: []UpgradeFrom{}}
	forward := in.Format == restartForwardInventoryV2
	if in.Format == restartInventoryV2 || in.Format == restartHTTPSInventory || forward {
		selectRestartV2(&m)
		if forward {
			m.Format = restartForwardManifestV2
		}
		if in.Format == restartHTTPSInventory {
			m.Format = restartHTTPSManifest
			m.CLIProfile = restartHTTPSCLI
		}
	}
	sources := make([]bundleSource, 0, len(in.PayloadFiles)+len(in.CompatibilityFiles)+3)
	for i, prog := range []ProgramInventory{in.Product, in.Helper} {
		raw, err := readSource(prog.Path, maxProgramBytes)
		if err != nil {
			return Manifest{}, err
		}
		if digest(raw) != prog.SHA256 {
			return Manifest{}, errors.New("program input hash mismatch")
		}
		metadata, err := inspectBinary(raw)
		if err != nil {
			return Manifest{}, err
		}
		name := "happy"
		if i == 1 {
			name = "happy-native"
		}
		if err := checkProgramIdentity(name, metadata, m); err != nil {
			return Manifest{}, err
		}
		record := FileRecord{Path: name, SHA256: prog.SHA256, Size: int64(len(raw)), Mode: 0755}
		sources = append(sources, bundleSource{record: record, path: prog.Path})
		m.Files = append(m.Files, record)
	}
	rawEvidence := map[string][]byte{}
	files := map[string]FileRecord{}
	for _, group := range [][]InventoryFile{in.PayloadFiles, in.CompatibilityFiles} {
		for _, input := range group {
			record := FileRecord{Path: input.Path, SHA256: input.SHA256, Size: input.Size, Mode: input.Mode}
			source := bundleSource{record: record, path: input.SourcePath}
			raw, err := verifySource(source)
			if err != nil {
				return Manifest{}, fmt.Errorf("%s: %w", input.Path, err)
			}
			if raw != nil {
				rawEvidence[input.Path] = raw
			}
			sources = append(sources, source)
			m.Files = append(m.Files, record)
		}
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	if !forward {
		if err := validateManifest(m); err != nil {
			return Manifest{}, err
		}
	}
	for _, f := range m.Files {
		files[f.Path] = f
	}
	predecessors := append([]Manifest{}, in.Predecessors...)
	sort.Slice(predecessors, func(i, j int) bool { return predecessors[i].ReleaseID < predecessors[j].ReleaseID })
	for _, old := range predecessors {
		if old.ReleaseID == m.ReleaseID || old.ReleaseSequence >= m.ReleaseSequence {
			return Manifest{}, errors.New("predecessor must be a distinct older release")
		}
		name := evidencePath(binaryHash(old), binaryHash(m))
		if forward {
			m.UpgradeFrom = append(m.UpgradeFrom, UpgradeFrom{ReleaseID: old.ReleaseID,
				BinarySHA256: binaryHash(old), CompatibilityEvidenceSHA256: digest(rawEvidence[name])})
			proof, err := verifyNativeForwardArchive(m, files, rawEvidence)
			if err != nil {
				return Manifest{}, err
			}
			if err := checkNativeForwardPredecessor(old, m, *proof); err != nil {
				return Manifest{}, err
			}
			continue
		}
		e, err := bindEvidence(rawEvidence[name], files)
		if err != nil {
			return Manifest{}, err
		}
		if err := ValidateCompatibility(old, m, e); err != nil {
			return Manifest{}, err
		}
		m.UpgradeFrom = append(m.UpgradeFrom, UpgradeFrom{ReleaseID: old.ReleaseID, BinarySHA256: binaryHash(old), CompatibilityEvidenceSHA256: e.binding.rawSHA256})
	}
	if err := validateManifest(m); err != nil {
		return Manifest{}, err
	}
	if !forward {
		if _, err := validateBundledEvidence(m, files, rawEvidence); err != nil {
			return Manifest{}, err
		}
	}
	rawManifest, err := json.Marshal(m)
	if err != nil {
		return Manifest{}, err
	}
	if int64(len(rawManifest)) > maxManifestBytes {
		return Manifest{}, errors.New("manifest size limit")
	}
	var total int64 = 1024 + 512 + ((int64(len(rawManifest))+511)/512)*512
	for _, f := range m.Files {
		total += 512 + ((f.Size+511)/512)*512
	}
	if err := checkArchiveBudget(len(m.Files)+1, total); err != nil {
		return Manifest{}, err
	}
	sources = append(sources, bundleSource{record: FileRecord{Path: "manifest.json", Size: int64(len(rawManifest)), Mode: 0644}, raw: rawManifest})
	sort.Slice(sources, func(i, j int) bool { return sources[i].record.Path < sources[j].record.Path })
	compressed := &boundedWriter{w: out, max: maxCompressedBytes}
	gz := gzip.NewWriter(compressed)
	tw := tar.NewWriter(gz)
	for _, src := range sources {
		h := &tar.Header{Name: src.record.Path, Size: src.record.Size, Mode: int64(src.record.Mode), Typeflag: tar.TypeReg, ModTime: time.Unix(in.SourceDateEpoch, 0).UTC(), Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return Manifest{}, err
		}
		if src.raw != nil {
			if _, err := tw.Write(src.raw); err != nil {
				return Manifest{}, err
			}
			continue
		}
		// Re-open and rehash at the actual write boundary. Path replacement cannot
		// turn an already checked source into a different successful artifact.
		info, err := os.Lstat(src.path)
		if err != nil {
			return Manifest{}, err
		}
		if !info.Mode().IsRegular() || info.Size() != src.record.Size {
			return Manifest{}, errors.New("input changed before output")
		}
		f, err := os.Open(src.path)
		if err != nil {
			return Manifest{}, err
		}
		opened, err := f.Stat()
		if err != nil || !sameSnapshot(info, opened) {
			f.Close()
			return Manifest{}, errors.New("input replaced before output")
		}
		hasher := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(tw, hasher), io.LimitReader(f, src.record.Size+1))
		after, statErr := f.Stat()
		closeErr := f.Close()
		if copyErr != nil {
			return Manifest{}, copyErr
		}
		if statErr != nil {
			return Manifest{}, statErr
		}
		if closeErr != nil {
			return Manifest{}, closeErr
		}
		if n != src.record.Size || hex.EncodeToString(hasher.Sum(nil)) != src.record.SHA256 || !sameSnapshot(opened, after) {
			return Manifest{}, errors.New("input changed during output")
		}
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, err
	}
	if err := gz.Close(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}
