package native

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
)

func hashBytes(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func fixtureManifest() Manifest {
	m := Manifest{Format: "happy-native-linux-v1", AdapterABI: 1, ReleaseID: "release-1", ReleaseSequence: 1, SourceCommit: strings.Repeat("1", 40), SourceTree: strings.Repeat("2", 40), OS: "linux", Arch: "amd64", GoVersion: runtime.Version(), ISA: "v1", CLIProfile: "happy-060bf561-v1", StateReadSchemas: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17}, StateWriteCeiling: 17, UpgradeFrom: []UpgradeFrom{}, Files: []FileRecord{}}
	for _, name := range []string{"happy", "happy-native", "happy.service.in", "README.md", "THIRD_PARTY_NOTICES.md", "docs/rollback.md", "docs/local-identity.md", "docs/password-policy.md", "licenses/test.txt", "core.cdx.json", "web.cdx.json"} {
		mode := uint32(0644)
		if name == "happy" || name == "happy-native" {
			mode = 0755
		}
		content := []byte("x")
		if name == "happy.service.in" {
			content = []byte(unitTemplate)
		}
		m.Files = append(m.Files, FileRecord{Path: name, SHA256: hashBytes(content), Size: int64(len(content)), Mode: mode})
	}
	return m
}

var binaryCache sync.Map

func fixtureBinary(t *testing.T, arch string) []byte {
	t.Helper()
	if b, ok := binaryCache.Load(arch); ok {
		return append([]byte{}, b.([]byte)...)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "synthetic-linux-"+arch)
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", p, "testdata/main.go")
	env := os.Environ()
	for _, kv := range []string{"GOOS=linux", "GOARCH=" + arch, "CGO_ENABLED=0", "GOAMD64=v1", "GOARM64=v8.0", "GOPROXY=off"} {
		key := strings.SplitN(kv, "=", 2)[0] + "="
		filtered := env[:0]
		for _, v := range env {
			if !strings.HasPrefix(v, key) {
				filtered = append(filtered, v)
			}
		}
		env = append(filtered, kv)
	}
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile synthetic fixture (never execute): %v\n%s", err, out)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	binaryCache.Store(arch, b)
	return append([]byte{}, b...)
}
func fixtureInventory(t *testing.T, arch string) BinaryInventory {
	t.Helper()
	dir := t.TempDir()
	b := fixtureBinary(t, arch)
	p := filepath.Join(dir, "program")
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	isa := "v1"
	if arch == "arm64" {
		isa = "v8.0"
	}
	program := ProgramInventory{Path: p, SHA256: hashBytes(b), SourceCommit: strings.Repeat("1", 40), SourceTree: strings.Repeat("2", 40), GoVersion: runtime.Version(), OS: "linux", Arch: arch, ISA: isa, VerificationSHA256: strings.Repeat("d", 64)}
	in := BinaryInventory{Format: "happy-native-inventory-v1", Product: program, Helper: program, SourceDateEpoch: 1234567890, PayloadFiles: []InventoryFile{}, CompatibilityFiles: []InventoryFile{}, Predecessors: []Manifest{}}
	for _, f := range fixtureManifest().Files {
		if f.Path == "happy" || f.Path == "happy-native" {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		raw := []byte("synthetic fixture " + f.Path + "\n")
		if f.Path == "happy.service.in" {
			raw = []byte(unitTemplate)
		}
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		in.PayloadFiles = append(in.PayloadFiles, InventoryFile{Path: f.Path, SourcePath: p, SHA256: hashBytes(raw), Size: int64(len(raw)), Mode: 0644})
	}
	return in
}
func fixtureBundle(t *testing.T, arch string) ([]byte, Manifest) {
	t.Helper()
	var out bytes.Buffer
	m, err := BuildBundle(fixtureInventory(t, arch), "release-1", 1, &out)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), m
}
func verifyBytes(t *testing.T, b []byte, pin string) (*VerifiedBundle, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return VerifyBundle(f, pin)
}

type archiveMember struct {
	h tar.Header
	b []byte
}

func unpack(t *testing.T, b []byte) []archiveMember {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var a []archiveMember
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		a = append(a, archiveMember{*h, raw})
	}
	return a
}
func pack(t *testing.T, a []archiveMember) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, m := range a {
		h := m.h
		if h.Size == 0 {
			h.Size = int64(len(m.b))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(m.b); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// These cases catch traversal, special members, incomplete listings, and skipped pin/hash checks.
func TestBundleRejectsUnsafeMembers(t *testing.T) {
	raw, _ := fixtureBundle(t, "amd64")
	if _, err := verifyBytes(t, raw, hashBytes(raw)); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func([]archiveMember) []archiveMember{
		"absolute":  func(a []archiveMember) []archiveMember { a[0].h.Name = "/happy"; return a },
		"parent":    func(a []archiveMember) []archiveMember { a[0].h.Name = "../happy"; return a },
		"duplicate": func(a []archiveMember) []archiveMember { return append(a, a[0]) },
		"symlink": func(a []archiveMember) []archiveMember {
			a[0].h.Typeflag = tar.TypeSymlink
			a[0].h.Linkname = "happy"
			a[0].h.Size = 0
			a[0].b = nil
			return a
		},
		"hardlink": func(a []archiveMember) []archiveMember {
			a[0].h.Typeflag = tar.TypeLink
			a[0].h.Linkname = "happy"
			a[0].h.Size = 0
			a[0].b = nil
			return a
		},
		"device": func(a []archiveMember) []archiveMember {
			a[0].h.Typeflag = tar.TypeChar
			a[0].h.Size = 0
			a[0].b = nil
			return a
		},
		"fifo": func(a []archiveMember) []archiveMember {
			a[0].h.Typeflag = tar.TypeFifo
			a[0].h.Size = 0
			a[0].b = nil
			return a
		},
		"xattrs": func(a []archiveMember) []archiveMember {
			a[0].h.Format = tar.FormatPAX
			a[0].h.Xattrs = map[string]string{"test": "x"}
			return a
		},
		"missing": func(a []archiveMember) []archiveMember { return a[1:] },
		"extra": func(a []archiveMember) []archiveMember {
			return append(a, archiveMember{tar.Header{Name: "unlisted", Mode: 0644, Typeflag: tar.TypeReg}, []byte("x")})
		},
		"AppleDouble": func(a []archiveMember) []archiveMember { a[0].h.Name = "._happy"; return a },
		"hash":        func(a []archiveMember) []archiveMember { a[0].b[0] ^= 1; return a },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			b := pack(t, edit(unpack(t, raw)))
			if got, err := verifyBytes(t, b, hashBytes(b)); err == nil || got != nil {
				t.Fatal("unsafe archive published success")
			}
		})
	}
	for _, pin := range []string{"", strings.Repeat("f", 64), strings.Repeat("A", 64)} {
		if got, err := verifyBytes(t, raw, pin); err == nil || got != nil {
			t.Fatal("accepted wrong pin")
		}
	}
	// A second gzip stream and bytes hidden after tar EOF must not evade member checks.
	for name, b := range map[string][]byte{"gzip concatenation": append(append([]byte{}, raw...), raw...), "compressed trailing": append(append([]byte{}, raw...), 1)} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyBytes(t, b, hashBytes(b)); err == nil {
				t.Fatal("accepted trailing archive")
			}
		})
	}
}
func TestBundleDeterministicBytesAndSourceIdentity(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	var a, b bytes.Buffer
	if _, err := BuildBundle(in, "repeat", 7, &a); err != nil {
		t.Fatal(err)
	}
	reverse := in
	reverse.PayloadFiles = append([]InventoryFile{}, in.PayloadFiles...)
	sort.Slice(reverse.PayloadFiles, func(i, j int) bool { return reverse.PayloadFiles[i].Path > reverse.PayloadFiles[j].Path })
	if _, err := BuildBundle(reverse, "repeat", 7, &b); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("identical input bytes are nondeterministic")
	}
	gz, err := gzip.NewReader(bytes.NewReader(a.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !gz.ModTime.IsZero() {
		t.Fatal("gzip mtime not zero")
	}
	gz.Close()
	var names []string
	for _, m := range unpack(t, a.Bytes()) {
		names = append(names, m.h.Name)
		if m.h.Uid != 0 || m.h.Gid != 0 || m.h.Uname != "" || m.h.Gname != "" || m.h.ModTime.Unix() != in.SourceDateEpoch || len(m.h.Xattrs) != 0 || len(m.h.PAXRecords) != 0 {
			t.Fatalf("noncanonical tar metadata: %+v", m.h)
		}
	}
	if !sort.StringsAreSorted(names) {
		t.Fatal("members not sorted")
	}
	v, err := verifyBytes(t, a.Bytes(), hashBytes(a.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if v.Archive == nil || v.ArchiveSize != int64(a.Len()) || v.ArchiveSHA256 != hashBytes(a.Bytes()) || v.ManifestSHA256 == "" {
		t.Fatal("source archive identity lost")
	}
	if _, err := v.Archive.Stat(); err != nil {
		t.Fatal(err)
	}
}
func TestBundleBoundsWithoutHugeAllocation(t *testing.T) {
	// Sparse regular file models compressed 1GiB+1 without allocating payload bytes.
	p := filepath.Join(t.TempDir(), "sparse")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate((1 << 30) + 1); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(f, strings.Repeat("a", 64)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("compressed limit not enforced: %v", err)
	}
	cases := []struct {
		name   string
		header tar.Header
	}{{"manifest", tar.Header{Name: "manifest.json", Size: (256 << 10) + 1}}, {"evidence", tar.Header{Name: "compatibility/a.json", Size: (128 << 10) + 1}}, {"program", tar.Header{Name: "happy", Size: (512 << 20) + 1}}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			gz := gzip.NewWriter(&out)
			tw := tar.NewWriter(gz)
			tc.header.Mode = 0644
			tc.header.Typeflag = tar.TypeReg
			if err := tw.WriteHeader(&tc.header); err != nil {
				t.Fatal(err)
			}
			gz.Close()
			if _, err := verifyBytes(t, out.Bytes(), hashBytes(out.Bytes())); err == nil || !strings.Contains(err.Error(), "limit") {
				t.Fatalf("declared member limit not enforced: %v", err)
			}
		})
	}
	if err := checkArchiveBudget(4097, 1); err == nil {
		t.Fatal("accepted member limit")
	}
	if err := checkArchiveBudget(1, (2<<30)+1); err == nil {
		t.Fatal("accepted decompressed limit")
	}
	if err := checkArchiveBudget(4096, 2<<30); err != nil {
		t.Fatal(err)
	}
}
func TestBundleBuilderRejectsInventoryMismatch(t *testing.T) {
	for name, edit := range map[string]func(*BinaryInventory){"hash": func(in *BinaryInventory) { in.Product.SHA256 = strings.Repeat("a", 64) }, "payload hash": func(in *BinaryInventory) { in.PayloadFiles[0].SHA256 = strings.Repeat("a", 64) }, "helper target": func(in *BinaryInventory) { in.Helper.Arch = "arm64"; in.Helper.ISA = "v8.0" }, "verification record": func(in *BinaryInventory) { in.Product.VerificationSHA256 = "" }, "negative epoch": func(in *BinaryInventory) { in.SourceDateEpoch = -1 }, "unlisted evidence": func(in *BinaryInventory) { in.CompatibilityFiles = append(in.CompatibilityFiles, in.PayloadFiles[0]) }} {
		t.Run(name, func(t *testing.T) {
			in := fixtureInventory(t, "amd64")
			edit(&in)
			var b bytes.Buffer
			if m, err := BuildBundle(in, "new", 2, &b); err == nil || !reflect.DeepEqual(m, Manifest{}) || b.Len() != 0 {
				t.Fatal("invalid inputs published bundle")
			}
		})
	}
}

// Build a real raw special header: archive/tar.Writer deliberately ignores a
// caller's conflicting PAX path key, so that would not exercise replacement.
func specialArchive(t *testing.T, original []byte, flag byte) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(original))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	gz.Close()
	var payload []byte
	if flag == tar.TypeXHeader {
		value := "path=README.md\n"
		n := len(value) + 3
		for {
			record := fmt.Sprintf("%d %s", n, value)
			if len(record) == n {
				payload = []byte(record)
				break
			}
			n = len(record)
		}
	} else {
		payload = []byte("README.md\x00")
	}
	var h bytes.Buffer
	tw := tar.NewWriter(&h)
	if err := tw.WriteHeader(&tar.Header{Name: "special", Size: int64(len(payload)), Mode: 0644, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	block := append([]byte{}, h.Bytes()[:512]...)
	block[156] = flag
	for i := 148; i < 156; i++ {
		block[i] = ' '
	}
	sum := 0
	for _, v := range block {
		sum += int(v)
	}
	copy(block[148:156], []byte(fmt.Sprintf("%06o\x00 ", sum)))
	prefix := append(block, payload...)
	prefix = append(prefix, make([]byte, (512-len(payload)%512)%512)...)
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	writer.Write(append(prefix, plain...))
	writer.Close()
	return out.Bytes()
}
func TestBundleRejectsRawPathExtensions(t *testing.T) {
	raw, _ := fixtureBundle(t, "amd64")
	for _, flag := range []byte{tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink} {
		bad := specialArchive(t, raw, flag)
		if _, err := verifyBytes(t, bad, hashBytes(bad)); err == nil {
			t.Fatalf("accepted raw extension %q", flag)
		}
	}
}
func TestManifestRejectsAmbiguousDirectUnmarshal(t *testing.T) {
	raw, _ := json.Marshal(fixtureManifest())
	bad := bytes.Replace(raw, []byte(`"adapterABI":1`), []byte(`"adapterABI":1,"adapterABI":1`), 1)
	var m Manifest
	if err := json.Unmarshal(bad, &m); err == nil {
		t.Fatal("standard consumer silently accepted duplicate metadata")
	}
}
func TestBundleRejectsExtensionBeforeReadingPayload(t *testing.T) {
	raw, _ := fixtureBundle(t, "amd64")
	bad := specialArchive(t, raw, tar.TypeXHeader)
	gz, err := gzip.NewReader(bytes.NewReader(bad))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	guard := &ustarReader{r: gz}
	var header [512]byte
	if _, err := io.ReadFull(guard, header[:]); err == nil {
		t.Fatal("extension header exposed to semantic tar parser")
	}
}

func TestBundleBuilderRejectsAggregateBoundsBeforeInputRead(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	in.PayloadFiles = append(in.PayloadFiles, InventoryFile{Path: "huge", SourcePath: filepath.Join(t.TempDir(), "must-not-open"), SHA256: strings.Repeat("a", 64), Size: 2 << 30, Mode: 0644})
	var out bytes.Buffer
	_, err := BuildBundle(in, "bounded", 1, &out)
	if err == nil || !strings.Contains(err.Error(), "size limit") || out.Len() != 0 {
		t.Fatalf("aggregate not rejected before source access: %v", err)
	}
}
func TestBundlePhysicalMemberAndDecompressedBudgets(t *testing.T) {
	a := make([]archiveMember, 4097)
	for i := range a {
		a[i].h = tar.Header{Name: fmt.Sprintf("f%04d", i), Mode: 0644, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
	}
	b := pack(t, a)
	if _, err := verifyBytes(t, b, hashBytes(b)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("member budget not enforced: %v", err)
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "huge", Size: 2 << 30, Mode: 0644, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	gz.Close()
	if _, err := verifyBytes(t, compressed.Bytes(), hashBytes(compressed.Bytes())); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("decompressed header budget not enforced: %v", err)
	}
}

type failingOutput struct{}

func (failingOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestBundleOutputFailureNeverReturnsManifest(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	m, err := BuildBundle(in, "failure", 1, failingOutput{})
	if err == nil || !reflect.DeepEqual(m, Manifest{}) {
		t.Fatal("output error published success")
	}
}
func TestBundleLeavesArchiveOffsetAndDoesNotExtract(t *testing.T) {
	raw, _ := fixtureBundle(t, "amd64")
	dir := t.TempDir()
	p := filepath.Join(dir, "input.tar.gz")
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Seek(7, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(f, hashBytes(raw)); err != nil {
		t.Fatal(err)
	}
	offset, err := f.Seek(0, io.SeekCurrent)
	if err != nil || offset != 7 {
		t.Fatalf("source offset changed: %d %v", offset, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("verification extracted files")
	}
}

func TestBundleSourceDateEpochUsesUSTARRange(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	in.SourceDateEpoch = 1 << 32
	var out bytes.Buffer
	if _, err := BuildBundle(in, "epoch", 1, &out); err != nil {
		t.Fatalf("valid USTAR epoch rejected: %v", err)
	}
	for _, m := range unpack(t, out.Bytes()) {
		if m.h.ModTime.Unix() != 1<<32 {
			t.Fatal("epoch truncated")
		}
	}
}

type mutatingOutput struct {
	bytes.Buffer
	hook func()
	once sync.Once
}

func (w *mutatingOutput) Write(p []byte) (int, error) { w.once.Do(w.hook); return w.Buffer.Write(p) }
func TestBundleRejectsSourceMutationAtOutput(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	out := &mutatingOutput{hook: func() {
		if err := os.WriteFile(in.Product.Path, []byte("changed after input verification"), 0600); err != nil {
			t.Fatal(err)
		}
	}}
	m, err := BuildBundle(in, "mutation", 1, out)
	if err == nil || !reflect.DeepEqual(m, Manifest{}) {
		t.Fatal("changed source published success")
	}
}
func TestBundleRejectsDecompressedTail(t *testing.T) {
	raw, _ := fixtureBundle(t, "amd64")
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	gz.Close()
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	writer.Write(append(plain, []byte("hidden member after EOF")...))
	writer.Close()
	if _, err := verifyBytes(t, out.Bytes(), hashBytes(out.Bytes())); err == nil {
		t.Fatal("ignored bytes after tar EOF")
	}
}

func TestBundleVerifiedIdentityReusableCheck(t *testing.T) {
	raw, _ := fixtureBundle(t, "amd64")
	v, err := verifyBytes(t, raw, hashBytes(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.ValidateIdentity(); err != nil {
		t.Fatalf("original identity rejected: %v", err)
	}
	var nilBundle *VerifiedBundle
	if nilBundle.ValidateIdentity() == nil {
		t.Fatal("nil verified identity accepted")
	}
	forged := &VerifiedBundle{Manifest: v.Manifest, Archive: v.Archive, ArchiveSHA256: v.ArchiveSHA256, ArchiveSize: v.ArchiveSize, ManifestSHA256: v.ManifestSHA256}
	if forged.ValidateIdentity() == nil {
		t.Fatal("unverified identity accepted")
	}
	copy := *v
	copy.ArchiveSHA256 = strings.Repeat("f", 64)
	if copy.ValidateIdentity() == nil {
		t.Fatal("reusable identity check omitted digest")
	}
	if err := v.Archive.Close(); err != nil {
		t.Fatal(err)
	}
	if v.ValidateIdentity() == nil {
		t.Fatal("closed original descriptor accepted")
	}
}

func TestABI1ManifestRefusesDifferentBuiltinServiceUnit(t *testing.T) {
	m := fixtureManifest()
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = parseManifest(raw); e != nil {
		t.Fatal("exact fixture:", e)
	}
	altered := strings.Replace(unitTemplate, "Restart=no", "Restart=on-failure", 1)
	if altered == unitTemplate {
		t.Fatal("fixture cannot change the unit")
	}
	for i := range m.Files {
		if m.Files[i].Path == "happy.service.in" {
			m.Files[i].Size = int64(len(altered))
			m.Files[i].SHA256 = hashBytes([]byte(altered))
		}
	}
	raw, e = json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = parseManifest(raw); e == nil {
		t.Fatal("ABI1 accepted a self-consistent foreign unit fingerprint")
	}
}
