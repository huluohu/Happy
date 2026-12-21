// Package native verifies release artifacts without extracting, installing or
// executing them. Integrity and reviewed metadata do not establish provenance
// or prove that a compatibility runner actually executed.
package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	manifestFormat              = "happy-native-linux-v1"
	inventoryFormat             = "happy-native-inventory-v1"
	cliProfile                  = "happy-060bf561-v1"
	maxManifestBytes     int64  = 256 << 10
	maxInventoryBytes    int64  = 16 << 20
	maxEvidenceBytes     int64  = 128 << 10
	maxCompressedBytes   int64  = 1 << 30
	maxDecompressedBytes int64  = 2 << 30
	maxProgramBytes      int64  = 512 << 20
	maxMembers                  = 4096
	maxPredecessors             = 32
	maxSequence          uint64 = (1 << 53) - 1
)

// Manifest is the closed, versioned release identity. Files excludes itself.
type Manifest struct {
	Format            string        `json:"format"`
	AdapterABI        int           `json:"adapterABI"`
	ReleaseID         string        `json:"releaseId"`
	ReleaseSequence   uint64        `json:"releaseSequence"`
	SourceCommit      string        `json:"sourceCommit"`
	SourceTree        string        `json:"sourceTree"`
	OS                string        `json:"os"`
	Arch              string        `json:"arch"`
	GoVersion         string        `json:"goVersion"`
	ISA               string        `json:"isa"`
	CGOEnabled        bool          `json:"cgoEnabled"`
	StateReadSchemas  []int         `json:"stateReadSchemas"`
	StateWriteCeiling int           `json:"stateWriteCeiling"`
	CLIProfile        string        `json:"cliProfile"`
	Files             []FileRecord  `json:"files"`
	UpgradeFrom       []UpgradeFrom `json:"upgradeFrom"`
}
type FileRecord struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
}
type UpgradeFrom struct {
	ReleaseID                   string `json:"releaseId"`
	BinarySHA256                string `json:"binarySHA256"`
	CompatibilityEvidenceSHA256 string `json:"compatibilityEvidenceSHA256"`
}

// BinaryInventory is trusted build input, not an execution or source proof.
// Program Path and InventoryFile SourcePath are local read-only source paths.
// InventoryFile Path is the final archive member name.
type BinaryInventory struct {
	Format             string           `json:"format"`
	Product            ProgramInventory `json:"product"`
	Helper             ProgramInventory `json:"helper"`
	PayloadFiles       []InventoryFile  `json:"payloadFiles"`
	CompatibilityFiles []InventoryFile  `json:"compatibilityFiles"`
	SourceDateEpoch    int64            `json:"sourceDateEpoch"`
	Predecessors       []Manifest       `json:"predecessors"`
}
type ProgramInventory struct {
	Path               string `json:"path"`
	SHA256             string `json:"sha256"`
	SourceCommit       string `json:"sourceCommit"`
	SourceTree         string `json:"sourceTree"`
	GoVersion          string `json:"goVersion"`
	OS                 string `json:"os"`
	Arch               string `json:"arch"`
	ISA                string `json:"isa"`
	CGOEnabled         bool   `json:"cgoEnabled"`
	VerificationSHA256 string `json:"verificationSHA256"`
}
type InventoryFile struct {
	Path       string `json:"path"`
	SourcePath string `json:"sourcePath"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Mode       uint32 `json:"mode"`
}

var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var gitPattern = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var goPattern = regexp.MustCompile(`^go[0-9]+\.[0-9]+(\.[0-9]+)?$`)

// Exact ordered capability tuples. Legacy manifests remain valid predecessors.
var legacy17Schemas = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17}
var current18Schemas = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18}

// The token walk uses exact JSON tags. encoding/json alone accepts case aliases
// and repeated keys, even when DisallowUnknownFields is enabled.
func decodeClosed(raw []byte, limit int64, out any) error {
	if int64(len(raw)) > limit || !utf8.Valid(raw) {
		return errors.New("JSON size or UTF-8 invalid")
	}
	typ := reflect.TypeOf(out)
	if typ == nil || typ.Kind() != reflect.Pointer {
		return errors.New("JSON destination must be pointer")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := walkJSON(d, typ.Elem(), 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON value")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out)
}
func walkJSON(d *json.Decoder, typ reflect.Type, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting limit")
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return errors.New("null is not a metadata value")
	}
	switch typ.Kind() {
	case reflect.Struct:
		if tok != json.Delim('{') {
			return errors.New("expected JSON object")
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.PkgPath != "" {
				continue
			}
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			if tag != "" && tag != "-" {
				fields[tag] = f.Type
			}
		}
		seen := map[string]bool{}
		for d.More() {
			keyToken, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("invalid object key")
			}
			ft, ok := fields[key]
			if !ok {
				return fmt.Errorf("unknown or case-alias JSON field %q", key)
			}
			if seen[key] {
				return fmt.Errorf("duplicate JSON field %q", key)
			}
			seen[key] = true
			if err := walkJSON(d, ft, depth+1); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
		// All public fields are required, including false, zero and empty arrays.
		if len(seen) != len(fields) {
			return errors.New("missing required JSON field")
		}
	case reflect.Slice:
		if tok != json.Delim('[') {
			return errors.New("expected JSON array")
		}
		count := 0
		for d.More() {
			count++
			if count > maxMembers {
				return errors.New("JSON array member limit")
			}
			if err := walkJSON(d, typ.Elem(), depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	case reflect.String:
		if _, ok := tok.(string); !ok {
			return errors.New("expected JSON string")
		}
	case reflect.Bool:
		if _, ok := tok.(bool); !ok {
			return errors.New("expected JSON boolean")
		}
	case reflect.Int, reflect.Int64, reflect.Uint32, reflect.Uint64:
		if _, ok := tok.(json.Number); !ok {
			return errors.New("expected JSON number")
		}
	default:
		return errors.New("unsupported metadata type")
	}
	return nil
}
func parseManifest(raw []byte) (Manifest, error) {
	var m Manifest
	if err := decodeClosed(raw, maxManifestBytes, &m); err != nil {
		return Manifest{}, err
	}
	if err := validateManifest(m); err != nil {
		return Manifest{}, err
	}
	if m.AdapterABI == 2 {
		canonical, e := json.Marshal(m)
		if e != nil || !bytes.Equal(raw, canonical) {
			return Manifest{}, errors.New("native_restart_noncanonical_manifest")
		}
	}
	return m, nil
}

// ReadInventory is the build-time input boundary. It preserves the exact closed
// schema parser and its independent embedded-manifest limits; it never builds,
// executes a program or accesses a controller host.
func ReadInventory(r io.Reader) (BinaryInventory, error) {
	if r == nil {
		return BinaryInventory{}, errors.New("inventory reader required")
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxInventoryBytes+1))
	if err != nil {
		return BinaryInventory{}, err
	}
	return parseInventory(raw)
}

func parseInventory(raw []byte) (BinaryInventory, error) {
	var in BinaryInventory
	if err := decodeClosed(raw, maxInventoryBytes, &in); err != nil {
		return BinaryInventory{}, err
	}
	if err := validateInventory(in); err != nil {
		return BinaryInventory{}, err
	}
	return in, nil
}
func validID(s string) bool { return idPattern.MatchString(s) && !strings.Contains(s, "..") }
func safePath(s string) bool {
	if s == "" || len(s) > 255 || path.IsAbs(s) || path.Clean(s) != s || !ustarPath(s) {
		return false
	}
	for _, c := range []byte(s) {
		if c < 33 || c > 126 || c == '\\' || c == ':' {
			return false
		}
	}
	for _, part := range strings.Split(s, "/") {
		if part == "" || part == "." || part == ".." || strings.HasPrefix(part, "._") || part == ".DS_Store" {
			return false
		}
	}
	return true
}

// USTAR can split only at a slash, with a 155-byte prefix and 100-byte name.
func ustarPath(s string) bool {
	if len(s) <= 100 {
		return true
	}
	for i, c := range []byte(s) {
		if c == '/' && i <= 155 && len(s)-i-1 <= 100 {
			return true
		}
	}
	return false
}

// Strict unmarshaling protects consumers that use encoding/json directly too.
func (m *Manifest) UnmarshalJSON(raw []byte) error {
	*m = Manifest{}
	type plain Manifest
	var v plain
	if err := decodeClosed(raw, maxManifestBytes, &v); err != nil {
		return err
	}
	if err := validateManifest(Manifest(v)); err != nil {
		return err
	}
	*m = Manifest(v)
	return nil
}
func (in *BinaryInventory) UnmarshalJSON(raw []byte) error {
	*in = BinaryInventory{}
	type plain BinaryInventory
	var v plain
	if err := decodeClosed(raw, maxInventoryBytes, &v); err != nil {
		return err
	}
	if err := validateInventory(BinaryInventory(v)); err != nil {
		return err
	}
	*in = BinaryInventory(v)
	return nil
}
func validateTarget(os, arch, isa, goVersion string, cgo bool) error {
	if os != "linux" || cgo || !goPattern.MatchString(goVersion) {
		return errors.New("unsupported OS, CGO or Go version")
	}
	if !((arch == "amd64" && isa == "v1") || (arch == "arm64" && isa == "v8.0")) {
		return errors.New("unsupported architecture/ISA")
	}
	return nil
}
func validateFile(f FileRecord) error {
	if !safePath(f.Path) || f.Path == "manifest.json" || !hashPattern.MatchString(f.SHA256) || f.Size < 0 {
		return errors.New("invalid file record")
	}
	program := f.Path == "happy" || f.Path == "happy-native"
	if program {
		if f.Mode != 0755 || f.Size == 0 || f.Size > maxProgramBytes {
			return errors.New("invalid program size or mode")
		}
	} else if f.Mode != 0644 {
		return errors.New("invalid payload mode")
	}
	if strings.HasPrefix(f.Path, "compatibility/") && strings.HasSuffix(f.Path, ".json") && f.Size > maxEvidenceBytes {
		return errors.New("compatibility evidence size limit")
	}
	return nil
}
func validateManifest(m Manifest) error {
	v1 := m.Format == manifestFormat && m.AdapterABI == 1 && m.CLIProfile == cliProfile
	httpV2 := m.Format == restartManifestV2 && m.CLIProfile == restartCLIV2 && m.ReleaseID == "candidate-v2-"+m.SourceCommit
	tlsV2 := m.Format == restartHTTPSManifest && m.CLIProfile == restartHTTPSCLI && m.ReleaseID == "candidate-https-v2-"+m.SourceCommit
	freshV2 := (httpV2 || tlsV2) && m.ReleaseSequence == 1 && len(m.UpgradeFrom) == 0
	forwardV2 := m.Format == restartForwardManifestV2 && m.CLIProfile == restartCLIV2 &&
		m.ReleaseID == "forward-v2-"+m.SourceCommit && m.ReleaseSequence > 1 && len(m.UpgradeFrom) == 1
	v2 := m.AdapterABI == 2 && (freshV2 || forwardV2)
	template := releaseTemplate(m)
	if (!v1 && !v2) || !validID(m.ReleaseID) || m.ReleaseSequence == 0 || m.ReleaseSequence > maxSequence {
		return errors.New("unsupported manifest identity")
	}
	if !gitPattern.MatchString(m.SourceCommit) || !gitPattern.MatchString(m.SourceTree) {
		return errors.New("unsupported source/profile")
	}
	if err := validateTarget(m.OS, m.Arch, m.ISA, m.GoVersion, m.CGOEnabled); err != nil {
		return err
	}
	legacy := m.StateWriteCeiling == 17 && reflect.DeepEqual(m.StateReadSchemas, legacy17Schemas)
	current := m.StateWriteCeiling == 18 && reflect.DeepEqual(m.StateReadSchemas, current18Schemas)
	files := m.StateWriteCeiling == 19 && reflect.DeepEqual(m.StateReadSchemas, current19Schemas)
	if (v1 && !legacy && !current && !files) || (v2 && (m.StateWriteCeiling != 36 || !reflect.DeepEqual(m.StateReadSchemas, restartSchemasV2))) {
		return errors.New("unsupported state schema contract")
	}
	if len(m.Files) == 0 || len(m.Files) >= maxMembers || m.Files == nil || m.UpgradeFrom == nil || len(m.UpgradeFrom) > maxPredecessors {
		return errors.New("invalid file or predecessor count")
	}
	names := map[string]bool{}
	var total int64 = 1024
	for _, f := range m.Files {
		if err := validateFile(f); err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
		if names[f.Path] {
			return errors.New("duplicate manifest member")
		}
		names[f.Path] = true
		// Each profile is bound to its built-in template. An archive that
		// describes different template bytes is not this installer ABI
		// even if all of its supplied metadata and member hashes agree.
		if f.Path == "happy.service.in" && (f.Mode != 0644 || f.Size != int64(len(template)) ||
			f.SHA256 != digest([]byte(template))) {
			return errors.New("native profile template differs from built-in service unit")
		}
		if f.Size > maxDecompressedBytes-total {
			return errors.New("decompressed size limit")
		}
		total += 512 + ((f.Size+511)/512)*512
		if err := checkArchiveBudget(len(m.Files)+1, total); err != nil {
			return err
		}
	}
	for _, name := range []string{"happy", "happy-native", "happy.service.in", "README.md", "THIRD_PARTY_NOTICES.md", "docs/rollback.md", "docs/local-identity.md", "docs/password-policy.md", "core.cdx.json", "web.cdx.json"} {
		if !names[name] {
			return fmt.Errorf("missing required payload %s", name)
		}
	}
	license := false
	for n := range names {
		license = license || strings.HasPrefix(n, "licenses/")
	}
	if !license {
		return errors.New("missing licenses")
	}
	ids := map[string]bool{}
	hashes := map[string]bool{}
	for _, u := range m.UpgradeFrom {
		if !validID(u.ReleaseID) || u.ReleaseID == m.ReleaseID || !hashPattern.MatchString(u.BinarySHA256) || !hashPattern.MatchString(u.CompatibilityEvidenceSHA256) || ids[u.ReleaseID] || hashes[u.BinarySHA256] {
			return errors.New("ambiguous upgrade identity")
		}
		ids[u.ReleaseID] = true
		hashes[u.BinarySHA256] = true
	}
	return nil
}
func validateInventory(in BinaryInventory) error {
	v2 := (in.Format == restartInventoryV2 || in.Format == restartHTTPSInventory) && len(in.Predecessors) == 0 && len(in.CompatibilityFiles) == 0
	forward := in.Format == restartForwardInventoryV2 && len(in.Predecessors) == 1 && len(in.CompatibilityFiles) > 0
	if (!v2 && !forward && in.Format != inventoryFormat) || in.SourceDateEpoch < 0 || in.SourceDateEpoch > (1<<33)-1 || len(in.Predecessors) > maxPredecessors {
		return errors.New("unsupported inventory or epoch")
	}
	for _, p := range []ProgramInventory{in.Product, in.Helper} {
		if p.Path == "" || !hashPattern.MatchString(p.SHA256) || !hashPattern.MatchString(p.VerificationSHA256) || !gitPattern.MatchString(p.SourceCommit) || !gitPattern.MatchString(p.SourceTree) {
			return errors.New("invalid program inventory")
		}
		if err := validateTarget(p.OS, p.Arch, p.ISA, p.GoVersion, p.CGOEnabled); err != nil {
			return err
		}
	}
	a, b := in.Product, in.Helper
	if a.OS != b.OS || a.Arch != b.Arch || a.ISA != b.ISA || a.GoVersion != b.GoVersion || a.SourceCommit != b.SourceCommit || a.SourceTree != b.SourceTree {
		return errors.New("product/helper build identity disagreement")
	}
	names := map[string]bool{"happy": true, "happy-native": true, "manifest.json": true}
	count := 3
	var total int64 = 1024 + 3*512
	for _, group := range [][]InventoryFile{in.PayloadFiles, in.CompatibilityFiles} {
		for _, f := range group {
			if f.SourcePath == "" || names[f.Path] {
				return errors.New("duplicate or missing inventory source")
			}
			if err := validateFile(FileRecord{Path: f.Path, SHA256: f.SHA256, Size: f.Size, Mode: f.Mode}); err != nil {
				return err
			}
			if f.Size > maxDecompressedBytes-total {
				return errors.New("archive decompressed size limit")
			}
			total += 512 + ((f.Size+511)/512)*512
			count++
			if err := checkArchiveBudget(count, total); err != nil {
				return err
			}
			names[f.Path] = true
		}
	}
	for _, f := range in.PayloadFiles {
		if strings.HasPrefix(f.Path, "compatibility/") {
			return errors.New("evidence cannot be a payload input")
		}
	}
	evidenceDocuments := 0
	for _, f := range in.CompatibilityFiles {
		if !strings.HasPrefix(f.Path, "compatibility/") {
			return errors.New("compatibility file outside namespace")
		}
		if strings.HasSuffix(f.Path, ".json") {
			evidenceDocuments++
			if evidenceDocuments > maxPredecessors {
				return errors.New("evidence document count limit")
			}
		}
	}
	ids := map[string]bool{}
	seqs := map[uint64]bool{}
	hashes := map[string]bool{}
	for _, old := range in.Predecessors {
		if err := validateManifest(old); err != nil {
			return err
		}
		encoded, err := json.Marshal(old)
		if err != nil {
			return err
		}
		if int64(len(encoded)) > maxManifestBytes {
			return errors.New("embedded predecessor manifest JSON size limit")
		}
		h := binaryHash(old)
		profile := cliProfile
		if forward {
			profile = restartCLIV2
		}
		if old.Arch != a.Arch || old.CLIProfile != profile || ids[old.ReleaseID] || seqs[old.ReleaseSequence] || hashes[h] {
			return errors.New("ambiguous predecessor identity")
		}
		ids[old.ReleaseID] = true
		seqs[old.ReleaseSequence] = true
		hashes[h] = true
	}
	return nil
}
func binaryHash(m Manifest) string {
	for _, f := range m.Files {
		if f.Path == "happy" {
			return f.SHA256
		}
	}
	return ""
}
func checkArchiveBudget(count int, total int64) error {
	if count > maxMembers || total > maxDecompressedBytes || total < 0 {
		return errors.New("archive member/decompressed size limit")
	}
	return nil
}

var current19Schemas = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19}
