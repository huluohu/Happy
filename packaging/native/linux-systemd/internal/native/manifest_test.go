package native

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// Removing any closed-field, numeric, identifier or profile guard must fail here.
func TestManifestRejectsUnsafeOrAmbiguousInput(t *testing.T) {
	m := fixtureManifest()
	raw, _ := json.Marshal(m)
	if _, err := parseManifest(raw); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"duplicate":         bytes.Replace(raw, []byte(`"adapterABI":1`), []byte(`"adapterABI":1,"adapterABI":1`), 1),
		"unknown":           bytes.Replace(raw, []byte(`"adapterABI":1`), []byte(`"adapterABI":1,"unknown":1`), 1),
		"case alias":        bytes.Replace(raw, []byte(`"adapterABI":1`), []byte(`"AdapterABI":1`), 1),
		"nested duplicate":  bytes.Replace(raw, []byte(`"size":1`), []byte(`"size":1,"size":1`), 1),
		"fraction sequence": bytes.Replace(raw, []byte(`"releaseSequence":1`), []byte(`"releaseSequence":1.5`), 1),
		"trailing value":    append(append([]byte{}, raw...), []byte(` {}`)...),
		"oversize":          bytes.Repeat([]byte(" "), (256<<10)+1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseManifest(input); err == nil {
				t.Fatal("accepted unsafe JSON")
			}
		})
	}
	edits := map[string]func(*Manifest){
		"empty id": func(m *Manifest) { m.ReleaseID = "" }, "parent id": func(m *Manifest) { m.ReleaseID = "a..b" },
		"slash id": func(m *Manifest) { m.ReleaseID = "a/b" }, "unicode id": func(m *Manifest) { m.ReleaseID = "版本" },
		"long id":       func(m *Manifest) { m.ReleaseID = strings.Repeat("a", 65) },
		"zero sequence": func(m *Manifest) { m.ReleaseSequence = 0 }, "large sequence": func(m *Manifest) { m.ReleaseSequence = 1 << 53 },
		"hash": func(m *Manifest) { m.Files[0].SHA256 = "bad" }, "uppercase hash": func(m *Manifest) { m.Files[0].SHA256 = strings.Repeat("A", 64) },
		"commit": func(m *Manifest) { m.SourceCommit = "bad" }, "tree": func(m *Manifest) { m.SourceTree = "bad" },
		"cgo": func(m *Manifest) { m.CGOEnabled = true }, "os": func(m *Manifest) { m.OS = "darwin" },
		"arch": func(m *Manifest) { m.Arch = "386" }, "isa": func(m *Manifest) { m.ISA = "v3" },
		"abi": func(m *Manifest) { m.AdapterABI = 2 }, "profile": func(m *Manifest) { m.CLIProfile = "future" },
		"format": func(m *Manifest) { m.Format = "future" }, "ceiling": func(m *Manifest) { m.StateWriteCeiling = 18 },
		"13":             func(m *Manifest) { m.StateReadSchemas = append(m.StateReadSchemas, 13) },
		"14":             func(m *Manifest) { m.StateReadSchemas = append(m.StateReadSchemas, 14) },
		"15":             func(m *Manifest) { m.StateReadSchemas = append(m.StateReadSchemas, 15) },
		"omitted17":      func(m *Manifest) { m.StateReadSchemas = m.StateReadSchemas[:13] },
		"manifest cycle": func(m *Manifest) { m.Files[0].Path = "manifest.json" },
		"duplicate file": func(m *Manifest) { m.Files = append(m.Files, m.Files[0]) },
		"unsafe member":  func(m *Manifest) { m.Files[0].Path = "../happy" },
		"mode":           func(m *Manifest) { m.Files[0].Mode = 04755 },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			m := fixtureManifest()
			edit(&m)
			b, _ := json.Marshal(m)
			if _, err := parseManifest(b); err == nil {
				t.Fatal("accepted invalid manifest")
			}
		})
	}
}

func TestManifestInventoryClosedJSON(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	raw, _ := json.Marshal(in)
	if _, err := parseInventory(raw); err != nil {
		t.Fatal(err)
	}
	for _, oldnew := range [][2]string{{`"format":`, `"Format":`}, {`"path":`, `"path":"x","path":`}, {`"cgoEnabled":`, `"unexpected":true,"cgoEnabled":`}} {
		bad := bytes.Replace(raw, []byte(oldnew[0]), []byte(oldnew[1]), 1)
		if _, err := parseInventory(bad); err == nil {
			t.Fatal("accepted ambiguous inventory")
		}
	}
}

func TestManifestExactIdentifierSequenceAndByteBounds(t *testing.T) {
	m := fixtureManifest()
	m.ReleaseID = strings.Repeat("a", 64)
	m.ReleaseSequence = (1 << 53) - 1
	raw, _ := json.Marshal(m)
	padded := append(raw, bytes.Repeat([]byte(" "), (256<<10)-len(raw))...)
	if _, err := parseManifest(padded); err != nil {
		t.Fatal(err)
	}
	if _, err := parseManifest(append(padded, ' ')); err == nil {
		t.Fatal("accepted byte over manifest limit")
	}
	for _, bad := range [][]byte{bytes.Replace(raw, []byte(`"cgoEnabled":false,`), nil, 1), bytes.Replace(raw, []byte(`"upgradeFrom":[]`), []byte(`"upgradeFrom":null`), 1)} {
		if _, err := parseManifest(bad); err == nil {
			t.Fatal("omitted/null required field accepted")
		}
	}
}

func TestManifestInventoryHasIndependentByteBudget(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	for i := 1; i <= 3; i++ {
		old := fixtureManifest()
		old.ReleaseID = fmt.Sprintf("old-%d", i)
		old.ReleaseSequence = uint64(i)
		for j := range old.Files {
			if old.Files[j].Path == "happy" {
				old.Files[j].SHA256 = fmt.Sprintf("%064x", i)
			}
		}
		for j := 0; j < 400; j++ {
			old.Files = append(old.Files, FileRecord{Path: "docs/" + strings.Repeat("a", 120) + fmt.Sprintf("/extra-%04d", j), SHA256: hashBytes([]byte("x")), Size: 1, Mode: 0644})
		}
		one, _ := json.Marshal(old)
		if len(one) > 256<<10 {
			t.Fatal("fixture predecessor exceeds its own budget")
		}
		in.Predecessors = append(in.Predecessors, old)
	}
	raw, _ := json.Marshal(in)
	if len(raw) <= 256<<10 {
		t.Fatal("fixture does not exceed old shared cap")
	}
	t.Run("larger aggregate is valid", func(t *testing.T) {
		if _, err := parseInventory(raw); err != nil {
			t.Fatalf("valid larger inventory rejected: %v", err)
		}
	})
	t.Run("exact 16MiB", func(t *testing.T) {
		padded := append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), (16<<20)-len(raw))...)
		if _, err := parseInventory(padded); err != nil {
			t.Fatalf("exact inventory byte budget rejected: %v", err)
		}
	})
	t.Run("16MiB plus one", func(t *testing.T) {
		padded := append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), (16<<20)+1-len(raw))...)
		if _, err := parseInventory(padded); err == nil {
			t.Fatal("inventory byte limit not enforced")
		}
	})
}
func TestManifestInventoryKeepsEmbeddedManifestBound(t *testing.T) {
	in := fixtureInventory(t, "amd64")
	in.Predecessors = []Manifest{fixtureManifest()}
	raw, _ := json.Marshal(in)
	oversized := bytes.Replace(raw, []byte(`"predecessors":[{`), append([]byte(`"predecessors":[{`), bytes.Repeat([]byte(" "), 256<<10)...), 1)
	if _, err := parseInventory(oversized); err == nil {
		t.Fatal("raw embedded manifest budget widened with inventory")
	}
	old := fixtureManifest()
	for j := 0; j < 1100; j++ {
		old.Files = append(old.Files, FileRecord{Path: "docs/" + strings.Repeat("a", 120) + fmt.Sprintf("/extra-%04d", j), SHA256: hashBytes([]byte("x")), Size: 1, Mode: 0644})
	}
	encoded, _ := json.Marshal(old)
	if len(encoded) <= 256<<10 {
		t.Fatal("oversized typed predecessor fixture too small")
	}
	in.Predecessors = []Manifest{old}
	var out bytes.Buffer
	if _, err := BuildBundle(in, "next", 2, &out); err == nil || !strings.Contains(err.Error(), "manifest JSON size limit") || out.Len() != 0 {
		t.Fatalf("typed predecessor budget not enforced: %v", err)
	}
}

// No source files exist: the 33-document limit must be enforced on metadata
// before reading either program or retaining any evidence bytes.
func TestManifestInventoryRejectsEvidenceCountBeforeSourceIO(t *testing.T) {
	dir := t.TempDir()
	m := fixtureManifest()
	p := ProgramInventory{Path: filepath.Join(dir, "missing-program"), SHA256: strings.Repeat("a", 64), SourceCommit: m.SourceCommit, SourceTree: m.SourceTree, GoVersion: m.GoVersion, OS: m.OS, Arch: m.Arch, ISA: m.ISA, VerificationSHA256: strings.Repeat("b", 64)}
	in := BinaryInventory{Format: "happy-native-inventory-v1", Product: p, Helper: p, PayloadFiles: []InventoryFile{}, CompatibilityFiles: []InventoryFile{}, Predecessors: []Manifest{}, SourceDateEpoch: 0}
	for _, f := range m.Files {
		if f.Path == "happy" || f.Path == "happy-native" {
			continue
		}
		in.PayloadFiles = append(in.PayloadFiles, InventoryFile{Path: f.Path, SourcePath: filepath.Join(dir, "missing-payload"), SHA256: f.SHA256, Size: f.Size, Mode: f.Mode})
	}
	for i := 0; i < 32; i++ {
		in.CompatibilityFiles = append(in.CompatibilityFiles, InventoryFile{Path: fmt.Sprintf("compatibility/%064x/%064x.json", 1, i+1), SourcePath: filepath.Join(dir, "missing-evidence"), SHA256: strings.Repeat("c", 64), Size: 1, Mode: 0644})
	}
	if err := validateInventory(in); err != nil {
		t.Fatalf("32 evidence records rejected by metadata validation: %v", err)
	}
	extra := in.CompatibilityFiles[0]
	extra.Path = fmt.Sprintf("compatibility/%064x/%064x.json", 1, 33)
	in.CompatibilityFiles = append(in.CompatibilityFiles, extra)
	var out bytes.Buffer
	if _, err := BuildBundle(in, "bounded", 1, &out); err == nil || !strings.Contains(err.Error(), "evidence document count limit") || out.Len() != 0 {
		t.Fatalf("33 evidence documents not rejected before source I/O: %v", err)
	}
	raw, _ := json.Marshal(in)
	if _, err := parseInventory(raw); err == nil || !strings.Contains(err.Error(), "evidence document count limit") {
		t.Fatalf("JSON inventory did not enforce evidence limit: %v", err)
	}
}
