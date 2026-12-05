package cloudstorage

// This is an isolated contract boundary for Quark's independently installed
// CLI, not a live provider. No process, account, network, or catalog registration
// is enabled by this package. Do not advertise it before qualifying a runtime.

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

const quarkMaxItems = maxCatalogPages * maxPageItems
const quarkMaxLine = 64 << 10

type quarkResult struct {
	Type   string          `json:"type"`
	Action string          `json:"action"`
	Code   *int            `json:"code"`
	Data   json.RawMessage `json:"data"`
}

func quarkIdentifier(id string) bool {
	if len(id) == 0 || len(id) > 512 {
		return false
	}
	for _, part := range strings.Split(id, "|") {
		if !providerID.MatchString(part) {
			return false
		}
	}
	return true
}

func quarkJSONObject(raw []byte, dst any) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > quarkMaxLine || raw[0] != '{' || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !objectSafe(decoder, 0) {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	return json.Unmarshal(raw, dst) == nil
}

// quarkBrowseOutput accepts only the final stdout record for a completed
// --task-dir command. Previews on stdout are never used as authority.
func quarkBrowseOutput(stdout []byte) (quarkResult, error) {
	var output quarkResult
	stdout = bytes.TrimSuffix(stdout, []byte("\n"))
	if bytes.ContainsRune(stdout, '\n') || !quarkJSONObject(stdout, &output) || output.Action != "browse" || output.Type != "result" {
		return quarkResult{}, ErrIncomplete
	}
	if output.Code == nil || *output.Code != 0 {
		return quarkResult{}, ErrProvider
	}
	return output, nil
}

// quarkStagedBytes only accepts absolute paths reported inside the per-command
// stage. The caller must own the stage exclusively, run the vetted CLI in its
// own filesystem namespace, and pass a successful process status. Holding an
// os.Root prevents a symlink from resolving to data outside the stage.
func quarkStagedBytes(stage *os.Root, bucket, path string, limit int64) ([]byte, error) {
	if stage == nil || limit < 0 || !filepath.IsLocal(bucket) || filepath.Clean(bucket) != bucket || !filepath.IsAbs(stage.Name()) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrIncomplete
	}
	rel, err := filepath.Rel(stage.Name(), path)
	if err != nil || !filepath.IsLocal(rel) || filepath.Dir(rel) != bucket {
		return nil, ErrIncomplete
	}
	for name := bucket; name != "."; name = filepath.Dir(name) {
		dir, err := stage.Lstat(name)
		if err != nil || !dir.IsDir() {
			return nil, ErrIncomplete
		}
	}
	info, err := stage.Lstat(rel)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, ErrIncomplete
	}
	file, err := stage.Open(rel)
	if err != nil {
		return nil, ErrIncomplete
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		return nil, ErrIncomplete
	}
	b, err := bounded(file, limit)
	if err != nil || int64(len(b)) != actual.Size() {
		return nil, ErrIncomplete
	}
	return b, nil
}

// quarkBrowseContract consumes the documented browse --all --task-dir form.
// The only authority is the approved folder ID, never a filename or a default
// root. It is an authorized subset, not proof of absence on the account.
func quarkBrowseContract(stage *os.Root, processErr error, stdout []byte, approvedFolder string) (Catalog, error) {
	if !quarkIdentifier(approvedFolder) || approvedFolder == "0" {
		return Catalog{}, ErrScope
	}
	if processErr != nil {
		return Catalog{}, ErrProvider
	}
	result, err := quarkBrowseOutput(stdout)
	if err != nil {
		return Catalog{}, err
	}
	var data struct {
		Path    string `json:"file_path"`
		Parent  string `json:"parent_fid"`
		Count   *int   `json:"count"`
		HasMore *bool  `json:"hasMore"`
	}
	if !quarkJSONObject(result.Data, &data) || data.Parent != approvedFolder ||
		data.Count == nil || *data.Count < 0 || *data.Count > quarkMaxItems || data.HasMore == nil || *data.HasMore ||
		!strings.HasSuffix(data.Path, ".jsonl") {
		return Catalog{}, ErrIncomplete
	}
	return quarkCatalogArtifact(stage, "browse", data.Path, approvedFolder, *data.Count)
}

func quarkCatalogArtifact(stage *os.Root, bucket, path, folder string, count int) (Catalog, error) {
	if count < 0 || count > quarkMaxItems || !strings.HasSuffix(path, ".jsonl") {
		return Catalog{}, ErrIncomplete
	}
	b, err := quarkStagedBytes(stage, bucket, path, maxMetadata)
	if err != nil {
		return Catalog{}, err
	}
	list := Catalog{Coverage: AuthorizedSubset, Entries: make([]Entry, 0, count)}
	if count == 0 {
		if len(b) != 0 {
			return Catalog{}, ErrIncomplete
		}
		return list, nil
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	seen := map[string]bool{}
	for i := 0; i < count; i++ {
		line, tail, more := bytes.Cut(b, []byte("\n"))
		if more != (i+1 < count) {
			return Catalog{}, ErrIncomplete
		}
		b = tail
		var f struct {
			ID     string `json:"fid"`
			Parent string `json:"parent_fid"`
			Name   string `json:"filename"`
			Type   string `json:"file_type"`
			Size   *int64 `json:"size"`
		}
		if !quarkJSONObject(line, &f) || !quarkIdentifier(f.ID) || f.ID == "0" || f.ID == folder ||
			f.Parent != folder || !safeName(f.Name) {
			return Catalog{}, ErrIncomplete
		}
		fingerprint := f.ID[strings.LastIndexByte(f.ID, '|')+1:]
		if seen[fingerprint] {
			return Catalog{}, ErrIncomplete
		}
		seen[fingerprint] = true
		x := Entry{ID: f.ID, Name: f.Name}
		switch f.Type {
		case "0":
			x.Kind = KindFolder
		case "1":
			if f.Size == nil || *f.Size < 0 {
				return Catalog{}, ErrIncomplete
			}
			x.Kind, x.Bytes = KindBinary, *f.Size
		default:
			return Catalog{}, ErrIncomplete
		}
		list.Entries = append(list.Entries, x)
	}
	return list, nil
}
