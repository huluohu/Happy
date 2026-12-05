package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"io"
	"os"
	"path"
	"strings"
)

// Exact linux/amd64 content obtained from the Dockerfile's immutable Debian index.
// Config + ordered compressed layer pins bind all bytes, independently of tag names.
const baseConfigPin = "sha256:394ffa2d2ac8f5c9f45148f22bad3587429bceb19c93b88e8595f1e3f7892853"
const baseLayerPin = "sha256:6fc242d221a673263eabd14a9ad9584d3177c96e5cb504c891497338e2f912f5"

func validatePinnedBase(img v1.Image) error {
	c, e := img.ConfigFile()
	if e != nil {
		return e
	}
	if c.OS != "linux" || c.Architecture != "amd64" {
		return errors.New("wrong base platform")
	}
	h, e := img.ConfigName()
	if e != nil {
		return e
	}
	if h.String() != baseConfigPin {
		return errors.New("base config pin mismatch")
	}
	layers, e := img.Layers()
	if e != nil {
		return e
	}
	if len(layers) != 1 {
		return errors.New("base layer count mismatch")
	}
	h, e = layers[0].Digest()
	if e != nil {
		return e
	}
	if h.String() != baseLayerPin {
		return errors.New("base layer pin mismatch")
	}
	return nil
}

type runtimeFile struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Mode   string `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
}
type runtimeManifest struct {
	Revision string                 `json:"source_revision"`
	Files    map[string]runtimeFile `json:"files"`
	Data     struct {
		Path string `json:"path"`
		UID  int    `json:"uid"`
		GID  int    `json:"gid"`
		Mode string `json:"mode"`
	} `json:"data_directory"`
	CA     string `json:"CA_source"`
	Tested bool   `json:"container_runtime_tested"`
}

func cleanRuntimePath(n string) bool {
	for _, component := range strings.Split(n, "/") {
		if strings.HasPrefix(component, ".wh.") {
			return false
		}
	}
	return n != "" && n != "." && !strings.HasPrefix(n, "/") && path.Clean(n) == n && !strings.Contains(n, "\\") && !strings.HasPrefix(n, "../")
}
func runtimeEntryPolicy(h *tar.Header) error {
	// A single trailing slash is the standard tar spelling for directories.
	// Normalize only that spelling, never clean traversal or repeated separators.
	if h.Typeflag == tar.TypeDir && strings.HasSuffix(h.Name, "/") {
		h.Name = strings.TrimSuffix(h.Name, "/")
	}
	if !cleanRuntimePath(h.Name) || h.Linkname != "" || len(h.PAXRecords) != 0 || h.Mode&07000 != 0 {
		return errors.New("runtime entry path or metadata forbidden")
	}
	if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
		return errors.New("runtime entry type forbidden")
	}
	return nil
}
func validateRuntimeLayer(layerPath, manifestPath, revision string) error {
	// Scan member kinds before consulting a supplied manifest; no manifest can
	// legitimize a symlink, device, whiteout, duplicate or extended attribute.
	f, e := os.Open(layerPath)
	if e != nil {
		return e
	}
	defer f.Close()
	scan := tar.NewReader(f)
	seen := map[string]bool{}
	for {
		h, e := scan.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if e = runtimeEntryPolicy(h); e != nil {
			return e
		}
		if seen[h.Name] {
			return errors.New("duplicate runtime entry")
		}
		seen[h.Name] = true
		if len(seen) > 1024 {
			return errors.New("runtime entry count exceeded")
		}
	}
	raw, e := os.ReadFile(manifestPath)
	if e != nil {
		return e
	}
	if len(raw) > 1<<20 {
		return errors.New("manifest too large")
	}
	var m runtimeManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&m); e != nil {
		return e
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return errors.New("manifest trailing data")
	}
	if m.Revision != revision || m.Tested || len(m.Files) < 8 || len(m.Files) > 512 || m.Data.Path != "var/lib/happy" || m.Data.UID != 10001 || m.Data.GID != 10001 || m.Data.Mode != "0700" {
		return errors.New("runtime manifest contract mismatch")
	}
	required := []string{"usr/local/bin/happy", "etc/ssl/certs/ca-certificates.crt", "usr/share/doc/happy/THIRD_PARTY_NOTICES.md", "usr/share/doc/happy/licenses/Go-BSD.txt", "usr/share/doc/happy/licenses/Vue-MIT.txt", "usr/share/doc/happy/licenses/terminal/xterm-LICENSE.txt", "usr/share/doc/happy/licenses/ca-certificates-copyright.txt", "usr/share/doc/happy/licenses/go/runtime/inventory.json"}
	for _, n := range required {
		if _, ok := m.Files[n]; !ok {
			return fmt.Errorf("required runtime file missing: %s", n)
		}
	}
	dirs := map[string]bool{"var/lib/happy": true, "var/lib": true, "var": true}
	for n, v := range m.Files {
		if !cleanRuntimePath(n) || (n != "usr/local/bin/happy" && n != "etc/ssl/certs/ca-certificates.crt" && !strings.HasPrefix(n, "usr/share/doc/happy/")) {
			return errors.New("runtime destination forbidden")
		}
		mode := "0o644"
		if n == "usr/local/bin/happy" {
			mode = "0o755"
		}
		if v.Mode != mode || v.UID != 0 || v.GID != 0 || v.Bytes < 1 || v.Bytes > 64<<20 {
			return errors.New("runtime file metadata mismatch")
		}
		sum, e := hex.DecodeString(v.SHA256)
		if e != nil || len(sum) != 32 || strings.ToLower(v.SHA256) != v.SHA256 {
			return errors.New("runtime file hash invalid")
		}
		for d := path.Dir(n); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	if len(seen) != len(m.Files)+len(dirs) {
		return errors.New("runtime entry set is not closed")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return e
	}
	tr := tar.NewReader(f)
	contents := map[string][]byte{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if e = runtimeEntryPolicy(h); e != nil {
			return e
		}
		if h.Typeflag == tar.TypeDir {
			uid, gid, mode := 0, 0, int64(0755)
			if h.Name == "var/lib/happy" {
				uid, gid, mode = 10001, 10001, 0700
			}
			if !dirs[h.Name] || h.Uid != uid || h.Gid != gid || h.Mode != mode || h.Size != 0 {
				return errors.New("runtime directory mismatch")
			}
			continue
		}
		v, ok := m.Files[h.Name]
		if !ok {
			return errors.New("unlisted runtime file")
		}
		mode := int64(0644)
		if h.Name == "usr/local/bin/happy" {
			mode = 0755
		}
		if h.Mode != mode || h.Uid != 0 || h.Gid != 0 || h.Size != v.Bytes {
			return errors.New("runtime header mismatch")
		}
		b, e := io.ReadAll(io.LimitReader(tr, v.Bytes+1))
		if e != nil {
			return e
		}
		sum := sha256.Sum256(b)
		if int64(len(b)) != v.Bytes || hex.EncodeToString(sum[:]) != v.SHA256 {
			return errors.New("runtime content mismatch")
		}
		contents[h.Name] = b
	}
	return validateLinkedNotices(contents)
}
func validateLinkedNotices(files map[string][]byte) error {
	binary, err := buildinfo.Read(bytes.NewReader(files["usr/local/bin/happy"]))
	if err != nil {
		return err
	}
	var inv struct {
		Modules map[string]struct {
			Version string            `json:"version"`
			Files   map[string]string `json:"files"`
		} `json:"modules"`
	}
	const prefix = "usr/share/doc/happy/licenses/go/runtime/"
	if err = json.Unmarshal(files[prefix+"inventory.json"], &inv); err != nil {
		return err
	}
	for _, dep := range binary.Deps {
		item, ok := inv.Modules[dep.Path]
		if !ok || item.Version != dep.Version || len(item.Files) == 0 {
			return fmt.Errorf("linked module notice absent or version drift: %s", dep.Path)
		}
		for n, want := range item.Files {
			if !cleanRuntimePath(n) {
				return errors.New("notice path invalid")
			}
			b, ok := files[prefix+n]
			sum := sha256.Sum256(b)
			if !ok || hex.EncodeToString(sum[:]) != want {
				return fmt.Errorf("linked module notice bytes absent: %s", dep.Path)
			}
		}
	}
	return nil
}
