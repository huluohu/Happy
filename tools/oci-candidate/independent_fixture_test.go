package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func fixtureRewrite(t *testing.T, change func(map[string][]byte, map[string]runtimeFile), extra *tar.Header) (string, string) {
	t.Helper()
	raw, e := os.ReadFile(fixtureManifest(t))
	if e != nil {
		t.Fatal(e)
	}
	var m runtimeManifest
	if e = json.Unmarshal(raw, &m); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(fixtureLayer(t))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	contents := map[string][]byte{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if h.Typeflag == tar.TypeReg {
			b, e := io.ReadAll(tr)
			if e != nil {
				t.Fatal(e)
			}
			contents[h.Name] = b
		}
	}
	change(contents, m.Files)
	dirs := map[string]bool{"var": true, "var/lib": true, "var/lib/happy": true}
	for n, b := range contents {
		sum := sha256.Sum256(b)
		v := m.Files[n]
		v.Bytes = int64(len(b))
		v.SHA256 = hex.EncodeToString(sum[:])
		v.UID = 0
		v.GID = 0
		v.Mode = "0o644"
		if n == "usr/local/bin/happy" {
			v.Mode = "0o755"
		}
		m.Files[n] = v
		for d := path.Dir(n); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	for n := range m.Files {
		if _, ok := contents[n]; !ok {
			delete(m.Files, n)
		}
	}
	d := t.TempDir()
	lp := filepath.Join(d, "layer.tar")
	out, e := os.Create(lp)
	if e != nil {
		t.Fatal(e)
	}
	tw := tar.NewWriter(out)
	names := []string{}
	for n := range dirs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		h := &tar.Header{Name: n + "/", Typeflag: tar.TypeDir, Mode: 0755}
		if n == "var/lib/happy" {
			h.Uid = 10001
			h.Gid = 10001
			h.Mode = 0700
		}
		if e = tw.WriteHeader(h); e != nil {
			t.Fatal(e)
		}
	}
	names = nil
	for n := range contents {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		mode := int64(0644)
		if n == "usr/local/bin/happy" {
			mode = 0755
		}
		b := contents[n]
		if e = tw.WriteHeader(&tar.Header{Name: n, Mode: mode, Size: int64(len(b)), Typeflag: tar.TypeReg}); e != nil {
			t.Fatal(e)
		}
		if _, e = tw.Write(b); e != nil {
			t.Fatal(e)
		}
	}
	if extra != nil {
		if e = tw.WriteHeader(extra); e != nil {
			t.Fatal(e)
		}
	}
	if e = tw.Close(); e != nil {
		t.Fatal(e)
	}
	out.Close()
	mp := filepath.Join(d, "runtime-file-manifest.json")
	raw, _ = json.Marshal(m)
	if e = os.WriteFile(mp, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return lp, mp
}
func TestIndependentMissingLinkedNoticeWithOtherwiseValidManifest(t *testing.T) {
	lp, mp := fixtureRewrite(t, func(files map[string][]byte, _ map[string]runtimeFile) {
		const prefix = "usr/share/doc/happy/licenses/go/runtime/"
		info, e := buildinfo.Read(bytes.NewReader(files["usr/local/bin/happy"]))
		if e != nil || len(info.Deps) == 0 {
			t.Fatal("fixture needs a real linked Go module", e)
		}
		var inv struct {
			Modules map[string]struct {
				Files map[string]string `json:"files"`
			} `json:"modules"`
		}
		if e = json.Unmarshal(files[prefix+"inventory.json"], &inv); e != nil {
			t.Fatal(e)
		}
		names := []string{}
		for n := range inv.Modules[info.Deps[0].Path].Files {
			names = append(names, n)
		}
		sort.Strings(names)
		if len(names) == 0 {
			t.Fatal("linked fixture has no inventory notice")
		}
		delete(files, prefix+names[0])
	}, nil)
	e := validateRuntimeLayer(lp, mp, fixtureRevision(t))
	if e == nil || !strings.Contains(e.Error(), "linked module notice bytes absent") {
		t.Fatalf("must reach binary dependency cross-check, got %v", e)
	}
}
func TestIndependentClosedManifestDoesNotLegitimizeWhiteout(t *testing.T) {
	lp, mp := fixtureRewrite(t, func(files map[string][]byte, _ map[string]runtimeFile) {
		files["usr/share/doc/happy/.wh.unapproved"] = []byte("x")
	}, nil)
	if e := validateRuntimeLayer(lp, mp, fixtureRevision(t)); e == nil {
		t.Fatal("OCI whiteout accepted despite closed runtime policy")
	}
}
func TestIndependentMaliciousHeadersWithValidManifest(t *testing.T) {
	fixtureLayer(t)
	fixtureManifest(t)
	fixtureRevision(t) // Skip the parent explicitly, not a false pass with only skipped subtests.
	for _, h := range []*tar.Header{{Name: "usr/local/bin/escape", Typeflag: tar.TypeSymlink, Linkname: "/fixture", Mode: 0777}, {Name: "usr/local/bin/happy", Typeflag: tar.TypeReg, Mode: 0644}, {Name: "usr/share/doc/happy/extra", Typeflag: tar.TypeDir, Mode: 0755}, {Name: "../escape", Typeflag: tar.TypeDir, Mode: 0755}} {
		t.Run(h.Name, func(t *testing.T) {
			lp, mp := fixtureRewrite(t, func(map[string][]byte, map[string]runtimeFile) {}, h)
			if e := validateRuntimeLayer(lp, mp, fixtureRevision(t)); e == nil {
				t.Fatal("malicious extra header accepted")
			}
		})
	}
}
