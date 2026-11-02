package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"time"
)

type siteAsset struct {
	data       []byte
	mime, etag string
}
type siteSnapshot struct {
	files  map[string]siteAsset
	digest string
}

const siteMaxBytes = 8 << 20

var siteMIME = map[string]string{".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".json": "application/json", ".txt": "text/plain; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp", ".ico": "image/x-icon", ".woff": "font/woff", ".woff2": "font/woff2", ".wasm": "application/wasm"}

// A trailing /. makes the component a directory during kernel/path traversal;
// opening a raced FIFO must fail before the blocking final open.
func plainRoot(base string) (*os.Root, error) {
	info, e := os.Lstat(base)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fail("site_unavailable")
	}
	root, e := siteRoot(base)
	if e != nil {
		return nil, fail("site_unavailable")
	}
	opened, e := root.Stat(".")
	if e != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, fail("site_unavailable")
	}
	return root, nil
}
func loadSite(base, site string) (*siteSnapshot, error) {
	// The platform-specific link-count contract is not qualified on Windows yet.
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return nil, fail("site_platform_unavailable")
	}
	if !namePattern.MatchString(site) {
		return nil, fail("invalid_site")
	}
	parent, e := plainRoot(base)
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	info, e := parent.Lstat(site)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fail("site_unavailable")
	}
	root, e := siteChild(parent, site, info)
	if e != nil {
		return nil, fail("site_unavailable")
	}
	defer root.Close()
	opened, e := root.Stat(".")
	if e != nil || !os.SameFile(info, opened) {
		return nil, fail("site_unavailable")
	}
	snapshot := &siteSnapshot{files: map[string]siteAsset{}}
	total, entries := 0, 0
	var walk func(*os.Root, string, int) error
	walk = func(root *os.Root, dir string, depth int) error {
		if depth > 8 {
			return fail("site_limit")
		}
		d, e := siteOpen(root, ".")
		if e != nil {
			return fail("site_unavailable")
		}
		list, e := d.ReadDir(257)
		d.Close()
		if e != nil && e != io.EOF {
			return fail("site_unavailable")
		}
		entries += len(list)
		if entries > 256 {
			return fail("site_limit")
		}
		for _, entry := range list {
			name := entry.Name()
			if strings.HasPrefix(name, ".") || strings.ContainsAny(name, "\\:%\x00") {
				return fail("unsafe_site_entry")
			}
			full := name
			if dir != "." {
				full = dir + "/" + name
			}
			info, e := root.Lstat(name)
			if e != nil || info.Mode()&os.ModeSymlink != 0 {
				return fail("unsafe_site_entry")
			}
			if info.IsDir() {
				child, err := siteChild(root, name, info)
				if err != nil {
					return err
				}
				e = walk(child, full, depth+1)
				child.Close()
				if e != nil {
					return e
				}
				continue
			}
			if !info.Mode().IsRegular() {
				return fail("unsafe_site_entry")
			}
			if !singleLink(info) {
				return fail("unsafe_site_entry")
			}
			mime := siteMIME[strings.ToLower(path.Ext(name))]
			if mime == "" {
				return fail("unsafe_site_entry")
			}
			if info.Size() > 2<<20 || len(snapshot.files) >= 128 {
				return fail("site_limit")
			}
			f, e := siteOpen(root, name)
			if e != nil {
				return fail("site_unavailable")
			}
			actual, e := f.Stat()
			if e != nil || !actual.Mode().IsRegular() || !singleLink(actual) || !os.SameFile(info, actual) {
				f.Close()
				return fail("site_changed")
			}
			data, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
			f.Close()
			if e != nil {
				return fail("site_unavailable")
			}
			total += len(data)
			if len(data) > 2<<20 || total > siteMaxBytes {
				return fail("site_limit")
			}
			hash := sha256.Sum256(data)
			snapshot.files[full] = siteAsset{data: data, mime: mime, etag: "\"" + hex.EncodeToString(hash[:]) + "\""}
		}
		return nil
	}
	if e = walk(root, ".", 0); e != nil {
		return nil, e
	}
	if len(snapshot.files) == 0 {
		return nil, fail("site_unavailable")
	}
	names := make([]string, 0, len(snapshot.files))
	for name := range snapshot.files {
		names = append(names, name)
	}
	sort.Strings(names)
	hash := sha256.New()
	for _, name := range names {
		asset := snapshot.files[name]
		fmt.Fprintf(hash, "%d:%s:%d:", len(name), name, len(asset.data))
		hash.Write(asset.data)
	}
	snapshot.digest = hex.EncodeToString(hash.Sum(nil))
	return snapshot, nil
}
func (site *siteSnapshot) serveHTTP(w http.ResponseWriter, r *http.Request, listen string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method_unavailable", 405)
		return
	}
	if r.Host != listen || r.URL.IsAbs() || r.URL.Opaque != "" {
		http.Error(w, "invalid_site_request", 400)
		return
	}
	raw := strings.ToLower(r.URL.EscapedPath())
	name := r.URL.Path
	if len(name) > 2048 || !strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\:%\x00") || strings.Contains(name, "//") || strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		http.Error(w, "invalid_site_path", 400)
		return
	}
	name = strings.TrimPrefix(name, "/")
	if name == "" || strings.HasSuffix(name, "/") {
		name += "index.html"
	}
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") {
			http.Error(w, "invalid_site_path", 400)
			return
		}
	}
	if !fs.ValidPath(name) {
		http.Error(w, "invalid_site_path", 400)
		return
	}
	asset, ok := site.files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if ranges := r.Header.Values("Range"); len(ranges) > 1 || len(r.Header.Get("Range")) > 128 || strings.Contains(r.Header.Get("Range"), ",") {
		http.Error(w, "range_unavailable", 416)
		return
	}
	w.Header().Set("Content-Type", asset.mime)
	w.Header().Set("ETag", asset.etag)
	w.Header().Set("Cache-Control", "public, max-age=60, must-revalidate")
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(asset.data))
}

func siteChild(parent *os.Root, name string, expected os.FileInfo) (*os.Root, error) {
	child, e := parent.OpenRoot(name + "/.")
	if e != nil {
		return nil, fail("site_changed")
	}
	actual, e := child.Stat(".")
	current, le := parent.Lstat(name)
	if e != nil || le != nil || !actual.IsDir() || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(expected, actual) || !os.SameFile(current, actual) {
		child.Close()
		return nil, fail("site_changed")
	}
	return child, nil
}
func singleLink(info os.FileInfo) bool {
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return false
	}
	links := value.FieldByName("Nlink")
	return links.IsValid() && links.CanUint() && links.Uint() == 1
}

func siteRoot(base string) (*os.Root, error) { return os.OpenRoot(base + "/.") }
