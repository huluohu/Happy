// Package staticassets serves Vite's already-compressed immutable public assets.
package staticassets

import (
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
)

const privateDir = "happy-internal-gzip"

// PrivateDir holds the build's pre-compressed copies of public assets. It is
// never served.
const PrivateDir = privateDir

const generatedLocaleDir = privateDir + "/central-locales"

var fingerprintLocale = regexp.MustCompile(`^/assets/central-locale-(en|eo|fr|lzh-Hant|zh-Hans|zh-Hant)-[A-Za-z0-9_-]{8}\.json$`)

var fingerprintAsset = regexp.MustCompile(`^/assets/[A-Za-z0-9_.-]+-[A-Za-z0-9_-]{8}\.(js|css)$`)

// New keeps the existing public file server as the identity representation.
// Only exact fingerprinted JS/CSS and centrally generated locale URLs are eligible.
func New(assets fs.FS) http.Handler {
	identity := http.FileServer(http.FS(publicFS{assets}))
	brotli := loadBrotli(assets)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Refuse the internal namespace before FileServer's /index.html
		// redirects, including otherwise equivalent decoded public paths.
		if reserved(strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")) {
			http.NotFound(w, r)
			return
		}
		locale := fingerprintLocale.MatchString(r.URL.Path)
		eligible := r.URL.RawPath == "" && (locale || fingerprintAsset.MatchString(r.URL.Path))
		if r.Method != http.MethodGet && (r.Method != http.MethodHead || !eligible) {
			http.NotFound(w, r)
			return
		}
		if !eligible {
			identity.ServeHTTP(w, r)
			return
		}
		fallback := func() {
			if locale && r.Method == http.MethodHead {
				http.NotFound(w, r)
				return
			}
			identity.ServeHTTP(w, r)
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		info, err := fs.Stat(assets, name)
		if err != nil || !info.Mode().IsRegular() {
			fallback()
			return
		}
		dir := privateDir
		if locale {
			dir = generatedLocaleDir
		}
		var gzip, br io.ReadSeeker
		if f, err := assets.Open(dir + "/" + name + ".gz"); err == nil {
			defer f.Close()
			gzip, _ = gzipReader(f, info.Size())
		}
		if name == brotli.name {
			if f, err := assets.Open(brotliPath(name)); err == nil {
				defer f.Close()
				br, _ = brotliReader(f, brotli.size)
			}
		}
		if gzip == nil && br == nil {
			fallback()
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		identityQ, gzipQ, brQ := encodingQuality(r.Header.Values("Accept-Encoding"))
		if gzip == nil && brQ == 0 {
			// Retain the legacy no-gzip fallback for clients that did not
			// explicitly negotiate a supported Brotli representation.
			fallback()
			return
		}
		if gzip == nil {
			gzipQ = 0
		}
		if br == nil {
			brQ = 0
		}
		compressed, encoding, codedQ := gzip, "gzip", gzipQ
		if brQ > 0 && brQ >= gzipQ {
			compressed, encoding, codedQ = br, "br", brQ
		}
		hasRange := r.Header.Get("Range") != ""
		if identityQ > 0 && (hasRange || identityQ > codedQ) {
			identity.ServeHTTP(w, r)
			return
		}
		if codedQ == 0 {
			http.Error(w, "Not Acceptable", http.StatusNotAcceptable)
			return
		}
		if hasRange {
			// Identity was refused. Return the complete acceptable coded
			// representation rather than reinterpreting identity byte ranges.
			r = r.Clone(r.Context())
			r.Header.Del("Range")
			r.Header.Del("If-Range")
		}
		// Let ServeContent compute the encoded Content-Length from the
		// seekable bytes. Only its successful full response gains encoding;
		// rejected preconditions/conditional responses have no encoded body.
		http.ServeContent(encodedResponse{w, encoding}, r, path.Base(name), info.ModTime(), compressed)
	})
}

func gzipReader(f fs.File, identitySize int64) (io.ReadSeeker, bool) {
	read, ok := f.(io.ReadSeeker)
	info, err := f.Stat()
	if !ok || err != nil || !info.Mode().IsRegular() || info.Size() < 18 || info.Size() >= identitySize {
		return nil, false
	}
	var magic [3]byte
	if _, err := io.ReadFull(read, magic[:]); err != nil || magic != [3]byte{0x1f, 0x8b, 0x08} {
		return nil, false
	}
	if _, err := read.Seek(0, io.SeekStart); err != nil {
		return nil, false
	}
	return read, true
}

type encodedResponse struct {
	http.ResponseWriter
	coding string
}

func (w encodedResponse) WriteHeader(status int) {
	if status == http.StatusOK {
		w.Header().Set("Content-Encoding", w.coding)
		w.Header().Del("Accept-Ranges")
	}
	w.ResponseWriter.WriteHeader(status)
}

type publicFS struct{ fs.FS }

func reserved(name string) bool {
	return name == privateDir || strings.HasPrefix(name, privateDir+"/")
}

func (p publicFS) Open(name string) (fs.File, error) {
	if reserved(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	file, err := p.FS.Open(name)
	if err != nil || name != "." {
		return file, err
	}
	if root, ok := file.(fs.ReadDirFile); ok {
		return publicRoot{root}, nil
	}
	return file, nil
}

type publicRoot struct{ fs.ReadDirFile }

func (r publicRoot) ReadDir(n int) ([]fs.DirEntry, error) {
	var out []fs.DirEntry
	for {
		count := n
		if n > 0 {
			count -= len(out)
		}
		entries, err := r.ReadDirFile.ReadDir(count)
		for _, entry := range entries {
			if entry.Name() != privateDir {
				out = append(out, entry)
			}
		}
		if n <= 0 || err != nil || len(out) == n {
			return out, err
		}
		if len(entries) == 0 {
			return out, io.EOF
		}
	}
}

// Recognize explicitly advertised Brotli in addition to the old qualities. The
// existing identity response remains the default for absent/oversized inputs.
func encodingQuality(values []string) (identity, gzip, br int) {
	identity, gzip, wildcard := -1, -1, -1
	br = -1
	bytes, items := 0, 0
	for _, value := range values {
		bytes += len(value)
		if bytes > 4096 {
			return 1000, 0, 0
		}
		for _, raw := range strings.Split(value, ",") {
			items++
			if items > 32 {
				return 1000, 0, 0
			}
			coding, option, hasOption := strings.Cut(raw, ";")
			var weight *int
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "identity":
				weight = &identity
			case "gzip":
				weight = &gzip
			case "br":
				weight = &br
			case "*":
				weight = &wildcard
			default:
				continue
			}
			q := 1000
			if hasOption {
				key, value, ok := strings.Cut(option, "=")
				q = -1
				if ok && strings.EqualFold(strings.TrimSpace(key), "q") {
					q = quality(strings.TrimSpace(value))
				}
				if q < 0 {
					if weight == &br {
						br = 0
						continue
					}
					return 1000, 0, 0
				}
			}
			if *weight < 0 || q < *weight {
				*weight = q
			}
		}
	}
	if gzip < 0 {
		gzip = max(0, wildcard)
	}
	if identity < 0 {
		identity = 1000
		if wildcard == 0 {
			identity = 0
		}
	}
	return identity, gzip, max(0, br)
}

func quality(raw string) int {
	if len(raw) < 1 || len(raw) > 5 || raw[0] != '0' && raw[0] != '1' {
		return -1
	}
	value := int(raw[0]-'0') * 1000
	if len(raw) == 1 {
		return value
	}
	if raw[1] != '.' {
		return -1
	}
	for i, c := range raw[2:] {
		if c < '0' || c > '9' || raw[0] == '1' && c != '0' {
			return -1
		}
		value += int(c-'0') * [3]int{100, 10, 1}[i]
	}
	return value
}
