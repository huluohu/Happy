package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"happy.local/happy/internal/staticassets"
)

// Two consoles are served side by side while the new one replaces the old one
// module by module:
//
//	/legacy, /legacy/*    the old console's page
//	/app/<file>           a file of the new console's build output
//	/assets/*, /brand/*…  the old console's build output, at its old addresses
//	anything else         the new console's page, whatever its route
//
// Until a new console is mounted the old one keeps the root, as before.
const (
	legacyPath  = "/legacy"
	consolePath = "/app"
)

// A build names its output <name>-<8 characters>.<ext>. The content behind
// such a name never changes, so it may be cached for good.
var fingerprint = regexp.MustCompile(`-[A-Za-z0-9_-]{8}\.[A-Za-z0-9]+$`)

// console is the new management console's build output: one page for every
// route, and files that are served under /app/.
type console struct {
	page, etag string
	files      fs.FS
}

// MountConsole serves the new console from its build output: index.html is
// the page and every other file is served at /app/<file>.
func (s *Server) MountConsole(files fs.FS) error {
	page, e := fs.ReadFile(files, "index.html")
	if e != nil || len(bytes.TrimSpace(page)) == 0 {
		return errors.New("console_page_unavailable")
	}
	s.console = &console{page: string(page), etag: pageETag(page), files: files}
	return nil
}

// oldConsolePage reads the old console's page, to be served under /legacy.
func oldConsolePage(assets fs.FS) (page, etag string) {
	raw, e := fs.ReadFile(assets, "index.html")
	if e != nil {
		return "", ""
	}
	return string(raw), pageETag(raw)
}

// oldTopLevel names what is at the top level of the old console's build output
// except its page and the private compressed copies. All of it keeps being
// served at its own addresses.
func oldTopLevel(assets fs.FS) map[string]bool {
	entries, e := fs.ReadDir(assets, ".")
	if e != nil {
		return nil
	}
	names := map[string]bool{}
	for _, entry := range entries {
		if name := entry.Name(); name != "index.html" && !reservedStatic(name) {
			names[name] = true
		}
	}
	return names
}

func reservedStatic(name string) bool {
	return name == staticassets.PrivateDir || strings.HasPrefix(name, staticassets.PrivateDir+"/")
}

// serveStatic answers a GET or a HEAD outside /api; see the layout above.
func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	clean := path.Clean("/" + r.URL.Path)
	switch top := topLevel(clean); {
	case clean == legacyPath || strings.HasPrefix(clean, legacyPath+"/"):
		s.serveOldPage(w, r)
	case clean == consolePath || strings.HasPrefix(clean, consolePath+"/"):
		s.serveConsoleFile(w, r, strings.TrimPrefix(clean, consolePath+"/"))
	case reservedStatic(top):
		http.NotFound(w, r)
	case s.oldNames[top] && s.static != nil:
		s.static.ServeHTTP(w, r)
	default:
		s.serveConsolePage(w, r)
	}
}

// topLevel is the first element of a cleaned absolute path.
func topLevel(clean string) string {
	name := strings.TrimPrefix(clean, "/")
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[:i]
	}
	return name
}

func (s *Server) serveOldPage(w http.ResponseWriter, r *http.Request) {
	if s.oldPage == "" {
		http.NotFound(w, r)
		return
	}
	servePage(w, r, s.oldPage, s.oldETag)
}

func (s *Server) serveConsolePage(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		// Without a new console the old one keeps the root, exactly as before.
		if s.static == nil {
			http.NotFound(w, r)
			return
		}
		s.static.ServeHTTP(w, r)
		return
	}
	servePage(w, r, s.console.page, s.console.etag)
}

// servePage sends a console's page. Scripts own the address bar afterwards, so
// the page may be kept but must be checked again before each use.
func servePage(w http.ResponseWriter, r *http.Request, page, etag string) {
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	http.ServeContent(w, r, "index.html", time.Time{}, strings.NewReader(page))
}

func pageETag(page []byte) string {
	sum := sha256.Sum256(page)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// serveConsoleFile sends one file of the new console's build output. The page
// itself, directories and anything missing are not found, so a directory is
// never listed.
func (s *Server) serveConsoleFile(w http.ResponseWriter, r *http.Request, name string) {
	if s.console == nil || !fs.ValidPath(name) || name == "index.html" {
		http.NotFound(w, r)
		return
	}
	info, e := fs.Stat(s.console.files, name)
	if e != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(name, "assets/") && fingerprint.MatchString(path.Base(name)) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	f, e := s.console.files.Open(name)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	content, ok := f.(io.ReadSeeker)
	if !ok {
		// ServeContent has to seek to learn the size; hold the file in memory.
		raw, e := io.ReadAll(f)
		if e != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		content = bytes.NewReader(raw)
	}
	http.ServeContent(w, r, path.Base(name), time.Time{}, content)
}
