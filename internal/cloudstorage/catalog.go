// Package cloudstorage models observable storage capabilities independently
// of provider identity, transport, authorization screens and synchronization.
package cloudstorage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

type Coverage string

const (
	// AuthorizedSubset does not establish physical absence of unshared items.
	AuthorizedSubset Coverage = "authorized-subset"
	KindFolder                = "folder"
	KindBinary                = "binary"
	KindDocument              = "native-document"
	KindShortcut              = "shortcut"
)

var (
	ErrInvalid     = errors.New("invalid cloud storage request")
	ErrProvider    = errors.New("cloud storage provider rejected request")
	ErrIncomplete  = errors.New("cloud storage catalog is incomplete or inconsistent")
	ErrUnsupported = errors.New("cloud storage operation is not supported")
	ErrScope       = errors.New("cloud storage entry is not in the approved folder")
)

type Features struct {
	Catalog                bool `json:"catalog"`
	VerifiedBinaryDownload bool `json:"verifiedBinaryDownload"`
	NativeDocumentExport   bool `json:"nativeDocumentExport"`
	ProvesAbsence          bool `json:"provesAbsence"`
	NoOverwrite            bool `json:"noOverwrite"`
	AtomicNameConflict     bool `json:"atomicNameConflict"`
	OperationIDReplayFence bool `json:"operationIdReplayFence"`
}
type Entry struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	Version        string `json:"version,omitempty"`
	Bytes          int64  `json:"bytes,omitempty"`
	DocumentExport string `json:"documentExport,omitempty"`
}
type Catalog struct {
	Coverage Coverage `json:"coverage"`
	Entries  []Entry  `json:"entries"`
}
type Download struct {
	Entry  Entry
	Data   []byte
	SHA256 string
}
type CatalogReader interface {
	Features() Features
	List(context.Context) (Catalog, error)
}
type BinaryReader interface {
	CatalogReader
	Download(context.Context, string) (Download, error)
}

const maxCatalogPages = 20
const maxPageItems = 200
const maxMetadata = 4 << 20
const maxBinary = 16 << 20

var bearer = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+={0,2}$`)
var providerID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,192}$`)

func httpsOrigin(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return "", ErrInvalid
	}
	return u.String(), nil
}
func providerHTTP(tr http.RoundTripper) *http.Client {
	if tr == nil {
		tr = &http.Transport{ForceAttemptHTTP2: true, DisableCompression: true, MaxConnsPerHost: 4}
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func safeName(name string) bool {
	if name == "" || len(name) > 1024 || !utf8.ValidString(name) {
		return false
	}
	return strings.IndexFunc(name, unicode.IsControl) < 0
}
func bounded(r io.Reader, n int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, n+1))
	if e != nil || int64(len(b)) > n {
		return nil, ErrProvider
	}
	return b, nil
}
func readJSON(resp *http.Response, dst any) error {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ErrProvider
	}
	raw, e := bounded(resp.Body, maxMetadata)
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return ErrProvider
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !objectSafe(d, 0) {
		return ErrProvider
	}
	if _, e = d.Token(); e != io.EOF {
		return ErrProvider
	}
	if json.Unmarshal(raw, dst) != nil {
		return ErrProvider
	}
	return nil
}
func objectSafe(d *json.Decoder, depth int) bool {
	if depth > 20 {
		return false
	}
	x, e := d.Token()
	if e != nil {
		return false
	}
	switch x {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			s, ok := k.(string)
			key := foldProviderJSONKey(s)
			if e != nil || !ok || seen[key] || len(seen) > 160 {
				return false
			}
			seen[key] = true
			if !objectSafe(d, depth+1) {
				return false
			}
		}
		y, e := d.Token()
		return e == nil && y == json.Delim('}')
	case json.Delim('['):
		n := 0
		for d.More() {
			n++
			if n > maxPageItems*2 || !objectSafe(d, depth+1) {
				return false
			}
		}
		y, e := d.Token()
		return e == nil && y == json.Delim(']')
	case json.Delim('}'), json.Delim(']'):
		return false
	default:
		return true
	}
}

// Match encoding/json's case-insensitive struct-field lookup. Lowercasing
// alone misses Unicode aliases such as the long s, which the decoder treats
// as the same field. Find the smallest rune in each simple-fold cycle.
func foldProviderJSONKey(key string) string {
	return strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf {
			if r >= 'a' && r <= 'z' {
				return r - ('a' - 'A')
			}
			return r
		}
		for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
			r = next
		}
		return unicode.SimpleFold(r)
	}, key)
}

func safeCursor(cursor string) bool {
	return cursor != "" && len(cursor) < 4096 && strings.IndexFunc(cursor, unicode.IsControl) < 0
}
