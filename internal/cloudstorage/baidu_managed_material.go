package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

// BaiduManagedReadOnlyMaterial has no upload journal, provider grant or paths to secrets.
type BaiduManagedReadOnlyMaterial struct {
	ClientID, Secret, Folder, Callback string
}

func (BaiduManagedReadOnlyMaterial) String() string     { return "[Baidu native profile redacted]" }
func (m BaiduManagedReadOnlyMaterial) GoString() string { return m.String() }

// DecodeBaiduManagedReadOnlyMaterial decodes the exact two byte sequences from
// the separately reviewed managed startup. It neither obtains nor authenticates
// the digests or descriptors. The launcher must supply those from the root
// installation and invocation proof, never from a request, argv, or environment.
func DecodeBaiduManagedReadOnlyMaterial(profile, key []byte, profileSHA, keySHA string) (BaiduManagedReadOnlyMaterial, error) {
	invalid := func() (BaiduManagedReadOnlyMaterial, error) { return BaiduManagedReadOnlyMaterial{}, ErrInvalid }
	if len(profile) == 0 || len(profile) > 8192 || len(key) == 0 || len(key) > 4096 ||
		profileSHA == keySHA || !utf8.Valid(profile) || !jsonbound.ValidUnicodeEscapes(profile) || !utf8.Valid(key) {
		return invalid()
	}
	pin := func(raw []byte, want string) bool {
		h := sha256.Sum256(raw)
		return hex.EncodeToString(h[:]) == want
	}
	if !pin(profile, profileSHA) || !pin(key, keySHA) {
		return invalid()
	}
	var p struct {
		Version  int    `json:"version"`
		App      string `json:"clientId"`
		Folder   string `json:"folder"`
		Callback string `json:"callback"`
	}
	fields := map[string]bool{"version": true, "clientId": true, "folder": true, "callback": true}
	if jsonbound.DecodeObject(profile, fields, &p) != nil || p.Version != 1 {
		return invalid()
	}
	u, e := url.Parse(p.Callback)
	if e != nil || u.Hostname() != "127.0.0.1" {
		return invalid()
	}
	secret := strings.TrimSpace(string(key))
	if _, err := NewBaiduDirectoryBrowser(p.App, secret, p.Callback, p.Folder); err != nil {
		return invalid()
	}
	return BaiduManagedReadOnlyMaterial{ClientID: p.App, Secret: secret, Folder: p.Folder, Callback: p.Callback}, nil
}
