package core

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/jsonbound"
)

// BaiduNativeProfile contains the boot-time binding, not a provider grant.
// No authorization code or access/refresh token can be read into it.
type BaiduNativeProfile struct {
	ClientID, Secret, Folder, Callback, UploadJournal, JournalIdentity, JournalFingerprint string
}

func (BaiduNativeProfile) String() string     { return "[Baidu native profile redacted]" }
func (p BaiduNativeProfile) GoString() string { return p.String() }

func LoadBaiduNativeProfile(profile, data string) (out BaiduNativeProfile, err error) {
	invalid := func() (BaiduNativeProfile, error) { return BaiduNativeProfile{}, fail("baidu_profile_invalid") }
	absolute, e := filepath.Abs(data)
	if e != nil {
		return invalid()
	}
	dataRoot, e := filepath.EvalSymlinks(absolute)
	if e != nil {
		return invalid()
	}
	isOutside := func(p, boundary string) bool {
		r, e := filepath.Rel(boundary, p)
		return e == nil && (r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)))
	}
	valid := func(p string) bool {
		if !filepath.IsAbs(p) || p != filepath.Clean(p) || !isOutside(p, dataRoot) {
			return false
		}
		effective, e := filepath.EvalSymlinks(p)
		return e == nil && effective == p
	}
	if !valid(profile) {
		return invalid()
	}
	raw, e := readLocalPrivateInput(profile, 8192)
	if e != nil {
		return invalid()
	}
	defer clear(raw)
	var p struct {
		Version            int    `json:"version"`
		ClientID           string `json:"clientId"`
		SecretFile         string `json:"clientSecretFile"`
		Folder             string `json:"folder"`
		Callback           string `json:"callback"`
		UploadJournal      string `json:"uploadJournalDirectory"`
		JournalIdentity    string `json:"uploadJournalIdentity"`
		JournalFingerprint string `json:"uploadJournalFingerprint"`
	}
	fields := map[string]bool{"version": true, "clientId": true, "clientSecretFile": true, "folder": true, "callback": true, "uploadJournalDirectory": true, "uploadJournalIdentity": true, "uploadJournalFingerprint": true}
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || strictObject(raw, fields, &p) != nil || p.Version != 1 ||
		!valid(p.SecretFile) || p.SecretFile == profile || (p.UploadJournal == "") != (p.JournalIdentity == "") || (p.UploadJournal == "") != (p.JournalFingerprint == "") {
		return invalid()
	}
	if p.UploadJournal != "" {
		if !cloudstorage.ValidBaiduUploadJournalIdentity(p.JournalIdentity) || !cloudstorage.ValidBaiduUploadJournalIdentity(p.JournalFingerprint) || !valid(p.UploadJournal) || !isOutside(profile, p.UploadJournal) || !isOutside(p.SecretFile, p.UploadJournal) || !isOutside(dataRoot, p.UploadJournal) {
			return invalid()
		}
		root, e := openLocalPrivateInputRoot(p.UploadJournal)
		if e != nil {
			return invalid()
		}
		if root.Close() != nil {
			return invalid()
		}
	}
	key, e := readLocalPrivateInput(p.SecretFile, 4096)
	if e != nil {
		return invalid()
	}
	defer clear(key)
	out, e = decodeBaiduNativeDirectory(p.ClientID, p.Folder, p.Callback, key)
	if e != nil {
		return invalid()
	}
	out.UploadJournal = p.UploadJournal
	out.JournalIdentity = p.JournalIdentity
	out.JournalFingerprint = p.JournalFingerprint
	return out, nil
}

func decodeBaiduNativeDirectory(app, folder, callback string, key []byte) (BaiduNativeProfile, error) {
	secret := strings.TrimSpace(string(key))
	if _, err := cloudstorage.NewBaiduDirectoryBrowser(app, secret, callback, folder); err != nil {
		return BaiduNativeProfile{}, fail("baidu_profile_invalid")
	}
	return BaiduNativeProfile{ClientID: app, Secret: secret, Folder: folder, Callback: callback}, nil
}

// DecodeBaiduManagedReadOnlyMaterial decodes the exact two byte sequences from
// the separately reviewed managed startup. It neither obtains nor authenticates
// the digests or descriptors. The launcher must supply those from the root
// installation and invocation proof, never from a request, argv, or environment.
func DecodeBaiduManagedReadOnlyMaterial(profile, key []byte, profileSHA, keySHA string) (BaiduNativeProfile, error) {
	invalid := func() (BaiduNativeProfile, error) { return BaiduNativeProfile{}, fail("baidu_profile_invalid") }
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
	if strictObject(profile, fields, &p) != nil || p.Version != 1 {
		return invalid()
	}
	u, e := url.Parse(p.Callback)
	if e != nil || u.Hostname() != "127.0.0.1" {
		return invalid()
	}
	return decodeBaiduNativeDirectory(p.App, p.Folder, p.Callback, key)
}
