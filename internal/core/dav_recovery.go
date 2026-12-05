package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"happy.local/happy/internal/davsource"
)

var (
	ErrDAVRecoveryUnavailable = errors.New("dav_source_recovery_unavailable")
	ErrDAVRecoveryFull        = errors.New("dav_source_recovery_full")
	recoveryID                = regexp.MustCompile(`^[a-f0-9]{64}$`)
	recoverySourceID          = regexp.MustCompile(`^dav-[a-f0-9]{32}$`)
	recoveryPercentEscape     = regexp.MustCompile(`%[a-fA-F0-9]{2}`)
)

const maxDAVRecoveryEntries = 32

type DAVRecoveryItem struct {
	SourceID string   `json:"sourceId"`
	Folder   []string `json:"folder"`
	Name     string   `json:"name"`
	ETag     string   `json:"etag"`
}

type davRecoveryRecord struct {
	Version int `json:"version"`
	DAVRecoveryItem
	SHA256 string `json:"sha256"`
}

type DAVRecoveryPreview struct {
	BackupID string `json:"backupId"`
	DAVRecoveryItem
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type NativeDAVRecovery struct{ path, data string }

func ValidDAVRecoveryID(id string) bool { return recoveryID.MatchString(id) }

// Use a dedicated, owner-private local directory outside the native data tree.
// Retention is manual and the capacity limit refuses new entries without eviction.
func OpenNativeDAVRecovery(path, data string) (*NativeDAVRecovery, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || data == "" {
		return nil, ErrDAVRecoveryUnavailable
	}
	store := &NativeDAVRecovery{path, data}
	root, err := store.open()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := lockNativeDAVCatalog(root)
	if err != nil {
		return nil, ErrDAVRecoveryUnavailable
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return nil, ErrDAVRecoveryUnavailable
	}
	return store, nil
}

func (s *NativeDAVRecovery) open() (*os.Root, error) {
	where, err := filepath.EvalSymlinks(s.path)
	if err != nil {
		return nil, ErrDAVRecoveryUnavailable
	}
	data, err := filepath.Abs(s.data)
	if err != nil {
		return nil, ErrDAVRecoveryUnavailable
	}
	data, err = filepath.EvalSymlinks(data)
	if err != nil {
		return nil, ErrDAVRecoveryUnavailable
	}
	separate := func(parent, child string) bool {
		relative, e := filepath.Rel(parent, child)
		return e == nil && (relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)))
	}
	if !separate(data, where) || !separate(where, data) {
		return nil, ErrDAVRecoveryUnavailable
	}
	root, err := openLocalPrivateInputRoot(s.path)
	if err != nil {
		return nil, ErrDAVRecoveryUnavailable
	}
	return root, nil
}

func davRecoveryIdentity(item DAVRecoveryItem, expected [32]byte) (string, []byte, error) {
	if !recoverySourceID.MatchString(item.SourceID) || !davsource.StrongETag(item.ETag) || item.Folder == nil || len(item.Folder) > 8 {
		return "", nil, ErrDAVRecoveryUnavailable
	}
	segment := func(s string) bool {
		return s != "" && s != "." && s != ".." && len(s) <= 255 && utf8.ValidString(s) &&
			!strings.ContainsAny(s, "\\/:") && strings.IndexFunc(s, unicode.IsControl) == -1 && !recoveryPercentEscape.MatchString(s)
	}
	if !segment(item.Name) {
		return "", nil, ErrDAVRecoveryUnavailable
	}
	for _, part := range item.Folder {
		if !segment(part) {
			return "", nil, ErrDAVRecoveryUnavailable
		}
	}
	raw, err := json.Marshal(davRecoveryRecord{1, item, hex.EncodeToString(expected[:])})
	if err != nil || len(raw) > 8192 {
		return "", nil, ErrDAVRecoveryUnavailable
	}
	id := sha256.Sum256(raw)
	return hex.EncodeToString(id[:]), raw, nil
}

func openDAVRecoveryEntry(root *os.Root, key string) (*os.Root, error) {
	info, err := root.Lstat(key)
	if err != nil {
		return nil, ErrDAVRecoveryUnavailable
	}
	user, valid := localOwner(info)
	if !valid || user != uint64(os.Geteuid()) || info.Mode() != os.ModeDir|0700 {
		return nil, ErrDAVRecoveryUnavailable
	}
	entry, err := root.OpenRoot(key)
	if err != nil {
		return nil, ErrDAVRecoveryUnavailable
	}
	actual, err := entry.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		entry.Close()
		return nil, ErrDAVRecoveryUnavailable
	}
	return entry, nil
}

func verifyDAVRecoveryEntry(entry *os.Root, manifest []byte, digest [32]byte) error {
	meta, err := localRead(entry, "record.json", 8192)
	if err != nil || !bytes.Equal(meta, manifest) {
		return ErrDAVRecoveryUnavailable
	}
	raw, err := localRead(entry, "file", int(davsource.DefaultNativeDownloadLimit))
	defer clear(raw)
	if err != nil || raw == nil || sha256.Sum256(raw) != digest {
		return ErrDAVRecoveryUnavailable
	}
	return nil
}

func saveDAVRecoveryFile(entry *os.Root, name string, raw []byte) error {
	file, err := entry.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrDAVRecoveryUnavailable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !localPrivateFile(file, info) {
		return ErrDAVRecoveryUnavailable
	}
	n, err := file.Write(raw)
	if err != nil || n != len(raw) || file.Sync() != nil || file.Close() != nil {
		return ErrDAVRecoveryUnavailable
	}
	return nil
}

// Save publishes an immutable manifest and payload, reopens the files for
// verification and synchronizes both containing directories before returning.
func (s *NativeDAVRecovery) Save(item DAVRecoveryItem, expected [32]byte, body []byte) (string, error) {
	key, meta, err := davRecoveryIdentity(item, expected)
	if err != nil || len(body) > int(davsource.DefaultNativeDownloadLimit) || sha256.Sum256(body) != expected {
		return "", ErrDAVRecoveryUnavailable
	}
	root, err := s.open()
	if err != nil {
		return "", err
	}
	defer root.Close()
	lock, err := lockNativeDAVCatalog(root)
	if err != nil {
		return "", ErrDAVRecoveryUnavailable
	}
	defer lock.Close()
	existing, err := root.Lstat(key)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", ErrDAVRecoveryUnavailable
	}
	if existing == nil {
		names, err := lock.Readdirnames(maxDAVRecoveryEntries)
		if len(names) >= maxDAVRecoveryEntries {
			return "", ErrDAVRecoveryFull
		}
		if err != nil && !errors.Is(err, io.EOF) || root.Mkdir(key, 0700) != nil {
			return "", ErrDAVRecoveryUnavailable
		}
	}
	entry, err := openDAVRecoveryEntry(root, key)
	if err != nil {
		return "", err
	}
	defer entry.Close()
	if existing == nil {
		if saveDAVRecoveryFile(entry, "file", body) != nil || saveDAVRecoveryFile(entry, "record.json", meta) != nil {
			return "", ErrDAVRecoveryUnavailable
		}
	}
	dir, err := entry.Open(".")
	if err != nil {
		return "", ErrDAVRecoveryUnavailable
	}
	defer dir.Close()
	if verifyDAVRecoveryEntry(entry, meta, expected) != nil || dir.Sync() != nil || lock.Sync() != nil {
		return "", ErrDAVRecoveryUnavailable
	}
	return key, nil
}

func (s *NativeDAVRecovery) Verify(key string, item DAVRecoveryItem, expected [32]byte) error {
	matching, meta, err := davRecoveryIdentity(item, expected)
	if err != nil || matching != key {
		return ErrDAVRecoveryUnavailable
	}
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	entry, err := openDAVRecoveryEntry(root, key)
	if err != nil {
		return err
	}
	defer entry.Close()
	return verifyDAVRecoveryEntry(entry, meta, expected)
}

// ReadVerified returns one private backup by ID. It returns only the bytes
// already checked against an exact canonical record and the ID supplied by
// the owner; no provider or current upstream credential is consulted.
func (s *NativeDAVRecovery) ReadVerified(id string) (DAVRecoveryPreview, []byte, error) {
	var out DAVRecoveryPreview
	if !ValidDAVRecoveryID(id) {
		return out, nil, ErrDAVRecoveryUnavailable
	}
	root, err := s.open()
	if err != nil {
		return out, nil, err
	}
	defer root.Close()
	entry, err := openDAVRecoveryEntry(root, id)
	if err != nil {
		return out, nil, err
	}
	defer entry.Close()
	raw, err := localRead(entry, "record.json", 8192)
	if err != nil || raw == nil {
		return out, nil, ErrDAVRecoveryUnavailable
	}
	var record davRecoveryRecord
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 {
		return out, nil, ErrDAVRecoveryUnavailable
	}
	digest, err := hex.DecodeString(record.SHA256)
	if err != nil || len(digest) != sha256.Size {
		return out, nil, ErrDAVRecoveryUnavailable
	}
	expected := [32]byte(digest)
	matching, manifest, err := davRecoveryIdentity(record.DAVRecoveryItem, expected)
	if err != nil || matching != id || !bytes.Equal(raw, manifest) {
		return out, nil, ErrDAVRecoveryUnavailable
	}
	body, err := localRead(entry, "file", int(davsource.DefaultNativeDownloadLimit))
	if err != nil || body == nil || sha256.Sum256(body) != expected {
		clear(body)
		return out, nil, ErrDAVRecoveryUnavailable
	}
	return DAVRecoveryPreview{id, record.DAVRecoveryItem, record.SHA256, len(body)}, body, nil
}
