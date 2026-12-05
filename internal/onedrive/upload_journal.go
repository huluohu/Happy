//go:build linux || darwin

package onedrive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

var ErrUploadJournal = errors.New("onedrive upload journal is unavailable")
var journalDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

const uploadRecordBytes = 2048

// UploadJournal is an owner-private local fence, independent of the
// connection lifetime. It is never a write authorization or a background
// queue. Recovery uses the same directory; stale copies are not authoritative.
type UploadJournal struct {
	root    *os.Root
	account string
	anchor  string
}
type uploadIntent struct {
	Version  int    `json:"version"`
	Key      string `json:"key"`
	Hash     string `json:"sha256"`
	NameHash string `json:"nameSha256"`
	Size     int    `json:"size"`
}
type uploadTerminal struct {
	Version int    `json:"version"`
	Key     string `json:"key"`
	Hash    string `json:"sha256"`
	State   string `json:"state"`
	Item    string `json:"item,omitempty"`
}

func uploadOwner(info fs.FileInfo, permissions fs.FileMode) bool {
	if info == nil || info.Mode().Perm() != permissions {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) &&
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}

// OpenUploadJournal requires an already provisioned private directory and a
// stable hash of the independently verified provider account identity.
func OpenUploadJournal(path, account string) (*UploadJournal, error) {
	if !journalDigest.MatchString(account) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrUploadJournal
	}
	canonical, e := filepath.EvalSymlinks(path)
	if e != nil || canonical != path {
		return nil, ErrUploadJournal
	}
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() || !uploadOwner(st, 0700) {
		return nil, ErrUploadJournal
	}
	root, e := os.OpenRoot(path)
	if e != nil {
		return nil, ErrUploadJournal
	}
	current, e := root.Stat(".")
	if e != nil || !os.SameFile(st, current) || !uploadOwner(current, 0700) {
		root.Close()
		return nil, ErrUploadJournal
	}
	return &UploadJournal{root: root, account: account}, nil
}
func (j *UploadJournal) Close() error {
	if j == nil || j.root == nil {
		return ErrUploadJournal
	}
	return j.root.Close()
}
func journalKey(account, drive, folder, name string) string {
	// Conservative namespace: canonical equivalents and case-folded names use
	// the same fence. The provider also receives conflictBehavior=fail.
	folded := fillName(name)
	key := sha256.Sum256([]byte(strings.Join([]string{"happy-onedrive-create-v1", account, drive, folder, folded}, "\x00")))
	return hex.EncodeToString(key[:])
}

func (j *UploadJournal) putOnce(name string, v any) error {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > uploadRecordBytes {
		return ErrUploadJournal
	}
	f, e := j.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if n, e := f.Write(raw); e != nil || n != len(raw) {
		f.Close()
		return ErrUploadJournal
	}
	e = f.Sync()
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return ErrUploadJournal
	}
	dir, e := j.root.Open(".")
	if e != nil {
		return ErrUploadJournal
	}
	e = dir.Sync()
	closeErr = dir.Close()
	if e != nil || closeErr != nil {
		return ErrUploadJournal
	}
	return nil
}
func (j *UploadJournal) read(name string, target any) error {
	before, e := j.root.Lstat(name)
	if e != nil {
		return e
	}
	if !before.Mode().IsRegular() || !uploadOwner(before, 0600) {
		return ErrUploadJournal
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return ErrUploadJournal
	}
	f, e := j.root.Open(name)
	if e != nil {
		return ErrUploadJournal
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) || !uploadOwner(after, 0600) {
		return ErrUploadJournal
	}
	raw, e := boundedRead(f, uploadRecordBytes)
	if e != nil || json.Unmarshal(raw, target) != nil {
		return ErrUploadJournal
	}
	// These files are written solely by this binary. Require exact canonical
	// encoding; partial or unexpectedly replaced records never become receipts.
	canonical, e := json.Marshal(target)
	if e != nil || string(canonical) != string(raw) {
		return ErrUploadJournal
	}
	return nil
}

func (j *UploadJournal) prior(want uploadIntent, name string) (CreatedFile, error) {
	var intent uploadIntent
	if j.read(want.Key+".intent", &intent) != nil || intent != want {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	var result uploadTerminal
	if j.read(want.Key+".receipt", &result) != nil || result.Version != want.Version || result.Key != want.Key || result.Hash != want.Hash {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	switch result.State {
	case "created":
		if !idPattern.MatchString(result.Item) {
			return CreatedFile{}, ErrUploadUnconfirmed
		}
		return CreatedFile{ID: result.Item, Name: name, SHA256: want.Hash, Size: int64(want.Size), Historical: true}, nil
	case "conflict":
		if result.Item != "" {
			return CreatedFile{}, ErrUploadUnconfirmed
		}
		return CreatedFile{}, ErrUploadConflict
	default:
		return CreatedFile{}, ErrUploadUnconfirmed
	}
}

// CreateDurable persists the intent before any provider request. An unfinished
// intent is conservatively unconfirmed, including power loss before sending.
// An identical repeat may retrieve a historical receipt but never re-sends.
func (u *CreateOnlyUploader) CreateDurable(ctx context.Context, j *UploadJournal, folder, name string, data []byte) (CreatedFile, error) {
	if ctx == nil || ctx.Err() != nil || j == nil || j.root == nil || !j.checkAnchor() || !validNewName(name) || len(data) < 1 || len(data) > maxDownloadBytes || !idPattern.MatchString(folder) {
		return CreatedFile{}, ErrUploadInvalid
	}
	payload := append([]byte(nil), data...)
	hash := sha256.Sum256(payload)
	key := journalKey(j.account, u.scope.drive, folder, name)
	nameHash := sha256.Sum256([]byte(name))
	want := uploadIntent{Version: 1, Key: key, Hash: hex.EncodeToString(hash[:]), NameHash: hex.EncodeToString(nameHash[:]), Size: len(payload)}
	// An orphaned terminal marker means the journal was altered; do not create
	// underneath it. A legitimate prior terminal is returned only with intent.
	if _, e := j.root.Lstat(key + ".receipt"); e == nil {
		return j.prior(want, name)
	} else if !errors.Is(e, os.ErrNotExist) {
		return CreatedFile{}, ErrUploadJournal
	}
	if e := j.putOnce(key+".intent", want); e != nil {
		if errors.Is(e, os.ErrExist) {
			return j.prior(want, name)
		}
		return CreatedFile{}, ErrUploadJournal
	}
	send := ctx
	if j.anchor != "" {
		send = context.WithValue(ctx, pairMutationGuardKey{}, func() bool { return j.checkAnchor() && pairMutationAllowed(ctx) })
	}
	result, e := u.Create(send, folder, name, payload)
	terminal := uploadTerminal{Version: 1, Key: key, Hash: want.Hash}
	switch {
	case e == nil:
		if result.SHA256 != want.Hash || result.Size != int64(want.Size) || !idPattern.MatchString(result.ID) {
			return CreatedFile{}, ErrUploadUnconfirmed
		}
		terminal.State, terminal.Item = "created", result.ID
	case errors.Is(e, ErrUploadConflict):
		terminal.State = "conflict"
	case errors.Is(e, ErrProviderGrant):
		return CreatedFile{}, errors.Join(ErrUploadUnconfirmed, ErrProviderGrant)
	default:
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	if e := j.putOnce(key+".receipt", terminal); e != nil {
		return CreatedFile{}, ErrUploadUnconfirmed
	}
	return result, e
}

func (j *UploadJournal) requireAnchor(want string) error {
	j.anchor = want
	if !j.checkAnchor() {
		return ErrUploadJournal
	}
	return nil
}

func (j *UploadJournal) pairPrior(drive, folder, name, digest string, size int) (CreatedFile, bool, error) {
	key := journalKey(j.account, drive, folder, name)
	_, a := j.root.Lstat(key + ".intent")
	_, b := j.root.Lstat(key + ".receipt")
	if errors.Is(a, os.ErrNotExist) && errors.Is(b, os.ErrNotExist) {
		return CreatedFile{}, false, nil
	}
	if a != nil {
		return CreatedFile{}, true, ErrUploadUnconfirmed
	}
	sum := sha256.Sum256([]byte(name))
	v, e := j.prior(uploadIntent{Version: 1, Key: key, Hash: digest, NameHash: hex.EncodeToString(sum[:]), Size: size}, name)
	if errors.Is(e, ErrUploadConflict) {
		return CreatedFile{}, false, nil
	}
	return v, true, e
}
