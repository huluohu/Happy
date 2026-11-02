package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"time"
	"unicode/utf8"
)

const localJournalName = "state.json.identity-pending"

// LocalIdentity is an opaque OS-custody capability, never an HTTP/MCP credential.
// Its factory never restores listeners or writes state. Close releases custody.
type LocalIdentity struct{ *localIdentityData }

// Indirection also prevents fmt from recursively expanding private buffers
// when this opaque value appears inside a non-interfaceable private field.
type localIdentityData struct {
	g             *Gateway
	root          *os.Root
	directory     string
	directoryInfo os.FileInfo
	source        []byte
	sourceHash    [32]byte
	marker        []byte
	pending       []byte
	expires       time.Time
	session       string
	generation    string
	approval      *localIdentityApproval
	spent         bool
	fault         func(string) error
}

func (localIdentityData) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private local identity custody]")
}
func (LocalIdentity) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private local identity custody]")
}
func localOwner(info os.FileInfo) (uint64, bool) {
	value := reflect.ValueOf(info.Sys())
	if !value.IsValid() {
		return 0, false
	}
	if value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return 0, false
	}
	uid := value.FieldByName("Uid")
	if !uid.IsValid() || !uid.CanUint() {
		return 0, false
	}
	return uid.Uint(), true
}
func localPrivateFile(file *os.File, info os.FileInfo) bool {
	uid, ok := localOwner(info)
	return ok && uid == uint64(os.Geteuid()) && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && singleLink(info) && localDescriptorACL(file)
}
func localCheckAncestry(directory string, systemAliases bool) error {
	for current := directory; ; current = filepath.Dir(current) {
		expected, e := os.Lstat(current)
		if e != nil {
			return fail("local_unsafe_ancestry")
		}
		uid, ok := localOwner(expected)
		// macOS exposes these root-owned aliases. Check the original path as
		// well as its canonical target; user-created intermediate aliases do
		// not gain custody merely because EvalSymlinks discards them.
		if expected.Mode()&os.ModeSymlink != 0 {
			if !systemAliases || !ok || uid != 0 || (current != "/var" && current != "/tmp" && current != "/etc") {
				return fail("local_unsafe_ancestry")
			}
			continue
		}
		if !expected.IsDir() {
			return fail("local_unsafe_ancestry")
		}
		if !ok || (uid != 0 && uid != uint64(os.Geteuid())) || expected.Mode().Perm()&0022 != 0 && expected.Mode()&os.ModeSticky == 0 {
			return fail("local_unsafe_ancestry")
		}
		f, e := os.Open(current + "/.")
		if e != nil {
			return fail("local_unsafe_ancestry")
		}
		actual, se := f.Stat()
		acl := localDescriptorACL(f)
		f.Close()
		if se != nil || !os.SameFile(expected, actual) || !acl {
			return fail("local_acl_unverified")
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	return nil
}
func localRead(root *os.Root, name string, limit int) ([]byte, error) {
	info, e := root.Lstat(name)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fail("local_file_unsafe")
	}
	file, e := siteOpen(root, name)
	if e != nil {
		return nil, fail("local_file_unsafe")
	}
	defer file.Close()
	actual, e := file.Stat()
	if e != nil || !localPrivateFile(file, actual) || actual.Size() > int64(limit) {
		return nil, fail("local_file_unsafe")
	}
	raw, e := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if e != nil || len(raw) > limit {
		clear(raw)
		return nil, fail("local_file_unsafe")
	}
	after, e := root.Lstat(name)
	if e != nil || !os.SameFile(actual, after) || after.Mode()&os.ModeSymlink != 0 || after.Mode().Perm() != 0600 {
		clear(raw)
		return nil, fail("local_file_unsafe")
	}
	return raw, nil
}
func localDecodeState(raw []byte) (diskState, error) {
	s := diskState{State: State{Schema: 2, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Keys: map[string]string{}}
	if raw == nil {
		return s, nil
	}
	if len(raw) > stateMaxBytes || !utf8.Valid(raw) {
		return diskState{}, fail("local_state_invalid")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if d.Decode(&s) != nil {
		return diskState{}, fail("local_state_invalid")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return diskState{}, fail("local_state_invalid")
	}
	if (s.Schema != 1 && s.Schema != 2 && s.Schema != 3 && s.Schema != 4 && s.Schema != 5 && s.Schema != 6 && s.Schema != 7 && s.Schema != 8 && s.Schema != 9 && s.Schema != 10 && s.Schema != 11 && s.Schema != 12) || s.AppliedVersion > s.Version || validateServices(s.Services) != nil || !validFrontendTLSPolicies(s) {
		return diskState{}, fail("local_state_invalid")
	}
	if s.Keys == nil {
		s.Keys = map[string]string{}
	}
	if s.Services == nil {
		s.Services = []Spec{}
	}
	if s.Jobs == nil {
		s.Jobs = []Job{}
	}
	if s.Audit == nil {
		s.Audit = []Audit{}
	}
	if s.Snapshots == nil {
		s.Snapshots = []ConfigSnapshot{}
	}
	return s, nil
}
func OpenLocalIdentity(path string, policy *identity.PasswordPolicy) (*LocalIdentity, error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return nil, fail("local_identity_platform_unavailable")
	}
	if filepath.Base(path) != "state.json" {
		return nil, fail("local_identity_path_invalid")
	}
	directory, e := filepath.Abs(filepath.Dir(path))
	if e != nil {
		return nil, fail("local_custody_unavailable")
	}
	expected, e := os.Lstat(directory)
	if e != nil || !expected.IsDir() || expected.Mode()&os.ModeSymlink != 0 || expected.Mode().Perm() != 0700 {
		return nil, fail("local_custody_unavailable")
	}
	uid, ok := localOwner(expected)
	if !ok || uid != uint64(os.Geteuid()) {
		return nil, fail("local_custody_unavailable")
	}
	if e = localCheckAncestry(directory, true); e != nil {
		return nil, e
	}
	directory, e = filepath.EvalSymlinks(directory)
	if e != nil {
		return nil, fail("local_custody_unavailable")
	}
	if e = localCheckAncestry(directory, false); e != nil {
		return nil, e
	}
	root, e := os.OpenRoot(directory)
	if e != nil {
		return nil, fail("local_custody_unavailable")
	}
	bad := func(e error) (*LocalIdentity, error) { root.Close(); return nil, e }
	current, e := root.Stat(".")
	if e != nil || !os.SameFile(expected, current) {
		return bad(fail("local_custody_unavailable"))
	}
	// Pre-check an existing lock, then verify the actual locked descriptor. Only
	// this root's proven owner or root could race it after the ancestry proof.
	if _, e = root.Lstat("state.json.lock"); e == nil {
		b, err := localRead(root, "state.json.lock", 128)
		clear(b)
		if err != nil {
			return bad(err)
		}
	} else if !os.IsNotExist(e) {
		return bad(fail("local_file_unsafe"))
	}
	lock, e := lockState(filepath.Join(directory, "state.json"))
	if e != nil {
		return bad(e)
	}
	abort := func(e error) (*LocalIdentity, error) { lock.Close(); return bad(e) }
	lockInfo, e := lock.Stat()
	named, ne := root.Lstat("state.json.lock")
	if e != nil || ne != nil || !localPrivateFile(lock, lockInfo) || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(lockInfo, named) {
		return abort(fail("local_file_unsafe"))
	}
	raw, e := localRead(root, "state.json", stateMaxBytes)
	if e != nil {
		return abort(e)
	}
	state, e := localDecodeState(raw)
	if e != nil {
		clear(raw)
		return abort(e)
	}
	marker, e := localRead(root, "state.json.identity-required", 128)
	if e != nil {
		clear(raw)
		return abort(e)
	}
	pending, e := localRead(root, localJournalName, stateMaxBytes+8192)
	if e != nil {
		clear(raw)
		clear(marker)
		return abort(e)
	}
	if marker != nil && string(marker) != identityMarker || marker != nil && state.Identity == nil && pending == nil || (state.Schema == 3 || state.Schema == 4 || state.Schema == 5 || state.Schema == 6 || state.Schema == 7 || state.Schema == 8 || state.Schema == 9 || state.Schema == 10 || state.Schema == 11 || state.Schema == 12) && state.Identity == nil {
		return abort(fail("identity_recovery_required"))
	}
	g := &Gateway{accountPolicy: policy, auditKey: sha256.Sum256([]byte(NewID())), path: filepath.Join(directory, "state.json"), state: state, lock: lock, now: time.Now, plans: map[string]Plan{}, accountPlans: map[string]*accountApproval{}}
	return &LocalIdentity{localIdentityData: &localIdentityData{g: g, root: root, directory: directory, directoryInfo: current, source: raw, sourceHash: sha256.Sum256(raw), marker: marker, pending: pending, expires: g.now().Add(3 * time.Minute), session: NewID(), generation: NewID()}}, nil
}
func (c *LocalIdentity) Close() {
	if c == nil || c.localIdentityData == nil {
		return
	}
	if c.g != nil {
		c.g.Close()
		c.g.mu.Lock()
		defer c.g.mu.Unlock()
	}
	if c.root != nil {
		c.root.Close()
	}
	clear(c.source)
	clear(c.marker)
	clear(c.pending)
	clear(c.sourceHash[:])
	c.approval = nil
	c.session = ""
	c.generation = ""
}
