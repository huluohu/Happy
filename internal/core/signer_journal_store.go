package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
)

func journalError() error { return fail("reference_journal_unavailable") }
func journalAuthenticated(a signerJournalAuthority, raw []byte, seal bool) (result []byte, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = journalError()
		}
	}()
	if a == nil || len(raw) == 0 || len(raw) > signerJournalLimit {
		return nil, journalError()
	}
	// Isolate both callback directions, even if an implementation returns a
	// zero-copy view or mutates its input. Only clear buffers owned here.
	input := bytes.Clone(raw)
	defer clear(input)
	var returned []byte
	if seal {
		returned, err = a.SealJournal(input)
	} else {
		returned, err = a.OpenJournal(input)
	}
	if err == nil && len(returned) > 0 && len(returned) <= signerJournalLimit {
		result = bytes.Clone(returned)
	}
	if err != nil || len(result) == 0 || len(result) > signerJournalLimit {
		return nil, journalError()
	}
	return result, nil
}
func journalHash(value string) bool {
	raw, e := hex.DecodeString(value)
	return e == nil && len(raw) == 32 && hex.EncodeToString(raw) == value
}
func validJournalRecord(r signerJournalRecord) bool {
	if !signerReferenceName.MatchString(r.ID) || !journalHash(r.Digest) || !signerReferenceName.MatchString(r.Actor) || !signerReferenceName.MatchString(r.Epoch) || !namePattern.MatchString(r.Certificate) || !journalHash(r.Fingerprint) || r.Version > 9007199254740991 || len(r.Listen) > 64 || r.At.IsZero() || !r.Expires.After(r.At) {
		return false
	}
	if _, e := netip.ParseAddrPort(r.Listen); e != nil {
		return false
	}
	return r.State == "unknown" || r.State == "confirmed" || r.State == "not_applied"
}
func decodeReferenceJournal(raw []byte, namespace string, a signerJournalAuthority) (signerJournalPayload, error) {
	payload, e := journalAuthenticated(a, raw, false)
	if e != nil {
		return signerJournalPayload{}, e
	}
	defer clear(payload)
	var p signerJournalPayload
	if json.Unmarshal(payload, &p) != nil || p.Schema != 1 || p.Namespace != namespace || p.Revision == 0 || p.Revision > 9007199254740991 || p.Records == nil || len(p.Records) > 64 {
		return signerJournalPayload{}, journalError()
	}
	canonical, e := json.Marshal(p)
	if e != nil || !bytes.Equal(canonical, payload) {
		return signerJournalPayload{}, journalError()
	}
	prior := ""
	for _, r := range p.Records {
		if !validJournalRecord(r) || r.ID <= prior {
			return signerJournalPayload{}, journalError()
		}
		prior = r.ID
	}
	return p, nil
}
func openReferenceJournal(directory, namespace string, a signerJournalAuthority, fresh bool) (*signerReferenceJournal, error) {
	if a == nil || !signerReferenceName.MatchString(namespace) || (runtime.GOOS != "darwin" && runtime.GOOS != "linux") {
		return nil, journalError()
	}
	dir, e := filepath.Abs(directory)
	if e != nil || localCheckAncestry(dir, true) != nil {
		return nil, journalError()
	}
	expected, e := os.Lstat(dir)
	if e != nil || !expected.IsDir() || expected.Mode()&os.ModeSymlink != 0 || expected.Mode().Perm() != 0700 {
		return nil, journalError()
	}
	uid, ok := localOwner(expected)
	if !ok || uid != uint64(os.Geteuid()) {
		return nil, journalError()
	}
	dir, e = filepath.EvalSymlinks(dir)
	if e != nil || localCheckAncestry(dir, false) != nil {
		return nil, journalError()
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, journalError()
	}
	j := &signerReferenceJournal{&signerReferenceJournalData{root: root, directory: dir, info: expected, authority: a, readOnly: !fresh, payload: signerJournalPayload{Schema: 1, Namespace: namespace, Revision: 1, Records: []signerJournalRecord{}}}}
	abort := func() (*signerReferenceJournal, error) { j.Close(); return nil, journalError() }
	if j.directoryValid() != nil {
		return abort()
	}
	if _, e = root.Lstat(signerJournalName + ".lock"); e == nil {
		if _, e = localRead(root, signerJournalName+".lock", 128); e != nil {
			return abort()
		}
	} else if !os.IsNotExist(e) {
		return abort()
	}
	j.lock, e = lockState(filepath.Join(dir, signerJournalName))
	if e != nil {
		return abort()
	}
	actual, e := j.lock.Stat()
	named, ne := root.Lstat(signerJournalName + ".lock")
	if e != nil || ne != nil || !localPrivateFile(j.lock, actual) || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(actual, named) {
		return abort()
	}
	raw, e := localRead(root, signerJournalName, signerJournalLimit)
	if e != nil {
		return abort()
	}
	if fresh {
		if raw != nil {
			return abort()
		}
		if e = j.save(j.payload); e != nil {
			return abort()
		}
	} else {
		if len(raw) == 0 {
			return abort()
		}
		j.payload, e = decodeReferenceJournal(raw, namespace, a)
		if e != nil {
			return abort()
		}
		j.last = sha256.Sum256(raw)
	}
	return j, nil
}
func (j *signerReferenceJournal) directoryValid() error {
	named, e := os.Lstat(j.directory)
	if e != nil || named.Mode()&os.ModeSymlink != 0 || named.Mode().Perm() != 0700 || !os.SameFile(j.info, named) {
		return journalError()
	}
	dir, e := j.root.Open(".")
	if e != nil {
		return journalError()
	}
	defer dir.Close()
	actual, e := dir.Stat()
	if e != nil || !os.SameFile(j.info, actual) || !localDescriptorACL(dir) {
		return journalError()
	}
	return nil
}
func (j *signerReferenceJournal) current() error {
	if j.closed || j.fenced || j.directoryValid() != nil {
		j.fenced = true
		return journalError()
	}
	raw, e := localRead(j.root, signerJournalName, signerJournalLimit)
	if e != nil || len(raw) == 0 || sha256.Sum256(raw) != j.last {
		j.fenced = true
		return journalError()
	}
	return nil
}
func (j *signerReferenceJournal) check() error { j.mu.Lock(); defer j.mu.Unlock(); return j.current() }
func (j *signerReferenceJournal) hit(phase string) error {
	if j.fault != nil {
		return j.fault(phase)
	}
	return nil
}

// Callers hold journal.mu. Writes are never retried on ambiguous errors.
func (j *signerReferenceJournal) save(next signerJournalPayload) (err error) {
	defer func() {
		if recover() != nil {
			err = journalError()
		}
		if err != nil {
			j.fenced = true
			err = journalError()
		}
	}()
	if j.directoryValid() != nil {
		return journalError()
	}
	payload, e := json.Marshal(next)
	if e != nil {
		return journalError()
	}
	defer clear(payload)
	raw, e := journalAuthenticated(j.authority, payload, true)
	if e != nil {
		return e
	}
	defer clear(raw)
	verified, verifyErr := decodeReferenceJournal(raw, next.Namespace, j.authority)
	canonical, marshalErr := json.Marshal(verified)
	if verifyErr != nil || marshalErr != nil || !bytes.Equal(canonical, payload) {
		return journalError()
	}
	if e = j.hit("before-temp"); e != nil {
		return e
	}
	name := ".signer-journal-" + NewID()
	file, e := j.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer j.root.Remove(name)
	defer file.Close()
	n, e := file.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e != nil {
		return e
	}
	if e = j.hit("after-write"); e != nil {
		return e
	}
	if e = j.hit("before-file-sync"); e != nil {
		return e
	}
	if e = file.Sync(); e != nil {
		return e
	}
	if e = j.hit("after-file-sync"); e != nil {
		return e
	}
	if e = file.Close(); e != nil {
		return e
	}
	if e = j.hit("after-close"); e != nil {
		return e
	}
	if e = j.directoryValid(); e != nil {
		return e
	}
	if e = j.hit("before-rename"); e != nil {
		return e
	}
	if e = j.root.Rename(name, signerJournalName); e != nil {
		return e
	}
	if e = j.hit("after-rename"); e != nil {
		return e
	}
	if e = j.hit("before-directory-sync"); e != nil {
		return e
	}
	dir, e := j.root.Open(".")
	if e != nil {
		return e
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return e
	}
	if e = j.hit("after-directory-sync"); e != nil {
		return e
	}
	if e = j.directoryValid(); e != nil {
		return e
	}
	j.payload = next
	j.last = sha256.Sum256(raw)
	return nil
}
func (j *signerReferenceJournal) begin(r signerJournalRecord) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e := j.current(); e != nil {
		return e
	}
	if j.readOnly {
		return fail("reference_recovery_readonly")
	}
	if !validJournalRecord(r) || r.State != "unknown" || len(j.payload.Records) >= 64 {
		return journalError()
	}
	for _, old := range j.payload.Records {
		if old.ID == r.ID {
			return fail("reference_journal_conflict")
		}
	}
	next := j.payload
	next.Revision++
	next.Records = append(append([]signerJournalRecord(nil), j.payload.Records...), r)
	sort.Slice(next.Records, func(i, k int) bool { return next.Records[i].ID < next.Records[k].ID })
	if next.Revision > 9007199254740991 {
		return journalError()
	}
	return j.save(next)
}
func (j *signerReferenceJournal) finish(id, digest, state string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e := j.current(); e != nil {
		return e
	}
	if state != "unknown" && state != "confirmed" && state != "not_applied" {
		return journalError()
	}
	next := j.payload
	next.Records = append([]signerJournalRecord(nil), j.payload.Records...)
	for i, r := range next.Records {
		if r.ID != id || r.Digest != digest {
			continue
		}
		if r.State == state {
			return nil
		}
		if r.State != "unknown" {
			return fail("reference_evidence_conflict")
		}
		next.Records[i].State = state
		next.Revision++
		if next.Revision > 9007199254740991 {
			return journalError()
		}
		return j.save(next)
	}
	return fail("reference_unavailable")
}
func (j *signerReferenceJournal) record(id, digest string) (signerJournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e := j.current(); e != nil {
		return signerJournalRecord{}, e
	}
	for _, r := range j.payload.Records {
		if r.ID == id && r.Digest == digest {
			return r, nil
		}
	}
	return signerJournalRecord{}, fail("reference_unavailable")
}
func (j *signerReferenceJournal) Close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return
	}
	j.closed = true
	if j.lock != nil {
		j.lock.Close()
	}
	if j.root != nil {
		j.root.Close()
	}
}
