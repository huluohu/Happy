package cloudstorage

import (
	"context"
	"errors"
	"testing"
)

type reference115TransactionJournal struct {
	record  reference115Attempt
	blocked bool
}

func (j *reference115TransactionJournal) current() bool { return !j.blocked }

func (j *reference115TransactionJournal) reserve(a reference115Attempt) error {
	if j.record.ID != "" {
		return Err115AttemptReserved
	}
	j.record = a
	return nil
}
func (j *reference115TransactionJournal) find(folder, name string) (reference115Attempt, error) {
	if j.record.Folder != folder || j.record.Name != name {
		return reference115Attempt{}, Err115AttemptReserved
	}
	return j.record, nil
}

type reference115TransactionPeer struct {
	stageCount, publishCount, listCount, readCount  int
	callbackFailed, collision, listed, wrongAttempt bool
	payload, existing                               []byte
	afterStage                                      func()
}

func (p *reference115TransactionPeer) stage(_ context.Context, _ reference115Attempt, data []byte) error {
	p.stageCount++
	p.payload = append([]byte(nil), data...)
	if p.afterStage != nil {
		p.afterStage()
	}
	if p.callbackFailed {
		return err115CallbackNotConfirmed
	}
	return nil
}
func (p *reference115TransactionPeer) publishAbsent(_ context.Context, _ reference115Attempt) error {
	p.publishCount++
	if p.collision {
		return err115DirectoryNameConflict
	}
	p.listed = true
	return nil
}
func (p *reference115TransactionPeer) lookupAttempt(_ context.Context, a reference115Attempt) (reference115Publication, error) {
	p.listCount++
	if !p.listed {
		return reference115Publication{}, errors.New("directory does not show this attempt")
	}
	attempt := a.ID
	if p.wrongAttempt {
		attempt = "unrelated"
	}
	return reference115Publication{attempt, a.Folder, Entry{ID: "OwnedNewIdentity", Kind: KindBinary, Name: a.Name, Version: "version1", Bytes: int64(a.Size)}}, nil
}
func (p *reference115TransactionPeer) readPublished(_ context.Context, w reference115Publication) (Download, error) {
	p.readCount++
	a, _ := newReference115Attempt(w.Folder, w.Entry.Name, p.payload)
	return Download{Entry: w.Entry, Data: append([]byte(nil), p.payload...), SHA256: a.Digest}, nil
}
func TestReference115WriteCallbackAndDirectoryIdentityAreDifferent(t *testing.T) {
	data := []byte("bytes can land without a directory result")
	a, _ := newReference115Attempt("Approved", "Report.txt", data)
	j := new(reference115TransactionJournal)
	p := &reference115TransactionPeer{callbackFailed: true}
	if r := runReference115Create(t.Context(), j, p, a, data); r.State != "unknown" || p.stageCount != 1 || p.publishCount != 0 || string(p.payload) != string(data) {
		t.Fatal("callback overclaimed", r, p)
	}
	again, _ := newReference115Attempt("Approved", "Report.txt", data)
	// New scope/session still uses the retained original intent.
	if r := runReference115Create(t.Context(), j, p, again, data); r.State != "unknown" || p.stageCount != 1 {
		t.Fatal("replayed on fresh authorization", r, p)
	}
	read := func(want string, bytes int) {
		t.Helper()
		r := reconcileReference115Create(t.Context(), j, p, a.Folder, a.Name)
		if r.State != want || p.readCount != bytes || p.stageCount != 1 || p.publishCount != 0 {
			t.Fatal("wrong reconciliation", r, p)
		}
	}
	read("unknown", 0)
	p.listed = true
	p.wrongAttempt = true
	read("unknown", 0) // Identical bytes, but another provider attempt.
	p.wrongAttempt = false
	read("verified", 1)
}
func TestReference115WriteCollisionKeepsDirectoryNameAndBytes(t *testing.T) {
	data := []byte("this must never overwrite the competing file")
	a, _ := newReference115Attempt("Approved", "Report.txt", data)
	p := &reference115TransactionPeer{collision: true, existing: []byte("competing bytes")}
	r := runReference115Create(t.Context(), new(reference115TransactionJournal), p, a, data)
	if r.State != "kept" || p.stageCount != 1 || p.publishCount != 1 || p.listed || string(p.existing) != "competing bytes" || p.readCount != 0 {
		t.Fatal("same-name collision was not preserved", r, p)
	}
}

func TestReference115OriginalJournalChangesBeforePublication(t *testing.T) {
	data := []byte("the bytes may safely remain staged, never publish")
	a, _ := newReference115Attempt("Approved", "Retained.txt", data)
	j := new(reference115TransactionJournal)
	p := &reference115TransactionPeer{afterStage: func() { j.blocked = true }}
	r := runReference115Create(t.Context(), j, p, a, data)
	if r.State != "unknown" || j.record != a || p.stageCount != 1 || p.publishCount != 0 || p.listCount != 0 || p.readCount != 0 {
		t.Fatal("lost authority after transfer permitted publication or reconciliation", r, p)
	}
	r = reconcileReference115Create(t.Context(), j, p, a.Folder, a.Name)
	if r.State != "unknown" || p.listCount != 0 {
		t.Fatal("substituted journal allowed provider result request", r)
	}
	j.blocked = false
	again, _ := newReference115Attempt(a.Folder, a.Name, data)
	r = runReference115Create(t.Context(), j, p, again, data)
	if r.State != "unknown" || p.stageCount != 1 || p.publishCount != 0 {
		t.Fatal("restoring original directory replayed the deferred attempt", r, p)
	}
}
