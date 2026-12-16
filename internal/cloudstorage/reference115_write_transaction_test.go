package cloudstorage

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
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
		r, err := reconcileReference115Create(t.Context(), j, p, a.Folder, a.Name)
		if err != nil || r.State != want || p.readCount != bytes || p.stageCount != 1 || p.publishCount != 0 {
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
	r, err := reconcileReference115Create(t.Context(), j, p, a.Folder, a.Name)
	if err != nil || r.State != "unknown" || p.listCount != 0 {
		t.Fatal("substituted journal allowed provider result request", r)
	}
	j.blocked = false
	again, _ := newReference115Attempt(a.Folder, a.Name, data)
	r = runReference115Create(t.Context(), j, p, again, data)
	if r.State != "unknown" || p.stageCount != 1 || p.publishCount != 0 {
		t.Fatal("restoring original directory replayed the deferred attempt", r, p)
	}
}

func TestReference115ScheduleClassifiesBearerAndTicket401(t *testing.T) {
	for _, tc := range []struct {
		failure    string
		wantExpiry bool
		want       [3]int32
	}{
		{"allocate", true, [3]int32{1, 0, 0}},
		{"media", false, [3]int32{1, 1, 0}},
		{"publish", true, [3]int32{1, 1, 1}},
	} {
		t.Run(tc.failure, func(t *testing.T) {
			const bearer = "local-synthetic-lease"
			data := []byte("isolated receipt attempt")
			a, err := newReference115Attempt("Approved", "Receipt.txt", data)
			if err != nil {
				t.Fatal(err)
			}
			var requests [3]atomic.Int32
			media := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests[1].Add(1)
				if r.URL.Path != "/owned115-stage/"+a.ID || r.URL.RawQuery != "ticket=OwnedTicket" ||
					r.Method != http.MethodPut || r.Header.Get("Authorization") != "" {
					t.Error("invalid independent upload ticket request")
				}
				if tc.failure == "media" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer media.Close()
			tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/owned-reference/115/write/allocate":
					requests[0].Add(1)
					if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+bearer {
						t.Error("allocate was not an authenticated metadata request")
					}
					if tc.failure == "allocate" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"attempt": a.ID, "folder": a.Folder, "url": media.URL + "/owned115-stage/" + a.ID + "?ticket=OwnedTicket"})
				case "/owned-reference/115/write/publish":
					requests[2].Add(1)
					if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+bearer || r.Header.Get("If-None-Match") != "*" {
						t.Error("publication was not an authenticated create-only metadata request")
					}
					w.WriteHeader(http.StatusUnauthorized)
				default:
					t.Error("unexpected reference provider request")
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer tls.Close()
			j := new(reference115TransactionJournal)
			peer := reference115WriteHTTP{r: &reference115Read{api: tls.URL, bytes: media.URL, folder: a.Folder, token: bearer, http: tls.Client()}}
			checkRequests := func() {
				t.Helper()
				got := []int32{requests[0].Load(), requests[1].Load(), requests[2].Load()}
				if !slices.Equal(got, tc.want[:]) {
					t.Fatalf("requests %v; want %v", got, tc.want)
				}
			}
			result, grantErr := runReference115CreateWithGrant(t.Context(), j, peer, a, data)
			checkRequests()
			if result.State != "unknown" || result.SHA256 != "" || j.record != a || errors.Is(grantErr, Err115Expired) != tc.wantExpiry {
				t.Fatalf("wrong receipt or grant result: %+v, err %v; want expiry %v", result, grantErr, tc.wantExpiry)
			}
			again, err := newReference115Attempt(a.Folder, a.Name, data)
			if err != nil {
				t.Fatal(err)
			}
			if retried, grantErr := runReference115CreateWithGrant(t.Context(), j, peer, again, data); retried.State != "unknown" || grantErr != nil || j.record != a {
				t.Fatalf("retained reservation was not preserved: %+v, %v", retried, grantErr)
			}
			checkRequests()
		})
	}
}
