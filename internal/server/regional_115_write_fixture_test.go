package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

const owned115Lost = "115-unknown.txt"
const owned115Race = "115-competitor.txt"
const owned115Good = "115-upload.txt"
const owned115Pair = "115-pair-local.txt"
const owned115PairData = "local bytes added through the 115 pair"
const owned115TimedLocal = "115-timed-local.txt"
const owned115TimedLocalData = "local bytes added after the schedule starts"
const owned115TimedRemote = "115-timed-remote.txt"
const owned115TimedRemoteData = "remote bytes added after the schedule starts"
const owned115GoodData = "exact newly published file"
const owned115LostData = "exact stored but delayed directory file"
const owned115RaceData = "original competing file, must be retained"
const owned115RaceProbe = "must not overwrite directory competitor"

type owned115WriteAction struct {
	ID, Folder, Name, SHA256 string
	Size                     int
}
type owned115WriteState struct {
	t                              *testing.T
	journal                        cloudstorage.Reference115OwnedWriter
	lock                           sync.Mutex
	attempts                       map[string]owned115WriteAction
	objects                        map[string]string
	published                      map[string]string
	allocations, stages, publishes atomic.Int32
	unrelated, expireTimedResult   atomic.Bool
	loseTimedPublishReply          atomic.Bool
	lostTimedPublishReplies        atomic.Int32
	expiredTimedResults            atomic.Int32
}

func startOwned115Write(t *testing.T) *owned115WriteState {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "retained")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	identity := strings.Repeat("c", 64)
	if err := os.WriteFile(filepath.Join(dir, "115-journal.identity"), []byte(identity+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fingerprint, e := cloudstorage.Reference115JournalFingerprint(dir)
	if e != nil {
		t.Fatal(e)
	}
	return &owned115WriteState{t: t, journal: cloudstorage.Reference115OwnedWriter{Directory: dir, Identity: identity, Profile: "owned-115-write", Fingerprint: fingerprint}, attempts: map[string]owned115WriteAction{}, objects: map[string]string{}, published: map[string]string{}}
}
func (s *owned115WriteState) transfer(w http.ResponseWriter, r *http.Request) bool {
	const prefix = "/owned115-stage/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	s.stages.Add(1)
	if r.Method != "PUT" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.URL.RawQuery != "ticket=StageTicket" {
		s.t.Error("wrong upload egress or metadata bearer leak")
		w.WriteHeader(403)
		return true
	}
	id := strings.TrimPrefix(r.URL.Path, prefix)
	b, e := io.ReadAll(io.LimitReader(r.Body, 128))
	s.lock.Lock()
	defer s.lock.Unlock()
	a, ok := s.attempts[id]
	if !ok || e != nil || len(b) != a.Size || fmt.Sprintf("%x", sha256.Sum256(b)) != a.SHA256 || s.objects[id] != "" {
		s.t.Error("invalid transfer or replay")
		w.WriteHeader(409)
		return true
	}
	s.objects[id] = string(b)
	if a.Name == owned115Lost {
		w.WriteHeader(203)
		io.WriteString(w, `{"error":"CallbackFailed"}`)
		return true
	}
	w.WriteHeader(204)
	return true
}
func (s *owned115WriteState) publish(a owned115WriteAction) { s.published["Written"+a.ID] = a.ID }
func (s *owned115WriteState) extraFile(id string) (name, data string, ok bool) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if id == "Competitor" && s.published[id] != "" {
		return owned115Race, owned115RaceData, true
	}
	aID, ok := s.published[id]
	if !ok {
		return "", "", false
	}
	return s.attempts[aID].Name, s.objects[aID], true
}
func (s *owned115WriteState) ids() []string {
	s.lock.Lock()
	defer s.lock.Unlock()
	ids := []string{}
	for id := range s.published {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
func (s *owned115WriteState) metadata(w http.ResponseWriter, r *http.Request, media string) bool {
	const prefix = "/owned-reference/115/write/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	if !owned115WriteBearer(r.Header.Get("Authorization")) {
		s.t.Error("write API denied wrong bearer")
		w.WriteHeader(403)
		return true
	}
	action := strings.TrimPrefix(r.URL.Path, prefix)
	s.lock.Lock()
	defer s.lock.Unlock()
	if action == "result" {
		attempt := r.URL.Query().Get("attempt")
		a, ok := s.attempts[attempt]
		if !ok || r.Method != "GET" || r.URL.Query().Get("folder") != owned115Folder {
			w.WriteHeader(404)
			return true
		}
		id := "Written" + a.ID
		if s.published[id] == "" {
			w.WriteHeader(404)
			return true
		}
		if a.Name == owned115TimedLocal && s.expireTimedResult.Load() {
			s.expiredTimedResults.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		confirmed := a.ID
		if a.Name == owned115Lost && s.unrelated.Load() {
			confirmed = "another-attempt"
		}
		json.NewEncoder(w).Encode(map[string]any{"attempt": confirmed, "folder": a.Folder, "entry": map[string]any{"id": id, "name": a.Name, "kind": "binary", "bytes": a.Size, "version": "v1"}})
		return true
	}
	var a owned115WriteAction
	if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&a) != nil || len(a.ID) != 32 || a.Folder != owned115Folder ||
		!slices.Contains([]string{owned115Good, owned115Race, owned115Lost, owned115Pair, owned115TimedLocal}, a.Name) {
		s.t.Error("unadmitted mutation")
		w.WriteHeader(403)
		return true
	}
	switch action {
	case "allocate":
		s.allocations.Add(1)
		for _, old := range s.attempts {
			if old.Name == a.Name {
				s.t.Error("allocation replay")
				w.WriteHeader(409)
				return true
			}
		}
		s.attempts[a.ID] = a
		json.NewEncoder(w).Encode(map[string]string{"attempt": a.ID, "folder": a.Folder, "url": media + "/owned115-stage/" + a.ID + "?ticket=StageTicket"})
	case "publish":
		s.publishes.Add(1)
		if s.attempts[a.ID] != a || s.objects[a.ID] == "" || r.Header.Get("If-None-Match") != "*" || a.Name == owned115Lost {
			s.t.Error("publication missing create-only precondition or used uncertain bytes")
			w.WriteHeader(403)
			return true
		}
		if a.Name == owned115Race {
			// Another client wins at the name-atomic publication boundary.
			s.published["Competitor"] = "separate-object-key"
			w.WriteHeader(409)
			json.NewEncoder(w).Encode(map[string]string{"attempt": a.ID, "folder": a.Folder, "name": a.Name, "reason": "directory-name-held"})
			return true
		}
		s.publish(a)
		if a.Name == owned115TimedLocal && s.loseTimedPublishReply.Load() {
			s.lostTimedPublishReplies.Add(1)
			// Close the response without sending an HTTP status, after
			// the synthetic provider has committed the publication.
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(204)
	default:
		s.t.Error("unexpected mutation")
		w.WriteHeader(404)
	}
	return true
}
