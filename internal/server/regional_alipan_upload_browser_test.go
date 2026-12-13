package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

type alipanFixtureUpload struct {
	id, name, parent string
	size             int
	parts            [][]byte
	confirmed        bool
	data             []byte
}
type alipanUploadFixture struct {
	parts                                     *httptest.Server
	journal, identity, fingerprint            string
	t                                         *testing.T
	mu                                        sync.Mutex
	files                                     map[string]*alipanFixtureUpload
	revoke                                    atomic.Bool
	hideMissing                               atomic.Bool
	created, put, complete, roster            atomic.Int32
	childCreated, childPut, childComplete     atomic.Int32
	childMoveAfterComplete                    atomic.Bool
	childCompleteReceived, childAllowComplete chan struct{}
}

func (a *alipanBrowserFixture) scopeNames() []string {
	scope := []string{"user:base", "file:all:read"}
	if a.writeFixture != nil && !a.recoveryOnly.Load() {
		scope = append(scope, "file:all:write")
	}
	return scope
}

func (a *alipanBrowserFixture) file(id string) ([]byte, bool) {
	if data, ok := a.data[id]; ok {
		return data, true
	}
	if a.writeFixture == nil {
		return nil, false
	}
	f := a.writeFixture
	f.mu.Lock()
	defer f.mu.Unlock()
	if up := f.files[id]; up != nil && len(up.data) > 0 {
		return bytes.Clone(up.data), true
	}
	return nil, false
}

func (a *alipanBrowserFixture) fileName(id string) string {
	if name := a.names[id]; name != "" {
		return name
	}
	if a.writeFixture == nil {
		return ""
	}
	f := a.writeFixture
	f.mu.Lock()
	defer f.mu.Unlock()
	if up := f.files[id]; up != nil && len(up.data) > 0 {
		return up.name
	}
	return ""
}

func (f *alipanUploadFixture) parent(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if up := f.files[id]; up != nil && up.parent != "" {
		return up.parent
	}
	return "approved-folder"
}

func (f *alipanUploadFixture) visibleIDs(parent string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	for id, file := range f.files {
		if file.parent == parent || file.parent == "" && parent == "approved-folder" {
			if len(file.data) > 0 && file.name != "lost.bin" && file.name != "child-race.bin" && (!f.hideMissing.Load() || file.name != "missing-binding.txt") {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	return ids
}

func (a *alipanBrowserFixture) enableWrite(t *testing.T, start func(http.Handler) *httptest.Server) {
	f := &alipanUploadFixture{journal: filepath.Join(t.TempDir(), "retained"), identity: strings.Repeat("b1", 32), t: t, files: map[string]*alipanFixtureUpload{}}
	if err := os.Mkdir(f.journal, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.journal, "alipan-journal.identity"), []byte(f.identity+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	f.fingerprint, err = cloudstorage.AlipanOwnedJournalFingerprint(f.journal)
	if err != nil {
		t.Fatal(err)
	}
	f.parts = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for id, upload := range f.files {
			for i := range upload.parts {
				if r.URL.Path != fmt.Sprintf("/parts/%s/u-%s/%d", id, id, i+1) {
					continue
				}
				if upload.parent == "grandchild-folder" {
					f.childPut.Add(1)
				} else {
					f.put.Add(1)
				}
				if r.Method != "PUT" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
					r.URL.RawQuery != "fixture_sig=approved" || upload.parts[i] != nil || f.revoke.Load() {
					t.Error("invalid or duplicate part transfer")
					w.WriteHeader(403)
					return
				}
				b, err := io.ReadAll(io.LimitReader(r.Body, (4<<20)+1))
				if err != nil || len(b) < 1 || len(b) > 4<<20 {
					t.Error("invalid part body")
					w.WriteHeader(400)
					return
				}
				upload.parts[i] = b
				if upload.name == "revoked.bin" {
					f.revoke.Store(true)
				}
				w.Header().Set("ETag", alipanFixtureETag(b))
				w.WriteHeader(200)
				return
			}
		}
		t.Error("part outside held session")
		w.WriteHeader(403)
	}))
	t.Cleanup(f.parts.Close)
	a.writeFixture = f
}

func alipanFixtureETag(b []byte) string {
	return fmt.Sprintf(`"%x"`, sha256.Sum256(b))
}

func (f *alipanUploadFixture) metadata(w http.ResponseWriter, r *http.Request, moveChild func()) bool {
	base := "/adrive/v1.0/openFile/"
	if r.URL.Path != base+"create" && r.URL.Path != base+"complete" && r.URL.Path != base+"listUploadedParts" {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var b struct {
		Drive  string `json:"drive_id"`
		Parent string `json:"parent_file_id"`
		File   string `json:"file_id"`
		Upload string `json:"upload_id"`
		Marker string `json:"part_number_marker"`
		Type   string `json:"type"`
		Name   string `json:"name"`
		Mode   string `json:"check_name_mode"`
		Size   int    `json:"size"`
		Parts  []struct {
			Number int `json:"part_number"`
		} `json:"part_info_list"`
	}
	fail := func() bool { f.t.Error("invalid write request", r.URL.Path); w.WriteHeader(403); return true }
	if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&b) != nil || b.Drive != "owned-resource" || f.revoke.Load() {
		return fail()
	}
	w.Header().Set("Content-Type", "application/json")
	out := json.NewEncoder(w)
	if r.URL.Path == base+"create" {
		childIntent := strings.HasPrefix(b.Name, "child-")
		var id string
		if childIntent {
			id = fmt.Sprintf("child-file-%d", f.childCreated.Add(1))
		} else {
			id = fmt.Sprintf("file-%d", f.created.Add(1))
		}
		if b.Mode != "refuse" || (childIntent && b.Parent != "grandchild-folder") || (!childIntent && b.Parent != "approved-folder") || b.Type != "file" || b.Size < 1 ||
			len(b.Parts) != (b.Size+(4<<20)-1)/(4<<20) {
			return fail()
		}
		reply := map[string]any{"drive_id": b.Drive, "parent_file_id": b.Parent, "file_name": b.Name, "file_id": id}
		up := &alipanFixtureUpload{id: id, name: b.Name, parent: b.Parent, size: b.Size, parts: make([][]byte, len(b.Parts))}
		f.files[id] = up
		switch b.Name {
		case "missing-binding.txt":
			up.data = []byte("same filename and exact bytes, no returned identity")
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		case "raced.txt":
			up.data = []byte("existing contender")
			reply["exist"] = true
		case "rapid.txt":
			up.data = []byte("rapid known bytes")
			reply["rapid_upload"] = true
		default:
			parts := make([]map[string]any, len(b.Parts))
			for i, p := range b.Parts {
				if p.Number != i+1 {
					return fail()
				}
				addr := fmt.Sprintf("%s/parts/%s/u-%s/%d?fixture_sig=approved", f.parts.URL, id, id, p.Number)
				if b.Name == "bad-url.bin" && i == 1 {
					addr += "&access_token=do-not-send"
				}
				parts[i] = map[string]any{"part_number": p.Number, "upload_url": addr}
			}
			reply["upload_id"], reply["part_info_list"] = "u-"+id, parts
		}
		out.Encode(reply)
		return true
	}
	up := f.files[b.File]
	if up == nil || b.Upload != "u-"+b.File || up.data != nil {
		return fail()
	}
	if r.URL.Path == base+"listUploadedParts" {
		f.roster.Add(1)
		n := 0
		if b.Marker != "" {
			if count, err := fmt.Sscanf(b.Marker, "part-%d", &n); err != nil || count != 1 ||
				b.Marker != fmt.Sprintf("part-%d", n) {
				return fail()
			}
		}
		if n < 0 || n >= len(up.parts) || len(up.parts[n]) == 0 {
			return fail()
		}
		part := map[string]any{"part_number": n + 1, "part_size": len(up.parts[n]), "etag": alipanFixtureETag(up.parts[n])}
		reply := map[string]any{"drive_id": b.Drive, "upload_id": b.Upload, "parallelUpload": true, "uploaded_parts": []any{part}}
		if n+1 < len(up.parts) {
			reply["next_part_number_marker"] = fmt.Sprintf("part-%d", n+1)
		}
		switch up.name {
		case "part-roster-mismatch.bin", "child-02-roster-uncertain.bin":
			if n == len(up.parts)-1 {
				part["etag"] = `"different-receipt"`
			}
		case "part-roster-incomplete.bin":
			delete(reply, "next_part_number_marker")
		case "part-roster-cross-session.bin":
			reply["upload_id"] = "not-the-held-session"
		default:
			if n+1 == len(up.parts) {
				up.confirmed = true
			}
		}
		out.Encode(reply)
		return true
	}
	if !up.confirmed || b.Marker != "" {
		return fail()
	}
	for i, part := range up.parts {
		if len(part) == 0 || (i < len(up.parts)-1 && len(part) != 4<<20) {
			return fail()
		}
	}
	joined := bytes.Join(up.parts, nil)
	if len(joined) != up.size {
		return fail()
	}
	if up.parent == "grandchild-folder" {
		f.childComplete.Add(1)
		if up.name == "child-race.bin" && f.childMoveAfterComplete.Swap(false) {
			close(f.childCompleteReceived)
			select {
			case <-f.childAllowComplete:
				moveChild()
			case <-r.Context().Done():
				f.t.Error("lost fixture request before the controlled commit")
				return true
			}
		}
	} else {
		f.complete.Add(1)
	}
	up.data = joined
	if up.name == "lost.bin" || up.name == "child-02-proof-lost.bin" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	out.Encode(map[string]string{"drive_id": b.Drive, "file_id": b.File})
	return true
}
