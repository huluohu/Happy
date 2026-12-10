package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/filebrowser"
)

func TestDLNAFolderBudgetDoesNotTruncateEligibleRoster(t *testing.T) {
	list := filebrowser.FolderListing{Children: []filebrowser.FolderRecord{}}
	folder := "d-" + strings.Repeat("a", 32)
	var selected []DLNASelection
	for i := range 17 {
		item := filebrowser.Item{ID: fmt.Sprintf("f-%032x", i+1), Name: fmt.Sprintf("owned %02d.WAV", i+1), SHA256: strings.Repeat("b", 64), Revision: 1, Bytes: filebrowser.MaxFileBytes / 4}
		list.Items = append(list.Items, item)
		selected = append(selected, DLNASelection{FolderID: folder, FileID: item.ID, SHA256: item.SHA256, Revision: 1, Title: item.Name, MIME: "audio/wav"})
	}
	list.Items = append(list.Items, filebrowser.Item{Name: "excluded.txt"})
	if view := dlnaFolderView(list); !view.OverLimit || view.Excluded != 1 || len(view.Items) != 17 {
		t.Fatal("folder cap silently truncated or omitted an exclusion", view)
	}
	list.Items = list.Items[:16]
	if view := dlnaFolderView(list); view.OverLimit || len(view.Items) != 16 || !validDLNASelections(selected[:16]) {
		t.Fatal("bounded folder with more than eight files is unavailable", view)
	}
	for i := range list.Items {
		list.Items[i].Bytes = filebrowser.MaxFileBytes
	}
	if view := dlnaFolderView(list); !view.OverLimit || len(view.Items) != 16 {
		t.Fatal("aggregate bytes were accepted or a subset silently returned", view)
	}
	if validDLNASelections(selected) {
		t.Fatal("over-count selection accepted")
	}
	selected[1].FolderID = ""
	if validDLNASelections(selected[:2]) {
		t.Fatal("single-file and folder sources mixed")
	}
}

type dlnaFolderAcceptanceWriter struct {
	g        *Gateway
	save     stateWriter
	observed bool
	blocked  bool
}

func (w *dlnaFolderAcceptanceWriter) Save(s diskState) error {
	if j := s.Jobs[len(s.Jobs)-1]; j.Operation == dlnaStartOperation && (j.Status == "running" || j.Code == errDLNAFolderChanged.Error()) {
		w.observed = true
		// Competing folder operations use TryLock. Inspect the real gate while the
		// first durable DLNA write is in progress, without waiting or scheduling.
		w.blocked = !w.g.enrolledFolderControl.TryLock()
		if !w.blocked {
			w.g.enrolledFolderControl.Unlock()
		}
	}
	return w.save.Save(s)
}

func TestDLNAFolderOnlyAcceptanceOrderingAndReopen(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("roster-changed-%t", changed), func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			if _, err := g.IssueManagementSession(p); err != nil {
				t.Fatal(err)
			}
			path := g.path
			root := filepath.Dir(path)
			if err := os.Mkdir(filepath.Join(root, ownedFolderRootName), 0700); err != nil {
				t.Fatal(err)
			}
			store, err := CreatePrivateFileStorage(filepath.Join(root, ownedFolderRootName, privateFileRootName))
			if err != nil {
				t.Fatal(err)
			}
			binding := filebrowser.FolderBinding{Store: "fs-0123456789abcdef0123456789abcdef", Owner: p.Actor, Epoch: p.IdentityEpoch}
			seed, err := filebrowser.InitialFolderMedia(binding)
			if err != nil {
				t.Fatal(err)
			}
			privateTestCommit(t, store, filebrowser.ImageIdentity{}, seed)
			if err = store.Close(); err != nil {
				t.Fatal(err)
			}
			registration, err := json.Marshal(binding)
			if err != nil {
				t.Fatal(err)
			}
			privateTestWrite(t, filepath.Join(root, ownedFolderRegistrationName), registration)
			var folder string
			upload := func(name string) filebrowser.Item {
				t.Helper()
				var item filebrowser.Item
				e := g.WithEnrolledFolderMedia(t.Context(), p, func(m *filebrowser.FolderMedia, a filebrowser.Access) error {
					if folder == "" {
						l, e := m.List(a, "root")
						if e != nil {
							return e
						}
						d, e := m.Create(a, filebrowser.FolderCreateRequest{Parent: "root", Name: "Owned", ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation})
						if e != nil {
							return e
						}
						folder = d.ID
					}
					l, e := m.List(a, folder)
					if e != nil {
						return e
					}
					item, e = m.Upload(a, filebrowser.FolderUploadRequest{Parent: folder, ParentRevision: l.Current.Revision, Name: name, Version: l.Version, Generation: l.Generation}, []byte("owned folder media fixture"))
					return e
				})
				if e != nil {
					t.Fatal(e)
				}
				return item
			}
			file := upload("one.wav")
			draft := dlnaDraft(t, DLNASelection{FolderID: folder, FileID: file.ID, Revision: file.Revision, SHA256: file.SHA256, Title: file.Name, MIME: "audio/wav"})
			review, err := g.PreviewDLNA(t.Context(), p, draft)
			if err != nil {
				t.Fatal(err)
			}
			if changed {
				upload("two.wav")
			}
			writer := &dlnaFolderAcceptanceWriter{g: g, save: g.writer}
			g.writer = writer
			job, err := g.ExecuteDLNA(p, review.ID, review.Digest, "folder-only")
			if err != nil {
				t.Fatal(err)
			}
			if changed && (job.Status != "failed" || job.Code != "dlna_folder_changed") {
				t.Fatalf("stale job: %+v", job)
			}
			if !writer.observed || !writer.blocked {
				t.Error("folder operation admitted during exact DLNA acceptance")
			}
			if err := g.WithEnrolledFolderMedia(context.Background(), p, func(*filebrowser.FolderMedia, filebrowser.Access) error { return nil }); err != nil {
				t.Fatal("folder gate retained by active snapshot", err)
			}
			if !changed {
				dlnaWait(t, g, p, draft.Name, "listening")
			}
			g.Close()
			reopened, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if reopened.state.PrivateFiles != nil {
				t.Fatal("unexpected flat catalog")
			}
			q, err := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "after clean reopen")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reopened.IssueManagementSession(q); err != nil {
				t.Fatal(err)
			}
			durable, err := reopened.DLNAReadReceipt(q, review.ID, review.Digest)
			expected := "succeeded"
			if changed {
				expected = "failed"
			}
			if err != nil || durable.ID != job.ID || durable.Status != expected || durable.Code != job.Code {
				t.Fatalf("exact reopened receipt %+v %v", durable, err)
			}
			if changed {
				if len(reopened.state.DLNA.Services) != 0 || reopened.state.DLNA.Version != 0 {
					t.Fatal("stale review changed service state")
				}
			} else {
				dlnaWait(t, reopened, q, draft.Name, "restart_locked")
			}
		})
	}
}
