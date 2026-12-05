package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/filebrowser/filebrowsertest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileInspectionReadOnlyCompanion(t *testing.T) {
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	g.Close()
	before := privateTestBytes(t, g.path)
	index := privateTestBytes(t, filepath.Join(fileInitRoot(g), privateFileIndex))
	r, e := InspectLocalRecovery(filepath.Dir(g.path), g.path)
	if e != nil || r.Source.Format != "enrolled" || r.Source.Schema != 19 || r.Source.UnresolvedJobs != 0 || r.Candidate != r.Source {
		t.Fatal(r, e)
	}
	if !bytes.Equal(before, privateTestBytes(t, g.path)) || !bytes.Equal(index, privateTestBytes(t, filepath.Join(fileInitRoot(g), privateFileIndex))) {
		t.Fatal("inspection wrote")
	}
	candidate := filepath.Join(localPrivateDir(t), "candidate.json")
	privateTestWrite(t, candidate, before)
	r, e = InspectLocalRecovery(filepath.Dir(g.path), candidate)
	if e != nil || r.Candidate.Format != "invalid" {
		t.Fatal("unverified companion inferred", r, e)
	}
	privateTestWrite(t, filepath.Join(fileInitRoot(g), "stray"), []byte("retained"))
	r, e = InspectLocalRecovery(filepath.Dir(g.path), g.path)
	if e == nil && r.Source.Format != "invalid" {
		t.Fatal("stray custody accepted", r)
	}
}
func TestFileInspectionInitializingIsOneUnresolved(t *testing.T) {
	for _, side := range []string{"absent", "empty", "initial", "partial", "stray"} {
		t.Run(side, func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			plan := fileInitPreview(t, g, p)
			g.fileCreate = func(string) (filebrowser.Storage, error) { return nil, errors.New("synthetic stop after guard") }
			_, _ = g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey())
			g.Close()
			if side != "absent" {
				if e := os.Mkdir(fileInitRoot(g), 0700); e != nil {
					t.Fatal(e)
				}
			}
			if side == "initial" {
				raw, e := filebrowser.InitialImage(plan.StoreID)
				if e != nil {
					t.Fatal(e)
				}
				privateTestWrite(t, filepath.Join(fileInitRoot(g), privateFileIndex), raw)
			}
			if side == "partial" {
				privateTestWrite(t, filepath.Join(fileInitRoot(g), privateFileIndex), []byte("{"))
			}
			if side == "stray" {
				privateTestWrite(t, filepath.Join(fileInitRoot(g), "temp"), []byte("x"))
			}
			r, e := InspectLocalRecovery(filepath.Dir(g.path), g.path)
			valid := side == "absent" || side == "empty" || side == "initial"
			if valid {
				if e != nil || r.Source.Format != "enrolled" || r.Source.UnresolvedJobs != 1 {
					t.Fatal(r, e)
				}
				reopen, e := Open(g.path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopen.Close()
				if reopen.state.PrivateFiles.Phase != "initializing" || reopen.state.Jobs[0].Status != "unknown" || reopen.state.Jobs[0].Code != "interrupted" {
					t.Fatal("promoted initialization")
				}
			} else if e == nil && r.Source.Format != "invalid" {
				t.Fatal("invalid companion admitted")
			}
		})
	}
}
func TestFileInspectionOrphanBeforeStartup(t *testing.T) {
	g, p := fileInitializationGateway(t)
	_ = p
	g.Close()
	before := privateTestBytes(t, g.path)
	if e := os.Mkdir(fileInitRoot(g), 0700); e != nil {
		t.Fatal(e)
	}
	if x, e := Open(g.path); e == nil {
		x.Close()
		t.Fatal("orphan adopted")
	}
	if !bytes.Equal(before, privateTestBytes(t, g.path)) {
		t.Fatal("orphan startup wrote")
	}
	var s diskState
	if e := json.Unmarshal(before, &s); e != nil {
		t.Fatal(e)
	}
}

type fileIntentStopStorage struct {
	filebrowser.Storage
	commits int
}

func (s *fileIntentStopStorage) Commit(previous filebrowser.ImageIdentity, next []byte) (filebrowser.CommitResult, error) {
	s.commits++
	if s.commits == 2 {
		return filebrowser.CommitResult{}, errors.New("stop before final image")
	}
	return s.Storage.Commit(previous, next)
}
func TestFileInspectionRealAcceptedIntentAndContinuity(t *testing.T) {
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	id := g.state.PrivateFiles.StoreID
	g.Close()
	native, e := OpenPrivateFileStorage(fileInitRoot(g))
	if e != nil {
		t.Fatal(e)
	}
	wrapped := &fileIntentStopStorage{Storage: native, commits: 100}
	s, e := filebrowser.Open(wrapped, id)
	if e != nil {
		t.Fatal(e)
	}
	a := filebrowsertest.NewAccess(filebrowsertest.Claims{OwnerID: p.Actor, Epoch: p.IdentityEpoch, SessionBinding: "inspection-only-fixture", IdentityVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}, nil)
	defer a.Close()
	st, e := s.Reserve(a, "synthetic original.bin", 4)
	if e != nil {
		t.Fatal(e)
	}
	st, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader([]byte{0, 255, 3, 4}))
	if e != nil {
		t.Fatal(e)
	}
	plan, e := s.Preview(a, filebrowser.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	wrapped.commits = 0
	if _, e = s.Execute(a, plan.ID, fileInitKey()); e == nil {
		t.Fatal("no stopped final")
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	index := filepath.Join(fileInitRoot(g), privateFileIndex)
	before := privateTestBytes(t, index)
	r, e := InspectLocalRecovery(filepath.Dir(g.path), g.path)
	if e != nil || r.Source.UnresolvedJobs != 1 || r.Candidate != r.Source {
		t.Fatal(r, e)
	}
	if !bytes.Equal(before, privateTestBytes(t, index)) {
		t.Fatal("inspection cleaned intent")
	}
	_, e = inspectLocalRecovery(filepath.Dir(g.path), g.path, func(path string, n int) ([]byte, error) {
		raw, e := readLocalPrivateInput(path, n)
		if e == nil {
			privateTestWrite(t, index, append(append([]byte{}, before...), byte(' ')))
		}
		return raw, e
	})
	if e == nil {
		t.Fatal("changed companion accepted")
	}
	privateTestWrite(t, index, before)
	entries, e := os.ReadDir(fileInitRoot(g))
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "b-") {
			if e = os.Rename(filepath.Join(fileInitRoot(g), entry.Name()), filepath.Join(filepath.Dir(g.path), "retained-missing-blob")); e != nil {
				t.Fatal(e)
			}
			break
		}
	}
	r, e = InspectLocalRecovery(filepath.Dir(g.path), g.path)
	if e == nil && r.Source.Format != "invalid" {
		t.Fatal("missing immutable reference accepted")
	}
}
func TestFileInspectionRejectsMissingWrongAndBadReferences(t *testing.T) {
	for _, change := range []string{"missing-root", "wrong-store", "corrupt", "missing-index"} {
		t.Run(change, func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			fileInitRun(t, g, p)
			g.Close()
			before := privateTestBytes(t, g.path)
			root := fileInitRoot(g)
			switch change {
			case "missing-root":
				if e := os.Rename(root, root+"-retained"); e != nil {
					t.Fatal(e)
				}
			case "wrong-store":
				raw, e := filebrowser.InitialImage("fs-" + strings.Repeat("e", 32))
				if e != nil {
					t.Fatal(e)
				}
				privateTestWrite(t, filepath.Join(root, privateFileIndex), raw)
			case "corrupt":
				privateTestWrite(t, filepath.Join(root, privateFileIndex), []byte("{"))
			case "missing-index":
				if e := os.Rename(filepath.Join(root, privateFileIndex), filepath.Join(root, "retained-index")); e != nil {
					t.Fatal(e)
				}
			}
			if re, e := Open(g.path); e == nil {
				re.Close()
				t.Fatal("bad companion startup")
			}
			if !bytes.Equal(before, privateTestBytes(t, g.path)) {
				t.Fatal("bad companion startup wrote")
			}
			r, e := InspectLocalRecovery(filepath.Dir(g.path), g.path)
			if e == nil && r.Source.Format != "invalid" {
				t.Fatal("bad companion inspected", r)
			}
		})
	}
	if _, e := aggregateFileCompanion(StateInspection{UnresolvedJobs: 10000}, fileCompanionObservation{unresolved: 1}); e == nil {
		t.Fatal("overflow capped")
	}
}
