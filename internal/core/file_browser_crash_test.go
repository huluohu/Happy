//go:build darwin || linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

const crashStoreID = "fs-0123456789abcdef0123456789abcdef"
const crashExecuteKey = "k-cccccccccccccccccccccccccccccccc"

// All filesystem effects belong to a parent's fresh 0700 test directory. Only
// the returned exec.Cmd.Process handle can be signalled; no PID/name searches.
type crashCase struct{ window, operation string }
type crashMarker struct {
	Window, Operation string
	InitPlan          fb.InitPlan
	InitJobID         string
	Stage             fb.Stage
	Plan              fb.Plan
	Receipt           fb.Receipt
	OriginalReceipts  []fb.Receipt
	Written           int
}
type crashChildResult struct {
	marker crashMarker
	state  *os.ProcessState
	output string
	err    error
}

func crashRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	return root
}
func crashBytes(size int, seed int64) []byte {
	b := make([]byte, size)
	_, _ = rand.New(rand.NewSource(seed)).Read(b)
	return b
}
func crashSources(t *testing.T, root string) map[string][]byte {
	t.Helper()
	sources := map[string][]byte{
		"original-active.bin": crashBytes(3*32768+17, 81001),
		"original-trash.bin":  crashBytes(2*32768+1, 81002),
		"candidate.bin":       crashBytes(5*32768+13, 81003),
	}
	for name, raw := range sources {
		if e := os.WriteFile(filepath.Join(root, name), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return sources
}

func crashRunChild(t *testing.T, root string, tc crashCase, release bool) (out crashChildResult) {
	t.Helper()
	reachedR, reachedW, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer reachedR.Close()
	defer reachedW.Close()
	releaseR, releaseW, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer releaseR.Close()
	defer releaseW.Close()
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(executable, "-test.run=^TestFileBrowserCrashChild$", "-test.v", "-test.timeout=75s")
	cmd.Env = append(os.Environ(), "HAPPY_TASK8_CHILD=1", "HAPPY_TASK8_ROOT="+root, "HAPPY_TASK8_WINDOW="+tc.window, "HAPPY_TASK8_OPERATION="+tc.operation)
	cmd.ExtraFiles = []*os.File{reachedW, releaseR}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if e = cmd.Start(); e != nil {
		out.err = e
		return
	}
	_ = reachedW.Close()
	_ = releaseR.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	waited := false
	defer func() {
		if !waited {
			// Even an assertion/marker failure reaps only this owned child.
			_ = cmd.Process.Kill()
			select {
			case <-done:
				waited = true
			case <-time.After(10 * time.Second):
				t.Errorf("owned child did not reap after cleanup SIGKILL: pid=%d", cmd.Process.Pid)
			}
		}
		if waited {
			out.state, out.output = cmd.ProcessState, output.String()
			t.Logf("child pid=%d window=%s operation=%s wait=%v output:\n%s", cmd.Process.Pid, tc.window, tc.operation, cmd.ProcessState, out.output)
		}
	}()
	type markerRead struct {
		marker crashMarker
		err    error
	}
	read := make(chan markerRead, 1)
	go func() { var m crashMarker; e := json.NewDecoder(reachedR).Decode(&m); read <- markerRead{m, e} }()
	select {
	case r := <-read:
		if r.err != nil {
			out.err = fmt.Errorf("checkpoint marker: %w", r.err)
			return
		}
		out.marker = r.marker
	case e := <-done:
		waited = true
		out.err = fmt.Errorf("child exited before checkpoint: %v", e)
		return
	case <-time.After(45 * time.Second):
		out.err = fmt.Errorf("checkpoint watchdog expired")
		return
	}
	if out.marker.Window != tc.window || out.marker.Operation != tc.operation {
		out.err = fmt.Errorf("wrong checkpoint: %+v", out.marker)
		return
	}
	if release {
		_, e = releaseW.Write([]byte{'R'})
	} else {
		e = cmd.Process.Signal(syscall.SIGKILL)
	}
	if e != nil {
		out.err = fmt.Errorf("release/kill owned child: %w", e)
		return
	}
	select {
	case e = <-done:
		waited = true
		if release {
			out.err = e
		} else if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); e == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			out.err = fmt.Errorf("expected reaped SIGKILL, got %v: %v", cmd.ProcessState, e)
		}
	case <-time.After(15 * time.Second):
		out.err = fmt.Errorf("owned child reap watchdog expired")
	}
	return
}

func crashReach(t *testing.T, m *crashMarker) {
	t.Helper()
	reached, release := os.NewFile(3, "task8-reached"), os.NewFile(4, "task8-release")
	defer reached.Close()
	defer release.Close()
	t.Logf("reached=%s operation=%s", m.Window, m.Operation)
	if e := json.NewEncoder(reached).Encode(m); e != nil {
		t.Fatal(e)
	}
	var b [1]byte
	if _, e := io.ReadFull(release, b[:]); e != nil || b[0] != 'R' {
		t.Fatalf("release marker: %q %v", b, e)
	}
	t.Log("released")
}

// Catches false-positive timing-based harnesses and unobserved/unreaped exits.
func TestFileBrowserCrashMarkerRoundTrip(t *testing.T) {
	r := crashRunChild(t, crashRoot(t), crashCase{"control", ""}, true)
	if r.err != nil || r.state == nil || !r.state.Success() || !strings.Contains(r.output, "released") {
		t.Fatalf("release/reap: %+v", r)
	}
}
func TestFileBrowserCrashRejectsMissingMarker(t *testing.T) {
	r := crashRunChild(t, crashRoot(t), crashCase{"exit-before-marker", ""}, true)
	if r.err == nil || r.state == nil || r.state.Success() || !strings.Contains(r.output, "intentional missing checkpoint") {
		t.Fatalf("missing marker accepted: %+v", r)
	}
}

// This is entered only by the exact test binary child spawned above. No server,
// listener, HTTP request, native installation or external files are involved.
func TestFileBrowserCrashChild(t *testing.T) {
	if os.Getenv("HAPPY_TASK8_CHILD") != "1" {
		t.Skip("subprocess entry point, not a qualification case")
	}
	root := os.Getenv("HAPPY_TASK8_ROOT")
	info, e := os.Lstat(root)
	if e != nil || !privateFileDirectory(info) {
		t.Fatalf("child root must be an owned 0700 directory: %v", e)
	}
	m := crashMarker{Window: os.Getenv("HAPPY_TASK8_WINDOW"), Operation: os.Getenv("HAPPY_TASK8_OPERATION")}
	if m.Window == "exit-before-marker" {
		t.Fatal("intentional missing checkpoint")
	}
	if m.Window == "control" {
		crashReach(t, &m)
		return
	}
	if strings.HasPrefix(m.Window, "init-") {
		crashInitChild(t, root, &m)
		return
	}
	crashStoreChild(t, root, &m)
}

func crashInitChild(t *testing.T, root string, m *crashMarker) {
	g, e := Open(filepath.Join(root, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if e = g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "task8-initializer")
	if e != nil {
		t.Fatal(e)
	}
	m.InitPlan, e = g.PreviewFileBrowserInitialization(p, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	g.fileCreate = func(path string) (fb.Storage, error) {
		m.InitJobID = g.state.PrivateFiles.JobID
		if m.Window == "init-after-guard-save" {
			crashReach(t, m)
		}
		native, e := CreatePrivateFileStorage(path)
		if e != nil {
			return nil, e
		}
		if m.Window == "init-after-root-create-return" {
			crashReach(t, m)
		}
		probe := &crashStorage{Storage: native}
		probe.afterCommit = func([]byte) {
			if m.Window == "init-after-ready-index-commit-return" {
				crashReach(t, m)
			}
		}
		return probe, nil
	}
	if _, e = g.ExecuteFileBrowserInitialization(p, m.InitPlan.ID, crashExecuteKey); e != nil {
		t.Fatal(e)
	}
}

// Wrappers delegate every operation to the actual checked native adapter. They
// pause only after the delegated call succeeds, never emulate disk effects.
type crashStorage struct {
	fb.Storage
	afterCommit func([]byte)
	afterWrite  func(int)
	afterSync   func()
	commitCount int
	current     []byte
}

func (s *crashStorage) Commit(previous fb.ImageIdentity, next []byte) (fb.CommitResult, error) {
	s.commitCount++
	s.current = bytes.Clone(next)
	r, e := s.Storage.Commit(previous, next)
	if e == nil && r.Durable && r.MayHavePublished && s.afterCommit != nil {
		s.afterCommit(next)
	}
	return r, e
}
func (s *crashStorage) CreateBlob(id fb.BlobID) (fb.BlobWriter, error) {
	w, e := s.Storage.CreateBlob(id)
	if e != nil {
		return nil, e
	}
	return &crashWriter{BlobWriter: w, storage: s}, nil
}

type crashWriter struct {
	fb.BlobWriter
	storage *crashStorage
}

func (w *crashWriter) Write(raw []byte) (int, error) {
	n, e := w.BlobWriter.Write(raw)
	if e == nil && w.storage.afterWrite != nil {
		w.storage.afterWrite(n)
	}
	return n, e
}
func (w *crashWriter) Sync() error {
	e := w.BlobWriter.Sync()
	if e == nil && w.storage.afterSync != nil {
		w.storage.afterSync()
	}
	return e
}

func crashAccess() *ft.Access {
	return ft.NewAccess(ft.Claims{OwnerID: strings.Repeat("a", 64), Epoch: strings.Repeat("b", 64), SessionBinding: "task8-session", IdentityVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}, nil)
}
func crashOpen(t *testing.T, root string, create bool) (*fb.Store, *crashStorage) {
	t.Helper()
	path := filepath.Join(root, privateFileRootName)
	var native fb.Storage
	var e error
	if create {
		native, e = CreatePrivateFileStorage(path)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := fb.InitialImage(crashStoreID)
		if e != nil {
			t.Fatal(e)
		}
		r, e := native.Commit(fb.ImageIdentity{}, raw)
		if e != nil || !r.Durable || !r.MayHavePublished {
			t.Fatalf("initial native commit: %+v %v", r, e)
		}
	} else {
		native, e = OpenPrivateFileStorage(path)
		if e != nil {
			t.Fatal(e)
		}
	}
	probe := &crashStorage{Storage: native}
	s, e := fb.Open(probe, crashStoreID)
	if e != nil {
		_ = native.Close()
		t.Fatal(e)
	}
	return s, probe
}
func crashPublish(t *testing.T, s *fb.Store, a fb.Access, name string, raw []byte, n int) fb.Receipt {
	t.Helper()
	st, e := s.Reserve(a, name, int64(len(raw)))
	if e != nil {
		t.Fatal(e)
	}
	st, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	return crashMutate(t, s, a, fb.Mutation{Operation: "publish", StageID: st.ID}, n)
}
func crashMutate(t *testing.T, s *fb.Store, a fb.Access, mutation fb.Mutation, n int) fb.Receipt {
	t.Helper()
	snap, e := s.List(a)
	if e != nil {
		t.Fatal(e)
	}
	mutation.Version = snap.Version
	plan, e := s.Preview(a, mutation)
	if e != nil {
		t.Fatal(e)
	}
	r, e := s.Execute(a, plan.ID, fmt.Sprintf("k-%032x", n))
	if e != nil || r.Status != "committed" {
		t.Fatalf("mutation %+v: %+v %v", mutation, r, e)
	}
	return r
}

// Decode only to identify actual native entries/evidence. Expected original
// content is retained separately and never synthesized from the image/hash.
type crashDisk struct {
	Records []struct {
		Blob fb.BlobID `json:"blobId"`
		Item fb.Item   `json:"item"`
	} `json:"records"`
	Stages []struct {
		Blob  fb.BlobID `json:"blobId"`
		Stage fb.Stage  `json:"stage"`
	} `json:"stages"`
	Receipts []struct {
		Receipt fb.Receipt `json:"receipt"`
	} `json:"receipts"`
	Intents []struct {
		Evidence struct {
			Receipt fb.Receipt `json:"receipt"`
		} `json:"evidence"`
	} `json:"intents"`
}

func crashDecode(t *testing.T, raw []byte) crashDisk {
	t.Helper()
	var d crashDisk
	if e := json.Unmarshal(raw, &d); e != nil {
		t.Fatal(e)
	}
	return d
}
func crashCapture(t *testing.T, m *crashMarker, raw []byte) {
	d := crashDecode(t, raw)
	for _, st := range d.Stages {
		if st.Stage.Name == "candidate.bin" {
			m.Stage = st.Stage
		}
	}
	for _, in := range d.Intents {
		if in.Evidence.Receipt.PlanID == m.Plan.ID {
			m.Receipt = in.Evidence.Receipt
		}
	}
	for _, r := range d.Receipts {
		if r.Receipt.PlanID == m.Plan.ID {
			m.Receipt = r.Receipt
		}
	}
}

func crashStoreChild(t *testing.T, root string, m *crashMarker) {
	s, probe := crashOpen(t, root, true)
	defer s.Close()
	a := crashAccess()
	defer a.Close()
	read := func(name string) []byte {
		raw, e := os.ReadFile(filepath.Join(root, name))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	active := crashPublish(t, s, a, "original-active.bin", read("original-active.bin"), 1)
	trash := crashPublish(t, s, a, "original-trash.bin", read("original-trash.bin"), 2)
	trashed := crashMutate(t, s, a, fb.Mutation{Operation: "trash", FileID: trash.FileID, Revision: trash.After.Revision}, 3)
	m.OriginalReceipts = []fb.Receipt{active, trash, trashed}
	probe.commitCount = 0
	probe.afterCommit = func(raw []byte) {
		match := m.Window == "after-stage-reservation-commit-return" && probe.commitCount == 1 || m.Window == "after-ready-index-commit-return" && probe.commitCount == 3
		if match {
			crashCapture(t, m, raw)
			crashReach(t, m)
		}
	}
	candidateSize := len(read("candidate.bin"))
	probe.afterWrite = func(n int) {
		m.Written += n
		if m.Window == "after-blob-write-return" || m.Window == "after-blob-write-complete-return" && m.Written == candidateSize {
			crashReach(t, m)
		}
	}
	probe.afterSync = func() {
		if m.Window == "after-blob-sync-return" {
			crashReach(t, m)
		}
	}
	var mutation fb.Mutation
	if m.Operation == "" || m.Operation == "publish" {
		st, e := s.Reserve(a, "candidate.bin", int64(len(read("candidate.bin"))))
		if e != nil {
			t.Fatal(e)
		}
		m.Stage = st
		st, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(read("candidate.bin")))
		if e != nil {
			t.Fatal(e)
		}
		mutation = fb.Mutation{Operation: "publish", StageID: st.ID}
	} else if m.Operation == "trash" {
		mutation = fb.Mutation{Operation: "trash", FileID: active.FileID, Revision: active.After.Revision}
	} else if m.Operation == "restore" {
		mutation = fb.Mutation{Operation: "restore", FileID: trashed.FileID, Revision: trashed.After.Revision}
	} else {
		t.Fatalf("unknown crash operation %q", m.Operation)
	}
	snap, e := s.List(a)
	if e != nil {
		t.Fatal(e)
	}
	mutation.Version = snap.Version
	m.Plan, e = s.Preview(a, mutation)
	if e != nil {
		t.Fatal(e)
	}
	probe.commitCount = 0
	probe.afterCommit = func(raw []byte) {
		match := m.Window == "after-mutation-intent-commit-return" && probe.commitCount == 1 || m.Window == "after-final-directory-sync-commit-return" && probe.commitCount == 2
		if match {
			crashCapture(t, m, raw)
			crashReach(t, m)
		}
	}
	probe.Storage.(*privateFileStorage).fault = func(point string) error {
		if m.Window == "after-final-rename" && probe.commitCount == 2 && point == "after_rename" {
			crashCapture(t, m, probe.current)
			crashReach(t, m)
		}
		return nil
	}
	if _, e = s.Execute(a, m.Plan.ID, crashExecuteKey); e != nil {
		t.Fatal(e)
	}
	t.Fatal("requested crash checkpoint was not reached")
}

func crashInventory(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	entries, e := os.ReadDir(root)
	if os.IsNotExist(e) {
		return out
	}
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatalf("unexpected nested private entry %s", entry.Name())
		}
		raw, e := os.ReadFile(filepath.Join(root, entry.Name()))
		if e != nil {
			t.Fatal(e)
		}
		out[entry.Name()] = raw
	}
	return out
}
func crashCheckOriginalBytes(t *testing.T, root string, sources map[string][]byte) {
	t.Helper()
	r, e := OpenPrivateFileInspection(filepath.Join(root, privateFileRootName))
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	im, e := r.Load()
	if e != nil {
		t.Fatal(e)
	}
	d := crashDecode(t, im.Raw)
	seen := map[string]bool{}
	for _, record := range d.Records {
		expected, ok := sources[record.Item.Name]
		if !ok {
			t.Fatalf("unexpected record %q", record.Item.Name)
		}
		blob, e := r.OpenBlob(record.Blob)
		if e != nil {
			t.Fatal(e)
		}
		got, readErr := io.ReadAll(blob)
		verifyErr, closeErr := blob.Verify(), blob.Close()
		hash := sha256.Sum256(expected)
		if readErr != nil || verifyErr != nil || closeErr != nil || !bytes.Equal(got, expected) || record.Item.Bytes != int64(len(expected)) || record.Item.SHA256 != hex.EncodeToString(hash[:]) {
			t.Fatalf("original-byte mismatch name=%s read=%v verify=%v close=%v actual=%d expected=%d", record.Item.Name, readErr, verifyErr, closeErr, len(got), len(expected))
		}
		seen[record.Item.Name] = true
	}
	for name := range sources {
		if !seen[name] {
			t.Fatalf("original record lost: %s", name)
		}
	}
	if e := r.Close(); e != nil {
		t.Fatal(e)
	}
}
func crashDownload(t *testing.T, s *fb.Store, a fb.Access, item fb.Item, expected []byte) {
	t.Helper()
	d, e := s.PrepareDownload(context.Background(), a, fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256})
	if e != nil {
		t.Fatal(e)
	}
	var got bytes.Buffer
	n, e := d.WriteTo(&got)
	ce := d.Close()
	hash := sha256.Sum256(expected)
	if e != nil || ce != nil || n != int64(len(expected)) || !bytes.Equal(got.Bytes(), expected) || sha256.Sum256(got.Bytes()) != hash || item.SHA256 != hex.EncodeToString(hash[:]) {
		t.Fatalf("download original-byte mismatch n=%d expected=%d write=%v close=%v", n, len(expected), e, ce)
	}
}

// Catches replay/adoption of interrupted initialization and loss/replacement of
// its original receipt. The reached points follow successful native APIs.
func TestFileBrowserCrashInitialization(t *testing.T) {
	for _, window := range []string{"init-after-guard-save", "init-after-root-create-return", "init-after-ready-index-commit-return"} {
		t.Run(window, func(t *testing.T) {
			root := crashRoot(t)
			r := crashRunChild(t, root, crashCase{window, ""}, false)
			if r.err != nil {
				t.Fatal(r.err)
			}
			privateRoot := filepath.Join(root, privateFileRootName)
			before := crashInventory(t, privateRoot)
			rootInfo, statErr := os.Lstat(privateRoot)
			if window == "init-after-guard-save" && !os.IsNotExist(statErr) {
				t.Fatalf("root before creation: %v", statErr)
			}
			if window != "init-after-guard-save" && statErr != nil {
				t.Fatal(statErr)
			}
			wantEntries := 0
			if window == "init-after-ready-index-commit-return" {
				wantEntries = 1
			}
			if len(before) != wantEntries {
				t.Fatalf("root entries=%d want=%d", len(before), wantEntries)
			}
			for reopen := 0; reopen < 2; reopen++ {
				g, e := Open(filepath.Join(root, "state.json"))
				if e != nil {
					t.Fatal(e)
				}
				func() {
					defer g.Close()
					p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "task8-reopen")
					if e != nil {
						t.Fatal(e)
					}
					got, e := g.FileBrowserInitializationReceipt(p, r.marker.InitPlan.ID)
					if e != nil || got.ID != r.marker.InitJobID || got.PlanID != r.marker.InitPlan.ID || got.Digest != r.marker.InitPlan.Digest || got.Status != "unknown" || got.Code != "interrupted" || g.state.PrivateFiles.Phase != "initializing" {
						t.Fatalf("original initializer receipt: %+v %v", got, e)
					}
					mainBefore, e := os.ReadFile(g.path)
					if e != nil {
						t.Fatal(e)
					}
					again, e := g.ExecuteFileBrowserInitialization(p, got.PlanID, crashExecuteKey)
					if e != nil || !reflect.DeepEqual(got, again) {
						t.Fatalf("initializer replay: %+v %v", again, e)
					}
					mainAfter, e := os.ReadFile(g.path)
					if e != nil || !bytes.Equal(mainBefore, mainAfter) || !reflect.DeepEqual(before, crashInventory(t, privateRoot)) {
						t.Fatalf("replayed initializer wrote evidence: %v", e)
					}
					afterRoot, afterErr := os.Lstat(privateRoot)
					if rootInfo == nil && !os.IsNotExist(afterErr) || rootInfo != nil && (afterErr != nil || !os.SameFile(rootInfo, afterRoot)) {
						t.Fatalf("initializer created/replaced the root on reopen or replay: %v", afterErr)
					}
				}()
			}
		})
	}
}

// Catches premature publication, forgotten intents, duplicate execute, lost
// active/trash bytes and cleanup of unresolved mutation evidence after SIGKILL.
func TestFileBrowserCrashStoreWindows(t *testing.T) {
	cases := []crashCase{{"after-stage-reservation-commit-return", ""}, {"after-blob-write-return", ""}, {"after-blob-write-complete-return", ""}, {"after-blob-sync-return", ""}, {"after-ready-index-commit-return", ""}}
	for _, op := range []string{"publish", "trash", "restore"} {
		for _, window := range []string{"after-mutation-intent-commit-return", "after-final-rename", "after-final-directory-sync-commit-return"} {
			cases = append(cases, crashCase{window, op})
		}
	}
	for _, tc := range cases {
		t.Run(tc.window+"/"+tc.operation, func(t *testing.T) {
			root := crashRoot(t)
			sources := crashSources(t, root)
			r := crashRunChild(t, root, tc, false)
			if r.err != nil {
				t.Fatal(r.err)
			}
			crashVerifyStore(t, root, sources, r.marker, false)
		})
	}
}
func crashVerifyStore(t *testing.T, root string, sources map[string][]byte, m crashMarker, unknown bool) {
	t.Helper()
	privateRoot := filepath.Join(root, privateFileRootName)
	before := crashInventory(t, privateRoot)
	if m.Operation == "" {
		d := crashDecode(t, before[privateFileIndex])
		wantStage := "uploading"
		switch m.Window {
		case "after-stage-reservation-commit-return":
			wantStage = "reserved"
		case "after-ready-index-commit-return":
			wantStage = "ready"
		}
		if len(d.Stages) != 1 || d.Stages[0].Stage.Status != wantStage || d.Stages[0].Stage.Bytes != int64(len(sources["candidate.bin"])) {
			t.Fatalf("wrong native stage at reached checkpoint: %+v want=%s", d.Stages, wantStage)
		}
	}
	intent := m.Window == "after-mutation-intent-commit-return"
	committed := m.Window == "after-final-rename" || m.Window == "after-final-directory-sync-commit-return"
	wantVersion, wantReceipts, wantItems := uint64(3), 3, 2
	if committed {
		wantVersion++
		wantReceipts++
		if m.Operation == "publish" {
			wantItems++
		}
	}
	if intent {
		wantReceipts++
	}
	expected := map[string][]byte{"original-active.bin": sources["original-active.bin"], "original-trash.bin": sources["original-trash.bin"]}
	if committed && m.Operation == "publish" {
		expected["candidate.bin"] = sources["candidate.bin"]
	}
	if m.Window == "after-blob-write-return" || m.Window == "after-blob-write-complete-return" || m.Window == "after-blob-sync-return" || m.Window == "after-ready-index-commit-return" || intent && m.Operation == "publish" {
		d := crashDecode(t, before[privateFileIndex])
		if len(d.Stages) != 1 {
			t.Fatalf("missing staged original bytes: %d", len(d.Stages))
		}
		got := before[string(d.Stages[0].Blob)]
		n := len(sources["candidate.bin"])
		if m.Window == "after-blob-write-return" {
			n = 32768
			if m.Written != n {
				t.Fatalf("first native write=%d want=%d", m.Written, n)
			}
		}
		if m.Window == "after-blob-write-complete-return" && m.Written != n {
			t.Fatalf("complete native writes=%d want=%d", m.Written, n)
		}
		if !bytes.Equal(got, sources["candidate.bin"][:n]) {
			t.Fatalf("staged original bytes=%d want=%d", len(got), n)
		}
	}
	for reopen := 0; reopen < 2; reopen++ {
		s, _ := crashOpen(t, root, false)
		a := crashAccess()
		func() {
			defer func() {
				if e := s.Close(); e != nil {
					t.Error(e)
				}
			}()
			defer a.Close()
			snap, e := s.List(a)
			if e != nil || snap.Blocked != (intent || unknown) || snap.Version != wantVersion || len(snap.Receipts) != wantReceipts || len(snap.Items) != wantItems {
				t.Fatalf("reopen snapshot=%+v err=%v", snap, e)
			}
			if !intent && !unknown {
				after := crashInventory(t, privateRoot)
				d := crashDecode(t, after[privateFileIndex])
				// Session-bound List intentionally hides old stages. Native
				// image/inventory, not List alone, proves known cleanup.
				if len(d.Stages) != 0 || len(after) != 1+wantItems {
					t.Fatal("known stale stage/blob evidence was not cleaned")
				}
			}
			for _, original := range m.OriginalReceipts {
				got, e := s.Receipt(a, original.PlanID)
				if e != nil || !reflect.DeepEqual(got, original) {
					t.Fatalf("original receipt changed: %+v %v", got, e)
				}
			}
			if m.Plan.ID != "" {
				got, e := s.Receipt(a, m.Plan.ID)
				wantStatus := "unknown"
				if committed {
					wantStatus = "committed"
				}
				if e != nil || got.Status != wantStatus || !reflect.DeepEqual(got, m.Receipt) {
					t.Fatalf("mutation receipt=%+v original=%+v err=%v", got, m.Receipt, e)
				}
				preReplay := crashInventory(t, privateRoot)
				again, e := s.Execute(a, m.Plan.ID, crashExecuteKey)
				if e != nil || !reflect.DeepEqual(got, again) || !reflect.DeepEqual(preReplay, crashInventory(t, privateRoot)) {
					t.Fatalf("execute replay changed native evidence: %+v %v", again, e)
				}
			}
			for _, item := range snap.Items {
				wantTrash := item.Name == "original-trash.bin"
				if committed && m.Operation == "trash" && item.Name == "original-active.bin" {
					wantTrash = true
				}
				if committed && m.Operation == "restore" && item.Name == "original-trash.bin" {
					wantTrash = false
				}
				if item.Trashed != wantTrash {
					t.Fatalf("wrong active/trash state: %+v", item)
				}
				if !snap.Blocked && !item.Trashed {
					crashDownload(t, s, a, item, expected[item.Name])
				}
			}
			crashCheckOriginalBytes(t, root, expected)
			if intent || unknown {
				if !reflect.DeepEqual(before, crashInventory(t, privateRoot)) {
					t.Fatal("unresolved or unknown native evidence was changed/cleaned")
				}
			}
		}()
	}
}

func TestFileBrowserCrashUnknownPreserved(t *testing.T) {
	// The ready-stage case has no intent: unknown evidence alone must fence
	// reopening and prevent even otherwise permitted stale-stage cleanup.
	for _, tc := range []crashCase{{"after-ready-index-commit-return", ""}, {"after-mutation-intent-commit-return", "publish"}} {
		t.Run(tc.window, func(t *testing.T) {
			root := crashRoot(t)
			sources := crashSources(t, root)
			r := crashRunChild(t, root, tc, false)
			if r.err != nil {
				t.Fatal(r.err)
			}
			unknown := filepath.Join(root, privateFileRootName, "unrecognized-evidence")
			if e := os.WriteFile(unknown, []byte("unknown synthetic evidence: never cleanup permission"), 0600); e != nil {
				t.Fatal(e)
			}
			crashVerifyStore(t, root, sources, r.marker, true)
		})
	}
}

// Seeded bytes are an immutable independent oracle, not entropy/security
// coverage. A reset/truncation/repetition across 32768-byte copies must fail.
func TestFileBrowserNativeOriginalByteLifecycle(t *testing.T) {
	for _, size := range []int{0, 1, 32767, 32768, 32769, 65537, 5*32768 + 13, int(fb.MaxFileBytes)} {
		t.Run(fmt.Sprintf("bytes-%d", size), func(t *testing.T) {
			root := crashRoot(t)
			raw := crashBytes(size, 0x8a1100+int64(size))
			immutable := bytes.Clone(raw)
			hash := sha256.Sum256(immutable)
			t.Logf("seed=%d size=%d original_sha256=%x", 0x8a1100+int64(size), size, hash)
			s, _ := crashOpen(t, root, true)
			a := crashAccess()
			defer a.Close()
			defer func() {
				if e := s.Close(); e != nil {
					t.Error(e)
				}
			}()
			pub := crashPublish(t, s, a, "lifecycle.bin", raw, 11)
			crashDownload(t, s, a, pub.After, immutable)
			reopen := func() {
				if e := s.Close(); e != nil {
					t.Fatal(e)
				}
				s, _ = crashOpen(t, root, false)
			}
			reopen()
			crashDownload(t, s, a, pub.After, immutable)
			trash := crashMutate(t, s, a, fb.Mutation{Operation: "trash", FileID: pub.FileID, Revision: pub.After.Revision}, 12)
			checkTrash := func() {
				d, e := s.PrepareDownload(context.Background(), a, fb.DownloadRequest{FileID: trash.FileID, Revision: trash.After.Revision, SHA256: trash.After.SHA256})
				if d != nil {
					_ = d.Close()
				}
				if fb.ErrorCode(e) != "files_conflict" {
					t.Fatalf("trash downloadable: %v", e)
				}
				crashCheckOriginalBytes(t, root, map[string][]byte{"lifecycle.bin": immutable})
			}
			checkTrash()
			reopen()
			checkTrash()
			restored := crashMutate(t, s, a, fb.Mutation{Operation: "restore", FileID: trash.FileID, Revision: trash.After.Revision}, 13)
			crashDownload(t, s, a, restored.After, immutable)
			reopen()
			crashDownload(t, s, a, restored.After, immutable)
			before := crashInventory(t, filepath.Join(root, privateFileRootName))
			for i, original := range []fb.Receipt{pub, trash, restored} {
				got, e := s.Receipt(a, original.PlanID)
				if e != nil || !reflect.DeepEqual(got, original) {
					t.Fatalf("lifecycle receipt %+v %v", got, e)
				}
				again, e := s.Execute(a, original.PlanID, fmt.Sprintf("k-%032x", 11+i))
				if e != nil || !reflect.DeepEqual(again, original) {
					t.Fatalf("lifecycle replay %+v %v", again, e)
				}
			}
			if !reflect.DeepEqual(before, crashInventory(t, filepath.Join(root, privateFileRootName))) || !bytes.Equal(raw, immutable) {
				t.Fatal("replay changed disk or source bytes mutated")
			}
		})
	}
}
