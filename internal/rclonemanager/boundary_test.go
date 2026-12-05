package rclonemanager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func bare(t *testing.T) *Manager {
	t.Helper()
	root := t.TempDir()
	os.Chmod(root, 0700)
	for _, d := range []string{"resources", "commands"} {
		if e := os.Mkdir(filepath.Join(root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	return &Manager{root: root, sha: testSHA, options: Options{Authority: &testAuthority{}, Journal: testJournal{}, Timeout: time.Second}, plans: map[string]Plan{}, jobs: map[string]*job{}, keys: map[string]string{}}
}
func TestTypedBoundaryRejectsHostPathsAndSymlinks(t *testing.T) {
	m := bare(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	for _, r := range []Request{{Operation: "mount", Source: s}, {Operation: Copy, Source: ResourceRef{ID: "/etc"}, Destination: d}, {Operation: Copy, Source: s, Destination: s}, {Operation: Sync, Source: s, Destination: d}, {Operation: Copy, Source: s, Destination: d, AllowDelete: true}, {Operation: List, Source: s, Destination: d}, {Operation: Copy, Source: s, Destination: d, Filter: Filter{Exclude: []string{"../outside"}}}} {
		if m.validate(r) == nil {
			t.Fatalf("accepted %#v", r)
		}
	}
	if e := os.Symlink(t.TempDir(), filepath.Join(m.root, "resources", s.ID, "escape")); e != nil {
		t.Fatal(e)
	}
	if _, e := m.revision(s); e == nil {
		t.Fatal("symlink accepted")
	}
}
func TestOwnedImportBoundsAndRevision(t *testing.T) {
	m := bare(t)
	r, _ := m.CreateResource()
	before, e := m.revision(r)
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"../x", "/etc/passwd", "x:y", "--flag", "x\ny", "a/b"} {
		if e = m.Import(r, name, bytes.NewBufferString("x")); e == nil {
			t.Fatal(name)
		}
	}
	if e = m.Import(r, "safe", bytes.NewBufferString("content")); e != nil {
		t.Fatal(e)
	}
	after, e := m.revision(r)
	if e != nil || before == after {
		t.Fatal(after, e)
	}
	if e = m.Import(r, "big", bytes.NewReader(make([]byte, MaxFileBytes+1))); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	m.active = true
	if e = m.Import(r, "busy", bytes.NewBufferString("x")); e == nil {
		t.Fatal("write while resource leased")
	}
}
func TestCommandConstructionCannotTransmitCallerFlags(t *testing.T) {
	m := bare(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	r := Request{Operation: Sync, Source: s, Destination: d, AllowDelete: true, BytesPerSecond: 8192, Filter: Filter{Exclude: []string{"*.tmp"}}}
	args, env, e := m.arguments(context.Background(), r, true)
	if e != nil || len(env) != 0 {
		t.Fatal(args, env, e)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"sync ", "--dry-run", "--exclude *.tmp", "--bwlimit 8192B"} {
		if !strings.Contains(joined, want) {
			t.Fatal(joined)
		}
	}
	for _, bad := range []string{"--config", "--no-check-certificate", "exec:", "s3:", "--copy-links", "--password-command"} {
		if strings.Contains(joined, bad) {
			t.Fatal(joined)
		}
	}
}
func TestBoundedJSONStatsNeverRetainsLogFields(t *testing.T) {
	var seen Progress
	w := &statsWriter{update: func(p Progress) { seen = p }}
	log := `{"msg":"SECRET_FILE_CONTENT_AND_PASSWORD","object":"private-name","stats":{"bytes":123,"checks":4,"transfers":2,"errors":1}}` + "\n"
	if _, e := w.Write([]byte(log[:12])); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write([]byte(log[12:])); e != nil {
		t.Fatal(e)
	}
	if seen.Bytes != 123 || seen.Checks != 4 || seen.Transfers != 2 || seen.Errors != 1 || seen.Events != 1 {
		t.Fatal(seen)
	}
	b, _ := json.Marshal(seen)
	if bytes.Contains(b, []byte("SECRET")) || bytes.Contains(w.partial, []byte("SECRET")) {
		t.Fatal("secret retained")
	}
	if _, e := w.Write(make([]byte, 65537)); e == nil {
		t.Fatal("unbounded line")
	}
	out := &cappedBuffer{max: 4}
	if _, e := out.Write([]byte("12345")); e == nil || out.Len() != 0 {
		t.Fatal("stdout cap")
	}
}
func TestDurablePendingBecomesUnknownAndNoReplay(t *testing.T) {
	m := bare(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	p := Plan{ID: id(), Digest: "exact-digest", Request: Request{Operation: Copy, Source: s, Destination: d}, ExpiresAt: time.Now().Add(time.Minute)}
	jobID := id()
	m.jobs[jobID] = &job{receipt: Receipt{JobID: jobID, Key: "key", Plan: p, Status: "pending"}, done: make(chan struct{}), cancel: func() {}}
	m.keys["key"] = jobID
	if e := m.save(); e != nil {
		t.Fatal(e)
	}
	m.jobs = map[string]*job{}
	m.keys = map[string]string{}
	if e := m.load(); e != nil {
		t.Fatal(e)
	}
	r, e := m.Wait(context.Background(), jobID)
	if e != nil || r.Status != "unknown" {
		t.Fatal(r, e)
	}
	h, e := m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "key")
	if e != nil || h.JobID != jobID {
		t.Fatal(h, e)
	}
	if _, e = m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "new-key"); e == nil {
		t.Fatal("unknown replay")
	}
	if _, e = m.Execute(context.Background(), p.ID, Approval{"different", "owner-approved"}, "key"); e == nil {
		t.Fatal("key rebound")
	}
}
func TestPlanAndReceiptProjectionIsImmutable(t *testing.T) {
	p := Plan{Request: Request{Filter: Filter{Include: []string{"*.txt"}}}}
	copy := clonePlan(p)
	copy.Request.Filter.Include[0] = "*"
	if p.Request.Filter.Include[0] != "*.txt" {
		t.Fatal("plan alias")
	}
	r := Receipt{Plan: p, Items: []Item{{Name: "a"}}}
	out := cloneReceipt(r)
	out.Items[0].Name = "b"
	out.Plan.Request.Filter.Include[0] = "*"
	if r.Items[0].Name != "a" || r.Plan.Request.Filter.Include[0] != "*.txt" {
		t.Fatal("receipt alias")
	}
}
func TestCustodyAndBinaryFailClosedWithoutExecution(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	os.Mkdir(root, 0755)
	o := Options{Root: root, BinarySHA256: strings.Repeat("0", 64), BinaryProvenance: "test-only untrusted digest", Authority: &testAuthority{}, Journal: testJournal{}}
	if _, e := Open(context.Background(), o); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	os.Chmod(root, 0700)
	if _, e := Open(context.Background(), o); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	link := filepath.Join(base, "link")
	os.Symlink(root, link)
	o.Root = link
	if _, e := Open(context.Background(), o); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	lock, e := lockRoot(root)
	if e != nil {
		t.Fatal(e)
	}
	defer unlockRoot(lock)
	if _, e = lockRoot(root); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
}

func TestApprovedOwnedCopyRateBuildsFixedBytesPerSecondArgument(t *testing.T) {
	m := bare(t)
	source, err := m.CreateResource()
	if err != nil {
		t.Fatal(err)
	}
	destination, err := m.CreateResource()
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Import(source, "owned.txt", strings.NewReader("synthetic copy-rate fixture")); err != nil {
		t.Fatal(err)
	}
	req := Request{Operation: Copy, Source: source, Destination: destination, BytesPerSecond: 32768}
	for _, dry := range []bool{true, false} {
		args, env, err := m.arguments(context.Background(), req, dry)
		if err != nil || len(env) != 0 || args[0] != "copy" {
			t.Fatal("copy argument construction failed", err)
		}
		var haveRate, haveDry bool
		for i, arg := range args {
			haveRate = haveRate || (arg == "--bwlimit" && i+1 < len(args) && args[i+1] == "32768B")
			haveDry = haveDry || arg == "--dry-run"
		}
		if !haveRate || haveDry != dry {
			t.Fatal("exact typed limit or dry-run binding missing")
		}
	}
}
