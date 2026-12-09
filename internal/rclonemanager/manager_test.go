package rclonemanager

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const testSHA = "20df3d5eac5d4e187ce638e4216354e7fa6778c3c51f0caf48c48acca9686354"

type testAuthority struct {
	deny bool
	live context.Context
}

func (a *testAuthority) Context() context.Context {
	if a.live != nil {
		return a.live
	}
	return context.Background()
}
func (a *testAuthority) Check(ctx context.Context, digest, binding string) error {
	if a.deny || binding != "owner-approved" {
		return errors.New("denied")
	}
	return ctx.Err()
}

type testJournal struct{}

func (testJournal) Claim(context.Context, Receipt) error    { return nil }
func (testJournal) Complete(context.Context, Receipt) error { return nil }

type testCredentials struct{}

func (testCredentials) CryptPassword(context.Context, string) ([]byte, error) {
	return []byte("owned-fixture-passphrase-not-a-real-credential"), nil
}
func setup(t *testing.T) (*Manager, *testAuthority) {
	t.Helper()
	if len(os.Getenv("HAPPY_RCLONE_APPROVED_SHA256")) != 64 || !filepath.IsAbs(os.Getenv("HAPPY_RCLONE_BINARY")) {
		t.Skip("real component source is unqualified; explicit operator approval of exact binary SHA required")
	}
	a := &testAuthority{}
	m, e := Open(context.Background(), Options{Root: filepath.Join(t.TempDir(), "managed"), BinarySHA256: os.Getenv("HAPPY_RCLONE_APPROVED_SHA256"), BinaryPath: os.Getenv("HAPPY_RCLONE_BINARY"), Authority: a, Journal: testJournal{}, BinaryProvenance: "explicit owned-fixture operator approval", Credentials: testCredentials{}})
	if e != nil {
		t.Fatal(e)
	}
	cap := m.Discover()
	t.Logf("component: %s sha256=%s backends=%v mount=%v productionQualified=%v", cap.Version, cap.SHA256, cap.Backends, cap.MountAvailable, cap.ProductionQualified)
	t.Cleanup(func() { m.Close() })
	return m, a
}
func run(t *testing.T, m *Manager, r Request) Receipt {
	t.Helper()
	p, e := m.Preview(context.Background(), r, "owner-approved")
	if e != nil {
		t.Fatal(e)
	}
	h, e := m.Execute(context.Background(), p.ID, Approval{Digest: p.Digest, Binding: "owner-approved"}, p.ID)
	if e != nil {
		t.Fatal(e)
	}
	v, e := m.Wait(context.Background(), h.JobID)
	if e != nil {
		t.Fatal(e)
	}
	if v.Status != "succeeded" || !v.ResultVerified {
		t.Fatalf("receipt %#v", v)
	}
	return v
}
func TestRealCopySyncCheckList(t *testing.T) {
	m, _ := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	if e := m.Import(s, "hello.txt", bytes.NewBufferString("owned payload")); e != nil {
		t.Fatal(e)
	}
	run(t, m, Request{Operation: Copy, Source: s, Destination: d})
	run(t, m, Request{Operation: Check, Source: s, Destination: d})
	r := run(t, m, Request{Operation: List, Source: d})
	if len(r.Items) != 1 || r.Items[0].Name != "hello.txt" {
		t.Fatal(r.Items)
	}
	if e := m.Import(d, "extra.txt", bytes.NewBufferString("delete only owned fixture")); e != nil {
		t.Fatal(e)
	}
	run(t, m, Request{Operation: Sync, Source: s, Destination: d, AllowDelete: true})
	if _, e := os.Stat(filepath.Join(m.root, "resources", d.ID, "extra.txt")); !os.IsNotExist(e) {
		t.Fatal("sync did not remove extra", e)
	}
}
func TestRealCryptFilterRoundTrip(t *testing.T) {
	m, _ := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	out, _ := m.CreateResource()
	m.Import(s, "keep.txt", bytes.NewBufferString("crypt fixture"))
	m.Import(s, "omit.tmp", bytes.NewBufferString("excluded"))
	encrypted := d
	encrypted.CryptCredential = "fixture-key"
	run(t, m, Request{Operation: Copy, Source: s, Destination: encrypted, Filter: Filter{Exclude: []string{"*.tmp"}}})
	raw, e := os.ReadDir(filepath.Join(m.root, "resources", d.ID))
	if e != nil || len(raw) != 1 || raw[0].Name() == "keep.txt" {
		t.Fatalf("not encrypted: %v %v", raw, e)
	}
	run(t, m, Request{Operation: Copy, Source: encrypted, Destination: out})
	b, e := os.ReadFile(filepath.Join(m.root, "resources", out.ID, "keep.txt"))
	if e != nil || string(b) != "crypt fixture" {
		t.Fatal(string(b), e)
	}
}
func TestApprovalStalenessAndNoArbitraryPaths(t *testing.T) {
	m, a := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	m.Import(s, "a", bytes.NewBufferString("a"))
	for _, n := range []string{"../escape", "/etc/passwd", "x:y", "--flag", "dir/link"} {
		if m.Import(s, n, bytes.NewBufferString("x")) == nil {
			t.Fatal("accepted", n)
		}
	}
	if _, e := m.Preview(context.Background(), Request{Operation: Sync, Source: s, Destination: d}, "owner-approved"); e == nil {
		t.Fatal("delete implicit")
	}
	p, e := m.Preview(context.Background(), Request{Operation: Copy, Source: s, Destination: d}, "owner-approved")
	if e != nil {
		t.Fatal(e)
	}
	m.Import(s, "changed", bytes.NewBufferString("x"))
	if _, e = m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "key"); e == nil {
		t.Fatal("stale plan")
	}
	a.deny = true
	if _, e = m.Preview(context.Background(), Request{Operation: List, Source: s}, "owner-approved"); e == nil {
		t.Fatal("revoked")
	}
}
func TestRealCancelProgressAndIdempotency(t *testing.T) {
	m, _ := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	m.Import(s, "slow", bytes.NewReader(make([]byte, 2<<20)))
	p, e := m.Preview(context.Background(), Request{Operation: Copy, Source: s, Destination: d, BytesPerSecond: 32768}, "owner-approved")
	if e != nil {
		t.Fatal(e)
	}
	h, e := m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "cancel-key")
	if e != nil {
		t.Fatal(e)
	}
	var v Progress
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		v, e = m.Progress(h.JobID)
		if e != nil || (v.Events > 0 && v.Bytes > 0) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if e != nil || v.Status != "running" || v.Events == 0 || v.Bytes == 0 {
		t.Fatal(v, e)
	}
	t.Logf("real JSON progress: events=%d bytes=%d transfers=%d checks=%d", v.Events, v.Bytes, v.Transfers, v.Checks)
	if e = m.Cancel(h.JobID); e != nil {
		t.Fatal(e)
	}
	r, e := m.Wait(context.Background(), h.JobID)
	if e != nil || r.Status != "unknown" {
		t.Fatal(r, e)
	}
	h2, e := m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "cancel-key")
	if e != nil || h2.JobID != h.JobID {
		t.Fatal("replay", h2, e)
	}
	if _, e = m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "another-key"); e == nil {
		t.Fatal("unknown plan replay")
	}
	if _, e = m.Reconcile(context.Background(), h.JobID, "owner-approved"); e != nil {
		t.Fatal(e)
	}
}

func TestRealCheckFailureAndFreshRecovery(t *testing.T) {
	m, _ := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	m.Import(s, "a", bytes.NewBufferString("expected"))
	m.Import(d, "a", bytes.NewBufferString("different"))
	p, e := m.Preview(context.Background(), Request{Operation: Check, Source: s, Destination: d}, "owner-approved")
	if e != nil {
		t.Fatal("read-only comparison mismatch must remain inspectable", e)
	}
	h, e := m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "mismatch")
	if e != nil {
		t.Fatal(e)
	}
	r, e := m.Wait(context.Background(), h.JobID)
	if e != nil || r.Status != "failed" || r.ExitCode == 0 {
		t.Fatal(r, e)
	}
	if e = m.Import(d, "a", bytes.NewBufferString("expected")); e != nil {
		t.Fatal(e)
	}
	run(t, m, Request{Operation: Check, Source: s, Destination: d})
}

func TestRealAuthorityRevocationAndCloseJoin(t *testing.T) {
	m, a := setup(t)
	live, revoke := context.WithCancel(context.Background())
	a.live = live
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	m.Import(s, "slow", bytes.NewReader(make([]byte, 2<<20)))
	p, e := m.Preview(context.Background(), Request{Operation: Copy, Source: s, Destination: d, BytesPerSecond: 32768}, "owner-approved")
	if e != nil {
		t.Fatal(e)
	}
	h, e := m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "revoke")
	if e != nil {
		t.Fatal(e)
	}
	revoke()
	deadline, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, e := m.Wait(deadline, h.JobID)
	if e != nil || r.Status != "unknown" {
		t.Fatal(r, e)
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = m.CreateResource(); !errors.Is(e, ErrClosed) {
		t.Fatal(e)
	}
}
func TestRealRestartReceiptAndNoExecutionReplay(t *testing.T) {
	m, _ := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	m.Import(s, "a", bytes.NewBufferString("restart fixture"))
	r := run(t, m, Request{Operation: Copy, Source: s, Destination: d})
	o := m.options
	if e := m.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(context.Background(), o)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	h, e := reopened.Execute(context.Background(), r.Plan.ID, Approval{r.Plan.Digest, "owner-approved"}, r.Key)
	if e != nil || h.JobID != r.JobID {
		t.Fatal(h, e)
	}
	saved, e := reopened.Wait(context.Background(), h.JobID)
	if e != nil || saved.Status != "succeeded" {
		t.Fatal(saved, e)
	}
	if _, e = reopened.Execute(context.Background(), r.Plan.ID, Approval{r.Plan.Digest, "owner-approved"}, "new-restart-key"); e == nil {
		t.Fatal("replayed")
	}
}

func TestRealEnvironmentAndPrivateConfigIsolation(t *testing.T) {
	trap := filepath.Join(t.TempDir(), "rclone.conf")
	if e := os.WriteFile(trap, []byte("[unrelated-user-remote]\ntype = s3\nsecret_access_key = MUST_NOT_READ_OR_COPY\n"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("RCLONE_CONFIG", trap)
	t.Setenv("RCLONE_BWLIMIT", "INVALID_INHERITED_VALUE")
	t.Setenv("RCLONE_CONFIG_PASS", "MUST_NOT_USE_INHERITED_SECRET")
	m, _ := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	m.Import(s, "safe", bytes.NewBufferString("isolated"))
	run(t, m, Request{Operation: Copy, Source: s, Destination: d})
	b, e := os.ReadFile(trap)
	if e != nil || !bytes.Contains(b, []byte("MUST_NOT_READ_OR_COPY")) {
		t.Fatal("unrelated config mutated", e)
	}
	entries, e := os.ReadDir(filepath.Join(m.root, "commands"))
	if e != nil || len(entries) != 0 {
		t.Fatal("private config not cleaned", entries, e)
	}
	j, e := os.ReadFile(filepath.Join(m.root, "receipts.json"))
	if e != nil || bytes.Contains(j, []byte("MUST_NOT")) {
		t.Fatal("inherited credential leak", e)
	}
}

type faultJournal struct{ claim, complete error }

func (j faultJournal) Claim(context.Context, Receipt) error    { return j.claim }
func (j faultJournal) Complete(context.Context, Receipt) error { return j.complete }
func TestRealCoreJournalFailureFencesDispatch(t *testing.T) {
	m, _ := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	m.Import(s, "must-not-copy", bytes.NewBufferString("fixture"))
	p, e := m.Preview(context.Background(), Request{Operation: Copy, Source: s, Destination: d}, "owner-approved")
	if e != nil {
		t.Fatal(e)
	}
	m.options.Journal = faultJournal{claim: errors.New("core uncertain persistence")}
	if _, e = m.Execute(context.Background(), p.ID, Approval{p.Digest, "owner-approved"}, "uncertain"); !errors.Is(e, ErrUnknown) {
		t.Fatal(e)
	}
	entries, e := os.ReadDir(filepath.Join(m.root, "resources", d.ID))
	if e != nil || len(entries) != 0 {
		t.Fatal("dispatched despite missing durable core claim", entries, e)
	}
	if _, e = m.Preview(context.Background(), Request{Operation: List, Source: d}, "owner-approved"); !errors.Is(e, ErrUnknown) {
		t.Fatal("write fence missing", e)
	}
}

func TestRealCryptMaximumPayloadRoundTrip(t *testing.T) {
	m, _ := setup(t)
	s, _ := m.CreateResource()
	d, _ := m.CreateResource()
	out, _ := m.CreateResource()
	if e := m.Import(s, "max", bytes.NewReader(make([]byte, MaxFileBytes))); e != nil {
		t.Fatal(e)
	}
	encrypted := d
	encrypted.CryptCredential = "fixture-key"
	run(t, m, Request{Operation: Copy, Source: s, Destination: encrypted})
	run(t, m, Request{Operation: Copy, Source: encrypted, Destination: out})
	st, e := os.Stat(filepath.Join(m.root, "resources", out.ID, "max"))
	if e != nil || st.Size() != MaxFileBytes {
		t.Fatal(st, e)
	}
}

type rcloneEndOfObservationAuthority struct {
	*testAuthority
	checks int
}

func (a *rcloneEndOfObservationAuthority) Check(ctx context.Context, digest, binding string) error {
	a.checks++
	if a.checks > 1 {
		return ErrAuthority
	}
	return a.testAuthority.Check(ctx, digest, binding)
}

func TestRealReconcileRequiresAuthorityAtPublication(t *testing.T) {
	m, a := setup(t)
	s, err := m.CreateResource()
	if err != nil {
		t.Fatal(err)
	}
	d, err := m.CreateResource()
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Import(s, "observe.txt", bytes.NewBufferString("owned observation")); err != nil {
		t.Fatal(err)
	}
	job := run(t, m, Request{Operation: Copy, Source: s, Destination: d})
	got, err := m.Reconcile(context.Background(), job.JobID, "owner-approved")
	if err != nil || !got.Matches || !got.ObservationOnly || got.OriginalStatus != "succeeded" {
		t.Fatalf("valid observation: %+v %v", got, err)
	}
	auth := &rcloneEndOfObservationAuthority{testAuthority: a}
	m.mu.Lock()
	m.options.Authority = auth
	m.mu.Unlock()
	got, err = m.Reconcile(context.Background(), job.JobID, "owner-approved")
	if !errors.Is(err, ErrAuthority) || got != (Reconciliation{}) || auth.checks != 2 {
		t.Fatalf("stale observation escaped: %+v %v checks=%d", got, err, auth.checks)
	}
	persisted, err := m.Wait(context.Background(), job.JobID)
	if err != nil || persisted.Status != "succeeded" || !persisted.ResultVerified {
		t.Fatalf("observation changed receipt: %+v %v", persisted, err)
	}
}
