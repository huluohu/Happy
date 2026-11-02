package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func importCertificate(t *testing.T, g *Gateway, name, pem string) Spec {
	t.Helper()
	p, e := g.PreviewPublicCertificate(owner, name, pem, true)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, p.ID, NewID())
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	return p.After
}
func TestCertificateInventoryApprovalScopeLifecycleRestore(t *testing.T) {
	g := openTest(t)
	leaf, root, _, now := certificateFixture(t, false)
	g.now = func() time.Time { return now }
	pem := string(append(leaf, root...))
	p, e := g.PreviewPublicCertificate(owner, "cert", pem, true)
	if e != nil {
		t.Fatal(e)
	}
	if p.After.CertificateSHA256 != certificateHash([]byte(pem)) {
		t.Fatal("approval fingerprint missing")
	}
	if _, e = g.ReadPublicCertificate(owner, "cert", ""); e == nil {
		t.Fatal("preview activated")
	}
	other := owner
	other.Session = "other"
	_, e = g.Execute(other, p.ID, "bound")
	code(t, e, "approval_binding")
	j, e := g.Execute(owner, p.ID, "same")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	retry, e := g.Execute(owner, p.ID, "same")
	if e != nil || retry.ID != j.ID {
		t.Fatal(retry, e)
	}
	r, e := g.ReadPublicCertificate(owner, "cert", "example.test")
	if e != nil || r.Version != 1 || !r.Enabled || r.Report.SHA256 != certificateHash([]byte(pem)) {
		t.Fatal(r, e)
	}
	if len(g.forwards) != 0 || g.runtime["cert"] != "ready" {
		t.Fatal("certificate started network listener")
	}
	viewer := owner
	viewer.Role = "viewer"
	_, e = g.PreviewPublicCertificate(viewer, "cert", pem, true)
	code(t, e, "forbidden")
	scoped := viewer
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{"other": true}
	_, e = g.ReadPublicCertificate(scoped, "cert", "")
	code(t, e, "forbidden")
	s, e := g.PublicState(scoped)
	if e != nil || len(s.Services) != 0 || len(s.Snapshots) != 0 {
		t.Fatal(s, e)
	}
	p, e = g.PreviewPublicCertificate(owner, "cert", pem, false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "disable"); e != nil {
		t.Fatal(e)
	}
	r, e = g.ReadPublicCertificate(owner, "cert", "")
	if e != nil || r.Enabled || g.runtime["cert"] != "stopped" {
		t.Fatal(r, e)
	}
	importCertificate(t, g, "unrelated", pem)
	p, e = g.PreviewCertificateRestore(owner, "cert", 1)
	if e != nil || p.Operation != "certificate.restore" || p.Version != 3 || p.RestoreVersion != 1 {
		t.Fatal(p, e)
	}
	if _, e = g.Execute(owner, p.ID, "restore"); e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	r, e = g.ReadPublicCertificate(owner, "cert", "")
	if e != nil || !r.Enabled || r.Version != 4 || r.Report.SHA256 != certificateHash([]byte(pem)) {
		t.Fatal(r, e)
	}
	if len(g.state.Services) != 2 || len(g.forwards) != 0 {
		t.Fatal(g.state)
	}
	summary, _ := json.Marshal(SummarizeServices(g.state.Services))
	if bytes.Contains(summary, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("model saw PEM")
	}
	page, e := g.QueryAudit(owner, AuditQuery{Action: "certificate.restore"})
	if e != nil || len(page.Entries) != 1 {
		t.Fatal(page, e)
	}
}
func TestCertificateInventoryPrivateMaterialConflictsAndLimits(t *testing.T) {
	g := openTest(t)
	leaf, _, key, _ := certificateFixture(t, false)
	pem := string(leaf)
	for _, s := range []Spec{{Kind: "certificate", Name: "bad", CertificatePEM: string(key), Enabled: true}, {Kind: "certificate", Name: "bad", CertificatePEM: pem, Listen: "127.0.0.1:18888"}, {Kind: "tcp", Name: "bad", CertificatePEM: pem, Listen: "127.0.0.1:18888", Target: "127.0.0.1:18889"}} {
		if _, e := g.Preview(owner, s); e == nil {
			t.Fatal("mixed/private accepted")
		}
	}
	p, e := g.PreviewPublicCertificate(owner, "cert", pem, true)
	if e != nil {
		t.Fatal(e)
	}
	q, e := g.PreviewPublicCertificate(owner, "other", pem, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "key-create"); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, q.ID, "key-conflict")
	code(t, e, "config_conflict")
	q, e = g.PreviewPublicCertificate(owner, "cert", pem, false)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, q.ID, "key-create")
	code(t, e, "idempotency_conflict")
	if e = g.Cancel(owner, q.ID); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, q.ID, "cancel")
	code(t, e, "cancelled")
	q, e = g.PreviewPublicCertificate(owner, "cert", pem, false)
	if e != nil {
		t.Fatal(e)
	}
	g.now = func() time.Time { return time.Now().Add(time.Hour) }
	_, e = g.Execute(owner, q.ID, "expiry")
	code(t, e, "approval_expired")
	g.now = time.Now
	_, e = g.Preview(owner, Spec{Kind: "ipdb", Name: "cert", Enabled: false})
	if e == nil {
		t.Fatal("bad kind")
	}
	for i := 1; i < 16; i++ {
		importCertificate(t, g, "cert-"+string(rune('a'+i)), pem)
	}
	_, e = g.PreviewPublicCertificate(owner, "seventeenth", pem, true)
	code(t, e, "certificate_limit")
}
func TestCertificateInventoryConcurrentApprovalsAndPersistenceFaults(t *testing.T) {
	leaf, _, _, _ := certificateFixture(t, false)
	pem := string(leaf)
	g := openTest(t)
	a, _ := g.PreviewPublicCertificate(owner, "a", pem, true)
	b, _ := g.PreviewPublicCertificate(owner, "b", pem, true)
	var wg sync.WaitGroup
	errors := make(chan error, 2)
	for _, p := range []Plan{a, b} {
		wg.Add(1)
		go func(p Plan) { defer wg.Done(); _, e := g.Execute(owner, p.ID, p.ID); errors <- e }(p)
	}
	wg.Wait()
	close(errors)
	passed, conflicts := 0, 0
	for e := range errors {
		if e == nil {
			passed++
		} else {
			code(t, e, "config_conflict")
			conflicts++
		}
	}
	if passed != 1 || conflicts != 1 {
		t.Fatal(passed, conflicts)
	}
	for _, after := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			g := openTest(t)
			p, _ := g.PreviewPublicCertificate(owner, "cert", pem, true)
			g.writer = &failingWriter{path: g.path, at: at, after: after}
			_, e := g.Execute(owner, p.ID, "fault")
			code(t, e, "outcome_unknown")
			_, e = g.ReadPublicCertificate(owner, "cert", "")
			code(t, e, "recovery_required")
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			if len(reopened.forwards) != 0 {
				t.Fatal("listener")
			}
			if len(reopened.state.Services) > 0 {
				r, e := reopened.ReadPublicCertificate(owner, "cert", "")
				if e != nil || r.Report.SHA256 != certificateHash([]byte(pem)) {
					t.Fatal(r, e)
				}
			}
			reopened.Close()
		}
	}
}
func TestCertificateCorruptSavedMaterialAndRestoreACL(t *testing.T) {
	g := openTest(t)
	leaf, _, _, _ := certificateFixture(t, false)
	importCertificate(t, g, "cert", string(leaf))
	importCertificate(t, g, "cert", string(leaf))
	p := owner
	p.Scoped = true
	p.ServiceNames = map[string]bool{}
	_, e := g.PreviewCertificateRestore(p, "cert", 1)
	code(t, e, "forbidden")
	_, e = g.PreviewCertificateRestore(owner, "cert", 999)
	code(t, e, "certificate_history_missing")
	path := g.path
	s := clone(g.state)
	s.Services[0].CertificatePEM = "corrupt"
	g.Close()
	if e = save(path, s); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path)
	if e == nil {
		reopened.Close()
		t.Fatal("corrupt restored")
	}
	if info, e := os.Stat(path); e != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, e)
	}
}

func TestCertificateRestoresExactContentAndDurableOperationIdentity(t *testing.T) {
	g := openTest(t)
	first, _, _, _ := certificateFixture(t, false)
	second, _, _, _ := certificateFixture(t, false)
	old := importCertificate(t, g, "cert", string(first))
	importCertificate(t, g, "cert", string(second))
	importCertificate(t, g, "other", string(second))
	p, e := g.PreviewCertificateRestore(owner, "cert", 1)
	if e != nil || p.After.CertificateSHA256 != old.CertificateSHA256 || p.Before.CertificateSHA256 == old.CertificateSHA256 {
		t.Fatal(p, e)
	}
	revoked := owner
	revoked.Scoped = true
	revoked.ServiceNames = map[string]bool{}
	_, e = g.Execute(revoked, p.ID, "restore-bound")
	code(t, e, "forbidden")
	j, e := g.Execute(owner, p.ID, "restore-bound")
	if e != nil || j.Operation != "certificate.restore" {
		t.Fatal(j, e)
	}
	other, e := g.ReadPublicCertificate(owner, "other", "")
	if e != nil || other.Report.SHA256 == old.CertificateSHA256 {
		t.Fatal(other, e)
	}
	ordinary, e := g.PreviewPublicCertificate(owner, "cert", old.CertificatePEM, true)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, ordinary.ID, "restore-bound")
	code(t, e, "idempotency_conflict")
	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	retry, e := g.Execute(owner, p.ID, "restore-bound")
	if e != nil || retry.ID != j.ID || retry.RestoreVersion != 1 {
		t.Fatal(retry, e)
	}
	r, e := g.ReadPublicCertificate(owner, "cert", "")
	if e != nil || r.Report.SHA256 != old.CertificateSHA256 {
		t.Fatal(r, e)
	}
	public, e := g.PublicState(owner)
	if e != nil || public.Jobs[len(public.Jobs)-1].Operation != "certificate.restore" {
		t.Fatal(public, e)
	}
}

func TestCertificateKindBoundaryRejectsValidOtherObject(t *testing.T) {
	g := openTest(t)
	leaf, _, _, _ := certificateFixture(t, false)
	importCertificate(t, g, "cert", string(leaf))
	network := Spec{Kind: "tcp", Name: "cert", Listen: "127.0.0.1:18888", Target: "127.0.0.1:18889", Enabled: false}
	_, e := g.Preview(owner, network)
	code(t, e, "certificate_kind_conflict")
	network.Name = "network"
	p, e := g.Preview(owner, network)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "network-disabled"); e != nil {
		t.Fatal(e)
	}
	_, e = g.PreviewPublicCertificate(owner, "network", string(leaf), true)
	code(t, e, "certificate_kind_conflict")
	if len(g.forwards) != 0 {
		t.Fatal("passive objects created listeners")
	}
}

func TestCertificateCapacityRejectsBeforeApprovalWithoutUnknownJob(t *testing.T) {
	g := openTest(t)
	leaf, _, _, _ := certificateFixture(t, false)
	material := string(leaf) + strings.Repeat(" ", 65536-len(leaf))
	admitted := 0
	for i := 0; i < 16; i++ {
		before, e := os.ReadFile(g.path)
		if e != nil {
			t.Fatal(e)
		}
		p, e := g.PreviewPublicCertificate(owner, fmt.Sprintf("cert%d", i), material, true)
		if e != nil {
			code(t, e, "storage_limit")
			after, _ := os.ReadFile(g.path)
			if !bytes.Equal(before, after) || g.state.WriteBlocked {
				t.Fatal("capacity changed/fenced state")
			}
			break
		}
		j, e := g.Execute(owner, p.ID, fmt.Sprintf("key%d", i))
		if e != nil || j.Status != "succeeded" {
			t.Fatal("admitted impossible operation", i, j, e)
		}
		admitted++
	}
	if admitted < 1 || admitted >= 16 {
		t.Fatal("capacity boundary not exercised", admitted)
	}
	version := g.state.Version
	path := g.path
	g.Close()
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if g.state.WriteBlocked || g.state.Version != version || g.state.Jobs[len(g.state.Jobs)-1].Status != "succeeded" {
		t.Fatal("capacity caused unresolved receipt", g.state)
	}
}

func TestExecuteRechecksCapacityBeforeAnyDurableStage(t *testing.T) {
	g := openTest(t)
	leaf, _, _, _ := certificateFixture(t, false)
	p, e := g.PreviewPublicCertificate(owner, "cert", string(leaf), true)
	if e != nil {
		t.Fatal(e)
	}
	// Another failed operation can grow history without changing config version.
	// Model that pressure directly while keeping this preview's version current.
	g.state.Audit = append(g.state.Audit, Audit{Actor: strings.Repeat("x", 8<<20)})
	before := clone(g.state)
	writer := &failingWriter{path: g.path, at: 100}
	g.writer = writer
	_, e = g.Execute(owner, p.ID, "capacity-check")
	code(t, e, "storage_limit")
	if writer.calls != 0 || g.state.WriteBlocked || len(g.state.Jobs) != len(before.Jobs) || len(g.state.Keys) != len(before.Keys) || g.state.Version != before.Version {
		t.Fatal("capacity attempted a write or consumed identity")
	}
}
