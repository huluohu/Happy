package core

import (
	"bytes"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

func TestCertificateExportExactBoundPublicBytesAndNoMutation(t *testing.T) {
	g := openTest(t)
	leaf, root, _, now := certificateFixture(t, true)
	g.now = func() time.Time { return now }
	material := string(append(leaf, root...))
	s := importCertificate(t, g, "public-test", material)
	viewer := owner
	viewer.Role = "viewer"
	viewer.Scoped = true
	viewer.ServiceNames = map[string]bool{s.Name: true}
	before, _ := g.Snapshot(owner)
	a, _ := json.Marshal(before)
	artifact, e := g.ExportPublicCertificate(viewer, s.Name, 1, s.CertificateSHA256)
	if e != nil || artifact.Content != material || artifact.SHA256 != certificateHash([]byte(material)) || artifact.Version != 1 || artifact.ContentType != "application/x-pem-file" || artifact.Filename != "happy-public-public-test-v1-"+s.CertificateSHA256[:12]+".pem" {
		t.Fatal(artifact, e)
	}
	after, _ := g.Snapshot(owner)
	b, _ := json.Marshal(after)
	if !bytes.Equal(a, b) {
		t.Fatal("export mutated configuration/job/audit")
	}
	p, e := g.PreviewPublicCertificate(owner, s.Name, material, false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "disable-public"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExportPublicCertificate(viewer, s.Name, 2, s.CertificateSHA256); e != nil {
		t.Fatal("disabled/expired public material should remain exportable", e)
	}
}
func TestCertificateExportRejectsUnauthorizedStaleCorruptAndLifecycle(t *testing.T) {
	g := openTest(t)
	leaf, _, _, _ := certificateFixture(t, false)
	s := importCertificate(t, g, "cert", string(leaf))
	_, e := g.ExportPublicCertificate(Principal{}, s.Name, 1, s.CertificateSHA256)
	code(t, e, "unauthorized")
	p := owner
	p.Scoped = true
	p.ServiceNames = map[string]bool{}
	_, e = g.ExportPublicCertificate(p, s.Name, 1, s.CertificateSHA256)
	code(t, e, "forbidden")
	_, e = g.ExportPublicCertificate(owner, s.Name, 0, s.CertificateSHA256)
	code(t, e, "config_conflict")
	_, e = g.ExportPublicCertificate(owner, s.Name, 1, certificateHash([]byte("different")))
	code(t, e, "config_conflict")
	_, e = g.ExportPublicCertificate(owner, s.Name, 1, "bad")
	code(t, e, "certificate_invalid")
	g.certificateBudget <- struct{}{}
	g.certificateBudget <- struct{}{}
	_, e = g.ExportPublicCertificate(owner, s.Name, 1, s.CertificateSHA256)
	code(t, e, "certificate_busy")
	<-g.certificateBudget
	<-g.certificateBudget
	g.state.Services[0].CertificatePEM = "-----BEGIN PRIVATE KEY-----\nREJECTED"
	_, e = g.ExportPublicCertificate(owner, s.Name, 1, s.CertificateSHA256)
	if e == nil {
		t.Fatal("corrupt/private export")
	}
	g.state.WriteBlocked = true
	_, e = g.ExportPublicCertificate(owner, s.Name, 1, s.CertificateSHA256)
	code(t, e, "recovery_required")
	g.Close()
	_, e = g.ExportPublicCertificate(owner, s.Name, 1, s.CertificateSHA256)
	code(t, e, "closed")
}
func TestCertificateConcurrentExportNeverMixesSnapshotContent(t *testing.T) {
	g := openTest(t)
	leaf, _, _, _ := certificateFixture(t, false)
	old := importCertificate(t, g, "cert", string(leaf))
	replacement, _, _, _ := certificateFixture(t, false)
	plan, e := g.PreviewPublicCertificate(owner, "cert", string(replacement), true)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, e := g.ExportPublicCertificate(owner, "cert", 1, old.CertificateSHA256)
			if e == nil {
				if a.Version != 1 || a.Content != old.CertificatePEM || a.SHA256 != old.CertificateSHA256 {
					t.Error("mixed snapshot", a)
				}
			} else if problem, ok := e.(*Error); !ok || (problem.Code != "config_conflict" && problem.Code != "certificate_busy") {
				t.Error(e)
			}
		}()
	}
	job, updateError := g.Execute(owner, plan.ID, "concurrent-export-update")
	wg.Wait()
	if updateError != nil || job.Status != "succeeded" {
		t.Fatal(job, updateError)
	}
	if g.state.Version != 2 || len(g.state.Jobs) != 2 || len(g.state.Audit) != 2 {
		t.Fatal("read changed durable history")
	}
}
