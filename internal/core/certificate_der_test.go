package core

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"
)

func TestDERCertificateInspectionCanonicalIdentityAndNoMutation(t *testing.T) {
	g := openTest(t)
	leaf, _, _, now := certificateFixture(t, false)
	g.now = func() time.Time { return now }
	block, _ := pem.Decode(leaf)
	before, _ := g.Snapshot(owner)
	r, e := g.InspectDERPublicCertificate(owner, block.Bytes, "example.test")
	if e != nil || r.InputFormat != "der" || r.InputSHA256 != certificateHash(block.Bytes) || r.SHA256 != certificateHash(leaf) || r.Certificates[0].SHA256 != certificateHash(block.Bytes) || r.HostnameStatus != "matched" || r.Trust != "not_checked" || r.Deployment != "not_configured" {
		t.Fatal(r, e)
	}
	a, _ := json.Marshal(before)
	after, _ := g.Snapshot(owner)
	b, _ := json.Marshal(after)
	if !bytes.Equal(a, b) {
		t.Fatal("inspection mutated state")
	}
	// The legacy PEM path retains its exact whitespace bytes and no invented original DER provenance.
	original := append([]byte(" \r\n"), leaf...)
	report, e := g.InspectPublicCertificate(owner, original, "")
	if e != nil || report.SHA256 != certificateHash(original) || report.InputFormat != "" || report.InputSHA256 != "" {
		t.Fatal(report, e)
	}
}

func TestDERCertificateExactBoundaryAndAdmission(t *testing.T) {
	g := openTest(t)
	leaf, _, key, _ := certificateFixture(t, false)
	block, _ := pem.Decode(leaf)
	private, _ := pem.Decode(key)
	for i, data := range [][]byte{nil, {}, []byte("text"), leaf, private.Bytes, append(append([]byte{}, block.Bytes...), 0), append(append([]byte{}, block.Bytes...), '\n'), append(append([]byte{}, block.Bytes...), block.Bytes...), make([]byte, 16385)} {
		if _, e := g.InspectDERPublicCertificate(owner, data, ""); e == nil {
			t.Fatalf("accepted invalid DER%d", i)
		}
		if _, e := g.PreviewDERPublicCertificate(owner, "der", data, true); e == nil {
			t.Fatalf("preview accepted invalid DER%d", i)
		}
	}
	_, e := g.InspectDERPublicCertificate(Principal{}, block.Bytes, "")
	code(t, e, "unauthorized")
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{}
	_, e = g.PreviewDERPublicCertificate(scoped, "der", block.Bytes, true)
	code(t, e, "forbidden")
	g.certificateBudget <- struct{}{}
	g.certificateBudget <- struct{}{}
	_, e = g.InspectDERPublicCertificate(owner, block.Bytes, "")
	code(t, e, "certificate_busy")
	_, e = g.PreviewDERPublicCertificate(owner, "der", block.Bytes, true)
	code(t, e, "certificate_busy")
	<-g.certificateBudget
	<-g.certificateBudget
}

func TestDERCertificateApprovedPersistenceExportAndCancel(t *testing.T) {
	g := openTest(t)
	path := g.path
	leaf, _, _, now := certificateFixture(t, false)
	block, _ := pem.Decode(leaf)
	g.now = func() time.Time { return now }
	p, e := g.PreviewDERPublicCertificate(owner, "der", block.Bytes, true)
	if e != nil || p.After.CertificatePEM != string(leaf) || p.After.CertificateSHA256 != certificateHash(leaf) {
		t.Fatal(p, e)
	}
	s, _ := g.Snapshot(owner)
	if s.Version != 0 || len(s.Services) != 0 {
		t.Fatal("preview persisted", s)
	}
	other := owner
	other.Session = "different"
	_, e = g.Execute(other, p.ID, "der-create")
	code(t, e, "approval_binding")
	j, e := g.Execute(owner, p.ID, "der-create")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	retry, e := g.Execute(owner, p.ID, "der-create")
	if e != nil || retry.ID != j.ID {
		t.Fatal(retry, e)
	}
	a, e := g.ExportPublicCertificate(owner, "der", 1, certificateHash(leaf))
	if e != nil || a.Content != string(leaf) {
		t.Fatal(a, e)
	}
	cancelled, e := g.PreviewDERPublicCertificate(owner, "der", block.Bytes, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.Cancel(owner, cancelled.ID); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, cancelled.ID, "der-cancel")
	code(t, e, "cancelled")
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	r, e := g.ReadPublicCertificate(owner, "der", "example.test")
	if e != nil || r.Version != 1 || r.Report.Certificates[0].SHA256 != certificateHash(block.Bytes) {
		t.Fatal(r, e)
	}
}
