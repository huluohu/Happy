package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	client "github.com/jlaffaye/ftp"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/webdavservice"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func ftpCandidate(t *testing.T) (*Gateway, Principal, FTPDraft, FTPReview, []byte, []byte) {
	t.Helper()
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticAccountPolicy))
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(filepath.Join(localPrivateDir(t), "state.json"), OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	book := fixtureIdentity(t)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	for _, account := range []identity.Account{{Username: "ftp-other-owner", DisplayName: "Second FTP owner", Role: "owner"}, {Username: "ftp-scoped-viewer", DisplayName: "Scoped FTP fixture", Role: "viewer", Scoped: true, ServiceNames: []string{"owned-ftps"}}} {
		book, e = book.Apply(book.Accounts()[0].ID, book.Version(), identity.Change{Operation: "create", Account: account, Verifier: verifier})
		if e != nil {
			t.Fatal(e)
		}
	}
	if e = g.installIdentity(book); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ftp-safety-owner")
	if e != nil {
		t.Fatal(e)
	}
	cert, key := frontendSyntheticMaterial(t)
	t.Cleanup(func() { clear(key) })
	c, e := g.PreviewPublicCertificate(p, "ftp-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, c.ID, "ftp-safety-public-cert"); e != nil {
		t.Fatal(e)
	}
	credentials, e := g.StageFTPBusinessAuth(context.Background(), p, "owned-ftps", []BusinessAuthUserInput{{Username: "alice", Password: newSyntheticSecret}})
	if e != nil {
		t.Fatal(e)
	}
	material, e := g.StageFTPTLSMaterial(p, "owned-ftps", "ftp-cert", g.state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	data := netip.MustParseAddrPort(freeAddress(t)).Port()
	d := FTPDraft{Name: "owned-ftps", Config: ftpservice.Config{ControlListen: freeAddress(t), PassiveFirst: int(data), PassiveLast: int(data), AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, AuthStageID: credentials.ID, MaterialID: material.ID, Certificate: "ftp-cert"}
	review, e := g.PreviewFTP(p, d)
	if e != nil {
		t.Fatal(e)
	}
	return g, p, d, review, cert, key
}
func ftpInactive(t *testing.T, g *Gateway, name string) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		g.mu.Lock()
		active := g.ftp.active[name]
		g.mu.Unlock()
		if active == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("FTP worker not drained")
}
func TestFTPJournalFailuresKeepUnknownAndNeverAdoptUnconfirmedResource(t *testing.T) {
	for _, point := range []int{1, 2, 3} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("save-%d-after-%v", point, after), func(t *testing.T) {
				g, p, d, review, _, _ := ftpCandidate(t)
				g.writer = &failingWriter{path: g.path, at: point, after: after}
				job, e := g.ExecuteFTP(p, review.ID, review.Digest, "ftp-fault-key")
				if point == 1 && e == nil {
					t.Fatal("uncertain pending admitted")
				}
				if point > 1 && e != nil {
					t.Fatal(e)
				}
				g.mu.Lock()
				run := g.ftp.active[d.Name]
				g.mu.Unlock()
				ftpInactive(t, g, d.Name)
				if run != nil {
					select {
					case <-run.done:
					case <-time.After(time.Second):
						t.Fatal("failed worker did not complete")
					}
					select {
					case <-run.ctx.Done():
					default:
						t.Fatal("finished failed worker retained live context")
					}
				}

				// A persistence fence intentionally denies ALL management auth,
				// including a fresh login. Inspect owned RAM evidence here; only
				// process recovery may provide new authority for a public read.
				if _, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ftp-fenced-login"); e == nil {
					t.Fatal("fenced runtime allowed fresh management login")
				}
				g.mu.Lock()
				var original Job
				for _, j := range g.state.Jobs {
					if j.PlanID == review.ID {
						original = j
					}
				}
				blocked := g.state.WriteBlocked
				g.mu.Unlock()
				if original.Status != "unknown" || original.Code != "persistence_uncertain" || !blocked {
					t.Fatal("failure not fenced unknown", job, original)
				}
				if _, e = g.FTPReadReceipt(p, review.ID, review.Digest); e == nil {
					t.Fatal("fence let revoked old authority read")
				}
				if _, e = g.ExecuteFTP(p, review.ID, review.Digest, "cannot-replay-fault"); e == nil {
					t.Fatal("unknown retried")
				}
				l, e := net.Listen("tcp4", d.Config.ControlListen)
				if e != nil {
					t.Fatal("uncertain network listener remained", e)
				}
				l.Close()
				if point == 1 {
					leaf, _ := webdavservice.PrivateDirectoryName(review.Record.ResourceID)
					if _, e = os.Lstat(filepath.Join(filepath.Dir(g.path), leaf)); !os.IsNotExist(e) {
						t.Fatal("pending uncertainty created root", e)
					}
				}
				path, policy := g.path, g.accountPolicy
				g.Close()
				reopened, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ftp-fault-reopen")
				if e != nil {
					t.Fatal(e)
				}
				recovered, readErr := reopened.FTPReadReceipt(fresh, review.ID, review.Digest)
				if point == 1 && !after {
					if readErr == nil {
						t.Fatal("invented non-durable receipt")
					}
				} else {
					if readErr != nil || recovered.ID != job.ID || recovered.Key != "" {
						t.Fatal("recovered original receipt mismatch", recovered, readErr)
					}
					expected := "unknown"
					if point == 3 && after {
						expected = "succeeded"
					}
					if recovered.Status != expected {
						t.Fatal("durable read lied about result", recovered.Status, expected)
					}
				}
				status, e := reopened.FTPStatus(fresh)
				if e != nil {
					t.Fatal(e)
				}
				for _, row := range status.Services {
					if row.Phase == "initializing" && row.Runtime != "initialization_unknown" {
						t.Fatal("unconfirmed root masqueraded ready", row)
					}
					if row.Phase == "ready" && row.Runtime != "restart_locked" {
						t.Fatal("ready root auto resumed", row)
					}
				}
				l, e = net.Listen("tcp4", d.Config.ControlListen)
				if e != nil {
					t.Fatal("restart after fault listened", e)
				}
				l.Close()
			})
		}
	}
}

type ftpHeldReader struct {
	once             sync.Once
	sent             bool
	entered, release chan struct{}
}

func (r *ftpHeldReader) Read(b []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(b, bytes.Repeat([]byte("owned staged revoke"), 128)), nil
	}
	r.once.Do(func() { close(r.entered) })
	<-r.release
	return 0, io.EOF
}
func TestFTPBusinessGrantSurvivesManagementLogoutButOwnerRevocationClosesRealLeases(t *testing.T) {
	g, p, d, review, cert, _ := ftpCandidate(t)
	if _, e := g.ExecuteFTP(p, review.ID, review.Digest, "ftp-owner-revoke-start"); e != nil {
		t.Fatal(e)
	}
	ftpWait(t, g, p, d.Name, "listening")
	g.mu.Lock()
	run := g.ftp.active[d.Name]
	g.mu.Unlock()
	access, e := (ftpBusinessAuthority{g, run}).Authenticate(context.Background(), netip.MustParseAddr("127.0.0.1"), "alice", newSyntheticSecret)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	c, e := client.Dial(d.Config.ControlListen, client.DialWithTimeout(3*time.Second), client.DialWithExplicitTLS(&tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(8)}))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Quit()
	if e = c.Login("alice", newSyntheticSecret); e != nil {
		t.Fatal(e)
	}
	g.RevokeAccountSession(p)
	if e = access.Check(); e != nil {
		t.Fatal("management cookie became business authority", e)
	}
	if e = c.NoOp(); e != nil {
		t.Fatal("management logout closed independent FTP", e)
	}
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ftp-owner-fresh")
	if e != nil {
		t.Fatal(e)
	}
	reader := &ftpHeldReader{entered: make(chan struct{}), release: make(chan struct{})}
	uploaded := make(chan error, 1)
	go func() { uploaded <- c.Stor("/revoked.bin", reader) }()
	select {
	case <-reader.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("real FTP upload not active")
	}
	change, e := g.PreviewAccountCredential(fresh, AccountDraft{Operation: "password", TargetID: fresh.Actor}, "synthetic persistent identity fixture", "different management-only password value")
	if e != nil {
		close(reader.release)
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(fresh, change.ID, "ftp-owner-revoke-password"); e != nil {
		close(reader.release)
		t.Fatal(e)
	}
	select {
	case <-access.Context().Done():
	default:
		t.Fatal("owner revocation did not synchronously cancel authority")
	}
	if access.Check() == nil {
		t.Fatal("revoked access live")
	}
	commits := 0
	if e = access.AdmitMutation(func() error { commits++; return nil }); e == nil || commits != 0 {
		t.Fatal("revoked commit admitted")
	}
	for _, address := range []string{d.Config.ControlListen, fmt.Sprintf("127.0.0.1:%d", d.Config.PassiveFirst)} {
		l, e := net.Listen("tcp4", address)
		if e != nil {
			close(reader.release)
			t.Fatal("owner revoke returned with socket lease", e)
		}
		l.Close()
	}
	close(reader.release)
	select {
	case e = <-uploaded:
		if e == nil {
			t.Fatal("revoked upload reported success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client not released")
	}
	ftpInactive(t, g, d.Name)
	tx, e := g.ftp.resources[review.Record.ResourceID].Begin(context.Background(), review.Record.Subjects[0].SubjectID, false)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.FileSystem().Stat(context.Background(), "/revoked.bin"); !os.IsNotExist(e) {
		t.Fatal("revoked staged upload published", e)
	}
}
func TestFTPRejectsGenericHTTPCredentialAndTLSStagePurpose(t *testing.T) {
	g, p, d, _, _, key := ftpCandidate(t)
	httpCredentials, e := g.StageBusinessAuthUsers(context.Background(), p, "ftpc-"+ftpHash(d.Name)[:24], []BusinessAuthUserInput{{Username: "alice", Password: newSyntheticSecret}})
	if e != nil {
		t.Fatal(e)
	}
	original := d.AuthStageID
	d.AuthStageID = httpCredentials.ID
	if _, e = g.PreviewFTP(p, d); e == nil {
		t.Fatal("generic credential stage crossed protocol purpose")
	}
	d.AuthStageID = original
	httpTLS, e := g.StageFrontendTLSMaterial(p, d.Certificate, g.state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	d.MaterialID = httpTLS.ID
	if _, e = g.PreviewFTP(p, d); e == nil {
		t.Fatal("HTTP TLS stage crossed protocol purpose")
	}
}

func TestFTPPrivateReceiptsAndAuditCannotLeakThroughSameNamedServiceScope(t *testing.T) {
	g, p, d, review, _, _ := ftpCandidate(t)
	if _, e := g.ExecuteFTP(p, review.ID, review.Digest, "ftp-private-receipt-start"); e != nil {
		t.Fatal(e)
	}
	ftpWait(t, g, p, d.Name, "listening")
	for _, username := range []string{"ftp-other-owner", "ftp-scoped-viewer"} {
		other, e := g.AuthenticateIdentity(username, "synthetic persistent identity fixture", "ftp-other-"+username)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.FTPReadReceipt(other, review.ID, review.Digest); e == nil {
			t.Fatal("different actor read original FTP receipt")
		}
		state, e := g.PublicState(other)
		if e != nil {
			t.Fatal(e)
		}
		for _, j := range state.Jobs {
			if ftpOperation(j.Operation) {
				t.Fatal("FTP private job leaked through owner/name scope", username)
			}
		}
		page, e := g.QueryAudit(other, AuditQuery{Action: ftpStartOperation})
		if e != nil {
			t.Fatal(e)
		}
		if len(page.Entries) != 0 {
			t.Fatal("FTP private audit leaked through owner/name scope", username)
		}
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, j := range state.Jobs {
		found = found || j.PlanID == review.ID
	}
	if !found {
		t.Fatal("original owner lost public receipt")
	}
}
