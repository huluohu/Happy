package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	ftpclient "github.com/jlaffaye/ftp"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/identity"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ftpWait(t *testing.T, g *Gateway, p Principal, name, want string) FTPStatus {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		v, e := g.FTPStatus(p)
		if e != nil {
			t.Fatal(e)
		}
		for _, r := range v.Services {
			if r.Name == name && r.Runtime == want {
				return v
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	status, _ := g.FTPStatus(p)
	t.Fatalf("FTP runtime did not reach %s: %+v jobs:%+v", want, status, g.state.Jobs)
	return FTPStatus{}
}
func TestFTPGatewayRealStagedBusinessTLSOwnedUploadStopAndRestartLock(t *testing.T) {
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticAccountPolicy))
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(filepath.Join(localPrivateDir(t), "state.json"), OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	if e = g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ftp-owner-session")
	if e != nil {
		t.Fatal(e)
	}
	cert, key := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "ftp-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "ftp-public-cert"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(p)
	credentials, e := g.StageFTPBusinessAuth(t.Context(), p, "owned-ftps", []BusinessAuthUserInput{{Username: "alice", Password: newSyntheticSecret}})
	if e != nil {
		t.Fatal(e)
	}
	material, e := g.StageFTPTLSMaterial(p, "owned-ftps", "ftp-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	data := freeAddress(t)
	port := netip.MustParseAddrPort(data).Port()
	draft := FTPDraft{Name: "owned-ftps", Config: ftpservice.Config{ControlListen: freeAddress(t), PassiveFirst: int(port), PassiveLast: int(port), AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, AuthStageID: credentials.ID, MaterialID: material.ID, Certificate: "ftp-cert"}
	review, e := g.PreviewFTP(p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if c, e := net.DialTimeout("tcp4", draft.Config.ControlListen, 20*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("preview listened")
	}
	if _, e = g.ExecuteFTP(p, review.ID, strings.Repeat("0", 64), "ftp-start"); e == nil {
		t.Fatal("wrong digest accepted")
	}
	job, e := g.ExecuteFTP(p, review.ID, review.Digest, "ftp-start")
	if e != nil || job.Status != "running" {
		t.Fatal(job, e)
	}
	status := ftpWait(t, g, p, draft.Name, "listening")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "business.test", ClientSessionCache: tls.NewLRUClientSessionCache(8)}
	client, e := ftpclient.Dial(draft.Config.ControlListen, ftpclient.DialWithTimeout(2*time.Second), ftpclient.DialWithExplicitTLS(tlsConfig))
	if e != nil {
		t.Fatal(e)
	}
	defer client.Quit()
	if e = client.Login("alice", newSyntheticSecret); e != nil {
		t.Fatal(e)
	}
	payload := bytes.Repeat([]byte("core-owned-private-ftps\x00"), 2048)
	if e = client.Stor("/owned.bin", bytes.NewReader(payload)); e != nil {
		t.Fatal(e)
	}
	read, e := client.Retr("/owned.bin")
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(read)
	e2 := read.Close()
	if e != nil || e2 != nil || !bytes.Equal(body, payload) {
		t.Fatal("real core upload/download", e, e2)
	}
	stop, e := g.PreviewFTPStop(p, draft.Name, status.Version)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFTP(p, stop.ID, stop.Digest, "ftp-stop"); e != nil {
		t.Fatal(e)
	}
	ftpWait(t, g, p, draft.Name, "stopped")
	l, e := net.Listen("tcp4", draft.Config.ControlListen)
	if e != nil {
		t.Fatal("stop control leaked", e)
	}
	l.Close()
	// Restage volatile business and TLS custody, never reconstruct from a receipt.
	credentials, e = g.StageFTPBusinessAuth(context.Background(), p, draft.Name, []BusinessAuthUserInput{{Username: "alice", Password: newSyntheticSecret}})
	if e != nil {
		t.Fatal(e)
	}
	material, e = g.StageFTPTLSMaterial(p, draft.Name, "ftp-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	draft.AuthStageID = credentials.ID
	draft.MaterialID = material.ID
	draft.Version = 2
	review, e = g.PreviewFTP(p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFTP(p, review.ID, review.Digest, "ftp-restart"); e != nil {
		t.Fatal(e)
	}
	ftpWait(t, g, p, draft.Name, "listening")
	file := g.path
	g.Close()
	reopened, e := Open(file)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ftp-fresh-management")
	if e != nil {
		t.Fatal(e)
	}
	ftpWait(t, reopened, fresh, draft.Name, "restart_locked")
	l, e = net.Listen("tcp4", draft.Config.ControlListen)
	if e != nil {
		t.Fatal("restart resumed unapproved listener", e)
	}
	l.Close()
	original, e := reopened.FTPReadReceipt(fresh, review.ID, review.Digest)
	if e != nil || original.Status != "succeeded" || original.Key != "" {
		t.Fatal(original, e)
	}
	if _, e = reopened.ExecuteFTP(fresh, review.ID, review.Digest, "cannot-replay-detached"); e == nil {
		t.Fatal("detached evidence replayed")
	}
	raw, e := os.ReadFile(file)
	if e != nil || strings.Contains(string(raw), newSyntheticSecret) || strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("credential custody leaked", e)
	}
	ftpRaw, _ := json.Marshal(reopened.state.FTP)
	if strings.Contains(string(ftpRaw), "$argon2id$") {
		t.Fatal("FTP verifiers persisted outside transient custody")
	}
	var altered map[string]any
	_ = json.Unmarshal(raw, &altered)
	record := altered["ftp"].(map[string]any)["services"].([]any)[0].(map[string]any)
	record["limits"].(map[string]any)["unapprovedBudget"] = true
	bad, _ := json.Marshal(altered)
	if _, e = localDecodeState(bad); e == nil {
		t.Fatal("FTP unknown nested limit silently discarded")
	}
	if _, e = localDecodeState(raw); e != nil {
		t.Fatal("schema26 decode", e)
	}

	// Recreate the valid on-disk shape written by older versions when they
	// persisted a service with overlapping control and passive ports.
	legacy, e := localDecodeState(raw)
	if e != nil {
		t.Fatal(e)
	}
	old := &legacy.FTP.Services[0]
	controlPort := int(netip.MustParseAddrPort(old.Config.ControlListen).Port())
	old.Config.PassiveFirst, old.Config.PassiveLast = controlPort, controlPort
	old.Digest = ftpRecordDigest(*old)
	reopened.Close()
	if e = save(file, legacy); e != nil {
		t.Fatal(e)
	}
	repair, e := OpenWithOptions(file, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal("older non-runnable FTP record blocked management reopen", e)
	}
	defer repair.Close()
	operator, e := repair.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ftp-repair-management")
	if e != nil {
		t.Fatal(e)
	}
	locked := ftpWait(t, repair, operator, draft.Name, "restart_locked")
	staged, e := repair.StageFTPBusinessAuth(t.Context(), operator, draft.Name, []BusinessAuthUserInput{{Username: "alice", Password: newSyntheticSecret}})
	if e != nil {
		t.Fatal(e)
	}
	newMaterial, e := repair.StageFTPTLSMaterial(operator, draft.Name, "ftp-cert", repair.state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	draft.AuthStageID, draft.MaterialID, draft.Version = staged.ID, newMaterial.ID, locked.Version
	repaired, e := repair.PreviewFTP(operator, draft)
	if e != nil || repaired.Record.ResourceID != old.ResourceID {
		t.Fatal("repair did not keep the existing data resource", e)
	}
	if _, e = repair.ExecuteFTP(operator, repaired.ID, repaired.Digest, "ftp-port-repair"); e != nil {
		t.Fatal(e)
	}
	ftpWait(t, repair, operator, draft.Name, "listening")
	repairClient, e := ftpclient.Dial(draft.Config.ControlListen, ftpclient.DialWithTimeout(2*time.Second), ftpclient.DialWithExplicitTLS(tlsConfig))
	if e != nil {
		t.Fatal(e)
	}
	defer repairClient.Quit()
	if e = repairClient.Login("alice", newSyntheticSecret); e != nil {
		t.Fatal(e)
	}
	restored, e := repairClient.Retr("/owned.bin")
	if e != nil {
		t.Fatal(e)
	}
	exact, readErr := io.ReadAll(restored)
	closeErr := restored.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(exact, payload) {
		t.Fatal("correcting the legacy port pairing lost prior bytes", readErr, closeErr)
	}
	t.Log("cold reopen preserved old FTP record, and approved port repair retained exact prior bytes")

}
