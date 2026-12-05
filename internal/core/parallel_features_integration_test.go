package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	ftpclient "github.com/jlaffaye/ftp"
	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/passkey"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParallelFeaturesSharedGatewayPrivateStateAndClose(t *testing.T) {
	install := rcloneInstallation(t)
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
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "combined-owner-session")
	if e != nil {
		t.Fatal(e)
	}
	fileInitRun(t, g, p)
	store, e := g.currentFileBrowser()
	if e != nil {
		t.Fatal(e)
	}
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal("issue actual management session", e)
	}
	wp, e := g.PreviewWebDAVInitialization(p, "integrated-dav", g.state.Version, []string{"owned-user"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWebDAVInitialization(p, wp.ID, "k-"+strings.Repeat("9", 32)); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	if got := inspectRecoveryState(raw); got.Format != "enrolled" {
		t.Fatal("WebDAV schema22 recovery rejected")
	}
	_, provider := coreOIDCFixture(t, g)
	approveCoreOIDC(t, g, p, provider)
	selection := dlnaOwnedFixture(t, g, p, store)
	dp, e := g.PreviewDLNA(context.Background(), p, dlnaDraft(t, selection))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDLNA(p, dp.ID, dp.Digest, "all-features-dlna"); e != nil {
		t.Fatal(e)
	}
	dlnaWait(t, g, p, "owned-media", "listening")
	if e = g.ConfigureRcloneComponent(context.Background(), install); e != nil {
		t.Fatal(e)
	}

	rp, e := g.PreviewRcloneCopy(context.Background(), p, RcloneCopyRequest{Version: g.state.Version, File: filebrowser.DownloadRequest{FileID: selection.FileID, Revision: selection.Revision, SHA256: selection.SHA256}})
	if e != nil {
		t.Fatal(e)
	}
	rj, e := g.ExecuteRcloneCopy(p, rp.ID, "k-"+strings.Repeat("8", 32))
	if e != nil {
		t.Fatal(e)
	}
	if done := awaitRclone(t, g, p, rj.ID); done.Status != "succeeded" || done.Rclone == nil || !done.Rclone.ResultVerified {
		t.Fatal("combined real copy", done)
	}
	ws := Spec{Name: "integrated-waf", Kind: "http", Listen: freeAddress(t), Target: freeAddress(t), Enabled: false}
	grpcGatewayApply(t, g, p, ws, "all-features-create-waf")
	wafApply(t, g, p, ws, wafTestPolicy(), "all-features-waf")
	integratedFTPTransfer(t, g, p)
	if e := g.ConfigurePasskeys(passkey.Config{Origin: "https://happy.example.test", RPID: "happy.example.test"}); e != nil {
		t.Fatal(e)
	}
	pkp, key, keyID := pkEnroll(t, g, p)
	if _, e := g.ExecutePasskeyChange(p, pkp.ID, "all-features-passkey"); e != nil {
		t.Fatal(e)
	}
	assertion, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "combined-passkey-browser")
	if e != nil {
		t.Fatal(e)
	}
	signed := pkAssertion(t, key, keyID, assertion.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5)
	authenticated, e := g.FinishPasskeyLogin(context.Background(), assertion.ID, "combined-passkey-browser", signed, "combined-passkey-session")
	if e != nil || authenticated.Actor != p.Actor {
		t.Fatal("combined signed login", e)
	}
	if _, e = g.IssueManagementSession(authenticated); e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	raw, e = json.Marshal(g.state)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	state, e := localDecodeState(raw)
	if e != nil {
		t.Fatal(e)
	}
	if state.Schema != passkeyFeatureSchema || state.Passkeys == nil || state.FTP == nil || len(state.FTP.Services) != 1 || state.WAF == nil || state.OIDC == nil || state.DLNA == nil || state.Rclone == nil || state.PrivateFiles == nil || len(state.WebDAVResources) != 1 {
		t.Fatal("integrated feature lost")
	}
	if got := inspectRecoveryState(raw); got.Format != "enrolled" || got.Schema != passkeyFeatureSchema {
		t.Fatal("combined recovery inspection rejected", got)
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = json.Marshal(public); e != nil {
		t.Fatal("public state cannot encode", e)
	}
	g.Close()
	if _, e = load(g.path); e != nil {
		t.Fatal("integrated persisted state cannot reload", e)
	}
}

// Independent real data-plane action in the shared controller, not a fabricated
// private-state struct. Final state reload also exercises all feature validators.
func integratedFTPTransfer(t *testing.T, g *Gateway, p Principal) {
	t.Helper()
	cert, key := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "integrated-ftp-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "all-features-ftp-cert"); e != nil {
		t.Fatal(e)
	}
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	auth, e := g.StageFTPBusinessAuth(context.Background(), p, "integrated-ftps", []BusinessAuthUserInput{{Username: "alice", Password: newSyntheticSecret}})
	if e != nil {
		t.Fatal(e)
	}
	material, e := g.StageFTPTLSMaterial(p, "integrated-ftps", "integrated-ftp-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	port := int(netip.MustParseAddrPort(freeAddress(t)).Port())
	draft := FTPDraft{Name: "integrated-ftps", Config: ftpservice.Config{ControlListen: freeAddress(t), PassiveFirst: port, PassiveLast: port, AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, AuthStageID: auth.ID, MaterialID: material.ID, Certificate: "integrated-ftp-cert"}
	plan, e := g.PreviewFTP(p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFTP(p, plan.ID, plan.Digest, "all-features-ftp-start"); e != nil {
		t.Fatal(e)
	}
	status := ftpWait(t, g, p, draft.Name, "listening")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	client, e := ftpclient.Dial(draft.Config.ControlListen, ftpclient.DialWithTimeout(2*time.Second), ftpclient.DialWithExplicitTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "business.test", ClientSessionCache: tls.NewLRUClientSessionCache(8)}))
	if e != nil {
		t.Fatal(e)
	}
	defer client.Quit()
	if e = client.Login("alice", newSyntheticSecret); e != nil {
		t.Fatal(e)
	}
	payload := []byte("shared-seven-features-owned-ftps\x00")
	if e = client.Stor("/combined.bin", bytes.NewReader(payload)); e != nil {
		t.Fatal(e)
	}
	stream, e := client.Retr("/combined.bin")
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(stream)
	closeErr := stream.Close()
	if e != nil || closeErr != nil || !bytes.Equal(body, payload) {
		t.Fatal("combined FTP exact bytes", e, closeErr)
	}
	stop, e := g.PreviewFTPStop(p, draft.Name, status.Version)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFTP(p, stop.ID, stop.Digest, "all-features-ftp-stop"); e != nil {
		t.Fatal(e)
	}
	ftpWait(t, g, p, draft.Name, "stopped")
}
