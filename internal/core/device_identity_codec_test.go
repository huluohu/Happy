package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeviceIdentityClosedPrivateCodecCannotStripDeviceConstraint(t *testing.T) {
	g, p, review, _, id := deviceApprovedFixture(t)
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	cases := map[string][]byte{
		"case-field":          []byte(strings.Replace(string(raw), `"deviceAuthorizations":`, `"DeviceAuthorizations":`, 1)),
		"floor":               []byte(strings.Replace(string(raw), `"schema":32`, `"schema":27`, 1)),
		"public-owner":        []byte(strings.Replace(string(raw), `"accountId":"`+p.Actor+`"`, `"accountId":"actor-`+strings.Repeat("a", 24)+`"`, 1)),
		"duplicate-operation": []byte(strings.Replace(string(raw), `"operation":"identity.device.approve"`, `"operation":"identity.device.approve","operation":""`, 1)),
		"null-code":           []byte(strings.Replace(string(raw), `"operation":"identity.device.approve"`, `"operation":"identity.device.approve","code":null`, 1)),
		"stripped-annotation": []byte(strings.Replace(string(raw), `"deviceAuthorizationId":"`+review.DeviceID+`",`, ``, 1)),
	}
	for name, malformed := range cases {
		if string(malformed) == string(raw) {
			t.Fatal(name, "did not target real private encoding")
		}
		path := filepath.Join(localPrivateDir(t), name+".json")
		if e = os.WriteFile(path, malformed, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = load(path); e == nil {
			t.Fatal(name, "private source constraint bypass accepted")
		}
		after, _ := os.ReadFile(path)
		if string(after) != string(malformed) {
			t.Fatal("load rewrote rejected evidence")
		}
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	shown, e := json.Marshal(public)
	if e != nil || strings.Contains(string(shown), pkB64(id)) || strings.Contains(string(shown), review.Code) {
		t.Fatal("public projection credential/code", e)
	}
}
func TestDeviceIdentityRecoveryInspectionDoesNotExposeDeviceMetadata(t *testing.T) {
	g, _, review, _, id := deviceApprovedFixture(t)
	path := g.path
	g.Close()
	if e := os.Chmod(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	candidate := filepath.Join(localPrivateDir(t), "candidate.json")
	if e = os.WriteFile(candidate, raw, 0600); e != nil {
		t.Fatal(e)
	}
	report, e := InspectLocalRecovery(filepath.Dir(path), candidate)
	if e != nil || report.Source.Format != "enrolled" || report.Source.Schema != 32 || report.Candidate.Format != "enrolled" || report.GrantIssued || report.ApplyAvailable {
		t.Fatal("exact schema32 read-only inspector", report, e)
	}
	shown, _ := json.Marshal(report)
	for _, secret := range []string{review.DeviceID, review.KeyDigest, review.Code, review.Label, pkB64(id)} {
		if strings.Contains(string(shown), secret) {
			t.Fatal("recovery inspection leaked private device association")
		}
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(raw) {
		t.Fatal("inspection mutated approved source")
	}
}
func TestDeviceIdentityOrdinaryConfigExportAndSnapshotsContainNoDeviceCredentials(t *testing.T) {
	g, p, review, _, id := deviceApprovedFixture(t)
	source := textSpecFixture()
	source.Name = "ordinary-owned-source"
	source.Listen = freeAddress(t)
	applyShared(t, g, p, source, NewID())
	exported, e := g.ExportServiceConfiguration(context.Background(), p, ServiceConfigExportRequest{Version: g.state.Version, Names: []string{source.Name}})
	if e != nil {
		t.Fatal(e)
	}
	data := exported.Body
	if len(data) == 0 {
		t.Fatal("ordinary export produced no actual bytes")
	}
	var decoded any
	if json.Unmarshal(data, &decoded) != nil {
		t.Fatal("export Body is not actual JSON")
	}
	snapshots, e := json.Marshal(g.state.Snapshots)
	if e != nil {
		t.Fatal(e)
	}
	for _, raw := range [][]byte{data, snapshots} {
		for _, secret := range []string{"deviceAuthorizations", "passkeyData", review.KeyDigest, review.Code, pkB64(id)} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("ordinary configuration projection leaked device credential/association")
			}
		}
	}
}

func TestDeviceIdentityUninstalledSchemasCannotCreateApproval(t *testing.T) {
	for _, schema := range []int{29, 30, 37, 999} {
		t.Run(fmt.Sprint(schema), func(t *testing.T) {
			g, p := devicePendingGateway(t)
			ready, _, _ := deviceReadyPending(t, g)
			g.mu.Lock()
			g.state.Schema = schema
			g.mu.Unlock()
			if supportedStateSchema(schema) {
				t.Fatal("uninstalled schema became accepted")
			}
			if _, e := g.PreviewDeviceAuthorization(p, ready.Code, g.now().UTC().Add(time.Hour)); e == nil {
				t.Fatal("unknown schema created approval instead of failing closed")
			}
		})
	}
}
